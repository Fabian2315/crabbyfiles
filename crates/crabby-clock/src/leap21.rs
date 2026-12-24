//! Leap-21 depth: pulsar and variable-star timing (spin-down
//! age, surface field and luminosity, braking index, glitch
//! recovery, binary Roemer/Shapiro/Einstein delays, Cepheid
//! and RR Lyrae period-luminosity distances, main-sequence
//! lifetimes); cosmological time (flat-or-curved Lambda-CDM
//! age, lookback, comoving/luminosity/angular-diameter
//! distances, horizons, redshift drift, CMB temperature);
//! queueing waiting times (M/M/1, M/M/c with Erlang B and C,
//! M/G/1 Pollaczek-Khinchine, Kingman and Allen-Cunneen
//! approximations, finite-capacity blocking, non-preemptive
//! priorities, staffing searches); reliability lifetimes
//! (Weibull hazard/quantiles, FIT and availability budgets,
//! series/parallel/k-out-of-n systems, bathtub hazard,
//! age-replacement cost rate, Poisson spares); embedded and
//! media clock timing (UART/I2C/SPI/CAN frame times and baud
//! error, LoRa airtime and duty cycle, PWM/servo pulses,
//! audio sample-clock drift and buffer latency, video frame
//! pacing, shutter angle and 3:2 pulldown, 5G NR slots); and
//! traffic-signal timing (Webster cycle and green splits,
//! HCM delay and level of service, yellow/all-red and
//! pedestrian intervals, dilemma zone, deterministic queues,
//! gap-acceptance capacity, coordination offsets).
//!
//! Earlier leaps covered none of these: the suggested
//! Hebrew/Islamic/Chinese calendars are Leap-8/14/17, tides
//! and sidereal/equation-of-time are Leap-7, prayer times
//! Leap-10, NTP/Kalman Leap-13, and business-day/holiday
//! rules Leap-13/14, so Leap-21 deliberately does not repeat
//! them.
//!
//! Everything is pure and deterministic: callers pass
//! periods, rates, lifetimes and configurations in; hostile
//! inputs (oversized slices/text, non-finite floats,
//! overflow-sized counts, instants near the `i64` extremes —
//! `unsigned_abs` bound checks so `i64::MIN` is refused,
//! never wrapped) are refused or capped instead of
//! panicking, arithmetic on caller-controlled values is
//! checked or bounded by the caps below, and every solver
//! loop and list result is bounded. Honest limits: pulsar
//! figures are the standard dipole spin-down estimates (the
//! characteristic age assumes braking index 3 and a birth
//! period far below today's); cosmology integrates the
//! caller-supplied Lambda-CDM parameters numerically (no
//! dark-energy equation of state beyond a constant); the
//! queueing formulas are the textbook steady-state results
//! and say nothing about transients; reliability assumes
//! independent failures; LoRa airtime is the Semtech
//! explicit-header formula and ignores radio ramp-up; the
//! traffic delay model is the HCM uniform-plus-incremental
//! approximation, not a microsimulation.

/// Speed of light in vacuum, m/s (exact, SI).
pub const SPEED_OF_LIGHT21: f64 = 299_792_458.0;
/// Seconds in a Julian year (365.25 days).
pub const JULIAN_YEAR_SECS21: f64 = 365.25 * 86_400.0;
/// One parsec in metres (IAU 2015 exact definition via AU).
pub const PARSEC_M21: f64 = 3.085_677_581_491_367_3e16;
/// Solar gravitational parameter over `c^3`, seconds: the
/// Shapiro-delay scale `G * M_sun / c^3` (about 4.925 us).
pub const SOLAR_GM_OVER_C3_SECS21: f64 = 4.925_490_947e-6;
/// Default neutron-star moment of inertia, kg m^2
/// (10^45 g cm^2, the conventional spin-down value).
pub const PULSAR_INERTIA21: f64 = 1.0e38;
/// Largest slice (priority classes, phases, components) a
/// Leap-21 query considers.
pub const MAX_ITEMS21: usize = 10_000;
/// Largest server count a staffing search considers.
pub const MAX_SERVERS21: u32 = 10_000;
/// Largest redshift the cosmology integrals accept.
pub const MAX_REDSHIFT21: f64 = 1.0e6;
/// Largest Unix-instant magnitude (seconds) accepted:
/// roughly the year 33658, far past any pulsar epoch.
pub const MAX_UNIX_MAGNITUDE21: i64 = 1_000_000_000_000;
/// Largest text length (catalogue lookups) accepted.
pub const MAX_TEXT21: usize = 256;

fn finite_in21(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn ok21(value: f64) -> Option<f64> {
    value.is_finite().then_some(value)
}

/// Product of `numerators` over product of `denominators`,
/// computed on mantissas with a summed binary exponent so
/// intermediates neither underflow to a false 0 nor
/// overflow to a false inf/None when the true quotient is
/// representable (proof 25). `exp_offset` adds a further
/// power of two (for exp(-y) factors decomposed by the
/// caller). A zero numerator yields 0; a zero denominator
/// yields infinity, matching plain division.
fn scaled_prod_div21(numerators: &[f64], denominators: &[f64]) -> f64 {
    scaled_prod_div_exp21(numerators, denominators, 0)
}

#[allow(dead_code)]
fn scaled_prod_div_exp21(numerators: &[f64], denominators: &[f64], exp_offset: i32) -> f64 {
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
fn exp_neg_parts21(y: f64) -> (f64, i32) {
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

fn positive21(value: f64, hi: f64) -> bool {
    finite_in21(value, f64::MIN_POSITIVE, hi)
}

fn nonnegative21(value: f64, hi: f64) -> bool {
    finite_in21(value, 0.0, hi)
}

fn probability21(value: f64) -> bool {
    finite_in21(value, 0.0, 1.0)
}

fn bounded_unix21(value: i64) -> bool {
    value.unsigned_abs() <= MAX_UNIX_MAGNITUDE21 as u64
}

/// Natural log of the gamma function for positive arguments
/// (Lanczos approximation, g = 7). `None` outside
/// `(0, 1e6]`, where the approximation is not needed here.
pub fn ln_gamma21(x: f64) -> Option<f64> {
    if !positive21(x, 1.0e6) {
        return None;
    }
    // Lanczos coefficients (Numerical Recipes, g = 7, n = 9).
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        // Reflection: Gamma(x) Gamma(1-x) = pi / sin(pi x).
        let reflected = ln_gamma21(1.0 - x)?;
        return Some((std::f64::consts::PI / (std::f64::consts::PI * x).sin()).ln() - reflected);
    }
    let z = x - 1.0;
    let mut sum = C[0];
    for (i, &c) in C.iter().enumerate().skip(1) {
        sum += c / (z + i as f64);
    }
    let t = z + 7.5;
    Some(0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + sum.ln())
}

/// Gamma function for positive arguments, via
/// [`ln_gamma21`]; `None` when the value would overflow.
pub fn gamma21(x: f64) -> Option<f64> {
    let ln = ln_gamma21(x)?;
    if ln > 700.0 {
        return None;
    }
    Some(ln.exp())
}

// ---------- pulsar and variable-star timing ----------

/// Characteristic (spin-down) age of a pulsar in years:
/// `P / (2 Pdot)`, assuming magnetic-dipole braking
/// (index 3) and a birth period much shorter than today's.
/// The Crab pulsar (P = 0.0334 s, Pdot = 4.21e-13) gives
/// about 1,260 years, against a true age near 970.
pub fn pulsar_characteristic_age_years21(period_secs: f64, pdot: f64) -> Option<f64> {
    if !positive21(period_secs, 1.0e6) || !positive21(pdot, 1.0e-3) {
        return None;
    }
    let age = period_secs / (2.0 * pdot) / JULIAN_YEAR_SECS21;
    age.is_finite().then_some(age)
}

/// Equatorial surface magnetic field estimate in gauss:
/// `3.2e19 sqrt(P * Pdot)` for the canonical neutron star.
/// The Crab gives about 3.8e12 G.
pub fn pulsar_surface_field_gauss21(period_secs: f64, pdot: f64) -> Option<f64> {
    if !positive21(period_secs, 1.0e6) || !positive21(pdot, 1.0e-3) {
        return None;
    }
    // Split the sqrt: period * pdot underflows to 0 for
    // tiny periods although the field is representable.
    Some(3.2e19 * period_secs.sqrt() * pdot.sqrt())
}

/// Spin-down luminosity in watts, `4 pi^2 I Pdot / P^3`,
/// for moment of inertia `inertia` (kg m^2). The Crab is
/// about 4.5e31 W, which powers its nebula.
pub fn pulsar_spindown_luminosity_w21(period_secs: f64, pdot: f64, inertia: f64) -> Option<f64> {
    if !positive21(period_secs, 1.0e6) || !positive21(pdot, 1.0e-3) || !positive21(inertia, 1.0e42)
    {
        return None;
    }
    let value = 4.0 * std::f64::consts::PI.powi(2) * inertia * pdot / period_secs.powi(3);
    value.is_finite().then_some(value)
}

/// Rotational kinetic energy in joules, `2 pi^2 I / P^2`.
pub fn pulsar_rotational_energy_j21(period_secs: f64, inertia: f64) -> Option<f64> {
    if !positive21(period_secs, 1.0e6) || !positive21(inertia, 1.0e42) {
        return None;
    }
    let value = 2.0 * std::f64::consts::PI.powi(2) * inertia / period_secs.powi(2);
    value.is_finite().then_some(value)
}

/// Braking index `n = 2 - P * Pddot / Pdot^2` from the
/// period and its first two derivatives. Pure dipole
/// braking gives 3; the Crab measures about 2.5.
pub fn pulsar_braking_index21(period_secs: f64, pdot: f64, pddot: f64) -> Option<f64> {
    if !positive21(period_secs, 1.0e6)
        || !positive21(pdot, 1.0e-3)
        || !finite_in21(pddot, -1.0e-15, 1.0e-15)
    {
        return None;
    }
    let value = 2.0 - period_secs * pddot / (pdot * pdot);
    finite_in21(value, -1.0e6, 1.0e6).then_some(value)
}

/// Period after `years` of spin-down at constant braking
/// index `n`, integrating `Pdot = k P^(2-n)` with `k` fixed
/// by the present `(period, pdot)`. `n = 1` is the
/// exponential case. Refuses results past a day-long period.
pub fn pulsar_period_after_years21(
    period_secs: f64,
    pdot: f64,
    years: f64,
    braking_index: f64,
) -> Option<f64> {
    if !positive21(period_secs, 1.0e5)
        || !positive21(pdot, 1.0e-3)
        || !nonnegative21(years, 1.0e12)
        || !finite_in21(braking_index, -10.0, 10.0)
    {
        return None;
    }
    let secs = years * JULIAN_YEAR_SECS21;
    let value = if (braking_index - 1.0).abs() < 1.0e-12 {
        period_secs * (pdot / period_secs * secs).exp()
    } else {
        let k = pdot * period_secs.powf(braking_index - 2.0);
        let raised = period_secs.powf(braking_index - 1.0) + (braking_index - 1.0) * k * secs;
        if raised <= 0.0 {
            return None;
        }
        raised.powf(1.0 / (braking_index - 1.0))
    };
    positive21(value, 86_400.0).then_some(value)
}

/// `Pdot` after `years` of spin-down at constant braking
/// index, the companion of [`pulsar_period_after_years21`].
pub fn pulsar_pdot_after_years21(
    period_secs: f64,
    pdot: f64,
    years: f64,
    braking_index: f64,
) -> Option<f64> {
    let later = pulsar_period_after_years21(period_secs, pdot, years, braking_index)?;
    let k = pdot * period_secs.powf(braking_index - 2.0);
    let value = k * later.powf(2.0 - braking_index);
    positive21(value, 1.0).then_some(value)
}

/// True age in years for braking index `n` and birth period
/// `birth_period_secs`: `P/((n-1) Pdot) (1 - (P0/P)^(n-1))`
/// (logarithmic form at `n = 1`). With `P0 = 0` and `n = 3`
/// this is the characteristic age.
pub fn pulsar_age_for_braking21(
    period_secs: f64,
    pdot: f64,
    braking_index: f64,
    birth_period_secs: f64,
) -> Option<f64> {
    if !positive21(period_secs, 1.0e6)
        || !positive21(pdot, 1.0e-3)
        || !finite_in21(braking_index, -10.0, 10.0)
        || !nonnegative21(birth_period_secs, period_secs)
    {
        return None;
    }
    let secs = if (braking_index - 1.0).abs() < 1.0e-12 {
        if birth_period_secs <= 0.0 {
            return None;
        }
        // ln1p((P - P0)/P0): the formed ratio rounds
        // before the log when P0 is close to P.
        period_secs / pdot * ((period_secs - birth_period_secs) / birth_period_secs).ln_1p()
    } else if braking_index > 1.0 {
        // -expm1((n-1) ln(P0/P)) with the log in ln1p
        // form, instead of 1 - (P0/P)^(n-1) cancelling
        // when P0 is close to P.
        let log_ratio = if birth_period_secs > 0.0 {
            -((period_secs - birth_period_secs) / birth_period_secs).ln_1p()
        } else {
            f64::NEG_INFINITY
        };
        period_secs / ((braking_index - 1.0) * pdot)
            * (-((braking_index - 1.0) * log_ratio).exp_m1())
    } else {
        return None;
    };
    nonnegative21(secs / JULIAN_YEAR_SECS21, 1.0e14).then_some(secs / JULIAN_YEAR_SECS21)
}

/// Light-cylinder radius in metres, `c P / (2 pi)`: where a
/// co-rotating field line would move at light speed.
pub fn pulsar_light_cylinder_m21(period_secs: f64) -> Option<f64> {
    if !positive21(period_secs, 1.0e6) {
        return None;
    }
    Some(SPEED_OF_LIGHT21 * period_secs / (2.0 * std::f64::consts::PI))
}

/// Death-line parameter `(B / 1e12 G) / P^2`. Radio emission
/// is expected to switch off when this falls to roughly
/// 0.2 (the exact line is model-dependent, so only the
/// parameter itself is reported).
pub fn pulsar_death_parameter21(period_secs: f64, pdot: f64) -> Option<f64> {
    if !positive21(period_secs, 1.0e6) || !positive21(pdot, 1.0e-3) {
        return None;
    }
    // (B / 1e12) / P^2 = 3.2e7 sqrt(pdot) / P^(3/2),
    // ordered so neither P^2 nor the field underflows
    // before the division rescales it.
    let value = 3.2e7 / period_secs * (pdot.sqrt() / period_secs.sqrt());
    value.is_finite().then_some(value)
}

/// A pulsar's derived spin-down state.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PulsarState21 {
    /// Spin period, seconds.
    pub period_secs: f64,
    /// Period derivative, dimensionless (s/s).
    pub pdot: f64,
    /// Characteristic age, years.
    pub characteristic_age_years: f64,
    /// Surface field estimate, gauss.
    pub surface_field_gauss: f64,
    /// Spin-down luminosity at the canonical inertia, watts.
    pub spindown_luminosity_w: f64,
    /// Rotational energy at the canonical inertia, joules.
    pub rotational_energy_j: f64,
    /// Light-cylinder radius, metres.
    pub light_cylinder_m: f64,
    /// Death-line parameter, see [`pulsar_death_parameter21`].
    pub death_parameter: f64,
}

/// Derive the full spin-down state from `(P, Pdot)`.
pub fn pulsar_state21(period_secs: f64, pdot: f64) -> Option<PulsarState21> {
    Some(PulsarState21 {
        period_secs,
        pdot,
        characteristic_age_years: pulsar_characteristic_age_years21(period_secs, pdot)?,
        surface_field_gauss: pulsar_surface_field_gauss21(period_secs, pdot)?,
        spindown_luminosity_w: pulsar_spindown_luminosity_w21(period_secs, pdot, PULSAR_INERTIA21)?,
        rotational_energy_j: pulsar_rotational_energy_j21(period_secs, PULSAR_INERTIA21)?,
        light_cylinder_m: pulsar_light_cylinder_m21(period_secs)?,
        death_parameter: pulsar_death_parameter21(period_secs, pdot)?,
    })
}

/// One catalogue pulsar with rounded published `(P, Pdot)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PulsarCatalogueEntry21 {
    /// Common name.
    pub name: &'static str,
    /// Spin period, seconds.
    pub period_secs: f64,
    /// Period derivative, s/s.
    pub pdot: f64,
}

/// A few famous pulsars with rounded catalogue values, for
/// orientation rather than timing work.
pub const PULSAR_CATALOGUE21: &[PulsarCatalogueEntry21] = &[
    PulsarCatalogueEntry21 {
        name: "Crab",
        period_secs: 0.033_392,
        pdot: 4.21e-13,
    },
    PulsarCatalogueEntry21 {
        name: "Vela",
        period_secs: 0.089_328,
        pdot: 1.25e-13,
    },
    PulsarCatalogueEntry21 {
        name: "B1919+21",
        period_secs: 1.337_301,
        pdot: 1.35e-15,
    },
    PulsarCatalogueEntry21 {
        name: "B1937+21",
        period_secs: 0.001_557_8,
        pdot: 1.05e-19,
    },
    PulsarCatalogueEntry21 {
        name: "B0329+54",
        period_secs: 0.714_520,
        pdot: 2.05e-15,
    },
];

/// Look a catalogue pulsar up by name (case-insensitive,
/// surrounding space ignored).
pub fn pulsar_by_name21(name: &str) -> Option<PulsarCatalogueEntry21> {
    if name.len() > MAX_TEXT21 {
        return None;
    }
    let wanted = name.trim();
    PULSAR_CATALOGUE21
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(wanted))
        .copied()
}

/// Pulse phase in `[0, 1)` at `unix_secs` for a pulsar with
/// the given period whose phase was `phase_at_epoch` at
/// `epoch_unix`. Constant period (no spin-down term).
pub fn pulsar_phase21(
    unix_secs: i64,
    epoch_unix: i64,
    period_secs: f64,
    phase_at_epoch: f64,
) -> Option<f64> {
    if !bounded_unix21(unix_secs)
        || !bounded_unix21(epoch_unix)
        || !positive21(period_secs, 1.0e6)
        || !finite_in21(phase_at_epoch, -1.0e6, 1.0e6)
    {
        return None;
    }
    let elapsed = unix_secs.checked_sub(epoch_unix)? as f64;
    let quotient = elapsed / period_secs;
    if !quotient.is_finite() {
        return None;
    }
    Some((phase_at_epoch + quotient).rem_euclid(1.0))
}

/// Unix time (fractional seconds) of the next pulse at or
/// after `after_unix`, for pulses at `epoch_unix + k P`.
pub fn pulsar_next_pulse_unix21(after_unix: i64, epoch_unix: i64, period_secs: f64) -> Option<f64> {
    if !bounded_unix21(after_unix) || !bounded_unix21(epoch_unix) || !positive21(period_secs, 1.0e6)
    {
        return None;
    }
    let elapsed = after_unix.checked_sub(epoch_unix)? as f64;
    let k = (elapsed / period_secs).ceil();
    let value = epoch_unix as f64 + k * period_secs;
    value.is_finite().then_some(value)
}

/// Time-of-arrival residual `observed - predicted` wrapped
/// into `(-P/2, P/2]`, the way pulse numbering ambiguity is
/// folded away in timing fits.
pub fn pulse_toa_residual_secs21(
    observed_unix: f64,
    predicted_unix: f64,
    period_secs: f64,
) -> Option<f64> {
    if !finite_in21(observed_unix, -1.0e12, 1.0e12)
        || !finite_in21(predicted_unix, -1.0e12, 1.0e12)
        || !positive21(period_secs, 1.0e6)
    {
        return None;
    }
    let raw = observed_unix - predicted_unix;
    // Preserve the proof-11 refusal when the pulse count
    // itself is unrepresentable (quotient overflow).
    if !raw.is_finite() || !(raw / period_secs).is_finite() {
        return None;
    }
    // Exact remainder, not raw - P*round(raw/P): when P is
    // far below the f64 spacing at |raw| the product form
    // lands many periods outside (-P/2, P/2] (proof 14).
    let mut wrapped = raw.rem_euclid(period_secs);
    if wrapped > period_secs / 2.0 {
        wrapped -= period_secs;
    }
    wrapped.is_finite().then_some(wrapped)
}

/// Remaining fractional frequency offset `elapsed_days`
/// after a glitch that jumped by `jump` (delta-nu/nu), of
/// which fraction `decaying_fraction` relaxes exponentially
/// with time constant `tau_days` and the rest persists.
pub fn glitch_recovery21(
    jump: f64,
    decaying_fraction: f64,
    tau_days: f64,
    elapsed_days: f64,
) -> Option<f64> {
    if !finite_in21(jump, -0.01, 0.01)
        || !probability21(decaying_fraction)
        || !positive21(tau_days, 1.0e6)
        || !nonnegative21(elapsed_days, 1.0e7)
    {
        return None;
    }
    Some(jump * ((1.0 - decaying_fraction) + decaying_fraction * (-elapsed_days / tau_days).exp()))
}

/// Roemer (light-travel) delay in seconds for a pulsar in a
/// circular binary: `a_sini * sin(2 pi phase)`, with
/// `a_sini_light_secs` the projected semi-major axis in
/// light-seconds and phase 0 at the ascending node.
pub fn binary_roemer_delay_secs21(a_sini_light_secs: f64, orbital_phase: f64) -> Option<f64> {
    if !nonnegative21(a_sini_light_secs, 1.0e6) || !finite_in21(orbital_phase, -1.0e9, 1.0e9) {
        return None;
    }
    Some(a_sini_light_secs * (2.0 * std::f64::consts::PI * orbital_phase).sin())
}

/// Shapiro delay in seconds from a companion of
/// `companion_mass_solar` solar masses at inclination
/// `inclination_deg`, with orbital phase 0 at superior
/// conjunction (pulsar behind the companion, delay maximal):
/// `-2 G M / c^3 ln(1 - sin i cos(2 pi phase))`.
pub fn shapiro_delay_secs21(
    companion_mass_solar: f64,
    inclination_deg: f64,
    orbital_phase: f64,
) -> Option<f64> {
    if !positive21(companion_mass_solar, 1.0e6)
        || !finite_in21(inclination_deg, 0.0, 90.0)
        || !finite_in21(orbital_phase, -1.0e9, 1.0e9)
    {
        return None;
    }
    let sini = inclination_deg.to_radians().sin();
    let argument = 1.0 - sini * (2.0 * std::f64::consts::PI * orbital_phase).cos();
    if argument <= 0.0 {
        // Exactly edge-on at conjunction: the point-mass
        // logarithm diverges; refuse rather than report inf.
        return None;
    }
    Some(-2.0 * SOLAR_GM_OVER_C3_SECS21 * companion_mass_solar * argument.ln())
}

/// Einstein delay in seconds, `gamma * sin(2 pi phase)`,
/// for the combined gravitational-redshift / time-dilation
/// term of amplitude `gamma_secs`.
pub fn einstein_delay_secs21(gamma_secs: f64, orbital_phase: f64) -> Option<f64> {
    if !finite_in21(gamma_secs, -1.0e3, 1.0e3) || !finite_in21(orbital_phase, -1.0e9, 1.0e9) {
        return None;
    }
    Some(gamma_secs * (2.0 * std::f64::consts::PI * orbital_phase).sin())
}

/// Cepheid absolute magnitude from period in days, the
/// Leavitt law `M = -2.43 (log10 P - 1) - 4.05` (a common
/// V-band calibration; metallicity terms omitted).
pub fn cepheid_abs_mag21(period_days: f64) -> Option<f64> {
    if !positive21(period_days, 1.0e4) {
        return None;
    }
    Some(-2.43 * (period_days.log10() - 1.0) - 4.05)
}

/// Distance modulus `m - M = 5 log10(d / 10 pc)`.
pub fn distance_modulus21(distance_pc: f64) -> Option<f64> {
    if !positive21(distance_pc, 1.0e12) {
        return None;
    }
    Some(5.0 * (distance_pc / 10.0).log10())
}

/// Distance in parsecs from a distance modulus.
pub fn distance_from_modulus_pc21(modulus: f64) -> Option<f64> {
    if !finite_in21(modulus, -30.0, 60.0) {
        return None;
    }
    Some(10.0 * 10.0_f64.powf(modulus / 5.0))
}

/// Cepheid distance in parsecs from period, apparent
/// magnitude and extinction `extinction_mag` (A_V etc.).
pub fn cepheid_distance_pc21(
    period_days: f64,
    apparent_mag: f64,
    extinction_mag: f64,
) -> Option<f64> {
    let absolute = cepheid_abs_mag21(period_days)?;
    if !finite_in21(apparent_mag, -30.0, 40.0) || !nonnegative21(extinction_mag, 30.0) {
        return None;
    }
    distance_from_modulus_pc21(apparent_mag - extinction_mag - absolute)
}

/// RR Lyrae absolute magnitude from metallicity:
/// `M_V = 0.23 [Fe/H] + 0.93` (a standard linear fit).
pub fn rr_lyrae_abs_mag21(feh: f64) -> Option<f64> {
    if !finite_in21(feh, -4.0, 1.0) {
        return None;
    }
    Some(0.23 * feh + 0.93)
}

/// Main-sequence lifetime in years for a star of
/// `mass_solar` solar masses, `10^10 M^-2.5` years. The Sun
/// gives 10 Gyr; a 10-solar-mass star about 32 Myr.
pub fn main_sequence_lifetime_years21(mass_solar: f64) -> Option<f64> {
    if !finite_in21(mass_solar, 0.08, 200.0) {
        return None;
    }
    Some(1.0e10 * mass_solar.powf(-2.5))
}

/// Main-sequence luminosity in solar units, the rough
/// mass-luminosity law `L = M^3.5`.
pub fn stellar_luminosity_solar21(mass_solar: f64) -> Option<f64> {
    if !finite_in21(mass_solar, 0.08, 200.0) {
        return None;
    }
    Some(mass_solar.powf(3.5))
}

/// Pulsation constant `Q = P sqrt(rho / rho_sun)` in days,
/// for period `period_days` and mean density ratio.
pub fn pulsation_constant_days21(period_days: f64, density_ratio_solar: f64) -> Option<f64> {
    if !positive21(period_days, 1.0e5) || !positive21(density_ratio_solar, 1.0e9) {
        return None;
    }
    Some(period_days * density_ratio_solar.sqrt())
}

/// Mean density ratio (solar units) implied by a pulsation
/// constant and period: `(Q / P)^2`.
pub fn density_ratio_from_pulsation21(
    pulsation_constant_days: f64,
    period_days: f64,
) -> Option<f64> {
    if !positive21(pulsation_constant_days, 1.0e3) || !positive21(period_days, 1.0e5) {
        return None;
    }
    let ratio = (pulsation_constant_days / period_days).powi(2);
    ratio.is_finite().then_some(ratio)
}

/// Roche-lobe radius as a fraction of the orbital
/// separation (Eggleton's formula) for mass ratio
/// `q = M_star / M_companion`.
pub fn roche_lobe_fraction21(mass_ratio: f64) -> Option<f64> {
    if !positive21(mass_ratio, 1.0e6) {
        return None;
    }
    let q23 = mass_ratio.powf(2.0 / 3.0);
    Some(0.49 * q23 / (0.6 * q23 + mass_ratio.powf(1.0 / 3.0).ln_1p()))
}

// ---------- cosmological time (Lambda-CDM) ----------

/// Lambda-CDM parameters. Curvature is derived:
/// `omega_k = 1 - omega_m - omega_lambda - omega_r`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cosmology21 {
    /// Hubble constant today, km/s/Mpc.
    pub h0_km_s_mpc: f64,
    /// Matter density parameter today.
    pub omega_m: f64,
    /// Cosmological-constant density parameter today.
    pub omega_lambda: f64,
    /// Radiation density parameter today (photons plus
    /// neutrinos, about 9e-5).
    pub omega_r: f64,
}

impl Cosmology21 {
    /// Planck-2018-like parameters: H0 = 67.4,
    /// Omega_m = 0.315, flat, Omega_r = 9.2e-5.
    pub fn planck21() -> Self {
        Self {
            h0_km_s_mpc: 67.4,
            omega_m: 0.315,
            omega_lambda: 0.685 - 0.000_092,
            omega_r: 0.000_092,
        }
    }

    /// Einstein-de Sitter universe (flat, matter only) at
    /// the given H0: age is exactly `2 / (3 H0)`.
    pub fn einstein_de_sitter21(h0_km_s_mpc: f64) -> Option<Self> {
        let cosmo = Self {
            h0_km_s_mpc,
            omega_m: 1.0,
            omega_lambda: 0.0,
            omega_r: 0.0,
        };
        cosmo.valid21().then_some(cosmo)
    }

    /// Whether the parameters are in the accepted ranges.
    pub fn valid21(&self) -> bool {
        positive21(self.h0_km_s_mpc, 1_000.0)
            && nonnegative21(self.omega_m, 2.0)
            && nonnegative21(self.omega_lambda, 2.0)
            && nonnegative21(self.omega_r, 0.1)
            && finite_in21(self.omega_k21(), -1.0, 1.0)
            && self.omega_m + self.omega_lambda + self.omega_r > 0.0
    }

    /// Curvature density parameter (positive = open).
    /// Forged density parameters (non-finite or outside
    /// their accepted ranges) read NaN, never a plausible
    /// curvature or an infinity (proof 24); a finite
    /// out-of-valid-range sum still reads its true value.
    pub fn omega_k21(&self) -> f64 {
        if nonnegative21(self.omega_m, 2.0)
            && nonnegative21(self.omega_lambda, 2.0)
            && nonnegative21(self.omega_r, 0.1)
        {
            1.0 - self.omega_m - self.omega_lambda - self.omega_r
        } else {
            f64::NAN
        }
    }
}

fn cosmo_ok21(cosmo: Cosmology21) -> Option<Cosmology21> {
    cosmo.valid21().then_some(cosmo)
}

/// Adaptive Simpson integral with an evaluation budget.
/// `None` when the budget or depth runs out before the
/// error estimate meets `eps`, or a sample is non-finite:
/// refusing beats a fabricated fixed-grid sum (proof
/// round 7: fixed grids fabricated particle horizons and
/// age-replacement lengths when the integrand's scale was
/// far from the interval's).
fn adaptive_simpson21<F: Fn(f64) -> f64>(f: &F, lo: f64, hi: f64, eps: f64) -> Option<f64> {
    if !(hi > lo) || !(eps > 0.0) {
        return None;
    }
    let (fa, fb) = (f(lo), f(hi));
    let mid = 0.5 * (lo + hi);
    let fm = f(mid);
    if !fa.is_finite() || !fb.is_finite() || !fm.is_finite() {
        return None;
    }
    let whole = (hi - lo) / 6.0 * (fa + 4.0 * fm + fb);
    let mut budget = 100_000usize;
    adaptive_simpson_rec21(f, lo, hi, eps, whole, fa, fm, fb, 80, &mut budget)
}

#[allow(clippy::too_many_arguments)]
fn adaptive_simpson_rec21<F: Fn(f64) -> f64>(
    f: &F,
    lo: f64,
    hi: f64,
    eps: f64,
    whole: f64,
    fa: f64,
    fm: f64,
    fb: f64,
    depth: usize,
    budget: &mut usize,
) -> Option<f64> {
    let mid = 0.5 * (lo + hi);
    let (lm, rm) = (0.5 * (lo + mid), 0.5 * (mid + hi));
    if *budget < 2 {
        return None;
    }
    *budget -= 2;
    let (flm, frm) = (f(lm), f(rm));
    if !flm.is_finite() || !frm.is_finite() {
        return None;
    }
    let left = (mid - lo) / 6.0 * (fa + 4.0 * flm + fm);
    let right = (hi - mid) / 6.0 * (fm + 4.0 * frm + fb);
    let delta = left + right - whole;
    // Relative criterion, eps not halved per level: the
    // integrand's support can be 15 orders of magnitude
    // narrower than the interval (age replacement at
    // replace_at=1e15, eta=1), and halving eps down that
    // path demands impossible local accuracy and exhausts
    // the budget on a smooth integrand.
    let tol = 15.0 * eps * (1.0 + (left + right).abs());
    if depth == 0 {
        return (delta.abs() <= tol).then_some(left + right + delta / 15.0);
    }
    if delta.abs() <= tol {
        return Some(left + right + delta / 15.0);
    }
    let l = adaptive_simpson_rec21(f, lo, mid, eps, left, fa, flm, fm, depth - 1, budget)?;
    let r = adaptive_simpson_rec21(f, mid, hi, eps, right, fm, frm, fb, depth - 1, budget)?;
    Some(l + r)
}

/// Hubble time `1 / H0` in gigayears. H0 = 67.4 gives
/// about 14.5 Gyr; H0 = 70 gives about 14.0 Gyr.
pub fn hubble_time_gyr21(h0_km_s_mpc: f64) -> Option<f64> {
    if !positive21(h0_km_s_mpc, 1_000.0) {
        return None;
    }
    // 1 Mpc in km / H0 = seconds; convert to Gyr.
    let mpc_km = PARSEC_M21 * 1.0e6 / 1_000.0;
    // A merely positive H0 can overflow to Some(inf)
    // (proof 18); refuse non-finite results.
    ok21(mpc_km / h0_km_s_mpc / JULIAN_YEAR_SECS21 / 1.0e9)
}

/// Hubble distance `c / H0` in megaparsecs.
pub fn hubble_distance_mpc21(h0_km_s_mpc: f64) -> Option<f64> {
    if !positive21(h0_km_s_mpc, 1_000.0) {
        return None;
    }
    ok21(SPEED_OF_LIGHT21 / 1_000.0 / h0_km_s_mpc)
}

/// Critical density today in kg/m^3, `3 H0^2 / (8 pi G)`.
/// H0 = 67.4 gives about 8.5e-27 kg/m^3 (roughly five
/// hydrogen atoms per cubic metre).
pub fn critical_density_kg_m3_21(h0_km_s_mpc: f64) -> Option<f64> {
    if !positive21(h0_km_s_mpc, 1_000.0) {
        return None;
    }
    const G: f64 = 6.674_30e-11;
    let h0_si = h0_km_s_mpc * 1_000.0 / (PARSEC_M21 * 1.0e6);
    // Underflow to a false exact zero is refused too:
    // critical density is never 0 for H0 > 0.
    ok21(3.0 * h0_si * h0_si / (8.0 * std::f64::consts::PI * G)).filter(|v| *v > 0.0)
}

/// Dimensionless expansion rate `E(z) = H(z) / H0`.
pub fn expansion_rate_e21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    if !nonnegative21(redshift, MAX_REDSHIFT21) {
        return None;
    }
    let zp1 = 1.0 + redshift;
    let inside = cosmo.omega_m * zp1.powi(3)
        + cosmo.omega_r * zp1.powi(4)
        + cosmo.omega_k21() * zp1.powi(2)
        + cosmo.omega_lambda;
    (inside > 0.0).then(|| inside.sqrt())
}

/// Hubble parameter at redshift `z`, km/s/Mpc.
pub fn hubble_at_redshift21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    Some(cosmo.h0_km_s_mpc * expansion_rate_e21(cosmo, redshift)?)
}

/// Matter density parameter at redshift `z`,
/// `Omega_m (1+z)^3 / E(z)^2`: near 1 in the early
/// universe, 0.315 today for Planck parameters.
pub fn omega_m_at_redshift21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let e = expansion_rate_e21(cosmo, redshift)?;
    Some(cosmo.omega_m * (1.0 + redshift).powi(3) / (e * e))
}

/// Scale factor `a = 1 / (1 + z)`.
pub fn scale_factor21(redshift: f64) -> Option<f64> {
    nonnegative21(redshift, MAX_REDSHIFT21).then_some(1.0 / (1.0 + redshift))
}

/// Redshift of a scale factor, `z = 1/a - 1`.
pub fn redshift_of_scale_factor21(scale_factor: f64) -> Option<f64> {
    if !positive21(scale_factor, 1.0e6) {
        return None;
    }
    // (1 - a)/a, not 1/a - 1 (cancels near a = 1).
    let z = (1.0 - scale_factor) / scale_factor;
    finite_in21(z, -0.999_999, MAX_REDSHIFT21).then_some(z)
}

/// `E(a)^2 * a^2` as a polynomial in scale factor:
/// `omega_r + omega_m a + omega_k a^2 + omega_lambda a^4`.
/// Its sign decides whether the expansion rate is real.
fn cosmo_inside21(cosmo: &Cosmology21, a: f64) -> f64 {
    cosmo.omega_r + cosmo.omega_m * a + cosmo.omega_k21() * a * a + cosmo.omega_lambda * a.powi(4)
}

/// Whether `cosmo_inside21` stays positive on `(lo, hi]`
/// (and at `lo` when `lo > 0`). Only `omega_k` can be
/// negative, so the derivative `omega_m + 2 omega_k a +
/// 4 omega_lambda a^3` changes monotonicity at most once;
/// checking endpoints and derivative roots is exact. The
/// old integrands zeroed the integrand where the inside
/// went negative and reported a finite distance/age for a
/// universe whose expansion rate is imaginary there
/// (proof round 7).
fn cosmo_inside_positive21(cosmo: &Cosmology21, lo: f64, hi: f64) -> bool {
    let ok = cosmo.omega_k21();
    let deriv = |a: f64| cosmo.omega_m + 2.0 * ok * a + 4.0 * cosmo.omega_lambda * a.powi(3);
    let mut points = vec![hi];
    if lo > 0.0 {
        points.push(lo);
    }
    // Split where the derivative's own derivative
    // (2 omega_k + 12 omega_lambda a^2) changes sign.
    let mut bounds = vec![lo, hi];
    if ok < 0.0 && cosmo.omega_lambda > 0.0 {
        let split = (-ok / (6.0 * cosmo.omega_lambda)).sqrt();
        if split > lo && split < hi {
            bounds = vec![lo, split, hi];
        }
    }
    for w in bounds.windows(2) {
        let (mut a, mut b) = (w[0], w[1]);
        let (da, db) = (deriv(a), deriv(b));
        if da == 0.0 && a > lo {
            points.push(a);
        }
        if da * db < 0.0 {
            for _ in 0..100 {
                let mid = 0.5 * (a + b);
                if deriv(a) * deriv(mid) <= 0.0 {
                    b = mid;
                } else {
                    a = mid;
                }
            }
            points.push(0.5 * (a + b));
        }
    }
    points.iter().all(|&a| cosmo_inside21(cosmo, a) > 0.0)
}

/// `1 / sqrt(omega_m e^s + omega_r e^2s + omega_k +
/// omega_lambda e^-2s)`: the comoving-distance integrand
/// under `a = e^-s`. Log-factored so neither `e^2s` nor a
/// subnormal density over/underflows at large `s` (the
/// transition where a tiny component takes over can sit
/// at s ~ 350-750).
fn cosmo_g21(cosmo: &Cosmology21, s: f64) -> f64 {
    let mut logs: Vec<f64> = Vec::new();
    if cosmo.omega_m > 0.0 {
        logs.push(cosmo.omega_m.ln() + s);
    }
    if cosmo.omega_r > 0.0 {
        logs.push(cosmo.omega_r.ln() + 2.0 * s);
    }
    if cosmo.omega_lambda > 0.0 {
        logs.push(cosmo.omega_lambda.ln() - 2.0 * s);
    }
    let ok = cosmo.omega_k21();
    let m = logs.iter().copied().fold(
        if ok != 0.0 {
            ok.abs().ln()
        } else {
            f64::NEG_INFINITY
        },
        f64::max,
    );
    if !m.is_finite() {
        return f64::NAN;
    }
    let scaled: f64 = logs.iter().map(|&l| (l - m).exp()).sum::<f64>() + ok * (-m).exp();
    if scaled <= 0.0 {
        return f64::NAN;
    }
    (-0.5 * m).exp() / scaled.sqrt()
}

/// Tail bound for `integral_S^inf cosmo_g21 ds` once
/// `omega_m e^S + omega_r e^2S >= 2 |omega_k|`, else
/// infinity. Log-domain throughout.
fn cosmo_g_tail21(cosmo: &Cosmology21, s: f64) -> f64 {
    let ok = cosmo.omega_k21().abs();
    let dominates = ok == 0.0
        || (cosmo.omega_m > 0.0 && cosmo.omega_m.ln() + s >= (2.0 * ok).ln())
        || (cosmo.omega_r > 0.0 && cosmo.omega_r.ln() + 2.0 * s >= (2.0 * ok).ln());
    if !dominates {
        return f64::INFINITY;
    }
    // g(s') <= sqrt(2) / sqrt(omega_m e^s' + omega_r e^2s')
    // for s' >= s; bound by either term alone.
    let mut bound = f64::INFINITY;
    if cosmo.omega_m > 0.0 {
        bound =
            bound.min((1.5 * std::f64::consts::LN_2 - s / 2.0 - 0.5 * cosmo.omega_m.ln()).exp());
    }
    if cosmo.omega_r > 0.0 {
        bound = bound.min((0.5 * std::f64::consts::LN_2 - s - 0.5 * cosmo.omega_r.ln()).exp());
    }
    bound
}

/// Integral of `weight(s) * cosmo_g21(s)` from `start` to
/// infinity by doubling segments, stopping on the tail
/// bound. `weight` is 1 (particle horizon) or `e^-s`
/// (age), selected by `decay`.
fn cosmo_integral_to_inf21(cosmo: &Cosmology21, start: f64, decay: bool) -> Option<f64> {
    let integrand = |s: f64| {
        let g = cosmo_g21(cosmo, s);
        if decay {
            (-s).exp() * g
        } else {
            g
        }
    };
    let mut total = 0.0;
    let (mut lo, mut width) = (start, 1.0f64);
    loop {
        let hi = lo + width;
        total += adaptive_simpson21(&integrand, lo, hi, 1.0e-11)?;
        let mut tail = cosmo_g_tail21(cosmo, hi);
        if decay {
            tail *= (-hi).exp();
        }
        if tail < 1.0e-12 * (1.0 + total.abs()) {
            return total.is_finite().then_some(total);
        }
        if hi > 4_096.0 {
            return None;
        }
        lo = hi;
        width *= 2.0;
    }
}

/// Whether the event-horizon inside polynomial
/// `omega_lambda + omega_k u^2 + omega_m u^3 +
/// omega_r u^4` stays positive on `[0, 1]`. Its
/// derivative is `u (2 omega_k + 3 omega_m u +
/// 4 omega_r u^2)`, so critical points are `u = 0` and
/// the quadratic's roots.
fn event_inside_positive21(cosmo: &Cosmology21) -> bool {
    let ok = cosmo.omega_k21();
    let h = |u: f64| {
        cosmo.omega_lambda + ok * u * u + cosmo.omega_m * u.powi(3) + cosmo.omega_r * u.powi(4)
    };
    let mut points = vec![0.0, 1.0];
    let (a, b, c) = (4.0 * cosmo.omega_r, 3.0 * cosmo.omega_m, 2.0 * ok);
    if a > 0.0 {
        let disc = b * b - 4.0 * a * c;
        if disc >= 0.0 {
            for root in [
                (-b - disc.sqrt()) / (2.0 * a),
                (-b + disc.sqrt()) / (2.0 * a),
            ] {
                if root > 0.0 && root < 1.0 {
                    points.push(root);
                }
            }
        }
    } else if b > 0.0 {
        let root = -c / b;
        if root > 0.0 && root < 1.0 {
            points.push(root);
        }
    }
    points.iter().all(|&u| h(u) > 0.0)
}

/// Event-horizon integrand in `s` (see
/// `event_horizon_mpc21`), log-factored like `cosmo_g21`.
fn event_g21(cosmo: &Cosmology21, s: f64) -> f64 {
    let mut logs: Vec<f64> = vec![cosmo.omega_lambda.ln() + 2.0 * s];
    if cosmo.omega_m > 0.0 {
        logs.push(cosmo.omega_m.ln() - s);
    }
    if cosmo.omega_r > 0.0 {
        logs.push(cosmo.omega_r.ln() - 2.0 * s);
    }
    let ok = cosmo.omega_k21();
    let m = logs.iter().copied().fold(
        if ok != 0.0 {
            ok.abs().ln()
        } else {
            f64::NEG_INFINITY
        },
        f64::max,
    );
    if !m.is_finite() {
        return f64::NAN;
    }
    let scaled: f64 = logs.iter().map(|&l| (l - m).exp()).sum::<f64>() + ok * (-m).exp();
    if scaled <= 0.0 {
        return f64::NAN;
    }
    (-0.5 * m).exp() / scaled.sqrt()
}

/// Hubble time in Gyr times H0 (the constant factor), and
/// Hubble distance in Mpc times H0.
fn hubble_time_const21() -> f64 {
    PARSEC_M21 * 1.0e6 / 1_000.0 / JULIAN_YEAR_SECS21 / 1.0e9
}

/// `dimensionless * hubble_time` as a scaled quotient:
/// at tiny H0 the hubble time itself overflows (refusing
/// finite products with a tiny dimensionless factor) and
/// at large finite hubble times the plain product read
/// Some(inf) (proof 25).
fn hubble_time_product21(dimensionless: f64, h0_km_s_mpc: f64) -> Option<f64> {
    ok21(scaled_prod_div21(
        &[dimensionless, hubble_time_const21()],
        &[h0_km_s_mpc],
    ))
}

fn hubble_distance_product21(dimensionless: f64, h0_km_s_mpc: f64) -> Option<f64> {
    ok21(scaled_prod_div21(
        &[dimensionless, SPEED_OF_LIGHT21 / 1_000.0],
        &[h0_km_s_mpc],
    ))
}

/// Age of the universe at redshift `z` in gigayears, by
/// integrating `da / (a H(a))` from 0 to `a = 1/(1+z)`.
/// Planck parameters give about 13.8 Gyr today and about
/// 5.9 Gyr at z = 1.
pub fn age_at_redshift_gyr21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    // Without matter or radiation the age integral
    // diverges at a=0 (de Sitter-like): a finite Simpson
    // sum would be a fabricated age.
    if cosmo.omega_m == 0.0 && cosmo.omega_r == 0.0 {
        return None;
    }
    if !nonnegative21(redshift, MAX_REDSHIFT21) {
        return None;
    }
    let a = 1.0 / (1.0 + redshift);
    if !cosmo_inside_positive21(&cosmo, 0.0, a) {
        return None;
    }
    // a = e^-s: age integral is integral_{ln(1+z)}^inf
    // e^-s g(s) ds (see cosmo_g21).
    // ln_1p: (1 + z) rounds to 1 for z below ~1e-16.
    let dimensionless = cosmo_integral_to_inf21(&cosmo, redshift.ln_1p(), true)?;
    hubble_time_product21(dimensionless, cosmo.h0_km_s_mpc)
}

/// Age of the universe today in gigayears.
pub fn age_of_universe_gyr21(cosmo: Cosmology21) -> Option<f64> {
    age_at_redshift_gyr21(cosmo, 0.0)
}

/// Lookback time to redshift `z` in gigayears: how long
/// the light has been travelling. About 7.9 Gyr at z = 1
/// for Planck parameters.
pub fn lookback_time_gyr21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    if !nonnegative21(redshift, MAX_REDSHIFT21) {
        return None;
    }
    let a = 1.0 / (1.0 + redshift);
    if redshift == 0.0 {
        return Some(0.0);
    }
    if !cosmo_inside_positive21(&cosmo, a, 1.0) {
        return None;
    }
    let integrand = |s: f64| (-s).exp() * cosmo_g21(&cosmo, s);
    // ln_1p: (1 + z) rounds to 1 for z below ~1e-16 and
    // the integral collapsed to a zero-width interval.
    let dimensionless = adaptive_simpson21(&integrand, 0.0, redshift.ln_1p(), 1.0e-11)?;
    hubble_time_product21(dimensionless, cosmo.h0_km_s_mpc)
}

/// Line-of-sight comoving distance in megaparsecs, by
/// integrating over scale factor (smooth integrand, so the
/// fixed Simpson grid stays accurate to high z). About
/// 3.4 Gpc at z = 1 for Planck parameters.
pub fn comoving_distance_mpc21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    let dimensionless = comoving_dimensionless21(&cosmo, redshift)?;
    hubble_distance_product21(dimensionless, cosmo.h0_km_s_mpc)
}

/// Dimensionless line-of-sight comoving distance
/// `D_C / D_H`, kept separate so transverse distance can
/// be formed even when `D_C` itself overflows (closed
/// models past the antipode, proof 25).
fn comoving_dimensionless21(cosmo: &Cosmology21, redshift: f64) -> Option<f64> {
    if !nonnegative21(redshift, MAX_REDSHIFT21) {
        return None;
    }
    let a = 1.0 / (1.0 + redshift);
    if redshift == 0.0 {
        return Some(0.0);
    }
    if !cosmo_inside_positive21(cosmo, a, 1.0) {
        return None;
    }
    // a = e^-s turns the endpoint singularity at a -> 0
    // (tiny omega_r) into a smooth plateau in s; the old
    // fixed grid in a fabricated the distance from the
    // endpoint sample alone (proof round 7).
    let integrand = |s: f64| cosmo_g21(cosmo, s);
    adaptive_simpson21(&integrand, 0.0, redshift.ln_1p(), 1.0e-11)
}

/// Transverse comoving distance in megaparsecs, applying
/// the curvature `sinh`/`sin` correction to the
/// line-of-sight distance.
pub fn transverse_comoving_distance_mpc21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    let ok = cosmo.omega_k21();
    if ok.abs() < 1.0e-9 {
        return comoving_distance_mpc21(cosmo, redshift);
    }
    // Formed from the dimensionless distance directly:
    // dh/root overflowed for tiny curvature although
    // sinh(arg)/root is tame, and a closed model's D_M
    // can be finite when D_C itself overflows (proof 25).
    let dimensionless = comoving_dimensionless21(&cosmo, redshift)?;
    let root = ok.abs().sqrt();
    let arg = root * dimensionless;
    let curved = if ok > 0.0 { arg.sinh() } else { arg.sin() };
    ok21(scaled_prod_div21(
        &[SPEED_OF_LIGHT21 / 1_000.0, curved],
        &[cosmo.h0_km_s_mpc, root],
    ))
}

/// Luminosity distance in megaparsecs, `(1+z) D_M`.
pub fn luminosity_distance_mpc21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    // (1+z) * D_M overflowed into Some(inf) (proof 25).
    ok21((1.0 + redshift) * transverse_comoving_distance_mpc21(cosmo, redshift)?)
}

/// Angular-diameter distance in megaparsecs, `D_M / (1+z)`.
/// It peaks near z = 1.6: more distant objects look bigger
/// again.
pub fn angular_diameter_distance_mpc21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    Some(transverse_comoving_distance_mpc21(cosmo, redshift)? / (1.0 + redshift))
}

/// Distance modulus at redshift `z` (no K-correction).
pub fn cosmology_distance_modulus21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let mpc = luminosity_distance_mpc21(cosmo, redshift)?;
    if mpc <= 0.0 {
        return None;
    }
    // 5*log10(mpc*1e5) split: mpc*1e6 overflowed inside
    // the log for huge finite distances (proof 25).
    ok21(5.0 * (mpc.log10() + 5.0))
}

/// Angular scale at redshift `z`, kiloparsecs per arcsecond.
pub fn angular_scale_kpc_per_arcsec21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let da_mpc = angular_diameter_distance_mpc21(cosmo, redshift)?;
    // Scaled: da*1000 overflowed although the angular
    // scale is representable (proof 25).
    ok21(scaled_prod_div21(&[da_mpc, std::f64::consts::PI], &[648.0]))
}

/// Comoving particle-horizon distance in megaparsecs: the
/// comoving distance to `z = infinity` (about 14 Gpc for
/// Planck parameters, against a 13.8 Gyr age).
pub fn particle_horizon_mpc21(cosmo: Cosmology21) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    if cosmo.omega_m == 0.0 && cosmo.omega_r == 0.0 {
        return None;
    }
    if !cosmo_inside_positive21(&cosmo, 0.0, 1.0) {
        return None;
    }
    let dimensionless = cosmo_integral_to_inf21(&cosmo, 0.0, false)?;
    hubble_distance_product21(dimensionless, cosmo.h0_km_s_mpc)
}

/// Comoving event-horizon distance in megaparsecs: how far
/// light emitted today will ever reach. `None` without a
/// cosmological constant to make the integral converge in
/// the form used here.
pub fn event_horizon_mpc21(cosmo: Cosmology21) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    if cosmo.omega_lambda <= 0.0 {
        return None;
    }
    // u = 1/a over the future integral, then u = e^-s:
    // integrand 1/sqrt(omega_m e^-s + omega_r e^-2s +
    // omega_k + omega_lambda e^2s). Refuse when the
    // inside polynomial dips to zero on [0, 1] instead of
    // zeroing that region (proof round 7).
    if !event_inside_positive21(&cosmo) {
        return None;
    }
    let integrand = |s: f64| event_g21(&cosmo, s);
    let mut dimensionless = 0.0;
    let (mut lo, mut width) = (0.0f64, 1.0f64);
    loop {
        let hi = lo + width;
        dimensionless += adaptive_simpson21(&integrand, lo, hi, 1.0e-11)?;
        // Tail: once omega_lambda e^2s >= 2|omega_k| the
        // integrand is at most sqrt(2) e^-s/sqrt(omega_lambda).
        let ok = cosmo.omega_k21().abs();
        let dominates = ok == 0.0 || cosmo.omega_lambda.ln() + 2.0 * hi >= (2.0 * ok).ln();
        if dominates {
            let tail = (0.5 * std::f64::consts::LN_2 - hi - 0.5 * cosmo.omega_lambda.ln()).exp();
            if tail < 1.0e-12 * (1.0 + dimensionless.abs()) {
                break;
            }
        }
        if hi > 4_096.0 {
            return None;
        }
        lo = hi;
        width *= 2.0;
    }
    hubble_distance_product21(dimensionless, cosmo.h0_km_s_mpc)
}

/// Deceleration parameter today,
/// `q0 = Omega_m/2 + Omega_r - Omega_lambda` (about -0.53
/// for Planck parameters: the expansion accelerates).
pub fn deceleration_parameter21(cosmo: Cosmology21) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    Some(0.5 * cosmo.omega_m + cosmo.omega_r - cosmo.omega_lambda)
}

/// Redshift at which acceleration began,
/// `(2 Omega_lambda / Omega_m)^(1/3) - 1` (about 0.63 for
/// Planck parameters). `None` without both components.
pub fn acceleration_transition_redshift21(cosmo: Cosmology21) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    if cosmo.omega_m <= 0.0 || cosmo.omega_lambda <= 0.0 {
        return None;
    }
    // expm1(ln1p((2L - m)/m)/3): powf(..) - 1 cancels
    // when the transition redshift is near 0.
    let ratio_minus_one = (2.0 * cosmo.omega_lambda - cosmo.omega_m) / cosmo.omega_m;
    let log_ratio = if ratio_minus_one.is_finite() {
        ratio_minus_one.ln_1p()
    } else {
        (2.0 * cosmo.omega_lambda).ln() - cosmo.omega_m.ln()
    };
    let z = (log_ratio / 3.0).exp_m1();
    z.is_finite().then_some(z)
}

/// Matter-radiation equality redshift, `Omega_m/Omega_r - 1`
/// (about 3,400 for Planck parameters).
pub fn matter_radiation_equality_redshift21(cosmo: Cosmology21) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    if cosmo.omega_r <= 0.0 {
        return None;
    }
    let z = (cosmo.omega_m - cosmo.omega_r) / cosmo.omega_r;
    z.is_finite().then_some(z)
}

/// CMB temperature at redshift `z`, `T0 (1+z)` kelvin.
pub fn cmb_temperature_k21(redshift: f64, t0_k: f64) -> Option<f64> {
    if !nonnegative21(redshift, MAX_REDSHIFT21) || !positive21(t0_k, 100.0) {
        return None;
    }
    Some(t0_k * (1.0 + redshift))
}

/// Redshift at which the CMB had temperature `temp_k`,
/// given today's `t0_k` (2.725 K by default in most texts;
/// recombination near 3,000 K gives z about 1,100).
pub fn redshift_of_cmb_temperature21(temp_k: f64, t0_k: f64) -> Option<f64> {
    if !positive21(temp_k, 1.0e12) || !positive21(t0_k, 100.0) || temp_k < t0_k {
        return None;
    }
    let z = (temp_k - t0_k) / t0_k;
    z.is_finite().then_some(z)
}

/// Spectroscopic redshift drift in cm/s per decade:
/// `c / (1+z) * dz/dt` with `dz/dt = (1+z) H0 - H(z)`, the
/// Sandage-Loeb signal (a few cm/s per decade at z ~ 2-4,
/// negative at high z).
pub fn redshift_drift_cm_s_per_decade21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let cosmo = cosmo_ok21(cosmo)?;
    let e = expansion_rate_e21(cosmo, redshift)?;
    // dz/dt = ((1+z) - E) * H0 / hubble_time_const per Gyr,
    // formed as a scaled product: at tiny H0 the hubble
    // time overflows although the drift tends to 0
    // (proof 25). Then c/(1+z) * dz/dt over 10 years.
    let cm_per_s = scaled_prod_div21(
        &[
            SPEED_OF_LIGHT21 * 100.0 * 10.0 / 1.0e9,
            (1.0 + redshift) - e,
            cosmo.h0_km_s_mpc,
        ],
        &[1.0 + redshift, hubble_time_const21()],
    );
    cm_per_s.is_finite().then_some(cm_per_s)
}

/// Fraction of the universe's present age that had elapsed
/// at redshift `z`.
pub fn age_fraction_at_redshift21(cosmo: Cosmology21, redshift: f64) -> Option<f64> {
    let then = age_at_redshift_gyr21(cosmo, redshift)?;
    let now = age_of_universe_gyr21(cosmo)?;
    (now > 0.0).then(|| ok21(then / now)).flatten()
}

// ---------- queueing waiting times ----------

/// Steady-state means for a queue. Times are in whatever
/// unit the caller's rates use (per second in, seconds out).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QueueMetrics21 {
    /// Utilisation `rho` (per server where relevant).
    pub utilisation: f64,
    /// Mean number in system, `L`.
    pub mean_in_system: f64,
    /// Mean number waiting, `Lq`.
    pub mean_in_queue: f64,
    /// Mean time in system, `W`.
    pub mean_system_time: f64,
    /// Mean waiting time before service, `Wq`.
    pub mean_wait_time: f64,
    /// Probability an arrival has to wait.
    pub prob_wait: f64,
}

/// Queue metrics with every field finite; a subnormal
/// service-arrival gap made w overflow to inf inside a
/// Some struct (proof 23).
fn queue_metrics21(metrics: QueueMetrics21) -> Option<QueueMetrics21> {
    [
        metrics.utilisation,
        metrics.mean_in_system,
        metrics.mean_in_queue,
        metrics.mean_system_time,
        metrics.mean_wait_time,
        metrics.prob_wait,
    ]
    .iter()
    .all(|v| v.is_finite())
    .then_some(metrics)
}

fn rates_ok21(arrival: f64, service: f64) -> bool {
    positive21(arrival, 1.0e12) && positive21(service, 1.0e12)
}

/// M/M/1 steady state: Poisson arrivals at `arrival`,
/// exponential service at `service`, one server. `None`
/// when unstable (`arrival >= service`). Lambda 8, mu 10
/// gives W = 0.5, Wq = 0.4, L = 4.
pub fn mm1_metrics21(arrival: f64, service: f64) -> Option<QueueMetrics21> {
    if !rates_ok21(arrival, service) || arrival >= service {
        return None;
    }
    let rho = arrival / service;
    let w = 1.0 / (service - arrival);
    // rho / (service - arrival): w - 1/service cancels at
    // tiny rho, and arrival / (service * (service-arrival))
    // underflows its denominator at subnormal rates.
    let wq = rho / (service - arrival);
    queue_metrics21(QueueMetrics21 {
        utilisation: rho,
        mean_in_system: arrival * w,
        mean_in_queue: arrival * wq,
        mean_system_time: w,
        mean_wait_time: wq,
        prob_wait: rho,
    })
}

/// Probability an M/M/1 arrival waits longer than `t`:
/// `rho * exp(-(mu - lambda) t)`.
pub fn mm1_prob_wait_over21(arrival: f64, service: f64, t: f64) -> Option<f64> {
    let metrics = mm1_metrics21(arrival, service)?;
    if !nonnegative21(t, 1.0e12) {
        return None;
    }
    Some(metrics.utilisation * (-(service - arrival) * t).exp())
}

/// M/M/1 waiting-time quantile: the `t` with
/// `P(Wq > t) = 1 - p`, for `p` in `[0, 1)`. Below the
/// idle probability the quantile is 0.
pub fn mm1_wait_quantile21(arrival: f64, service: f64, p: f64) -> Option<f64> {
    let metrics = mm1_metrics21(arrival, service)?;
    if !finite_in21(p, 0.0, 1.0 - 1.0e-12) {
        return None;
    }
    if p <= 1.0 - metrics.utilisation {
        return Some(0.0);
    }
    // ln1p form: the log argument is 1 - epsilon just
    // above the idle probability.
    Some(-(-(p - (1.0 - metrics.utilisation)) / metrics.utilisation).ln_1p() / (service - arrival))
}

/// Offered load in erlangs, `arrival / service`.
pub fn offered_load_erlangs21(arrival: f64, service: f64) -> Option<f64> {
    if !rates_ok21(arrival, service) {
        return None;
    }
    ok21(arrival / service)
}

/// Erlang B blocking probability for `servers` trunks at
/// `offered_erlangs` load, by the stable recursion
/// `B(0) = 1`, `B(c) = A B(c-1) / (c + A B(c-1))`.
/// B(1, 1) = 0.5; B(2, 1) = 0.2.
pub fn erlang_b21(servers: u32, offered_erlangs: f64) -> Option<f64> {
    if servers > MAX_SERVERS21 || !nonnegative21(offered_erlangs, 1.0e7) {
        return None;
    }
    let mut blocking = 1.0;
    for c in 1..=servers {
        blocking = offered_erlangs * blocking / (c as f64 + offered_erlangs * blocking);
    }
    Some(blocking)
}

/// Erlang C probability that an arrival waits, for
/// `servers` servers at `offered_erlangs` load (must be
/// stable: load below server count). Computed from Erlang
/// B: `C = c B / (c - A (1 - B))`. At c = 1 this is rho.
pub fn erlang_c21(servers: u32, offered_erlangs: f64) -> Option<f64> {
    if servers == 0 || servers > MAX_SERVERS21 {
        return None;
    }
    if !nonnegative21(offered_erlangs, 1.0e7) || offered_erlangs >= servers as f64 {
        return None;
    }
    let b = erlang_b21(servers, offered_erlangs)?;
    let c = servers as f64;
    Some(c * b / (c - offered_erlangs * (1.0 - b)))
}

/// M/M/c steady state: `servers` parallel servers, each at
/// rate `service`. `None` when unstable.
pub fn mmc_metrics21(arrival: f64, service: f64, servers: u32) -> Option<QueueMetrics21> {
    if !rates_ok21(arrival, service) || servers == 0 || servers > MAX_SERVERS21 {
        return None;
    }
    let offered = arrival / service;
    let prob_wait = erlang_c21(servers, offered)?;
    let wq = prob_wait / (servers as f64 * service - arrival);
    let w = wq + 1.0 / service;
    queue_metrics21(QueueMetrics21 {
        utilisation: offered / servers as f64,
        mean_in_system: arrival * w,
        mean_in_queue: arrival * wq,
        mean_system_time: w,
        mean_wait_time: wq,
        prob_wait,
    })
}

/// M/M/c service level: probability the wait is at most
/// `t`, `1 - C * exp(-(c mu - lambda) t)`.
pub fn mmc_service_level21(arrival: f64, service: f64, servers: u32, t: f64) -> Option<f64> {
    if !nonnegative21(t, 1.0e12) {
        return None;
    }
    let metrics = mmc_metrics21(arrival, service, servers)?;
    let drain = servers as f64 * service - arrival;
    Some(1.0 - metrics.prob_wait * (-drain * t).exp())
}

/// M/M/c waiting-time quantile for `p` in `[0, 1)`.
pub fn mmc_wait_quantile21(arrival: f64, service: f64, servers: u32, p: f64) -> Option<f64> {
    if !finite_in21(p, 0.0, 1.0 - 1.0e-12) {
        return None;
    }
    let metrics = mmc_metrics21(arrival, service, servers)?;
    if p <= 1.0 - metrics.prob_wait {
        return Some(0.0);
    }
    let drain = servers as f64 * service - arrival;
    Some(-(-(p - (1.0 - metrics.prob_wait)) / metrics.prob_wait).ln_1p() / drain)
}

/// Smallest server count whose M/M/c service level at wait
/// `t` reaches `target` (in `(0, 1)`), searching upward
/// from the stability floor. Bounded by [`MAX_SERVERS21`].
pub fn servers_for_service_level21(arrival: f64, service: f64, t: f64, target: f64) -> Option<u32> {
    if !rates_ok21(arrival, service)
        || !nonnegative21(t, 1.0e12)
        || !finite_in21(target, f64::MIN_POSITIVE, 1.0 - 1.0e-12)
    {
        return None;
    }
    let offered = arrival / service;
    if !offered.is_finite() || offered >= MAX_SERVERS21 as f64 {
        return None;
    }
    let floor = offered.floor() as u64 + 1;
    if floor > MAX_SERVERS21 as u64 {
        return None;
    }
    // Service level is monotonic in server count, and each
    // evaluation is O(servers) via the Erlang recursion:
    // a linear scan is quadratic amplification. Binary
    // search for the smallest count reaching the target.
    if mmc_service_level21(arrival, service, MAX_SERVERS21, t)? < target {
        return None;
    }
    let (mut lo, mut hi) = (floor as u32, MAX_SERVERS21);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if mmc_service_level21(arrival, service, mid, t)? >= target {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(lo)
}

/// Smallest trunk count whose Erlang B blocking at
/// `offered_erlangs` is at most `target_blocking`, by
/// walking the recursion once. Bounded by [`MAX_SERVERS21`].
pub fn trunks_for_blocking21(offered_erlangs: f64, target_blocking: f64) -> Option<u32> {
    if !nonnegative21(offered_erlangs, 1.0e7)
        || !finite_in21(target_blocking, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    if target_blocking >= 1.0 {
        return Some(0);
    }
    let mut blocking = 1.0;
    for c in 1..=MAX_SERVERS21 {
        blocking = offered_erlangs * blocking / (c as f64 + offered_erlangs * blocking);
        if blocking <= target_blocking {
            return Some(c);
        }
    }
    None
}

/// Square-root staffing rule: `R + beta sqrt(R)` servers
/// for offered load `R` erlangs, rounded up. `beta = 1`
/// is a common service-level starting point.
pub fn sqrt_staffing21(offered_erlangs: f64, beta: f64) -> Option<u32> {
    if !nonnegative21(offered_erlangs, 1.0e7) || !finite_in21(beta, -10.0, 100.0) {
        return None;
    }
    let servers = offered_erlangs + beta * offered_erlangs.sqrt();
    // A negative beta that lands staffing at or below the
    // offered load is unstable and refused. Beta = 0
    // (staffing exactly at the load) is the documented
    // boundary case and still returns the load.
    if (beta < 0.0 && servers.ceil() <= offered_erlangs)
        || servers < 0.0
        || servers > MAX_SERVERS21 as f64
    {
        return None;
    }
    Some(servers.ceil() as u32)
}

/// M/G/1 mean wait by Pollaczek-Khinchine:
/// `Wq = lambda E[S^2] / (2 (1 - rho))`, from the service
/// mean and variance. Deterministic service halves the
/// M/M/1 wait at the same load.
pub fn mg1_mean_wait21(arrival: f64, service_mean: f64, service_variance: f64) -> Option<f64> {
    if !positive21(arrival, 1.0e12)
        || !positive21(service_mean, 1.0e12)
        || !nonnegative21(service_variance, 1.0e24)
    {
        return None;
    }
    let rho = arrival * service_mean;
    if rho >= 1.0 {
        return None;
    }
    let second_moment = service_variance + service_mean * service_mean;
    Some(arrival * second_moment / (2.0 * (1.0 - rho)))
}

/// M/D/1 mean wait (deterministic service): half the M/M/1
/// wait at the same rates.
pub fn md1_mean_wait21(arrival: f64, service: f64) -> Option<f64> {
    if !rates_ok21(arrival, service) {
        return None;
    }
    mg1_mean_wait21(arrival, 1.0 / service, 0.0)
}

/// Kingman G/G/1 approximation:
/// `Wq ~= (rho/(1-rho)) * ((ca^2 + cs^2)/2) * E[S]`, from
/// the squared coefficients of variation of inter-arrival
/// (`ca2`) and service (`cs2`) times.
pub fn kingman_mean_wait21(arrival: f64, service_mean: f64, ca2: f64, cs2: f64) -> Option<f64> {
    if !positive21(arrival, 1.0e12)
        || !positive21(service_mean, 1.0e12)
        || !nonnegative21(ca2, 1.0e6)
        || !nonnegative21(cs2, 1.0e6)
    {
        return None;
    }
    let rho = arrival * service_mean;
    if rho >= 1.0 {
        return None;
    }
    Some(rho / (1.0 - rho) * (ca2 + cs2) / 2.0 * service_mean)
}

/// Allen-Cunneen G/G/c approximation: the M/M/c wait scaled
/// by `(ca^2 + cs^2) / 2`.
pub fn allen_cunneen_mean_wait21(
    arrival: f64,
    service: f64,
    servers: u32,
    ca2: f64,
    cs2: f64,
) -> Option<f64> {
    if !nonnegative21(ca2, 1.0e6) || !nonnegative21(cs2, 1.0e6) {
        return None;
    }
    let metrics = mmc_metrics21(arrival, service, servers)?;
    ok21(metrics.mean_wait_time * (ca2 + cs2) / 2.0)
}

/// Little's law: mean number `L = lambda W`.
pub fn littles_law_number21(arrival: f64, mean_time: f64) -> Option<f64> {
    if !nonnegative21(arrival, 1.0e12) || !nonnegative21(mean_time, 1.0e12) {
        return None;
    }
    Some(arrival * mean_time)
}

/// Little's law solved for mean time, `W = L / lambda`.
pub fn littles_law_time21(mean_number: f64, arrival: f64) -> Option<f64> {
    if !nonnegative21(mean_number, 1.0e12) || !positive21(arrival, 1.0e12) {
        return None;
    }
    ok21(mean_number / arrival)
}

/// Finite-capacity M/M/1/K results (capacity includes the
/// job in service).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FiniteQueue21 {
    /// Probability an arrival finds the system full and is
    /// turned away.
    pub blocking_prob: f64,
    /// Effective (admitted) arrival rate.
    pub effective_arrival: f64,
    /// Mean number in system.
    pub mean_in_system: f64,
    /// Mean time in system for admitted jobs.
    pub mean_system_time: f64,
}

/// M/M/1/K steady state. Unlike M/M/1 this exists at and
/// above `rho = 1`; at `rho = 1` every state 0..=K is
/// equally likely.
pub fn mm1k_metrics21(arrival: f64, service: f64, capacity: u32) -> Option<FiniteQueue21> {
    if !rates_ok21(arrival, service) || capacity == 0 || capacity > MAX_SERVERS21 {
        return None;
    }
    let rho = arrival / service;
    let k = capacity as f64;
    let (p0, blocking, mean) = if (rho - 1.0).abs() < 0.01 {
        // Near rho = 1 the closed form cancels two huge
        // terms (mean reported as capacity at rho = 1+2e-12).
        // Direct state weights are bounded here: capacity
        // is capped and rho^capacity stays finite.
        let mut weight = 1.0;
        let mut sum = 0.0;
        let mut weighted = 0.0;
        for i in 0..=capacity {
            sum += weight;
            weighted += i as f64 * weight;
            weight *= rho;
        }
        let p0 = 1.0 / sum;
        (p0, p0 * rho.powf(k), weighted / sum)
    } else if rho > 1.0 {
        // Factor rho^K out of the state weights: with
        // q = 1/rho the normalised weights are q^(K-i),
        // all at most 1. The direct rho^(K+1) overflows
        // for large K although the steady state is tame.
        let q = 1.0 / rho;
        let mut weight = 1.0;
        let mut sum = 0.0;
        let mut weighted = 0.0;
        for j in 0..=capacity {
            sum += weight;
            weighted += j as f64 * weight;
            weight *= q;
        }
        // Blocking is the top state's share, 1/sum; the
        // mean is K minus the mean distance below K.
        (q.powf(k) / sum, 1.0 / sum, k - weighted / sum)
    } else {
        let rho_k1 = rho.powf(k + 1.0);
        let p0 = (1.0 - rho) / (1.0 - rho_k1);
        let mean = rho / (1.0 - rho) - (k + 1.0) * rho_k1 / (1.0 - rho_k1);
        (p0, p0 * rho.powf(k), mean)
    };
    if !blocking.is_finite() || !mean.is_finite() {
        return None;
    }
    // Flow balance either way; pick the form whose
    // subtraction does not cancel (blocking near 1 when
    // overloaded, p0 near 1 when lightly loaded).
    let effective = if rho >= 1.0 {
        service * (1.0 - p0)
    } else {
        arrival * (1.0 - blocking)
    };
    Some(FiniteQueue21 {
        blocking_prob: blocking,
        effective_arrival: effective,
        mean_in_system: mean,
        mean_system_time: if effective > 0.0 {
            mean / effective
        } else {
            0.0
        },
    })
}

/// One non-preemptive priority class for
/// [`priority_mean_waits21`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PriorityClass21 {
    /// Arrival rate of this class.
    pub arrival: f64,
    /// Mean service time of this class.
    pub service_mean: f64,
    /// Second moment of service time, `E[S^2]`.
    pub service_second_moment: f64,
}

/// Cobham's formula for mean waits in an M/G/1 queue with
/// non-preemptive priorities, classes ordered highest
/// priority first: `Wq_k = W0 / ((1 - sigma_{k-1})
/// (1 - sigma_k))` with `W0 = (1/2) sum lambda_i E[S_i^2]`
/// and `sigma_k` the cumulative load through class k.
/// `None` when total load reaches 1.
pub fn priority_mean_waits21(classes: &[PriorityClass21]) -> Option<Vec<f64>> {
    if classes.is_empty() || classes.len() > MAX_ITEMS21 {
        return None;
    }
    let mut w0 = 0.0;
    let mut loads = Vec::with_capacity(classes.len());
    for class in classes {
        if !positive21(class.arrival, 1.0e12)
            || !positive21(class.service_mean, 1.0e12)
            || !nonnegative21(class.service_second_moment, 1.0e24)
            // E[S^2] >= E[S]^2, with equality only for
            // deterministic service; below that is a
            // negative variance (forged class).
            || class.service_second_moment
                < class.service_mean * class.service_mean * (1.0 - 1.0e-12)
        {
            return None;
        }
        w0 += 0.5 * class.arrival * class.service_second_moment;
        loads.push(class.arrival * class.service_mean);
    }
    if loads.iter().sum::<f64>() >= 1.0 {
        return None;
    }
    let mut waits = Vec::with_capacity(classes.len());
    let mut sigma_prev = 0.0;
    let mut sigma = 0.0;
    for load in loads {
        sigma += load;
        waits.push(w0 / ((1.0 - sigma_prev) * (1.0 - sigma)));
        sigma_prev = sigma;
    }
    Some(waits)
}

/// Mean response time of a job needing `service_demand`
/// under processor sharing at load `rho`:
/// `demand / (1 - rho)`, the same slowdown for every size.
pub fn processor_sharing_response21(service_demand: f64, utilisation: f64) -> Option<f64> {
    if !nonnegative21(service_demand, 1.0e12) || !finite_in21(utilisation, 0.0, 1.0 - 1.0e-12) {
        return None;
    }
    Some(service_demand / (1.0 - utilisation))
}

/// Mean response under SRPT-style shortest-job intuition is
/// not closed-form; this is the M/G/1 foreground-background
/// (least-attained-service) mean response for a job of size
/// `x` when the truncated load `rho_x = lambda E[min(S,x)]`
/// is supplied: `x / (1 - rho_x)` style bound, reported as
/// the standard approximation.
pub fn foreground_background_response21(service_demand: f64, truncated_load: f64) -> Option<f64> {
    processor_sharing_response21(service_demand, truncated_load)
}

// ---------- reliability lifetimes ----------

/// Two-parameter Weibull lifetime: shape `beta` (below 1
/// infant mortality, 1 constant hazard, above 1 wear-out)
/// and characteristic life `eta` (the 63.2% failure time),
/// in the caller's time unit.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Weibull21 {
    /// Shape parameter beta.
    pub beta: f64,
    /// Characteristic life eta.
    pub eta: f64,
}

impl Weibull21 {
    /// A validated Weibull, or `None` for non-positive or
    /// absurd parameters.
    pub fn new21(beta: f64, eta: f64) -> Option<Self> {
        (positive21(beta, 1.0e4) && positive21(eta, 1.0e15)).then_some(Self { beta, eta })
    }

    /// Fields are public, so every method revalidates:
    /// a forged `Weibull21 { beta: NaN, .. }` used to
    /// return `Some(NaN)` CDFs and a negative beta a
    /// non-monotonic "CDF" (proof round 7).
    fn valid21(&self) -> bool {
        positive21(self.beta, 1.0e4) && positive21(self.eta, 1.0e15)
    }

    fn scaled21(&self, t: f64) -> Option<f64> {
        if !self.valid21() || !nonnegative21(t, 1.0e15) {
            return None;
        }
        let value = (t / self.eta).powf(self.beta);
        value.is_finite().then_some(value).or(Some(f64::INFINITY))
    }

    /// Cumulative failure probability by time `t`,
    /// `1 - exp(-(t/eta)^beta)`. At `t = eta` this is
    /// `1 - 1/e`, about 0.632, for every beta.
    pub fn cdf21(&self, t: f64) -> Option<f64> {
        // exp_m1 form: 1 - exp(-x) cancels to 0 for tiny x.
        Some(-(-self.scaled21(t)?).exp_m1())
    }

    /// Survival (reliability) at time `t`, `exp(-(t/eta)^beta)`.
    pub fn survival21(&self, t: f64) -> Option<f64> {
        Some((-self.scaled21(t)?).exp())
    }

    /// Probability density at time `t`.
    pub fn pdf21(&self, t: f64) -> Option<f64> {
        if !positive21(t, 1.0e15) {
            return None;
        }
        let value = self.hazard21(t)? * self.survival21(t)?;
        value.is_finite().then_some(value)
    }

    /// Hazard (instantaneous failure rate) at time `t`,
    /// `(beta/eta) (t/eta)^(beta-1)`.
    pub fn hazard21(&self, t: f64) -> Option<f64> {
        if !self.valid21() || !positive21(t, 1.0e15) {
            return None;
        }
        let value = self.beta / self.eta * (t / self.eta).powf(self.beta - 1.0);
        value.is_finite().then_some(value)
    }

    /// Cumulative hazard `(t/eta)^beta`: expected failures
    /// by `t` for a renewed-as-good-as-new unit.
    pub fn cumulative_hazard21(&self, t: f64) -> Option<f64> {
        self.scaled21(t).filter(|v| v.is_finite())
    }

    /// The `p` quantile: `eta (-ln(1-p))^(1/beta)`.
    pub fn quantile21(&self, p: f64) -> Option<f64> {
        if !self.valid21() || !finite_in21(p, 0.0, 1.0 - 1.0e-12) {
            return None;
        }
        // -ln(1-p) via ln_1p for tiny p.
        let value = self.eta * (-(-p).ln_1p()).powf(1.0 / self.beta);
        value.is_finite().then_some(value)
    }

    /// Median life, `eta (ln 2)^(1/beta)`. `None` for a
    /// forged parameter set (was infallible `f64`).
    pub fn median21(&self) -> Option<f64> {
        if !self.valid21() {
            return None;
        }
        let value = self.eta * std::f64::consts::LN_2.powf(1.0 / self.beta);
        value.is_finite().then_some(value)
    }

    /// Mean life (MTTF), `eta Gamma(1 + 1/beta)`. At
    /// beta = 2 the mean is about 0.886 eta.
    pub fn mean21(&self) -> Option<f64> {
        if !self.valid21() {
            return None;
        }
        let value = self.eta * gamma21(1.0 + 1.0 / self.beta)?;
        value.is_finite().then_some(value)
    }

    /// Variance of life,
    /// `eta^2 [Gamma(1 + 2/beta) - Gamma(1 + 1/beta)^2]`.
    pub fn variance21(&self) -> Option<f64> {
        if !self.valid21() {
            return None;
        }
        let g1 = gamma21(1.0 + 1.0 / self.beta)?;
        let g2 = gamma21(1.0 + 2.0 / self.beta)?;
        let value = self.eta * self.eta * (g2 - g1 * g1);
        (value >= 0.0 && value.is_finite()).then_some(value)
    }

    /// Mode of the density (0 for beta at most 1, where the
    /// density decreases monotonically). `None` for a
    /// forged parameter set (was infallible `f64`).
    pub fn mode21(&self) -> Option<f64> {
        if !self.valid21() {
            return None;
        }
        if self.beta <= 1.0 {
            Some(0.0)
        } else {
            let value = self.eta * ((self.beta - 1.0) / self.beta).powf(1.0 / self.beta);
            value.is_finite().then_some(value)
        }
    }

    /// Conditional survival: probability of lasting a
    /// further `extra` given survival to `age`,
    /// `R(age + extra) / R(age)`.
    pub fn conditional_survival21(&self, age: f64, extra: f64) -> Option<f64> {
        if !nonnegative21(age, 1.0e15) || !nonnegative21(extra, 1.0e15) {
            return None;
        }
        if !self.valid21() {
            return None;
        }
        if extra == 0.0 {
            return Some(1.0);
        }
        // R(age+extra)/R(age) = exp(-(H(age+extra)-H(age)))
        // with H the cumulative hazard. Forming the two
        // survivals first underflows both to 0 at large
        // ages although their ratio is tame. The hazard
        // difference factors as
        // H(age) * ((1 + extra/age)^beta - 1), with the
        // bracket via exp_m1/ln_1p for small extra/age.
        let diff = if age == 0.0 {
            self.scaled21(extra)?
        } else {
            let growth = (self.beta * (extra / age).ln_1p()).exp_m1();
            let scaled_age = self.scaled21(age)?;
            if scaled_age.is_finite() && growth.is_finite() {
                scaled_age * growth
            } else {
                // Log domain for the overflow/underflow
                // corners: ln(diff) = beta ln(age/eta)
                // + ln(exp_m1(beta ln(1 + extra/age))).
                let y = self.beta * (extra / age).ln_1p();
                let ln_growth = if y > 50.0 {
                    y
                } else if growth > 0.0 {
                    growth.ln()
                } else {
                    return Some(1.0);
                };
                (self.beta * (age.ln() - self.eta.ln()) + ln_growth).exp()
            }
        };
        Some((-diff).exp())
    }

    /// Expected failures in a warranty window
    /// `[start, end]` under minimal repair (cumulative
    /// hazard difference).
    pub fn expected_failures21(&self, start: f64, end: f64) -> Option<f64> {
        if !nonnegative21(start, 1.0e15) || !nonnegative21(end, 1.0e15) || end < start {
            return None;
        }
        Some(self.cumulative_hazard21(end)? - self.cumulative_hazard21(start)?)
    }
}

/// Failure rate in FITs (failures per 1e9 device-hours)
/// from an MTBF in hours.
pub fn fit_from_mtbf_hours21(mtbf_hours: f64) -> Option<f64> {
    positive21(mtbf_hours, 1.0e15).then_some(1.0e9 / mtbf_hours)
}

/// MTBF in hours from a FIT rate.
pub fn mtbf_hours_from_fit21(fit: f64) -> Option<f64> {
    positive21(fit, 1.0e12).then_some(1.0e9 / fit)
}

/// MTBF estimate from total operating time and failure
/// count. Zero failures gives `None` (only a lower bound
/// exists, and reporting infinity would be a lie).
pub fn mtbf_estimate21(total_time: f64, failures: u64) -> Option<f64> {
    if !positive21(total_time, 1.0e18) || failures == 0 {
        return None;
    }
    Some(total_time / failures as f64)
}

/// Steady-state availability `MTBF / (MTBF + MTTR)`.
pub fn availability21(mtbf: f64, mttr: f64) -> Option<f64> {
    if !positive21(mtbf, 1.0e15) || !nonnegative21(mttr, 1.0e15) {
        return None;
    }
    Some(mtbf / (mtbf + mttr))
}

/// Operational availability including mean logistics delay:
/// `MTBM / (MTBM + MTTR + MLDT)`.
pub fn operational_availability21(mtbm: f64, mttr: f64, mldt: f64) -> Option<f64> {
    if !positive21(mtbm, 1.0e15) || !nonnegative21(mttr, 1.0e15) || !nonnegative21(mldt, 1.0e15) {
        return None;
    }
    Some(mtbm / (mtbm + mttr + mldt))
}

/// Downtime seconds per (365.25-day) year at a given
/// availability: 99.9% is about 8.77 hours, 99.99% about
/// 52.6 minutes, 99.999% about 5.26 minutes.
pub fn downtime_secs_per_year21(availability: f64) -> Option<f64> {
    probability21(availability).then_some((1.0 - availability) * JULIAN_YEAR_SECS21)
}

/// Availability implied by a downtime budget in seconds
/// per year.
pub fn availability_from_downtime21(downtime_secs_per_year: f64) -> Option<f64> {
    if !nonnegative21(downtime_secs_per_year, JULIAN_YEAR_SECS21) {
        return None;
    }
    Some(1.0 - downtime_secs_per_year / JULIAN_YEAR_SECS21)
}

/// Number of "nines" in an availability:
/// `-log10(1 - A)`, so 0.999 gives 3.
pub fn availability_nines21(availability: f64) -> Option<f64> {
    if !finite_in21(availability, 0.0, 1.0 - 1.0e-15) {
        return None;
    }
    Some(-(1.0 - availability).log10())
}

/// Reliability of a series system: product of component
/// reliabilities (all must survive).
pub fn series_reliability21(reliabilities: &[f64]) -> Option<f64> {
    if reliabilities.is_empty() || reliabilities.len() > MAX_ITEMS21 {
        return None;
    }
    let mut product = 1.0;
    for &r in reliabilities {
        if !probability21(r) {
            return None;
        }
        product *= r;
    }
    Some(product)
}

/// Reliability of a parallel system: `1 - prod(1 - r_i)`
/// (any one surviving suffices).
pub fn parallel_reliability21(reliabilities: &[f64]) -> Option<f64> {
    if reliabilities.is_empty() || reliabilities.len() > MAX_ITEMS21 {
        return None;
    }
    // Log domain via log1p/expm1: 1 - prod(1 - r_i)
    // cancelled to 0 for tiny reliabilities.
    let mut log_all_fail = 0.0;
    for &r in reliabilities {
        if !probability21(r) {
            return None;
        }
        log_all_fail += (-r).ln_1p();
    }
    Some(-log_all_fail.exp_m1())
}

/// Reliability of a k-out-of-n system of identical units
/// each with reliability `unit`: sum of binomial terms for
/// at least `k` survivors.
pub fn k_out_of_n_reliability21(k: u32, n: u32, unit: f64) -> Option<f64> {
    if k == 0 || k > n || n > 10_000 || !probability21(unit) {
        return None;
    }
    if unit >= 1.0 {
        return Some(1.0);
    }
    if unit <= 0.0 {
        return Some(0.0);
    }
    // Seed the recurrence at the mode via log-PMF: seeding
    // at P(X=0) = (1-unit)^n underflows to 0 for large n
    // and the recurrence never recovers (k=5000, n=10000,
    // unit=0.5 returned 0 for a ~0.508 probability).
    let mode = (((n as f64 + 1.0) * unit).floor() as u32).min(n);
    let log_pmf = ln_gamma21(n as f64 + 1.0)?
        - ln_gamma21(mode as f64 + 1.0)?
        - ln_gamma21((n - mode) as f64 + 1.0)?
        + mode as f64 * unit.ln()
        + (n - mode) as f64 * (1.0 - unit).ln();
    let seed = log_pmf.exp();
    if !seed.is_finite() || seed <= 0.0 {
        return None;
    }
    let ratio = unit / (1.0 - unit);
    let mut total = if mode >= k { seed } else { 0.0 };
    // Upward from the mode.
    let mut term = seed;
    for survivors in mode..n {
        term *= (n - survivors) as f64 / (survivors + 1) as f64 * ratio;
        if survivors + 1 >= k {
            total += term;
        }
        if term < 1e-300 {
            break;
        }
    }
    // Downward from the mode.
    let mut term = seed;
    let mut survivors = mode;
    while survivors > 0 {
        term *= survivors as f64 / (n - survivors + 1) as f64 / ratio;
        survivors -= 1;
        if survivors >= k {
            total += term;
        }
        if term < 1e-300 {
            break;
        }
    }
    finite_in21(total, 0.0, 1.0 + 1e-9).then_some(total.min(1.0))
}

/// Smallest number of parallel identical units (each
/// reliability `unit`) reaching `target` system
/// reliability. Bounded search.
pub fn parallel_units_needed21(unit: f64, target: f64) -> Option<u32> {
    if !finite_in21(unit, f64::MIN_POSITIVE, 1.0)
        || !finite_in21(target, f64::MIN_POSITIVE, 1.0 - 1.0e-15)
    {
        return None;
    }
    if unit >= target {
        return Some(1);
    }
    // n >= ln(1-target) / ln(1-unit), via log1p so tiny
    // probabilities do not make it 0/0 = NaN (which then
    // slipped past the range checks as Some(0)).
    let needed = ((-target).ln_1p() / (-unit).ln_1p()).ceil();
    if !needed.is_finite() || needed < 1.0 || needed > MAX_SERVERS21 as f64 {
        return None;
    }
    Some(needed as u32)
}

/// Which bathtub phase dominates the hazard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BathtubPhase21 {
    /// Early failures (decreasing hazard).
    Infant,
    /// Random failures (constant hazard).
    UsefulLife,
    /// Wear-out (increasing hazard).
    WearOut,
}

/// Bathtub hazard model: an infant-mortality Weibull
/// (beta below 1), a constant useful-life rate, and a
/// wear-out Weibull (beta above 1), hazards adding.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bathtub21 {
    /// Infant-mortality Weibull.
    pub infant: Weibull21,
    /// Constant failure rate in useful life.
    pub constant_rate: f64,
    /// Wear-out Weibull.
    pub wear_out: Weibull21,
}

impl Bathtub21 {
    /// Total hazard at time `t`.
    pub fn hazard21(&self, t: f64) -> Option<f64> {
        if !positive21(t, 1.0e15) || !nonnegative21(self.constant_rate, 1.0e6) {
            return None;
        }
        // Individually finite hazards can sum to inf.
        ok21(self.infant.hazard21(t)? + self.constant_rate + self.wear_out.hazard21(t)?)
    }

    /// Survival to time `t`: `exp(-H(t))` with cumulative
    /// hazards adding.
    pub fn survival21(&self, t: f64) -> Option<f64> {
        if !nonnegative21(t, 1.0e15) || !nonnegative21(self.constant_rate, 1.0e6) {
            return None;
        }
        let cumulative = self.infant.cumulative_hazard21(t)?
            + self.constant_rate * t
            + self.wear_out.cumulative_hazard21(t)?;
        Some((-cumulative).exp())
    }

    /// The phase contributing the largest hazard at `t`.
    pub fn dominant_phase21(&self, t: f64) -> Option<BathtubPhase21> {
        if !positive21(t, 1.0e15) || !nonnegative21(self.constant_rate, 1.0e6) {
            return None;
        }
        let infant = self.infant.hazard21(t)?;
        let wear = self.wear_out.hazard21(t)?;
        if infant >= self.constant_rate && infant >= wear {
            Some(BathtubPhase21::Infant)
        } else if wear >= self.constant_rate {
            Some(BathtubPhase21::WearOut)
        } else {
            Some(BathtubPhase21::UsefulLife)
        }
    }
}

/// Long-run cost rate of age replacement at age `replace_at`
/// for a Weibull lifetime: replace preventively at that age
/// (cost `planned_cost`) or on failure (cost
/// `failure_cost`), whichever comes first. Cost rate is
/// expected cycle cost over expected cycle length, the
/// latter by numeric integration of survival.
pub fn age_replacement_cost_rate21(
    life: Weibull21,
    replace_at: f64,
    planned_cost: f64,
    failure_cost: f64,
) -> Option<f64> {
    if !positive21(replace_at, 1.0e15)
        || !nonnegative21(planned_cost, 1.0e15)
        || !positive21(failure_cost, 1.0e15)
    {
        return None;
    }
    let survival = life.survival21(replace_at)?;
    let expected_cost = planned_cost * survival + failure_cost * (1.0 - survival);
    // Adaptive quadrature: a fixed grid over
    // [0, replace_at] fabricated the expected length when
    // replace_at >> eta (proof round 7: rate off by
    // eleven orders of magnitude).
    let survival_fn = |t: f64| life.survival21(t).unwrap_or(0.0);
    let expected_length = adaptive_simpson21(&survival_fn, 0.0, replace_at, 1.0e-11)?;
    if expected_length <= 0.0 {
        return None;
    }
    ok21(expected_cost / expected_length)
}

/// Cost rate of run-to-failure (no preventive replacement):
/// `failure_cost / mean life`. The baseline an age policy
/// must beat.
pub fn run_to_failure_cost_rate21(life: Weibull21, failure_cost: f64) -> Option<f64> {
    if !positive21(failure_cost, 1.0e15) {
        return None;
    }
    ok21(failure_cost / life.mean21()?)
}

/// Near-optimal age-replacement interval by a bounded
/// log-grid search between `eta / 100` and `10 eta`,
/// returning `(age, cost_rate)`. The grid is coarse (241
/// points); the result is a good starting age, not a proof
/// of optimality.
pub fn optimal_replacement_age21(
    life: Weibull21,
    planned_cost: f64,
    failure_cost: f64,
) -> Option<(f64, f64)> {
    if !nonnegative21(planned_cost, 1.0e15) || !positive21(failure_cost, 1.0e15) {
        return None;
    }
    let mut best: Option<(f64, f64)> = None;
    for i in 0..=240 {
        let factor = (0.01_f64).powf(1.0 - i as f64 / 80.0);
        let age = life.eta * factor;
        if let Some(rate) = age_replacement_cost_rate21(life, age, planned_cost, failure_cost) {
            if best.map(|(_, best_rate)| rate < best_rate).unwrap_or(true) {
                best = Some((age, rate));
            }
        }
    }
    best
}

/// Poisson CDF `P(X <= k)` for mean `lambda`, by the
/// recurrence on terms (bounded `k`).
pub fn poisson_cdf21(k: u32, lambda: f64) -> Option<f64> {
    if k > 100_000 || !nonnegative21(lambda, 1.0e6) {
        return None;
    }
    if lambda == 0.0 {
        return Some(1.0);
    }
    // Start from the mode term via logs to avoid underflow
    // at large lambda, then walk both ways is complex; the
    // direct recurrence is fine for lambda up to ~700.
    if lambda > 700.0 {
        return None;
    }
    let mut term = (-lambda).exp();
    let mut total = term;
    for i in 1..=k {
        term *= lambda / i as f64;
        total += term;
    }
    Some(total.min(1.0))
}

/// Spares to stock so Poisson demand with mean
/// `mean_demand` over the replenishment window is met with
/// probability at least `service_level`.
pub fn spares_needed21(mean_demand: f64, service_level: f64) -> Option<u32> {
    if !nonnegative21(mean_demand, 700.0)
        || !finite_in21(service_level, f64::MIN_POSITIVE, 1.0 - 1.0e-12)
    {
        return None;
    }
    let mut term = (-mean_demand).exp();
    let mut total = term;
    if total >= service_level {
        return Some(0);
    }
    for k in 1..=100_000u32 {
        term *= mean_demand / k as f64;
        total += term;
        if total >= service_level {
            return Some(k);
        }
    }
    None
}

/// Expected shortage `E[max(X - stock, 0)]` for Poisson
/// demand, summed over a bounded tail.
pub fn expected_shortage21(stock: u32, mean_demand: f64) -> Option<f64> {
    if stock > 100_000 || !nonnegative21(mean_demand, 700.0) {
        return None;
    }
    if mean_demand == 0.0 {
        return Some(0.0);
    }
    let mut term = (-mean_demand).exp();
    let mut shortage = 0.0;
    // Walk to a point where the tail is negligible.
    let limit = stock.saturating_add(10_000).min(200_000);
    for k in 1..=limit {
        term *= mean_demand / k as f64;
        if k > stock {
            shortage += (k - stock) as f64 * term;
        }
        if k as f64 > mean_demand + 40.0 * (mean_demand.sqrt() + 1.0) && term < 1.0e-18 {
            break;
        }
    }
    Some(shortage)
}

/// Renewal-function approximation: expected replacements by
/// time `t` for lifetimes with the given mean and variance,
/// `t/mu + (sigma^2 - mu^2) / (2 mu^2)` (large-`t` form;
/// clamped at zero).
pub fn renewal_expected21(t: f64, mean_life: f64, variance_life: f64) -> Option<f64> {
    if !nonnegative21(t, 1.0e15)
        || !positive21(mean_life, 1.0e15)
        || !nonnegative21(variance_life, 1.0e30)
    {
        return None;
    }
    let value =
        t / mean_life + (variance_life - mean_life * mean_life) / (2.0 * mean_life * mean_life);
    // The zero clamp applies only to a finite negative:
    // f64::max(NaN, 0.0) silently claimed zero expected
    // replacements at overflow extremes (proof 23).
    ok21(value).map(|v| v.max(0.0))
}

/// Burn-in decision helper: conditional survival through a
/// mission of length `mission` after burning in for
/// `burn_in`, against no burn-in. Returns
/// `(with_burn_in, without)`.
pub fn burn_in_benefit21(life: Weibull21, burn_in: f64, mission: f64) -> Option<(f64, f64)> {
    Some((
        life.conditional_survival21(burn_in, mission)?,
        life.survival21(mission)?,
    ))
}

// ---------- embedded and media clock timing ----------

/// UART frame configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UartConfig21 {
    /// Baud rate (bits per second on the wire).
    pub baud: u32,
    /// Data bits per frame, 5..=9.
    pub data_bits: u32,
    /// Whether a parity bit is sent.
    pub parity: bool,
    /// Stop bits times two (2 = 1 stop, 3 = 1.5, 4 = 2).
    pub stop_bits_x2: u32,
}

impl UartConfig21 {
    /// The ubiquitous 8N1 configuration at `baud`.
    pub fn eight_n_one21(baud: u32) -> Option<Self> {
        let config = Self {
            baud,
            data_bits: 8,
            parity: false,
            stop_bits_x2: 2,
        };
        config.valid21().then_some(config)
    }

    /// Whether the configuration is in range.
    pub fn valid21(&self) -> bool {
        (110..=20_000_000).contains(&self.baud)
            && (5..=9).contains(&self.data_bits)
            && (2..=4).contains(&self.stop_bits_x2)
    }

    /// Wire bits per byte including start, parity and stop:
    /// 8N1 is 10, so 115200 baud carries 11,520 bytes/s.
    pub fn frame_bits21(&self) -> Option<f64> {
        self.valid21().then_some(
            1.0 + self.data_bits as f64
                + if self.parity { 1.0 } else { 0.0 }
                + self.stop_bits_x2 as f64 / 2.0,
        )
    }

    /// Seconds to transmit one byte.
    pub fn byte_time_secs21(&self) -> Option<f64> {
        Some(self.frame_bits21()? / self.baud as f64)
    }

    /// Payload throughput in bytes per second.
    pub fn bytes_per_sec21(&self) -> Option<f64> {
        Some(self.baud as f64 / self.frame_bits21()?)
    }

    /// Seconds to transmit `bytes` payload bytes back to
    /// back (no inter-byte gaps).
    pub fn transfer_secs21(&self, bytes: u64) -> Option<f64> {
        if bytes > 1_000_000_000_000 {
            return None;
        }
        Some(bytes as f64 * self.byte_time_secs21()?)
    }
}

/// Actual baud from a peripheral clock and integer divider
/// with `oversampling` (16 is classic): the baud generator
/// divides by `oversampling * (divider + 1)` in the common
/// USART model stated here.
pub fn uart_actual_baud21(clock_hz: f64, divider: u32, oversampling: u32) -> Option<f64> {
    if !positive21(clock_hz, 1.0e12) || divider > 1_000_000 || !(1..=64).contains(&oversampling) {
        return None;
    }
    Some(clock_hz / (oversampling as f64 * (divider as f64 + 1.0)))
}

/// Baud error in parts per million, `(actual - target) /
/// target * 1e6`.
pub fn baud_error_ppm21(actual_baud: f64, target_baud: f64) -> Option<f64> {
    if !positive21(actual_baud, 1.0e9) || !positive21(target_baud, 1.0e9) {
        return None;
    }
    ok21((actual_baud - target_baud) / target_baud * 1.0e6)
}

/// Divider giving the closest baud to `target_baud` from
/// `clock_hz` at the given oversampling, with its error in
/// ppm. Searches a bounded neighbourhood of the ideal
/// divider rather than the whole range.
pub fn uart_best_divider21(
    clock_hz: f64,
    target_baud: f64,
    oversampling: u32,
) -> Option<(u32, f64)> {
    if !positive21(clock_hz, 1.0e12)
        || !positive21(target_baud, 1.0e9)
        || !(1..=64).contains(&oversampling)
    {
        return None;
    }
    let ideal = clock_hz / (oversampling as f64 * target_baud) - 1.0;
    if ideal < -1.0 || ideal > 1_000_000.0 {
        return None;
    }
    let centre = ideal.round().max(0.0) as i64;
    let mut best: Option<(u32, f64)> = None;
    for candidate in (centre - 2).max(0)..=(centre + 2) {
        let divider = candidate as u32;
        let actual = uart_actual_baud21(clock_hz, divider, oversampling)?;
        let error = baud_error_ppm21(actual, target_baud)?;
        if best
            .map(|(_, best_error)| error.abs() < best_error.abs())
            .unwrap_or(true)
        {
            best = Some((divider, error));
        }
    }
    best
}

/// Whether a baud error keeps sampling inside the bit over
/// a whole frame: total drift `frame_bits * |error|` must
/// stay under half a bit (the usual rule of thumb, leaving
/// the other half for jitter and rise time). `error_ppm`
/// is the combined transmitter-plus-receiver error.
pub fn baud_error_tolerable21(frame_bits: f64, error_ppm: f64) -> Option<bool> {
    if !positive21(frame_bits, 64.0) || !finite_in21(error_ppm, -1.0e6, 1.0e6) {
        return None;
    }
    Some(frame_bits * error_ppm.abs() / 1.0e6 < 0.5)
}

/// I2C speed modes with their standard limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2cMode21 {
    /// Standard-mode, 100 kHz, 1000 ns max rise.
    Standard,
    /// Fast-mode, 400 kHz, 300 ns max rise.
    Fast,
    /// Fast-mode Plus, 1 MHz, 120 ns max rise.
    FastPlus,
    /// High-speed mode, 3.4 MHz, 40 ns max rise (simplified:
    /// no master-code preamble modelled).
    HighSpeed,
}

impl I2cMode21 {
    /// Maximum clock frequency in hertz.
    pub fn max_clock_hz21(&self) -> f64 {
        match self {
            Self::Standard => 100_000.0,
            Self::Fast => 400_000.0,
            Self::FastPlus => 1_000_000.0,
            Self::HighSpeed => 3_400_000.0,
        }
    }

    /// Maximum rise time in nanoseconds.
    pub fn max_rise_ns21(&self) -> f64 {
        match self {
            Self::Standard => 1_000.0,
            Self::Fast => 300.0,
            Self::FastPlus => 120.0,
            Self::HighSpeed => 40.0,
        }
    }
}

/// Seconds for an I2C write of `payload_bytes` after the
/// address byte: 9 clocks per byte (8 data + ACK), plus
/// START/STOP overhead of `overhead_clocks` (2 is a fair
/// default). Clock stretching is the caller's to add.
pub fn i2c_transfer_secs21(
    clock_hz: f64,
    payload_bytes: u64,
    address_bytes: u32,
    overhead_clocks: f64,
) -> Option<f64> {
    if !positive21(clock_hz, 1.0e8)
        || payload_bytes > 1_000_000_000
        || address_bytes > 4
        || !nonnegative21(overhead_clocks, 1_000.0)
    {
        return None;
    }
    let clocks = 9.0 * (payload_bytes as f64 + address_bytes as f64) + overhead_clocks;
    ok21(clocks / clock_hz)
}

/// I2C rise time in nanoseconds from pull-up resistance
/// and bus capacitance: `0.8473 * R * C` (the 30%-70%
/// rise of an RC edge).
pub fn i2c_rise_time_ns21(pullup_ohms: f64, bus_capacitance_pf: f64) -> Option<f64> {
    if !positive21(pullup_ohms, 1.0e7) || !positive21(bus_capacitance_pf, 1.0e6) {
        return None;
    }
    Some(0.8473 * pullup_ohms * bus_capacitance_pf / 1_000.0)
}

/// Largest pull-up resistance (ohms) meeting a mode's rise
/// limit at the given bus capacitance.
pub fn i2c_max_pullup_ohms21(mode: I2cMode21, bus_capacitance_pf: f64) -> Option<f64> {
    if !positive21(bus_capacitance_pf, 1.0e6) {
        return None;
    }
    ok21(mode.max_rise_ns21() * 1_000.0 / (0.8473 * bus_capacitance_pf))
}

/// Seconds for an SPI transfer of `bytes` at `clock_hz`,
/// with `chip_select_overhead_secs` added once.
pub fn spi_transfer_secs21(
    clock_hz: f64,
    bytes: u64,
    chip_select_overhead_secs: f64,
) -> Option<f64> {
    if !positive21(clock_hz, 1.0e10)
        || bytes > 1_000_000_000_000
        || !nonnegative21(chip_select_overhead_secs, 1.0)
    {
        return None;
    }
    ok21(bytes as f64 * 8.0 / clock_hz + chip_select_overhead_secs)
}

/// Classic CAN data-frame length in bits for `payload`
/// bytes (0..=8): 47 fixed bits (SOF, arbitration, control,
/// CRC, ACK, EOF, intermission) plus 8 per payload byte.
/// With `worst_case_stuffing`, adds the maximum stuff bits
/// in the stuffable field, `floor((34 + 8n - 1) / 4)`.
pub fn can_frame_bits21(
    payload_bytes: u32,
    extended_id: bool,
    worst_case_stuffing: bool,
) -> Option<u32> {
    if payload_bytes > 8 {
        return None;
    }
    let base = if extended_id { 67 } else { 47 } + 8 * payload_bytes;
    if worst_case_stuffing {
        let stuffable = if extended_id { 54 } else { 34 } + 8 * payload_bytes;
        Some(base + (stuffable - 1) / 4)
    } else {
        Some(base)
    }
}

/// CAN bus load fraction from frames of `frame_bits` sent
/// `frames_per_sec` times at `bitrate`.
pub fn can_bus_load21(frame_bits: u32, frames_per_sec: f64, bitrate: f64) -> Option<f64> {
    if frame_bits == 0 || frame_bits > 10_000 {
        return None;
    }
    if !nonnegative21(frames_per_sec, 1.0e9) || !positive21(bitrate, 1.0e9) {
        return None;
    }
    ok21(frame_bits as f64 * frames_per_sec / bitrate)
}

/// LoRa radio configuration for airtime computation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoraConfig21 {
    /// Spreading factor, 6..=12.
    pub spreading_factor: u32,
    /// Bandwidth in hertz (125000, 250000, 500000 typical).
    pub bandwidth_hz: f64,
    /// Coding-rate index 1..=4 (rate 4/(4+index)).
    pub coding_rate_index: u32,
    /// Preamble length in symbols.
    pub preamble_symbols: u32,
    /// Explicit header present (false = implicit).
    pub explicit_header: bool,
    /// Payload CRC present.
    pub crc: bool,
}

impl LoraConfig21 {
    /// Whether the configuration is in range.
    pub fn valid21(&self) -> bool {
        (6..=12).contains(&self.spreading_factor)
            && positive21(self.bandwidth_hz, 2.0e6)
            && (1..=4).contains(&self.coding_rate_index)
            && self.preamble_symbols <= 65_535
    }

    /// Low-data-rate optimisation is on at SF11/SF12 with
    /// 125 kHz bandwidth (symbol time over 16 ms), the
    /// usual Semtech rule.
    pub fn low_data_rate_optimise21(&self) -> bool {
        // Compare without dividing: at minimum-positive
        // bandwidth the symbol time overflowed to inf,
        // symbol_ms21 refused, and the slowest possible
        // symbol read as not low-data-rate (proof 24).
        // Symbol ms = 2^SF / BW * 1000 > 16 exactly when
        // 2^SF * 1000 > 16 * BW.
        self.valid21()
            && (1u32 << self.spreading_factor) as f64 * 1_000.0 > 16.0 * self.bandwidth_hz
    }

    /// Symbol duration in milliseconds, `2^SF / BW`.
    /// SF7 at 125 kHz is 1.024 ms; SF12 is 32.768 ms.
    pub fn symbol_ms21(&self) -> Option<f64> {
        // then_some evaluated the shift eagerly: a forged
        // spreading factor >= 32 panicked before the
        // validity guard could refuse it (proof 23).
        if !self.valid21() {
            return None;
        }
        ok21((1u32 << self.spreading_factor) as f64 / self.bandwidth_hz * 1_000.0)
    }

    /// Payload symbol count for `payload_bytes` by the
    /// Semtech formula.
    pub fn payload_symbols21(&self, payload_bytes: u32) -> Option<f64> {
        if !self.valid21() || payload_bytes > 255 {
            return None;
        }
        let sf = self.spreading_factor as f64;
        let de = if self.low_data_rate_optimise21() {
            1.0
        } else {
            0.0
        };
        let h = if self.explicit_header { 0.0 } else { 1.0 };
        let crc = if self.crc { 16.0 } else { 0.0 };
        let numerator = 8.0 * payload_bytes as f64 - 4.0 * sf + 28.0 + crc - 20.0 * h;
        let denominator = 4.0 * (sf - 2.0 * de);
        let blocks = (numerator / denominator).ceil().max(0.0);
        Some(8.0 + blocks * (self.coding_rate_index as f64 + 4.0))
    }

    /// Total airtime in milliseconds for `payload_bytes`:
    /// preamble (plus 4.25 symbols) and payload symbols at
    /// the symbol duration. SF7/125 kHz/CR 4-5, 8-symbol
    /// preamble, 10 payload bytes: 41.216 ms.
    pub fn airtime_ms21(&self, payload_bytes: u32) -> Option<f64> {
        let symbols =
            self.preamble_symbols as f64 + 4.25 + self.payload_symbols21(payload_bytes)?;
        Some(symbols * self.symbol_ms21()?)
    }
}

/// Minimum interval between transmissions in milliseconds
/// under a duty-cycle limit `duty_fraction` (1% in the EU
/// 868 MHz band is 0.01): `airtime / duty`.
pub fn duty_cycle_min_interval_ms21(airtime_ms: f64, duty_fraction: f64) -> Option<f64> {
    if !positive21(airtime_ms, 1.0e9) || !finite_in21(duty_fraction, f64::MIN_POSITIVE, 1.0) {
        return None;
    }
    ok21(airtime_ms / duty_fraction)
}

/// Maximum messages per hour under a duty-cycle limit.
pub fn duty_cycle_messages_per_hour21(airtime_ms: f64, duty_fraction: f64) -> Option<f64> {
    let interval = duty_cycle_min_interval_ms21(airtime_ms, duty_fraction)?;
    ok21(3_600_000.0 / interval)
}

/// Charge per transmission in milliamp-hours from transmit
/// current and airtime.
pub fn tx_charge_mah21(current_ma: f64, airtime_ms: f64) -> Option<f64> {
    if !nonnegative21(current_ma, 1.0e6) || !nonnegative21(airtime_ms, 1.0e9) {
        return None;
    }
    Some(current_ma * airtime_ms / 3_600_000.0)
}

/// Largest LoRa payload (0..=255 bytes) whose airtime fits
/// `budget_ms`, by binary search (airtime is monotonic in
/// payload). `None` when even an empty payload overruns.
pub fn lora_max_payload_for_budget21(config: LoraConfig21, budget_ms: f64) -> Option<u32> {
    if !positive21(budget_ms, 1.0e9) || config.airtime_ms21(0)? > budget_ms {
        return None;
    }
    let (mut lo, mut hi) = (0u32, 255u32);
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        if config.airtime_ms21(mid)? <= budget_ms {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Some(lo)
}

/// PWM duty fraction from pulse width and period (same
/// unit).
pub fn pwm_duty21(pulse_width: f64, period: f64) -> Option<f64> {
    if !nonnegative21(pulse_width, 1.0e12) || !positive21(period, 1.0e12) || pulse_width > period {
        return None;
    }
    Some(pulse_width / period)
}

/// PWM resolution in bits from a timer clock and PWM
/// frequency: `log2(clock / frequency)`. A 72 MHz timer at
/// 20 kHz gives about 11.8 bits.
pub fn pwm_resolution_bits21(timer_clock_hz: f64, pwm_frequency_hz: f64) -> Option<f64> {
    if !positive21(timer_clock_hz, 1.0e12) || !positive21(pwm_frequency_hz, 1.0e12) {
        return None;
    }
    let steps = timer_clock_hz / pwm_frequency_hz;
    if steps >= 1.0 {
        ok21(steps.log2())
    } else {
        None
    }
}

/// Hobby-servo pulse width in microseconds for an angle,
/// linear between `min_us` at 0 degrees and `max_us` at
/// `travel_deg` (1000-2000 us over 180 degrees typical).
pub fn servo_pulse_us21(angle_deg: f64, travel_deg: f64, min_us: f64, max_us: f64) -> Option<f64> {
    if !finite_in21(angle_deg, 0.0, 720.0)
        || !positive21(travel_deg, 720.0)
        || angle_deg > travel_deg
        || !positive21(min_us, 10_000.0)
        || !positive21(max_us, 10_000.0)
        || max_us <= min_us
    {
        return None;
    }
    Some(min_us + (max_us - min_us) * angle_deg / travel_deg)
}

/// Servo angle from pulse width, the inverse of
/// [`servo_pulse_us21`].
pub fn servo_angle_deg21(pulse_us: f64, travel_deg: f64, min_us: f64, max_us: f64) -> Option<f64> {
    if !positive21(pulse_us, 10_000.0)
        || !positive21(travel_deg, 720.0)
        || !positive21(min_us, 10_000.0)
        || !positive21(max_us, 10_000.0)
        || max_us <= min_us
        || pulse_us < min_us
        || pulse_us > max_us
    {
        return None;
    }
    Some(travel_deg * (pulse_us - min_us) / (max_us - min_us))
}

/// Audio buffer latency in milliseconds: `frames` at
/// `sample_rate_hz`. 512 frames at 48 kHz is 10.67 ms.
pub fn audio_buffer_latency_ms21(frames: u64, sample_rate_hz: f64) -> Option<f64> {
    if frames > 1_000_000_000 || !positive21(sample_rate_hz, 10.0e6) {
        return None;
    }
    ok21(frames as f64 / sample_rate_hz * 1_000.0)
}

/// Sample frames in a duration at a sample rate.
pub fn audio_frames_for_ms21(duration_ms: f64, sample_rate_hz: f64) -> Option<f64> {
    if !nonnegative21(duration_ms, 1.0e12) || !positive21(sample_rate_hz, 10.0e6) {
        return None;
    }
    Some(duration_ms / 1_000.0 * sample_rate_hz)
}

/// Sample-clock drift in samples over `duration_secs` for a
/// clock off by `error_ppm` at `sample_rate_hz`: 50 ppm at
/// 48 kHz over an hour is 8,640 samples (180 ms).
pub fn sample_clock_drift_samples21(
    sample_rate_hz: f64,
    error_ppm: f64,
    duration_secs: f64,
) -> Option<f64> {
    if !positive21(sample_rate_hz, 10.0e6)
        || !finite_in21(error_ppm, -1.0e6, 1.0e6)
        || !nonnegative21(duration_secs, 1.0e12)
    {
        return None;
    }
    Some(sample_rate_hz * error_ppm / 1.0e6 * duration_secs)
}

/// Seconds until two sample clocks differing by
/// `relative_ppm` slip by one whole sample at
/// `sample_rate_hz`.
pub fn secs_per_sample_slip21(sample_rate_hz: f64, relative_ppm: f64) -> Option<f64> {
    if !positive21(sample_rate_hz, 10.0e6) || !finite_in21(relative_ppm, -1.0e6, 1.0e6) {
        return None;
    }
    if relative_ppm == 0.0 {
        return None;
    }
    ok21(1.0 / (sample_rate_hz * relative_ppm.abs() / 1.0e6))
}

/// PCM bitrate in bits per second:
/// `sample_rate * bits * channels`. CD audio is
/// 1,411,200 bit/s.
pub fn pcm_bitrate21(sample_rate_hz: f64, bits_per_sample: u32, channels: u32) -> Option<f64> {
    if !positive21(sample_rate_hz, 10.0e6)
        || !(1..=64).contains(&bits_per_sample)
        || !(1..=256).contains(&channels)
    {
        return None;
    }
    Some(sample_rate_hz * bits_per_sample as f64 * channels as f64)
}

/// Nyquist frequency, half the sample rate.
pub fn nyquist_hz21(sample_rate_hz: f64) -> Option<f64> {
    positive21(sample_rate_hz, 10.0e6).then_some(sample_rate_hz / 2.0)
}

/// Output frame count when resampling `input_frames` from
/// one rate to another.
pub fn resampled_frames21(input_frames: u64, from_rate_hz: f64, to_rate_hz: f64) -> Option<f64> {
    if input_frames > 1_000_000_000_000
        || !positive21(from_rate_hz, 10.0e6)
        || !positive21(to_rate_hz, 10.0e6)
    {
        return None;
    }
    ok21(input_frames as f64 * to_rate_hz / from_rate_hz)
}

/// Video frame duration in milliseconds at `fps`.
pub fn frame_duration_ms21(fps: f64) -> Option<f64> {
    if !positive21(fps, 10_000.0) {
        return None;
    }
    // Subnormal fps overflowed the duration to inf and
    // poisoned the whole frame-timing cluster (proof 23).
    ok21(1_000.0 / fps)
}

/// Exposure time in milliseconds from shutter angle:
/// `angle / 360` of the frame duration. 180 degrees at
/// 24 fps is 20.83 ms (the classic 1/48 s).
pub fn shutter_exposure_ms21(shutter_angle_deg: f64, fps: f64) -> Option<f64> {
    if !finite_in21(shutter_angle_deg, 0.0, 360.0) {
        return None;
    }
    ok21(shutter_angle_deg / 360.0 * frame_duration_ms21(fps)?)
}

/// Shutter angle from exposure time, the inverse.
pub fn shutter_angle_deg21(exposure_ms: f64, fps: f64) -> Option<f64> {
    if !nonnegative21(exposure_ms, 1.0e9) {
        return None;
    }
    let angle = exposure_ms / frame_duration_ms21(fps)? * 360.0;
    finite_in21(angle, 0.0, 360.0).then_some(angle)
}

/// Field counts per film frame in 3:2 pulldown: four film
/// frames at 23.976 fps become five video frames at
/// 29.97 fps with field pattern 2, 3, 2, 3.
pub const PULLDOWN_FIELDS21: [u32; 4] = [2, 3, 2, 3];

/// Video frame rate after 3:2 pulldown of a film rate:
/// `film_fps * 5 / 4` (23.976 becomes 29.97).
pub fn pulldown_video_fps21(film_fps: f64) -> Option<f64> {
    positive21(film_fps, 10_000.0).then_some(film_fps * 5.0 / 4.0)
}

/// Milliseconds until the next vsync at `refresh_hz`, given
/// `phase_ms` elapsed since the last one.
pub fn ms_until_vsync21(refresh_hz: f64, phase_ms: f64) -> Option<f64> {
    let period = frame_duration_ms21(refresh_hz)?;
    if !nonnegative21(phase_ms, 1.0e9) {
        return None;
    }
    let into = phase_ms.rem_euclid(period);
    ok21(if into == 0.0 { 0.0 } else { period - into })
}

/// Whole refresh intervals a render taking `render_ms`
/// spans at `refresh_hz` (1 means it fits in one frame;
/// 20 ms at 60 Hz spans 2, so it displays at 30 fps).
pub fn frame_intervals_spanned21(render_ms: f64, refresh_hz: f64) -> Option<u64> {
    if !positive21(render_ms, 1.0e9) {
        return None;
    }
    let period = frame_duration_ms21(refresh_hz)?;
    let intervals = (render_ms / period).ceil();
    if !intervals.is_finite() || intervals < 1.0 || intervals > u64::MAX as f64 {
        return None;
    }
    Some(intervals as u64)
}

/// Effective display frame rate when each frame takes
/// `render_ms` on a `refresh_hz` display.
pub fn effective_fps21(render_ms: f64, refresh_hz: f64) -> Option<f64> {
    let intervals = frame_intervals_spanned21(render_ms, refresh_hz)?;
    ok21(refresh_hz / intervals as f64)
}

/// Total input-lag budget in milliseconds: the sum of
/// component delays (poll, render queue, scanout, panel),
/// each validated.
pub fn input_lag_total_ms21(components_ms: &[f64]) -> Option<f64> {
    if components_ms.is_empty() || components_ms.len() > MAX_ITEMS21 {
        return None;
    }
    let mut total = 0.0;
    for &component in components_ms {
        if !nonnegative21(component, 10_000.0) {
            return None;
        }
        total += component;
    }
    Some(total)
}

/// 5G NR slot duration in milliseconds for numerology
/// `mu` (0..=5): `1 / 2^mu` ms, 14 symbols per slot.
pub fn nr_slot_duration_ms21(numerology: u32) -> Option<f64> {
    // Guard before shifting: then_some shifted eagerly
    // and panicked at numerology >= 32 (proof 23).
    if numerology > 5 {
        return None;
    }
    Some(1.0 / (1u32 << numerology) as f64)
}

/// 5G NR symbol duration in microseconds (slot / 14,
/// ignoring the longer first symbol's cyclic prefix).
pub fn nr_symbol_duration_us21(numerology: u32) -> Option<f64> {
    Some(nr_slot_duration_ms21(numerology)? * 1_000.0 / 14.0)
}

/// Subcarrier spacing in kHz for NR numerology `mu`:
/// `15 * 2^mu` kHz.
pub fn nr_subcarrier_spacing_khz21(numerology: u32) -> Option<f64> {
    if numerology > 5 {
        return None;
    }
    Some(15.0 * (1u32 << numerology) as f64)
}

// ---------- traffic-signal timing ----------

/// One signal phase's demand: critical-lane flow and its
/// saturation flow, vehicles per hour.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SignalPhase21 {
    /// Demand flow of the critical lane group, veh/h.
    pub flow_veh_h: f64,
    /// Saturation flow of the critical lane group, veh/h
    /// (about 1,900 per lane under ideal conditions).
    pub saturation_flow_veh_h: f64,
    /// Minimum green in seconds (pedestrian or safety).
    pub min_green_secs: f64,
}

impl SignalPhase21 {
    /// Flow ratio `y = flow / saturation flow`.
    pub fn flow_ratio21(&self) -> Option<f64> {
        if !nonnegative21(self.flow_veh_h, 1.0e6)
            || !positive21(self.saturation_flow_veh_h, 1.0e6)
            || !nonnegative21(self.min_green_secs, 600.0)
        {
            return None;
        }
        ok21(self.flow_veh_h / self.saturation_flow_veh_h)
    }
}

/// Webster optimum cycle length in seconds:
/// `C0 = (1.5 L + 5) / (1 - Y)`, with `lost_time_secs` the
/// total lost time per cycle and `Y` the sum of critical
/// flow ratios. `None` when `Y >= 1` (oversaturated: no
/// cycle length fixes it).
pub fn webster_cycle_secs21(lost_time_secs: f64, sum_flow_ratios: f64) -> Option<f64> {
    if !nonnegative21(lost_time_secs, 600.0) || !nonnegative21(sum_flow_ratios, 10.0) {
        return None;
    }
    if sum_flow_ratios >= 1.0 {
        return None;
    }
    Some((1.5 * lost_time_secs + 5.0) / (1.0 - sum_flow_ratios))
}

/// Effective green splits in seconds: the available green
/// `cycle - lost_time` shared in proportion to flow ratios,
/// then raised to each phase's minimum green with the
/// remainder re-shared among the rest (bounded iterations).
/// `None` when the minimums alone exceed the available
/// green.
pub fn green_splits_secs21(
    phases: &[SignalPhase21],
    cycle_secs: f64,
    lost_time_secs: f64,
) -> Option<Vec<f64>> {
    if phases.is_empty() || phases.len() > 64 {
        return None;
    }
    if !positive21(cycle_secs, 3_600.0) || !nonnegative21(lost_time_secs, cycle_secs) {
        return None;
    }
    let available = cycle_secs - lost_time_secs;
    let mut ratios = Vec::with_capacity(phases.len());
    let mut min_total = 0.0;
    for phase in phases {
        // Raw quotient, not flow_ratio21: an overflowing
        // ratio is rescaled in the log domain below
        // (proof 11), while flow_ratio21 itself now
        // refuses non-finite results (proof 23). Field
        // ranges still gate here.
        if !nonnegative21(phase.flow_veh_h, 1.0e6)
            || !positive21(phase.saturation_flow_veh_h, 1.0e6)
            || !nonnegative21(phase.min_green_secs, 600.0)
        {
            return None;
        }
        ratios.push(phase.flow_veh_h / phase.saturation_flow_veh_h);
        min_total += phase.min_green_secs;
    }
    if min_total > available {
        return None;
    }
    // Only the ratios' proportions matter. A flow ratio
    // can overflow f64 (huge flow, subnormal saturation
    // flow) or their sum can, turning shares into NaN;
    // rescale to a maximum of 1 in that case. Log-domain
    // rescaling when a ratio itself is not finite.
    let max_ratio = ratios.iter().copied().fold(0.0f64, f64::max);
    if !max_ratio.is_finite() {
        let log_ratios: Vec<f64> = phases
            .iter()
            .map(|phase| {
                if phase.flow_veh_h == 0.0 {
                    f64::NEG_INFINITY
                } else {
                    phase.flow_veh_h.ln() - phase.saturation_flow_veh_h.ln()
                }
            })
            .collect();
        let max_log = log_ratios.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        ratios = log_ratios
            .iter()
            .map(|log_ratio| (log_ratio - max_log).exp())
            .collect();
    } else if max_ratio > 1.0e100 {
        for ratio in &mut ratios {
            *ratio /= max_ratio;
        }
    }
    let mut greens = vec![0.0; phases.len()];
    let mut fixed = vec![false; phases.len()];
    let mut remaining = available;
    // Each pass fixes at least one phase at its minimum or
    // finishes, so phases.len() + 1 passes bound the loop.
    for _ in 0..=phases.len() {
        let ratio_sum: f64 = ratios
            .iter()
            .zip(&fixed)
            .filter(|(_, &is_fixed)| !is_fixed)
            .map(|(&ratio, _)| ratio)
            .sum();
        let unfixed = fixed.iter().filter(|&&is_fixed| !is_fixed).count();
        if unfixed == 0 {
            break;
        }
        let mut changed = false;
        for i in 0..phases.len() {
            if fixed[i] {
                continue;
            }
            let share = if ratio_sum > 0.0 {
                remaining * ratios[i] / ratio_sum
            } else {
                remaining / unfixed as f64
            };
            greens[i] = share;
            if share < phases[i].min_green_secs {
                greens[i] = phases[i].min_green_secs;
                fixed[i] = true;
                remaining -= phases[i].min_green_secs;
                changed = true;
            }
        }
        if !changed {
            break;
        }
        if remaining < -1.0e-9 {
            return None;
        }
    }
    Some(greens)
}

/// Lane-group capacity in veh/h: `s * g / C`.
pub fn lane_capacity_veh_h21(
    saturation_flow_veh_h: f64,
    green_secs: f64,
    cycle_secs: f64,
) -> Option<f64> {
    if !positive21(saturation_flow_veh_h, 1.0e6)
        || !nonnegative21(green_secs, 3_600.0)
        || !positive21(cycle_secs, 3_600.0)
        || green_secs > cycle_secs
    {
        return None;
    }
    Some(saturation_flow_veh_h * green_secs / cycle_secs)
}

/// Degree of saturation `x = flow / capacity`. Above 1 the
/// queue grows cycle over cycle.
pub fn degree_of_saturation21(flow_veh_h: f64, capacity_veh_h: f64) -> Option<f64> {
    if !nonnegative21(flow_veh_h, 1.0e6) || !positive21(capacity_veh_h, 1.0e6) {
        return None;
    }
    ok21(flow_veh_h / capacity_veh_h)
}

/// HCM uniform delay in seconds per vehicle:
/// `d1 = 0.5 C (1 - g/C)^2 / (1 - min(1,x) g/C)`.
pub fn uniform_delay_secs21(cycle_secs: f64, green_secs: f64, degree_x: f64) -> Option<f64> {
    if !positive21(cycle_secs, 3_600.0)
        || !nonnegative21(green_secs, cycle_secs)
        || !nonnegative21(degree_x, 100.0)
    {
        return None;
    }
    let green_ratio = green_secs / cycle_secs;
    let denominator = 1.0 - degree_x.min(1.0) * green_ratio;
    if denominator <= 0.0 {
        return None;
    }
    Some(0.5 * cycle_secs * (1.0 - green_ratio).powi(2) / denominator)
}

/// HCM incremental delay in seconds per vehicle:
/// `d2 = 900 T [ (x-1) + sqrt((x-1)^2 + 8 k I x / (c T)) ]`
/// with analysis period `period_hours` (0.25 typical),
/// controller factor `k` (0.5 pretimed) and upstream
/// filtering `i_factor` (1.0 isolated), capacity `c` veh/h.
pub fn incremental_delay_secs21(
    degree_x: f64,
    capacity_veh_h: f64,
    period_hours: f64,
    k_factor: f64,
    i_factor: f64,
) -> Option<f64> {
    if !nonnegative21(degree_x, 100.0)
        || !positive21(capacity_veh_h, 1.0e6)
        || !positive21(period_hours, 24.0)
        || !positive21(k_factor, 10.0)
        || !positive21(i_factor, 10.0)
    {
        return None;
    }
    let term = 8.0 * k_factor * i_factor * degree_x / (capacity_veh_h * period_hours);
    ok21(900.0 * period_hours * ((degree_x - 1.0) + ((degree_x - 1.0).powi(2) + term).sqrt()))
}

/// Signalised-intersection level of service by control
/// delay (HCM thresholds: A at most 10 s, then 20/35/55/80).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelOfService21 {
    /// At most 10 s/veh.
    A,
    /// At most 20 s/veh.
    B,
    /// At most 35 s/veh.
    C,
    /// At most 55 s/veh.
    D,
    /// At most 80 s/veh.
    E,
    /// Over 80 s/veh.
    F,
}

/// Level of service for a control delay in seconds.
pub fn level_of_service21(delay_secs: f64) -> Option<LevelOfService21> {
    if !nonnegative21(delay_secs, 1.0e9) {
        return None;
    }
    Some(if delay_secs <= 10.0 {
        LevelOfService21::A
    } else if delay_secs <= 20.0 {
        LevelOfService21::B
    } else if delay_secs <= 35.0 {
        LevelOfService21::C
    } else if delay_secs <= 55.0 {
        LevelOfService21::D
    } else if delay_secs <= 80.0 {
        LevelOfService21::E
    } else {
        LevelOfService21::F
    })
}

/// A computed signal timing plan.
#[derive(Debug, Clone, PartialEq)]
pub struct SignalPlan21 {
    /// Cycle length, seconds.
    pub cycle_secs: f64,
    /// Effective green per phase, seconds.
    pub greens_secs: Vec<f64>,
    /// Degree of saturation per phase.
    pub degrees_x: Vec<f64>,
    /// Control delay (uniform + incremental) per phase,
    /// seconds per vehicle.
    pub delays_secs: Vec<f64>,
    /// Flow-weighted mean delay, seconds per vehicle.
    pub weighted_delay_secs: f64,
    /// Level of service at the weighted delay.
    pub level_of_service: LevelOfService21,
}

/// Build a timing plan: Webster cycle (clamped to
/// `[min_cycle, max_cycle]`), proportional greens with
/// minimums, capacities, HCM delays at the standard
/// 15-minute period, pretimed and isolated.
pub fn signal_plan21(
    phases: &[SignalPhase21],
    lost_time_secs: f64,
    min_cycle_secs: f64,
    max_cycle_secs: f64,
) -> Option<SignalPlan21> {
    if phases.is_empty() || phases.len() > 64 {
        return None;
    }
    if !positive21(min_cycle_secs, 3_600.0)
        || !positive21(max_cycle_secs, 3_600.0)
        || min_cycle_secs > max_cycle_secs
    {
        return None;
    }
    let mut sum_y = 0.0;
    for phase in phases {
        sum_y += phase.flow_ratio21()?;
    }
    let webster = webster_cycle_secs21(lost_time_secs, sum_y)?;
    let cycle = webster.clamp(min_cycle_secs, max_cycle_secs);
    let greens = green_splits_secs21(phases, cycle, lost_time_secs)?;
    let mut degrees = Vec::with_capacity(phases.len());
    let mut delays = Vec::with_capacity(phases.len());
    let mut weighted = 0.0;
    let mut flow_total = 0.0;
    for (phase, &green) in phases.iter().zip(&greens) {
        let capacity = lane_capacity_veh_h21(phase.saturation_flow_veh_h, green, cycle)?;
        let x = degree_of_saturation21(phase.flow_veh_h, capacity)?;
        let delay = uniform_delay_secs21(cycle, green, x)?
            + incremental_delay_secs21(x, capacity, 0.25, 0.5, 1.0)?;
        degrees.push(x);
        delays.push(delay);
        weighted += delay * phase.flow_veh_h;
        flow_total += phase.flow_veh_h;
    }
    let weighted_delay = if flow_total > 0.0 {
        weighted / flow_total
    } else {
        delays.iter().sum::<f64>() / delays.len() as f64
    };
    Some(SignalPlan21 {
        cycle_secs: cycle,
        greens_secs: greens,
        degrees_x: degrees,
        delays_secs: delays,
        weighted_delay_secs: weighted_delay,
        level_of_service: level_of_service21(weighted_delay)?,
    })
}

/// Yellow (amber) interval in seconds by the kinematic
/// formula: `reaction + v / (2 (a + g * grade))`, with
/// speed in m/s, comfortable deceleration `decel_m_s2`
/// (3.0 typical), reaction 1.0 s typical, grade as a
/// fraction (positive uphill helps stopping).
pub fn yellow_interval_secs21(
    speed_m_s: f64,
    reaction_secs: f64,
    decel_m_s2: f64,
    grade_fraction: f64,
) -> Option<f64> {
    if !positive21(speed_m_s, 100.0)
        || !nonnegative21(reaction_secs, 10.0)
        || !positive21(decel_m_s2, 20.0)
        || !finite_in21(grade_fraction, -0.5, 0.5)
    {
        return None;
    }
    let effective = decel_m_s2 + 9.806_65 * grade_fraction;
    if effective <= 0.0 {
        return None;
    }
    Some(reaction_secs + speed_m_s / (2.0 * effective))
}

/// All-red clearance interval in seconds:
/// `(crossing_width + vehicle_length) / speed`.
pub fn all_red_interval_secs21(
    crossing_width_m: f64,
    vehicle_length_m: f64,
    speed_m_s: f64,
) -> Option<f64> {
    if !nonnegative21(crossing_width_m, 1_000.0)
        || !nonnegative21(vehicle_length_m, 100.0)
        || !positive21(speed_m_s, 100.0)
    {
        return None;
    }
    Some((crossing_width_m + vehicle_length_m) / speed_m_s)
}

/// Pedestrian clearance interval in seconds:
/// `crossing_width / walking_speed` (1.07 m/s is the
/// MUTCD design speed).
pub fn pedestrian_clearance_secs21(crossing_width_m: f64, walking_speed_m_s: f64) -> Option<f64> {
    if !nonnegative21(crossing_width_m, 1_000.0) || !positive21(walking_speed_m_s, 10.0) {
        return None;
    }
    Some(crossing_width_m / walking_speed_m_s)
}

/// Minimum pedestrian phase: WALK interval plus clearance.
pub fn pedestrian_phase_secs21(
    walk_secs: f64,
    crossing_width_m: f64,
    walking_speed_m_s: f64,
) -> Option<f64> {
    if !nonnegative21(walk_secs, 600.0) {
        return None;
    }
    Some(walk_secs + pedestrian_clearance_secs21(crossing_width_m, walking_speed_m_s)?)
}

/// Dilemma-zone bounds in metres from the stop line at
/// yellow onset: a driver closer than `clearing` can clear
/// legally through yellow plus all-red; farther than
/// `stopping` can stop comfortably. When `stopping` exceeds
/// `clearing` the gap between them is the dilemma zone.
/// Returns `(clearing_distance, stopping_distance)`.
pub fn dilemma_zone_m21(
    speed_m_s: f64,
    yellow_secs: f64,
    all_red_secs: f64,
    crossing_width_m: f64,
    vehicle_length_m: f64,
    reaction_secs: f64,
    decel_m_s2: f64,
) -> Option<(f64, f64)> {
    if !positive21(speed_m_s, 100.0)
        || !nonnegative21(yellow_secs, 60.0)
        || !nonnegative21(all_red_secs, 60.0)
        || !nonnegative21(crossing_width_m, 1_000.0)
        || !nonnegative21(vehicle_length_m, 100.0)
        || !nonnegative21(reaction_secs, 10.0)
        || !positive21(decel_m_s2, 20.0)
    {
        return None;
    }
    let clearing = speed_m_s * (yellow_secs + all_red_secs) - crossing_width_m - vehicle_length_m;
    let stopping = speed_m_s * reaction_secs + speed_m_s * speed_m_s / (2.0 * decel_m_s2);
    Some((clearing, stopping))
}

/// Coordination offset in seconds: travel time over
/// `distance_m` at `speed_m_s`, folded into the cycle.
pub fn coordination_offset_secs21(distance_m: f64, speed_m_s: f64, cycle_secs: f64) -> Option<f64> {
    if !nonnegative21(distance_m, 1.0e6)
        || !positive21(speed_m_s, 100.0)
        || !positive21(cycle_secs, 3_600.0)
    {
        return None;
    }
    let travel = distance_m / speed_m_s;
    if !travel.is_finite() {
        return None;
    }
    let offset = travel.rem_euclid(cycle_secs);
    offset.is_finite().then_some(offset)
}

/// Deterministic (fluid) queue at the end of red: arrivals
/// at `arrival_veh_h` over `red_secs`, in vehicles.
pub fn queue_at_end_of_red21(arrival_veh_h: f64, red_secs: f64) -> Option<f64> {
    if !nonnegative21(arrival_veh_h, 1.0e6) || !nonnegative21(red_secs, 3_600.0) {
        return None;
    }
    Some(arrival_veh_h / 3_600.0 * red_secs)
}

/// Seconds of green to clear a standing queue of
/// `queue_veh` while arrivals continue: queue discharges
/// at saturation flow, net rate `s - q`. `None` when
/// arrivals match or exceed saturation (never clears).
pub fn queue_clearance_secs21(
    queue_veh: f64,
    arrival_veh_h: f64,
    saturation_flow_veh_h: f64,
) -> Option<f64> {
    if !nonnegative21(queue_veh, 1.0e6)
        || !nonnegative21(arrival_veh_h, 1.0e6)
        || !positive21(saturation_flow_veh_h, 1.0e6)
        || arrival_veh_h >= saturation_flow_veh_h
    {
        return None;
    }
    Some(queue_veh / ((saturation_flow_veh_h - arrival_veh_h) / 3_600.0))
}

/// Residual queue after one cycle in the fluid model:
/// arrivals over the cycle minus discharge capacity during
/// green, floored at zero and added to any starting queue.
pub fn residual_queue_veh21(
    starting_queue_veh: f64,
    arrival_veh_h: f64,
    saturation_flow_veh_h: f64,
    green_secs: f64,
    cycle_secs: f64,
) -> Option<f64> {
    if !nonnegative21(starting_queue_veh, 1.0e6)
        || !nonnegative21(arrival_veh_h, 1.0e6)
        || !positive21(saturation_flow_veh_h, 1.0e6)
        || !nonnegative21(green_secs, 3_600.0)
        || !positive21(cycle_secs, 3_600.0)
        || green_secs > cycle_secs
    {
        return None;
    }
    let arrivals = arrival_veh_h / 3_600.0 * cycle_secs;
    let discharged = saturation_flow_veh_h / 3_600.0 * green_secs;
    Some((starting_queue_veh + arrivals - discharged).max(0.0))
}

/// Gap-acceptance capacity of a minor stream in veh/h
/// (Tanner/Harders): conflicting flow `conflicting_veh_h`,
/// critical gap `critical_gap_secs`, follow-up time
/// `follow_up_secs`. With no conflicting flow the capacity
/// is the follow-up limit `3600 / follow_up`.
pub fn gap_acceptance_capacity_veh_h21(
    conflicting_veh_h: f64,
    critical_gap_secs: f64,
    follow_up_secs: f64,
) -> Option<f64> {
    if !nonnegative21(conflicting_veh_h, 1.0e6)
        || !positive21(critical_gap_secs, 60.0)
        || !positive21(follow_up_secs, 60.0)
        || follow_up_secs >= critical_gap_secs + 60.0
    {
        return None;
    }
    if conflicting_veh_h == 0.0 {
        return Some(3_600.0 / follow_up_secs);
    }
    let q = conflicting_veh_h;
    let numerator = q * (-q * critical_gap_secs / 3_600.0).exp();
    // -expm1(-x), not 1 - exp(-x): the latter cancels
    // at tiny conflicting flow (proof round 12).
    let denominator = -(-q * follow_up_secs / 3_600.0).exp_m1();
    if denominator <= 0.0 {
        return None;
    }
    Some(numerator / denominator)
}

/// Start-up lost time estimate: sum over the first
/// `headways_secs` discharge headways of the excess over
/// the saturation headway `3600 / saturation_flow`.
pub fn startup_lost_time_secs21(headways_secs: &[f64], saturation_flow_veh_h: f64) -> Option<f64> {
    if headways_secs.is_empty() || headways_secs.len() > MAX_ITEMS21 {
        return None;
    }
    if !positive21(saturation_flow_veh_h, 1.0e6) {
        return None;
    }
    let saturation_headway = 3_600.0 / saturation_flow_veh_h;
    let mut lost = 0.0;
    for &headway in headways_secs {
        if !nonnegative21(headway, 600.0) {
            return None;
        }
        lost += (headway - saturation_headway).max(0.0);
    }
    Some(lost)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(actual: f64, expected: f64, tolerance: f64) {
        assert!(
            (actual - expected).abs() <= tolerance,
            "expected {expected} +- {tolerance}, got {actual}"
        );
    }

    #[test]
    fn gamma_known_values() {
        close(gamma21(1.0).unwrap(), 1.0, 1.0e-12);
        close(gamma21(5.0).unwrap(), 24.0, 1.0e-9);
        close(gamma21(0.5).unwrap(), std::f64::consts::PI.sqrt(), 1.0e-12);
        close(gamma21(1.5).unwrap(), 0.886_226_925, 1.0e-9);
        assert_eq!(gamma21(0.0), None);
        assert_eq!(gamma21(-2.0), None);
        assert_eq!(gamma21(f64::NAN), None);
        assert_eq!(gamma21(1.0e6), None);
    }

    #[test]
    fn crab_pulsar_spin_down() {
        let crab = pulsar_by_name21(" crab ").unwrap();
        let state = pulsar_state21(crab.period_secs, crab.pdot).unwrap();
        // Characteristic age about 1,260 yr, field 3.8e12 G.
        close(state.characteristic_age_years, 1_257.0, 15.0);
        close(state.surface_field_gauss / 1.0e12, 3.78, 0.05);
        // Spin-down luminosity about 4.5e31 W.
        close(state.spindown_luminosity_w / 1.0e31, 4.5, 0.2);
        // Light cylinder: c * 0.0334 / 2pi, about 1,590 km.
        close(state.light_cylinder_m / 1_000.0, 1_593.0, 5.0);
        assert!(state.death_parameter > 1.0);
        assert_eq!(pulsar_by_name21("nope"), None);
        assert_eq!(pulsar_by_name21(&"x".repeat(MAX_TEXT21 + 1)), None);
    }

    #[test]
    fn millisecond_pulsar_is_old_and_weak_field() {
        let entry = pulsar_by_name21("B1937+21").unwrap();
        let state = pulsar_state21(entry.period_secs, entry.pdot).unwrap();
        // Recycled pulsars: Gyr characteristic ages, 1e8 G.
        assert!(state.characteristic_age_years > 1.0e8);
        assert!(state.surface_field_gauss < 1.0e10);
        for entry in PULSAR_CATALOGUE21 {
            assert!(pulsar_state21(entry.period_secs, entry.pdot).is_some());
        }
    }

    #[test]
    fn braking_index_round_trip() {
        let (p, pdot) = (0.033_392, 4.21e-13);
        // Pure dipole (n = 3) needs Pddot = -Pdot^2 / P.
        let pddot = -pdot * pdot / p;
        close(pulsar_braking_index21(p, pdot, pddot).unwrap(), 3.0, 1.0e-9);
        // Crab-like n = 2.5.
        let pddot25 = (2.0 - 2.5) * pdot * pdot / p;
        close(
            pulsar_braking_index21(p, pdot, pddot25).unwrap(),
            2.5,
            1.0e-9,
        );
        assert_eq!(pulsar_braking_index21(p, 0.0, pddot), None);
    }

    #[test]
    fn period_evolution_and_age() {
        let (p, pdot) = (1.0, 1.0e-15);
        let tau_c = pulsar_characteristic_age_years21(p, pdot).unwrap();
        // At n = 3 after one characteristic age, P grows by
        // sqrt(2); Pdot falls by sqrt(2).
        let later = pulsar_period_after_years21(p, pdot, tau_c, 3.0).unwrap();
        close(later, std::f64::consts::SQRT_2, 1.0e-9);
        let later_pdot = pulsar_pdot_after_years21(p, pdot, tau_c, 3.0).unwrap();
        close(later_pdot, pdot / std::f64::consts::SQRT_2, 1.0e-24);
        // Age at n = 3, birth period 0, is the characteristic
        // age; at n = 2.5 it is 4/3 of it.
        close(
            pulsar_age_for_braking21(p, pdot, 3.0, 0.0).unwrap(),
            tau_c,
            1.0,
        );
        close(
            pulsar_age_for_braking21(p, pdot, 2.5, 0.0).unwrap(),
            tau_c * 4.0 / 3.0,
            1.0,
        );
        // A birth period close to today's makes it young.
        assert!(pulsar_age_for_braking21(p, pdot, 3.0, 0.99).unwrap() < tau_c * 0.03);
        // n = 1 exponential growth.
        let grown = pulsar_period_after_years21(p, pdot, tau_c, 1.0).unwrap();
        close(grown, (0.5_f64).exp(), 1.0e-9);
        assert_eq!(pulsar_age_for_braking21(p, pdot, 0.5, 0.0), None);
        assert_eq!(pulsar_period_after_years21(p, pdot, -1.0, 3.0), None);
    }

    #[test]
    fn pulse_phase_and_toa() {
        // Period 0.5 s from epoch 1000: at 1001 phase repeats.
        close(
            pulsar_phase21(1_001, 1_000, 0.5, 0.25).unwrap(),
            0.25,
            1.0e-12,
        );
        close(pulsar_phase21(999, 1_000, 0.5, 0.0).unwrap(), 0.0, 1.0e-12);
        close(
            pulsar_next_pulse_unix21(1_001, 1_000, 0.5).unwrap(),
            1_001.0,
            1.0e-12,
        );
        close(
            pulsar_next_pulse_unix21(1_002, 1_000, 0.7).unwrap(),
            1_002.1,
            1.0e-9,
        );
        // Residuals wrap into (-P/2, P/2].
        close(
            pulse_toa_residual_secs21(10.4, 10.0, 0.5).unwrap(),
            -0.1,
            1.0e-12,
        );
        close(
            pulse_toa_residual_secs21(9.9, 10.0, 0.5).unwrap(),
            -0.1,
            1.0e-12,
        );
        assert_eq!(pulsar_phase21(i64::MIN, 0, 0.5, 0.0), None);
        assert_eq!(pulsar_next_pulse_unix21(0, i64::MAX, 0.5), None);
    }

    #[test]
    fn glitch_and_binary_delays() {
        // Half the jump decays with tau = 10 d; after long
        // times half persists.
        close(
            glitch_recovery21(1.0e-6, 0.5, 10.0, 0.0).unwrap(),
            1.0e-6,
            1.0e-18,
        );
        close(
            glitch_recovery21(1.0e-6, 0.5, 10.0, 1_000.0).unwrap(),
            5.0e-7,
            1.0e-15,
        );
        // Roemer delay peaks at phase 0.25.
        close(
            binary_roemer_delay_secs21(10.0, 0.25).unwrap(),
            10.0,
            1.0e-12,
        );
        close(binary_roemer_delay_secs21(10.0, 0.0).unwrap(), 0.0, 1.0e-12);
        // Shapiro: zero at quadrature, about 28 us at
        // conjunction for 1.4 Msun at i = 60 degrees.
        close(shapiro_delay_secs21(1.4, 60.0, 0.25).unwrap(), 0.0, 1.0e-15);
        let conjunction = shapiro_delay_secs21(1.4, 60.0, 0.0).unwrap();
        close(conjunction * 1.0e6, 27.7, 0.5);
        // Edge-on conjunction diverges in the point-mass
        // formula and is refused.
        assert_eq!(shapiro_delay_secs21(1.4, 90.0, 0.0), None);
        close(einstein_delay_secs21(0.004, 0.25).unwrap(), 0.004, 1.0e-15);
    }

    #[test]
    fn cepheid_and_rr_lyrae_distances() {
        close(cepheid_abs_mag21(10.0).unwrap(), -4.05, 1.0e-12);
        close(cepheid_abs_mag21(100.0).unwrap(), -6.48, 1.0e-12);
        // Modulus 19.05 -> about 64.6 kpc.
        let distance = cepheid_distance_pc21(10.0, 15.0, 0.0).unwrap();
        close(distance, 64_565.0, 100.0);
        // Extinction makes the same apparent magnitude closer.
        assert!(cepheid_distance_pc21(10.0, 15.0, 1.0).unwrap() < distance);
        close(distance_modulus21(10.0).unwrap(), 0.0, 1.0e-12);
        close(distance_modulus21(1.0e6).unwrap(), 25.0, 1.0e-12);
        close(distance_from_modulus_pc21(25.0).unwrap(), 1.0e6, 1.0);
        close(rr_lyrae_abs_mag21(-1.5).unwrap(), 0.585, 1.0e-12);
        assert_eq!(cepheid_distance_pc21(0.0, 15.0, 0.0), None);
    }

    #[test]
    fn stellar_lifetimes_and_roche() {
        close(main_sequence_lifetime_years21(1.0).unwrap(), 1.0e10, 1.0);
        close(main_sequence_lifetime_years21(10.0).unwrap(), 3.16e7, 1.0e5);
        assert!(main_sequence_lifetime_years21(0.5).unwrap() > 5.0e10);
        close(stellar_luminosity_solar21(1.0).unwrap(), 1.0, 1.0e-12);
        close(roche_lobe_fraction21(1.0).unwrap(), 0.379, 0.002);
        // Pulsation constant round trip.
        let q = pulsation_constant_days21(10.0, 0.001).unwrap();
        close(
            density_ratio_from_pulsation21(q, 10.0).unwrap(),
            0.001,
            1.0e-15,
        );
        assert_eq!(main_sequence_lifetime_years21(0.01), None);
    }

    #[test]
    fn planck_cosmology_known_values() {
        let cosmo = Cosmology21::planck21();
        close(hubble_time_gyr21(67.4).unwrap(), 14.51, 0.05);
        close(hubble_time_gyr21(70.0).unwrap(), 13.97, 0.05);
        close(hubble_distance_mpc21(67.4).unwrap(), 4_448.0, 5.0);
        close(
            critical_density_kg_m3_21(67.4).unwrap() / 1.0e-27,
            8.53,
            0.1,
        );
        let age = age_of_universe_gyr21(cosmo).unwrap();
        assert!((13.5..14.0).contains(&age), "age {age}");
        let lookback1 = lookback_time_gyr21(cosmo, 1.0).unwrap();
        assert!((7.5..8.2).contains(&lookback1), "lookback {lookback1}");
        close(
            age_at_redshift_gyr21(cosmo, 1.0).unwrap(),
            age - lookback1,
            0.01,
        );
        let comoving1 = comoving_distance_mpc21(cosmo, 1.0).unwrap();
        assert!(
            (3_200.0..3_600.0).contains(&comoving1),
            "comoving {comoving1}"
        );
        // Flat: transverse equals line-of-sight.
        close(
            transverse_comoving_distance_mpc21(cosmo, 1.0).unwrap(),
            comoving1,
            1.0,
        );
        close(
            luminosity_distance_mpc21(cosmo, 1.0).unwrap(),
            2.0 * comoving1,
            2.0,
        );
        close(
            angular_diameter_distance_mpc21(cosmo, 1.0).unwrap(),
            comoving1 / 2.0,
            1.0,
        );
        // Angular scale at z = 1 is about 8 kpc/arcsec.
        let scale = angular_scale_kpc_per_arcsec21(cosmo, 1.0).unwrap();
        assert!((7.0..9.0).contains(&scale), "scale {scale}");
    }

    #[test]
    fn einstein_de_sitter_exact() {
        let cosmo = Cosmology21::einstein_de_sitter21(70.0).unwrap();
        // Age is exactly 2/(3 H0).
        close(
            age_of_universe_gyr21(cosmo).unwrap(),
            2.0 / 3.0 * hubble_time_gyr21(70.0).unwrap(),
            0.01,
        );
        // Comoving distance to z = 1: 2 DH (1 - 1/sqrt2).
        let dh = hubble_distance_mpc21(70.0).unwrap();
        close(
            comoving_distance_mpc21(cosmo, 1.0).unwrap(),
            2.0 * dh * (1.0 - 1.0 / std::f64::consts::SQRT_2),
            2.0,
        );
        close(deceleration_parameter21(cosmo).unwrap(), 0.5, 1.0e-12);
        assert_eq!(acceleration_transition_redshift21(cosmo), None);
        assert_eq!(event_horizon_mpc21(cosmo), None);
    }

    #[test]
    fn cosmology_derived_quantities() {
        let cosmo = Cosmology21::planck21();
        close(expansion_rate_e21(cosmo, 0.0).unwrap(), 1.0, 1.0e-9);
        close(omega_m_at_redshift21(cosmo, 0.0).unwrap(), 0.315, 1.0e-9);
        assert!(omega_m_at_redshift21(cosmo, 10.0).unwrap() > 0.99);
        close(scale_factor21(1.0).unwrap(), 0.5, 1.0e-15);
        close(redshift_of_scale_factor21(0.5).unwrap(), 1.0, 1.0e-15);
        close(deceleration_parameter21(cosmo).unwrap(), -0.527, 0.01);
        let transition = acceleration_transition_redshift21(cosmo).unwrap();
        assert!((0.55..0.7).contains(&transition), "transition {transition}");
        let equality = matter_radiation_equality_redshift21(cosmo).unwrap();
        assert!(
            (3_000.0..3_800.0).contains(&equality),
            "equality {equality}"
        );
        // CMB: 2.725 K today, about 5.45 K at z = 1, and
        // recombination near 3,000 K at z about 1,100.
        close(cmb_temperature_k21(1.0, 2.725).unwrap(), 5.45, 1.0e-12);
        close(
            redshift_of_cmb_temperature21(3_000.0, 2.725).unwrap(),
            1_100.0,
            5.0,
        );
        // Horizons: particle about 14 Gpc, event about 5 Gpc.
        let particle = particle_horizon_mpc21(cosmo).unwrap();
        assert!(
            (13_000.0..15_500.0).contains(&particle),
            "particle {particle}"
        );
        let event = event_horizon_mpc21(cosmo).unwrap();
        assert!((4_000.0..6_000.0).contains(&event), "event {event}");
        // Redshift drift changes sign between z = 1 and z = 4.
        assert!(redshift_drift_cm_s_per_decade21(cosmo, 1.0).unwrap() > 0.0);
        assert!(redshift_drift_cm_s_per_decade21(cosmo, 4.0).unwrap() < 0.0);
        let fraction = age_fraction_at_redshift21(cosmo, 1.0).unwrap();
        assert!((0.35..0.5).contains(&fraction));
        // Distance modulus at z = 1 is about 44.1.
        let modulus = cosmology_distance_modulus21(cosmo, 1.0).unwrap();
        assert!((43.5..44.8).contains(&modulus), "modulus {modulus}");
        assert_eq!(age_at_redshift_gyr21(cosmo, -0.5), None);
        assert_eq!(comoving_distance_mpc21(cosmo, f64::INFINITY), None);
    }

    #[test]
    fn mm1_known_values() {
        let metrics = mm1_metrics21(8.0, 10.0).unwrap();
        close(metrics.utilisation, 0.8, 1.0e-12);
        close(metrics.mean_system_time, 0.5, 1.0e-12);
        close(metrics.mean_wait_time, 0.4, 1.0e-12);
        close(metrics.mean_in_system, 4.0, 1.0e-12);
        close(metrics.mean_in_queue, 3.2, 1.0e-12);
        assert_eq!(mm1_metrics21(10.0, 10.0), None);
        assert_eq!(mm1_metrics21(11.0, 10.0), None);
        // P(Wq > 0) = rho; decays with rate mu - lambda.
        close(mm1_prob_wait_over21(8.0, 10.0, 0.0).unwrap(), 0.8, 1.0e-12);
        close(
            mm1_prob_wait_over21(8.0, 10.0, 0.5).unwrap(),
            0.8 * (-1.0_f64).exp(),
            1.0e-12,
        );
        // Median wait: P(Wq > t) = 0.5.
        let median = mm1_wait_quantile21(8.0, 10.0, 0.5).unwrap();
        close(
            mm1_prob_wait_over21(8.0, 10.0, median).unwrap(),
            0.5,
            1.0e-12,
        );
        // Below the idle probability the quantile is zero.
        close(mm1_wait_quantile21(8.0, 10.0, 0.1).unwrap(), 0.0, 0.0);
    }

    #[test]
    fn erlang_b_and_c_known_values() {
        close(erlang_b21(0, 5.0).unwrap(), 1.0, 1.0e-15);
        close(erlang_b21(1, 1.0).unwrap(), 0.5, 1.0e-15);
        close(erlang_b21(2, 1.0).unwrap(), 0.2, 1.0e-15);
        // Erlang C at one server is rho.
        close(erlang_c21(1, 0.8).unwrap(), 0.8, 1.0e-12);
        close(erlang_c21(2, 1.0).unwrap(), 1.0 / 3.0, 1.0e-12);
        assert_eq!(erlang_c21(2, 2.0), None);
        assert_eq!(erlang_b21(MAX_SERVERS21 + 1, 1.0), None);
        // Trunks for 1% blocking at 10 erlangs: 18 (standard
        // Erlang B tables).
        assert_eq!(trunks_for_blocking21(10.0, 0.01), Some(18));
        assert!(erlang_b21(18, 10.0).unwrap() <= 0.01);
        assert!(erlang_b21(17, 10.0).unwrap() > 0.01);
    }

    #[test]
    fn mmc_and_staffing() {
        // One server reduces to M/M/1.
        let one = mmc_metrics21(8.0, 10.0, 1).unwrap();
        let mm1 = mm1_metrics21(8.0, 10.0).unwrap();
        close(one.mean_wait_time, mm1.mean_wait_time, 1.0e-12);
        // More servers, less wait at the same per-server rate.
        let many = mmc_metrics21(8.0, 10.0, 4).unwrap();
        assert!(many.mean_wait_time < one.mean_wait_time);
        assert!(many.prob_wait < one.prob_wait);
        // Service level is monotone in servers and in t.
        let level = mmc_service_level21(80.0, 10.0, 10, 0.1).unwrap();
        assert!((0.0..1.0).contains(&level));
        assert!(mmc_service_level21(80.0, 10.0, 12, 0.1).unwrap() > level);
        assert!(mmc_service_level21(80.0, 10.0, 10, 1.0).unwrap() > level);
        // Staffing search finds the first count meeting 90%
        // answered within 0.1 time units.
        let servers = servers_for_service_level21(80.0, 10.0, 0.1, 0.9).unwrap();
        assert!(mmc_service_level21(80.0, 10.0, servers, 0.1).unwrap() >= 0.9);
        assert!(mmc_service_level21(80.0, 10.0, servers - 1, 0.1).unwrap() < 0.9);
        // Wait quantile inverts the service level.
        let q = mmc_wait_quantile21(80.0, 10.0, 10, 0.9).unwrap();
        close(mmc_service_level21(80.0, 10.0, 10, q).unwrap(), 0.9, 1.0e-9);
        // Square-root staffing: R = 100, beta = 1 -> 110.
        assert_eq!(sqrt_staffing21(100.0, 1.0), Some(110));
        assert_eq!(sqrt_staffing21(100.0, 0.0), Some(100));
        close(offered_load_erlangs21(80.0, 10.0).unwrap(), 8.0, 1.0e-12);
    }

    #[test]
    fn mg1_kingman_and_little() {
        // Deterministic service halves the M/M/1 wait.
        close(md1_mean_wait21(8.0, 10.0).unwrap(), 0.2, 1.0e-12);
        // Exponential service (variance = mean^2) reproduces
        // M/M/1 through Pollaczek-Khinchine.
        close(mg1_mean_wait21(8.0, 0.1, 0.01).unwrap(), 0.4, 1.0e-12);
        // Kingman with ca2 = cs2 = 1 is exact for M/M/1.
        close(
            kingman_mean_wait21(8.0, 0.1, 1.0, 1.0).unwrap(),
            0.4,
            1.0e-12,
        );
        // Allen-Cunneen with unit variabilities is M/M/c.
        let mmc = mmc_metrics21(80.0, 10.0, 10).unwrap();
        close(
            allen_cunneen_mean_wait21(80.0, 10.0, 10, 1.0, 1.0).unwrap(),
            mmc.mean_wait_time,
            1.0e-15,
        );
        close(littles_law_number21(8.0, 0.5).unwrap(), 4.0, 1.0e-12);
        close(littles_law_time21(4.0, 8.0).unwrap(), 0.5, 1.0e-12);
        assert_eq!(mg1_mean_wait21(10.0, 0.1, 0.0), None);
    }

    #[test]
    fn finite_capacity_and_priorities() {
        // rho = 1, K = 3: uniform states, blocking 1/4.
        let uniform = mm1k_metrics21(10.0, 10.0, 3).unwrap();
        close(uniform.blocking_prob, 0.25, 1.0e-12);
        close(uniform.mean_in_system, 1.5, 1.0e-12);
        // Light load: almost no blocking, near M/M/1 means.
        let light = mm1k_metrics21(8.0, 10.0, 50).unwrap();
        assert!(light.blocking_prob < 1.0e-4);
        close(light.mean_in_system, 4.0, 0.05);
        // Overload still has a steady state, mostly full.
        let heavy = mm1k_metrics21(20.0, 10.0, 5).unwrap();
        assert!(heavy.blocking_prob > 0.4);
        assert!(heavy.mean_in_system > 4.0);
        // Priorities: two classes, high priority waits less
        // than the pooled FIFO wait, low waits more.
        let classes = [
            PriorityClass21 {
                arrival: 2.0,
                service_mean: 0.1,
                service_second_moment: 0.02,
            },
            PriorityClass21 {
                arrival: 6.0,
                service_mean: 0.1,
                service_second_moment: 0.02,
            },
        ];
        let waits = priority_mean_waits21(&classes).unwrap();
        // W0 = 0.5 * 8 * 0.02 = 0.08; sigma = (0.2, 0.8).
        close(waits[0], 0.08 / (1.0 * 0.8), 1.0e-12);
        close(waits[1], 0.08 / (0.8 * 0.2), 1.0e-12);
        assert!(waits[0] < 0.4 && waits[1] > 0.4);
        assert_eq!(priority_mean_waits21(&[]), None);
        close(
            processor_sharing_response21(1.0, 0.8).unwrap(),
            5.0,
            1.0e-12,
        );
        assert_eq!(processor_sharing_response21(1.0, 1.0), None);
    }

    #[test]
    fn weibull_known_values() {
        let life = Weibull21::new21(2.0, 100.0).unwrap();
        // CDF at eta is 1 - 1/e for every beta.
        close(
            life.cdf21(100.0).unwrap(),
            1.0 - 1.0 / std::f64::consts::E,
            1.0e-12,
        );
        close(
            life.survival21(100.0).unwrap(),
            1.0 / std::f64::consts::E,
            1.0e-12,
        );
        close(life.mean21().unwrap(), 88.62, 0.01);
        close(life.median21().unwrap(), 83.26, 0.01);
        close(life.mode21().unwrap(), 70.71, 0.01);
        // Hazard at eta is beta/eta.
        close(life.hazard21(100.0).unwrap(), 0.02, 1.0e-15);
        // Quantile inverts CDF; median matches quantile(0.5).
        close(
            life.quantile21(0.5).unwrap(),
            life.median21().unwrap(),
            1.0e-9,
        );
        close(
            life.cdf21(life.quantile21(0.9).unwrap()).unwrap(),
            0.9,
            1.0e-12,
        );
        // PDF integrates the hazard times survival; spot value.
        close(
            life.pdf21(100.0).unwrap(),
            0.02 / std::f64::consts::E,
            1.0e-12,
        );
        // Variance: eta^2 (Gamma(2) - Gamma(1.5)^2).
        close(life.variance21().unwrap(), 2_146.0, 2.0);
        // Beta = 1 is exponential: mean = median / ln2 = eta,
        // constant hazard, mode 0.
        let exponential = Weibull21::new21(1.0, 50.0).unwrap();
        close(exponential.mean21().unwrap(), 50.0, 1.0e-9);
        close(exponential.hazard21(10.0).unwrap(), 0.02, 1.0e-15);
        close(exponential.hazard21(40.0).unwrap(), 0.02, 1.0e-15);
        close(exponential.mode21().unwrap(), 0.0, 0.0);
        assert_eq!(Weibull21::new21(0.0, 100.0), None);
        assert_eq!(life.cdf21(-1.0), None);
        assert_eq!(life.quantile21(1.0), None);
    }

    #[test]
    fn conditional_survival_and_burn_in() {
        // Wear-out (beta > 1): surviving to 50 makes the next
        // 50 less likely than a fresh 50.
        let wear = Weibull21::new21(2.0, 100.0).unwrap();
        let (with, without) = burn_in_benefit21(wear, 50.0, 50.0).unwrap();
        assert!(with < without);
        // Infant mortality (beta < 1): burn-in helps.
        let infant = Weibull21::new21(0.5, 100.0).unwrap();
        let (with, without) = burn_in_benefit21(infant, 50.0, 50.0).unwrap();
        assert!(with > without);
        // Exponential is memoryless.
        let exponential = Weibull21::new21(1.0, 100.0).unwrap();
        close(
            exponential.conditional_survival21(500.0, 50.0).unwrap(),
            exponential.survival21(50.0).unwrap(),
            1.0e-12,
        );
        // Expected failures under minimal repair.
        close(wear.expected_failures21(0.0, 100.0).unwrap(), 1.0, 1.0e-12);
        close(
            wear.expected_failures21(100.0, 200.0).unwrap(),
            3.0,
            1.0e-12,
        );
        assert_eq!(wear.expected_failures21(200.0, 100.0), None);
    }

    #[test]
    fn fit_availability_and_nines() {
        close(fit_from_mtbf_hours21(1.0e6).unwrap(), 1_000.0, 1.0e-9);
        close(mtbf_hours_from_fit21(1_000.0).unwrap(), 1.0e6, 1.0);
        close(mtbf_estimate21(100_000.0, 4).unwrap(), 25_000.0, 1.0e-9);
        assert_eq!(mtbf_estimate21(100_000.0, 0), None);
        close(availability21(999.0, 1.0).unwrap(), 0.999, 1.0e-15);
        close(
            operational_availability21(990.0, 5.0, 5.0).unwrap(),
            0.99,
            1.0e-15,
        );
        // Three nines is about 8.77 h/year; five nines about
        // 5.26 min/year.
        close(
            downtime_secs_per_year21(0.999).unwrap() / 3_600.0,
            8.77,
            0.01,
        );
        close(
            downtime_secs_per_year21(0.999_99).unwrap() / 60.0,
            5.26,
            0.01,
        );
        close(availability_nines21(0.999).unwrap(), 3.0, 1.0e-9);
        close(
            availability_from_downtime21(downtime_secs_per_year21(0.99).unwrap()).unwrap(),
            0.99,
            1.0e-12,
        );
        assert_eq!(availability_nines21(1.0), None);
    }

    #[test]
    fn system_reliability_combinations() {
        close(series_reliability21(&[0.9, 0.9]).unwrap(), 0.81, 1.0e-15);
        close(parallel_reliability21(&[0.9, 0.9]).unwrap(), 0.99, 1.0e-15);
        // 2-out-of-3 at 0.9: 0.972.
        close(k_out_of_n_reliability21(2, 3, 0.9).unwrap(), 0.972, 1.0e-12);
        close(k_out_of_n_reliability21(3, 3, 0.9).unwrap(), 0.729, 1.0e-12);
        close(k_out_of_n_reliability21(1, 3, 0.9).unwrap(), 0.999, 1.0e-12);
        close(k_out_of_n_reliability21(2, 3, 1.0).unwrap(), 1.0, 0.0);
        close(k_out_of_n_reliability21(2, 3, 0.0).unwrap(), 0.0, 0.0);
        // Units needed: 0.9 each to reach 0.999 needs 3.
        assert_eq!(parallel_units_needed21(0.9, 0.999), Some(3));
        assert_eq!(parallel_units_needed21(0.999, 0.99), Some(1));
        assert_eq!(series_reliability21(&[]), None);
        assert_eq!(series_reliability21(&[1.5]), None);
        assert_eq!(k_out_of_n_reliability21(4, 3, 0.9), None);
    }

    #[test]
    fn bathtub_and_replacement() {
        let model = Bathtub21 {
            infant: Weibull21::new21(0.5, 10.0).unwrap(),
            constant_rate: 0.02,
            wear_out: Weibull21::new21(3.0, 500.0).unwrap(),
        };
        assert_eq!(model.dominant_phase21(0.1), Some(BathtubPhase21::Infant));
        assert_eq!(
            model.dominant_phase21(100.0),
            Some(BathtubPhase21::UsefulLife)
        );
        assert_eq!(
            model.dominant_phase21(2_000.0),
            Some(BathtubPhase21::WearOut)
        );
        close(model.survival21(0.0).unwrap(), 1.0, 1.0e-15);
        assert!(model.survival21(100.0).unwrap() < model.survival21(10.0).unwrap());
        // Age replacement with cheap planned swaps beats
        // run-to-failure for a wear-out lifetime.
        let life = Weibull21::new21(3.0, 1_000.0).unwrap();
        let run_to_failure = run_to_failure_cost_rate21(life, 10.0).unwrap();
        let (age, rate) = optimal_replacement_age21(life, 1.0, 10.0).unwrap();
        assert!(rate < run_to_failure, "rate {rate} vs {run_to_failure}");
        assert!(age > 10.0 && age < 2_000.0);
        // Replacing almost immediately is expensive.
        let eager = age_replacement_cost_rate21(life, 1.0, 1.0, 10.0).unwrap();
        assert!(eager > rate);
    }

    #[test]
    fn spares_and_renewal() {
        close(poisson_cdf21(0, 1.0).unwrap(), (-1.0_f64).exp(), 1.0e-15);
        // Mean demand 2, 95% service: stock 5.
        assert_eq!(spares_needed21(2.0, 0.95), Some(5));
        assert!(poisson_cdf21(5, 2.0).unwrap() >= 0.95);
        assert!(poisson_cdf21(4, 2.0).unwrap() < 0.95);
        assert_eq!(spares_needed21(0.0, 0.95), Some(0));
        // More stock, less expected shortage; zero demand is
        // zero shortage.
        let low = expected_shortage21(2, 5.0).unwrap();
        let high = expected_shortage21(8, 5.0).unwrap();
        assert!(low > high && high > 0.0);
        close(expected_shortage21(0, 0.0).unwrap(), 0.0, 0.0);
        // Renewal: exponential lifetimes give exactly t/mu.
        close(
            renewal_expected21(1_000.0, 100.0, 10_000.0).unwrap(),
            10.0,
            1.0e-12,
        );
        assert_eq!(poisson_cdf21(0, 701.0), None);
    }

    #[test]
    fn uart_timing_and_baud_error() {
        let config = UartConfig21::eight_n_one21(115_200).unwrap();
        close(config.frame_bits21().unwrap(), 10.0, 0.0);
        close(config.bytes_per_sec21().unwrap(), 11_520.0, 1.0e-9);
        close(config.transfer_secs21(11_520).unwrap(), 1.0, 1.0e-12);
        // 9600 8E1: 11 frame bits.
        let parity = UartConfig21 {
            baud: 9_600,
            data_bits: 8,
            parity: true,
            stop_bits_x2: 2,
        };
        close(parity.frame_bits21().unwrap(), 11.0, 0.0);
        assert_eq!(UartConfig21::eight_n_one21(0), None);
        // 16 MHz clock, 16x oversampling, divider 8 in the
        // stated model gives 111111 baud for a 115200 target.
        let actual = uart_actual_baud21(16.0e6, 8, 16).unwrap();
        close(actual, 111_111.0, 1.0);
        close(baud_error_ppm21(actual, 115_200.0).unwrap(), -35_494.0, 5.0);
        let (divider, error) = uart_best_divider21(16.0e6, 115_200.0, 16).unwrap();
        assert_eq!(divider, 8);
        close(error, -35_494.0, 5.0);
        // Half-bit drift over 10 frame bits allows 5% total
        // error; 3.5% passes, 6% does not.
        assert_eq!(baud_error_tolerable21(10.0, 35_000.0), Some(true));
        assert_eq!(baud_error_tolerable21(10.0, 60_000.0), Some(false));
    }

    #[test]
    fn i2c_spi_can_timing() {
        // 100 kHz I2C, address + 10 payload bytes, 2 overhead
        // clocks: 101 clocks = 1.01 ms.
        close(
            i2c_transfer_secs21(100_000.0, 10, 1, 2.0).unwrap(),
            0.001_01,
            1.0e-12,
        );
        // 4.7 kohm into 100 pF rises in about 398 ns: fine
        // for Standard, too slow for Fast.
        let rise = i2c_rise_time_ns21(4_700.0, 100.0).unwrap();
        close(rise, 398.0, 2.0);
        assert!(rise < I2cMode21::Standard.max_rise_ns21());
        assert!(rise > I2cMode21::Fast.max_rise_ns21());
        let max_pullup = i2c_max_pullup_ohms21(I2cMode21::Fast, 100.0).unwrap();
        close(i2c_rise_time_ns21(max_pullup, 100.0).unwrap(), 300.0, 1.0);
        close(I2cMode21::FastPlus.max_clock_hz21(), 1.0e6, 0.0);
        // SPI: 1 kB at 10 MHz is 0.8192 ms.
        close(
            spi_transfer_secs21(10.0e6, 1_024, 0.0).unwrap(),
            0.000_819_2,
            1.0e-12,
        );
        // CAN classic 8-byte frame: 111 bits nominal, 135
        // worst-case stuffed; extended 131 / 160.
        assert_eq!(can_frame_bits21(8, false, false), Some(111));
        assert_eq!(can_frame_bits21(8, false, true), Some(135));
        assert_eq!(can_frame_bits21(8, true, false), Some(131));
        assert_eq!(can_frame_bits21(8, true, true), Some(160));
        assert_eq!(can_frame_bits21(9, false, false), None);
        // 111-bit frames at 1000/s on 500 kbit/s: 22.2% load.
        close(
            can_bus_load21(111, 1_000.0, 500_000.0).unwrap(),
            0.222,
            1.0e-12,
        );
    }

    #[test]
    fn lora_airtime_known_values() {
        let sf7 = LoraConfig21 {
            spreading_factor: 7,
            bandwidth_hz: 125_000.0,
            coding_rate_index: 1,
            preamble_symbols: 8,
            explicit_header: true,
            crc: true,
        };
        close(sf7.symbol_ms21().unwrap(), 1.024, 1.0e-12);
        // The textbook example: 10 bytes at SF7 is 41.216 ms.
        close(sf7.airtime_ms21(10).unwrap(), 41.216, 1.0e-9);
        assert!(!sf7.low_data_rate_optimise21());
        let sf12 = LoraConfig21 {
            spreading_factor: 12,
            ..sf7
        };
        close(sf12.symbol_ms21().unwrap(), 32.768, 1.0e-12);
        assert!(sf12.low_data_rate_optimise21());
        close(sf12.airtime_ms21(10).unwrap(), 991.232, 1.0e-6);
        // 1% duty cycle: SF7 message every 4.12 s, about 873
        // per hour; SF12 about 36 per hour.
        close(
            duty_cycle_min_interval_ms21(41.216, 0.01).unwrap(),
            4_121.6,
            1.0e-9,
        );
        let per_hour = duty_cycle_messages_per_hour21(41.216, 0.01).unwrap();
        assert!((870.0..876.0).contains(&per_hour));
        // Airtime grows with payload; budget search inverts it.
        assert!(sf7.airtime_ms21(50).unwrap() > sf7.airtime_ms21(10).unwrap());
        let max_payload = lora_max_payload_for_budget21(sf7, 100.0).unwrap();
        assert!(sf7.airtime_ms21(max_payload).unwrap() <= 100.0);
        assert!(sf7.airtime_ms21(max_payload + 1).unwrap() > 100.0);
        assert_eq!(lora_max_payload_for_budget21(sf12, 10.0), None);
        // 40 mA for 41.216 ms is about 0.000458 mAh.
        close(tx_charge_mah21(40.0, 41.216).unwrap(), 0.000_458, 1.0e-6);
        assert_eq!(sf7.airtime_ms21(256), None);
    }

    #[test]
    fn pwm_servo_audio_video_timing() {
        close(pwm_duty21(1.5, 20.0).unwrap(), 0.075, 1.0e-15);
        // 72 MHz timer, 20 kHz PWM: about 11.8 bits.
        close(
            pwm_resolution_bits21(72.0e6, 20_000.0).unwrap(),
            11.81,
            0.02,
        );
        // Servo centre is 1500 us for 90 of 180 degrees.
        close(
            servo_pulse_us21(90.0, 180.0, 1_000.0, 2_000.0).unwrap(),
            1_500.0,
            1.0e-12,
        );
        close(
            servo_angle_deg21(1_500.0, 180.0, 1_000.0, 2_000.0).unwrap(),
            90.0,
            1.0e-12,
        );
        assert_eq!(servo_pulse_us21(181.0, 180.0, 1_000.0, 2_000.0), None);
        // Audio: 512 frames at 48 kHz, CD bitrate, drift.
        close(
            audio_buffer_latency_ms21(512, 48_000.0).unwrap(),
            10.667,
            0.001,
        );
        close(
            audio_frames_for_ms21(10.0, 48_000.0).unwrap(),
            480.0,
            1.0e-9,
        );
        close(pcm_bitrate21(44_100.0, 16, 2).unwrap(), 1_411_200.0, 0.0);
        close(nyquist_hz21(44_100.0).unwrap(), 22_050.0, 0.0);
        close(
            sample_clock_drift_samples21(48_000.0, 50.0, 3_600.0).unwrap(),
            8_640.0,
            1.0e-6,
        );
        close(
            secs_per_sample_slip21(48_000.0, 50.0).unwrap(),
            1.0 / 2.4,
            1.0e-12,
        );
        assert_eq!(secs_per_sample_slip21(48_000.0, 0.0), None);
        close(
            resampled_frames21(44_100, 44_100.0, 48_000.0).unwrap(),
            48_000.0,
            1.0e-9,
        );
        // Video: 180-degree shutter at 24 fps is 1/48 s.
        close(frame_duration_ms21(24.0).unwrap(), 41.667, 0.001);
        close(shutter_exposure_ms21(180.0, 24.0).unwrap(), 20.833, 0.001);
        close(shutter_angle_deg21(20.833_333, 24.0).unwrap(), 180.0, 0.01);
        assert_eq!(PULLDOWN_FIELDS21, [2, 3, 2, 3]);
        assert_eq!(PULLDOWN_FIELDS21.iter().sum::<u32>(), 10);
        close(pulldown_video_fps21(23.976).unwrap(), 29.97, 0.001);
        // Vsync pacing at 60 Hz.
        close(ms_until_vsync21(60.0, 0.0).unwrap(), 0.0, 0.0);
        close(ms_until_vsync21(60.0, 10.0).unwrap(), 6.667, 0.001);
        assert_eq!(frame_intervals_spanned21(16.0, 60.0), Some(1));
        assert_eq!(frame_intervals_spanned21(20.0, 60.0), Some(2));
        close(effective_fps21(20.0, 60.0).unwrap(), 30.0, 1.0e-12);
        close(
            input_lag_total_ms21(&[1.0, 8.3, 8.3, 5.0]).unwrap(),
            22.6,
            1.0e-12,
        );
        // 5G NR numerology.
        close(nr_slot_duration_ms21(0).unwrap(), 1.0, 0.0);
        close(nr_slot_duration_ms21(3).unwrap(), 0.125, 0.0);
        close(nr_subcarrier_spacing_khz21(1).unwrap(), 30.0, 0.0);
        close(nr_symbol_duration_us21(0).unwrap(), 71.43, 0.01);
        assert_eq!(nr_slot_duration_ms21(6), None);
    }

    #[test]
    fn webster_cycle_and_greens() {
        // L = 8, Y = 0.6: (12 + 5) / 0.4 = 42.5 s.
        close(webster_cycle_secs21(8.0, 0.6).unwrap(), 42.5, 1.0e-12);
        assert_eq!(webster_cycle_secs21(8.0, 1.0), None);
        let phases = [
            SignalPhase21 {
                flow_veh_h: 570.0,
                saturation_flow_veh_h: 1_900.0,
                min_green_secs: 7.0,
            },
            SignalPhase21 {
                flow_veh_h: 570.0,
                saturation_flow_veh_h: 1_900.0,
                min_green_secs: 7.0,
            },
        ];
        // Equal flow ratios split the 50 s of green evenly.
        let greens = green_splits_secs21(&phases, 60.0, 10.0).unwrap();
        close(greens[0], 25.0, 1.0e-9);
        close(greens[1], 25.0, 1.0e-9);
        // A binding minimum green takes from the other phase.
        let skewed = [
            SignalPhase21 {
                flow_veh_h: 100.0,
                saturation_flow_veh_h: 1_900.0,
                min_green_secs: 20.0,
            },
            phases[1],
        ];
        let greens = green_splits_secs21(&skewed, 60.0, 10.0).unwrap();
        close(greens[0], 20.0, 1.0e-9);
        close(greens[1], 30.0, 1.0e-9);
        // Minimums beyond the available green are refused.
        let impossible = [
            SignalPhase21 {
                min_green_secs: 40.0,
                ..phases[0]
            },
            SignalPhase21 {
                min_green_secs: 40.0,
                ..phases[1]
            },
        ];
        assert_eq!(green_splits_secs21(&impossible, 60.0, 10.0), None);
    }

    #[test]
    fn signal_plan_and_delay() {
        // Uniform delay spot value: C = 60, g = 30, x = 0.8.
        close(
            uniform_delay_secs21(60.0, 30.0, 0.8).unwrap(),
            12.5,
            1.0e-12,
        );
        // Incremental delay at x = 1, c = 1000: about 28.5 s.
        close(
            incremental_delay_secs21(1.0, 1_000.0, 0.25, 0.5, 1.0).unwrap(),
            28.46,
            0.05,
        );
        assert_eq!(level_of_service21(10.0), Some(LevelOfService21::A));
        assert_eq!(level_of_service21(35.0), Some(LevelOfService21::C));
        assert_eq!(level_of_service21(80.1), Some(LevelOfService21::F));
        close(
            lane_capacity_veh_h21(1_900.0, 30.0, 60.0).unwrap(),
            950.0,
            1.0e-12,
        );
        close(degree_of_saturation21(760.0, 950.0).unwrap(), 0.8, 1.0e-12);
        let phases = [
            SignalPhase21 {
                flow_veh_h: 600.0,
                saturation_flow_veh_h: 1_900.0,
                min_green_secs: 10.0,
            },
            SignalPhase21 {
                flow_veh_h: 400.0,
                saturation_flow_veh_h: 1_900.0,
                min_green_secs: 10.0,
            },
        ];
        let plan = signal_plan21(&phases, 8.0, 40.0, 120.0).unwrap();
        // Y = 1000/1900 = 0.526; Webster = 17 / 0.474 = 35.9,
        // clamped to the 40 s minimum cycle.
        close(plan.cycle_secs, 40.0, 1.0e-12);
        close(plan.greens_secs.iter().sum::<f64>(), 32.0, 1.0e-9);
        assert!(plan.degrees_x.iter().all(|&x| x < 1.0));
        assert!(plan.weighted_delay_secs > 0.0);
        // Oversaturated demand has no Webster cycle.
        let saturated = [SignalPhase21 {
            flow_veh_h: 2_000.0,
            saturation_flow_veh_h: 1_900.0,
            min_green_secs: 10.0,
        }];
        assert_eq!(signal_plan21(&saturated, 8.0, 40.0, 120.0), None);
    }

    #[test]
    fn clearance_intervals_and_dilemma() {
        // 50 km/h = 13.89 m/s: yellow about 3.3 s.
        let yellow = yellow_interval_secs21(13.89, 1.0, 3.0, 0.0).unwrap();
        close(yellow, 3.315, 0.01);
        // Uphill grade shortens the needed yellow.
        assert!(yellow_interval_secs21(13.89, 1.0, 3.0, 0.05).unwrap() < yellow);
        // All-red: 20 m crossing + 5 m vehicle at 13.89 m/s.
        close(
            all_red_interval_secs21(20.0, 5.0, 13.89).unwrap(),
            1.80,
            0.01,
        );
        // Pedestrian: 20 m at 1.07 m/s plus 7 s WALK.
        close(
            pedestrian_clearance_secs21(20.0, 1.07).unwrap(),
            18.69,
            0.01,
        );
        close(
            pedestrian_phase_secs21(7.0, 20.0, 1.07).unwrap(),
            25.69,
            0.01,
        );
        // Dilemma zone exists at this speed with these
        // intervals: stopping distance exceeds clearing.
        let all_red = all_red_interval_secs21(20.0, 5.0, 13.89).unwrap();
        let (clearing, stopping) =
            dilemma_zone_m21(13.89, yellow, all_red, 20.0, 5.0, 1.0, 3.0).unwrap();
        assert!(
            stopping > clearing,
            "stopping {stopping} clearing {clearing}"
        );
        close(stopping, 46.04, 0.1);
        // Coordination offset folds into the cycle.
        close(
            coordination_offset_secs21(500.0, 10.0, 60.0).unwrap(),
            50.0,
            1.0e-12,
        );
        close(
            coordination_offset_secs21(1_300.0, 10.0, 60.0).unwrap(),
            10.0,
            1.0e-12,
        );
    }

    #[test]
    fn queues_and_gap_acceptance() {
        // 600 veh/h over 40 s of red queues 6.67 vehicles.
        close(queue_at_end_of_red21(600.0, 40.0).unwrap(), 6.667, 0.001);
        // Clearing at s = 1900 against q = 600.
        let clearance = queue_clearance_secs21(6.667, 600.0, 1_900.0).unwrap();
        close(clearance, 18.46, 0.05);
        assert_eq!(queue_clearance_secs21(5.0, 1_900.0, 1_900.0), None);
        // Residual queue: oversaturated cycle leaves vehicles.
        let residual = residual_queue_veh21(0.0, 900.0, 1_900.0, 20.0, 60.0).unwrap();
        close(residual, 15.0 - 1_900.0 / 3_600.0 * 20.0, 1.0e-9);
        close(
            residual_queue_veh21(0.0, 100.0, 1_900.0, 30.0, 60.0).unwrap(),
            0.0,
            0.0,
        );
        // Gap acceptance: no conflicting flow gives the
        // follow-up limit; 1000 veh/h conflicting with a 6 s
        // critical gap gives about 334 veh/h.
        close(
            gap_acceptance_capacity_veh_h21(0.0, 6.0, 3.0).unwrap(),
            1_200.0,
            1.0e-9,
        );
        close(
            gap_acceptance_capacity_veh_h21(1_000.0, 6.0, 3.0).unwrap(),
            334.0,
            3.0,
        );
        assert!(
            gap_acceptance_capacity_veh_h21(2_000.0, 6.0, 3.0).unwrap()
                < gap_acceptance_capacity_veh_h21(1_000.0, 6.0, 3.0).unwrap()
        );
        // Start-up lost time over the first headways at
        // s = 1800 (2 s saturation headway).
        close(
            startup_lost_time_secs21(&[3.5, 2.8, 2.3, 2.0], 1_800.0).unwrap(),
            1.5 + 0.8 + 0.3,
            1.0e-12,
        );
    }

    #[test]
    fn hostile_inputs_refused() {
        assert_eq!(pulsar_state21(f64::NAN, 1.0e-13), None);
        assert_eq!(pulsar_state21(0.033, -1.0e-13), None);
        assert_eq!(pulsar_phase21(i64::MIN, i64::MIN, 0.5, 0.0), None);
        let bad_cosmo = Cosmology21 {
            h0_km_s_mpc: -67.4,
            ..Cosmology21::planck21()
        };
        assert_eq!(age_of_universe_gyr21(bad_cosmo), None);
        assert_eq!(
            comoving_distance_mpc21(Cosmology21::planck21(), 1.0e9),
            None
        );
        assert_eq!(mm1_metrics21(f64::INFINITY, 10.0), None);
        assert_eq!(erlang_c21(0, 0.5), None);
        assert_eq!(servers_for_service_level21(80.0, 10.0, 0.1, 1.0), None);
        assert_eq!(
            priority_mean_waits21(&vec![
                PriorityClass21 {
                    arrival: 1.0,
                    service_mean: 0.1,
                    service_second_moment: 0.02,
                };
                MAX_ITEMS21 + 1
            ]),
            None
        );
        assert_eq!(Weibull21::new21(f64::NAN, 100.0), None);
        assert_eq!(series_reliability21(&vec![0.9; MAX_ITEMS21 + 1]), None);
        assert_eq!(k_out_of_n_reliability21(1, 10_001, 0.9), None);
        assert_eq!(UartConfig21::eight_n_one21(u32::MAX), None);
        assert_eq!(can_frame_bits21(u32::MAX, false, true), None);
        let bad_lora = LoraConfig21 {
            spreading_factor: 13,
            bandwidth_hz: 125_000.0,
            coding_rate_index: 1,
            preamble_symbols: 8,
            explicit_header: true,
            crc: true,
        };
        assert_eq!(bad_lora.airtime_ms21(10), None);
        assert_eq!(input_lag_total_ms21(&[f64::NAN]), None);
        assert_eq!(webster_cycle_secs21(8.0, f64::NAN), None);
        assert_eq!(green_splits_secs21(&[], 60.0, 10.0), None);
        assert_eq!(gap_acceptance_capacity_veh_h21(-1.0, 6.0, 3.0), None);
        assert_eq!(startup_lost_time_secs21(&[], 1_800.0), None);
    }
}
