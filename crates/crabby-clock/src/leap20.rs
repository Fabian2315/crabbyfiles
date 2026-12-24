//! Leap-20 depth: relativistic time (Lorentz factor, proper
//! versus coordinate time, the twin paradox, constant proper
//! acceleration rocket flight, Schwarzschild gravitational
//! dilation and redshift, the GPS clock-rate budget,
//! Hafele-Keating style flown-clock estimates, relativistic
//! Doppler and velocity addition — earlier leaps disciplined
//! physical clocks and read broadcast time codes, none
//! computed what relativity does to a clock); geochronology
//! (Bateman decay-chain solutions and secular/transient
//! equilibrium, isochron dating with MSWD for Rb-Sr, Sm-Nd,
//! Lu-Hf and Re-Os, K-Ar and 40Ar/39Ar ages, U-Pb concordia
//! points, 207Pb/206Pb ages and discordia intercepts —
//! Leap-19 did radiocarbon and generic single-parent decay,
//! not parent-daughter systems); the geologic time scale
//! (ICS eons/eras/periods/epochs as boundary-age data with
//! lookup by age, containment and duration queries, plus the
//! geomagnetic polarity time scale's recent chrons and
//! subchrons); orbital-mechanics time (Kepler's equation for
//! elliptical and hyperbolic orbits, Barker's equation for
//! parabolic ones, anomaly conversions, time of flight
//! between true anomalies, vis-viva, Hohmann transfer times
//! and phase-angle wait times — Leap-12/15 propagated
//! planets and satellites, neither solved transfer timing);
//! Milankovitch orbital forcing (Berger daily-mean insolation
//! at a latitude from eccentricity, obliquity and longitude
//! of perihelion, climatic precession, caloric-season and
//! annual-mean integrals, and linear secular element drift);
//! and phenology / climate time indices (growing, heating
//! and cooling degree-days by the average and
//! Baskerville-Emin sine methods, Utah chill units and
//! chilling hours, Rothfusz heat index, NWS wind chill,
//! humidex, freeze-thaw cycles and frost-free season length
//! from a daily series); and chronology (Scaliger's Julian
//! Period with its solar/Metonic/indiction cycles and the
//! CRT inverse, Callippic/Hipparchic positions, Assyrian /
//! Amazigh / Kurdish era years, and Conway's Doomsday
//! weekday algorithm cross-checked against day counts).
//!
//! Everything is pure and deterministic: callers pass
//! speeds, ratios, ages, orbital elements and temperature
//! series in; hostile inputs (oversized slices, non-finite
//! floats, speeds at or past `c`, overflow-sized counts) are
//! refused or capped instead of panicking, arithmetic on
//! caller-controlled values is checked, widened or bounded
//! by the caps below, and every list result and solver loop
//! is bounded. Honest limits: relativity here is special
//! relativity plus the Schwarzschild weak-field terms clocks
//! actually feel (no rotating-frame Sagnac term beyond the
//! flown-clock estimate, no Kerr); decay constants are the
//! conventional values stated on [`DecaySystem20`] and ages
//! assume closed systems, exactly as the methods do; the
//! geologic boundaries are the ICS values current at writing
//! (they are revised as dating improves, and the Hadean has
//! no formal subdivisions); orbital mechanics is two-body
//! Keplerian; insolation is top-of-atmosphere Berger
//! geometry with a stated solar constant, and element drift
//! is a linear secular approximation good for millennia, not
//! a Laskar integration; degree-day and comfort indices are
//! the published empirical formulas, stated as such.

/// Speed of light in vacuum, m/s (exact, SI).
pub const SPEED_OF_LIGHT20: f64 = 299_792_458.0;
/// Standard gravitational parameter of Earth, m^3/s^2.
pub const EARTH_MU20: f64 = 3.986_004_418e14;
/// Mean Earth radius used for surface-clock terms, metres.
pub const EARTH_RADIUS20: f64 = 6_371_000.0;
/// Standard gravity, m/s^2.
pub const STANDARD_GRAVITY20: f64 = 9.806_65;
/// Seconds in a Julian year (365.25 days).
pub const JULIAN_YEAR_SECS20: f64 = 365.25 * 86_400.0;
/// Astronomical unit, metres (exact, IAU 2012).
pub const AU_METRES20: f64 = 149_597_870_700.0;
/// Solar gravitational parameter, m^3/s^2.
pub const SUN_MU20: f64 = 1.327_124_400_18e20;
/// Total solar irradiance at 1 AU used for insolation, W/m^2.
pub const SOLAR_CONSTANT20: f64 = 1_361.0;
/// Most points in one isochron fit.
pub const MAX_ISOCHRON_POINTS20: usize = 10_000;
/// Most members in one Bateman decay chain.
pub const MAX_CHAIN_MEMBERS20: usize = 16;
/// Most days in one temperature series.
pub const MAX_TEMP_DAYS20: usize = 200_000;
/// Most samples in one insolation integration.
pub const MAX_INSOLATION_SAMPLES20: usize = 100_000;
/// Oldest age (Ma before present) the geologic lookup takes:
/// a little past the 4,567 Ma age of Earth.
pub const MAX_AGE_MA20: f64 = 4_600.0;
/// Largest eccentricity the elliptical Kepler solver takes.
pub const MAX_KEPLER_ECC20: f64 = 0.999_999;

fn finite_in20(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn positive20(value: f64, hi: f64) -> bool {
    finite_in20(value, f64::MIN_POSITIVE, hi)
}

// ---------- relativistic time ----------

/// Lorentz factor gamma for a speed given as a fraction of
/// `c` (`beta` in [0, 1)). `beta = 0.8` gives gamma = 5/3.
pub fn lorentz_gamma20(beta: f64) -> Option<f64> {
    if !finite_in20(beta, 0.0, 1.0) || beta >= 1.0 {
        return None;
    }
    // (1-beta)(1+beta) keeps precision as beta approaches 1.
    let gamma = 1.0 / ((1.0 - beta) * (1.0 + beta)).sqrt();
    gamma.is_finite().then_some(gamma)
}

/// Rapidity for `beta`: `artanh(beta)`, additive under
/// collinear boosts where velocities are not.
pub fn rapidity20(beta: f64) -> Option<f64> {
    if !finite_in20(beta, -1.0, 1.0) || beta.abs() >= 1.0 {
        return None;
    }
    Some(beta.atanh())
}

/// `beta` for a rapidity: `tanh(rapidity)`.
pub fn beta_from_rapidity20(rapidity: f64) -> Option<f64> {
    if !finite_in20(rapidity, -700.0, 700.0) {
        return None;
    }
    // tanh(20) rounds to exactly 1.0 in f64; a beta of
    // exactly c is the one value every consumer refuses,
    // so clamp to the largest representable beta below c
    // (proof round 15).
    Some(beta_below_c20(rapidity.tanh()))
}

/// Clamp a computed beta into the open interval (-1, 1):
/// the largest f64 below 1 is `1 - EPSILON/2`.
fn beta_below_c20(beta: f64) -> f64 {
    let max = 1.0 - f64::EPSILON / 2.0;
    beta.clamp(-max, max)
}

/// Proper time elapsed on a clock moving at `beta` while
/// `coordinate_secs` pass in the stay-at-home frame.
pub fn proper_time20(beta: f64, coordinate_secs: f64) -> Option<f64> {
    if !positive20(coordinate_secs, 1e18) {
        return None;
    }
    Some(coordinate_secs / lorentz_gamma20(beta)?)
}

/// Coordinate time for `proper_secs` on a clock at `beta`.
pub fn coordinate_time20(beta: f64, proper_secs: f64) -> Option<f64> {
    if !positive20(proper_secs, 1e18) {
        return None;
    }
    Some(proper_secs * lorentz_gamma20(beta)?)
}

/// Twin-paradox round trip: a traveller crosses
/// `distance_light_years` (one way, home frame) at `beta`,
/// turns instantly, and returns. Returns
/// `(home_years, traveller_years)`. At 0.8c over 4 ly the
/// home twin ages 10 years, the traveller 6.
pub fn twin_paradox20(beta: f64, distance_light_years: f64) -> Option<(f64, f64)> {
    if !positive20(distance_light_years, 1e12) || beta <= 0.0 {
        return None;
    }
    let gamma = lorentz_gamma20(beta)?;
    let home = 2.0 * distance_light_years / beta;
    let traveller = home / gamma;
    (home.is_finite() && traveller.is_finite()).then_some((home, traveller))
}

/// Relativistic velocity addition for collinear speeds, both
/// as fractions of `c` (signs allowed). 0.5c + 0.5c = 0.8c.
pub fn add_velocities20(beta_u: f64, beta_v: f64) -> Option<f64> {
    if !finite_in20(beta_u, -1.0, 1.0)
        || !finite_in20(beta_v, -1.0, 1.0)
        || beta_u.abs() >= 1.0
        || beta_v.abs() >= 1.0
    {
        return None;
    }
    // Two near-c speeds compose to a beta that rounds to
    // exactly 1.0; keep it below c like beta_from_rapidity.
    Some(beta_below_c20((beta_u + beta_v) / (1.0 + beta_u * beta_v)))
}

/// Relativistic longitudinal Doppler factor: observed over
/// emitted frequency for a source approaching at `beta`
/// (negative `beta` recedes). At 0.6c approach the factor
/// is exactly 2.
pub fn doppler_factor20(beta: f64) -> Option<f64> {
    if !finite_in20(beta, -1.0, 1.0) || beta.abs() >= 1.0 {
        return None;
    }
    Some(((1.0 + beta) / (1.0 - beta)).sqrt())
}

/// Transverse Doppler factor (pure time dilation): the
/// observed frequency is redshifted by 1/gamma.
pub fn transverse_doppler20(beta: f64) -> Option<f64> {
    Some(1.0 / lorentz_gamma20(beta)?)
}

/// A constant-proper-acceleration ("1g rocket") flight state.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RocketFlight20 {
    /// Proper time elapsed aboard, years.
    pub proper_years: f64,
    /// Coordinate (home-frame) time elapsed, years.
    pub coordinate_years: f64,
    /// Distance covered in the home frame, light-years.
    pub distance_ly: f64,
    /// Current speed as a fraction of `c`.
    pub beta: f64,
    /// Current Lorentz factor.
    pub gamma: f64,
}

/// Flight state after `proper_years` aboard a ship holding
/// constant proper acceleration `accel_g` (in standard
/// gravities), starting from rest. With `a = g`, `c/a` is
/// about 0.969 years and `c^2/a` about 0.969 light-years, so
/// one ship-year at 1g already reaches 0.77c.
pub fn rocket_after_proper20(accel_g: f64, proper_years: f64) -> Option<RocketFlight20> {
    if !positive20(accel_g, 1e6) || !finite_in20(proper_years, 0.0, 1e6) {
        return None;
    }
    // phi formed directly: c/a overflows for tiny accel,
    // and inf * sinh(0) was NaN inside Some. Coordinate
    // time and distance are proper * sinh(phi)/phi and
    // proper * (cosh(phi)-1)/phi, finite in that limit.
    let phi = proper_years * accel_g * STANDARD_GRAVITY20 * JULIAN_YEAR_SECS20 / SPEED_OF_LIGHT20;
    if phi > 700.0 {
        return None;
    }
    let (coordinate_years, distance_ly) = if phi == 0.0 {
        (proper_years, 0.0)
    } else {
        (
            proper_years * phi.sinh() / phi,
            proper_years * 2.0 * (0.5 * phi).sinh().powi(2) / phi,
        )
    };
    if !coordinate_years.is_finite() || !distance_ly.is_finite() {
        return None;
    }
    Some(RocketFlight20 {
        proper_years,
        coordinate_years,
        distance_ly,
        // tanh rounds to exactly 1.0 at large phi; a
        // massive ship never reports beta == c (proof 23).
        beta: beta_below_c20(phi.tanh()),
        gamma: phi.cosh(),
    })
}

/// Proper years aboard a constant-`accel_g` ship to reach
/// `beta`, and the home-frame distance covered by then, in
/// light-years. Reaching 0.99c at 1g takes about 2.56
/// ship-years and about 5.9 ly of home-frame distance.
pub fn rocket_to_beta20(accel_g: f64, beta: f64) -> Option<(f64, f64)> {
    if !positive20(accel_g, 1e6) {
        return None;
    }
    let gamma = lorentz_gamma20(beta)?;
    // c/a in years at 1g, divided by accel: forming c/a
    // first overflows for tiny accel. gamma - 1 in the
    // factored form avoids cancellation at tiny beta.
    let c_over_a_1g = SPEED_OF_LIGHT20 / STANDARD_GRAVITY20 / JULIAN_YEAR_SECS20;
    let proper = c_over_a_1g * beta.atanh() / accel_g;
    let gamma_minus_1 = gamma * gamma * beta * beta / (gamma + 1.0);
    let distance = c_over_a_1g * gamma_minus_1 / accel_g;
    if proper.is_finite() && distance.is_finite() {
        Some((proper, distance))
    } else {
        None
    }
}

/// Proper years for a flip-and-burn trip: accelerate at
/// `accel_g` for half the home-frame distance, decelerate
/// for the rest, arriving at rest. Returns
/// `(proper_years, coordinate_years, peak_beta)`. The
/// classic result: about 22 ship-years to cross 100,000 ly
/// at 1g, while about 100,002 years pass at home.
pub fn rocket_flip_and_burn20(accel_g: f64, distance_ly: f64) -> Option<(f64, f64, f64)> {
    if !positive20(accel_g, 1e6) || !positive20(distance_ly, 1e15) {
        return None;
    }
    // Half-distance: d/2 = (c^2/a)(cosh(phi) - 1), so with
    // x = d * accel / (2 * c_over_a_1g), cosh(phi) = 1 + x
    // and phi = 2 asinh(sqrt(x/2)) exactly -- the acosh
    // form rounds cosh(phi) to 1 for tiny accel and
    // reported a zero-time trip.
    let c_over_a_1g = SPEED_OF_LIGHT20 / STANDARD_GRAVITY20 / JULIAN_YEAR_SECS20;
    let x = distance_ly * accel_g / (2.0 * c_over_a_1g);
    if !x.is_finite() {
        return None;
    }
    let phi = 2.0 * (0.5 * x).sqrt().asinh();
    let proper = 2.0 * c_over_a_1g * phi / accel_g;
    let coordinate = 2.0 * c_over_a_1g * phi.sinh() / accel_g;
    if proper.is_finite() && coordinate.is_finite() {
        Some((proper, coordinate, beta_below_c20(phi.tanh())))
    } else {
        None
    }
}

/// Fractional rate of a stationary clock at Schwarzschild
/// radius `radius_m` from a mass with gravitational
/// parameter `mu`, relative to a clock at infinity:
/// `sqrt(1 - 2mu/(r c^2))`. On Earth's surface the clock
/// loses about 6.95e-10, roughly 60 microseconds a day
/// against a clock at infinity.
pub fn schwarzschild_rate20(mu: f64, radius_m: f64) -> Option<f64> {
    if !positive20(mu, 1e30) || !positive20(radius_m, 1e18) {
        return None;
    }
    let term = 2.0 * mu / (radius_m * SPEED_OF_LIGHT20 * SPEED_OF_LIGHT20);
    if term >= 1.0 {
        return None; // inside the horizon: no stationary clock
    }
    Some((1.0 - term).sqrt())
}

/// Gravitational redshift `z` of light climbing from
/// `radius_m` to infinity around mass `mu`. For a 22.5 m
/// tower on Earth (the Pound-Rebka setup) the weak-field
/// value is about 2.45e-15.
pub fn gravitational_redshift20(mu: f64, radius_m: f64) -> Option<f64> {
    if !positive20(mu, 1e30) || !positive20(radius_m, 1e18) {
        return None;
    }
    // Sequential division keeps the weak-field term from
    // under/overflowing in `radius * c^2`, and
    // z = (1 - rate)/rate = term / (rate (1 + rate))
    // avoids the `1/rate - 1` cancellation at weak field.
    let term = 2.0 * mu / radius_m / SPEED_OF_LIGHT20 / SPEED_OF_LIGHT20;
    if term >= 1.0 {
        return None;
    }
    let rate = (1.0 - term).sqrt();
    if rate <= 0.0 {
        return None;
    }
    Some(term / (rate * (1.0 + rate)))
}

/// Weak-field fractional rate difference between two
/// stationary clocks at radii `radius_a_m` and `radius_b_m`
/// around Earth: positive when the clock at `radius_b_m`
/// (higher) runs faster. A clock 1 km up gains about
/// 1.09e-13, roughly 9.4 ns a day.
pub fn altitude_rate_gain20(radius_a_m: f64, radius_b_m: f64) -> Option<f64> {
    if !positive20(radius_a_m, 1e12) || !positive20(radius_b_m, 1e12) {
        return None;
    }
    let c2 = SPEED_OF_LIGHT20 * SPEED_OF_LIGHT20;
    Some(EARTH_MU20 * (1.0 / radius_a_m - 1.0 / radius_b_m) / c2)
}

/// The GPS satellite clock-rate budget, microseconds per day.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GpsRateBudget20 {
    /// Special-relativistic term (satellite motion): about
    /// -7.2 us/day.
    pub sr_us_per_day: f64,
    /// General-relativistic term (weaker gravity at orbital
    /// altitude): about +45.7 us/day.
    pub gr_us_per_day: f64,
    /// Net: about +38.5 us/day, the offset GPS satellite
    /// clocks are pre-corrected by.
    pub net_us_per_day: f64,
    /// Circular-orbit speed at the given radius, m/s.
    pub orbital_speed_m_s: f64,
}

/// Clock-rate budget for a satellite in a circular Earth
/// orbit of radius `orbit_radius_m`, against a clock on
/// Earth's surface. The GPS constellation radius
/// (26,560 km) reproduces the textbook -7.2 / +45.7 / +38.5
/// microseconds per day.
pub fn gps_rate_budget20(orbit_radius_m: f64) -> Option<GpsRateBudget20> {
    if !finite_in20(orbit_radius_m, EARTH_RADIUS20, 1e12) {
        return None;
    }
    let speed = (EARTH_MU20 / orbit_radius_m).sqrt();
    let c2 = SPEED_OF_LIGHT20 * SPEED_OF_LIGHT20;
    let sr = -speed * speed / (2.0 * c2);
    let gr = EARTH_MU20 * (1.0 / EARTH_RADIUS20 - 1.0 / orbit_radius_m) / c2;
    let day_us = 86_400.0 * 1e6;
    Some(GpsRateBudget20 {
        sr_us_per_day: sr * day_us,
        gr_us_per_day: gr * day_us,
        net_us_per_day: (sr + gr) * day_us,
        orbital_speed_m_s: speed,
    })
}

/// Hafele-Keating style estimate: nanoseconds gained by a
/// clock flown eastward (`eastward = true`) or westward
/// around the equator at `altitude_m` and ground speed
/// `speed_m_s`, against a ground clock, in the weak-field
/// rotating-frame approximation. Eastward flights lose time
/// (added rotational speed dominates), westward gain — the
/// sign pattern Hafele and Keating measured in 1971
/// (about -59 ns eastward, +273 ns westward observed).
pub fn flown_clock_ns20(altitude_m: f64, speed_m_s: f64, eastward: bool) -> Option<f64> {
    if !finite_in20(altitude_m, 0.0, 1e6) || !positive20(speed_m_s, 1e5) {
        return None;
    }
    // Equatorial surface rotation speed, m/s.
    const SURFACE_SPEED: f64 = 465.1;
    let radius = EARTH_RADIUS20 + altitude_m;
    let circumference = 2.0 * std::f64::consts::PI * radius;
    let c2 = SPEED_OF_LIGHT20 * SPEED_OF_LIGHT20;
    // SR rate difference per unit ground speed: forming
    // flight_secs = circumference / speed first overflowed
    // at tiny speed and 0 * inf was NaN, although the
    // rate difference is proportional to speed and the
    // product has a finite limit.
    let sr_per_speed = if eastward {
        -(2.0 * SURFACE_SPEED + speed_m_s) / (2.0 * c2)
    } else {
        (2.0 * SURFACE_SPEED - speed_m_s) / (2.0 * c2)
    };
    let gr = EARTH_MU20 * (1.0 / EARTH_RADIUS20 - 1.0 / radius) / c2;
    let total = circumference * 1e9 * (sr_per_speed + gr / speed_m_s);
    total.is_finite().then_some(total)
}

/// Muon-style survival: fraction of particles with proper
/// mean lifetime `proper_lifetime_secs` still undecayed
/// after travelling `distance_m` at `beta` in the lab frame.
/// Cosmic-ray muons (2.2 us proper) crossing 10 km at
/// 0.998c survive at the percent level, not the
/// e^-15 level classical physics predicts.
pub fn dilated_survival20(beta: f64, proper_lifetime_secs: f64, distance_m: f64) -> Option<f64> {
    if !positive20(proper_lifetime_secs, 1e12) || !finite_in20(distance_m, 0.0, 1e18) {
        return None;
    }
    let gamma = lorentz_gamma20(beta)?;
    if beta <= 0.0 {
        return None;
    }
    let lab_secs = distance_m / (beta * SPEED_OF_LIGHT20);
    Some((-lab_secs / (gamma * proper_lifetime_secs)).exp())
}

/// Length contraction: length along the direction of motion
/// of an object of rest length `rest_m` moving at `beta`,
/// measured in the lab frame.
pub fn contracted_length20(beta: f64, rest_m: f64) -> Option<f64> {
    if !positive20(rest_m, 1e18) {
        return None;
    }
    Some(rest_m / lorentz_gamma20(beta)?)
}

// ---------- geochronology: decay systems and isochrons ----------

/// A parent-daughter decay system with its conventional
/// decay constant. Ages from these assume a closed system
/// since the dated event, exactly as the methods do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecaySystem20 {
    /// 87Rb -> 87Sr, lambda = 1.42e-11 /yr.
    RbSr,
    /// 147Sm -> 143Nd, lambda = 6.54e-12 /yr.
    SmNd,
    /// 176Lu -> 176Hf, lambda = 1.867e-11 /yr.
    LuHf,
    /// 187Re -> 187Os, lambda = 1.666e-11 /yr.
    ReOs,
    /// 238U -> 206Pb, lambda = 1.55125e-10 /yr.
    U238Pb206,
    /// 235U -> 207Pb, lambda = 9.8485e-10 /yr.
    U235Pb207,
    /// 232Th -> 208Pb, lambda = 4.9475e-11 /yr.
    Th232Pb208,
    /// 40K total decay, lambda = 5.543e-10 /yr.
    K40Total,
}

impl DecaySystem20 {
    /// Decay constant per year.
    pub fn lambda_per_year20(self) -> f64 {
        match self {
            DecaySystem20::RbSr => 1.42e-11,
            DecaySystem20::SmNd => 6.54e-12,
            DecaySystem20::LuHf => 1.867e-11,
            DecaySystem20::ReOs => 1.666e-11,
            DecaySystem20::U238Pb206 => 1.55125e-10,
            DecaySystem20::U235Pb207 => 9.8485e-10,
            DecaySystem20::Th232Pb208 => 4.9475e-11,
            DecaySystem20::K40Total => 5.543e-10,
        }
    }

    /// Half-life in years: ln(2)/lambda. For 238U this is
    /// about 4.468 billion years.
    pub fn half_life_years20(self) -> f64 {
        std::f64::consts::LN_2 / self.lambda_per_year20()
    }

    /// Mean life in years: 1/lambda.
    pub fn mean_life_years20(self) -> f64 {
        1.0 / self.lambda_per_year20()
    }
}

/// Radiogenic daughter/parent ratio grown in `years` in a
/// closed system: `exp(lambda t) - 1`. One half-life gives
/// a ratio of exactly 1.
pub fn daughter_parent_ratio20(system: DecaySystem20, years: f64) -> Option<f64> {
    if !finite_in20(years, 0.0, 1e13) {
        return None;
    }
    let x = system.lambda_per_year20() * years;
    if x > 700.0 {
        return None;
    }
    Some(x.exp_m1())
}

/// Closed-system age in years from a radiogenic
/// daughter/parent ratio: `ln(1 + D/P) / lambda`.
pub fn age_from_ratio20(system: DecaySystem20, daughter_parent: f64) -> Option<f64> {
    if !finite_in20(daughter_parent, 0.0, 1e12) {
        return None;
    }
    Some(daughter_parent.ln_1p() / system.lambda_per_year20())
}

/// Bateman solution for a linear decay chain: given decay
/// constants `lambdas` (per year, parent first, at most
/// [`MAX_CHAIN_MEMBERS20`]) and an initial amount of the
/// first member only, the amount of every member after
/// `years`. Equal decay constants are refused (the Bateman
/// sum divides by their differences; the equal-lambda limit
/// is a different formula). The last member may be stable
/// (`lambda = 0`), in which case amounts sum to the initial
/// amount.
pub fn bateman_chain20(lambdas: &[f64], initial: f64, years: f64) -> Option<Vec<f64>> {
    if lambdas.is_empty() || lambdas.len() > MAX_CHAIN_MEMBERS20 {
        return None;
    }
    if !positive20(initial, 1e18) || !finite_in20(years, 0.0, 1e15) {
        return None;
    }
    for (i, &lambda) in lambdas.iter().enumerate() {
        let stable_last = i + 1 == lambdas.len() && lambda == 0.0;
        if !stable_last && !positive20(lambda, 1e6) {
            return None;
        }
        for &other in &lambdas[..i] {
            // Near-equal lambdas cancel catastrophically in
            // the Bateman sum (terms ~1/(lambda_i-lambda_j));
            // refuse a wider band than exact equality.
            if (lambda - other).abs() <= 1e-8 * lambda.max(other).max(1e-300) {
                return None;
            }
        }
    }
    let n = lambdas.len();
    let mut amounts = Vec::with_capacity(n);
    for k in 0..n {
        // N_k = N0 * (prod_{i<k} lambda_i) *
        //       sum_{i<=k} exp(-lambda_i t) / prod_{j<=k, j!=i} (lambda_j - lambda_i)
        let mut production = initial;
        for &lambda in &lambdas[..k] {
            production *= lambda;
        }
        let mut sum = 0.0;
        for i in 0..=k {
            let mut denom = 1.0;
            for j in 0..=k {
                if j != i {
                    denom *= lambdas[j] - lambdas[i];
                }
            }
            sum += (-lambdas[i] * years).exp() / denom;
        }
        let amount = production * sum;
        if !amount.is_finite() {
            return None;
        }
        // Round-off can give tiny negatives for a member that
        // has effectively not grown in yet; clamp those.
        if amount < -1e-9 * initial {
            return None;
        }
        amounts.push(if amount < 0.0 { 0.0 } else { amount });
    }
    // With a stable final member mass is conserved; a sum
    // far from the initial amount means cancellation won.
    if lambdas.last() == Some(&0.0) {
        let sum: f64 = amounts.iter().sum();
        if (sum - initial).abs() > 1e-6 * initial {
            return None;
        }
    }
    Some(amounts)
}

/// Equilibrium classification of a parent-daughter pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Equilibrium20 {
    /// Daughter half-life much shorter than parent's:
    /// activities equalise and stay equal (238U series).
    Secular,
    /// Daughter half-life shorter but comparable: daughter
    /// activity settles above the parent's by the factor
    /// lambda_d/(lambda_d - lambda_p).
    Transient,
    /// Daughter longer-lived than parent: no equilibrium,
    /// the daughter simply accumulates.
    None,
}

/// Classify equilibrium from parent and daughter half-lives
/// (same units). Secular when the daughter half-life is
/// under 1% of the parent's.
pub fn equilibrium_kind20(parent_half_life: f64, daughter_half_life: f64) -> Option<Equilibrium20> {
    if !positive20(parent_half_life, 1e18) || !positive20(daughter_half_life, 1e18) {
        return None;
    }
    if daughter_half_life >= parent_half_life {
        return Some(Equilibrium20::None);
    }
    if daughter_half_life < 0.01 * parent_half_life {
        return Some(Equilibrium20::Secular);
    }
    Some(Equilibrium20::Transient)
}

/// Daughter/parent activity ratio at transient equilibrium:
/// `lambda_d / (lambda_d - lambda_p)`, always above 1.
pub fn transient_activity_ratio20(parent_half_life: f64, daughter_half_life: f64) -> Option<f64> {
    if equilibrium_kind20(parent_half_life, daughter_half_life)? != Equilibrium20::Transient {
        return None;
    }
    let lambda_p = std::f64::consts::LN_2 / parent_half_life;
    let lambda_d = std::f64::consts::LN_2 / daughter_half_life;
    Some(lambda_d / (lambda_d - lambda_p))
}

/// Time for a daughter (initially absent, parent effectively
/// constant) to reach `fraction` of its secular-equilibrium
/// activity: `-ln(1 - f) / lambda_d`. Reaching 99% takes
/// about 6.64 daughter half-lives.
pub fn ingrowth_time20(daughter_half_life: f64, fraction: f64) -> Option<f64> {
    if !positive20(daughter_half_life, 1e18) || !finite_in20(fraction, 0.0, 1.0) {
        return None;
    }
    if fraction >= 1.0 {
        return None;
    }
    let lambda_d = std::f64::consts::LN_2 / daughter_half_life;
    // ln_1p form: (1 - fraction) rounds to 1 for tiny
    // fractions and the time collapsed to 0.
    Some(-(-fraction).ln_1p() / lambda_d)
}

/// One isochron measurement: `x` is parent/reference-isotope,
/// `y` is daughter/reference-isotope (e.g. 87Rb/86Sr against
/// 87Sr/86Sr), with 1-sigma uncertainties for weighting and
/// MSWD.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IsochronPoint20 {
    /// Parent / stable reference isotope ratio.
    pub x: f64,
    /// Daughter / stable reference isotope ratio.
    pub y: f64,
    /// 1-sigma uncertainty on `y` (x error folded in by the
    /// caller, the usual first-order treatment).
    pub sigma_y: f64,
}

/// A fitted isochron.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IsochronFit20 {
    /// Slope = exp(lambda t) - 1.
    pub slope: f64,
    /// Intercept: the initial daughter ratio.
    pub intercept: f64,
    /// Age in years from the slope.
    pub age_years: f64,
    /// 1-sigma age uncertainty in years, from the slope
    /// uncertainty (inflated by sqrt(MSWD) when MSWD > 1,
    /// the standard practice).
    pub age_sigma_years: f64,
    /// Mean square of weighted deviates: about 1 for a good
    /// isochron, much larger for a scattered "errorchron".
    pub mswd: f64,
    /// Points used.
    pub points: usize,
}

/// Weighted least-squares isochron fit for `system`. Needs
/// at least 3 points spanning a range of `x`; a negative or
/// zero slope (no radiogenic growth) is refused.
pub fn isochron_fit20(system: DecaySystem20, points: &[IsochronPoint20]) -> Option<IsochronFit20> {
    if points.len() < 3 || points.len() > MAX_ISOCHRON_POINTS20 {
        return None;
    }
    for point in points {
        if !finite_in20(point.x, 0.0, 1e9)
            || !finite_in20(point.y, -1e9, 1e9)
            || !positive20(point.sigma_y, 1e9)
        {
            return None;
        }
    }
    // Centered, weight-scaled normal equations. The raw
    // sums cancel completely for large closely-spaced x
    // (delta computed as exactly 0 for an exact line at
    // x ~ 1e8) and 1/sigma^2 overflows for tiny sigma
    // (proof round 7). Weights are scaled by the smallest
    // sigma; slope variance rescales accordingly.
    let sigma_min = points
        .iter()
        .map(|p| p.sigma_y)
        .fold(f64::INFINITY, f64::min);
    let (x_ref, y_ref) = (points[0].x, points[0].y);
    let (mut sw, mut swdx, mut swdy, mut swdxdx, mut swdxdy) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for point in points {
        let ratio = sigma_min / point.sigma_y;
        let w = ratio * ratio;
        let (dx, dy) = (point.x - x_ref, point.y - y_ref);
        sw += w;
        swdx += w * dx;
        swdy += w * dy;
        swdxdx += w * dx * dx;
        swdxdy += w * dx * dy;
    }
    if !(sw > 0.0) || !sw.is_finite() {
        return None;
    }
    let (dx_bar, dy_bar) = (swdx / sw, swdy / sw);
    let sxx = swdxdx - sw * dx_bar * dx_bar;
    let sxy = swdxdy - sw * dx_bar * dy_bar;
    if !(sxx > 0.0) || !sxx.is_finite() || !sxy.is_finite() {
        return None;
    }
    let slope = sxy / sxx;
    let intercept = (y_ref + dy_bar) - slope * (x_ref + dx_bar);
    if !positive20(slope, 1e12) || !intercept.is_finite() {
        return None;
    }
    // Slope sigma without squaring first: sigma_min^2/sxx
    // overflowed to inf for tiny x spreads although the
    // sigma itself is representable.
    let slope_sigma = sigma_min / sxx.sqrt();
    let intercept_offset = dy_bar - slope * dx_bar;
    let mut chi2 = 0.0;
    for point in points {
        let residual_y = (point.y - y_ref) - intercept_offset - slope * (point.x - x_ref);
        let residual = residual_y / point.sigma_y;
        chi2 += residual * residual;
    }
    let dof = (points.len() - 2) as f64;
    let mswd = chi2 / dof;
    if !mswd.is_finite() {
        return None;
    }
    let lambda = system.lambda_per_year20();
    let age = slope.ln_1p() / lambda;
    // d(age)/d(slope) = 1 / (lambda (1 + slope)).
    let mut age_sigma = slope_sigma / (lambda * (1.0 + slope));
    if mswd > 1.0 {
        age_sigma *= mswd.sqrt();
    }
    if !age.is_finite() || !age_sigma.is_finite() {
        return None;
    }
    Some(IsochronFit20 {
        slope,
        intercept,
        age_years: age,
        age_sigma_years: age_sigma,
        mswd,
        points: points.len(),
    })
}

/// K-Ar age in years from the radiogenic 40Ar / 40K ratio.
/// Only the electron-capture branch (lambda_e = 0.581e-10
/// /yr of the 5.543e-10 total) makes argon, so the age
/// equation carries the branching ratio.
pub fn k_ar_age_years20(ar40_k40: f64) -> Option<f64> {
    if !finite_in20(ar40_k40, 0.0, 1e9) {
        return None;
    }
    const LAMBDA_TOTAL: f64 = 5.543e-10;
    const LAMBDA_E: f64 = 0.581e-10;
    // ln_1p form: 1 + x rounds to 1 for tiny ratios.
    Some(((LAMBDA_TOTAL / LAMBDA_E) * ar40_k40).ln_1p() / LAMBDA_TOTAL)
}

/// Radiogenic 40Ar/40K ratio a closed system grows in
/// `years` (inverse of [`k_ar_age_years20`]).
pub fn k_ar_ratio20(years: f64) -> Option<f64> {
    if !finite_in20(years, 0.0, 1e13) {
        return None;
    }
    const LAMBDA_TOTAL: f64 = 5.543e-10;
    const LAMBDA_E: f64 = 0.581e-10;
    let x = LAMBDA_TOTAL * years;
    if x > 700.0 {
        return None;
    }
    Some((LAMBDA_E / LAMBDA_TOTAL) * x.exp_m1())
}

/// 40Ar/39Ar age in years from the irradiation parameter
/// `j` and the measured 40Ar*/39Ar_K ratio `r`:
/// `t = ln(1 + J R) / lambda`.
pub fn ar_ar_age_years20(j: f64, r: f64) -> Option<f64> {
    if !positive20(j, 1e6) || !finite_in20(r, 0.0, 1e12) {
        return None;
    }
    Some((j * r).ln_1p() / DecaySystem20::K40Total.lambda_per_year20())
}

/// A point on the U-Pb concordia curve.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConcordiaPoint20 {
    /// 206Pb/238U ratio.
    pub pb206_u238: f64,
    /// 207Pb/235U ratio.
    pub pb207_u235: f64,
    /// 207Pb/206Pb ratio (uses 238U/235U = 137.88).
    pub pb207_pb206: f64,
}

/// Present-day 238U/235U atomic ratio.
pub const U238_U23520: f64 = 137.88;

/// Concordia point for a closed system of age `years`. At
/// 1,000 Ma: 206Pb/238U is about 0.1678 and 207Pb/235U
/// about 1.677.
pub fn concordia_point20(years: f64) -> Option<ConcordiaPoint20> {
    let pb206 = daughter_parent_ratio20(DecaySystem20::U238Pb206, years)?;
    let pb207 = daughter_parent_ratio20(DecaySystem20::U235Pb207, years)?;
    if pb206 <= 0.0 {
        return None;
    }
    Some(ConcordiaPoint20 {
        pb206_u238: pb206,
        pb207_u235: pb207,
        pb207_pb206: pb207 / (U238_U23520 * pb206),
    })
}

/// 207Pb/206Pb age in years from the measured ratio, solved
/// by bounded bisection on the concordia relation.
/// The ratio rises monotonically from about 0.046 at age
/// zero; ratios at or below that floor are refused.
pub fn pb207_pb206_age_years20(ratio: f64) -> Option<f64> {
    if !finite_in20(ratio, 0.0, 1e6) {
        return None;
    }
    let lambda238 = DecaySystem20::U238Pb206.lambda_per_year20();
    let lambda235 = DecaySystem20::U235Pb207.lambda_per_year20();
    let floor = lambda235 / (U238_U23520 * lambda238);
    if ratio <= floor {
        return None;
    }
    // Bisection on f(t) = (exp(l235 t)-1) - ratio*137.88*(exp(l238 t)-1):
    // f dips negative just above t = 0 (the ratio floor check
    // above guarantees the initial slope is negative) and
    // crosses zero exactly once, at the age.
    let f = |t: f64| (lambda235 * t).exp_m1() - ratio * U238_U23520 * (lambda238 * t).exp_m1();
    let (mut lo, mut hi) = (0.0_f64, 2.0e10_f64);
    if !(f(hi) > 0.0) {
        return None;
    }
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if f(mid) < 0.0 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(0.5 * (lo + hi))
}

/// Discordance of a measured U-Pb pair, percent: how far
/// the 206Pb/238U age falls short of the 207Pb/235U age.
/// Zero is concordant; positive is normal (lead-loss)
/// discordance.
pub fn discordance_percent20(pb206_u238: f64, pb207_u235: f64) -> Option<f64> {
    let age206 = age_from_ratio20(DecaySystem20::U238Pb206, pb206_u238)?;
    let age207 = age_from_ratio20(DecaySystem20::U235Pb207, pb207_u235)?;
    if age207 <= 0.0 {
        return None;
    }
    Some(100.0 * (1.0 - age206 / age207))
}

/// Upper-intercept age (years) of a discordia line through
/// two measured points `(206Pb/238U, 207Pb/235U)`, found by
/// bounded bisection on where the line meets concordia.
/// The classic reading: upper intercept dates crystallisation,
/// lower intercept the lead-loss event. Returns the older
/// intersection in `[0, 10 Ga]`; `None` if the line misses.
pub fn discordia_upper_intercept20(x1: f64, y1: f64, x2: f64, y2: f64) -> Option<f64> {
    for v in [x1, y1, x2, y2] {
        if !finite_in20(v, 0.0, 1e6) {
            return None;
        }
    }
    if (x2 - x1).abs() < 1e-15 {
        return None;
    }
    let slope = (y2 - y1) / (x2 - x1);
    let gap = |t: f64| -> Option<f64> {
        if t == 0.0 {
            return Some(0.0 - (y1 + slope * (0.0 - x1)));
        }
        let point = concordia_point20(t)?;
        Some(point.pb207_u235 - (y1 + slope * (point.pb206_u238 - x1)))
    };
    // Scan for the last sign change, then bisect it.
    let steps = 2_000;
    let mut prev_t = 0.0;
    let mut prev_gap = gap(0.0)?;
    let mut bracket = None;
    for i in 1..=steps {
        let t = 1.0e10 * i as f64 / steps as f64;
        let g = gap(t)?;
        if prev_gap == 0.0 {
            bracket = Some((prev_t, prev_t));
        } else if (prev_gap < 0.0) != (g < 0.0) {
            bracket = Some((prev_t, t));
        }
        prev_t = t;
        prev_gap = g;
    }
    let (mut lo, mut hi) = bracket?;
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        let g_lo = gap(lo)?;
        let g_mid = gap(mid)?;
        if (g_lo < 0.0) == (g_mid < 0.0) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(0.5 * (lo + hi))
}

// ---------- geologic time scale and polarity chrons ----------

/// Rank of a chronostratigraphic unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoRank20 {
    /// Eon (Hadean, Archean, Proterozoic, Phanerozoic).
    Eon,
    /// Era (Paleozoic, Mesozoic, Cenozoic, and the
    /// Proterozoic/Archean eras).
    Era,
    /// Period (Cambrian ... Quaternary).
    Period,
    /// Epoch (Paleocene ... Holocene).
    Epoch,
}

/// One named unit of the geologic time scale. Ages are
/// millions of years before present (Ma); `start_ma` is the
/// older boundary, `end_ma` the younger.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoUnit20 {
    /// Unit name, e.g. "Cretaceous".
    pub name: &'static str,
    /// Rank of the unit.
    pub rank: GeoRank20,
    /// Older boundary, Ma before present.
    pub start_ma: f64,
    /// Younger boundary, Ma before present (0 = present).
    pub end_ma: f64,
}

impl GeoUnit20 {
    fn valid20(self) -> bool {
        finite_in20(self.start_ma, 0.0, MAX_AGE_MA20)
            && finite_in20(self.end_ma, 0.0, MAX_AGE_MA20)
            && self.end_ma <= self.start_ma
    }

    /// Duration of the unit in millions of years; `None`
    /// for a forged unit (inverted/negative/non-finite
    /// boundaries) instead of a negative duration
    /// (proof 17).
    pub fn duration_ma20(self) -> Option<f64> {
        self.valid20().then_some(self.start_ma - self.end_ma)
    }

    /// Whether an age in Ma falls in this unit. Boundaries
    /// belong to the younger unit, the ICS convention that
    /// a boundary age starts the unit above it. A forged
    /// unit contains nothing.
    pub fn contains_ma20(self, age_ma: f64) -> bool {
        self.valid20()
            && finite_in20(age_ma, 0.0, MAX_AGE_MA20)
            && (age_ma > self.end_ma && age_ma <= self.start_ma
                || (self.end_ma == 0.0 && age_ma == 0.0))
    }
}

const fn geo20(name: &'static str, rank: GeoRank20, start_ma: f64, end_ma: f64) -> GeoUnit20 {
    GeoUnit20 {
        name,
        rank,
        start_ma,
        end_ma,
    }
}

/// Eons, oldest first. Boundary ages follow the ICS chart
/// (Phanerozoic base 538.8 Ma); the Hadean/Archean boundary
/// is the conventional 4,031 Ma.
pub const GEOLOGIC_EONS20: &[GeoUnit20] = &[
    geo20("Hadean", GeoRank20::Eon, 4567.0, 4031.0),
    geo20("Archean", GeoRank20::Eon, 4031.0, 2500.0),
    geo20("Proterozoic", GeoRank20::Eon, 2500.0, 538.8),
    geo20("Phanerozoic", GeoRank20::Eon, 538.8, 0.0),
];

/// Eras, oldest first.
pub const GEOLOGIC_ERAS20: &[GeoUnit20] = &[
    geo20("Eoarchean", GeoRank20::Era, 4031.0, 3600.0),
    geo20("Paleoarchean", GeoRank20::Era, 3600.0, 3200.0),
    geo20("Mesoarchean", GeoRank20::Era, 3200.0, 2800.0),
    geo20("Neoarchean", GeoRank20::Era, 2800.0, 2500.0),
    geo20("Paleoproterozoic", GeoRank20::Era, 2500.0, 1600.0),
    geo20("Mesoproterozoic", GeoRank20::Era, 1600.0, 1000.0),
    geo20("Neoproterozoic", GeoRank20::Era, 1000.0, 538.8),
    geo20("Paleozoic", GeoRank20::Era, 538.8, 251.902),
    geo20("Mesozoic", GeoRank20::Era, 251.902, 66.0),
    geo20("Cenozoic", GeoRank20::Era, 66.0, 0.0),
];

/// Periods, oldest first (Proterozoic and Phanerozoic).
pub const GEOLOGIC_PERIODS20: &[GeoUnit20] = &[
    geo20("Siderian", GeoRank20::Period, 2500.0, 2300.0),
    geo20("Rhyacian", GeoRank20::Period, 2300.0, 2050.0),
    geo20("Orosirian", GeoRank20::Period, 2050.0, 1800.0),
    geo20("Statherian", GeoRank20::Period, 1800.0, 1600.0),
    geo20("Calymmian", GeoRank20::Period, 1600.0, 1400.0),
    geo20("Ectasian", GeoRank20::Period, 1400.0, 1200.0),
    geo20("Stenian", GeoRank20::Period, 1200.0, 1000.0),
    geo20("Tonian", GeoRank20::Period, 1000.0, 720.0),
    geo20("Cryogenian", GeoRank20::Period, 720.0, 635.0),
    geo20("Ediacaran", GeoRank20::Period, 635.0, 538.8),
    geo20("Cambrian", GeoRank20::Period, 538.8, 486.9),
    geo20("Ordovician", GeoRank20::Period, 486.9, 443.8),
    geo20("Silurian", GeoRank20::Period, 443.8, 419.2),
    geo20("Devonian", GeoRank20::Period, 419.2, 358.9),
    geo20("Carboniferous", GeoRank20::Period, 358.9, 298.9),
    geo20("Permian", GeoRank20::Period, 298.9, 251.902),
    geo20("Triassic", GeoRank20::Period, 251.902, 201.4),
    geo20("Jurassic", GeoRank20::Period, 201.4, 145.0),
    geo20("Cretaceous", GeoRank20::Period, 145.0, 66.0),
    geo20("Paleogene", GeoRank20::Period, 66.0, 23.03),
    geo20("Neogene", GeoRank20::Period, 23.03, 2.58),
    geo20("Quaternary", GeoRank20::Period, 2.58, 0.0),
];

/// Epochs of the Cenozoic (the span with formal epoch
/// names in everyday use), oldest first.
pub const GEOLOGIC_EPOCHS20: &[GeoUnit20] = &[
    geo20("Paleocene", GeoRank20::Epoch, 66.0, 56.0),
    geo20("Eocene", GeoRank20::Epoch, 56.0, 33.9),
    geo20("Oligocene", GeoRank20::Epoch, 33.9, 23.03),
    geo20("Miocene", GeoRank20::Epoch, 23.03, 5.333),
    geo20("Pliocene", GeoRank20::Epoch, 5.333, 2.58),
    geo20("Pleistocene", GeoRank20::Epoch, 2.58, 0.0117),
    geo20("Holocene", GeoRank20::Epoch, 0.0117, 0.0),
];

fn geo_table20(rank: GeoRank20) -> &'static [GeoUnit20] {
    match rank {
        GeoRank20::Eon => GEOLOGIC_EONS20,
        GeoRank20::Era => GEOLOGIC_ERAS20,
        GeoRank20::Period => GEOLOGIC_PERIODS20,
        GeoRank20::Epoch => GEOLOGIC_EPOCHS20,
    }
}

/// The unit of `rank` containing an age in Ma, or `None`
/// outside the table's span (e.g. an epoch for a Mesozoic
/// age, or a period for an Archean age).
pub fn geo_unit_at_ma20(rank: GeoRank20, age_ma: f64) -> Option<GeoUnit20> {
    if !finite_in20(age_ma, 0.0, MAX_AGE_MA20) {
        return None;
    }
    geo_table20(rank)
        .iter()
        .copied()
        .find(|unit| unit.contains_ma20(age_ma))
}

/// Every rank's unit for an age, as
/// `(eon, era, period, epoch)`; ranks the tables do not
/// cover at that age come back `None`. 66 Ma exactly is
/// Cenozoic/Paleogene/Paleocene — the boundary starts the
/// younger unit.
pub fn geo_units_at_ma20(
    age_ma: f64,
) -> Option<(
    Option<GeoUnit20>,
    Option<GeoUnit20>,
    Option<GeoUnit20>,
    Option<GeoUnit20>,
)> {
    if !finite_in20(age_ma, 0.0, MAX_AGE_MA20) {
        return None;
    }
    let units = (
        geo_unit_at_ma20(GeoRank20::Eon, age_ma),
        geo_unit_at_ma20(GeoRank20::Era, age_ma),
        geo_unit_at_ma20(GeoRank20::Period, age_ma),
        geo_unit_at_ma20(GeoRank20::Epoch, age_ma),
    );
    // Ages past the oldest unit matched nothing at any
    // rank: an all-None tuple is a refusal, not an answer
    // (proof 16).
    if units.0.is_none() && units.1.is_none() && units.2.is_none() && units.3.is_none() {
        return None;
    }
    Some(units)
}

/// Look a unit up by name (case-insensitive) across all
/// ranks.
pub fn geo_unit_by_name20(name: &str) -> Option<GeoUnit20> {
    if name.len() > 64 {
        return None;
    }
    for rank in [
        GeoRank20::Eon,
        GeoRank20::Era,
        GeoRank20::Period,
        GeoRank20::Epoch,
    ] {
        for unit in geo_table20(rank) {
            if unit.name.eq_ignore_ascii_case(name) {
                return Some(*unit);
            }
        }
    }
    None
}

/// The nearest period boundary to an age, as
/// `(boundary_ma, signed_distance_ma)` where a positive
/// distance means the age is older than the boundary.
/// The end-Cretaceous boundary at 66 Ma is the classic
/// example.
pub fn nearest_period_boundary20(age_ma: f64) -> Option<(f64, f64)> {
    if !finite_in20(age_ma, 0.0, MAX_AGE_MA20) {
        return None;
    }
    let mut best: Option<(f64, f64)> = None;
    for unit in GEOLOGIC_PERIODS20 {
        for boundary in [unit.start_ma, unit.end_ma] {
            let distance = age_ma - boundary;
            if best.is_none_or(|(_, d)| distance.abs() < d.abs()) {
                best = Some((boundary, distance));
            }
        }
    }
    best
}

/// Fraction of Earth history (4,567 Ma to present) elapsed
/// by an age in Ma: 0 at formation, 1 today. The
/// Phanerozoic is only the last ~12% of the story.
pub fn earth_history_fraction20(age_ma: f64) -> Option<f64> {
    if !finite_in20(age_ma, 0.0, 4567.0) {
        return None;
    }
    Some(1.0 - age_ma / 4567.0)
}

/// Where an age falls if Earth history is compressed into
/// one calendar year: returns `(month, day, hour)` of the
/// compressed date (non-leap year). The Cretaceous ends on
/// 26 December; recorded human history is the last
/// seconds of 31 December.
pub fn earth_history_calendar20(age_ma: f64) -> Option<(u32, u32, f64)> {
    let fraction = earth_history_fraction20(age_ma)?;
    let day_of_year = fraction * 365.0;
    const MONTH_DAYS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut remaining = day_of_year;
    for (index, &days) in MONTH_DAYS.iter().enumerate() {
        if remaining < days as f64 {
            let day = remaining.floor() as u32 + 1;
            let hour = (remaining - remaining.floor()) * 24.0;
            return Some((index as u32 + 1, day.min(days), hour));
        }
        remaining -= days as f64;
    }
    // End of the compressed year: Dec 31 at the last
    // representable hour fraction, never hour 24 (proof 16).
    Some((12, 31, 24.0f64.next_down()))
}

/// Format an age in Ma with the conventional unit scaling:
/// Ga above 1,000 Ma, Ma down to 1, ka below that.
pub fn format_age_ma20(age_ma: f64) -> Option<String> {
    if !finite_in20(age_ma, 0.0, MAX_AGE_MA20) {
        return None;
    }
    if age_ma >= 1000.0 {
        Some(format!("{:.3} Ga", age_ma / 1000.0))
    } else if age_ma >= 1.0 {
        Some(format!("{age_ma:.2} Ma"))
    } else {
        Some(format!("{:.1} ka", age_ma * 1000.0))
    }
}

/// Geomagnetic polarity of a chron.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Polarity20 {
    /// Normal polarity (field like today's).
    Normal,
    /// Reversed polarity.
    Reversed,
}

/// One geomagnetic polarity chron or subchron.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PolarityChron20 {
    /// Chron name, e.g. "Brunhes".
    pub name: &'static str,
    /// Polarity during the chron.
    pub polarity: Polarity20,
    /// Older boundary, Ma.
    pub start_ma: f64,
    /// Younger boundary, Ma.
    pub end_ma: f64,
    /// True for a short subchron inside a longer chron.
    pub subchron: bool,
}

const fn chron20(
    name: &'static str,
    polarity: Polarity20,
    start_ma: f64,
    end_ma: f64,
    subchron: bool,
) -> PolarityChron20 {
    PolarityChron20 {
        name,
        polarity,
        start_ma,
        end_ma,
        subchron,
    }
}

/// Geomagnetic polarity time scale, present back to about
/// 5.24 Ma (the span used for magnetostratigraphic dating
/// of young sediments), oldest first.
pub const POLARITY_CHRONS20: &[PolarityChron20] = &[
    chron20("Gilbert", Polarity20::Reversed, 5.235, 3.596, false),
    chron20("Cochiti", Polarity20::Normal, 4.300, 4.187, true),
    chron20("Nunivak", Polarity20::Normal, 4.631, 4.493, true),
    chron20("Sidufjall", Polarity20::Normal, 4.896, 4.799, true),
    chron20("Thvera", Polarity20::Normal, 5.235, 4.997, true),
    chron20("Gauss", Polarity20::Normal, 3.596, 2.595, false),
    chron20("Kaena", Polarity20::Reversed, 3.116, 3.032, true),
    chron20("Mammoth", Polarity20::Reversed, 3.330, 3.207, true),
    chron20("Matuyama", Polarity20::Reversed, 2.595, 0.773, false),
    chron20("Olduvai", Polarity20::Normal, 1.934, 1.775, true),
    chron20("Jaramillo", Polarity20::Normal, 1.072, 0.988, true),
    chron20("Brunhes", Polarity20::Normal, 0.773, 0.0, false),
];

/// Polarity at an age in Ma within the table's span: a
/// subchron overrides its host chron.
pub fn polarity_at_ma20(age_ma: f64) -> Option<PolarityChron20> {
    if !finite_in20(age_ma, 0.0, 5.235) {
        return None;
    }
    let contains = |c: &PolarityChron20| {
        age_ma > c.end_ma && age_ma <= c.start_ma || (c.end_ma == 0.0 && age_ma == 0.0)
    };
    POLARITY_CHRONS20
        .iter()
        .copied()
        .find(|c| c.subchron && contains(c))
        .or_else(|| {
            POLARITY_CHRONS20
                .iter()
                .copied()
                .find(|c| !c.subchron && contains(c))
        })
}

/// Number of polarity reversals (chron boundaries, counting
/// subchron entries and exits) between two ages in Ma —
/// the barcode a magnetostratigrapher matches.
pub fn reversals_between_ma20(younger_ma: f64, older_ma: f64) -> Option<usize> {
    if !finite_in20(younger_ma, 0.0, 5.235)
        || !finite_in20(older_ma, 0.0, 5.235)
        || younger_ma > older_ma
    {
        return None;
    }
    let mut boundaries: Vec<f64> = Vec::new();
    for chron in POLARITY_CHRONS20 {
        for boundary in [chron.start_ma, chron.end_ma] {
            if boundary > younger_ma
                && boundary < older_ma
                && !boundaries.iter().any(|b| (b - boundary).abs() < 1e-9)
            {
                boundaries.push(boundary);
            }
        }
    }
    Some(boundaries.len())
}

/// Mean chron duration in the table, Ma (host chrons only):
/// reversals have averaged a few hundred thousand years
/// apart in the recent record, with the present Brunhes
/// chron already 773 ka long.
pub fn mean_chron_duration_ma20() -> f64 {
    let hosts: Vec<&PolarityChron20> = POLARITY_CHRONS20.iter().filter(|c| !c.subchron).collect();
    let total: f64 = hosts.iter().map(|c| c.start_ma - c.end_ma).sum();
    total / hosts.len() as f64
}

// ---------- orbital-mechanics time: Kepler, transfers ----------

fn wrap_pi20(angle: f64) -> f64 {
    let mut a = angle % (2.0 * std::f64::consts::PI);
    if a > std::f64::consts::PI {
        a -= 2.0 * std::f64::consts::PI;
    } else if a < -std::f64::consts::PI {
        a += 2.0 * std::f64::consts::PI;
    }
    a
}

/// Solve Kepler's equation `M = E - e sin E` for the
/// eccentric anomaly `E` (radians), eccentricity in
/// [0, [`MAX_KEPLER_ECC20`]). Newton iteration from a
/// good starter with a bisection fallback, so high
/// eccentricities still converge. At e = 0.5, M = 1 rad,
/// E is about 1.4987 rad.
pub fn kepler_eccentric_anomaly20(mean_anomaly_rad: f64, eccentricity: f64) -> Option<f64> {
    if !finite_in20(mean_anomaly_rad, -1e9, 1e9)
        || !finite_in20(eccentricity, 0.0, MAX_KEPLER_ECC20)
    {
        return None;
    }
    let m = wrap_pi20(mean_anomaly_rad);
    if eccentricity == 0.0 || m == 0.0 {
        return Some(m);
    }
    // Newton with the standard starter; fall back to
    // bisection on [-pi, pi] (f is monotonic there).
    let mut e_anom = if eccentricity < 0.8 {
        m
    } else {
        std::f64::consts::PI * m.signum()
    };
    for _ in 0..50 {
        let f = e_anom - eccentricity * e_anom.sin() - m;
        let df = 1.0 - eccentricity * e_anom.cos();
        // Converge on the step, not the residual: at high
        // eccentricity df ~ 1e-6 amplifies a 1e-13 residual
        // into a 1e-7 error in E.
        let step = f / df;
        e_anom -= step;
        if !e_anom.is_finite() {
            break;
        }
        if step.abs() < 1e-14 {
            return Some(e_anom);
        }
    }
    let (mut lo, mut hi) = (-std::f64::consts::PI, std::f64::consts::PI);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        let f = mid - eccentricity * mid.sin() - m;
        if f < 0.0 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(0.5 * (lo + hi))
}

/// Mean anomaly from eccentric anomaly: `M = E - e sin E`.
pub fn mean_anomaly20(eccentric_anomaly_rad: f64, eccentricity: f64) -> Option<f64> {
    if !finite_in20(eccentric_anomaly_rad, -1e9, 1e9)
        || !finite_in20(eccentricity, 0.0, MAX_KEPLER_ECC20)
    {
        return None;
    }
    Some(wrap_pi20(
        eccentric_anomaly_rad - eccentricity * eccentric_anomaly_rad.sin(),
    ))
}

/// True anomaly from eccentric anomaly, radians in
/// (-pi, pi].
pub fn true_anomaly_from_eccentric20(eccentric_anomaly_rad: f64, eccentricity: f64) -> Option<f64> {
    if !finite_in20(eccentric_anomaly_rad, -1e9, 1e9)
        || !finite_in20(eccentricity, 0.0, MAX_KEPLER_ECC20)
    {
        return None;
    }
    let half = 0.5 * eccentric_anomaly_rad;
    let nu = 2.0
        * ((1.0 + eccentricity).sqrt() * half.sin())
            .atan2((1.0 - eccentricity).sqrt() * half.cos());
    Some(wrap_pi20(nu))
}

/// Eccentric anomaly from true anomaly, radians in
/// (-pi, pi].
pub fn eccentric_anomaly_from_true20(true_anomaly_rad: f64, eccentricity: f64) -> Option<f64> {
    if !finite_in20(true_anomaly_rad, -1e9, 1e9)
        || !finite_in20(eccentricity, 0.0, MAX_KEPLER_ECC20)
    {
        return None;
    }
    let half = 0.5 * true_anomaly_rad;
    let e_anom = 2.0
        * ((1.0 - eccentricity).sqrt() * half.sin())
            .atan2((1.0 + eccentricity).sqrt() * half.cos());
    Some(wrap_pi20(e_anom))
}

/// True anomaly directly from mean anomaly (Kepler solve
/// plus conversion).
pub fn true_anomaly20(mean_anomaly_rad: f64, eccentricity: f64) -> Option<f64> {
    let e_anom = kepler_eccentric_anomaly20(mean_anomaly_rad, eccentricity)?;
    true_anomaly_from_eccentric20(e_anom, eccentricity)
}

/// Radius at a true anomaly for semi-major axis `a`
/// (any length unit, returned in the same unit):
/// `r = a(1-e^2)/(1+e cos nu)`.
pub fn orbital_radius20(semi_major: f64, eccentricity: f64, true_anomaly_rad: f64) -> Option<f64> {
    if !positive20(semi_major, 1e18)
        || !finite_in20(eccentricity, 0.0, MAX_KEPLER_ECC20)
        || !finite_in20(true_anomaly_rad, -1e9, 1e9)
    {
        return None;
    }
    Some(
        semi_major * (1.0 - eccentricity * eccentricity)
            / (1.0 + eccentricity * true_anomaly_rad.cos()),
    )
}

/// Orbital period in seconds from semi-major axis in metres
/// around a body with gravitational parameter `mu`:
/// Kepler's third law. Earth's 1 AU around the Sun gives
/// one Julian year to within minutes.
pub fn orbital_period_secs20(mu: f64, semi_major_m: f64) -> Option<f64> {
    if !positive20(mu, 1e30) || !positive20(semi_major_m, 1e18) {
        return None;
    }
    // a*sqrt(a/mu) factored to avoid a^3/mu overflowing
    // for tiny mu (proof round 7); refuse non-finite.
    let period = 2.0 * std::f64::consts::PI * (semi_major_m / mu.sqrt()) * semi_major_m.sqrt();
    period.is_finite().then_some(period)
}

/// Mean motion in radians per second.
pub fn mean_motion20(mu: f64, semi_major_m: f64) -> Option<f64> {
    if !positive20(mu, 1e30) || !positive20(semi_major_m, 1e18) {
        return None;
    }
    // sqrt(mu/a)/a: a*sqrt(a) underflowed to 0 at tiny a
    // (proof round 12); the ratio form also avoids mu/a^3
    // overflow at the caps.
    let motion = (mu / semi_major_m).sqrt() / semi_major_m;
    if motion.is_finite() && motion > 0.0 {
        return Some(motion);
    }
    // mu/a itself overflowed/underflowed: log domain.
    let motion = (0.5 * (mu.ln() - 3.0 * semi_major_m.ln())).exp();
    motion.is_finite().then_some(motion)
}

/// Time of flight in seconds between two true anomalies on
/// an elliptical orbit, travelling forward (increasing
/// anomaly, wrapping past periapsis). Half an orbit from
/// periapsis to apoapsis is half the period at any
/// eccentricity — but the quarter points are not quarters
/// of the period, which is Kepler's second law at work.
pub fn time_of_flight_secs20(
    mu: f64,
    semi_major_m: f64,
    eccentricity: f64,
    from_true_rad: f64,
    to_true_rad: f64,
) -> Option<f64> {
    let n = mean_motion20(mu, semi_major_m)?;
    let e_from = eccentric_anomaly_from_true20(from_true_rad, eccentricity)?;
    let e_to = eccentric_anomaly_from_true20(to_true_rad, eccentricity)?;
    let m_from = e_from - eccentricity * e_from.sin();
    let m_to = e_to - eccentricity * e_to.sin();
    let mut delta_m = m_to - m_from;
    if delta_m < 0.0 {
        delta_m += 2.0 * std::f64::consts::PI;
    }
    Some(delta_m / n)
}

/// Vis-viva speed in m/s at radius `radius_m` on an orbit
/// of semi-major axis `semi_major_m` (negative semi-major
/// axis for a hyperbola, the convention that makes the
/// formula work there too). Earth at 1 AU: about
/// 29.78 km/s.
pub fn vis_viva_speed20(mu: f64, radius_m: f64, semi_major_m: f64) -> Option<f64> {
    if !positive20(mu, 1e30)
        || !positive20(radius_m, 1e18)
        || !finite_in20(semi_major_m, -1e18, 1e18)
        || semi_major_m == 0.0
    {
        return None;
    }
    // sqrt(mu) * sqrt(term): mu * term overflowed although
    // the speed is representable.
    let term = 2.0 / radius_m - 1.0 / semi_major_m;
    if term < 0.0 {
        return None;
    }
    let speed = mu.sqrt() * term.sqrt();
    speed.is_finite().then_some(speed)
}

/// Escape speed in m/s at `radius_m`: sqrt(2) times the
/// circular speed. At Earth's surface about 11.19 km/s.
pub fn escape_speed20(mu: f64, radius_m: f64) -> Option<f64> {
    if !positive20(mu, 1e30) || !positive20(radius_m, 1e18) {
        return None;
    }
    let speed = std::f64::consts::SQRT_2 * mu.sqrt() / radius_m.sqrt();
    speed.is_finite().then_some(speed)
}

/// Solve the hyperbolic Kepler equation `M = e sinh H - H`
/// (e > 1) for the hyperbolic anomaly `H`.
pub fn hyperbolic_anomaly20(mean_anomaly: f64, eccentricity: f64) -> Option<f64> {
    if !finite_in20(mean_anomaly, -1e12, 1e12)
        || !finite_in20(eccentricity, 1.0, 1e6)
        || eccentricity <= 1.0
    {
        return None;
    }
    // asinh(M/e) is a robust starter.
    let mut h = (mean_anomaly / eccentricity).asinh();
    for _ in 0..100 {
        let f = eccentricity * h.sinh() - h - mean_anomaly;
        if f.abs() < 1e-12 * (1.0 + mean_anomaly.abs()) {
            return Some(h);
        }
        let df = eccentricity * h.cosh() - 1.0;
        h -= f / df;
        if !h.is_finite() || h.abs() > 700.0 {
            return None;
        }
    }
    None
}

/// True anomaly on a hyperbolic trajectory from its
/// hyperbolic anomaly.
pub fn hyperbolic_true_anomaly20(hyperbolic_anomaly: f64, eccentricity: f64) -> Option<f64> {
    if !finite_in20(hyperbolic_anomaly, -700.0, 700.0)
        || !finite_in20(eccentricity, 1.0, 1e6)
        || eccentricity <= 1.0
    {
        return None;
    }
    let nu = 2.0
        * (((eccentricity + 1.0) / (eccentricity - 1.0)).sqrt()
            * (0.5 * hyperbolic_anomaly).tanh())
        .atan();
    Some(nu)
}

/// Barker's equation for a parabolic orbit (e = 1): time in
/// seconds from periapsis passage to true anomaly `nu`,
/// for periapsis distance `periapsis_m`. The tangent
/// half-angle form: `t = sqrt(2 q^3/mu) (D + D^3/3)` with
/// `D = tan(nu/2)`.
pub fn barker_time_secs20(mu: f64, periapsis_m: f64, true_anomaly_rad: f64) -> Option<f64> {
    if !positive20(mu, 1e30)
        || !positive20(periapsis_m, 1e18)
        || !finite_in20(true_anomaly_rad, -3.13, 3.13)
    {
        return None;
    }
    let d = (0.5 * true_anomaly_rad).tan();
    // Factored so q^3/mu does not overflow (inf * 0 was
    // NaN at nu = 0).
    let coeff = std::f64::consts::SQRT_2 * periapsis_m.sqrt() * periapsis_m / mu.sqrt();
    let t = coeff * (d + d.powi(3) / 3.0);
    t.is_finite().then_some(t)
}

/// A Hohmann transfer between two circular coplanar orbits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HohmannTransfer20 {
    /// Transfer-orbit semi-major axis, metres.
    pub semi_major_m: f64,
    /// Time of flight (half the transfer period), seconds.
    pub time_of_flight_secs: f64,
    /// Departure burn magnitude, m/s.
    pub departure_delta_v: f64,
    /// Arrival burn magnitude, m/s.
    pub arrival_delta_v: f64,
    /// Total delta-v, m/s.
    pub total_delta_v: f64,
    /// Phase angle the target must lead by at departure,
    /// radians in [0, 2pi): the target travels
    /// `pi - phase`... precisely, departure geometry needs
    /// the target ahead by this angle so both arrive at the
    /// rendezvous point together.
    pub required_phase_rad: f64,
}

/// Hohmann transfer from circular orbit radius `from_m` to
/// `to_m` around `mu`. Earth (1 AU) to Mars (1.524 AU):
/// about 259 days of flight, about 5.6 km/s total heliocentric
/// delta-v, and Mars must lead Earth by about 44 degrees at
/// departure.
pub fn hohmann_transfer20(mu: f64, from_m: f64, to_m: f64) -> Option<HohmannTransfer20> {
    if !positive20(mu, 1e30) || !positive20(from_m, 1e18) || !positive20(to_m, 1e18) {
        return None;
    }
    if from_m == to_m {
        return None;
    }
    let a_t = 0.5 * (from_m + to_m);
    // Factored forms: a_t^3/mu and mu/r overflowed for
    // tiny mu although every result is representable.
    let tof = std::f64::consts::PI * a_t.sqrt() * a_t / mu.sqrt();
    let v_from_circ = mu.sqrt() / from_m.sqrt();
    let v_to_circ = mu.sqrt() / to_m.sqrt();
    let v_depart = vis_viva_speed20(mu, from_m, a_t)?;
    let v_arrive = vis_viva_speed20(mu, to_m, a_t)?;
    let departure = (v_depart - v_from_circ).abs();
    let arrival = (v_to_circ - v_arrive).abs();
    // Target angular rate times flight time is how far the
    // target moves; it must start pi minus that ahead.
    // pi * (a_t/to)^(3/2): the mean-motion-times-tof form
    // was 0 * inf for tiny mu.
    let ratio = a_t / to_m;
    let target_travel = std::f64::consts::PI * ratio * ratio.sqrt();
    let mut phase = std::f64::consts::PI - target_travel;
    phase %= 2.0 * std::f64::consts::PI;
    if phase < 0.0 {
        phase += 2.0 * std::f64::consts::PI;
    }
    if !tof.is_finite() || !departure.is_finite() || !arrival.is_finite() || !phase.is_finite() {
        return None;
    }
    Some(HohmannTransfer20 {
        semi_major_m: a_t,
        time_of_flight_secs: tof,
        departure_delta_v: departure,
        arrival_delta_v: arrival,
        total_delta_v: departure + arrival,
        required_phase_rad: phase,
    })
}

/// Synodic period in seconds between two circular orbits:
/// how often the same relative geometry recurs. Earth-Mars
/// is about 780 days, which is why Mars windows come every
/// 26 months.
/// `n_a - n_b` for circular orbits, factored as
/// `n_a (1 - (a/b)^(3/2))` through ln_1p/expm1: the direct
/// difference of mean motions cancels almost completely
/// for near-equal radii (28% error at 1 ulp separation).
fn mean_motion_diff20(mu: f64, radius_a_m: f64, radius_b_m: f64) -> Option<f64> {
    // Radii to 2e18 m here (mean_motion20 caps at 1e18):
    // a pair straddling that cap by one ulp is exactly
    // where the factored difference matters.
    if !positive20(mu, 1e30) || !positive20(radius_a_m, 2e18) || !positive20(radius_b_m, 2e18) {
        return None;
    }
    let n_a = mu.sqrt() / (radius_a_m * radius_a_m.sqrt());
    if !n_a.is_finite() {
        return None;
    }
    if radius_a_m == radius_b_m {
        return Some(0.0);
    }
    let delta = (radius_b_m - radius_a_m) / radius_a_m;
    let factor = -(-1.5 * delta.ln_1p()).exp_m1();
    let diff = n_a * factor;
    diff.is_finite().then_some(diff)
}

pub fn synodic_period_secs20(mu: f64, radius_a_m: f64, radius_b_m: f64) -> Option<f64> {
    let relative = mean_motion_diff20(mu, radius_a_m, radius_b_m)?.abs();
    if relative == 0.0 {
        return None;
    }
    let period = 2.0 * std::f64::consts::PI / relative;
    period.is_finite().then_some(period)
}

/// Wait in seconds until the target's phase angle relative
/// to the departure body first reaches `required_phase_rad`
/// (e.g. from [`hohmann_transfer20`]), given the current
/// phase and both circular-orbit radii. The phase advances
/// at the difference of mean motions.
pub fn phase_wait_secs20(
    mu: f64,
    from_m: f64,
    to_m: f64,
    current_phase_rad: f64,
    required_phase_rad: f64,
) -> Option<f64> {
    if !finite_in20(current_phase_rad, -1e9, 1e9) || !finite_in20(required_phase_rad, -1e9, 1e9) {
        return None;
    }
    let rate = -mean_motion_diff20(mu, from_m, to_m)?;
    if rate == 0.0 {
        return None;
    }
    let two_pi = 2.0 * std::f64::consts::PI;
    let mut delta = (required_phase_rad - current_phase_rad) % two_pi;
    if rate > 0.0 {
        if delta < 0.0 {
            delta += two_pi;
        }
        Some(delta / rate)
    } else {
        if delta > 0.0 {
            delta -= two_pi;
        }
        Some(delta / rate)
    }
}

/// Hill-sphere radius in metres: how far a body's gravity
/// dominates its parent's tides,
/// `a (m / 3M)^(1/3)` from semi-major axis and mass ratio.
/// Earth's Hill sphere is about 0.01 AU.
pub fn hill_radius_m20(semi_major_m: f64, mass_ratio: f64) -> Option<f64> {
    if !positive20(semi_major_m, 1e18) || !finite_in20(mass_ratio, 0.0, 1.0) {
        return None;
    }
    if mass_ratio <= 0.0 {
        return None;
    }
    Some(semi_major_m * (mass_ratio / 3.0).cbrt())
}

/// Roche limit in metres for a fluid satellite:
/// `2.44 R (rho_primary / rho_satellite)^(1/3)`.
pub fn roche_limit_m20(primary_radius_m: f64, density_ratio: f64) -> Option<f64> {
    if !positive20(primary_radius_m, 1e12) || !positive20(density_ratio, 1e9) {
        return None;
    }
    Some(2.44 * primary_radius_m * density_ratio.cbrt())
}

// ---------- Milankovitch forcing: Berger insolation ----------

/// Orbital elements that drive seasonal insolation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrbitalElements20 {
    /// Orbital eccentricity (Earth now about 0.0167).
    pub eccentricity: f64,
    /// Obliquity, degrees (Earth now about 23.44).
    pub obliquity_deg: f64,
    /// Longitude of perihelion from the vernal equinox,
    /// degrees (Earth now about 102.9, perihelion in early
    /// January).
    pub perihelion_longitude_deg: f64,
}

impl OrbitalElements20 {
    /// Present-day (J2000-ish) Earth elements.
    pub fn earth_present20() -> Self {
        OrbitalElements20 {
            eccentricity: 0.016_708_6,
            obliquity_deg: 23.439_3,
            perihelion_longitude_deg: 102.937_2,
        }
    }

    fn valid20(self) -> bool {
        finite_in20(self.eccentricity, 0.0, 0.9)
            && finite_in20(self.obliquity_deg, 0.0, 90.0)
            && finite_in20(self.perihelion_longitude_deg, -1e6, 1e6)
    }
}

/// Schematic Milankovitch element evolution: eccentricity,
/// obliquity and perihelion longitude as sinusoids at the
/// dominant periods (about 100 ka, 41 ka and 21 ka),
/// phased to match the present day and its trends
/// (eccentricity and obliquity both currently decreasing).
/// This is the textbook picture, not a Laskar integration;
/// use it for teaching-scale spans of a few hundred
/// thousand years, which is all it claims.
pub fn milankovitch_elements20(years_from_present: f64) -> Option<OrbitalElements20> {
    if !finite_in20(years_from_present, -5e6, 5e6) {
        return None;
    }
    let t = years_from_present;
    let eccentricity = 0.016_708_6 - 0.010 * (2.0 * std::f64::consts::PI * t / 100_000.0).sin();
    let obliquity_deg = 23.439_3 - 1.2 * (2.0 * std::f64::consts::PI * t / 41_000.0).sin();
    let mut perihelion = 102.937_2 + 360.0 * t / 21_000.0;
    perihelion %= 360.0;
    if perihelion < 0.0 {
        perihelion += 360.0;
    }
    Some(OrbitalElements20 {
        eccentricity: eccentricity.max(0.0),
        obliquity_deg,
        perihelion_longitude_deg: perihelion,
    })
}

/// Climatic precession index `e sin(varpi)`: the quantity
/// whose sign decides which hemisphere gets the intense
/// summer. Positive now (northern summer near aphelion,
/// mild); it flips with the roughly 21 ka precession cycle.
pub fn climatic_precession20(elements: OrbitalElements20) -> Option<f64> {
    if !elements.valid20() {
        return None;
    }
    Some(elements.eccentricity * elements.perihelion_longitude_deg.to_radians().sin())
}

/// Solar declination in degrees at true solar longitude
/// `solar_longitude_deg` (0 = March equinox, 90 = June
/// solstice) for the given obliquity.
pub fn solar_declination_deg20(obliquity_deg: f64, solar_longitude_deg: f64) -> Option<f64> {
    if !finite_in20(obliquity_deg, 0.0, 90.0) || !finite_in20(solar_longitude_deg, -1e6, 1e6) {
        return None;
    }
    let sin_dec = obliquity_deg.to_radians().sin() * solar_longitude_deg.to_radians().sin();
    Some(sin_dec.clamp(-1.0, 1.0).asin().to_degrees())
}

/// Earth-Sun distance factor `(a/r)^2` at a solar
/// longitude, the eccentricity modulation of insolation:
/// about 1.034 at perihelion now, 0.967 at aphelion — a
/// roughly 7% swing in received sunlight.
pub fn distance_factor20(elements: OrbitalElements20, solar_longitude_deg: f64) -> Option<f64> {
    if !elements.valid20() || !finite_in20(solar_longitude_deg, -1e6, 1e6) {
        return None;
    }
    let e = elements.eccentricity;
    let nu = (solar_longitude_deg - elements.perihelion_longitude_deg).to_radians();
    let factor = (1.0 + e * nu.cos()) / (1.0 - e * e);
    Some(factor * factor)
}

/// Berger (1978) daily-mean top-of-atmosphere insolation,
/// W/m^2, at latitude `latitude_deg` and true solar
/// longitude `solar_longitude_deg`:
///
/// `Q = (S0/pi) (a/r)^2 [H0 sin(phi) sin(delta) +
/// cos(phi) cos(delta) sin(H0)]`
///
/// with `cos(H0) = -tan(phi) tan(delta)` clamped for polar
/// day/night. Reference points: equator at equinox on a
/// circular orbit gives S0/pi, about 433 W/m^2; the summer
/// pole at solstice gets S0 sin(obliquity), about
/// 541 W/m^2 — more than the equator that day.
pub fn daily_insolation20(
    elements: OrbitalElements20,
    latitude_deg: f64,
    solar_longitude_deg: f64,
) -> Option<f64> {
    if !elements.valid20()
        || !finite_in20(latitude_deg, -90.0, 90.0)
        || !finite_in20(solar_longitude_deg, -1e6, 1e6)
    {
        return None;
    }
    let phi = latitude_deg.to_radians();
    let delta = solar_declination_deg20(elements.obliquity_deg, solar_longitude_deg)?.to_radians();
    let cos_h0 = (-phi.tan() * delta.tan()).clamp(-1.0, 1.0);
    let h0 = cos_h0.acos();
    let bracket = h0 * phi.sin() * delta.sin() + phi.cos() * delta.cos() * h0.sin();
    let q = SOLAR_CONSTANT20 / std::f64::consts::PI
        * distance_factor20(elements, solar_longitude_deg)?
        * bracket;
    if q < 0.0 {
        // Polar-night round-off.
        return Some(0.0);
    }
    Some(q)
}

/// Day length in hours from the sunrise hour angle at a
/// latitude and solar longitude (geometric, no refraction):
/// 24 in polar day, 0 in polar night, 12 at the equinoxes
/// everywhere.
pub fn geometric_day_length_hours20(
    obliquity_deg: f64,
    latitude_deg: f64,
    solar_longitude_deg: f64,
) -> Option<f64> {
    if !finite_in20(latitude_deg, -90.0, 90.0) {
        return None;
    }
    let delta = solar_declination_deg20(obliquity_deg, solar_longitude_deg)?.to_radians();
    let phi = latitude_deg.to_radians();
    let cos_h0 = (-phi.tan() * delta.tan()).clamp(-1.0, 1.0);
    Some(24.0 * cos_h0.acos() / std::f64::consts::PI)
}

fn insolation_integral20(
    elements: OrbitalElements20,
    latitude_deg: f64,
    from_longitude_deg: f64,
    to_longitude_deg: f64,
    samples: usize,
) -> Option<f64> {
    if samples < 8 || samples > MAX_INSOLATION_SAMPLES20 {
        return None;
    }
    // Trapezoid over solar longitude, then convert the
    // longitude-average to a time average with Kepler's
    // second law weight dt proportional to r^2 dnu: sample
    // weights carry 1/(distance factor).
    let mut weighted = 0.0;
    let mut weight_total = 0.0;
    for i in 0..=samples {
        let lambda = from_longitude_deg
            + (to_longitude_deg - from_longitude_deg) * i as f64 / samples as f64;
        let q = daily_insolation20(elements, latitude_deg, lambda)?;
        let weight = 1.0 / distance_factor20(elements, lambda)?;
        let edge = if i == 0 || i == samples { 0.5 } else { 1.0 };
        weighted += edge * weight * q;
        weight_total += edge * weight;
    }
    Some(weighted / weight_total)
}

/// Annual-mean daily insolation at a latitude, W/m^2,
/// time-weighted over the orbit. The global mean is
/// S0/4, about 340 W/m^2; the equator averages near
/// 415 and the poles near 175.
pub fn annual_mean_insolation20(elements: OrbitalElements20, latitude_deg: f64) -> Option<f64> {
    insolation_integral20(elements, latitude_deg, 0.0, 360.0, 720)
}

/// Mean insolation over the northern summer half-year
/// (solar longitude 0..180, equinox to equinox) at a
/// latitude — the caloric-summer quantity Milankovitch
/// theory tracks at 65N, where ice sheets grow or melt.
/// `southern = true` takes the southern summer half
/// (longitude 180..360).
pub fn summer_half_insolation20(
    elements: OrbitalElements20,
    latitude_deg: f64,
    southern: bool,
) -> Option<f64> {
    if southern {
        insolation_integral20(elements, latitude_deg, 180.0, 360.0, 720)
    } else {
        insolation_integral20(elements, latitude_deg, 0.0, 180.0, 720)
    }
}

/// Seasonal contrast at a latitude: summer-half minus
/// winter-half mean insolation, W/m^2. High obliquity and
/// a perihelion-aligned summer both raise it.
pub fn seasonal_contrast20(elements: OrbitalElements20, latitude_deg: f64) -> Option<f64> {
    let northern_summer = summer_half_insolation20(elements, latitude_deg, false)?;
    let southern_summer = summer_half_insolation20(elements, latitude_deg, true)?;
    // For a northern latitude the "winter half" is the
    // southern-summer longitude range, and vice versa.
    if latitude_deg >= 0.0 {
        Some(northern_summer - southern_summer)
    } else {
        Some(southern_summer - northern_summer)
    }
}

/// Obliquity at which the annual-mean insolation at the
/// pole equals that at the equator: the classic
/// sin(epsilon) crossover near 54 degrees, beyond which
/// poles receive more annual sunlight than the equator
/// (Uranus, at 98 degrees, is far past it). Solved by
/// bisection on [`annual_mean_insolation20`] for a
/// circular orbit.
pub fn pole_equator_crossover_obliquity20() -> f64 {
    let elements = |obliquity_deg: f64| OrbitalElements20 {
        eccentricity: 0.0,
        obliquity_deg,
        perihelion_longitude_deg: 0.0,
    };
    let (mut lo, mut hi) = (0.0_f64, 90.0_f64);
    for _ in 0..60 {
        let mid = 0.5 * (lo + hi);
        let pole = annual_mean_insolation20(elements(mid), 90.0).unwrap_or(0.0);
        let equator = annual_mean_insolation20(elements(mid), 0.0).unwrap_or(0.0);
        if pole < equator {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    0.5 * (lo + hi)
}

// ---------- phenology and climate time indices ----------

/// One day's temperature extremes, degrees Celsius.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DayTemps20 {
    /// Daily maximum, degrees C.
    pub tmax_c: f64,
    /// Daily minimum, degrees C.
    pub tmin_c: f64,
}

impl DayTemps20 {
    fn valid20(self) -> bool {
        finite_in20(self.tmax_c, -100.0, 70.0)
            && finite_in20(self.tmin_c, -100.0, 70.0)
            && self.tmin_c <= self.tmax_c
    }

    /// Daily mean of the extremes; `None` for inverted
    /// or non-finite extremes instead of a plausible mean
    /// of impossible input (proof 17).
    pub fn mean_c20(self) -> Option<f64> {
        self.valid20().then_some(0.5 * (self.tmax_c + self.tmin_c))
    }
}

fn valid_series20(days: &[DayTemps20]) -> bool {
    !days.is_empty() && days.len() <= MAX_TEMP_DAYS20 && days.iter().all(|d| d.valid20())
}

/// Growing degree-days for one day by the simple average
/// method: `max(0, mean - base)`, optionally capped above
/// at `cap_c` (the modified method used for corn, base
/// 10 C cap 30 C). A 30/20 C day at base 10 gives 15.
pub fn growing_degree_days20(day: DayTemps20, base_c: f64, cap_c: Option<f64>) -> Option<f64> {
    if !day.valid20() || !finite_in20(base_c, -50.0, 50.0) {
        return None;
    }
    let tmax = match cap_c {
        Some(cap) => {
            if !finite_in20(cap, base_c, 70.0) {
                return None;
            }
            day.tmax_c.min(cap)
        }
        None => day.tmax_c,
    };
    let tmin = day.tmin_c.max(base_c);
    Some((0.5 * (tmax + tmin) - base_c).max(0.0))
}

/// Growing degree-days by the Baskerville-Emin sine method:
/// the day's temperature is modelled as a sine between
/// tmin and tmax and only the part above `base_c` counts.
/// It credits warm afternoons on days whose mean is below
/// base, where the average method gives zero.
pub fn growing_degree_days_sine20(day: DayTemps20, base_c: f64) -> Option<f64> {
    if !day.valid20() || !finite_in20(base_c, -50.0, 50.0) {
        return None;
    }
    if day.tmin_c >= base_c {
        return Some(day.mean_c20()? - base_c);
    }
    if day.tmax_c <= base_c {
        return Some(0.0);
    }
    let mean = day.mean_c20()?;
    let amplitude = 0.5 * (day.tmax_c - day.tmin_c);
    // Angle where the sine crosses the base.
    let theta = ((base_c - mean) / amplitude).clamp(-1.0, 1.0).asin();
    let gdd = ((mean - base_c) * (std::f64::consts::FRAC_PI_2 - theta) + amplitude * theta.cos())
        / std::f64::consts::PI;
    Some(gdd.max(0.0))
}

/// Accumulated growing degree-days over a series (average
/// method), the thermal-time clock phenology runs on:
/// crops and insects reach stages at characteristic sums.
pub fn accumulated_gdd20(days: &[DayTemps20], base_c: f64, cap_c: Option<f64>) -> Option<f64> {
    if !valid_series20(days) {
        return None;
    }
    let mut total = 0.0;
    for day in days {
        total += growing_degree_days20(*day, base_c, cap_c)?;
    }
    Some(total)
}

/// Index (0-based) of the first day by which accumulated
/// growing degree-days reach `target` — e.g. the day a
/// pest stage or bloom is expected.
pub fn gdd_reached_day20(
    days: &[DayTemps20],
    base_c: f64,
    cap_c: Option<f64>,
    target: f64,
) -> Option<usize> {
    if !valid_series20(days) || !positive20(target, 1e9) {
        return None;
    }
    let mut total = 0.0;
    for (index, day) in days.iter().enumerate() {
        total += growing_degree_days20(*day, base_c, cap_c)?;
        if total >= target {
            return Some(index);
        }
    }
    None
}

/// Heating degree-days for one day against `base_c`
/// (conventionally 18.3 C / 65 F): how far the mean falls
/// below base, the building-energy demand index. Cooling
/// degree-days are the mirror image.
pub fn heating_degree_days20(day: DayTemps20, base_c: f64) -> Option<f64> {
    if !day.valid20() || !finite_in20(base_c, -50.0, 50.0) {
        return None;
    }
    Some((base_c - day.mean_c20()?).max(0.0))
}

/// Cooling degree-days for one day against `base_c`.
pub fn cooling_degree_days20(day: DayTemps20, base_c: f64) -> Option<f64> {
    if !day.valid20() || !finite_in20(base_c, -50.0, 50.0) {
        return None;
    }
    Some((day.mean_c20()? - base_c).max(0.0))
}

/// Utah chill units for one hour at `temp_c` (Richardson et
/// al.): the weighted chilling model for fruit-tree dormancy,
/// where warm hours actively negate accumulated chill.
/// 2.5-9.1 C earns a full unit; above 18 C an hour costs
/// one.
pub fn utah_chill_unit20(temp_c: f64) -> Option<f64> {
    if !finite_in20(temp_c, -100.0, 70.0) {
        return None;
    }
    Some(if temp_c <= 1.4 {
        0.0
    } else if temp_c <= 2.4 {
        0.5
    } else if temp_c <= 9.1 {
        1.0
    } else if temp_c <= 12.4 {
        0.5
    } else if temp_c <= 15.9 {
        0.0
    } else if temp_c <= 18.0 {
        -0.5
    } else {
        -1.0
    })
}

/// Total Utah chill units over an hourly temperature series.
pub fn utah_chill_total20(hourly_c: &[f64]) -> Option<f64> {
    if hourly_c.is_empty() || hourly_c.len() > MAX_TEMP_DAYS20 * 24 {
        return None;
    }
    let mut total = 0.0;
    for &temp in hourly_c {
        total += utah_chill_unit20(temp)?;
    }
    Some(total)
}

/// Chilling hours: hours in the classic 0-7.2 C band
/// (32-45 F) over an hourly series.
pub fn chilling_hours20(hourly_c: &[f64]) -> Option<usize> {
    if hourly_c.is_empty() || hourly_c.len() > MAX_TEMP_DAYS20 * 24 {
        return None;
    }
    let mut count = 0;
    for &temp in hourly_c {
        if !finite_in20(temp, -100.0, 70.0) {
            return None;
        }
        if (0.0..=7.2).contains(&temp) {
            count += 1;
        }
    }
    Some(count)
}

/// Rothfusz heat index in degrees Fahrenheit from air
/// temperature (F) and relative humidity (percent), with
/// the NWS low- and high-humidity adjustments. 90 F at 70%
/// humidity feels like about 106 F. Below 80 F the simple
/// Steadman average is returned, per NWS practice.
pub fn heat_index_f20(temp_f: f64, humidity_pct: f64) -> Option<f64> {
    if !finite_in20(temp_f, -50.0, 140.0) || !finite_in20(humidity_pct, 0.0, 100.0) {
        return None;
    }
    let simple = 0.5 * (temp_f + 61.0 + (temp_f - 68.0) * 1.2 + humidity_pct * 0.094);
    if 0.5 * (simple + temp_f) < 80.0 {
        return Some(0.5 * (simple + temp_f));
    }
    let t = temp_f;
    let r = humidity_pct;
    let mut hi = -42.379 + 2.049_015_23 * t + 10.143_331_27 * r
        - 0.224_755_41 * t * r
        - 0.006_837_83 * t * t
        - 0.054_817_17 * r * r
        + 0.001_228_74 * t * t * r
        + 0.000_852_82 * t * r * r
        - 0.000_001_99 * t * t * r * r;
    if r < 13.0 && (80.0..=112.0).contains(&t) {
        hi -= ((13.0 - r) / 4.0) * ((17.0 - (t - 95.0).abs()) / 17.0).sqrt();
    } else if r > 85.0 && (80.0..=87.0).contains(&t) {
        hi += ((r - 85.0) / 10.0) * ((87.0 - t) / 5.0);
    }
    Some(hi)
}

/// NWS wind chill in degrees Fahrenheit from temperature
/// (F) and wind speed (mph), valid at or below 50 F with
/// wind above 3 mph. 0 F at 15 mph feels like about -19 F.
pub fn wind_chill_f20(temp_f: f64, wind_mph: f64) -> Option<f64> {
    if !finite_in20(temp_f, -100.0, 50.0) || !finite_in20(wind_mph, 3.0, 200.0) {
        return None;
    }
    let v16 = wind_mph.powf(0.16);
    Some(35.74 + 0.6215 * temp_f - 35.75 * v16 + 0.4275 * temp_f * v16)
}

/// Canadian humidex from air temperature and dew point,
/// both Celsius. 30 C with a 25 C dew point gives a
/// humidex near 42 ("dangerous discomfort" begins at 40).
pub fn humidex20(temp_c: f64, dew_point_c: f64) -> Option<f64> {
    if !finite_in20(temp_c, -50.0, 60.0) || !finite_in20(dew_point_c, -80.0, 40.0) {
        return None;
    }
    if dew_point_c > temp_c + 1.0 {
        return None; // dew point cannot exceed air temperature
    }
    let e = 6.11 * (5417.7530 * (1.0 / 273.16 - 1.0 / (dew_point_c + 273.15))).exp();
    Some(temp_c + 0.5555 * (e - 10.0))
}

/// Dew point in Celsius from temperature and relative
/// humidity by the Magnus formula. At 100% humidity the
/// dew point equals the temperature.
pub fn dew_point_c20(temp_c: f64, humidity_pct: f64) -> Option<f64> {
    if !finite_in20(temp_c, -80.0, 60.0) || !finite_in20(humidity_pct, 0.1, 100.0) {
        return None;
    }
    const A: f64 = 17.27;
    const B: f64 = 237.7;
    let alpha = (humidity_pct / 100.0).ln() + A * temp_c / (B + temp_c);
    Some(B * alpha / (A - alpha))
}

/// Count of freeze-thaw cycles in a daily series: days
/// whose extremes straddle 0 C, the weathering and
/// road-damage driver.
pub fn freeze_thaw_cycles20(days: &[DayTemps20]) -> Option<usize> {
    if !valid_series20(days) {
        return None;
    }
    Some(
        days.iter()
            .filter(|d| d.tmin_c < 0.0 && d.tmax_c > 0.0)
            .count(),
    )
}

/// Frost-free season in a daily series assumed to start
/// 1 January: `(last_spring_frost_index, first_autumn_frost_index,
/// length_days)` with frost = tmin at or below 0 C. Spring
/// frosts are searched in the first half, autumn in the
/// second; `None` when either side has no frost.
pub fn frost_free_season20(days: &[DayTemps20]) -> Option<(usize, usize, usize)> {
    if !valid_series20(days) || days.len() < 60 {
        return None;
    }
    let half = days.len() / 2;
    let last_spring = (0..half).rev().find(|&i| days[i].tmin_c <= 0.0)?;
    let first_autumn = (half..days.len()).find(|&i| days[i].tmin_c <= 0.0)?;
    Some((last_spring, first_autumn, first_autumn - last_spring - 1))
}

/// Growing-season length by the common climate definition:
/// the longest run of days with mean above 5 C, returned
/// as `(start_index, length_days)`.
pub fn growing_season20(days: &[DayTemps20]) -> Option<(usize, usize)> {
    if !valid_series20(days) {
        return None;
    }
    let (mut best_start, mut best_len) = (0_usize, 0_usize);
    let (mut run_start, mut run_len) = (0_usize, 0_usize);
    for (index, day) in days.iter().enumerate() {
        if day.mean_c20().is_some_and(|m| m > 5.0) {
            if run_len == 0 {
                run_start = index;
            }
            run_len += 1;
            if run_len > best_len {
                best_start = run_start;
                best_len = run_len;
            }
        } else {
            run_len = 0;
        }
    }
    if best_len == 0 {
        return None;
    }
    Some((best_start, best_len))
}

/// Diurnal temperature range statistics over a series:
/// `(mean_range_c, max_range_c)`.
pub fn diurnal_range_stats20(days: &[DayTemps20]) -> Option<(f64, f64)> {
    if !valid_series20(days) {
        return None;
    }
    let mut total = 0.0;
    let mut max = 0.0_f64;
    for day in days {
        let range = day.tmax_c - day.tmin_c;
        total += range;
        max = max.max(range);
    }
    Some((total / days.len() as f64, max))
}

// ---------- chronology: Julian Period, eras, Doomsday ----------

/// Length of Scaliger's Julian Period in years:
/// 28 (solar cycle) x 19 (Metonic/lunar cycle) x 15
/// (indiction) = 7,980 years, after which all three cycles
/// realign. Year 1 of the period is 4713 BC, chosen so all
/// three cycles start at 1 together.
pub const JULIAN_PERIOD_YEARS20: i64 = 7_980;

/// Julian Period year for an astronomical year (1 BC = 0,
/// 2 BC = -1, ...). AD 2026 is JP 6739; 4713 BC is JP 1.
pub fn julian_period_year20(astronomical_year: i64) -> Option<i64> {
    // Only years inside the period itself have a Julian
    // Period year: 4713 BC (astronomical -4712) is JP 1
    // and JP 7980 is AD 3267. Outside that the result was
    // a JP 0 / negative / >7980 value that
    // dionysian_cycles20 refuses (proof 24).
    if !(-4712..=3267).contains(&astronomical_year) {
        return None;
    }
    Some(astronomical_year + 4713)
}

/// The three Dionysian cycles for a Julian Period year:
/// `(solar cycle 1..=28, golden number 1..=19, indiction
/// 1..=15)`. These were the computus coordinates medieval
/// chronologers dated by; Leap-11 computed golden numbers
/// and indictions for Easter, not the combined period.
pub fn dionysian_cycles20(julian_period_year: i64) -> Option<(i64, i64, i64)> {
    if !(1..=JULIAN_PERIOD_YEARS20).contains(&julian_period_year) {
        return None;
    }
    let n = julian_period_year - 1;
    Some((n % 28 + 1, n % 19 + 1, n % 15 + 1))
}

/// Inverse of [`dionysian_cycles20`]: the unique Julian
/// Period year with the given solar cycle, golden number
/// and indiction, by the Chinese remainder theorem (the
/// moduli are coprime). This is how a chronicle dated only
/// by its three cycles gets pinned to one year in 7,980.
pub fn julian_period_from_cycles20(solar: i64, golden: i64, indiction: i64) -> Option<i64> {
    if !(1..=28).contains(&solar) || !(1..=19).contains(&golden) || !(1..=15).contains(&indiction) {
        return None;
    }
    // Solve n = solar-1 (mod 28), n = golden-1 (mod 19),
    // n = indiction-1 (mod 15) for n in [0, 7980).
    let (a, b, c) = (solar - 1, golden - 1, indiction - 1);
    let mut n = a;
    while n % 19 != b {
        n += 28;
    }
    while n % 15 != c {
        n += 28 * 19;
    }
    Some(n + 1)
}

/// Position in a Callippic cycle (76 years = 4 Metonic
/// cycles, the refinement that dropped one day per cycle)
/// and a Hipparchic cycle (304 years = 4 Callippic),
/// counting from a caller-supplied epoch year. Returns
/// `(year_in_callippic 1..=76, year_in_hipparchic 1..=304)`.
pub fn callippic_position20(astronomical_year: i64, epoch_year: i64) -> Option<(i64, i64)> {
    if !(-100_000..=100_000).contains(&astronomical_year)
        || !(-100_000..=100_000).contains(&epoch_year)
    {
        return None;
    }
    let elapsed = astronomical_year - epoch_year;
    Some((elapsed.rem_euclid(76) + 1, elapsed.rem_euclid(304) + 1))
}

/// Era-year systems whose epochs earlier leaps did not
/// cover (Leap-15 did Bahá'í/Armenian/Egyptian/Fasli/
/// Nanakshahi and Buddhist/Holocene/Minguo/Juche years).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EraSystem20 {
    /// Assyrian calendar: epoch 4750 BC, new year 1 April.
    /// AD 2026 after 1 April is Assyrian year 6776.
    Assyrian,
    /// Berber/Amazigh calendar: epoch 950 BC (Shoshenq I),
    /// new year 12 January. AD 2026 is Amazigh 2976.
    Amazigh,
    /// Kurdish calendar: epoch 612 BC (fall of Nineveh),
    /// new year at the March equinox (taken as 21 March).
    /// AD 2026 after the equinox is Kurdish 2638.
    Kurdish,
}

impl EraSystem20 {
    fn epoch_offset20(self) -> i64 {
        match self {
            EraSystem20::Assyrian => 4750,
            EraSystem20::Amazigh => 950,
            EraSystem20::Kurdish => 612,
        }
    }

    fn new_year20(self) -> (u32, u32) {
        match self {
            EraSystem20::Assyrian => (4, 1),
            EraSystem20::Amazigh => (1, 12),
            EraSystem20::Kurdish => (3, 21),
        }
    }

    /// Era year containing a Gregorian date: the offset
    /// applies once the era new year has passed, one less
    /// before it.
    pub fn era_year20(self, year: i64, month: u32, day: u32) -> Option<i64> {
        if !(-100_000..=100_000).contains(&year) || !crate::time::is_valid_date(year, month, day) {
            return None;
        }
        let (new_month, new_day) = self.new_year20();
        let passed = (month, day) >= (new_month, new_day);
        Some(year + self.epoch_offset20() - if passed { 0 } else { 1 })
    }
}

/// Doomsday weekday for a Gregorian year (0 = Sunday ..
/// 6 = Saturday): the weekday of 4/4, 6/6, 8/8, 10/10,
/// 12/12 and the other Conway anchor dates. AD 2026's
/// doomsday is Saturday; 2000's was Tuesday.
pub fn doomsday_weekday20(year: i64) -> Option<u32> {
    if !(-100_000..=100_000).contains(&year) {
        return None;
    }
    // Century anchors (Gregorian): 1700 Sunday, 1800 Friday,
    // 1900 Wednesday, 2000 Tuesday, cycling every 400 years.
    let century = year.div_euclid(100);
    let anchor = [2_i64, 0, 5, 3][century.rem_euclid(4) as usize];
    let yy = year.rem_euclid(100);
    let advance = yy / 12 + yy % 12 + (yy % 12) / 4;
    Some((anchor + advance).rem_euclid(7) as u32)
}

/// Weekday of a Gregorian date by Conway's Doomsday method
/// (0 = Sunday), independent of the day-count arithmetic in
/// `time` — the two agreeing is a real cross-check.
pub fn doomsday_weekday_of_date20(year: i64, month: u32, day: u32) -> Option<u32> {
    if !(1..=12).contains(&month) || day == 0 || day > crate::time::days_in_month(year, month) {
        return None;
    }
    let leap = crate::time::is_leap_year(year);
    // The doomsday date in each month.
    let anchor_day: i64 = match month {
        1 => {
            if leap {
                4
            } else {
                3
            }
        }
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        3 => 14,
        4 => 4,
        5 => 9,
        6 => 6,
        7 => 11,
        8 => 8,
        9 => 5,
        10 => 10,
        11 => 7,
        _ => 12,
    };
    let doomsday = doomsday_weekday20(year)? as i64;
    Some((doomsday + day as i64 - anchor_day).rem_euclid(7) as u32)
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

    // ----- relativity -----

    #[test]
    fn gamma_known_values() {
        close(lorentz_gamma20(0.0).unwrap(), 1.0, 1e-15);
        close(lorentz_gamma20(0.6).unwrap(), 1.25, 1e-12);
        close(lorentz_gamma20(0.8).unwrap(), 5.0 / 3.0, 1e-12);
        close(lorentz_gamma20(0.99).unwrap(), 7.0888, 1e-3);
        assert_eq!(lorentz_gamma20(1.0), None);
        assert_eq!(lorentz_gamma20(1.5), None);
        assert_eq!(lorentz_gamma20(-0.5), None);
        assert_eq!(lorentz_gamma20(f64::NAN), None);
    }

    #[test]
    fn rapidity_adds_where_velocity_does_not() {
        let half = rapidity20(0.5).unwrap();
        close(beta_from_rapidity20(2.0 * half).unwrap(), 0.8, 1e-12);
        close(add_velocities20(0.5, 0.5).unwrap(), 0.8, 1e-12);
        close(add_velocities20(0.9, 0.9).unwrap(), 0.994_475, 1e-6);
        close(add_velocities20(0.5, -0.5).unwrap(), 0.0, 1e-15);
        assert_eq!(add_velocities20(1.0, 0.5), None);
    }

    #[test]
    fn twin_paradox_classic() {
        let (home, traveller) = twin_paradox20(0.8, 4.0).unwrap();
        close(home, 10.0, 1e-12);
        close(traveller, 6.0, 1e-12);
        close(proper_time20(0.8, 10.0).unwrap(), 6.0, 1e-12);
        close(coordinate_time20(0.8, 6.0).unwrap(), 10.0, 1e-12);
        assert_eq!(twin_paradox20(0.0, 4.0), None);
    }

    #[test]
    fn doppler_known_values() {
        close(doppler_factor20(0.6).unwrap(), 2.0, 1e-12);
        close(doppler_factor20(-0.6).unwrap(), 0.5, 1e-12);
        close(doppler_factor20(0.0).unwrap(), 1.0, 1e-15);
        close(transverse_doppler20(0.6).unwrap(), 0.8, 1e-12);
        assert_eq!(doppler_factor20(1.0), None);
    }

    #[test]
    fn rocket_one_g() {
        let flight = rocket_after_proper20(1.0, 1.0).unwrap();
        close(flight.beta, 0.7748, 1e-3);
        close(flight.gamma, 1.5818, 1e-3);
        close(flight.coordinate_years, 1.1873, 1e-3);
        close(flight.distance_ly, 0.5636, 1e-3);
        let (proper, distance) = rocket_to_beta20(1.0, 0.99).unwrap();
        close(proper, 2.5639, 1e-3);
        close(distance, 5.8983, 1e-3);
        // Consistency: flying that proper time reaches 0.99c.
        let check = rocket_after_proper20(1.0, proper).unwrap();
        close(check.beta, 0.99, 1e-9);
        close(check.distance_ly, distance, 1e-9);
    }

    #[test]
    fn rocket_flip_and_burn_galaxy() {
        let (proper, coordinate, peak) = rocket_flip_and_burn20(1.0, 100_000.0).unwrap();
        close(proper, 22.367, 0.01);
        close(coordinate, 100_001.94, 0.1);
        assert!(peak > 0.999_999_999);
        // Short hop: mostly Newtonian, proper ~ coordinate.
        let (proper, coordinate, peak) = rocket_flip_and_burn20(1.0, 0.01).unwrap();
        assert!((coordinate - proper).abs() < 0.001);
        assert!(peak < 0.11);
        assert_eq!(rocket_flip_and_burn20(0.0, 10.0), None);
        assert_eq!(rocket_flip_and_burn20(1.0, -10.0), None);
    }

    #[test]
    fn gravitational_dilation_earth() {
        let rate = schwarzschild_rate20(EARTH_MU20, EARTH_RADIUS20).unwrap();
        close(1.0 - rate, 6.96e-10, 0.02e-10);
        // About 60 microseconds a day against infinity.
        close((1.0 - rate) * 86_400.0 * 1e6, 60.15, 0.1);
        let gain = altitude_rate_gain20(EARTH_RADIUS20, EARTH_RADIUS20 + 1_000.0).unwrap();
        close(gain * 86_400.0 * 1e9, 9.44, 0.05); // ns/day per km
                                                  // Inside the horizon there is no stationary clock.
        assert_eq!(schwarzschild_rate20(EARTH_MU20, 0.001), None);
    }

    #[test]
    fn pound_rebka_redshift() {
        // Weak-field z over a 22.5 m tower: gh/c^2.
        let z = STANDARD_GRAVITY20 * 22.5 / (SPEED_OF_LIGHT20 * SPEED_OF_LIGHT20);
        close(z, 2.46e-15, 0.02e-15);
        let surface = gravitational_redshift20(EARTH_MU20, EARTH_RADIUS20).unwrap();
        close(surface, 6.96e-10, 0.02e-10);
    }

    #[test]
    fn gps_rate_budget_textbook() {
        let budget = gps_rate_budget20(26_560_000.0).unwrap();
        close(budget.sr_us_per_day, -7.21, 0.05);
        close(budget.gr_us_per_day, 45.72, 0.05);
        close(budget.net_us_per_day, 38.50, 0.05);
        close(budget.orbital_speed_m_s, 3_874.0, 2.0);
        // A surface-grazing orbit: no GR gain, SR loss only.
        let low = gps_rate_budget20(EARTH_RADIUS20).unwrap();
        close(low.gr_us_per_day, 0.0, 1e-9);
        assert!(low.net_us_per_day < 0.0);
        assert_eq!(gps_rate_budget20(EARTH_RADIUS20 - 1.0), None);
    }

    #[test]
    fn hafele_keating_signs() {
        let east = flown_clock_ns20(10_000.0, 250.0, true).unwrap();
        let west = flown_clock_ns20(10_000.0, 250.0, false).unwrap();
        assert!(east < 0.0, "eastward should lose time, got {east}");
        assert!(west > 0.0, "westward should gain time, got {west}");
        close(east, -88.3, 2.0);
        close(west, 326.7, 5.0);
    }

    #[test]
    fn muon_survival() {
        let survival = dilated_survival20(0.998, 2.2e-6, 10_000.0).unwrap();
        close(survival, 0.383, 0.01);
        // Classical expectation would be e^-15 ~ 3e-7.
        assert!(survival > 0.1);
        close(contracted_length20(0.8, 10.0).unwrap(), 6.0, 1e-12);
    }

    // ----- geochronology -----

    #[test]
    fn decay_system_constants() {
        close(
            DecaySystem20::U238Pb206.half_life_years20() / 1e9,
            4.468,
            0.002,
        );
        close(DecaySystem20::RbSr.half_life_years20() / 1e9, 48.81, 0.05);
        // One half-life grows a daughter/parent ratio of 1.
        let half = DecaySystem20::SmNd.half_life_years20();
        close(
            daughter_parent_ratio20(DecaySystem20::SmNd, half).unwrap(),
            1.0,
            1e-9,
        );
        close(
            age_from_ratio20(DecaySystem20::SmNd, 1.0).unwrap(),
            half,
            half * 1e-9,
        );
        assert_eq!(age_from_ratio20(DecaySystem20::RbSr, -0.1), None);
    }

    #[test]
    fn bateman_two_member_and_conservation() {
        // Parent half-life 10, daughter 1, stable end product.
        let lp = std::f64::consts::LN_2 / 10.0;
        let ld = std::f64::consts::LN_2 / 1.0;
        let amounts = bateman_chain20(&[lp, ld, 0.0], 100.0, 10.0).unwrap();
        close(amounts[0], 50.0, 1e-9);
        close(amounts.iter().sum::<f64>(), 100.0, 1e-6);
        // Daughter near transient equilibrium with parent:
        // N_d/N_p = lp/(ld-lp) = 1/9.
        close(amounts[1] / amounts[0], 1.0 / 9.0, 0.001);
        // At t=0 everything is parent.
        let start = bateman_chain20(&[lp, ld, 0.0], 100.0, 0.0).unwrap();
        close(start[0], 100.0, 1e-9);
        close(start[1], 0.0, 1e-9);
        close(start[2], 0.0, 1e-9);
        // Equal lambdas and oversized chains are refused.
        assert_eq!(bateman_chain20(&[lp, lp], 1.0, 1.0), None);
        assert_eq!(bateman_chain20(&vec![0.1; 17], 1.0, 1.0), None);
        assert_eq!(bateman_chain20(&[], 1.0, 1.0), None);
    }

    #[test]
    fn bateman_uranium_series_ingrowth() {
        // 238U (4.468 Ga) -> 234U (245 ka) -> stable, 1 Ma in:
        // 234U activity approaches the parent's (secular eq).
        let lp = DecaySystem20::U238Pb206.lambda_per_year20();
        let ld = std::f64::consts::LN_2 / 245_500.0;
        let amounts = bateman_chain20(&[lp, ld, 0.0], 1.0, 2.0e6).unwrap();
        let activity_ratio = ld * amounts[1] / (lp * amounts[0]);
        close(activity_ratio, 1.0, 0.01);
    }

    #[test]
    fn equilibrium_classification() {
        assert_eq!(
            equilibrium_kind20(4.468e9, 245_500.0),
            Some(Equilibrium20::Secular)
        );
        assert_eq!(
            equilibrium_kind20(10.0, 1.0),
            Some(Equilibrium20::Transient)
        );
        assert_eq!(equilibrium_kind20(1.0, 10.0), Some(Equilibrium20::None));
        close(
            transient_activity_ratio20(10.0, 1.0).unwrap(),
            1.0 / 0.9,
            1e-9,
        );
        assert_eq!(transient_activity_ratio20(4.468e9, 245_500.0), None);
        // 99% ingrowth takes 6.64 daughter half-lives.
        close(ingrowth_time20(1.0, 0.99).unwrap(), 6.644, 0.001);
        assert_eq!(ingrowth_time20(1.0, 1.0), None);
    }

    #[test]
    fn isochron_recovers_age_and_intercept() {
        // Synthetic Rb-Sr isochron: 500 Ma, initial 0.704.
        let slope = daughter_parent_ratio20(DecaySystem20::RbSr, 5.0e8).unwrap();
        close(slope, 0.007_125_3, 1e-7);
        let points: Vec<IsochronPoint20> = (0..8)
            .map(|i| {
                let x = 0.5 + i as f64;
                IsochronPoint20 {
                    x,
                    y: 0.704 + slope * x,
                    sigma_y: 0.000_05,
                }
            })
            .collect();
        let fit = isochron_fit20(DecaySystem20::RbSr, &points).unwrap();
        close(fit.age_years, 5.0e8, 1.0e6);
        close(fit.intercept, 0.704, 1e-6);
        assert!(fit.mswd < 0.01);
        assert!(fit.age_sigma_years > 0.0);
        // Scattered points give a large MSWD (errorchron).
        let mut scattered = points.clone();
        scattered[3].y += 0.01;
        let bad = isochron_fit20(DecaySystem20::RbSr, &scattered).unwrap();
        assert!(bad.mswd > 100.0);
        assert_eq!(isochron_fit20(DecaySystem20::RbSr, &points[..2]), None);
    }

    #[test]
    fn k_ar_and_ar_ar_ages() {
        let ratio = k_ar_ratio20(1.0e8).unwrap();
        close(ratio, 0.005_974, 1e-6);
        close(k_ar_age_years20(ratio).unwrap(), 1.0e8, 1e3);
        close(k_ar_age_years20(0.0).unwrap(), 0.0, 1e-9);
        // Ar-Ar: choose J and R to land on 100 Ma.
        let j = 0.01;
        let r = (DecaySystem20::K40Total.lambda_per_year20() * 1.0e8).exp_m1() / j;
        close(ar_ar_age_years20(j, r).unwrap(), 1.0e8, 1e3);
        assert_eq!(ar_ar_age_years20(0.0, r), None);
    }

    #[test]
    fn concordia_known_point_and_pb_pb_age() {
        let point = concordia_point20(1.0e9).unwrap();
        close(point.pb206_u238, 0.167_80, 0.000_05);
        close(point.pb207_u235, 1.677_41, 0.000_5);
        close(point.pb207_pb206, 0.072_50, 0.000_05);
        close(
            pb207_pb206_age_years20(point.pb207_pb206).unwrap(),
            1.0e9,
            1.0e6,
        );
        // Earth-age ratio gives back about 4.54 Ga.
        let earth = concordia_point20(4.54e9).unwrap();
        close(
            pb207_pb206_age_years20(earth.pb207_pb206).unwrap() / 1e9,
            4.54,
            0.01,
        );
        // Below the zero-age floor is refused.
        assert_eq!(pb207_pb206_age_years20(0.04), None);
        assert_eq!(concordia_point20(0.0), None);
    }

    #[test]
    fn discordance_and_discordia() {
        let point = concordia_point20(2.0e9).unwrap();
        close(
            discordance_percent20(point.pb206_u238, point.pb207_u235).unwrap(),
            0.0,
            1e-9,
        );
        // 20% lead loss moves the point toward the origin
        // along a chord; discordance becomes positive and
        // the chord's upper intercept recovers 2 Ga.
        let lost_x = point.pb206_u238 * 0.8;
        let lost_y = point.pb207_u235 * 0.8;
        let discordance = discordance_percent20(lost_x, lost_y).unwrap();
        assert!(discordance > 5.0 && discordance < 25.0);
        let older = concordia_point20(2.0e9).unwrap();
        let intercept =
            discordia_upper_intercept20(lost_x, lost_y, older.pb206_u238, older.pb207_u235)
                .unwrap();
        close(intercept / 1e9, 2.0, 0.02);
    }

    // ----- geologic time scale -----

    #[test]
    fn geo_lookup_boundaries() {
        let (eon, era, period, epoch) = geo_units_at_ma20(66.0).unwrap();
        assert_eq!(eon.unwrap().name, "Phanerozoic");
        assert_eq!(era.unwrap().name, "Cenozoic");
        assert_eq!(period.unwrap().name, "Paleogene");
        assert_eq!(epoch.unwrap().name, "Paleocene");
        // Just older: Cretaceous.
        assert_eq!(
            geo_unit_at_ma20(GeoRank20::Period, 66.1).unwrap().name,
            "Cretaceous"
        );
        // Dinosaur-free check: 150 Ma is Jurassic/Mesozoic.
        assert_eq!(
            geo_unit_at_ma20(GeoRank20::Period, 150.0).unwrap().name,
            "Jurassic"
        );
        assert_eq!(
            geo_unit_at_ma20(GeoRank20::Era, 150.0).unwrap().name,
            "Mesozoic"
        );
        // No epoch table for the Mesozoic; no period for Archean.
        assert_eq!(geo_unit_at_ma20(GeoRank20::Epoch, 150.0), None);
        assert_eq!(geo_unit_at_ma20(GeoRank20::Period, 3000.0), None);
        assert_eq!(
            geo_unit_at_ma20(GeoRank20::Eon, 3000.0).unwrap().name,
            "Archean"
        );
        assert_eq!(
            geo_unit_at_ma20(GeoRank20::Eon, 0.0).unwrap().name,
            "Phanerozoic"
        );
        assert_eq!(geo_unit_at_ma20(GeoRank20::Eon, 5000.0), None);
        assert_eq!(geo_unit_at_ma20(GeoRank20::Eon, f64::NAN), None);
    }

    #[test]
    fn geo_tables_are_contiguous() {
        for table in [
            GEOLOGIC_EONS20,
            GEOLOGIC_ERAS20,
            GEOLOGIC_PERIODS20,
            GEOLOGIC_EPOCHS20,
        ] {
            for pair in table.windows(2) {
                close(pair[0].end_ma, pair[1].start_ma, 1e-9);
                assert!(pair[0].duration_ma20().is_some_and(|d| d > 0.0));
            }
        }
        let cretaceous = geo_unit_by_name20("cretaceous").unwrap();
        close(cretaceous.duration_ma20().unwrap(), 79.0, 1e-9);
        assert_eq!(geo_unit_by_name20("not a period"), None);
        let (boundary, distance) = nearest_period_boundary20(70.0).unwrap();
        close(boundary, 66.0, 1e-9);
        close(distance, 4.0, 1e-9);
    }

    #[test]
    fn earth_history_compression() {
        close(earth_history_fraction20(4567.0).unwrap(), 0.0, 1e-12);
        close(earth_history_fraction20(0.0).unwrap(), 1.0, 1e-12);
        // Phanerozoic is the last ~12%.
        let fraction = earth_history_fraction20(538.8).unwrap();
        assert!(fraction > 0.87 && fraction < 0.89);
        let (month, day, _hour) = earth_history_calendar20(66.0).unwrap();
        assert_eq!((month, day), (12, 26));
        let (month, _day, _hour) = earth_history_calendar20(538.8).unwrap();
        assert_eq!(month, 11);
        assert_eq!(format_age_ma20(4567.0).unwrap(), "4.567 Ga");
        assert_eq!(format_age_ma20(66.0).unwrap(), "66.00 Ma");
        assert_eq!(format_age_ma20(0.0117).unwrap(), "11.7 ka");
    }

    #[test]
    fn polarity_chrons() {
        assert_eq!(polarity_at_ma20(0.0).unwrap().name, "Brunhes");
        assert_eq!(polarity_at_ma20(0.5).unwrap().polarity, Polarity20::Normal);
        // 1.0 Ma is inside the Jaramillo normal subchron of
        // the reversed Matuyama.
        let jaramillo = polarity_at_ma20(1.0).unwrap();
        assert_eq!(jaramillo.name, "Jaramillo");
        assert_eq!(jaramillo.polarity, Polarity20::Normal);
        assert_eq!(
            polarity_at_ma20(1.5).unwrap().polarity,
            Polarity20::Reversed
        );
        assert_eq!(polarity_at_ma20(3.07).unwrap().name, "Kaena");
        assert_eq!(polarity_at_ma20(6.0), None);
        // Boundaries between 0 and 1 Ma: Brunhes base only
        // (Jaramillo starts at 0.988, inside the window: its
        // two boundaries count too).
        assert_eq!(reversals_between_ma20(0.0, 1.0), Some(2));
        assert_eq!(reversals_between_ma20(1.0, 0.0), None);
        let mean = mean_chron_duration_ma20();
        assert!(mean > 1.0 && mean < 1.6);
    }

    // ----- orbital mechanics -----

    #[test]
    fn kepler_equation_known_and_roundtrip() {
        let e_anom = kepler_eccentric_anomaly20(1.0, 0.5).unwrap();
        close(e_anom, 1.498_701, 1e-6);
        close(true_anomaly20(1.0, 0.5).unwrap(), 2.030_806, 1e-6);
        // Circular: all anomalies agree.
        close(kepler_eccentric_anomaly20(1.0, 0.0).unwrap(), 1.0, 1e-15);
        // Round trips across eccentricities, including high.
        for ecc in [0.0, 0.0167, 0.5, 0.9, 0.99] {
            for m in [-3.0, -1.0, 0.1, 1.5, 3.1] {
                let e_anom = kepler_eccentric_anomaly20(m, ecc).unwrap();
                close(mean_anomaly20(e_anom, ecc).unwrap(), wrap_pi20(m), 1e-9);
                let nu = true_anomaly_from_eccentric20(e_anom, ecc).unwrap();
                close(
                    eccentric_anomaly_from_true20(nu, ecc).unwrap(),
                    e_anom,
                    1e-9,
                );
            }
        }
        assert_eq!(kepler_eccentric_anomaly20(1.0, 1.0), None);
        assert_eq!(kepler_eccentric_anomaly20(f64::INFINITY, 0.5), None);
    }

    #[test]
    fn kepler_third_law_and_vis_viva() {
        let period_days = orbital_period_secs20(SUN_MU20, AU_METRES20).unwrap() / 86_400.0;
        close(period_days, 365.257, 0.01);
        close(
            vis_viva_speed20(SUN_MU20, AU_METRES20, AU_METRES20).unwrap(),
            29_785.0,
            5.0,
        );
        close(
            escape_speed20(EARTH_MU20, EARTH_RADIUS20).unwrap(),
            11_186.0,
            5.0,
        );
        // Radius at periapsis/apoapsis.
        close(orbital_radius20(10.0, 0.5, 0.0).unwrap(), 5.0, 1e-12);
        close(
            orbital_radius20(10.0, 0.5, std::f64::consts::PI).unwrap(),
            15.0,
            1e-12,
        );
    }

    #[test]
    fn time_of_flight_kepler_second_law() {
        let period = orbital_period_secs20(SUN_MU20, AU_METRES20).unwrap();
        // Periapsis to apoapsis is half a period at any e.
        let half =
            time_of_flight_secs20(SUN_MU20, AU_METRES20, 0.6, 0.0, std::f64::consts::PI).unwrap();
        close(half, period / 2.0, period * 1e-9);
        // But reaching true anomaly 90 degrees takes much
        // less than a quarter period at e = 0.6 (fast at
        // periapsis), and the return leg takes the rest.
        let quarter_nu =
            time_of_flight_secs20(SUN_MU20, AU_METRES20, 0.6, 0.0, std::f64::consts::FRAC_PI_2)
                .unwrap();
        assert!(quarter_nu < period / 8.0);
        let rest =
            time_of_flight_secs20(SUN_MU20, AU_METRES20, 0.6, std::f64::consts::FRAC_PI_2, 0.0)
                .unwrap();
        close(quarter_nu + rest, period, period * 1e-9);
    }

    #[test]
    fn hyperbolic_and_parabolic() {
        // Round trip M -> H -> M.
        let h = hyperbolic_anomaly20(2.0, 1.5).unwrap();
        close(1.5 * h.sinh() - h, 2.0, 1e-9);
        let nu = hyperbolic_true_anomaly20(h, 1.5).unwrap();
        assert!(nu > 0.0 && nu < (-1.0_f64 / 1.5).acos());
        assert_eq!(hyperbolic_anomaly20(1.0, 0.5), None);
        // Barker: at nu = 90 degrees, D = 1, t = sqrt(2q^3/mu) * 4/3.
        let t = barker_time_secs20(SUN_MU20, AU_METRES20, std::f64::consts::FRAC_PI_2).unwrap();
        let expected = (2.0 * AU_METRES20.powi(3) / SUN_MU20).sqrt() * 4.0 / 3.0;
        close(t, expected, expected * 1e-12);
        close(
            barker_time_secs20(SUN_MU20, AU_METRES20, 0.0).unwrap(),
            0.0,
            1e-9,
        );
        assert_eq!(barker_time_secs20(SUN_MU20, AU_METRES20, 3.14), None);
    }

    #[test]
    fn hohmann_earth_mars() {
        let transfer = hohmann_transfer20(SUN_MU20, AU_METRES20, 1.524 * AU_METRES20).unwrap();
        close(transfer.time_of_flight_secs / 86_400.0, 258.9, 0.5);
        close(transfer.total_delta_v, 5_596.0, 10.0);
        close(transfer.required_phase_rad.to_degrees(), 44.36, 0.1);
        // Inward transfer (Mars to Earth) takes the same time.
        let inward = hohmann_transfer20(SUN_MU20, 1.524 * AU_METRES20, AU_METRES20).unwrap();
        close(
            inward.time_of_flight_secs,
            transfer.time_of_flight_secs,
            1.0,
        );
        assert_eq!(hohmann_transfer20(SUN_MU20, AU_METRES20, AU_METRES20), None);
    }

    #[test]
    fn synodic_and_phase_wait() {
        let synodic = synodic_period_secs20(SUN_MU20, AU_METRES20, 1.524 * AU_METRES20).unwrap();
        close(synodic / 86_400.0, 779.7, 0.5);
        // Already at the required phase: no wait.
        let wait =
            phase_wait_secs20(SUN_MU20, AU_METRES20, 1.524 * AU_METRES20, 0.77, 0.77).unwrap();
        close(wait, 0.0, 1e-6);
        // Waiting a full cycle returns to the same phase:
        // phase (which decreases, Mars being slower) just
        // short of required waits almost a synodic period.
        let wait =
            phase_wait_secs20(SUN_MU20, AU_METRES20, 1.524 * AU_METRES20, 0.76, 0.77).unwrap();
        assert!(wait > synodic * 0.99 && wait <= synodic);
        assert_eq!(
            synodic_period_secs20(SUN_MU20, AU_METRES20, AU_METRES20),
            None
        );
    }

    #[test]
    fn hill_and_roche() {
        // Earth/Sun mass ratio 3.003e-6.
        let hill = hill_radius_m20(AU_METRES20, 3.003e-6).unwrap();
        close(hill / AU_METRES20, 0.0100, 0.0002);
        close(
            roche_limit_m20(6_371_000.0, 1.0).unwrap(),
            2.44 * 6_371_000.0,
            1.0,
        );
        assert_eq!(hill_radius_m20(AU_METRES20, 0.0), None);
    }

    // ----- insolation -----

    #[test]
    fn insolation_reference_points() {
        let circular = OrbitalElements20 {
            eccentricity: 0.0,
            obliquity_deg: 23.4393,
            perihelion_longitude_deg: 0.0,
        };
        // Equator at equinox: S0/pi.
        close(
            daily_insolation20(circular, 0.0, 0.0).unwrap(),
            SOLAR_CONSTANT20 / std::f64::consts::PI,
            0.01,
        );
        // Summer pole at solstice: S0 sin(obliquity).
        close(
            daily_insolation20(circular, 90.0, 90.0).unwrap(),
            541.37,
            0.1,
        );
        // Winter pole: polar night, zero.
        close(
            daily_insolation20(circular, 90.0, 270.0).unwrap(),
            0.0,
            1e-9,
        );
        close(
            daily_insolation20(circular, -90.0, 90.0).unwrap(),
            0.0,
            1e-9,
        );
        // Present-day 65N at June solstice: about 510 W/m2.
        let present = OrbitalElements20::earth_present20();
        close(daily_insolation20(present, 65.0, 90.0).unwrap(), 510.1, 1.0);
        close(
            geometric_day_length_hours20(23.4393, 65.0, 90.0).unwrap(),
            21.12,
            0.05,
        );
        close(
            geometric_day_length_hours20(23.4393, 0.0, 123.0).unwrap(),
            12.0,
            1e-9,
        );
        close(
            geometric_day_length_hours20(23.4393, 80.0, 90.0).unwrap(),
            24.0,
            1e-9,
        );
    }

    #[test]
    fn insolation_annual_means_and_seasons() {
        let present = OrbitalElements20::earth_present20();
        close(annual_mean_insolation20(present, 0.0).unwrap(), 415.6, 1.0);
        close(annual_mean_insolation20(present, 90.0).unwrap(), 172.3, 1.0);
        // Hemispheres average the same annually.
        close(
            annual_mean_insolation20(present, 65.0).unwrap(),
            annual_mean_insolation20(present, -65.0).unwrap(),
            0.5,
        );
        // 65N caloric summer now: about 378 W/m2.
        close(
            summer_half_insolation20(present, 65.0, false).unwrap(),
            377.7,
            1.0,
        );
        let contrast = seasonal_contrast20(present, 65.0).unwrap();
        assert!(contrast > 300.0);
        // Higher obliquity means stronger seasons at 65N.
        let tilted = OrbitalElements20 {
            obliquity_deg: 24.5,
            ..present
        };
        assert!(seasonal_contrast20(tilted, 65.0).unwrap() > contrast);
        // Perihelion swing in the distance factor: about 7%.
        let at_perihelion = distance_factor20(present, present.perihelion_longitude_deg).unwrap();
        let at_aphelion =
            distance_factor20(present, present.perihelion_longitude_deg + 180.0).unwrap();
        close(at_perihelion, 1.034, 0.002);
        close(at_aphelion, 0.967, 0.002);
    }

    #[test]
    fn milankovitch_elements_present_and_cycles() {
        let now = milankovitch_elements20(0.0).unwrap();
        close(now.eccentricity, 0.016_708_6, 1e-9);
        close(now.obliquity_deg, 23.4393, 1e-9);
        close(now.perihelion_longitude_deg, 102.9372, 1e-9);
        // Climatic precession positive now, flips in ~10.5 ka.
        assert!(climatic_precession20(now).unwrap() > 0.016);
        let later = milankovitch_elements20(10_500.0).unwrap();
        assert!(climatic_precession20(later).unwrap() < 0.0);
        // Obliquity stays in its known band over 200 ka.
        for t in (-200_000..=200_000).step_by(5_000) {
            let elements = milankovitch_elements20(t as f64).unwrap();
            assert!(elements.obliquity_deg > 22.1 && elements.obliquity_deg < 24.7);
            assert!(elements.eccentricity >= 0.0 && elements.eccentricity < 0.03);
        }
        assert_eq!(milankovitch_elements20(1e9), None);
    }

    #[test]
    fn pole_equator_crossover() {
        let crossover = pole_equator_crossover_obliquity20();
        assert!(
            crossover > 53.0 && crossover < 55.0,
            "crossover {crossover}"
        );
    }

    // ----- phenology -----

    fn day(tmax: f64, tmin: f64) -> DayTemps20 {
        DayTemps20 {
            tmax_c: tmax,
            tmin_c: tmin,
        }
    }

    #[test]
    fn degree_days_average_and_sine() {
        close(
            growing_degree_days20(day(30.0, 20.0), 10.0, None).unwrap(),
            15.0,
            1e-12,
        );
        // Corn cap: tmax capped at 30, tmin floored at base.
        close(
            growing_degree_days20(day(38.0, 8.0), 10.0, Some(30.0)).unwrap(),
            10.0,
            1e-12,
        );
        close(
            growing_degree_days20(day(8.0, 2.0), 10.0, None).unwrap(),
            0.0,
            1e-12,
        );
        // Sine method credits the warm afternoon of a
        // 20/0 day at base 10: 10/pi.
        close(
            growing_degree_days_sine20(day(20.0, 0.0), 10.0).unwrap(),
            10.0 / std::f64::consts::PI,
            1e-9,
        );
        // Both methods agree when the whole day is above base.
        close(
            growing_degree_days_sine20(day(30.0, 20.0), 10.0).unwrap(),
            15.0,
            1e-12,
        );
        close(
            heating_degree_days20(day(10.0, 0.0), 18.3).unwrap(),
            13.3,
            1e-9,
        );
        close(
            cooling_degree_days20(day(35.0, 25.0), 18.3).unwrap(),
            11.7,
            1e-9,
        );
        assert_eq!(growing_degree_days20(day(0.0, 10.0), 10.0, None), None);
    }

    #[test]
    fn accumulated_gdd_and_reached_day() {
        let days = vec![day(30.0, 20.0); 10]; // 15 GDD/day
        close(accumulated_gdd20(&days, 10.0, None).unwrap(), 150.0, 1e-9);
        assert_eq!(gdd_reached_day20(&days, 10.0, None, 100.0), Some(6));
        assert_eq!(gdd_reached_day20(&days, 10.0, None, 151.0), None);
        assert_eq!(accumulated_gdd20(&[], 10.0, None), None);
    }

    #[test]
    fn chill_models() {
        close(utah_chill_unit20(5.0).unwrap(), 1.0, 0.0);
        close(utah_chill_unit20(0.0).unwrap(), 0.0, 0.0);
        close(utah_chill_unit20(20.0).unwrap(), -1.0, 0.0);
        close(utah_chill_unit20(17.0).unwrap(), -0.5, 0.0);
        let hourly = vec![5.0, 5.0, 20.0, 0.0, 7.2, 7.3];
        close(
            utah_chill_total20(&hourly).unwrap(),
            1.0 + 1.0 - 1.0 + 0.0 + 1.0 + 1.0,
            1e-12,
        );
        assert_eq!(chilling_hours20(&hourly), Some(4));
        assert_eq!(utah_chill_total20(&[f64::NAN]), None);
    }

    #[test]
    fn comfort_indices_known_values() {
        close(heat_index_f20(90.0, 70.0).unwrap(), 105.92, 0.05);
        close(heat_index_f20(100.0, 40.0).unwrap(), 109.26, 0.1);
        // Mild day: simple formula stays near air temperature.
        let mild = heat_index_f20(75.0, 50.0).unwrap();
        assert!(mild > 74.0 && mild < 77.0);
        close(wind_chill_f20(0.0, 15.0).unwrap(), -19.40, 0.05);
        close(wind_chill_f20(30.0, 20.0).unwrap(), 17.36, 0.1);
        assert_eq!(wind_chill_f20(60.0, 15.0), None);
        close(humidex20(30.0, 25.0).unwrap(), 42.34, 0.05);
        close(dew_point_c20(30.0, 100.0).unwrap(), 30.0, 1e-9);
        close(dew_point_c20(30.0, 50.0).unwrap(), 18.42, 0.05);
        assert_eq!(humidex20(20.0, 25.0), None);
    }

    #[test]
    fn season_statistics() {
        // Synthetic year: frost until day 60, warm middle,
        // frost from day 300.
        let mut days = vec![day(5.0, -5.0); 365];
        for d in days.iter_mut().take(300).skip(61) {
            *d = day(25.0, 15.0);
        }
        days[10] = day(3.0, -2.0); // freeze-thaw day
        let (last_spring, first_autumn, length) = frost_free_season20(&days).unwrap();
        assert_eq!(last_spring, 60);
        assert_eq!(first_autumn, 300);
        assert_eq!(length, 239);
        let (start, season_len) = growing_season20(&days).unwrap();
        assert_eq!(start, 61);
        assert_eq!(season_len, 239);
        assert!(freeze_thaw_cycles20(&days).unwrap() >= 1);
        let (mean_range, max_range) = diurnal_range_stats20(&days).unwrap();
        assert!(mean_range > 9.0 && mean_range <= 10.0);
        close(max_range, 10.0, 1e-12);
        assert_eq!(frost_free_season20(&days[..30]), None);
    }

    // ----- chronology -----

    #[test]
    fn julian_period_and_cycles() {
        assert_eq!(julian_period_year20(2026), Some(6739));
        assert_eq!(julian_period_year20(-4712), Some(1));
        assert_eq!(dionysian_cycles20(1), Some((1, 1, 1)));
        // AD 2026: solar cycle 19, golden number 13, indiction 4.
        assert_eq!(dionysian_cycles20(6739), Some((19, 13, 4)));
        // Golden number cross-check: (2026 mod 19) + 1 = 13.
        assert_eq!(2026 % 19 + 1, 13);
        // CRT inverse round-trips across the whole period.
        for jp in [1, 2, 6739, 7980, 4000, 1234] {
            let (solar, golden, indiction) = dionysian_cycles20(jp).unwrap();
            assert_eq!(
                julian_period_from_cycles20(solar, golden, indiction),
                Some(jp)
            );
        }
        assert_eq!(julian_period_from_cycles20(29, 1, 1), None);
        assert_eq!(dionysian_cycles20(7981), None);
        assert_eq!(callippic_position20(2026, 2026), Some((1, 1)));
        assert_eq!(callippic_position20(2026 + 76, 2026), Some((1, 77)));
    }

    #[test]
    fn era_years() {
        assert_eq!(EraSystem20::Assyrian.era_year20(2026, 4, 1), Some(6776));
        assert_eq!(EraSystem20::Assyrian.era_year20(2026, 3, 31), Some(6775));
        assert_eq!(EraSystem20::Amazigh.era_year20(2026, 1, 12), Some(2976));
        assert_eq!(EraSystem20::Amazigh.era_year20(2026, 1, 11), Some(2975));
        assert_eq!(EraSystem20::Kurdish.era_year20(2026, 3, 21), Some(2638));
        assert_eq!(EraSystem20::Kurdish.era_year20(2026, 1, 1), Some(2637));
        assert_eq!(EraSystem20::Assyrian.era_year20(2026, 13, 1), None);
    }

    #[test]
    fn doomsday_known_dates() {
        assert_eq!(doomsday_weekday20(2026), Some(6)); // Saturday
        assert_eq!(doomsday_weekday20(2000), Some(2)); // Tuesday
        assert_eq!(doomsday_weekday20(2024), Some(4)); // Thursday
                                                       // 2026-12-19 is a Saturday.
        assert_eq!(doomsday_weekday_of_date20(2026, 12, 19), Some(6));
        // 1970-01-01 was a Thursday; 2000-01-01 a Saturday.
        assert_eq!(doomsday_weekday_of_date20(1970, 1, 1), Some(4));
        assert_eq!(doomsday_weekday_of_date20(2000, 1, 1), Some(6));
        // Cross-check against day-count weekday over a span.
        for (year, month, day) in [
            (1900, 3, 1),
            (2024, 2, 29),
            (2026, 12, 19),
            (2100, 3, 1),
            (1582, 10, 15),
        ] {
            let days = crate::time::days_from_civil(year, month, day);
            assert_eq!(
                doomsday_weekday_of_date20(year, month, day),
                Some(crate::time::weekday_from_days(days)),
                "date {year}-{month}-{day}"
            );
        }
    }

    #[test]
    fn hostile_inputs_refused() {
        assert_eq!(lorentz_gamma20(f64::NAN), None);
        assert_eq!(rocket_after_proper20(1.0, 1e9), None);
        assert_eq!(bateman_chain20(&[f64::NAN], 1.0, 1.0), None);
        assert_eq!(isochron_fit20(DecaySystem20::RbSr, &[]), None);
        assert_eq!(geo_units_at_ma20(-1.0), None);
        assert_eq!(kepler_eccentric_anomaly20(1.0, -0.5), None);
        assert_eq!(hohmann_transfer20(SUN_MU20, -1.0, AU_METRES20), None);
        let bad = OrbitalElements20 {
            eccentricity: 2.0,
            obliquity_deg: 23.0,
            perihelion_longitude_deg: 0.0,
        };
        assert_eq!(daily_insolation20(bad, 0.0, 0.0), None);
        assert_eq!(
            daily_insolation20(OrbitalElements20::earth_present20(), 91.0, 0.0),
            None
        );
        assert_eq!(heat_index_f20(90.0, 101.0), None);
        assert_eq!(
            accumulated_gdd20(&vec![day(30.0, 20.0); MAX_TEMP_DAYS20 + 1], 10.0, None),
            None
        );
    }
}
