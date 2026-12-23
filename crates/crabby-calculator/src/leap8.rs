//! Leap-8 depth: option pricing (Black–Scholes with Greeks,
//! implied volatility, Cox–Ross–Rubinstein binomial trees),
//! weighted-graph algorithms (Dijkstra, Bellman–Ford, Kruskal
//! and Prim spanning trees, topological order, traversal,
//! components, Floyd–Warshall), computational geometry
//! (convex hull, point-in-polygon, segment intersection,
//! cubic Bézier curves, closest pair), coding helpers
//! (canonical Huffman, run-length, LEB128/zigzag, strict
//! base64, FNV/Adler/Fletcher hashes), deterministic 64-bit
//! primality (Miller–Rabin) with prime-gap/twin/Goldbach
//! scans and digit curiosities, a seeded deterministic RNG
//! (SplitMix64 + xoshiro256**) with Monte Carlo estimators,
//! boolean-expression truth tables, and GF(2^8) arithmetic.
//!
//! Everything is pure and deterministic: the RNG is seeded by
//! the caller, never by the clock or OS, so results are
//! reproducible. Hostile inputs — non-finite floats,
//! overflow-sized integers, oversized graphs/text/tables —
//! are refused (`None`) or capped instead of panicking;
//! every list/table result is bounded by the `MAX_*`
//! constants below. Honest limits: option pricing assumes
//! European exercise for Black–Scholes (the binomial tree
//! also prices American exercise) with a constant rate and
//! volatility and no dividends; Huffman output is a codebook
//! plus packed bits, not a self-describing file format;
//! Monte Carlo results are estimates whose standard error
//! is returned alongside, not exact values.

/// Most nodes in a graph input.
pub const MAX_GRAPH_NODES: usize = 4_096;
/// Most edges in a graph input.
pub const MAX_GRAPH_EDGES: usize = 65_536;
/// Most nodes for the O(n^3) Floyd–Warshall table.
pub const MAX_FLOYD_NODES: usize = 256;
/// Most points in a geometry input.
pub const MAX_POINTS: usize = 8_192;
/// Most points for the O(n^2) closest-pair scan.
pub const MAX_CLOSEST_POINTS: usize = 2_048;
/// Most bytes in a coding/hash input.
pub const MAX_CODING_BYTES: usize = 1 << 20;
/// Largest decoded run-length output, in bytes.
pub const MAX_RLE_OUTPUT: usize = 4 << 20;
/// Most steps in a binomial option tree.
pub const MAX_BINOMIAL_STEPS: u32 = 2_000;
/// Widest prime-scan range (gap/twin/Goldbach sieve).
pub const MAX_PRIME_SCAN: u64 = 10_000_000;
/// Most Monte Carlo samples per estimate.
pub const MAX_MC_SAMPLES: u64 = 10_000_000;
/// Most distinct variables in a boolean truth table
/// (2^10 = 1024 rows).
pub const MAX_BOOLEAN_VARS: usize = 10;
/// Longest boolean expression, in bytes.
pub const MAX_BOOLEAN_BYTES: usize = 4_096;

fn fin(v: f64) -> bool {
    v.is_finite()
}

// ---------- Option pricing ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionKind {
    Call,
    Put,
}

/// Black–Scholes price and first/second-order Greeks.
/// `vega` is per 1.00 (100-point) volatility move, `theta`
/// per year, `rho` per 1.00 (100-point) rate move.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OptionQuote {
    pub price: f64,
    pub delta: f64,
    pub gamma: f64,
    pub vega: f64,
    pub theta: f64,
    pub rho: f64,
}

fn option_inputs_ok(spot: f64, strike: f64, rate: f64, vol: f64, years: f64) -> bool {
    fin(spot)
        && fin(strike)
        && fin(rate)
        && fin(vol)
        && fin(years)
        && spot > 0.0
        && strike > 0.0
        && vol >= 0.0
        && years >= 0.0
        && rate > -1.0
}

/// Intrinsic (immediate-exercise) value of an option.
pub fn option_intrinsic(kind: OptionKind, spot: f64, strike: f64) -> Option<f64> {
    if !fin(spot) || !fin(strike) || spot < 0.0 || strike < 0.0 {
        return None;
    }
    Some(match kind {
        OptionKind::Call => (spot - strike).max(0.0),
        OptionKind::Put => (strike - spot).max(0.0),
    })
}

/// Black–Scholes European price + Greeks. `rate` and `vol`
/// are annual decimals (0.05 = 5%), `years` is time to
/// expiry in years. Zero volatility or zero time collapses
/// to the discounted intrinsic value with step-function
/// delta and zero gamma/vega.
pub fn black_scholes(
    kind: OptionKind,
    spot: f64,
    strike: f64,
    rate: f64,
    vol: f64,
    years: f64,
) -> Option<OptionQuote> {
    if !option_inputs_ok(spot, strike, rate, vol, years) {
        return None;
    }
    let disc = (-rate * years).exp();
    // Discounted strike in log form when disc itself
    // under/overflows (exp(-1000) = 0 although
    // 1e308 * e^-1000 is an ordinary f64).
    let disc_strike = if disc.is_finite() && disc > 0.0 && (strike * disc).is_finite() {
        strike * disc
    } else {
        (strike.ln() - rate * years).exp()
    };
    if vol == 0.0 || years == 0.0 {
        // Deterministic forward: price is discounted intrinsic
        // against the forward, delta is the step at the strike.
        let forward_intrinsic = match kind {
            OptionKind::Call => (spot - disc_strike).max(0.0),
            OptionKind::Put => (disc_strike - spot).max(0.0),
        };
        let in_money = match kind {
            OptionKind::Call => spot > disc_strike,
            OptionKind::Put => spot < disc_strike,
        };
        let delta = if in_money {
            match kind {
                OptionKind::Call => 1.0,
                OptionKind::Put => -1.0,
            }
        } else {
            0.0
        };
        let rho = if in_money {
            match kind {
                OptionKind::Call => disc_strike * years,
                OptionKind::Put => -disc_strike * years,
            }
        } else {
            0.0
        };
        // Theta is the vol -> 0 limit of the general
        // formula, -r*K*disc in the money for a call (the
        // discounted strike accretes), not zero. At expiry
        // itself there is no time decay left.
        let theta = if in_money && years > 0.0 {
            match kind {
                OptionKind::Call => -rate * disc_strike,
                OptionKind::Put => rate * disc_strike,
            }
        } else {
            0.0
        };
        // Same finite invariant as the vol > 0 branch:
        // strike * disc can overflow (put price = inf,
        // rho = -inf) although every input is finite.
        let quote = OptionQuote {
            price: forward_intrinsic,
            delta,
            gamma: 0.0,
            vega: 0.0,
            theta,
            rho,
        };
        if [quote.price, quote.delta, quote.theta, quote.rho]
            .iter()
            .all(|v| fin(*v))
            && quote.price >= 0.0
        {
            return Some(quote);
        }
        return None;
    }
    let sqrt_t = years.sqrt();
    // d1 = u + s/2, d2 = u - s/2 with s = vol*sqrt_t and
    // u = [ln(spot/strike) + rate*years] / s. Forming
    // spot/strike or vol*vol first overflows for deep-ITM
    // or huge-vol quotes whose prices are representable
    // (the leap22 black76 analogue was fixed in proof7).
    let s_vol = vol * sqrt_t;
    let u = (spot.ln() - strike.ln()) / s_vol + rate * sqrt_t / vol;
    let d1 = u + 0.5 * s_vol;
    let d2 = u - 0.5 * s_vol;
    if d1.is_nan() || d2.is_nan() {
        // u and s both infinite and comparable: d2 is a
        // cancellation of infinities; refuse rather than
        // guess the razor-edge quote.
        return None;
    }
    let n_d1 = if d1 == f64::INFINITY {
        1.0
    } else if d1 == f64::NEG_INFINITY {
        0.0
    } else {
        crate::analysis::normal_cdf(d1)
    };
    let n_d2 = if d2 == f64::INFINITY {
        1.0
    } else if d2 == f64::NEG_INFINITY {
        0.0
    } else {
        crate::analysis::normal_cdf(d2)
    };
    let pdf_d1 = if d1.abs() > 50.0 {
        0.0
    } else {
        (-0.5 * d1 * d1).exp() / (2.0 * std::f64::consts::PI).sqrt()
    };
    // Order products so a zero CDF/PDF factor kills a term
    // before an overflowing strike*years can NaN it.
    let rho_unit = disc_strike * years;
    // Put tails via N(-d): 1 - N(d) rounds to 0 for d > ~8.3,
    // pricing a deep-OTM put at exactly 0.
    let n_neg_d1 = if d1 == f64::INFINITY {
        0.0
    } else if d1 == f64::NEG_INFINITY {
        1.0
    } else {
        crate::analysis::normal_cdf(-d1)
    };
    let n_neg_d2 = if d2 == f64::INFINITY {
        0.0
    } else if d2 == f64::NEG_INFINITY {
        1.0
    } else {
        crate::analysis::normal_cdf(-d2)
    };
    let theta_vol = spot * pdf_d1 * vol / (2.0 * sqrt_t);
    // Difference form at small total vol (as black76 /
    // the Asian payoff): spot * N(d1) - disc_strike * N(d2)
    // cancels catastrophically at-the-money (spot = strike
    // = 100, vol 1e-12: price 4e-11 from two ~50 terms).
    // call = (spot - disc_strike) N(d2) + spot (N(d1) - N(d2)),
    // put  = (disc_strike - spot) N(-d1) + disc_strike (N(d1) - N(d2)),
    // with the CDF difference Simpson-integrated from the
    // pdf in scaled arithmetic (a pdf past f64 underflow
    // can still compensate a huge spot). Gated on
    // s * |d2| < 1, where the terms cancel and Simpson
    // resolves the pdf.
    let cdf_diff = if s_vol < 0.25
        && d1.is_finite()
        && d2.is_finite()
        && s_vol * d2.abs() < 1.0
        && disc_strike.is_finite()
    {
        use crate::numeric::ScaledFloat;
        let panels = 64usize;
        let h = s_vol / panels as f64;
        let pdf = |z: f64| {
            // exp(-z^2/2) / sqrt(2 pi) as a scaled float.
            let log_pdf = -0.5 * z * z - 0.5 * std::f64::consts::TAU.ln();
            let k = (log_pdf / std::f64::consts::LN_2).floor();
            ScaledFloat::from_f64((log_pdf - k * std::f64::consts::LN_2).exp()).shifted(k as i64)
        };
        let mut sum = pdf(d2).add(pdf(d1));
        for i in 1..panels {
            let weight = if i % 2 == 1 { 4.0 } else { 2.0 };
            sum = sum.add(pdf(d2 + i as f64 * h).mul_f64(weight));
        }
        Some(sum.mul_f64(h / 3.0))
    } else {
        None
    };
    let (price, delta, theta, rho) = match kind {
        OptionKind::Call => (
            match cdf_diff {
                Some(diff) => crate::numeric::ScaledFloat::from_f64(spot - disc_strike)
                    .mul_f64(n_d2)
                    .add(crate::numeric::ScaledFloat::from_f64(spot).mul(diff))
                    .to_f64()
                    .unwrap_or(f64::INFINITY),
                None => spot * n_d1 - disc_strike * n_d2,
            },
            n_d1,
            -theta_vol - rate * disc_strike * n_d2,
            rho_unit * n_d2,
        ),
        OptionKind::Put => (
            match cdf_diff {
                Some(diff) => crate::numeric::ScaledFloat::from_f64(disc_strike - spot)
                    .mul_f64(n_neg_d1)
                    .add(crate::numeric::ScaledFloat::from_f64(disc_strike).mul(diff))
                    .to_f64()
                    .unwrap_or(f64::INFINITY),
                None => disc_strike * n_neg_d2 - spot * n_neg_d1,
            },
            -n_neg_d1,
            -theta_vol + rate * disc_strike * n_neg_d2,
            -rho_unit * n_neg_d2,
        ),
    };
    let gamma = pdf_d1 / spot / s_vol;
    let vega = spot * (pdf_d1 * sqrt_t);
    let quote = OptionQuote {
        price,
        delta,
        gamma,
        vega,
        theta,
        rho,
    };
    if [
        quote.price,
        quote.delta,
        quote.gamma,
        quote.vega,
        quote.theta,
        quote.rho,
    ]
    .iter()
    .all(|v| fin(*v))
        && quote.price >= 0.0
    {
        Some(quote)
    } else {
        None
    }
}

/// Implied volatility for a market `price`, by bisection on
/// volatility in `[0, 5]` (price is monotone in vol for both
/// kinds). `None` when the price is below the zero-vol
/// floor or above the vol=5 ceiling, i.e. no implied vol in
/// range explains it — an arbitrage or stale quote, refused
/// rather than clamped.
pub fn implied_volatility(
    kind: OptionKind,
    price: f64,
    spot: f64,
    strike: f64,
    rate: f64,
    years: f64,
) -> Option<f64> {
    if !fin(price) || price < 0.0 || !option_inputs_ok(spot, strike, rate, 0.0, years) {
        return None;
    }
    if years == 0.0 {
        return None;
    }
    let floor = black_scholes(kind, spot, strike, rate, 0.0, years)?.price;
    let ceiling = black_scholes(kind, spot, strike, rate, 5.0, years)?.price;
    // Relative price tolerance: an absolute 1e-12 swamped a
    // 1e-300 spot and clamped an arbitrage quote to vol 5.
    let tol = 1e-12 * spot.max(strike);
    if price < floor - tol || price > ceiling + tol {
        return None;
    }
    let (mut lo, mut hi) = (0.0_f64, 5.0_f64);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if mid == lo || mid == hi {
            break;
        }
        let p = black_scholes(kind, spot, strike, rate, mid, years)?.price;
        if p < price {
            lo = mid;
        } else {
            hi = mid;
        }
        // Relative stopping rule: an absolute 1e-12 bracket
        // returned ~2.8e-13 for a true vol of 1e-15.
        if hi - lo <= 1e-12 * hi {
            break;
        }
    }
    Some(0.5 * (lo + hi))
}

/// Cox–Ross–Rubinstein binomial price. With `american`, each
/// node takes the max of continuation and immediate exercise.
/// Converges to Black–Scholes for European exercise as
/// `steps` grows (capped at [`MAX_BINOMIAL_STEPS`]).
pub fn binomial_option(
    kind: OptionKind,
    spot: f64,
    strike: f64,
    rate: f64,
    vol: f64,
    years: f64,
    steps: u32,
    american: bool,
) -> Option<f64> {
    if !option_inputs_ok(spot, strike, rate, vol, years) || steps == 0 || steps > MAX_BINOMIAL_STEPS
    {
        return None;
    }
    if years == 0.0 || vol == 0.0 {
        return black_scholes(kind, spot, strike, rate, vol, years).map(|q| q.price);
    }
    let dt = years / f64::from(steps);
    // expm1 forms: at vol*sqrt(dt) ~ 1e-17, up/down/growth
    // all round to 1 and p_up read 0/0. With a = vol*sqrt(dt),
    // p_up = (expm1(rate*dt) - expm1(-a)) / (expm1(a) -
    // expm1(-a)).
    let a = vol * dt.sqrt();
    let p_up = ((rate * dt).exp_m1() - (-a).exp_m1()) / (a.exp_m1() - (-a).exp_m1());
    if !fin(p_up) || !(0.0..=1.0).contains(&p_up) {
        return None;
    }
    let disc = (-rate * dt).exp();
    let n = steps as usize;
    // Terminal payoffs, node j = j up-moves.
    let mut values: Vec<f64> = Vec::with_capacity(n + 1);
    // Node spot = spot * exp((2j - step) * a); form the
    // payoff from (spot - strike) + spot*expm1(...) so a
    // tiny a does not round the node spot back to spot.
    let payoff = |step: usize, j: usize| -> Option<f64> {
        let exponent = (2.0 * j as f64 - step as f64) * a;
        let diff = (spot - strike) + spot * exponent.exp_m1();
        if !fin(diff) {
            // expm1 overflowed: node spot is astronomically
            // above/below strike, payoff is the saturation.
            return match kind {
                OptionKind::Call if exponent > 0.0 => None,
                OptionKind::Call => Some(0.0),
                OptionKind::Put if exponent > 0.0 => Some(0.0),
                OptionKind::Put => Some(strike),
            };
        }
        Some(match kind {
            OptionKind::Call => diff.max(0.0),
            OptionKind::Put => (-diff).max(0.0),
        })
    };
    for j in 0..=n {
        values.push(payoff(n, j)?);
    }
    for step in (0..n).rev() {
        for j in 0..=step {
            let continuation = disc * (p_up * values[j + 1] + (1.0 - p_up) * values[j]);
            values[j] = if american {
                continuation.max(payoff(step, j)?)
            } else {
                continuation
            };
            if !fin(values[j]) {
                return None;
            }
        }
    }
    values.first().copied().filter(|v| fin(*v) && *v >= 0.0)
}

// ---------- Weighted graphs ----------

/// One directed weighted edge. Undirected helpers treat each
/// edge as usable in both directions.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub weight: f64,
}

fn graph_ok(nodes: usize, edges: &[Edge]) -> bool {
    nodes > 0
        && nodes <= MAX_GRAPH_NODES
        && edges.len() <= MAX_GRAPH_EDGES
        && edges
            .iter()
            .all(|e| e.from < nodes && e.to < nodes && fin(e.weight))
}

fn adjacency(nodes: usize, edges: &[Edge], undirected: bool) -> Vec<Vec<(usize, f64)>> {
    let mut adj = vec![Vec::new(); nodes];
    for e in edges {
        adj[e.from].push((e.to, e.weight));
        if undirected && e.from != e.to {
            adj[e.to].push((e.from, e.weight));
        }
    }
    adj
}

/// Dijkstra shortest distances from `source`; `None` entries
/// are unreachable nodes. Negative weights are refused
/// (use [`bellman_ford`]).
pub fn dijkstra(nodes: usize, edges: &[Edge], source: usize) -> Option<Vec<Option<f64>>> {
    let (dist, _) = dijkstra_partial(nodes, edges, source)?;
    Some(dist)
}

/// One shortest path `source -> target` as node indices
/// (inclusive), or `None` if unreachable / input refused.
pub fn dijkstra_path(
    nodes: usize,
    edges: &[Edge],
    source: usize,
    target: usize,
) -> Option<Vec<usize>> {
    if target >= nodes {
        return None;
    }
    let (dist, prev) = dijkstra_partial(nodes, edges, source)?;
    dist[target]?;
    let mut path = vec![target];
    let mut cur = target;
    while cur != source {
        cur = prev[cur]?;
        path.push(cur);
        if path.len() > nodes {
            return None;
        }
    }
    path.reverse();
    Some(path)
}

fn dijkstra_partial(
    nodes: usize,
    edges: &[Edge],
    source: usize,
) -> Option<(Vec<Option<f64>>, Vec<Option<usize>>)> {
    if !graph_ok(nodes, edges) || source >= nodes || edges.iter().any(|e| e.weight < 0.0) {
        return None;
    }
    let adj = adjacency(nodes, edges, false);
    let mut overflowed = vec![false; nodes];
    let mut dist: Vec<Option<f64>> = vec![None; nodes];
    let mut prev: Vec<Option<usize>> = vec![None; nodes];
    let mut done = vec![false; nodes];
    dist[source] = Some(0.0);
    loop {
        let mut best: Option<usize> = None;
        for i in 0..nodes {
            if !done[i] {
                if let Some(d) = dist[i] {
                    if best.map_or(true, |b| d < dist[b].unwrap_or(f64::INFINITY)) {
                        best = Some(i);
                    }
                }
            }
        }
        let Some(u) = best else { break };
        done[u] = true;
        let du = dist[u]?;
        for &(v, w) in &adj[u] {
            let cand = du + w;
            if !fin(cand) {
                // A non-improving overflow (target already
                // has a finite distance) must not refuse the
                // whole query; an overflowed *best* distance
                // is unrepresentable and still refuses.
                if dist[v].is_none() {
                    overflowed[v] = true;
                }
                continue;
            }
            if dist[v].map_or(true, |d| cand < d) {
                dist[v] = Some(cand);
                prev[v] = Some(u);
                overflowed[v] = false;
            }
        }
    }
    if overflowed.iter().zip(&dist).any(|(o, d)| *o && d.is_none()) {
        return None;
    }
    Some((dist, prev))
}

/// Bellman–Ford shortest distances from `source`, allowing
/// negative weights. `None` (whole result) when a negative
/// cycle is reachable from `source`; `None` entries are
/// unreachable nodes.
pub fn bellman_ford(nodes: usize, edges: &[Edge], source: usize) -> Option<Vec<Option<f64>>> {
    if !graph_ok(nodes, edges) || source >= nodes {
        return None;
    }
    let mut dist: Vec<Option<f64>> = vec![None; nodes];
    let mut overflowed = vec![false; nodes];
    dist[source] = Some(0.0);
    // Largest magnitude along the chosen path to each node:
    // the negative-cycle tolerance below is relative to it,
    // so a -1e-13 cycle is caught while rounding on paths
    // through huge cancelling weights is not read as a
    // cycle, and an unrelated huge edge cannot mask it.
    let mut path_scale = vec![0.0f64; nodes];
    for _ in 0..nodes.saturating_sub(1) {
        let mut changed = false;
        for e in edges {
            if let Some(du) = dist[e.from] {
                let cand = du + e.weight;
                if !fin(cand) {
                    if cand < 0.0 {
                        // Best distance below -f64::MAX:
                        // unrepresentable, refuse.
                        return None;
                    }
                    if dist[e.to].is_none() {
                        overflowed[e.to] = true;
                    }
                    continue;
                }
                if dist[e.to].map_or(true, |d| cand < d) {
                    dist[e.to] = Some(cand);
                    path_scale[e.to] = path_scale[e.from].max(cand.abs()).max(e.weight.abs());
                    overflowed[e.to] = false;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    if overflowed.iter().zip(&dist).any(|(o, d)| *o && d.is_none()) {
        return None;
    }
    // One more relaxation round: any improvement beyond a
    // few ulps of the path scale means a reachable negative
    // cycle. (An absolute 1e-12 here accepted a -1e-13 cycle.)
    for e in edges {
        if let Some(du) = dist[e.from] {
            let cand = du + e.weight;
            let scale = path_scale[e.from].max(path_scale[e.to]).max(e.weight.abs());
            let tol = 16.0 * f64::EPSILON * scale;
            if dist[e.to].map_or(false, |d| cand < d - tol) {
                return None;
            }
        }
    }
    Some(dist)
}

struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let next = self.parent[x];
            self.parent[x] = self.parent[next];
            x = next;
        }
        x
    }
    fn union(&mut self, a: usize, b: usize) -> bool {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra == rb {
            return false;
        }
        self.parent[rb] = ra;
        true
    }
}

/// Kruskal minimum spanning tree of the undirected graph:
/// `(total_weight, chosen_edges)`. `None` when the graph is
/// disconnected (no spanning tree exists) or input refused.
/// Self-loops are ignored.
pub fn kruskal_mst(nodes: usize, edges: &[Edge]) -> Option<(f64, Vec<Edge>)> {
    if !graph_ok(nodes, edges) {
        return None;
    }
    let mut sorted: Vec<Edge> = edges.iter().copied().filter(|e| e.from != e.to).collect();
    sorted.sort_by(|a, b| {
        a.weight
            .partial_cmp(&b.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut uf = UnionFind::new(nodes);
    let mut chosen = Vec::new();
    // Scaled total: ascending accumulation overflowed on
    // [-1e308, -1e308, 1e308] although the total is -1e308.
    let mut total = crate::numeric::ScaledFloat::zero();
    for e in sorted {
        if uf.union(e.from, e.to) {
            total = total.add(crate::numeric::ScaledFloat::from_f64(e.weight));
            chosen.push(e);
            if chosen.len() == nodes - 1 {
                break;
            }
        }
    }
    if nodes == 1 {
        return Some((0.0, Vec::new()));
    }
    if chosen.len() != nodes - 1 {
        return None;
    }
    Some((total.to_f64()?, chosen))
}

/// Prim minimum spanning tree weight (undirected), starting
/// from node 0. `None` when disconnected or input refused.
/// Agrees with [`kruskal_mst`] on total weight; provided as
/// an independent cross-check and for dense graphs.
pub fn prim_mst_weight(nodes: usize, edges: &[Edge]) -> Option<f64> {
    if !graph_ok(nodes, edges) {
        return None;
    }
    if nodes == 1 {
        return Some(0.0);
    }
    let adj = adjacency(nodes, edges, true);
    let mut in_tree = vec![false; nodes];
    let mut best: Vec<Option<f64>> = vec![None; nodes];
    best[0] = Some(0.0);
    let mut selected: Vec<f64> = Vec::with_capacity(nodes - 1);
    for _ in 0..nodes {
        let mut pick: Option<usize> = None;
        for i in 0..nodes {
            if !in_tree[i] {
                if let Some(d) = best[i] {
                    if pick.map_or(true, |p| d < best[p].unwrap_or(f64::INFINITY)) {
                        pick = Some(i);
                    }
                }
            }
        }
        let u = pick?;
        in_tree[u] = true;
        selected.push(best[u]?);
        for &(v, w) in &adj[u] {
            if !in_tree[v] && best[v].map_or(true, |d| w < d) {
                best[v] = Some(w);
            }
        }
    }
    // Scaled sum: visitation/ascending accumulation
    // overflowed on [1e308, 1e308, -1e308] and its mirror
    // [-1e308, -1e308, 1e308] although the totals are
    // +-1e308.
    selected
        .iter()
        .fold(crate::numeric::ScaledFloat::zero(), |acc, w| {
            acc.add(crate::numeric::ScaledFloat::from_f64(*w))
        })
        .to_f64()
}

/// Topological order of a directed graph given as
/// `(before, after)` pairs (Kahn's algorithm, smallest
/// available node first for determinism). `None` on a cycle
/// or refused input.
pub fn topological_sort(nodes: usize, pairs: &[(usize, usize)]) -> Option<Vec<usize>> {
    if nodes == 0 || nodes > MAX_GRAPH_NODES || pairs.len() > MAX_GRAPH_EDGES {
        return None;
    }
    if pairs.iter().any(|&(a, b)| a >= nodes || b >= nodes) {
        return None;
    }
    let mut indegree = vec![0usize; nodes];
    let mut adj = vec![Vec::new(); nodes];
    for &(a, b) in pairs {
        adj[a].push(b);
        indegree[b] += 1;
    }
    let mut ready: Vec<usize> = (0..nodes).filter(|&i| indegree[i] == 0).collect();
    let mut order = Vec::with_capacity(nodes);
    while let Some(&u) = ready.iter().min() {
        ready.retain(|&x| x != u);
        order.push(u);
        for &v in &adj[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                ready.push(v);
            }
        }
    }
    if order.len() == nodes {
        Some(order)
    } else {
        None
    }
}

/// Breadth-first visit order from `source` (directed edges,
/// neighbours in input order).
pub fn bfs_order(nodes: usize, edges: &[Edge], source: usize) -> Option<Vec<usize>> {
    if !graph_ok(nodes, edges) || source >= nodes {
        return None;
    }
    let adj = adjacency(nodes, edges, false);
    let mut seen = vec![false; nodes];
    let mut order = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    seen[source] = true;
    queue.push_back(source);
    while let Some(u) = queue.pop_front() {
        order.push(u);
        for &(v, _) in &adj[u] {
            if !seen[v] {
                seen[v] = true;
                queue.push_back(v);
            }
        }
    }
    Some(order)
}

/// Depth-first preorder from `source` (directed edges,
/// neighbours in input order, iterative so deep graphs
/// cannot overflow the stack).
pub fn dfs_order(nodes: usize, edges: &[Edge], source: usize) -> Option<Vec<usize>> {
    if !graph_ok(nodes, edges) || source >= nodes {
        return None;
    }
    let adj = adjacency(nodes, edges, false);
    let mut seen = vec![false; nodes];
    let mut order = Vec::new();
    // Stack of (node, next neighbour index) for true preorder.
    let mut stack: Vec<(usize, usize)> = vec![(source, 0)];
    seen[source] = true;
    order.push(source);
    while let Some(&(u, idx)) = stack.last() {
        if idx < adj[u].len() {
            let v = adj[u][idx].0;
            if let Some(top) = stack.last_mut() {
                top.1 += 1;
            }
            if !seen[v] {
                seen[v] = true;
                order.push(v);
                stack.push((v, 0));
            }
        } else {
            stack.pop();
        }
    }
    Some(order)
}

/// Connected components of the undirected graph, each sorted,
/// components ordered by their smallest node. Isolated
/// nodes form singleton components.
pub fn connected_components(nodes: usize, edges: &[Edge]) -> Option<Vec<Vec<usize>>> {
    if !graph_ok(nodes, edges) {
        return None;
    }
    let adj = adjacency(nodes, edges, true);
    let mut seen = vec![false; nodes];
    let mut components = Vec::new();
    for start in 0..nodes {
        if seen[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut stack = vec![start];
        seen[start] = true;
        while let Some(u) = stack.pop() {
            comp.push(u);
            for &(v, _) in &adj[u] {
                if !seen[v] {
                    seen[v] = true;
                    stack.push(v);
                }
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    Some(components)
}

/// Floyd–Warshall all-pairs shortest paths; `None` entries
/// are unreachable pairs, whole-result `None` on a negative
/// cycle or refused input. Nodes capped at
/// [`MAX_FLOYD_NODES`] (the table is n^2).
pub fn floyd_warshall(nodes: usize, edges: &[Edge]) -> Option<Vec<Vec<Option<f64>>>> {
    if nodes == 0 || nodes > MAX_FLOYD_NODES || !graph_ok(nodes, edges) {
        return None;
    }
    let mut dist: Vec<Vec<Option<f64>>> = vec![vec![None; nodes]; nodes];
    for i in 0..nodes {
        dist[i][i] = Some(0.0);
    }
    for e in edges {
        let slot = &mut dist[e.from][e.to];
        if slot.map_or(true, |d| e.weight < d) {
            *slot = Some(e.weight);
        }
    }
    let mut overflowed = vec![vec![false; nodes]; nodes];
    // Per-entry path-magnitude scale for the relative
    // negative-cycle tolerance below: the largest edge
    // magnitude along the path that produced each entry.
    // A per-row scale let an unrelated 1e308 edge mask a
    // -1e-13 cycle in the same row.
    let mut scale = vec![vec![0.0f64; nodes]; nodes];
    for e in edges {
        if dist[e.from][e.to] == Some(e.weight) {
            scale[e.from][e.to] = scale[e.from][e.to].max(e.weight.abs());
        }
    }
    for k in 0..nodes {
        for i in 0..nodes {
            if let Some(dik) = dist[i][k] {
                for j in 0..nodes {
                    if let Some(dkj) = dist[k][j] {
                        let cand = dik + dkj;
                        if !fin(cand) {
                            if cand < 0.0 {
                                return None;
                            }
                            if dist[i][j].is_none() {
                                overflowed[i][j] = true;
                            }
                            continue;
                        }
                        if dist[i][j].map_or(true, |d| cand < d) {
                            dist[i][j] = Some(cand);
                            scale[i][j] = scale[i][k].max(scale[k][j]);
                            overflowed[i][j] = false;
                        }
                    }
                }
            }
        }
    }
    if overflowed
        .iter()
        .zip(&dist)
        .any(|(orow, drow)| orow.iter().zip(drow).any(|(o, d)| *o && d.is_none()))
    {
        return None;
    }
    // Relative tolerance: an absolute 1e-12 accepted a
    // -1e-13 cycle, while a few ulps of the path scale is
    // the rounding a zero cycle through huge weights makes.
    if (0..nodes).any(|i| dist[i][i].map_or(false, |d| d < -16.0 * f64::EPSILON * scale[i][i])) {
        return None;
    }
    Some(dist)
}

// ---------- Computational geometry ----------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

impl Point {
    pub fn new(x: f64, y: f64) -> Option<Self> {
        if fin(x) && fin(y) {
            Some(Self { x, y })
        } else {
            None
        }
    }
    fn sub(self, o: Self) -> Self {
        Self {
            x: self.x - o.x,
            y: self.y - o.y,
        }
    }
    fn cross(self, o: Self) -> f64 {
        self.x * o.y - self.y * o.x
    }
    fn dot(self, o: Self) -> f64 {
        self.x * o.x + self.y * o.y
    }
    pub fn distance(self, o: Self) -> f64 {
        // hypot: sqrt(dx*dx + dy*dy) overflowed for
        // dx = dy = 1e308 although the distance is finite.
        (self.x - o.x).hypot(self.y - o.y)
    }
}

fn points_ok(points: &[Point]) -> bool {
    points.len() <= MAX_POINTS && points.iter().all(|p| fin(p.x) && fin(p.y))
}

/// Convex hull by Andrew's monotone chain, counter-clockwise
/// starting from the lexicographically smallest point, no
/// repeated closing point. Collinear points on hull edges
/// are dropped (only extreme endpoints kept). Fewer than 3
/// distinct points returns the distinct points sorted.
pub fn convex_hull(points: &[Point]) -> Option<Vec<Point>> {
    if !points_ok(points) {
        return None;
    }
    let mut pts: Vec<Point> = points.to_vec();
    pts.sort_by(|a, b| {
        a.x.partial_cmp(&b.x)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.y.partial_cmp(&b.y).unwrap_or(std::cmp::Ordering::Equal))
    });
    pts.dedup();
    if pts.len() < 3 {
        return Some(pts);
    }
    // Orientation sign in scaled arithmetic: the raw cross
    // product underflowed to 0 for a 1e-200 triangle (vertex
    // popped as collinear), overflowed at 1e200, and scaling
    // the points themselves (the old opposite-extreme
    // fallback) flushed a 1e-308 apex height next to
    // +-1e308 base points. ScaledFloat differences/products
    // keep every component at its own exponent, so only the
    // sign is ever materialised.
    let cross = |a: Point, b: Point, p: Point| -> i8 {
        use crate::numeric::ScaledFloat;
        let diff = |u: f64, v: f64| ScaledFloat::from_f64(u).sub(ScaledFloat::from_f64(v));
        let (ux, uy) = (diff(b.x, a.x), diff(b.y, a.y));
        let (vx, vy) = (diff(p.x, a.x), diff(p.y, a.y));
        let c = ux.mul(vy).sub(uy.mul(vx));
        if c.is_zero() {
            0
        } else if c.is_negative() {
            -1
        } else {
            1
        }
    };
    let mut lower: Vec<Point> = Vec::new();
    for &p in &pts {
        while lower.len() >= 2 {
            let a = lower[lower.len() - 2];
            let b = lower[lower.len() - 1];
            if cross(a, b, p) <= 0 {
                lower.pop();
            } else {
                break;
            }
        }
        lower.push(p);
    }
    let mut upper: Vec<Point> = Vec::new();
    for &p in pts.iter().rev() {
        while upper.len() >= 2 {
            let a = upper[upper.len() - 2];
            let b = upper[upper.len() - 1];
            if cross(a, b, p) <= 0 {
                upper.pop();
            } else {
                break;
            }
        }
        upper.push(p);
    }
    // Drop the last point of each chain (repeated endpoints).
    lower.pop();
    upper.pop();
    lower.extend(upper);
    Some(lower)
}

/// Area enclosed by a simple polygon (shoelace, absolute
/// value). Self-intersecting polygons give the signed-area
/// magnitude, which is not the visual area — documented,
/// not detected.
pub fn polygon_area_abs(polygon: &[Point]) -> Option<f64> {
    if !points_ok(polygon) || polygon.len() < 3 {
        return None;
    }
    // Translate to the first vertex first: shoelace terms
    // cancel catastrophically for a small polygon far from
    // the origin (a 2x2 square at 1e16 reported area 0).
    let origin = polygon[0];
    let mut sum = 0.0;
    for i in 0..polygon.len() {
        let a = polygon[i].sub(origin);
        let b = polygon[(i + 1) % polygon.len()].sub(origin);
        sum += a.x * b.y - b.x * a.y;
        if !fin(sum) {
            return None;
        }
    }
    Some((sum / 2.0).abs())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointLocation {
    Inside,
    Outside,
    OnBoundary,
}

/// Point-in-polygon by ray casting, with an explicit
/// boundary answer (within 1e-12 of the polygon's extent
/// of an edge).
pub fn point_in_polygon(point: Point, polygon: &[Point]) -> Option<PointLocation> {
    if !fin(point.x) || !fin(point.y) || !points_ok(polygon) || polygon.len() < 3 {
        return None;
    }
    // Boundary tolerance relative to the polygon's extent:
    // an absolute 1e-12 swallowed a whole 1e-13 square (its
    // centre read OnBoundary). Formed as a difference of
    // scaled extremes so opposite-extreme vertices cannot
    // overflow the extent itself.
    let (mut min_x, mut max_x, mut min_y, mut max_y) = (
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::INFINITY,
        f64::NEG_INFINITY,
    );
    for p in polygon {
        min_x = min_x.min(p.x);
        max_x = max_x.max(p.x);
        min_y = min_y.min(p.y);
        max_y = max_y.max(p.y);
    }
    let tol = (1e-12 * max_x - 1e-12 * min_x).max(1e-12 * max_y - 1e-12 * min_y);
    let n = polygon.len();
    for i in 0..n {
        if point_segment_distance(point, polygon[i], polygon[(i + 1) % n])? <= tol {
            return Some(PointLocation::OnBoundary);
        }
    }
    // Ray casting on coordinates scaled into [-1, 1]: at
    // 1e308 coordinates the crossing products overflowed
    // to inf/inf = NaN and every crossing read false.
    let coord_scale = polygon
        .iter()
        .fold(point.x.abs().max(point.y.abs()), |m, p| {
            m.max(p.x.abs()).max(p.y.abs())
        });
    let scaled = |p: Point| Point {
        x: p.x / coord_scale,
        y: p.y / coord_scale,
    };
    let point_s = scaled(point);
    let mut inside = false;
    let mut j = n - 1;
    for i in 0..n {
        let (a, b) = (scaled(polygon[i]), scaled(polygon[j]));
        if (a.y > point_s.y) != (b.y > point_s.y) {
            let x_cross = a.x + (point_s.y - a.y) * (b.x - a.x) / (b.y - a.y);
            if point_s.x < x_cross {
                inside = !inside;
            }
        }
        j = i;
    }
    Some(if inside {
        PointLocation::Inside
    } else {
        PointLocation::Outside
    })
}

/// Shortest distance from `point` to segment `a`-`b`
/// (degenerate segment = distance to `a`).
pub fn point_segment_distance(point: Point, a: Point, b: Point) -> Option<f64> {
    if ![point, a, b].iter().all(|p| fin(p.x) && fin(p.y)) {
        return None;
    }
    // Scale by the largest coordinate: squared lengths
    // underflowed at 1e-200 (segment read as degenerate)
    // and overflowed at 1e200 (NaN projection).
    let scale = [point, a, b]
        .iter()
        .fold(0.0f64, |m, p| m.max(p.x.abs()).max(p.y.abs()));
    if scale == 0.0 {
        return Some(0.0);
    }
    let scaled = |p: Point| Point {
        x: p.x / scale,
        y: p.y / scale,
    };
    let (point_s, a_s, b_s) = (scaled(point), scaled(a), scaled(b));
    let ab = b_s.sub(a_s);
    let len2 = ab.dot(ab);
    if len2 == 0.0 {
        return Some(point.distance(a));
    }
    let t = (point_s.sub(a_s).dot(ab) / len2).clamp(0.0, 1.0);
    let proj = Point {
        x: (1.0 - t) * a.x + t * b.x,
        y: (1.0 - t) * a.y + t * b.y,
    };
    let d = point.distance(proj);
    if fin(d) {
        Some(d)
    } else {
        None
    }
}

/// Intersection point of segments `a`-`b` and `c`-`d`,
/// including endpoint touches. `None` for parallel or
/// collinear-overlapping segments (no single point) and for
/// segments that do not meet.
pub fn segment_intersection(a: Point, b: Point, c: Point, d: Point) -> Option<Point> {
    if ![a, b, c, d].iter().all(|p| fin(p.x) && fin(p.y)) {
        return None;
    }
    // Scale coordinates first: cross products overflowed at
    // 1e200 scale although the crossing is the origin. t/u
    // are scale-invariant; the point rescales at the end.
    let scale = [a, b, c, d]
        .iter()
        .fold(0.0f64, |m, p| m.max(p.x.abs()).max(p.y.abs()));
    if scale == 0.0 {
        // All four points are the origin: they meet there.
        return Some(a);
    }
    let orig = [a, b, c, d];
    let scaled = |p: Point| Point {
        x: p.x / scale,
        y: p.y / scale,
    };
    let (a, b, c, d) = (scaled(a), scaled(b), scaled(c), scaled(d));
    let r = b.sub(a);
    let s = d.sub(c);
    let denom = r.cross(s);
    if denom == 0.0 {
        // Parallel. A degenerate segment is a point: it
        // meets the other segment iff it lies on it.
        let on_segment = |p: Point, u: Point, v: Point| {
            v.sub(u).cross(p.sub(u)) == 0.0
                && (p.x - u.x) * (p.x - v.x) + (p.y - u.y) * (p.y - v.y) <= 0.0
        };
        if r.x == 0.0 && r.y == 0.0 {
            return on_segment(a, c, d).then_some(orig[0]);
        }
        if s.x == 0.0 && s.y == 0.0 {
            return on_segment(c, a, b).then_some(orig[2]);
        }
        if c.sub(a).cross(r) != 0.0 {
            return None; // parallel, distinct lines
        }
        // Collinear: overlap of the projections on the
        // dominant axis. A single shared endpoint is an
        // intersection; a shared stretch is not.
        let axis = |p: Point| if r.x.abs() >= r.y.abs() { p.x } else { p.y };
        let lo = axis(a).min(axis(b)).max(axis(c).min(axis(d)));
        let hi = axis(a).max(axis(b)).min(axis(c).max(axis(d)));
        if lo != hi {
            return None;
        }
        let pts = [a, b, c, d];
        return pts.iter().position(|&p| axis(p) == lo).map(|i| orig[i]);
    }
    let qp = c.sub(a);
    let t = qp.cross(s) / denom;
    let u = qp.cross(r) / denom;
    if (0.0..=1.0).contains(&t) && (0.0..=1.0).contains(&u) {
        Point::new((a.x + t * r.x) * scale, (a.y + t * r.y) * scale)
    } else {
        None
    }
}

/// Total length of an open polyline.
pub fn polyline_length(points: &[Point]) -> Option<f64> {
    if !points_ok(points) || points.len() < 2 {
        return None;
    }
    let mut total = 0.0;
    for w in points.windows(2) {
        total += w[0].distance(w[1]);
        if !fin(total) {
            return None;
        }
    }
    Some(total)
}

/// Closest pair among `points` as `(distance, i, j)` with
/// `i < j` (indices into the input). O(n^2), capped at
/// [`MAX_CLOSEST_POINTS`].
pub fn closest_pair(points: &[Point]) -> Option<(f64, usize, usize)> {
    if !points_ok(points) || points.len() < 2 || points.len() > MAX_CLOSEST_POINTS {
        return None;
    }
    let mut best: Option<(f64, usize, usize)> = None;
    for i in 0..points.len() {
        for j in (i + 1)..points.len() {
            let d = points[i].distance(points[j]);
            // A pair farther apart than f64 range is simply
            // not the closest pair; it must not refuse the
            // whole query when a finite pair exists.
            if !fin(d) {
                continue;
            }
            if best.map_or(true, |(bd, _, _)| d < bd) {
                best = Some((d, i, j));
            }
        }
    }
    best
}

/// Cubic Bézier curve with control points `p0..p3`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CubicBezier {
    pub p0: Point,
    pub p1: Point,
    pub p2: Point,
    pub p3: Point,
}

impl CubicBezier {
    pub fn new(p0: Point, p1: Point, p2: Point, p3: Point) -> Option<Self> {
        if [p0, p1, p2, p3].iter().all(|p| fin(p.x) && fin(p.y)) {
            Some(Self { p0, p1, p2, p3 })
        } else {
            None
        }
    }

    /// Point at parameter `t` in `[0, 1]` (de Casteljau).
    pub fn eval(&self, t: f64) -> Option<Point> {
        if !fin(t) || !(0.0..=1.0).contains(&t) {
            return None;
        }
        // Convex-combination form: a + t*(b-a) overflowed
        // for opposite-extreme control points, returning
        // inf/NaN points from split.
        let lerp = |a: Point, b: Point| Point {
            x: (1.0 - t) * a.x + t * b.x,
            y: (1.0 - t) * a.y + t * b.y,
        };
        let a = lerp(self.p0, self.p1);
        let b = lerp(self.p1, self.p2);
        let c = lerp(self.p2, self.p3);
        let d = lerp(a, b);
        let e = lerp(b, c);
        Point::new(lerp(d, e).x, lerp(d, e).y)
    }

    /// Derivative (tangent vector, not normalised) at `t`.
    pub fn derivative(&self, t: f64) -> Option<Point> {
        if !fin(t) || !(0.0..=1.0).contains(&t) {
            return None;
        }
        let u = 1.0 - t;
        let x = 3.0 * u * u * (self.p1.x - self.p0.x)
            + 6.0 * u * t * (self.p2.x - self.p1.x)
            + 3.0 * t * t * (self.p3.x - self.p2.x);
        let y = 3.0 * u * u * (self.p1.y - self.p0.y)
            + 6.0 * u * t * (self.p2.y - self.p1.y)
            + 3.0 * t * t * (self.p3.y - self.p2.y);
        Point::new(x, y)
    }

    /// Split at `t` into `(left, right)` sub-curves that
    /// together trace the same path.
    pub fn split(&self, t: f64) -> Option<(Self, Self)> {
        if !fin(t) || !(0.0..=1.0).contains(&t) {
            return None;
        }
        // Forged non-finite control points (the fields are
        // public) split into NaN halves reported as success;
        // eval already refuses them via Point::new.
        if ![self.p0, self.p1, self.p2, self.p3]
            .iter()
            .all(|p| fin(p.x) && fin(p.y))
        {
            return None;
        }
        // Convex-combination form: a + t*(b-a) overflowed
        // for opposite-extreme control points, returning
        // inf/NaN points from split.
        let lerp = |a: Point, b: Point| Point {
            x: (1.0 - t) * a.x + t * b.x,
            y: (1.0 - t) * a.y + t * b.y,
        };
        let a = lerp(self.p0, self.p1);
        let b = lerp(self.p1, self.p2);
        let c = lerp(self.p2, self.p3);
        let d = lerp(a, b);
        let e = lerp(b, c);
        let m = lerp(d, e);
        if ![a, b, c, d, e, m].iter().all(|p| fin(p.x) && fin(p.y)) {
            return None;
        }
        Some((
            Self {
                p0: self.p0,
                p1: a,
                p2: d,
                p3: m,
            },
            Self {
                p0: m,
                p1: e,
                p2: c,
                p3: self.p3,
            },
        ))
    }

    /// Arc length by Simpson integration of |B'(t)| with
    /// `segments` (even, 2..=100_000) subintervals.
    pub fn arc_length(&self, segments: u32) -> Option<f64> {
        if segments < 2 || segments > 100_000 || segments % 2 != 0 {
            return None;
        }
        let n = segments as usize;
        let h = 1.0 / f64::from(segments);
        let speed = |t: f64| -> Option<f64> {
            let d = self.derivative(t)?;
            let s = (d.x * d.x + d.y * d.y).sqrt();
            if fin(s) {
                Some(s)
            } else {
                None
            }
        };
        let mut sum = speed(0.0)? + speed(1.0)?;
        for i in 1..n {
            let coeff = if i % 2 == 1 { 4.0 } else { 2.0 };
            sum += coeff * speed(i as f64 * h)?;
            if !fin(sum) {
                return None;
            }
        }
        let len = sum * h / 3.0;
        if fin(len) {
            Some(len)
        } else {
            None
        }
    }
}

// ---------- Coding helpers ----------

/// Canonical Huffman encoding: `codes` maps byte ->
/// `(code bits right-aligned, bit length)`, `bytes` is the
/// packed bitstream (MSB first), `bit_len` its exact length
/// in bits. A single distinct byte gets a 1-bit code `0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HuffmanEncoded {
    pub codes: Vec<(u8, u32, u8)>,
    pub bytes: Vec<u8>,
    pub bit_len: usize,
}

pub fn huffman_encode(data: &[u8]) -> Option<HuffmanEncoded> {
    if data.len() > MAX_CODING_BYTES {
        return None;
    }
    if data.is_empty() {
        return Some(HuffmanEncoded {
            codes: Vec::new(),
            bytes: Vec::new(),
            bit_len: 0,
        });
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    // Build the tree with a simple sorted-list merge; at most
    // 256 leaves so O(n^2) is trivially bounded. Node ids:
    // leaves 0..256 (only present ones used), internal above.
    #[derive(Clone)]
    struct Node {
        weight: u64,
        symbol: Option<u8>,
        left: Option<usize>,
        right: Option<usize>,
        tie: u64,
    }
    let mut nodes: Vec<Node> = Vec::new();
    let mut active: Vec<usize> = Vec::new();
    let mut tie = 0u64;
    for (sym, &f) in freq.iter().enumerate() {
        if f > 0 {
            nodes.push(Node {
                weight: f,
                symbol: Some(sym as u8),
                left: None,
                right: None,
                tie,
            });
            tie += 1;
            active.push(nodes.len() - 1);
        }
    }
    if active.len() == 1 {
        let sym = nodes[active[0]].symbol?;
        return Some(HuffmanEncoded {
            codes: vec![(sym, 0, 1)],
            bytes: vec![0u8; data.len().div_ceil(8)],
            bit_len: data.len(),
        });
    }
    while active.len() > 1 {
        active.sort_by_key(|&i| (nodes[i].weight, nodes[i].tie));
        let a = active.remove(0);
        let b = active.remove(0);
        let weight = nodes[a].weight.checked_add(nodes[b].weight)?;
        nodes.push(Node {
            weight,
            symbol: None,
            left: Some(a),
            right: Some(b),
            tie,
        });
        tie += 1;
        active.push(nodes.len() - 1);
    }
    // Code lengths by tree walk (iterative, depth <= 255).
    let mut lengths: Vec<(u8, u8)> = Vec::new();
    let mut stack: Vec<(usize, u32)> = vec![(active[0], 0)];
    while let Some((idx, depth)) = stack.pop() {
        let node = &nodes[idx];
        if let Some(sym) = node.symbol {
            if depth == 0 || depth > 32 {
                return None;
            }
            lengths.push((sym, depth as u8));
        } else {
            stack.push((node.left?, depth + 1));
            stack.push((node.right?, depth + 1));
        }
    }
    // Canonical codes: sort by (length, symbol), assign
    // incrementally. This makes the codebook reproducible
    // from lengths alone.
    lengths.sort_by_key(|&(sym, len)| (len, sym));
    let mut codes: Vec<(u8, u32, u8)> = Vec::with_capacity(lengths.len());
    let mut code: u64 = 0;
    let mut prev_len = 0u8;
    for &(sym, len) in &lengths {
        code <<= u32::from(len - prev_len);
        if code >= (1u64 << len) {
            return None;
        }
        codes.push((sym, code as u32, len));
        code += 1;
        prev_len = len;
    }
    let mut lookup: [Option<(u32, u8)>; 256] = [None; 256];
    for &(sym, c, len) in &codes {
        lookup[sym as usize] = Some((c, len));
    }
    let mut bytes: Vec<u8> = Vec::new();
    let mut bit_len = 0usize;
    // u64 accumulator: cur_bits reaches 7 + 32 (deepest code)
    // before draining, which truncated a u32 accumulator and
    // silently corrupted the bitstream for deep codes.
    let mut cur: u64 = 0;
    let mut cur_bits = 0u32;
    for &b in data {
        let (c, len) = lookup[b as usize]?;
        cur = (cur << len) | u64::from(c);
        cur_bits += u32::from(len);
        bit_len += usize::from(len);
        while cur_bits >= 8 {
            cur_bits -= 8;
            bytes.push((cur >> cur_bits) as u8);
        }
        cur &= (1u64 << cur_bits) - 1;
    }
    if cur_bits > 0 {
        bytes.push((cur << (8 - cur_bits)) as u8);
    }
    Some(HuffmanEncoded {
        codes,
        bytes,
        bit_len,
    })
}

/// Decode a Huffman bitstream against its codebook. The
/// codebook is validated (lengths 1..=32, no duplicate
/// symbols, prefix-free via canonical Kraft check on the
/// given codes); trailing padding bits beyond `bit_len`
/// must be zero, and the stream must end exactly on a code
/// boundary.
pub fn huffman_decode(encoded: &HuffmanEncoded) -> Option<Vec<u8>> {
    if encoded.bytes.len() > MAX_CODING_BYTES
        || encoded.bit_len > encoded.bytes.len() * 8
        || encoded.codes.len() > 256
    {
        return None;
    }
    if encoded.bit_len == 0 {
        return if encoded.bytes.is_empty() {
            Some(Vec::new())
        } else {
            None
        };
    }
    if encoded.bytes.len() != encoded.bit_len.div_ceil(8) {
        return None;
    }
    // Padding bits must be zero.
    let pad = encoded.bytes.len() * 8 - encoded.bit_len;
    if pad > 0 {
        let last = *encoded.bytes.last()?;
        if last & ((1u16 << pad) - 1) as u8 != 0 {
            return None;
        }
    }
    let mut seen = [false; 256];
    for &(sym, code, len) in &encoded.codes {
        if len == 0 || len > 32 || seen[sym as usize] || (len < 32 && code >= (1u32 << len)) {
            return None;
        }
        seen[sym as usize] = true;
    }
    // Prefix-free check, pairwise (<=256 codes).
    for i in 0..encoded.codes.len() {
        for j in (i + 1)..encoded.codes.len() {
            let (_, ci, li) = encoded.codes[i];
            let (_, cj, lj) = encoded.codes[j];
            let (short, long, ls, ll) = if li <= lj {
                (ci, cj, li, lj)
            } else {
                (cj, ci, lj, li)
            };
            if long >> (ll - ls) == short {
                return None;
            }
        }
    }
    let mut out: Vec<u8> = Vec::new();
    let mut cur: u64 = 0;
    let mut cur_len: u8 = 0;
    for bit_idx in 0..encoded.bit_len {
        let byte = encoded.bytes[bit_idx / 8];
        let bit = (byte >> (7 - (bit_idx % 8))) & 1;
        cur = (cur << 1) | u64::from(bit);
        cur_len += 1;
        if cur_len > 32 {
            return None;
        }
        if let Some(&(sym, _, _)) = encoded
            .codes
            .iter()
            .find(|&&(_, c, l)| l == cur_len && u64::from(c) == cur)
        {
            out.push(sym);
            if out.len() > MAX_CODING_BYTES {
                return None;
            }
            cur = 0;
            cur_len = 0;
        }
    }
    if cur_len != 0 {
        return None;
    }
    Some(out)
}

/// Run-length encode as `(count, byte)` pairs, counts
/// 1..=255 (longer runs split).
pub fn rle_encode(data: &[u8]) -> Option<Vec<(u8, u8)>> {
    if data.len() > MAX_CODING_BYTES {
        return None;
    }
    let mut out: Vec<(u8, u8)> = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let byte = data[i];
        let mut run = 1usize;
        while i + run < data.len() && data[i + run] == byte && run < 255 {
            run += 1;
        }
        out.push((run as u8, byte));
        i += run;
    }
    Some(out)
}

/// Run-length decode; zero counts are refused and the output
/// is capped at [`MAX_RLE_OUTPUT`] (decompression-bomb
/// guard).
pub fn rle_decode(pairs: &[(u8, u8)]) -> Option<Vec<u8>> {
    if pairs.len() > MAX_CODING_BYTES {
        return None;
    }
    let mut total = 0usize;
    for &(count, _) in pairs {
        if count == 0 {
            return None;
        }
        total = total.checked_add(usize::from(count))?;
        if total > MAX_RLE_OUTPUT {
            return None;
        }
    }
    let mut out = Vec::with_capacity(total);
    for &(count, byte) in pairs {
        out.extend(std::iter::repeat(byte).take(usize::from(count)));
    }
    Some(out)
}

/// Unsigned LEB128 encoding (7 bits per byte, low group
/// first).
pub fn leb128_encode_u64(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return out;
        }
    }
}

/// Strict unsigned LEB128 decode: returns `(value, bytes
/// consumed)`. Non-canonical encodings (leading zero groups,
/// e.g. `0x80 0x00` for 0), overflow past 64 bits, and
/// truncated input are refused.
pub fn leb128_decode_u64(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        if i == 10 {
            return None;
        }
        let low = u64::from(byte & 0x7f);
        if i == 9 && low > 1 {
            return None; // would overflow u64
        }
        value |= low << (7 * i);
        if byte & 0x80 == 0 {
            // Canonical: encoding must be minimal length.
            if leb128_encode_u64(value).len() != i + 1 {
                return None;
            }
            return Some((value, i + 1));
        }
    }
    None
}

/// Zigzag map signed -> unsigned (small magnitudes stay
/// small), the usual LEB128 companion.
pub fn zigzag_encode(value: i64) -> u64 {
    // Shift in u64: value << 1 overflowed i64 at both
    // extremes (panic in debug).
    ((value as u64) << 1) ^ ((value >> 63) as u64)
}

pub fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
pub fn base64_encode(data: &[u8]) -> Option<String> {
    if data.len() > MAX_CODING_BYTES {
        return None;
    }
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(BASE64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(BASE64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    Some(out)
}

/// Strict base64 decode: length a multiple of 4, alphabet
/// only, padding only as the final one or two chars, and
/// the unused pad bits must be zero (canonical form).
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() > MAX_CODING_BYTES || bytes.len() % 4 != 0 {
        return None;
    }
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let pad = if bytes[bytes.len() - 1] == b'=' {
        if bytes[bytes.len() - 2] == b'=' {
            2
        } else {
            1
        }
    } else {
        0
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.chunks(4).enumerate() {
        let last = idx == bytes.len() / 4 - 1;
        let mut vals = [0u32; 4];
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                if !last || i < 4 - pad {
                    return None;
                }
                vals[i] = 0;
            } else {
                vals[i] = value(c)?;
            }
        }
        // Canonical pad bits must be zero.
        if last && pad == 1 && vals[2] & 0x03 != 0 {
            return None;
        }
        if last && pad == 2 && vals[1] & 0x0f != 0 {
            return None;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if !(last && pad == 2) {
            out.push((n >> 8) as u8);
        }
        if !(last && pad >= 1) {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// FNV-1a 64-bit hash.
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// FNV-1a 32-bit hash.
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Adler-32 checksum (RFC 1950).
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5_552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// Fletcher-16 checksum over bytes.
pub fn fletcher16(data: &[u8]) -> u16 {
    let (mut a, mut b) = (0u32, 0u32);
    for &byte in data {
        a = (a + u32::from(byte)) % 255;
        b = (b + a) % 255;
    }
    ((b << 8) | a) as u16
}

// ---------- Primality and digit curiosities ----------

fn mul_mod_u64(a: u64, b: u64, modulus: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) % u128::from(modulus)) as u64
}

fn pow_mod_u64(mut base: u64, mut exp: u64, modulus: u64) -> u64 {
    let mut result = 1u64 % modulus;
    base %= modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul_mod_u64(result, base, modulus);
        }
        base = mul_mod_u64(base, base, modulus);
        exp >>= 1;
    }
    result
}

/// Deterministic primality for the full `u64` range:
/// small-prime trial division, then Miller–Rabin with the
/// known 7-base set that is exact below 2^64. No randomness,
/// no probabilistic answer.
pub fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    const SMALL: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for &p in &SMALL {
        if n == p {
            return true;
        }
        if n % p == 0 {
            return false;
        }
    }
    let mut d = n - 1;
    let mut s = 0u32;
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    // Exact for n < 2^64 (Jim Sinclair's base set).
    for &a in &[2u64, 325, 9_375, 28_178, 450_775, 9_780_504, 1_795_265_022] {
        let a = a % n;
        if a == 0 {
            continue;
        }
        let mut x = pow_mod_u64(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = mul_mod_u64(x, x, n);
            if x == n - 1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

/// Smallest prime strictly greater than `n`, or `None` when
/// it would overflow `u64`.
pub fn next_prime(n: u64) -> Option<u64> {
    if n < 2 {
        return Some(2);
    }
    let mut cand = n.checked_add(1)?;
    if cand > 2 && cand % 2 == 0 {
        cand = cand.checked_add(1)?;
    }
    loop {
        if is_prime_u64(cand) {
            return Some(cand);
        }
        cand = cand.checked_add(2)?;
    }
}

/// Largest prime strictly less than `n`, or `None` below 3.
pub fn prev_prime(n: u64) -> Option<u64> {
    if n <= 2 {
        return None;
    }
    let mut cand = n - 1;
    if cand > 2 && cand % 2 == 0 {
        cand -= 1;
    }
    loop {
        if is_prime_u64(cand) {
            return Some(cand);
        }
        if cand <= 3 {
            return None;
        }
        cand -= 2;
    }
}

fn sieve_upto(limit: u64) -> Option<Vec<bool>> {
    if limit > MAX_PRIME_SCAN {
        return None;
    }
    let n = limit as usize;
    let mut is_p = vec![true; n + 1];
    if n >= 1 {
        is_p[0] = false;
        if n >= 1 {
            is_p[1] = false;
        }
    }
    let mut p = 2usize;
    while p * p <= n {
        if is_p[p] {
            let mut m = p * p;
            while m <= n {
                is_p[m] = false;
                m += p;
            }
        }
        p += 1;
    }
    Some(is_p)
}

/// Largest gap between consecutive primes in `[lo, hi]`, as
/// `(gap, prime_before_gap)`. `None` when fewer than two
/// primes are in range or the range exceeds
/// [`MAX_PRIME_SCAN`].
pub fn max_prime_gap(lo: u64, hi: u64) -> Option<(u64, u64)> {
    if lo > hi || hi > MAX_PRIME_SCAN {
        return None;
    }
    let is_p = sieve_upto(hi)?;
    let mut prev: Option<u64> = None;
    let mut best: Option<(u64, u64)> = None;
    for n in lo..=hi {
        if is_p[n as usize] {
            if let Some(p) = prev {
                let gap = n - p;
                if best.map_or(true, |(g, _)| gap > g) {
                    best = Some((gap, p));
                }
            }
            prev = Some(n);
        }
    }
    best
}

/// Count of twin-prime pairs `(p, p+2)` with both in
/// `[lo, hi]`.
pub fn twin_prime_count(lo: u64, hi: u64) -> Option<u64> {
    if lo > hi || hi > MAX_PRIME_SCAN {
        return None;
    }
    let is_p = sieve_upto(hi)?;
    let mut count = 0u64;
    let mut p = lo;
    while p + 2 <= hi {
        if is_p[p as usize] && is_p[(p + 2) as usize] {
            count += 1;
        }
        p += 1;
    }
    Some(count)
}

/// Number of Goldbach partitions of even `n` as `p + q`
/// with `p <= q` both prime. `None` for odd `n`, `n < 4`,
/// or `n` above [`MAX_PRIME_SCAN`].
pub fn goldbach_partitions(n: u64) -> Option<u64> {
    if n < 4 || n % 2 != 0 || n > MAX_PRIME_SCAN {
        return None;
    }
    let is_p = sieve_upto(n)?;
    let mut count = 0u64;
    let mut p = 2u64;
    while p <= n / 2 {
        if is_p[p as usize] && is_p[(n - p) as usize] {
            count += 1;
        }
        p += 1;
    }
    Some(count)
}

/// Happy number: iterating sum-of-squared-digits reaches 1.
/// Unhappy numbers fall into the 4-cycle, detected by the
/// iteration cap (any u64 settles within a few hundred
/// steps; 1000 is generous).
pub fn is_happy(mut n: u64) -> bool {
    for _ in 0..1000 {
        if n == 1 {
            return true;
        }
        let mut sum = 0u64;
        let mut m = n;
        while m > 0 {
            let d = m % 10;
            sum += d * d;
            m /= 10;
        }
        n = sum;
    }
    false
}

/// Armstrong/narcissistic number: equals the sum of its
/// decimal digits each raised to the digit count. Checked
/// arithmetic: huge inputs that overflow return `false`
/// only after proving the sum exceeds `n` or overflows.
pub fn is_armstrong(n: u64) -> bool {
    let digits: Vec<u64> = {
        let mut v = Vec::new();
        let mut m = n;
        if m == 0 {
            v.push(0);
        }
        while m > 0 {
            v.push(m % 10);
            m /= 10;
        }
        v
    };
    let power = digits.len() as u32;
    let mut sum: u128 = 0;
    for d in digits {
        sum += u128::from(d).pow(power);
        if sum > u128::from(n) {
            return false;
        }
    }
    sum == u128::from(n)
}

/// One Kaprekar step for a `width`-digit decimal string
/// value (leading zeros kept): digits sorted descending
/// minus ascending. `width` 2..=18, `n` must fit the width.
pub fn kaprekar_step(n: u64, width: u32) -> Option<u64> {
    if !(2..=18).contains(&width) || n >= 10u64.checked_pow(width)? {
        return None;
    }
    let mut digits: Vec<u64> = Vec::with_capacity(width as usize);
    let mut m = n;
    for _ in 0..width {
        digits.push(m % 10);
        m /= 10;
    }
    digits.sort_unstable();
    let ascending = digits.iter().fold(0u64, |acc, &d| acc * 10 + d);
    let descending = digits.iter().rev().fold(0u64, |acc, &d| acc * 10 + d);
    Some(descending - ascending)
}

/// Steps to reach the Kaprekar fixed point (6174 for width
/// 4, 495 for width 3) or a cycle; returns
/// `(steps, terminal_value)`. Repdigits collapse to 0.
pub fn kaprekar_iterations(n: u64, width: u32) -> Option<(u32, u64)> {
    let mut cur = n;
    let mut seen: Vec<u64> = vec![cur];
    for step in 1..=100u32 {
        cur = kaprekar_step(cur, width)?;
        if seen.contains(&cur) {
            return Some((step - 1, cur));
        }
        seen.push(cur);
    }
    None
}

// ---------- Deterministic RNG and Monte Carlo ----------

/// SplitMix64: fast seed expander / standalone generator.
/// Deterministic given the seed; not cryptographic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// xoshiro256** generator seeded via SplitMix64. Period
/// 2^256 - 1; deterministic given the seed; not
/// cryptographic. The all-zero state is unreachable from
/// the seeding path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xoshiro256 {
    state: [u64; 4],
    normal_spare: Option<u64>,
}

impl Xoshiro256 {
    pub fn new(seed: u64) -> Self {
        let mut sm = SplitMix64::new(seed);
        Self {
            state: [sm.next_u64(), sm.next_u64(), sm.next_u64(), sm.next_u64()],
            normal_spare: None,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let result = (self.state[1].wrapping_mul(5))
            .rotate_left(7)
            .wrapping_mul(9);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
    }

    /// Uniform in `[0, 1)` with 53 random bits.
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }

    /// Uniform integer in `[0, bound)` by rejection sampling
    /// (no modulo bias). `None` for `bound == 0`.
    pub fn next_below(&mut self, bound: u64) -> Option<u64> {
        if bound == 0 {
            return None;
        }
        // Reject the top partial block so every residue is
        // equally likely.
        let zone = u64::MAX - (u64::MAX % bound);
        loop {
            let v = self.next_u64();
            if v < zone {
                return Some(v % bound);
            }
        }
    }

    /// Standard normal sample (Box–Muller, spare cached as
    /// raw bits so the struct stays `Eq`).
    pub fn next_normal(&mut self) -> f64 {
        if let Some(bits) = self.normal_spare.take() {
            return f64::from_bits(bits);
        }
        loop {
            let u1 = self.next_f64();
            let u2 = self.next_f64();
            if u1 <= 0.0 {
                continue;
            }
            let r = (-2.0 * u1.ln()).sqrt();
            let theta = 2.0 * std::f64::consts::PI * u2;
            self.normal_spare = Some((r * theta.sin()).to_bits());
            return r * theta.cos();
        }
    }

    /// Fisher–Yates shuffle in place.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        let mut i = items.len();
        while i > 1 {
            i -= 1;
            // bound >= 2 here, so next_below cannot refuse.
            let j = self.next_below((i + 1) as u64).unwrap_or(0) as usize;
            items.swap(i, j);
        }
    }
}

/// `k` distinct indices from `0..n` (partial Fisher–Yates),
/// in draw order. `None` when `k > n` or `n` is oversized.
pub fn sample_without_replacement(seed: u64, n: usize, k: usize) -> Option<Vec<usize>> {
    if k > n || n > MAX_POINTS * 16 {
        return None;
    }
    let mut pool: Vec<usize> = (0..n).collect();
    let mut rng = Xoshiro256::new(seed);
    for i in 0..k {
        let j = i + rng.next_below((n - i) as u64)? as usize;
        pool.swap(i, j);
    }
    pool.truncate(k);
    Some(pool)
}

/// Monte Carlo estimate of pi: `(estimate, standard_error)`
/// from `samples` uniform points in the unit square,
/// seeded deterministically.
pub fn monte_carlo_pi(seed: u64, samples: u64) -> Option<(f64, f64)> {
    if samples == 0 || samples > MAX_MC_SAMPLES {
        return None;
    }
    let mut rng = Xoshiro256::new(seed);
    let mut inside = 0u64;
    for _ in 0..samples {
        let x = rng.next_f64();
        let y = rng.next_f64();
        if x * x + y * y <= 1.0 {
            inside += 1;
        }
    }
    let p = inside as f64 / samples as f64;
    let estimate = 4.0 * p;
    let se = 4.0 * (p * (1.0 - p) / samples as f64).sqrt();
    Some((estimate, se))
}

/// Monte Carlo integral of `f` over `[a, b]`:
/// `(estimate, standard_error)` by uniform sampling. Any
/// non-finite sample value refuses the whole estimate.
pub fn monte_carlo_integral<F: FnMut(f64) -> f64>(
    seed: u64,
    samples: u64,
    a: f64,
    b: f64,
    mut f: F,
) -> Option<(f64, f64)> {
    if samples < 2 || samples > MAX_MC_SAMPLES || !fin(a) || !fin(b) || a >= b {
        return None;
    }
    let mut rng = Xoshiro256::new(seed);
    let mut mean = 0.0;
    let mut m2 = 0.0;
    for i in 1..=samples {
        let x = a + (b - a) * rng.next_f64();
        let y = f(x);
        if !fin(y) {
            return None;
        }
        // Welford update for a stable variance.
        let delta = y - mean;
        mean += delta / i as f64;
        m2 += delta * (y - mean);
    }
    let width = b - a;
    let variance = m2 / (samples - 1) as f64;
    let estimate = width * mean;
    let se = width * (variance / samples as f64).sqrt();
    if fin(estimate) && fin(se) {
        Some((estimate, se))
    } else {
        None
    }
}

// ---------- Boolean expressions ----------

/// Boolean expression grammar: variables are single ASCII
/// letters; operators `!`/`~` (not), `&` (and), `|` (or),
/// `^` (xor), `->` (implies), `<->` (iff), parentheses, and
/// constants `0`/`1`. Precedence: not > and > xor > or >
/// implies > iff; implies is right-associative.
struct BoolParser<'a> {
    chars: Vec<char>,
    pos: usize,
    vars: &'a [(char, bool)],
    depth: usize,
}

impl<'a> BoolParser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn skip_ws(&mut self) {
        while self.peek().map_or(false, |c| c.is_whitespace()) {
            self.pos += 1;
        }
    }
    fn eat(&mut self, s: &str) -> bool {
        self.skip_ws();
        let want: Vec<char> = s.chars().collect();
        if self.chars.len() - self.pos >= want.len()
            && self.chars[self.pos..self.pos + want.len()] == want[..]
        {
            self.pos += want.len();
            true
        } else {
            false
        }
    }

    fn parse_iff(&mut self) -> Option<bool> {
        let mut lhs = self.parse_implies()?;
        while self.eat("<->") {
            let rhs = self.parse_implies()?;
            lhs = lhs == rhs;
        }
        Some(lhs)
    }
    fn parse_implies(&mut self) -> Option<bool> {
        let lhs = self.parse_or()?;
        if self.eat("->") {
            self.depth += 1;
            if self.depth > 128 {
                return None;
            }
            let rhs = self.parse_implies()?;
            self.depth -= 1;
            Some(!lhs || rhs)
        } else {
            Some(lhs)
        }
    }
    fn parse_or(&mut self) -> Option<bool> {
        let mut lhs = self.parse_xor()?;
        while self.eat("|") {
            let rhs = self.parse_xor()?;
            lhs = lhs || rhs;
        }
        Some(lhs)
    }
    fn parse_xor(&mut self) -> Option<bool> {
        let mut lhs = self.parse_and()?;
        while self.eat("^") {
            let rhs = self.parse_and()?;
            lhs = lhs ^ rhs;
        }
        Some(lhs)
    }
    fn parse_and(&mut self) -> Option<bool> {
        let mut lhs = self.parse_unary()?;
        while self.eat("&") {
            let rhs = self.parse_unary()?;
            lhs = lhs && rhs;
        }
        Some(lhs)
    }
    fn parse_unary(&mut self) -> Option<bool> {
        self.skip_ws();
        if self.peek() == Some('!') || self.peek() == Some('~') {
            self.bump();
            self.depth += 1;
            if self.depth > 128 {
                return None;
            }
            let v = self.parse_unary()?;
            self.depth -= 1;
            Some(!v)
        } else {
            self.parse_atom()
        }
    }
    fn parse_atom(&mut self) -> Option<bool> {
        self.skip_ws();
        match self.bump()? {
            '(' => {
                self.depth += 1;
                if self.depth > 128 {
                    return None;
                }
                let v = self.parse_iff()?;
                self.depth -= 1;
                self.skip_ws();
                if self.bump()? != ')' {
                    return None;
                }
                Some(v)
            }
            '0' => Some(false),
            '1' => Some(true),
            c if c.is_ascii_alphabetic() => self
                .vars
                .iter()
                .find(|&&(name, _)| name == c)
                .map(|&(_, v)| v),
            _ => None,
        }
    }
}

/// Evaluate a boolean expression under a variable
/// assignment. Unknown variables, trailing junk, and
/// over-deep nesting are refused.
pub fn eval_boolean(expr: &str, vars: &[(char, bool)]) -> Option<bool> {
    if expr.len() > MAX_BOOLEAN_BYTES || expr.trim().is_empty() {
        return None;
    }
    let mut parser = BoolParser {
        chars: expr.chars().collect(),
        pos: 0,
        vars,
        depth: 0,
    };
    let value = parser.parse_iff()?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return None;
    }
    Some(value)
}

/// Distinct variables appearing in a boolean expression,
/// sorted. `None` when there are more than
/// [`MAX_BOOLEAN_VARS`].
pub fn boolean_variables(expr: &str) -> Option<Vec<char>> {
    if expr.len() > MAX_BOOLEAN_BYTES {
        return None;
    }
    let mut vars: Vec<char> = expr.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    vars.sort_unstable();
    vars.dedup();
    if vars.len() > MAX_BOOLEAN_VARS {
        return None;
    }
    Some(vars)
}

/// Full truth table: `(variables, results)` with variables
/// sorted and rows in binary counting order (first variable
/// is the most significant bit, `false` before `true`).
pub fn boolean_truth_table(expr: &str) -> Option<(Vec<char>, Vec<bool>)> {
    let vars = boolean_variables(expr)?;
    let rows = 1usize << vars.len();
    let mut results = Vec::with_capacity(rows);
    for row in 0..rows {
        let assignment: Vec<(char, bool)> = vars
            .iter()
            .enumerate()
            .map(|(i, &name)| (name, (row >> (vars.len() - 1 - i)) & 1 == 1))
            .collect();
        results.push(eval_boolean(expr, &assignment)?);
    }
    Some((vars, results))
}

/// True when the expression holds under every assignment.
pub fn boolean_is_tautology(expr: &str) -> Option<bool> {
    let (_, results) = boolean_truth_table(expr)?;
    Some(results.iter().all(|&r| r))
}

/// True when the expression holds under no assignment.
pub fn boolean_is_contradiction(expr: &str) -> Option<bool> {
    let (_, results) = boolean_truth_table(expr)?;
    Some(results.iter().all(|&r| !r))
}

/// Number of satisfying assignments (0 = contradiction,
/// 2^n = tautology).
pub fn boolean_satisfying_count(expr: &str) -> Option<usize> {
    let (_, results) = boolean_truth_table(expr)?;
    Some(results.iter().filter(|&&r| r).count())
}

// ---------- GF(2^8) arithmetic (AES field) ----------

/// GF(2^8) addition is XOR.
pub fn gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// GF(2^8) multiplication modulo the AES polynomial
/// x^8 + x^4 + x^3 + x + 1 (0x11b).
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    result
}

/// Multiplicative inverse in GF(2^8); `None` for zero.
pub fn gf256_inv(a: u8) -> Option<u8> {
    if a == 0 {
        return None;
    }
    // a^254 by Fermat's little theorem for GF(2^8).
    Some(gf256_pow(a, 254))
}

pub fn gf256_pow(a: u8, mut exp: u32) -> u8 {
    let mut result = 1u8;
    let mut base = a;
    while exp > 0 {
        if exp & 1 == 1 {
            result = gf256_mul(result, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    result
}

/// GF(2^8) division; `None` when dividing by zero.
pub fn gf256_div(a: u8, b: u8) -> Option<u8> {
    Some(gf256_mul(a, gf256_inv(b)?))
}

/// Evaluate a polynomial over GF(2^8) (coefficients highest
/// degree first, Horner's rule). Empty coefficient list is
/// the zero polynomial.
pub fn gf256_poly_eval(coeffs: &[u8], x: u8) -> Option<u8> {
    if coeffs.len() > 4096 {
        return None;
    }
    let mut acc = 0u8;
    for &c in coeffs {
        acc = gf256_add(gf256_mul(acc, x), c);
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() < tol, "{a} vs {b}");
    }
    fn pt(x: f64, y: f64) -> Point {
        Point { x, y }
    }
    fn edge(from: usize, to: usize, weight: f64) -> Edge {
        Edge { from, to, weight }
    }

    #[test]
    fn black_scholes_known_values() {
        let call = black_scholes(OptionKind::Call, 100.0, 100.0, 0.05, 0.2, 1.0).unwrap();
        close(call.price, 10.4506, 1e-3);
        close(call.delta, 0.6368, 1e-3);
        assert!(call.gamma > 0.0 && call.vega > 0.0 && call.theta < 0.0 && call.rho > 0.0);
        let put = black_scholes(OptionKind::Put, 100.0, 100.0, 0.05, 0.2, 1.0).unwrap();
        close(put.price, 5.5735, 1e-3);
        close(put.delta, -0.3632, 1e-3);
        // Put-call parity: C - P = S - K e^{-rT}.
        close(
            call.price - put.price,
            100.0 - 100.0 * (-0.05f64).exp(),
            1e-9,
        );
        // Deep in/out of the money.
        let deep = black_scholes(OptionKind::Call, 200.0, 100.0, 0.0, 0.2, 1.0).unwrap();
        close(deep.price, 100.0, 0.01);
        let worthless = black_scholes(OptionKind::Put, 200.0, 100.0, 0.0, 0.2, 1.0).unwrap();
        assert!(worthless.price < 0.01);
    }

    #[test]
    fn black_scholes_degenerate_and_hostile() {
        // Expiry: intrinsic value.
        let q = black_scholes(OptionKind::Call, 110.0, 100.0, 0.05, 0.2, 0.0).unwrap();
        close(q.price, 10.0, 1e-12);
        close(q.delta, 1.0, 1e-12);
        let q = black_scholes(OptionKind::Put, 110.0, 100.0, 0.05, 0.0, 1.0).unwrap();
        close(q.price, 0.0, 1e-12);
        assert_eq!(option_intrinsic(OptionKind::Put, 90.0, 100.0), Some(10.0));
        for (s, k, r, v, t) in [
            (f64::NAN, 100.0, 0.05, 0.2, 1.0),
            (100.0, -1.0, 0.05, 0.2, 1.0),
            (100.0, 100.0, 0.05, -0.2, 1.0),
            (100.0, 100.0, 0.05, 0.2, -1.0),
            (0.0, 100.0, 0.05, 0.2, 1.0),
            (100.0, 100.0, f64::INFINITY, 0.2, 1.0),
        ] {
            assert!(black_scholes(OptionKind::Call, s, k, r, v, t).is_none());
        }
    }

    #[test]
    fn implied_volatility_round_trip() {
        let price = black_scholes(OptionKind::Put, 95.0, 100.0, 0.03, 0.35, 0.5)
            .unwrap()
            .price;
        let iv = implied_volatility(OptionKind::Put, price, 95.0, 100.0, 0.03, 0.5).unwrap();
        close(iv, 0.35, 1e-6);
        // Below intrinsic floor / absurd price: refused.
        assert!(implied_volatility(OptionKind::Call, 1.0, 110.0, 100.0, 0.0, 1.0).is_none());
        assert!(implied_volatility(OptionKind::Call, 500.0, 100.0, 100.0, 0.0, 1.0).is_none());
        assert!(implied_volatility(OptionKind::Call, f64::NAN, 100.0, 100.0, 0.0, 1.0).is_none());
        assert!(implied_volatility(OptionKind::Call, 10.0, 100.0, 100.0, 0.0, 0.0).is_none());
    }

    #[test]
    fn binomial_converges_and_american_premium() {
        let bs = black_scholes(OptionKind::Call, 100.0, 100.0, 0.05, 0.2, 1.0)
            .unwrap()
            .price;
        let eu =
            binomial_option(OptionKind::Call, 100.0, 100.0, 0.05, 0.2, 1.0, 500, false).unwrap();
        close(eu, bs, 0.05);
        // American put is worth at least the European put,
        // strictly more deep in the money with high rates.
        let eu_put =
            binomial_option(OptionKind::Put, 80.0, 100.0, 0.1, 0.2, 1.0, 200, false).unwrap();
        let am_put =
            binomial_option(OptionKind::Put, 80.0, 100.0, 0.1, 0.2, 1.0, 200, true).unwrap();
        assert!(am_put > eu_put + 0.1, "{am_put} vs {eu_put}");
        assert!(am_put >= 20.0);
        // American call on a non-dividend stock = European.
        let am_call =
            binomial_option(OptionKind::Call, 100.0, 100.0, 0.05, 0.2, 1.0, 200, true).unwrap();
        let eu_call =
            binomial_option(OptionKind::Call, 100.0, 100.0, 0.05, 0.2, 1.0, 200, false).unwrap();
        close(am_call, eu_call, 1e-9);
        assert!(
            binomial_option(OptionKind::Call, 100.0, 100.0, 0.05, 0.2, 1.0, 0, false).is_none()
        );
        assert!(binomial_option(
            OptionKind::Call,
            100.0,
            100.0,
            0.05,
            0.2,
            1.0,
            MAX_BINOMIAL_STEPS + 1,
            false
        )
        .is_none());
    }

    fn sample_graph() -> Vec<Edge> {
        vec![
            edge(0, 1, 7.0),
            edge(0, 2, 9.0),
            edge(0, 5, 14.0),
            edge(1, 2, 10.0),
            edge(1, 3, 15.0),
            edge(2, 3, 11.0),
            edge(2, 5, 2.0),
            edge(3, 4, 6.0),
            edge(4, 5, 9.0),
        ]
    }

    #[test]
    fn dijkstra_distances_and_path() {
        let edges = sample_graph();
        let dist = dijkstra(6, &edges, 0).unwrap();
        assert_eq!(
            dist,
            vec![
                Some(0.0),
                Some(7.0),
                Some(9.0),
                Some(20.0),
                Some(26.0),
                Some(11.0)
            ]
        );
        // Directed edges: best route to 4 is 0-2-3-4 = 26
        // (the classic undirected example would give 20 via
        // 5-4, but 4->5 is the directed edge here).
        let path = dijkstra_path(6, &edges, 0, 4).unwrap();
        assert_eq!(path.first(), Some(&0));
        assert_eq!(path.last(), Some(&4));
        let mut total = 0.0;
        for w in path.windows(2) {
            total += edges
                .iter()
                .find(|e| e.from == w[0] && e.to == w[1])
                .unwrap()
                .weight;
        }
        close(total, dist[4].unwrap(), 1e-12);
        // Unreachable node and hostile inputs.
        let dist = dijkstra(7, &edges, 0).unwrap();
        assert_eq!(dist[6], None);
        assert!(dijkstra_path(7, &edges, 0, 6).is_none());
        assert!(dijkstra(6, &[edge(0, 1, -1.0)], 0).is_none());
        assert!(dijkstra(6, &[edge(0, 6, 1.0)], 0).is_none());
        assert!(dijkstra(0, &[], 0).is_none());
        assert!(dijkstra(6, &[edge(0, 1, f64::NAN)], 0).is_none());
    }

    #[test]
    fn bellman_ford_negative_weights_and_cycles() {
        let edges = vec![
            edge(0, 1, 6.0),
            edge(0, 2, 7.0),
            edge(1, 2, 8.0),
            edge(1, 3, 5.0),
            edge(1, 4, -4.0),
            edge(2, 3, -3.0),
            edge(2, 4, 9.0),
            edge(3, 1, -2.0),
            edge(4, 3, 7.0),
            edge(4, 0, 2.0),
        ];
        let dist = bellman_ford(5, &edges, 0).unwrap();
        assert_eq!(
            dist,
            vec![Some(0.0), Some(2.0), Some(7.0), Some(4.0), Some(-2.0)]
        );
        // Negative cycle reachable from source: refused.
        let cyclic = vec![edge(0, 1, 1.0), edge(1, 2, -2.0), edge(2, 1, 1.0)];
        assert!(bellman_ford(3, &cyclic, 0).is_none());
        // Negative cycle NOT reachable: fine, nodes unreachable.
        let far = vec![edge(0, 1, 1.0), edge(2, 3, -2.0), edge(3, 2, 1.0)];
        let dist = bellman_ford(4, &far, 0).unwrap();
        assert_eq!(dist, vec![Some(0.0), Some(1.0), None, None]);
    }

    #[test]
    fn mst_kruskal_and_prim_agree() {
        let edges = vec![
            edge(0, 1, 4.0),
            edge(0, 7, 8.0),
            edge(1, 2, 8.0),
            edge(1, 7, 11.0),
            edge(2, 3, 7.0),
            edge(2, 8, 2.0),
            edge(2, 5, 4.0),
            edge(3, 4, 9.0),
            edge(3, 5, 14.0),
            edge(4, 5, 10.0),
            edge(5, 6, 2.0),
            edge(6, 7, 1.0),
            edge(6, 8, 6.0),
            edge(7, 8, 7.0),
        ];
        let (total, chosen) = kruskal_mst(9, &edges).unwrap();
        close(total, 37.0, 1e-12);
        assert_eq!(chosen.len(), 8);
        close(prim_mst_weight(9, &edges).unwrap(), 37.0, 1e-12);
        // Disconnected: no spanning tree.
        assert!(kruskal_mst(3, &[edge(0, 1, 1.0)]).is_none());
        assert!(prim_mst_weight(3, &[edge(0, 1, 1.0)]).is_none());
        assert_eq!(kruskal_mst(1, &[]), Some((0.0, Vec::new())));
        assert_eq!(prim_mst_weight(1, &[]), Some(0.0));
    }

    #[test]
    fn topological_sort_and_cycle() {
        let pairs = [(5, 2), (5, 0), (4, 0), (4, 1), (2, 3), (3, 1)];
        let order = topological_sort(6, &pairs).unwrap();
        let pos = |n: usize| order.iter().position(|&x| x == n).unwrap();
        for &(a, b) in &pairs {
            assert!(pos(a) < pos(b), "{a} before {b} in {order:?}");
        }
        assert!(topological_sort(3, &[(0, 1), (1, 2), (2, 0)]).is_none());
        assert!(topological_sort(3, &[(0, 3)]).is_none());
        assert_eq!(topological_sort(1, &[]), Some(vec![0]));
    }

    #[test]
    fn traversals_components_floyd() {
        let edges = vec![
            edge(0, 1, 1.0),
            edge(0, 2, 5.0),
            edge(1, 2, 1.0),
            edge(2, 3, 1.0),
            edge(4, 5, 1.0),
        ];
        assert_eq!(bfs_order(6, &edges, 0).unwrap(), vec![0, 1, 2, 3]);
        assert_eq!(dfs_order(6, &edges, 0).unwrap(), vec![0, 1, 2, 3]);
        assert_eq!(
            connected_components(6, &edges).unwrap(),
            vec![vec![0, 1, 2, 3], vec![4, 5]]
        );
        let dist = floyd_warshall(4, &edges[..4]).unwrap();
        assert_eq!(dist[0][3], Some(3.0));
        assert_eq!(dist[3][0], None);
        assert_eq!(dist[2][2], Some(0.0));
        assert!(floyd_warshall(MAX_FLOYD_NODES + 1, &[]).is_none());
        let neg_cycle = vec![edge(0, 1, 1.0), edge(1, 0, -3.0)];
        assert!(floyd_warshall(2, &neg_cycle).is_none());
    }

    #[test]
    fn convex_hull_cases() {
        let pts = vec![
            pt(0.0, 0.0),
            pt(4.0, 0.0),
            pt(4.0, 4.0),
            pt(0.0, 4.0),
            pt(2.0, 2.0),
            pt(2.0, 0.0), // collinear on edge: dropped
            pt(4.0, 4.0), // duplicate
        ];
        let hull = convex_hull(&pts).unwrap();
        assert_eq!(hull.len(), 4);
        close(polygon_area_abs(&hull).unwrap(), 16.0, 1e-12);
        // All collinear / tiny inputs.
        assert_eq!(
            convex_hull(&[pt(0.0, 0.0), pt(1.0, 1.0), pt(2.0, 2.0)]).unwrap(),
            vec![pt(0.0, 0.0), pt(2.0, 2.0)]
        );
        assert_eq!(convex_hull(&[pt(1.0, 1.0)]).unwrap(), vec![pt(1.0, 1.0)]);
        assert!(convex_hull(&[pt(f64::NAN, 0.0)]).is_none());
    }

    #[test]
    fn point_in_polygon_and_segments() {
        let square = vec![pt(0.0, 0.0), pt(4.0, 0.0), pt(4.0, 4.0), pt(0.0, 4.0)];
        assert_eq!(
            point_in_polygon(pt(2.0, 2.0), &square),
            Some(PointLocation::Inside)
        );
        assert_eq!(
            point_in_polygon(pt(5.0, 2.0), &square),
            Some(PointLocation::Outside)
        );
        assert_eq!(
            point_in_polygon(pt(0.0, 2.0), &square),
            Some(PointLocation::OnBoundary)
        );
        assert_eq!(
            point_in_polygon(pt(4.0, 4.0), &square),
            Some(PointLocation::OnBoundary)
        );
        // Concave polygon notch.
        let notch = vec![
            pt(0.0, 0.0),
            pt(4.0, 0.0),
            pt(4.0, 4.0),
            pt(2.0, 2.0),
            pt(0.0, 4.0),
        ];
        assert_eq!(
            point_in_polygon(pt(2.0, 3.5), &notch),
            Some(PointLocation::Outside)
        );
        let cross =
            segment_intersection(pt(0.0, 0.0), pt(2.0, 2.0), pt(0.0, 2.0), pt(2.0, 0.0)).unwrap();
        close(cross.x, 1.0, 1e-12);
        close(cross.y, 1.0, 1e-12);
        assert!(
            segment_intersection(pt(0.0, 0.0), pt(1.0, 0.0), pt(0.0, 1.0), pt(1.0, 1.0)).is_none()
        );
        assert!(
            segment_intersection(pt(0.0, 0.0), pt(2.0, 0.0), pt(1.0, 0.0), pt(3.0, 0.0)).is_none()
        );
        close(
            point_segment_distance(pt(1.0, 1.0), pt(0.0, 0.0), pt(2.0, 0.0)).unwrap(),
            1.0,
            1e-12,
        );
        close(
            point_segment_distance(pt(3.0, 0.0), pt(0.0, 0.0), pt(2.0, 0.0)).unwrap(),
            1.0,
            1e-12,
        );
        close(
            polyline_length(&[pt(0.0, 0.0), pt(3.0, 4.0), pt(3.0, 4.0)]).unwrap(),
            5.0,
            1e-12,
        );
    }

    #[test]
    fn closest_pair_and_bezier() {
        let pts = vec![pt(0.0, 0.0), pt(10.0, 0.0), pt(3.0, 4.0), pt(3.0, 5.0)];
        let (d, i, j) = closest_pair(&pts).unwrap();
        close(d, 1.0, 1e-12);
        assert_eq!((i, j), (2, 3));
        assert!(closest_pair(&[pt(0.0, 0.0)]).is_none());

        // Straight-line Bézier: length is the segment length.
        let line =
            CubicBezier::new(pt(0.0, 0.0), pt(1.0, 0.0), pt(2.0, 0.0), pt(3.0, 0.0)).unwrap();
        close(line.arc_length(100).unwrap(), 3.0, 1e-9);
        close(line.eval(0.5).unwrap().x, 1.5, 1e-12);
        // Arch: endpoints and midpoint height.
        let arch =
            CubicBezier::new(pt(0.0, 0.0), pt(0.0, 1.0), pt(1.0, 1.0), pt(1.0, 0.0)).unwrap();
        close(arch.eval(0.0).unwrap().x, 0.0, 1e-12);
        close(arch.eval(1.0).unwrap().x, 1.0, 1e-12);
        close(arch.eval(0.5).unwrap().y, 0.75, 1e-12);
        let (left, right) = arch.split(0.5).unwrap();
        close(left.p3.y, 0.75, 1e-12);
        close(right.p0.y, 0.75, 1e-12);
        close(
            left.arc_length(200).unwrap() + right.arc_length(200).unwrap(),
            arch.arc_length(200).unwrap(),
            1e-6,
        );
        assert!(arch.eval(1.5).is_none());
        assert!(arch.arc_length(3).is_none());
    }

    #[test]
    fn huffman_round_trips() {
        for data in [
            &b""[..],
            b"a",
            b"aaaaaaa",
            b"hello world, hello huffman coding!",
            b"the quick brown fox jumps over the lazy dog",
        ] {
            let enc = huffman_encode(data).unwrap();
            let dec = huffman_decode(&enc).unwrap();
            assert_eq!(dec, data);
        }
        // Skewed data compresses below 8 bits/byte.
        let mut data = vec![b'a'; 900];
        data.extend(vec![b'b'; 90]);
        data.extend(vec![b'c'; 10]);
        let enc = huffman_encode(&data).unwrap();
        assert!(enc.bit_len < data.len() * 2, "bit_len {}", enc.bit_len);
        assert_eq!(huffman_decode(&enc).unwrap(), data);
        // All 256 byte values.
        let data: Vec<u8> = (0..=255u8).collect();
        let enc = huffman_encode(&data).unwrap();
        assert_eq!(huffman_decode(&enc).unwrap(), data);
        // Corrupt codebooks refused: duplicate symbol,
        // prefix conflict, nonzero padding.
        let bad = HuffmanEncoded {
            codes: vec![(b'a', 0, 1), (b'a', 1, 1)],
            bytes: vec![0],
            bit_len: 1,
        };
        assert!(huffman_decode(&bad).is_none());
        let bad = HuffmanEncoded {
            codes: vec![(b'a', 0, 1), (b'b', 0, 2)],
            bytes: vec![0],
            bit_len: 1,
        };
        assert!(huffman_decode(&bad).is_none());
        let enc = huffman_encode(b"ab").unwrap();
        let mut bad = enc.clone();
        if bad.bit_len % 8 != 0 {
            let last = bad.bytes.len() - 1;
            bad.bytes[last] |= 1;
            assert!(huffman_decode(&bad).is_none());
        }
        // Truncated stream ends mid-code.
        let mut bad = huffman_encode(b"hello world").unwrap();
        bad.bit_len -= 1;
        bad.bytes.truncate(bad.bit_len.div_ceil(8));
        // Clear any now-padding bits so only truncation is wrong.
        let pad = bad.bytes.len() * 8 - bad.bit_len;
        if pad > 0 {
            let last = bad.bytes.len() - 1;
            bad.bytes[last] &= !(((1u16 << pad) - 1) as u8);
        }
        assert!(huffman_decode(&bad).is_none());
    }

    #[test]
    fn rle_and_leb128_and_zigzag() {
        let data = b"aaabbbbbbccdaa";
        let enc = rle_encode(data).unwrap();
        assert_eq!(rle_decode(&enc).unwrap(), data);
        assert_eq!(rle_encode(&[]).unwrap(), Vec::new());
        assert_eq!(rle_decode(&[]).unwrap(), Vec::<u8>::new());
        assert!(rle_decode(&[(0, b'a')]).is_none());
        // Long run splits at 255.
        let enc = rle_encode(&vec![7u8; 600]).unwrap();
        assert_eq!(enc, vec![(255, 7), (255, 7), (90, 7)]);

        for v in [0u64, 1, 63, 64, 127, 128, 300, 16_384, u64::MAX] {
            let enc = leb128_encode_u64(v);
            assert_eq!(leb128_decode_u64(&enc), Some((v, enc.len())));
        }
        assert_eq!(leb128_encode_u64(300), vec![0xac, 0x02]);
        assert!(leb128_decode_u64(&[0x80, 0x00]).is_none()); // non-canonical
        assert!(leb128_decode_u64(&[0x80]).is_none()); // truncated
        assert!(leb128_decode_u64(&[0xff; 10]).is_none()); // overflow
        assert_eq!(leb128_decode_u64(&[0x01, 0xff]), Some((1, 1)));

        for v in [0i64, -1, 1, -2, 63, -64, i64::MAX, i64::MIN] {
            assert_eq!(zigzag_decode(zigzag_encode(v)), v);
        }
        assert_eq!(zigzag_encode(-1), 1);
        assert_eq!(zigzag_encode(1), 2);
    }

    #[test]
    fn base64_strict() {
        assert_eq!(base64_encode(b"Man").unwrap(), "TWFu");
        assert_eq!(base64_encode(b"Ma").unwrap(), "TWE=");
        assert_eq!(base64_encode(b"M").unwrap(), "TQ==");
        assert_eq!(base64_encode(b"").unwrap(), "");
        assert_eq!(base64_decode("TWFu").unwrap(), b"Man");
        assert_eq!(base64_decode("TWE=").unwrap(), b"Ma");
        assert_eq!(base64_decode("TQ==").unwrap(), b"M");
        let data: Vec<u8> = (0..=255u8).collect();
        assert_eq!(base64_decode(&base64_encode(&data).unwrap()).unwrap(), data);
        for bad in [
            "TWF", "TW=u", "T===", "TQ=", "TQ==\n", "TW F", "TR==", "TWF=",
        ] {
            assert!(base64_decode(bad).is_none(), "{bad:?} should refuse");
        }
    }

    #[test]
    fn hashes_known_values() {
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a_32(b"a"), 0xe40c_292c);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        assert_eq!(adler32(b""), 1);
        assert_eq!(fletcher16(b""), 0);
        assert_eq!(fletcher16(&[1]), 0x0101);
        assert_ne!(fnv1a_64(b"abc"), fnv1a_64(b"abd"));
    }

    #[test]
    fn primality_u64_exact() {
        for p in [
            2u64,
            3,
            5,
            97,
            65_537,
            2_147_483_647,
            18_446_744_073_709_551_557,
        ] {
            assert!(is_prime_u64(p), "{p} prime");
        }
        // Carmichael numbers and strong pseudoprimes fool
        // weak tests; deterministic bases must catch them.
        for c in [0u64, 1, 4, 561, 1105, 41_041, 3_215_031_751, u64::MAX] {
            assert!(!is_prime_u64(c), "{c} composite");
        }
        assert_eq!(next_prime(100), Some(101));
        assert_eq!(next_prime(2), Some(3));
        assert_eq!(next_prime(0), Some(2));
        assert_eq!(prev_prime(100), Some(97));
        assert_eq!(prev_prime(3), Some(2));
        assert_eq!(prev_prime(2), None);
        assert_eq!(next_prime(u64::MAX), None);
    }

    #[test]
    fn prime_scans() {
        assert_eq!(max_prime_gap(2, 100), Some((8, 89)));
        assert_eq!(twin_prime_count(2, 100), Some(8));
        assert_eq!(goldbach_partitions(100), Some(6));
        assert_eq!(goldbach_partitions(10), Some(2));
        assert_eq!(goldbach_partitions(4), Some(1));
        assert!(goldbach_partitions(9).is_none());
        assert!(max_prime_gap(90, 96).is_none());
        assert!(twin_prime_count(0, MAX_PRIME_SCAN + 1).is_none());
        assert!(max_prime_gap(50, 10).is_none());
    }

    #[test]
    fn digit_curiosities() {
        assert!(is_happy(19));
        assert!(is_happy(1));
        assert!(!is_happy(4));
        assert!(!is_happy(0));
        for n in [0u64, 1, 9, 153, 370, 371, 407, 9474] {
            assert!(is_armstrong(n), "{n}");
        }
        for n in [10u64, 154, 1000, u64::MAX] {
            assert!(!is_armstrong(n), "{n}");
        }
        assert_eq!(kaprekar_step(3524, 4), Some(3087));
        assert_eq!(kaprekar_iterations(3524, 4), Some((3, 6174)));
        assert_eq!(kaprekar_iterations(100, 3), Some((6, 495)));
        assert_eq!(kaprekar_iterations(1111, 4), Some((1, 0)));
        assert!(kaprekar_step(12345, 4).is_none());
        assert!(kaprekar_step(12, 1).is_none());
    }

    #[test]
    fn rng_deterministic_and_bounded() {
        let mut a = Xoshiro256::new(42);
        let mut b = Xoshiro256::new(42);
        for _ in 0..1000 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let mut c = Xoshiro256::new(43);
        let mut a = Xoshiro256::new(42);
        assert_ne!(a.next_u64(), c.next_u64());
        let mut rng = Xoshiro256::new(7);
        for _ in 0..10_000 {
            let v = rng.next_f64();
            assert!((0.0..1.0).contains(&v));
            assert!(rng.next_below(6).unwrap() < 6);
        }
        assert_eq!(rng.next_below(0), None);
        assert_eq!(rng.next_below(1), Some(0));
        // Normal samples: mean/variance near 0/1.
        let mut rng = Xoshiro256::new(99);
        let n = 50_000;
        let samples: Vec<f64> = (0..n).map(|_| rng.next_normal()).collect();
        let mean = samples.iter().sum::<f64>() / n as f64;
        let var = samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
        assert!(mean.abs() < 0.02, "mean {mean}");
        assert!((var - 1.0).abs() < 0.04, "var {var}");
        // Shuffle is a permutation; sampling is distinct.
        let mut items: Vec<i32> = (0..52).collect();
        Xoshiro256::new(1).shuffle(&mut items);
        let mut sorted = items.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..52).collect::<Vec<_>>());
        let draw = sample_without_replacement(5, 49, 6).unwrap();
        assert_eq!(draw.len(), 6);
        let mut dedup = draw.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(dedup.len(), 6);
        assert!(sample_without_replacement(5, 10, 11).is_none());
    }

    #[test]
    fn monte_carlo_estimates() {
        let (pi, se) = monte_carlo_pi(12345, 200_000).unwrap();
        assert!((pi - std::f64::consts::PI).abs() < 5.0 * se, "{pi} se {se}");
        assert!(se > 0.0 && se < 0.01);
        // Same seed, same answer.
        assert_eq!(monte_carlo_pi(12345, 200_000).unwrap(), (pi, se));
        let (est, se) = monte_carlo_integral(777, 200_000, 0.0, 1.0, |x| x * x).unwrap();
        assert!((est - 1.0 / 3.0).abs() < 5.0 * se, "{est} se {se}");
        assert!(monte_carlo_pi(1, 0).is_none());
        assert!(monte_carlo_pi(1, MAX_MC_SAMPLES + 1).is_none());
        assert!(monte_carlo_integral(1, 100, 1.0, 1.0, |x| x).is_none());
        assert!(monte_carlo_integral(1, 100, 0.0, 1.0, |_| f64::NAN).is_none());
    }

    #[test]
    fn boolean_logic() {
        assert_eq!(
            eval_boolean("a & !b", &[('a', true), ('b', false)]),
            Some(true)
        );
        assert_eq!(
            eval_boolean("a -> b", &[('a', true), ('b', false)]),
            Some(false)
        );
        assert_eq!(
            eval_boolean("a -> b -> c", &[('a', true), ('b', true), ('c', false)]),
            Some(false)
        );
        assert_eq!(
            eval_boolean("!(a | b)", &[('a', false), ('b', false)]),
            Some(true)
        );
        assert_eq!(eval_boolean("1 & 0", &[]), Some(false));
        assert_eq!(boolean_is_tautology("a | !a"), Some(true));
        assert_eq!(boolean_is_tautology("a -> b"), Some(false));
        assert_eq!(boolean_is_contradiction("a & !a"), Some(true));
        assert_eq!(boolean_satisfying_count("a -> b"), Some(3));
        assert_eq!(boolean_satisfying_count("a ^ b"), Some(2));
        // De Morgan equivalence via iff tautology.
        assert_eq!(boolean_is_tautology("!(a & b) <-> (!a | !b)"), Some(true));
        let (vars, results) = boolean_truth_table("a & b").unwrap();
        assert_eq!(vars, vec!['a', 'b']);
        assert_eq!(results, vec![false, false, false, true]);
        // Hostile: unknown var, junk, deep nesting, too many vars.
        assert_eq!(eval_boolean("a & z", &[('a', true)]), None);
        assert_eq!(eval_boolean("a &", &[('a', true)]), None);
        assert_eq!(eval_boolean("a b", &[('a', true), ('b', true)]), None);
        assert_eq!(eval_boolean(&"!".repeat(500), &[]), None);
        assert_eq!(boolean_truth_table("a&b&c&d&e&f&g&h&i&j&k"), None);
        assert_eq!(eval_boolean("", &[]), None);
    }

    #[test]
    fn gf256_field() {
        assert_eq!(gf256_add(0x53, 0xca), 0x99);
        // AES worked example: 0x57 * 0x83 = 0xc1.
        assert_eq!(gf256_mul(0x57, 0x83), 0xc1);
        assert_eq!(gf256_mul(0x57, 0x13), 0xfe);
        assert_eq!(gf256_inv(0x53), Some(0xca));
        assert_eq!(gf256_inv(0), None);
        assert_eq!(gf256_div(0xc1, 0x83), Some(0x57));
        assert_eq!(gf256_div(1, 0), None);
        for a in 1..=255u8 {
            assert_eq!(gf256_mul(a, gf256_inv(a).unwrap()), 1);
            assert_eq!(gf256_pow(a, 255), 1);
        }
        // (x^2 + 1) at x=2: 4 ^ 1 = 5 in GF(2^8).
        assert_eq!(gf256_poly_eval(&[1, 0, 1], 2), Some(5));
        assert_eq!(gf256_poly_eval(&[], 7), Some(0));
    }
}
