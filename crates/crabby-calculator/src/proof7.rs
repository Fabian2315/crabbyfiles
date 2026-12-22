//! Proof/depth round 7: hostile and false-ready inputs the
//! earlier rounds left behind — BigInt intermediates refused by
//! the result limb cap, exotic-option formulas overflowing on
//! representable extremes, epidemic/inventory results dressing
//! non-finite or forged values as answers, self-loops silently
//! dropped by exact graph solvers, duplicate-element work
//! bypassing set-cover budgets, persistence entropy refusing at
//! large scale, non-canonical DIMACS tokens, and forged
//! section properties. Every fix is reproduced by a failing
//! test here first.

#![cfg(test)]

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got}, want {want} (tol {tol})"
    );
}

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got}, want {want} (rel tol {rel})"
    );
}

// ---------------------------------------------------------------------
// leap12: BigInt intermediates vs the result limb cap
// ---------------------------------------------------------------------

#[test]
fn proof7_bigint_modpow_large_modulus_tiny_exponent() {
    use crate::leap12::BigInt;
    // Modulus 2^8192 + 1 (257 limbs). The reduced base m-1
    // squares to a 513-limb intermediate, so the capped `mul`
    // refused even though (-1)^2 mod m = 1 and the stated work
    // budget is nowhere near exhausted.
    let modulus = BigInt::parse_hex(&format!("1{}1", "0".repeat(2047))).unwrap();
    let result = BigInt::from_i64(-1).modpow(&BigInt::from_i64(2), &modulus);
    assert_eq!(result, Some(BigInt::one()));
    // A large-modulus squaring with a nontrivial residue:
    // (m-2)^2 mod m = 4.
    let result = BigInt::from_i64(-2).modpow(&BigInt::from_i64(2), &modulus);
    assert_eq!(result, Some(BigInt::from_i64(4)));
}

#[test]
fn proof7_bigint_isqrt_largest_representable() {
    use crate::leap12::BigInt;
    // n = 2^16384 - 1 (512 limbs); floor root is 2^8192 - 1.
    // The defensive adjustment squared root+1 = 2^8192 (257
    // limbs) through the capped `mul` and refused.
    let n = BigInt::parse_hex(&"f".repeat(4096)).unwrap();
    assert_eq!(n.isqrt(), BigInt::parse_hex(&"f".repeat(2048)));
    assert_eq!(n.is_square(), Some(false));
}

// ---------------------------------------------------------------------
// leap22: exotic options at representable extremes
// ---------------------------------------------------------------------

#[test]
fn proof7_black76_ratio_and_vol_extremes() {
    use crate::leap22::{black76, ExoticKind};
    // forward/strike overflows to inf (and underflows to 0 the
    // other way), so d1 was inf/NaN and the quote refused,
    // though both prices are representable.
    let call = black76(ExoticKind::Call, 1e308, 5e-324, 0.2, 1.0, 1.0).unwrap();
    rel_close(call.price, 1e308, 1e-12, "deep ITM call");
    close(call.delta, 1.0, 1e-12, "deep ITM delta");
    let put = black76(ExoticKind::Put, 5e-324, 1e308, 0.2, 1.0, 1.0).unwrap();
    rel_close(put.price, 1e308, 1e-12, "deep ITM put");
    close(put.delta, -1.0, 1e-12, "deep ITM put delta");
    // Huge volatility: vol^2 overflowed. As vol -> inf the call
    // tends to discount*forward and the put to discount*strike.
    let call = black76(ExoticKind::Call, 100.0, 90.0, 1e200, 1.0, 0.9).unwrap();
    rel_close(call.price, 90.0, 1e-9, "huge-vol call limit");
    let put = black76(ExoticKind::Put, 100.0, 90.0, 1e200, 1.0, 0.9).unwrap();
    rel_close(put.price, 81.0, 1e-9, "huge-vol put limit");
    // Ordinary quote still sane (put-call parity).
    let c = black76(ExoticKind::Call, 100.0, 100.0, 0.2, 1.0, 1.0).unwrap();
    let p = black76(ExoticKind::Put, 100.0, 100.0, 0.2, 1.0, 1.0).unwrap();
    close(c.price - p.price, 0.0, 1e-9, "ATM parity");
}

#[test]
fn proof7_barrier_hit_probability_tiny_vol_drift() {
    use crate::leap22::{barrier_hit_probability_down, barrier_hit_probability_up};
    // Deterministic drift straight through the barrier with a
    // whisper of vol: exp(2*nu*b/vol^2) overflowed to inf and
    // inf * Phi(very negative) = NaN, refusing a probability
    // that is 1 to machine precision.
    let down = barrier_hit_probability_down(100.0, 50.0, -1.0, 0.0, 1e-8, 1.0).unwrap();
    close(down, 1.0, 1e-12, "down barrier certain hit");
    let up = barrier_hit_probability_up(100.0, 200.0, 1.0, 0.0, 1e-8, 1.0).unwrap();
    close(up, 1.0, 1e-12, "up barrier certain hit");
    // Drift away: probability 0, not NaN.
    let away = barrier_hit_probability_down(100.0, 50.0, 1.0, 0.0, 1e-8, 1.0).unwrap();
    close(away, 0.0, 1e-12, "down barrier drift away");
    // Ordinary case unchanged in character.
    let mid = barrier_hit_probability_down(100.0, 90.0, 0.05, 0.0, 0.2, 1.0).unwrap();
    assert!(mid > 0.0 && mid < 1.0, "mid probability {mid}");
}

#[test]
fn proof7_geometric_asian_huge_vol() {
    use crate::leap22::{geometric_asian_option, ExoticKind};
    // vol^2 overflowed mean/var log. With many fixings the
    // geometric average collapses to 0 as vol -> inf: call -> 0,
    // put -> discounted strike.
    let call =
        geometric_asian_option(ExoticKind::Call, 100.0, 90.0, 0.05, 0.0, 1e200, 1.0, 12).unwrap();
    close(call.price, 0.0, 1e-9, "huge-vol asian call");
    let put =
        geometric_asian_option(ExoticKind::Put, 100.0, 90.0, 0.05, 0.0, 1e200, 1.0, 12).unwrap();
    rel_close(
        put.price,
        90.0 * (-0.05f64).exp(),
        1e-9,
        "huge-vol asian put",
    );
    // One fixing is the vanilla limit: call -> spot (no div).
    let one =
        geometric_asian_option(ExoticKind::Call, 100.0, 90.0, 0.05, 0.0, 1e200, 1.0, 1).unwrap();
    rel_close(one.price, 100.0, 1e-9, "single-fixing huge-vol call");
}

// ---------------------------------------------------------------------
// leap22: inventory / epidemic false-ready results
// ---------------------------------------------------------------------

#[test]
fn proof7_wagner_whitin_orders_must_be_finite() {
    use crate::leap22::wagner_whitin;
    // A setup cost makes one combined order optimal; its
    // quantity sums to inf while the DP cost stays finite:
    // a false-ready plan with an infinite order.
    assert!(wagner_whitin(&[1e308, 1e308], 1.0, 0.0).is_none());
    // Ordinary plan still works.
    let (cost, orders) = wagner_whitin(&[10.0, 10.0], 100.0, 1.0).unwrap();
    assert!(cost.is_finite() && orders.iter().all(|o| o.is_finite()));
}

#[test]
fn proof7_eoq_all_fields_finite_and_scaled() {
    use crate::leap22::eoq;
    // Reorder point overflowed to inf while the checked cost
    // stayed finite: Some(result) carrying an infinite field.
    assert!(eoq(1e200, 1.0, 1.0, 1e200).is_none());
    // 2*demand*order underflowed to 0 although
    // q = sqrt(2*1e-308*1e-308) ~ 1.4e-308 is representable.
    let tiny = eoq(1e-308, 1e-308, 1.0, 0.0).unwrap();
    assert!(tiny.order_quantity > 0.0, "tiny q {}", tiny.order_quantity);
    rel_close(
        tiny.order_quantity,
        (2.0f64).sqrt() * 1e-308,
        1e-9,
        "tiny eoq q",
    );
    // Ordinary EOQ unchanged.
    let r = eoq(1000.0, 50.0, 2.0, 0.1).unwrap();
    rel_close(r.order_quantity, (50000.0f64).sqrt(), 1e-12, "eoq q");
}

#[test]
fn proof7_reorder_point_sd_scaling() {
    use crate::leap22::reorder_point;
    // sd_demand^2 overflowed although the combined sd (1e200)
    // and the reorder point are representable.
    let r = reorder_point(0.0, 1e200, 1.0, 0.0, 0.95).unwrap();
    rel_close(r, 1.6448536269514722e200, 1e-7, "reorder huge sd");
}

#[test]
fn proof7_epidemic_peak_forged_trajectory() {
    use crate::leap22::{epidemic_peak, CompartmentPoint};
    let point = |t: f64, infectious: f64| CompartmentPoint {
        t,
        susceptible: 0.0,
        exposed: 0.0,
        infectious,
        recovered: 0.0,
    };
    // Negative infectious counts / negative times are not a
    // trajectory; the peak dressed them up as an answer.
    assert!(epidemic_peak(&[point(0.0, -5.0), point(1.0, -1.0)]).is_none());
    assert!(epidemic_peak(&[point(-1.0, 5.0)]).is_none());
    assert!(epidemic_peak(&[point(0.0, f64::NAN)]).is_none());
    let (t, i) = epidemic_peak(&[point(0.0, 1.0), point(2.0, 7.0)]).unwrap();
    close(t, 2.0, 0.0, "peak t");
    close(i, 7.0, 0.0, "peak i");
}

#[test]
fn proof7_seir_rk4_blowup_is_not_clamped_into_a_trajectory() {
    use crate::leap22::simulate_seir;
    // sigma*dt = 100: RK4 amplification is astronomically
    // unstable, exposed explodes past the population and
    // infectious goes hugely negative. The old code clamped
    // negatives to 0 and returned the wreckage as a trajectory.
    assert!(simulate_seir(0.0, 100.0, 0.0, 0.0, 100.0, 0.0, 0.0, 1.0, 4).is_none());
    // A sane SEIR run still conserves population.
    let traj = simulate_seir(0.3, 0.2, 0.1, 990.0, 5.0, 5.0, 0.0, 0.05, 200).unwrap();
    for p in &traj {
        let total = p.susceptible + p.exposed + p.infectious + p.recovered;
        close(total, 1000.0, 1e-6, "seir conservation");
        assert!(p.susceptible >= 0.0 && p.exposed >= 0.0 && p.infectious >= 0.0);
    }
}

#[test]
fn proof7_spectral_centroid_scale() {
    use crate::leap22::spectral_centroid;
    // psd sum and weighted sum both overflowed to inf/inf.
    let c = spectral_centroid(&[100.0, 300.0], &[1e308, 1e308]).unwrap();
    close(c, 200.0, 1e-9, "centroid huge psd");
    let c = spectral_centroid(&[100.0, 300.0], &[5e-324, 5e-324]).unwrap();
    close(c, 200.0, 1e-9, "centroid subnormal psd");
}

// ---------------------------------------------------------------------
// leap19: exact graph solvers and self-loops / duplicate work
// ---------------------------------------------------------------------

#[test]
fn proof7_self_loops_are_not_silently_dropped() {
    use crate::leap19::{chromatic_number, maximum_clique, minimum_vertex_cover};
    // A self-loop makes a graph uncolourable; dropping it
    // reported chi = 1.
    assert!(chromatic_number(1, &[(0, 0)]).is_none());
    assert!(chromatic_number(3, &[(0, 1), (2, 2)]).is_none());
    // A self-loop forces its vertex into every vertex cover;
    // dropping it reported the empty cover.
    assert_eq!(minimum_vertex_cover(1, &[(0, 0)]), Some(vec![0]));
    let cover = minimum_vertex_cover(3, &[(0, 1), (2, 2)]).unwrap();
    assert!(
        cover == vec![0, 2] || cover == vec![1, 2],
        "cover {cover:?}"
    );
    // Clique semantics are unaffected by self-loops.
    assert_eq!(maximum_clique(2, &[(0, 0), (0, 1)]), Some(vec![0, 1]));
    // Ordinary colouring/cover still work.
    assert_eq!(chromatic_number(2, &[(0, 1)]).unwrap().0, 2);
    assert_eq!(minimum_vertex_cover(2, &[(0, 1)]).unwrap().len(), 1);
}

#[test]
fn proof7_set_cover_duplicate_elements_are_charged() {
    use crate::leap19::minimum_set_cover;
    // One set listing the same element millions of times: the
    // work charge only counted universe*sets, so duplicate
    // scanning was unbounded relative to the budget.
    let sets = vec![vec![0usize; 4_000_001]];
    assert!(minimum_set_cover(1, &sets).is_none());
    // Ordinary cover still works, duplicates within reason too.
    assert_eq!(
        minimum_set_cover(3, &[vec![0, 0, 1], vec![1, 2]]),
        Some(vec![0, 1])
    );
}

// ---------------------------------------------------------------------
// leap17: persistence entropy scale, DIMACS canonical form
// ---------------------------------------------------------------------

#[test]
fn proof7_persistence_entropy_scale() {
    use crate::leap17::{persistence_entropy, PersistenceBar};
    let bar = |birth: f64, death: f64| PersistenceBar {
        dimension: 0,
        birth,
        death: Some(death),
    };
    // At the persistence scale cap the shares must still
    // resolve to an entropy of exactly ln 2.
    let e = persistence_entropy(&[bar(0.0, 1e160), bar(0.0, 1e160)], 0).unwrap();
    close(e, std::f64::consts::LN_2, 1e-12, "entropy huge bars");
    let e = persistence_entropy(&[bar(0.0, 1.0), bar(0.0, 3.0)], 0).unwrap();
    close(e, 0.5623351446188083, 1e-12, "entropy ordinary");
}

#[test]
fn proof7_dimacs_noncanonical_tokens_refused() {
    use crate::leap17::cnf_from_dimacs;
    // "-0" is not a clause terminator in canonical DIMACS; it
    // parsed as 0 and silently ended the clause.
    assert!(cnf_from_dimacs("p cnf 1 1\n1 -0\n").is_none());
    // Unicode spaces are not DIMACS separators; split_whitespace
    // accepted NBSP / ideographic space as token boundaries.
    assert!(cnf_from_dimacs("p cnf 2 1\n1\u{00a0}2 0\n").is_none());
    assert!(cnf_from_dimacs("p cnf 2 1\n1\u{3000}2 0\n").is_none());
    // Canonical input still parses, comments included.
    let cnf = cnf_from_dimacs("c hi\np cnf 2 1\n1 -2 0\n").unwrap();
    assert_eq!(cnf.num_vars, 2);
    assert_eq!(cnf.clauses, vec![vec![1, -2]]);
}

// ---------------------------------------------------------------------
// leap23: forged section properties
// ---------------------------------------------------------------------

#[test]
fn proof7_section_modulus_forged_props_refused() {
    use crate::leap23::{section_rectangle, SectionProps};
    // Public fields let a caller forge a negative second
    // moment; the modulus dressed it up as a (negative) answer.
    let forged = SectionProps {
        area: 1.0,
        centroid_x: 0.0,
        centroid_y: 0.0,
        i_x: -8.0,
        i_y: 1.0,
        i_xy: 0.0,
        polar_j: -7.0,
        radius_gyration_x: 0.0,
        radius_gyration_y: 1.0,
    };
    assert!(forged.section_modulus_x(2.0).is_none());
    let forged_y = SectionProps {
        i_y: -1.0,
        ..forged
    };
    assert!(forged_y.section_modulus_y(2.0).is_none());
    // Genuine section still answers: b=2,h=4 => i_x = 2*64/12.
    let s = section_rectangle(2.0, 4.0).unwrap();
    rel_close(
        s.section_modulus_x(2.0).unwrap(),
        (2.0 * 64.0 / 12.0) / 2.0,
        1e-12,
        "rectangle modulus",
    );
}

// ---------------------------------------------------------------------
// leap20: automata / voting work budgets (owed from round 6)
// ---------------------------------------------------------------------

#[test]
fn proof7_dfa_language_finite_chain_is_linear() {
    use crate::leap20::{dfa_language_finite, Dfa};
    // Chain of 2048 states over a 256-symbol alphabet, only
    // the last state accepting with no outgoing transitions.
    // The old can-reach-acceptance fixpoint rescanned every
    // state x symbol per pass and propagated one state per
    // pass: ~5e8 checks for a linear question.
    let n = 2048;
    let width = 256;
    let alphabet: Vec<char> = (0..width)
        .map(|i| char::from_u32(0x100 + i as u32).unwrap())
        .collect();
    let mut transitions: Vec<Vec<Option<usize>>> = (0..n)
        .map(|s| {
            if s + 1 < n {
                vec![Some(s + 1); width]
            } else {
                vec![None; width]
            }
        })
        .collect();
    transitions[n - 1] = vec![None; width];
    let mut accept = vec![false; n];
    accept[n - 1] = true;
    let dfa = Dfa {
        alphabet,
        transitions,
        start: 0,
        accept,
    };
    assert_eq!(dfa_language_finite(&dfa), Some(true));
}

#[test]
fn proof7_dfa_minimize_refinement_work_budget() {
    use crate::leap20::{dfa_minimize, Dfa};
    // Chain DFA: Moore refinement splits one state per round,
    // so 2048 states x 64 symbols x ~2048 rounds of signature
    // building is ~2.7e8 element operations with no budget.
    // Past the automaton work budget it must refuse instead
    // of grinding.
    let n = 2048;
    let width = 64;
    let alphabet: Vec<char> = (0..width)
        .map(|i| char::from_u32(0x100 + i as u32).unwrap())
        .collect();
    let transitions: Vec<Vec<Option<usize>>> = (0..n)
        .map(|s| vec![Some((s + 1).min(n - 1)); width])
        .collect();
    let mut accept = vec![false; n];
    accept[n - 1] = true;
    let dfa = Dfa {
        alphabet,
        transitions,
        start: 0,
        accept,
    };
    assert!(dfa_minimize(&dfa).is_none());
    // A small DFA still minimises.
    let small = Dfa {
        alphabet: vec!['a'],
        transitions: vec![vec![Some(1)], vec![Some(1)]],
        start: 0,
        accept: vec![false, true],
    };
    assert_eq!(dfa_minimize(&small).unwrap().transitions.len(), 2);
}

#[test]
fn proof7_regex_search_is_not_quadratic_in_text() {
    use crate::leap20::regex_search;
    // Restarting the DFA at every start position rescanned
    // the tail each time (and linearly searched the alphabet
    // per character): 10k 'a's against [b-za]a+b is ~1e9
    // symbol comparisons for a no-match answer.
    let text = "a".repeat(10_000);
    assert_eq!(regex_search("[b-za]a+b", &text), Some(None));
    // Leftmost-longest semantics preserved.
    assert_eq!(regex_search("a+", "baaa"), Some(Some((1, 4))));
    assert_eq!(regex_search("a|ab", "ab"), Some(Some((0, 2))));
    assert_eq!(regex_search("ab|a", "ab"), Some(Some((0, 2))));
    assert_eq!(regex_search("a*", "b"), Some(Some((0, 0))));
    assert_eq!(regex_search("b", "ab"), Some(Some((1, 2))));
    assert_eq!(regex_search("a+b", "aaab"), Some(Some((0, 4))));
}

#[test]
fn proof7_voting_work_budget() {
    use crate::leap20::{instant_runoff, schulze_ranking};
    // 512 candidates x 512 ballots: pairwise wins and the
    // Schulze Floyd-Warshall are each ~1.3e8 operations, and
    // instant-runoff rescans every ballot per round. Past a
    // combined work budget these must refuse, not grind.
    let candidates = 512;
    let ballot: Vec<usize> = (0..candidates).collect();
    let ballots: Vec<Vec<usize>> = vec![ballot; 512];
    assert!(schulze_ranking(&ballots, candidates).is_none());
    assert!(instant_runoff(&ballots, candidates).is_none());
    // Ordinary elections still resolve.
    let small = vec![vec![0, 1, 2], vec![0, 2, 1], vec![1, 0, 2]];
    assert_eq!(schulze_ranking(&small, 3).unwrap()[0], 0);
    assert_eq!(instant_runoff(&small, 3).unwrap().0, 0);
}

// ---------------------------------------------------------------------
// Batch 3: late audit handoffs (graph / engine / automata)
// ---------------------------------------------------------------------

#[test]
fn proof7_graph_intersection_difference_overflow() {
    use crate::graph::{find_intersections, GraphFunction};
    // Both curves are finite everywhere, but their difference
    // overflows to +-inf either side of the jump, and the
    // bisection guards compared against an infinite scale:
    // a fabricated intersection at the jump.
    let functions = vec![
        GraphFunction::new("1e308*sign(x-0.123456789)"),
        GraphFunction::new("-1e308*sign(x-0.123456789)+1"),
    ];
    assert!(find_intersections(&functions, 0.0, 1.0).is_empty());
    // A genuine crossing still reports.
    let functions = vec![GraphFunction::new("x"), GraphFunction::new("1-x")];
    let hits = find_intersections(&functions, 0.0, 1.0);
    assert_eq!(hits.len(), 1);
    close(hits[0].x, 0.5, 1e-9, "crossing x");
}

#[test]
fn proof7_graph_tangent_at_jump_is_refused() {
    use crate::graph::tangent_line;
    // Undefined at x=2 with a jump -1 -> +1; the secant
    // fallback (meant for overflow at huge |x|) sampled only
    // the left side and fabricated tangent (0, -1).
    assert!(tangent_line("abs(x-2)/(x-2)", 2.0).is_none());
    // Ordinary tangent still works.
    let (slope, intercept) = tangent_line("x^2", 3.0).unwrap();
    close(slope, 6.0, 1e-6, "tangent slope");
    close(intercept, -9.0, 1e-6, "tangent intercept");
}

#[test]
fn proof7_graph_second_derivative_large_scale() {
    use crate::graph::second_derivative;
    // h*h overflowed to inf at x=1e160, so every estimate was
    // finite/inf = 0 and successive zeros "agreed".
    let got = second_derivative("1e307*(x/1e160)^2", 1e160).unwrap();
    rel_close(got, 2e-13, 1e-3, "second derivative large scale");
    let got = second_derivative("x^2", 3.0).unwrap();
    close(got, 2.0, 1e-6, "second derivative ordinary");
}

#[test]
fn proof7_engine_hex_guard_zero_spellings() {
    use crate::engine::{evaluate, AngleMode};
    // Equivalent zero spellings bypassed the 0x guard and
    // silently evaluated as multiplication by zero.
    for bad in ["0x10", "00x10", "0e0x10", "0.0x10", "00Xff"] {
        assert!(evaluate(bad, AngleMode::Deg).is_err(), "{bad} accepted");
    }
    // x as multiplication with a nonzero left operand is the
    // documented dialect and still works.
    assert_eq!(evaluate("2x10", AngleMode::Deg).unwrap(), 20.0);
}

#[test]
fn proof7_dfa_count_accepted_dead_branch_overflow() {
    use crate::leap20::{dfa_count_accepted, Dfa};
    // Exactly one accepted string (all a's); the dead state's
    // count 2^k-1 overflowed u128 and refused the answer.
    let dfa = Dfa {
        alphabet: vec!['a', 'b'],
        transitions: vec![vec![Some(0), Some(1)], vec![Some(1), Some(1)]],
        start: 0,
        accept: vec![true, false],
    };
    assert_eq!(dfa_count_accepted(&dfa, 200), Some(1));
    assert_eq!(dfa_count_accepted(&dfa, 3), Some(1));
}

#[test]
fn proof7_dfa_equivalent_trivial_mismatch_huge_cycles() {
    use crate::leap20::{dfa_equivalent, Dfa};
    // Empty string already distinguishes them, but equivalence
    // materialised the product (period lcm(2048,2047)) and
    // hit the state cap before checking accept mismatch.
    let cycle = |n: usize, accept0: bool| Dfa {
        alphabet: vec!['a'],
        transitions: (0..n).map(|s| vec![Some((s + 1) % n)]).collect(),
        start: 0,
        accept: (0..n).map(|s| accept0 && s == 0).collect(),
    };
    assert_eq!(
        dfa_equivalent(&cycle(2048, true), &cycle(2047, false)),
        Some(false)
    );
    assert_eq!(dfa_equivalent(&cycle(4, true), &cycle(4, true)), Some(true));
}

#[test]
fn proof7_regex_class_control_escapes() {
    use crate::leap20::regex_full_match;
    // [\n] matched the letter 'n', not newline: class escapes
    // only special-cased d/w/s.
    assert_eq!(regex_full_match(r"[\n]", "\n"), Some(true));
    assert_eq!(regex_full_match(r"[\n]", "n"), Some(false));
    assert_eq!(regex_full_match(r"[\t]", "\t"), Some(true));
    assert_eq!(regex_full_match(r"[\r]", "\r"), Some(true));
    assert_eq!(regex_full_match(r"[a-c]", "b"), Some(true));
}

#[test]
fn proof7_dfa_minimize_unreachable_states_pruned_first() {
    use crate::leap20::{dfa_complement, dfa_minimize, Dfa};
    // 2048 states at the cap, all but the start unreachable,
    // partial machine: completing before pruning needed a
    // 2049th state and refused a 2-state machine.
    let n = 2048;
    let dfa = Dfa {
        alphabet: vec!['a'],
        transitions: vec![vec![None]; n],
        start: 0,
        accept: (0..n).map(|s| s == 0).collect(),
    };
    let min = dfa_minimize(&dfa).unwrap();
    assert_eq!(min.transitions.len(), 2);
    assert!(dfa_complement(&dfa).is_some());
}

#[test]
fn proof7_nfa_to_dfa_charges_empty_cell_scans() {
    use crate::leap20::{nfa_to_dfa, Nfa};
    // 512 core + 512 counter states, 256 symbols: subset
    // construction iterates width x |set| per subset but only
    // charged non-empty cells, so ~6.7e7 set iterations ran
    // under a ~2.6e5 charge.
    let core = 512;
    let counter = 512;
    let n = core + counter;
    let width = 256;
    let alphabet: Vec<char> = (0..width)
        .map(|i| char::from_u32(0x100 + i as u32).unwrap())
        .collect();
    let mut transitions: Vec<Vec<Vec<usize>>> = vec![vec![Vec::new(); width]; n];
    for s in 0..core {
        transitions[s][0] = vec![s];
    }
    for i in 0..counter {
        let s = core + i;
        transitions[s][0] = vec![core + (i + 1).min(counter - 1)];
    }
    let mut epsilon: Vec<Vec<usize>> = vec![Vec::new(); n];
    epsilon[0] = (1..core).chain([core]).collect();
    let nfa = Nfa {
        alphabet,
        transitions,
        epsilon,
        start: 0,
        accept: vec![false; n],
    };
    assert!(nfa_to_dfa(&nfa).is_none());
}
