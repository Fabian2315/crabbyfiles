//! Leap-19 depth: network flows beyond Leap-10's f64 max flow
//! (Dinic's algorithm and min-cost flow with exact `i64`
//! capacities/costs, Hopcroft–Karp bipartite matching, and
//! feasible circulations with lower bounds), shortest-path
//! depth (A* search, Johnson all-pairs with negative edges,
//! Yen's k shortest loopless paths, Borůvka's MST), special
//! functions not in Leap-6 (Airy Ai/Bi and derivatives, Fresnel
//! integrals, Carlson RF/RD with complete/incomplete elliptic
//! integrals, Hurwitz zeta and Dirichlet eta, spherical Bessel
//! functions), a primal–dual interior-point LP solver
//! (Mehrotra predictor–corrector; complementing Leap-16's
//! simplex) with Lawson–Hanson NNLS, and exact combinatorics
//! plus scheduling (maximum clique, minimum vertex cover,
//! exact chromatic number by DSATUR branch-and-bound, exact
//! set cover, bin packing heuristics and exact small search,
//! Moore–Hodgson / Johnson / WSPT scheduling, CPM critical
//! paths). None of these duplicate Leap-2..18 (checked by
//! grepping function names and module headers: earlier graph
//! work is Dijkstra/Bellman–Ford/Floyd–Warshall/Kruskal/Prim/
//! f64 max-flow/Hungarian; earlier LP is simplex; `erf`,
//! Gauss–Kronrod and polynomial root isolation already exist,
//! so they are deliberately not repeated here).
//!
//! Everything is pure and deterministic: no clock, no OS RNG,
//! no I/O, no new dependencies. Hostile inputs — non-finite
//! floats, negative capacities, oversized graphs/matrices,
//! dimension mismatches, negative cycles, infeasible or
//! unbounded programs, exact searches beyond their node
//! budgets — are refused (`None`) instead of panicking or
//! looping; work is charged as products of the relevant
//! dimensions against the `MAX_*` budgets below, integer
//! arithmetic is checked (flow costs accumulate in `i128`
//! internally and are range-checked on return), and every
//! iterative method has a hard iteration cap whose exhaustion
//! is `None`, never an unconverged answer presented as fact.
//! Honest limits: A* optimality assumes the caller's heuristic
//! is admissible (non-negativity and finiteness are checked,
//! admissibility cannot be); the interior-point solver reports
//! `None` for infeasible/unbounded/ill-conditioned programs
//! rather than classifying them; Airy series are restricted to
//! `|x| <= 12` where cancellation stays modest; exact
//! combinatorial searches refuse once their node budget is
//! spent instead of returning a merely-good solution.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// Largest node count accepted by the flow / path routines.
pub const MAX_FLOW_NODES: usize = 512;
/// Largest edge count accepted by the flow / path routines.
pub const MAX_FLOW_EDGES: usize = 16_384;
/// Largest capacity / cost magnitude accepted on one edge.
pub const MAX_FLOW_MAGNITUDE: i64 = 1_000_000_000_000;
/// Work budget (nodes × edges style products) for graph routines.
pub const MAX_GRAPH_WORK: usize = 4_000_000;
/// Largest k for Yen's algorithm.
pub const MAX_K_PATHS: usize = 64;
/// Largest LP dimension (variables) for the interior-point solver.
pub const MAX_IP_VARIABLES: usize = 256;
/// Largest LP dimension (equality rows) for the interior-point solver.
pub const MAX_IP_CONSTRAINTS: usize = 128;
/// Work budget for interior-point / NNLS linear algebra.
pub const MAX_IP_WORK: usize = 8_000_000;
/// Largest vertex count for exact combinatorial searches.
pub const MAX_EXACT_VERTICES: usize = 128;
/// Node budget for exact branch-and-bound searches.
pub const MAX_EXACT_NODES: usize = 2_000_000;
/// Largest item/job count for packing and scheduling routines.
pub const MAX_SCHEDULE_ITEMS: usize = 4_096;
/// Largest order for spherical Bessel functions.
pub const MAX_BESSEL_ORDER: usize = 65_536;

fn finite(x: f64) -> bool {
    x.is_finite()
}

fn all_finite(xs: &[f64]) -> bool {
    xs.iter().all(|x| x.is_finite())
}

/// Charge `a * b` (and optionally `* c`) against a budget.
fn charge(budget: usize, a: usize, b: usize) -> Option<()> {
    a.checked_mul(b).filter(|w| *w <= budget).map(|_| ())
}

// ---------------------------------------------------------------------------
// Network flows: Dinic, min-cost flow, Hopcroft–Karp, circulation
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct FlowEdge {
    to: usize,
    rev: usize,
    cap: i64,
    cost: i64,
}

struct FlowNetwork {
    graph: Vec<Vec<FlowEdge>>,
    /// (from, index in graph[from]) for each user edge, in order.
    user_edges: Vec<(usize, usize)>,
    user_caps: Vec<i64>,
}

impl FlowNetwork {
    fn new(n: usize) -> Self {
        FlowNetwork {
            graph: vec![Vec::new(); n],
            user_edges: Vec::new(),
            user_caps: Vec::new(),
        }
    }

    fn add_edge(&mut self, from: usize, to: usize, cap: i64, cost: i64) {
        let fwd = FlowEdge {
            to,
            rev: self.graph[to].len(),
            cap,
            cost,
        };
        let bwd = FlowEdge {
            to: from,
            rev: self.graph[from].len(),
            cap: 0,
            cost: cost.saturating_neg(),
        };
        self.user_edges.push((from, self.graph[from].len()));
        self.user_caps.push(cap);
        self.graph[from].push(fwd);
        self.graph[to].push(bwd);
    }

    fn user_flows(&self) -> Vec<i64> {
        self.user_edges
            .iter()
            .zip(&self.user_caps)
            .map(|(&(from, idx), &cap)| cap - self.graph[from][idx].cap)
            .collect()
    }
}

fn valid_flow_graph(n: usize, edge_count: usize, s: usize, t: usize) -> Option<()> {
    if n == 0 || n > MAX_FLOW_NODES || edge_count > MAX_FLOW_EDGES || s >= n || t >= n || s == t {
        return None;
    }
    charge(MAX_GRAPH_WORK, n, edge_count.max(1))
}

/// Dinic's algorithm: exact integer max flow.
///
/// `edges` are `(from, to, capacity)` with `capacity >= 0`.
/// Returns `(flow_value, per-edge flows in input order)`.
/// Self-loops are accepted and always carry zero flow.
pub fn dinic_max_flow(
    n: usize,
    edges: &[(usize, usize, i64)],
    source: usize,
    sink: usize,
) -> Option<(i64, Vec<i64>)> {
    valid_flow_graph(n, edges.len(), source, sink)?;
    let mut net = FlowNetwork::new(n);
    for &(u, v, cap) in edges {
        if u >= n || v >= n || !(0..=MAX_FLOW_MAGNITUDE).contains(&cap) {
            return None;
        }
        net.add_edge(u, v, cap, 0);
    }
    let flow = dinic_run(&mut net, source, sink)?;
    Some((flow, net.user_flows()))
}

fn dinic_run(net: &mut FlowNetwork, source: usize, sink: usize) -> Option<i64> {
    let n = net.graph.len();
    let mut total: i64 = 0;
    let mut level = vec![0usize; n];
    let mut it = vec![0usize; n];
    // Each phase strictly increases the shortest augmenting path
    // length, so at most n phases can succeed; the cap is a
    // belt-and-braces guard against internal inconsistency.
    for _phase in 0..=n {
        // BFS levels over residual edges with cap > 0.
        for l in level.iter_mut() {
            *l = usize::MAX;
        }
        level[source] = 0;
        let mut queue = vec![source];
        let mut head = 0;
        while head < queue.len() {
            let u = queue[head];
            head += 1;
            for e in &net.graph[u] {
                if e.cap > 0 && level[e.to] == usize::MAX {
                    level[e.to] = level[u] + 1;
                    queue.push(e.to);
                }
            }
        }
        if level[sink] == usize::MAX {
            return Some(total);
        }
        for i in it.iter_mut() {
            *i = 0;
        }
        loop {
            let pushed = dinic_dfs(net, source, sink, i64::MAX, &level, &mut it);
            if pushed == 0 {
                break;
            }
            total = total.checked_add(pushed)?;
        }
    }
    None
}

fn dinic_dfs(
    net: &mut FlowNetwork,
    u: usize,
    sink: usize,
    f: i64,
    level: &[usize],
    it: &mut [usize],
) -> i64 {
    if u == sink {
        return f;
    }
    while it[u] < net.graph[u].len() {
        let idx = it[u];
        let e = net.graph[u][idx];
        if e.cap > 0 && level[e.to] == level[u] + 1 {
            let pushed = dinic_dfs(net, e.to, sink, f.min(e.cap), level, it);
            if pushed > 0 {
                net.graph[u][idx].cap -= pushed;
                let rev = e.rev;
                net.graph[e.to][rev].cap += pushed;
                return pushed;
            }
        }
        it[u] += 1;
    }
    0
}

/// Result of a min-cost flow computation.
#[derive(Debug, Clone, PartialEq)]
pub struct MinCostFlowResult {
    /// Flow actually sent (equals the request on success).
    pub flow: i64,
    /// Total cost, `sum(flow_e * cost_e)`, exact.
    pub cost: i64,
    /// Per-edge flows in input order.
    pub edge_flows: Vec<i64>,
}

/// Min-cost flow of exactly `want` units by successive shortest
/// augmenting paths with Johnson potentials. Edge costs may be
/// negative, but a negative-cost directed cycle reachable in the
/// residual sense makes the problem ill-posed here and is
/// refused. Returns `None` if `want` units cannot be sent.
pub fn min_cost_flow(
    n: usize,
    edges: &[(usize, usize, i64, i64)],
    source: usize,
    sink: usize,
    want: i64,
) -> Option<MinCostFlowResult> {
    valid_flow_graph(n, edges.len(), source, sink)?;
    if !(0..=MAX_FLOW_MAGNITUDE).contains(&want) {
        return None;
    }
    let mut net = FlowNetwork::new(n);
    for &(u, v, cap, cost) in edges {
        if u >= n
            || v >= n
            || !(0..=MAX_FLOW_MAGNITUDE).contains(&cap)
            || !(-MAX_FLOW_MAGNITUDE..=MAX_FLOW_MAGNITUDE).contains(&cost)
        {
            return None;
        }
        net.add_edge(u, v, cap, cost);
    }
    // Nodes that can lie on a source->sink residual path.
    // A negative cycle outside this set cannot affect the
    // flow; Bellman-Ford from a virtual source refused a
    // trivial flow because of a disconnected cycle.
    let relevant = {
        let mut forward = vec![false; n];
        let mut stack = vec![source];
        forward[source] = true;
        while let Some(u) = stack.pop() {
            for e in &net.graph[u] {
                if e.cap > 0 && !forward[e.to] {
                    forward[e.to] = true;
                    stack.push(e.to);
                }
            }
        }
        let mut backward = vec![false; n];
        let mut stack = vec![sink];
        backward[sink] = true;
        while let Some(v) = stack.pop() {
            for u in 0..n {
                if !backward[u] && net.graph[u].iter().any(|e| e.to == v && e.cap > 0) {
                    backward[u] = true;
                    stack.push(u);
                }
            }
        }
        (0..n)
            .map(|i| forward[i] && backward[i])
            .collect::<Vec<_>>()
    };
    // Initial potentials by Bellman–Ford (handles negative edges);
    // a still-relaxable edge afterwards means a negative cycle.
    let mut potential = vec![0i128; n];
    for i in 0..n {
        let mut updated = false;
        for u in 0..n {
            if !relevant[u] {
                continue;
            }
            for e in &net.graph[u] {
                if e.cap > 0 && relevant[e.to] && potential[e.to] > potential[u] + e.cost as i128 {
                    if i == n - 1 {
                        return None; // negative cycle
                    }
                    potential[e.to] = potential[u] + e.cost as i128;
                    updated = true;
                }
            }
        }
        if !updated {
            break;
        }
    }
    let mut sent: i64 = 0;
    let mut total_cost: i128 = 0;
    // Every augmentation saturates at least one residual edge or
    // finishes the request; cap iterations by edges + request
    // phases generously but finitely.
    let max_augmentations = edges.len().saturating_mul(4).saturating_add(64);
    for _ in 0..max_augmentations {
        if sent == want {
            break;
        }
        // Dijkstra on reduced costs.
        let mut dist = vec![i128::MAX; n];
        let mut prev: Vec<Option<(usize, usize)>> = vec![None; n];
        dist[source] = 0;
        let mut heap: BinaryHeap<(std::cmp::Reverse<i128>, usize)> = BinaryHeap::new();
        heap.push((std::cmp::Reverse(0), source));
        while let Some((std::cmp::Reverse(d), u)) = heap.pop() {
            if d != dist[u] {
                continue;
            }
            for (idx, e) in net.graph[u].iter().enumerate() {
                if e.cap <= 0 || !relevant[e.to] {
                    continue;
                }
                let reduced = e.cost as i128 + potential[u] - potential[e.to];
                debug_assert!(reduced >= 0);
                let nd = d + reduced.max(0);
                if nd < dist[e.to] {
                    dist[e.to] = nd;
                    prev[e.to] = Some((u, idx));
                    heap.push((std::cmp::Reverse(nd), e.to));
                }
            }
        }
        if dist[sink] == i128::MAX {
            return None; // cannot send `want`
        }
        for v in 0..n {
            if dist[v] < i128::MAX {
                potential[v] += dist[v];
            }
        }
        // Bottleneck along the path.
        let mut add = want - sent;
        let mut v = sink;
        while v != source {
            let (u, idx) = prev[v]?;
            add = add.min(net.graph[u][idx].cap);
            v = u;
        }
        if add <= 0 {
            return None;
        }
        let mut v = sink;
        while v != source {
            let (u, idx) = prev[v]?;
            let e = net.graph[u][idx];
            total_cost += add as i128 * e.cost as i128;
            net.graph[u][idx].cap -= add;
            net.graph[e.to][e.rev].cap += add;
            v = u;
        }
        sent += add;
    }
    if sent != want {
        return None;
    }
    let cost = i64::try_from(total_cost).ok()?;
    Some(MinCostFlowResult {
        flow: sent,
        cost,
        edge_flows: net.user_flows(),
    })
}

/// Hopcroft–Karp maximum bipartite matching.
///
/// Returns `(matching_size, match_left, match_right)` where
/// `match_left[i]` is the right vertex matched to left `i`.
pub fn hopcroft_karp(
    n_left: usize,
    n_right: usize,
    edges: &[(usize, usize)],
) -> Option<(usize, Vec<Option<usize>>, Vec<Option<usize>>)> {
    if n_left > MAX_FLOW_NODES || n_right > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    charge(MAX_GRAPH_WORK, n_left + n_right + 1, edges.len().max(1))?;
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n_left];
    for &(u, v) in edges {
        if u >= n_left || v >= n_right {
            return None;
        }
        adj[u].push(v);
    }
    let mut match_l: Vec<Option<usize>> = vec![None; n_left];
    let mut match_r: Vec<Option<usize>> = vec![None; n_right];
    let mut dist = vec![usize::MAX; n_left];
    let mut matching = 0usize;
    // Each BFS phase strictly shortens... lengthens the shortest
    // augmenting path, so phases are O(sqrt(V)); cap anyway.
    for _phase in 0..=(n_left + n_right + 1) {
        let mut queue: Vec<usize> = Vec::new();
        for u in 0..n_left {
            if match_l[u].is_none() {
                dist[u] = 0;
                queue.push(u);
            } else {
                dist[u] = usize::MAX;
            }
        }
        let mut found_free = false;
        let mut head = 0;
        while head < queue.len() {
            let u = queue[head];
            head += 1;
            for &v in &adj[u] {
                if let Some(w) = match_r[v] {
                    if dist[w] == usize::MAX {
                        dist[w] = dist[u] + 1;
                        queue.push(w);
                    }
                } else {
                    found_free = true;
                }
            }
        }
        if !found_free {
            return Some((matching, match_l, match_r));
        }
        fn dfs(
            u: usize,
            adj: &[Vec<usize>],
            match_l: &mut [Option<usize>],
            match_r: &mut [Option<usize>],
            dist: &mut [usize],
        ) -> bool {
            for &v in &adj[u] {
                let ok = match match_r[v] {
                    None => true,
                    Some(w) => dist[w] == dist[u] + 1 && dfs(w, adj, match_l, match_r, dist),
                };
                if ok {
                    match_l[u] = Some(v);
                    match_r[v] = Some(u);
                    return true;
                }
            }
            dist[u] = usize::MAX;
            false
        }
        for u in 0..n_left {
            if match_l[u].is_none() && dfs(u, &adj, &mut match_l, &mut match_r, &mut dist) {
                matching += 1;
            }
        }
    }
    None
}

/// Feasible circulation with lower bounds: find flows `f_e` with
/// `lower_e <= f_e <= upper_e` and flow conservation at every
/// vertex, or `None` if no such circulation exists.
pub fn feasible_circulation(n: usize, edges: &[(usize, usize, i64, i64)]) -> Option<Vec<i64>> {
    if n == 0 || n > MAX_FLOW_NODES - 2 || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    charge(MAX_GRAPH_WORK, n, edges.len().max(1))?;
    // Standard reduction: capacity upper-lower, vertex demands
    // from lower bounds, super source/sink, plus an infinite
    // edge from original sink side back (here: demand edges and
    // a super-sink -> super-source edge to close the loop).
    let ss = n;
    let tt = n + 1;
    let mut net = FlowNetwork::new(n + 2);
    let mut demand = vec![0i64; n];
    let mut lowers = Vec::with_capacity(edges.len());
    for &(u, v, lo, hi) in edges {
        if u >= n || v >= n || lo < 0 || hi < lo || hi > MAX_FLOW_MAGNITUDE {
            return None;
        }
        lowers.push(lo);
        net.add_edge(u, v, hi - lo, 0);
        demand[v] = demand[v].checked_add(lo)?;
        demand[u] = demand[u].checked_sub(lo)?;
    }
    let user_count = edges.len();
    let mut need: i64 = 0;
    for (v, &d) in demand.iter().enumerate() {
        if d > 0 {
            net.add_edge(ss, v, d, 0);
            need = need.checked_add(d)?;
        } else if d < 0 {
            net.add_edge(v, tt, -d, 0);
        }
    }
    net.add_edge(tt, ss, i64::MAX / 4, 0);
    let flow = dinic_run(&mut net, ss, tt)?;
    if flow < need {
        return None;
    }
    let flows = net.user_flows();
    Some((0..user_count).map(|i| lowers[i] + flows[i]).collect())
}

// ---------------------------------------------------------------------------
// Shortest-path depth: A*, Johnson, Yen, Borůvka
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
struct HeapF64(f64);

impl Eq for HeapF64 {}
impl PartialOrd for HeapF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

fn weighted_adjacency(
    n: usize,
    edges: &[(usize, usize, f64)],
    allow_negative: bool,
) -> Option<Vec<Vec<(usize, f64)>>> {
    if n == 0 || n > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    charge(MAX_GRAPH_WORK, n, edges.len().max(1))?;
    let mut adj = vec![Vec::new(); n];
    for &(u, v, w) in edges {
        if u >= n || v >= n || !finite(w) || (!allow_negative && w < 0.0) {
            return None;
        }
        adj[u].push((v, w));
    }
    Some(adj)
}

fn dijkstra(
    adj: &[Vec<(usize, f64)>],
    source: usize,
    banned_nodes: &[bool],
    banned_edges: &[(usize, usize)],
) -> (Vec<f64>, Vec<Option<usize>>) {
    let n = adj.len();
    let mut dist = vec![f64::INFINITY; n];
    let mut prev: Vec<Option<usize>> = vec![None; n];
    if banned_nodes[source] {
        return (dist, prev);
    }
    dist[source] = 0.0;
    let mut heap: BinaryHeap<(std::cmp::Reverse<HeapF64>, usize)> = BinaryHeap::new();
    heap.push((std::cmp::Reverse(HeapF64(0.0)), source));
    while let Some((std::cmp::Reverse(HeapF64(d)), u)) = heap.pop() {
        if d.total_cmp(&dist[u]) != Ordering::Equal {
            continue;
        }
        for &(v, w) in &adj[u] {
            if banned_nodes[v] || banned_edges.contains(&(u, v)) {
                continue;
            }
            let nd = d + w;
            if nd < dist[v] && nd.is_finite() {
                dist[v] = nd;
                prev[v] = Some(u);
                heap.push((std::cmp::Reverse(HeapF64(nd)), v));
            }
        }
    }
    (dist, prev)
}

fn reconstruct_path(prev: &[Option<usize>], source: usize, target: usize) -> Option<Vec<usize>> {
    if source == target {
        return Some(vec![source]);
    }
    let mut path = vec![target];
    let mut cur = target;
    for _ in 0..=prev.len() {
        cur = prev[cur]?;
        path.push(cur);
        if cur == source {
            path.reverse();
            return Some(path);
        }
    }
    None
}

/// A* search. `heuristic[v]` estimates the remaining cost from
/// `v` to `goal`; it must be finite, non-negative and zero at
/// the goal. Optimality additionally needs admissibility, which
/// only the caller can guarantee. Returns `(cost, path)`, or
/// `None` when the goal is unreachable.
pub fn a_star_search(
    n: usize,
    edges: &[(usize, usize, f64)],
    start: usize,
    goal: usize,
    heuristic: &[f64],
) -> Option<(f64, Vec<usize>)> {
    if start >= n || goal >= n || heuristic.len() != n {
        return None;
    }
    if !all_finite(heuristic) || heuristic.iter().any(|h| *h < 0.0) || heuristic[goal] != 0.0 {
        return None;
    }
    let adj = weighted_adjacency(n, edges, false)?;
    let mut g = vec![f64::INFINITY; n];
    let mut prev: Vec<Option<usize>> = vec![None; n];
    g[start] = 0.0;
    // (f, g, node); Reverse for min-heap behaviour.
    let mut heap: BinaryHeap<(
        std::cmp::Reverse<HeapF64>,
        std::cmp::Reverse<HeapF64>,
        usize,
    )> = BinaryHeap::new();
    heap.push((
        std::cmp::Reverse(HeapF64(heuristic[start])),
        std::cmp::Reverse(HeapF64(0.0)),
        start,
    ));
    while let Some((_, std::cmp::Reverse(HeapF64(gu)), u)) = heap.pop() {
        // No closed set: with an admissible but inconsistent
        // heuristic a node can be reached cheaper after first
        // expansion, and it must be reopened — otherwise prev
        // updates without re-expansion and the reported cost
        // disagrees with the returned path. Stale heap
        // entries are filtered by the g comparison.
        if gu.total_cmp(&g[u]) != Ordering::Equal {
            continue;
        }
        if u == goal {
            let path = reconstruct_path(&prev, start, goal)?;
            return Some((g[goal], path));
        }
        for &(v, w) in &adj[u] {
            let ng = gu + w;
            if ng < g[v] && ng.is_finite() {
                g[v] = ng;
                prev[v] = Some(u);
                let f = ng + heuristic[v];
                if f.is_finite() {
                    heap.push((
                        std::cmp::Reverse(HeapF64(f)),
                        std::cmp::Reverse(HeapF64(ng)),
                        v,
                    ));
                }
            }
        }
    }
    None
}

/// Johnson's all-pairs shortest paths: negative edges allowed,
/// negative cycles refused. `result[i][j]` is `None` when `j`
/// is unreachable from `i`.
pub fn johnson_all_pairs(n: usize, edges: &[(usize, usize, f64)]) -> Option<Vec<Vec<Option<f64>>>> {
    if n == 0 || n > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    // Johnson is O(n * (m log n)); charge the full product.
    charge(MAX_GRAPH_WORK, n, edges.len().max(1))?;
    charge(MAX_GRAPH_WORK, n, n)?;
    let adj = weighted_adjacency(n, edges, true)?;
    // Bellman–Ford from a virtual source connected to all nodes
    // (potentials start at 0, which is exactly that relaxation).
    let mut h = vec![0.0f64; n];
    for i in 0..n {
        let mut updated = false;
        for &(u, v, w) in edges {
            if h[v] > h[u] + w {
                if i == n - 1 {
                    return None; // negative cycle
                }
                h[v] = h[u] + w;
                updated = true;
            }
        }
        if !updated {
            break;
        }
    }
    if !all_finite(&h) {
        return None;
    }
    let reweighted: Vec<Vec<(usize, f64)>> = adj
        .iter()
        .enumerate()
        .map(|(u, outs)| {
            outs.iter()
                .map(|&(v, w)| (v, (w + h[u] - h[v]).max(0.0)))
                .collect()
        })
        .collect();
    let banned = vec![false; n];
    let mut out = Vec::with_capacity(n);
    for s in 0..n {
        let (dist, _) = dijkstra(&reweighted, s, &banned, &[]);
        out.push(
            dist.iter()
                .enumerate()
                .map(|(t, &d)| {
                    if d.is_finite() {
                        let real = d - h[s] + h[t];
                        if real.is_finite() {
                            Some(real)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .collect(),
        );
    }
    Some(out)
}

/// Yen's algorithm: up to `k` shortest loopless paths from
/// `source` to `target` in a directed graph with non-negative
/// weights, in non-decreasing cost order. Fewer than `k` are
/// returned when not that many loopless paths exist.
pub fn yen_k_shortest_paths(
    n: usize,
    edges: &[(usize, usize, f64)],
    source: usize,
    target: usize,
    k: usize,
) -> Option<Vec<(f64, Vec<usize>)>> {
    if source >= n || target >= n || k == 0 || k > MAX_K_PATHS {
        return None;
    }
    charge(MAX_GRAPH_WORK, k, edges.len().max(1))?;
    let adj = weighted_adjacency(n, edges, false)?;
    // Cheapest parallel edge weight lookup for path costing.
    let edge_weight = |u: usize, v: usize| -> Option<f64> {
        adj[u]
            .iter()
            .filter(|&&(to, _)| to == v)
            .map(|&(_, w)| w)
            .fold(None, |acc: Option<f64>, w| {
                Some(acc.map_or(w, |a| a.min(w)))
            })
    };
    let path_cost = |path: &[usize]| -> Option<f64> {
        let mut total = 0.0;
        for pair in path.windows(2) {
            total += edge_weight(pair[0], pair[1])?;
            if !total.is_finite() {
                return None;
            }
        }
        Some(total)
    };
    let no_bans = vec![false; n];
    let (dist, prev) = dijkstra(&adj, source, &no_bans, &[]);
    if !dist[target].is_finite() {
        return Some(Vec::new());
    }
    let first = reconstruct_path(&prev, source, target)?;
    let mut results: Vec<(f64, Vec<usize>)> = vec![(path_cost(&first)?, first)];
    let mut candidates: Vec<(f64, Vec<usize>)> = Vec::new();
    for _ in 1..k {
        let last = results.last()?.1.clone();
        for spur_idx in 0..last.len().saturating_sub(1) {
            let spur = last[spur_idx];
            let root = &last[..=spur_idx];
            let mut banned_nodes = vec![false; n];
            for &node in &root[..root.len() - 1] {
                banned_nodes[node] = true;
            }
            let mut banned_edges: Vec<(usize, usize)> = Vec::new();
            for (_, p) in &results {
                if p.len() > spur_idx + 1 && &p[..=spur_idx] == root {
                    banned_edges.push((p[spur_idx], p[spur_idx + 1]));
                }
            }
            let (d, pr) = dijkstra(&adj, spur, &banned_nodes, &banned_edges);
            if !d[target].is_finite() {
                continue;
            }
            if let Some(spur_path) = reconstruct_path(&pr, spur, target) {
                let mut total_path: Vec<usize> = root[..root.len() - 1].to_vec();
                total_path.extend_from_slice(&spur_path);
                if results.iter().any(|(_, p)| p == &total_path)
                    || candidates.iter().any(|(_, p)| p == &total_path)
                {
                    continue;
                }
                if let Some(cost) = path_cost(&total_path) {
                    candidates.push((cost, total_path));
                }
            }
        }
        if candidates.is_empty() {
            break;
        }
        let mut best = 0usize;
        for i in 1..candidates.len() {
            if candidates[i].0 < candidates[best].0 {
                best = i;
            }
        }
        results.push(candidates.swap_remove(best));
    }
    Some(results)
}

/// Borůvka's minimum spanning tree. Edges are undirected
/// `(u, v, weight)`; returns `(total_weight, chosen edge
/// indices)`, or `None` when the graph is disconnected.
pub fn boruvka_mst(n: usize, edges: &[(usize, usize, f64)]) -> Option<(f64, Vec<usize>)> {
    if n == 0 || n > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    charge(MAX_GRAPH_WORK, n, edges.len().max(1))?;
    for &(u, v, w) in edges {
        if u >= n || v >= n || !finite(w) {
            return None;
        }
    }
    if n == 1 {
        return Some((0.0, Vec::new()));
    }
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    let mut chosen: Vec<usize> = Vec::new();
    let mut components = n;
    // Borůvka at least halves the component count per phase.
    for _phase in 0..64 {
        if components == 1 {
            // Sum in units of a power of two near the
            // largest chosen weight: merge order added
            // 1e308 + 1e308 before a -1.7e308 edge and
            // refused a representable total of 3e307.
            // A power-of-two scale is exact, so ordinary
            // totals are unchanged.
            let max_abs = chosen
                .iter()
                .fold(0.0f64, |acc, &i| acc.max(edges[i].2.abs()));
            if max_abs == 0.0 {
                return Some((0.0, chosen));
            }
            let scale = max_abs.log2().floor().exp2();
            let total = chosen.iter().map(|&i| edges[i].2 / scale).sum::<f64>() * scale;
            return if total.is_finite() {
                Some((total, chosen))
            } else {
                None
            };
        }
        // Cheapest outgoing edge per component; ties broken by
        // edge index so two components cannot pick a 2-cycle of
        // distinct equal edges (the classic Borůvka pitfall is
        // avoided because both endpoints then pick the *same*
        // lowest-index cheapest edge only when weights tie on
        // the same pair; distinct parallel edges resolve by
        // index consistently).
        let mut best: Vec<Option<usize>> = vec![None; n];
        for (i, &(u, v, w)) in edges.iter().enumerate() {
            let (ru, rv) = (find(&mut parent, u), find(&mut parent, v));
            if ru == rv {
                continue;
            }
            for r in [ru, rv] {
                let better = match best[r] {
                    None => true,
                    Some(j) => w < edges[j].2 || (w == edges[j].2 && i < j),
                };
                if better {
                    best[r] = Some(i);
                }
            }
        }
        let mut merged_any = false;
        for r in 0..n {
            if let Some(i) = best[r] {
                let (u, v, _) = edges[i];
                let (ru, rv) = (find(&mut parent, u), find(&mut parent, v));
                if ru != rv {
                    parent[ru] = rv;
                    chosen.push(i);
                    components -= 1;
                    merged_any = true;
                }
            }
        }
        if !merged_any {
            return None; // disconnected
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Special functions: Airy, Fresnel, elliptic, Hurwitz/eta, spherical Bessel
// ---------------------------------------------------------------------------

/// Airy function Ai(x) for any finite x: power series of
/// `y'' = x y` about 0 on [-12, 9), asymptotic expansions
/// outside (proof22: the series' double-double cancellation
/// already cost Ai(12) 1.6e-8 relative, and past the old
/// |x| <= 12 cap Ai/Bi are ordinary or O(1)-oscillatory).
/// Ai underflows to signed zero for large positive x.
pub fn airy_ai(x: f64) -> Option<f64> {
    airy_pair(x)?.0
}

/// Derivative Ai'(x), any finite x (see [`airy_ai`]).
pub fn airy_ai_prime(x: f64) -> Option<f64> {
    airy_pair(x)?.1
}

/// Airy function Bi(x), any finite x; `None` only where Bi
/// itself overflows f64 (x >~ 104.5). Each entry point
/// refuses only on its own value: Bi(104.3) is finite
/// although Bi'(104.3) overflows (proof24).
pub fn airy_bi(x: f64) -> Option<f64> {
    airy_bi_pair(x)?.0
}

/// Derivative Bi'(x) (see [`airy_bi`]).
pub fn airy_bi_prime(x: f64) -> Option<f64> {
    airy_bi_pair(x)?.1
}

/// Double-double (two-f64) arithmetic for the Airy series:
/// at |x| = 12 the series terms peak near 1e10 while Ai is
/// ~1e-13, so plain f64 summation cancels to noise. DD
/// keeps ~32 digits, enough for the cancellation. The
/// initial constants are supplied in DD too, since their
/// f64 rounding alone would swamp Ai(12).
#[derive(Clone, Copy)]
struct Dd {
    hi: f64,
    lo: f64,
}

impl Dd {
    fn norm(hi: f64, lo: f64) -> Dd {
        let s = hi + lo;
        Dd {
            hi: s,
            lo: lo - (s - hi),
        }
    }
    fn add(self, other: Dd) -> Dd {
        let s = self.hi + other.hi;
        let bb = s - self.hi;
        let err = (self.hi - (s - bb)) + (other.hi - bb) + self.lo + other.lo;
        Dd::norm(s, err)
    }
    fn mul_f64(self, b: f64) -> Dd {
        let p = self.hi * b;
        let err = self.hi.mul_add(b, -p) + self.lo * b;
        Dd::norm(p, err)
    }
    fn div_f64(self, b: f64) -> Dd {
        let q1 = self.hi / b;
        let r = (-q1).mul_add(b, self.hi) + self.lo;
        Dd::norm(q1, r / b)
    }
    fn mul(self, other: Dd) -> Dd {
        let p = self.hi * other.hi;
        let err = self.hi.mul_add(other.hi, -p) + self.hi * other.lo + self.lo * other.hi;
        Dd::norm(p, err)
    }
    fn value(self) -> f64 {
        self.hi + self.lo
    }
}

fn airy_series(x: f64, a0: Dd, a1: Dd) -> Option<(f64, f64)> {
    // y = sum a_n x^n, a_{n+2} = a_{n-1} / ((n+2)(n+1)) for
    // n >= 1, with a_2 = 0, summed in double-double.
    let zero = Dd { hi: 0.0, lo: 0.0 };
    let mut coeffs = vec![a0, a1, zero];
    let mut y = a0.add(a1.mul_f64(x));
    let mut dy = a1;
    let mut x_pow = Dd {
        hi: x * x,
        lo: x.mul_add(x, -(x * x)),
    };
    let mut tiny_streak = 0usize;
    for n in 2..600usize {
        if n >= 3 {
            let a = coeffs[n - 3].div_f64((n * (n - 1)) as f64);
            if n == coeffs.len() {
                coeffs.push(a);
            } else {
                coeffs[n] = a;
            }
        }
        let a = coeffs[n];
        let term = a.mul(x_pow);
        let dterm = if x == 0.0 {
            zero
        } else {
            a.mul_f64(n as f64).mul(x_pow).div_f64(x)
        };
        y = y.add(term);
        dy = dy.add(dterm);
        if n > 12 && term.hi.abs() < 1e-35 && dterm.hi.abs() < 1e-35 {
            tiny_streak += 1;
            if tiny_streak >= 3 {
                break;
            }
        } else {
            tiny_streak = 0;
        }
        x_pow = x_pow.mul_f64(x);
        if !y.hi.is_finite() || !dy.hi.is_finite() {
            return None;
        }
    }
    let (y, dy) = (y.value(), dy.value());
    if y.is_finite() && dy.is_finite() {
        Some((y, dy))
    } else {
        None
    }
}

fn airy_pair(x: f64) -> Option<(Option<f64>, Option<f64>)> {
    if !finite(x) {
        return None;
    }
    if x >= 9.0 {
        return airy_positive(x, true);
    }
    if x < -12.0 {
        return airy_negative(x, true);
    }
    // Ai(0) = 1 / (3^(2/3) Gamma(2/3)), Ai'(0) = -1 / (3^(1/3) Gamma(1/3)).
    airy_series(
        x,
        Dd {
            hi: 0.355_028_053_887_817_2,
            lo: 2.052_336_324_362_12e-17,
        },
        Dd {
            hi: -0.258_819_403_792_806_8,
            lo: 2.522_243_111_610_832e-17,
        },
    )
    .map(|(y, dy)| (Some(y), Some(dy)))
}

fn airy_bi_pair(x: f64) -> Option<(Option<f64>, Option<f64>)> {
    if !finite(x) {
        return None;
    }
    if x >= 9.0 {
        return airy_positive(x, false);
    }
    if x < -12.0 {
        return airy_negative(x, false);
    }
    // Bi(0) = 1 / (3^(1/6) Gamma(2/3)), Bi'(0) = 3^(1/6) / Gamma(1/3).
    airy_series(
        x,
        Dd {
            hi: 0.614_926_627_446_000_7,
            lo: 5.089_920_779_489_141_6e-17,
        },
        Dd {
            hi: 0.448_288_357_353_826_4,
            lo: -2.536_323_777_441_730_5e-17,
        },
    )
    .map(|(y, dy)| (Some(y), Some(dy)))
}

/// Asymptotic coefficient sums at `zeta = (2/3) |x|^(3/2)`
/// (DLMF 9.7): with u_0 = 1,
/// u_{k+1} = u_k (6k+1)(6k+5) / (72 (k+1)) and
/// v_0 = 1, v_k = -(6k+1)/(6k-1) u_k, returns
/// (sum (-1)^k u_k/zeta^k, sum u_k/zeta^k,
///  sum (-1)^k v_k/zeta^k, sum v_k/zeta^k,
///  E_u, O_u, E_v, O_v) where E/O split even/odd k for the
/// oscillatory side. Optimally truncated: terms decrease
/// until k ~ zeta, and at the switch points (zeta >= 18)
/// the smallest term is far below f64 epsilon.
fn airy_uv_sums(zeta: f64) -> [f64; 8] {
    let mut sums = [0.0f64; 8];
    let mut u = 1.0f64; // u_k
    let mut pow = 1.0f64; // zeta^-k
    let mut prev = f64::INFINITY;
    for k in 0..400usize {
        let term_u = u * pow;
        if term_u.abs() > prev {
            break;
        }
        prev = term_u.abs();
        let v = if k == 0 {
            1.0
        } else {
            -((6 * k + 1) as f64 / (6 * k - 1) as f64) * u
        };
        let term_v = v * pow;
        let sign = if k % 2 == 0 { 1.0 } else { -1.0 };
        sums[0] += sign * term_u;
        sums[1] += term_u;
        sums[2] += sign * term_v;
        sums[3] += term_v;
        // E = sum_j (-1)^j c_{2j} / zeta^{2j},
        // O = sum_j (-1)^j c_{2j+1} / zeta^{2j+1}.
        let eo_sign = if (k / 2) % 2 == 0 { 1.0 } else { -1.0 };
        if k % 2 == 0 {
            sums[4] += eo_sign * term_u;
            sums[6] += eo_sign * term_v;
        } else {
            sums[5] += eo_sign * term_u;
            sums[7] += eo_sign * term_v;
        }
        if term_u.abs() < 1e-19 && k > 4 {
            break;
        }
        u *= ((6 * k + 1) * (6 * k + 5)) as f64 / (72 * (k + 1)) as f64;
        pow /= zeta;
    }
    sums
}

/// Ai/Bi and derivatives for x >= 9 by the DLMF 9.7
/// asymptotic expansions. zeta and exp(+-zeta) are formed
/// in BigFloat: at x = 100 the f64 zeta rounding alone
/// (absolute ~5e-14) would cost that much relative error,
/// and exp(zeta) overflows f64 before Bi does near
/// x = 104. Past x = 110 Ai is below the subnormal floor
/// and Bi is past the overflow ceiling, so neither zeta
/// (which overflows f64 near x = 1e205) nor the exponential
/// is formed.
fn airy_positive(x: f64, ai: bool) -> Option<(Option<f64>, Option<f64>)> {
    if x > 110.0 {
        return if ai {
            Some((Some(0.0), Some(-0.0)))
        } else {
            Some((None, None))
        };
    }
    use crate::leap14::{bigfloat_exp, BigFloat};
    let prec = 256usize;
    let x_bf = BigFloat::from_f64(x, prec)?;
    let zeta_bf = x_bf
        .mul(&x_bf.sqrt()?)?
        .mul(&BigFloat::from_i64(2, prec)?)?
        .div(&BigFloat::from_i64(3, prec)?)?;
    let zeta = zeta_bf.to_f64()?;
    let sums = airy_uv_sums(zeta);
    let sqrt_pi = std::f64::consts::PI.sqrt();
    let x_quarter = x.sqrt().sqrt();
    if ai {
        let exp_neg = bigfloat_exp(&zeta_bf.neg())?;
        let y = exp_neg
            .mul(&BigFloat::from_f64(
                sums[0] / (2.0 * sqrt_pi * x_quarter),
                prec,
            )?)?
            .to_f64();
        let dy = exp_neg
            .mul(&BigFloat::from_f64(
                -x_quarter * sums[2] / (2.0 * sqrt_pi),
                prec,
            )?)?
            .to_f64();
        Some((y, dy))
    } else {
        let exp_pos = bigfloat_exp(&zeta_bf)?;
        let y = exp_pos
            .mul(&BigFloat::from_f64(sums[1] / (sqrt_pi * x_quarter), prec)?)?
            .to_f64();
        let dy = exp_pos
            .mul(&BigFloat::from_f64(x_quarter * sums[3] / sqrt_pi, prec)?)?
            .to_f64();
        Some((y, dy))
    }
}

/// Ai/Bi and derivatives for x < -12: oscillatory DLMF 9.7
/// expansions in theta = zeta + pi/4. The phase is reduced
/// modulo 2pi in BigFloat (zeta/(2pi) fractional part, as
/// in the Fresnel tail): the f64 phase spacing at
/// |x| = 1e6 is ~1.2e-7 rad against O(1) amplitudes, and
/// at |x| = 1e308 zeta needs ~1700 bits before its
/// fractional part means anything. Amplitudes |x|^(+-1/4)
/// are safe in f64 (derivatives grow only as |x|^(1/4)).
fn airy_negative(x: f64, ai: bool) -> Option<(Option<f64>, Option<f64>)> {
    use crate::leap14::{bigfloat_pi, BigFloat, FloatRounding};
    let a = -x;
    let e = a.log2().ceil() as i32;
    let prec = ((3 * e) / 2 + 220).clamp(320, 2048) as usize;
    let a_bf = BigFloat::from_f64(a, prec)?;
    let zeta_bf = a_bf
        .mul(&a_bf.sqrt()?)?
        .mul(&BigFloat::from_i64(2, prec)?)?
        .div(&BigFloat::from_i64(3, prec)?)?;
    let pi_bf = bigfloat_pi(prec)?;
    let q = zeta_bf.div(&pi_bf.mul(&BigFloat::from_i64(2, prec)?)?)?;
    // Mantissa bits of the integer part of q exactly
    // (floor(log2 q) + 1 = exponent + precision for a
    // normalised BigFloat), so rounding to that many bits
    // truncates exactly the fractional part. Any larger
    // count keeps fractional bits and shifts the phase by
    // a multiple of pi/2 (see fresnel_tail, proof22).
    let int_bits = q.exponent() + q.precision() as i32;
    // Below 54 integer bits the truncation is exact in f64
    // (and round_to refuses precisions under 8, which would
    // keep fractional bits at a just past 12).
    let q_int = if int_bits < 54 {
        BigFloat::from_f64(q.to_f64()?.trunc(), prec)?
    } else {
        q.round_to(int_bits as usize, FloatRounding::TowardZero)?
    };
    let frac = q.sub(&q_int)?;
    let theta = pi_bf
        .mul(&BigFloat::from_i64(2, prec)?)?
        .mul(&frac)?
        .add(&pi_bf.div(&BigFloat::from_i64(4, prec)?)?)?
        .to_f64()?;
    let zeta = (2.0 / 3.0) * a * a.sqrt();
    // zeta may overflow f64 for huge a; the sums are then
    // exactly their k = 0 terms (corrections ~1/zeta).
    let sums = if zeta.is_finite() {
        airy_uv_sums(zeta)
    } else {
        [1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 1.0, 0.0]
    };
    let (sin_t, cos_t) = theta.sin_cos();
    let sqrt_pi = std::f64::consts::PI.sqrt();
    let a_quarter = a.sqrt().sqrt();
    let amp = 1.0 / (sqrt_pi * a_quarter);
    let damp = a_quarter / sqrt_pi;
    let (y, dy) = if ai {
        (
            amp * (sin_t * sums[4] - cos_t * sums[5]),
            -damp * (cos_t * sums[6] + sin_t * sums[7]),
        )
    } else {
        (
            amp * (cos_t * sums[4] + sin_t * sums[5]),
            damp * (sin_t * sums[6] - cos_t * sums[7]),
        )
    };
    Some((y.is_finite().then_some(y), dy.is_finite().then_some(dy)))
}

/// Fresnel integral C(x) = ∫₀ˣ cos(π t²/2) dt: composite
/// 5-point Gauss–Legendre panels to |x| = 50, then the
/// asymptotic tail series (proof21: the old |x| <= 20 cap
/// refused ordinary values; the tail phase πx²/2 is reduced
/// in BigFloat, since the f64 phase spacing at x = 1e6 is
/// ~2e-4 rad against a 3e-7 tail).
pub fn fresnel_c(x: f64) -> Option<f64> {
    fresnel(x, true)
}

/// Fresnel integral S(x) = ∫₀ˣ sin(π t²/2) dt (see
/// [`fresnel_c`] for the regimes).
pub fn fresnel_s(x: f64) -> Option<f64> {
    fresnel(x, false)
}

fn fresnel(x: f64, cosine: bool) -> Option<f64> {
    if !finite(x) {
        return None;
    }
    if x == 0.0 {
        return Some(0.0);
    }
    let sign = x.signum();
    let a = x.abs();
    if a < 1e-3 {
        // Series regime (proof22): the quadrature panel width
        // h = a/16 underflows for subnormal a, flushing C(x)
        // to 0 although C(x) = x - pi^2 x^5/40 + ... there.
        // S(x) = pi x^3/6 - ... is formed in scaled
        // arithmetic so its subnormal boundary rounds right.
        let pi = std::f64::consts::PI;
        let v = if cosine {
            a * (1.0 - pi * pi * a.powi(4) / 40.0)
        } else {
            use crate::numeric::ScaledFloat;
            let a_sf = ScaledFloat::from_f64(a);
            // Second term -pi^3 a^7/336: omitting it cost
            // 1.75e-13 relative at a = 9.99e-4 (proof25).
            a_sf.mul(a_sf)
                .mul(a_sf)
                .mul_f64(pi / 6.0)
                .mul_f64(1.0 - pi * pi * a.powi(4) / 56.0)
                .to_f64()?
        };
        return Some(sign * v);
    }
    if a > 50.0 {
        return fresnel_tail(a, cosine).map(|v| sign * v);
    }
    // Phase derivative is pi*t; panels of width ~1/(8a) keep the
    // phase change per panel under ~pi/8 near t = a (a <= 50
    // needs at most 60k panels).
    let panels = ((a * a * 24.0).ceil() as usize).clamp(16, 60_000);
    // 5-point Gauss–Legendre nodes/weights on [-1, 1].
    const NODES: [f64; 5] = [
        -0.906_179_845_938_664,
        -0.538_469_310_105_683_1,
        0.0,
        0.538_469_310_105_683_1,
        0.906_179_845_938_664,
    ];
    const WEIGHTS: [f64; 5] = [
        0.236_926_885_056_189_1,
        0.478_628_670_499_366_5,
        0.568_888_888_888_888_9,
        0.478_628_670_499_366_5,
        0.236_926_885_056_189_1,
    ];
    let h = a / panels as f64;
    let mut total = 0.0;
    for p in 0..panels {
        let mid = (p as f64 + 0.5) * h;
        let mut panel = 0.0;
        for i in 0..5 {
            let t = mid + 0.5 * h * NODES[i];
            let phase = std::f64::consts::FRAC_PI_2 * t * t;
            panel += WEIGHTS[i] * if cosine { phase.cos() } else { phase.sin() };
        }
        total += panel * 0.5 * h;
    }
    let result = sign * total;
    if result.is_finite() {
        Some(result)
    } else {
        None
    }
}

/// Fresnel tail for `a > 50`: with theta = pi a^2 / 2,
/// C = 1/2 + f sin(theta) - g cos(theta),
/// S = 1/2 - f cos(theta) - g sin(theta), where
/// f ~ 1/(pi a) - 3/(pi^3 a^5) + 105/(pi^5 a^9) and
/// g ~ 1/(pi^2 a^3) - 15/(pi^4 a^7) + 10395/(pi^6 a^11)
/// (first omitted term ~2e-18 at a = 50). Past a ~ 1e17 the
/// whole tail is below half an ulp of 1/2 and the answer is
/// exactly 1/2 whatever the phase; below that the phase is
/// reduced modulo 2pi in BigFloat (theta/(2pi) = a^2/4
/// exactly, fractional part times 2pi).
fn fresnel_tail(a: f64, cosine: bool) -> Option<f64> {
    if a > 1e17 {
        return Some(0.5);
    }
    use crate::leap14::{bigfloat_pi, BigFloat, FloatRounding};
    let e = a.log2().ceil() as i32;
    let prec = (2 * e + 240).clamp(320, 2048) as usize;
    let a_bf = BigFloat::from_f64(a, prec)?;
    let q = a_bf.mul(&a_bf)?.div(&BigFloat::from_i64(4, prec)?)?;
    // Integer-part mantissa bits exactly (proof22): 2e kept
    // fractional bits when a sat just above a power of two,
    // shifting the tail phase by a multiple of pi/2 (C(51)
    // returned S(51)'s value).
    let int_bits = (q.exponent() + q.precision() as i32).max(8) as usize;
    let q_int = q.round_to(int_bits, FloatRounding::TowardZero)?;
    let frac = q.sub(&q_int)?;
    let theta = bigfloat_pi(prec)?
        .mul(&BigFloat::from_i64(2, prec)?)?
        .mul(&frac)?
        .to_f64()?;
    let (sin_t, cos_t) = theta.sin_cos();
    let pi = std::f64::consts::PI;
    let inv_a = 1.0 / a;
    let inv_a2 = inv_a * inv_a;
    let f = inv_a / pi
        * (1.0 - 3.0 * inv_a2 * inv_a2 / (pi * pi) + 105.0 * inv_a2.powi(4) / pi.powi(4));
    let g = inv_a * inv_a2 / (pi * pi)
        * (1.0 - 15.0 * inv_a2 * inv_a2 / (pi * pi) + 10_395.0 * inv_a2.powi(4) / pi.powi(4));
    let v = if cosine {
        0.5 + f * sin_t - g * cos_t
    } else {
        0.5 - f * cos_t - g * sin_t
    };
    v.is_finite().then_some(v)
}

/// Carlson symmetric elliptic integral RF(x, y, z), x,y,z >= 0
/// with at most one zero, by the duplication algorithm.
/// The iteration runs in scaled arithmetic: a single
/// power-of-two prescale cannot keep arguments whose
/// exponent spread exceeds the f64 range (5e-324 next to
/// 1e308) both alive, and the flushed argument changed the
/// answer.
pub fn carlson_rf(x: f64, y: f64, z: f64) -> Option<f64> {
    use crate::numeric::ScaledFloat;
    if !finite(x) || !finite(y) || !finite(z) || x < 0.0 || y < 0.0 || z < 0.0 {
        return None;
    }
    carlson_rf_scaled(
        ScaledFloat::from_f64(x),
        ScaledFloat::from_f64(y),
        ScaledFloat::from_f64(z),
    )?
    .to_f64()
}

/// Scaled-argument RF: elliptic integrals at negative `m`
/// need arguments like `1 - m = 1e308 + 1` and products
/// that overflow/underflow f64 while the result is
/// ordinary (proof23).
fn carlson_rf_scaled(
    x: crate::numeric::ScaledFloat,
    y: crate::numeric::ScaledFloat,
    z: crate::numeric::ScaledFloat,
) -> Option<crate::numeric::ScaledFloat> {
    use crate::numeric::ScaledFloat;
    if x.is_negative() || y.is_negative() || z.is_negative() {
        return None;
    }
    let zeros = [x, y, z].iter().filter(|v| v.is_zero()).count();
    if zeros > 1 {
        return None;
    }
    let (mut x, mut y, mut z) = (x, y, z);
    for _ in 0..200 {
        let (sx, sy, sz) = (x.sqrt(), y.sqrt(), z.sqrt());
        let lambda = sx.mul(sy).add(sy.mul(sz)).add(sz.mul(sx));
        x = x.add(lambda).shifted(-2);
        y = y.add(lambda).shifted(-2);
        z = z.add(lambda).shifted(-2);
        let mu = x.add(y).add(z).div_f64(3.0);
        if mu.is_zero() {
            return None;
        }
        let dev = [x, y, z]
            .iter()
            .map(|v| mu.sub(*v).div(mu).to_f64().map_or(f64::INFINITY, f64::abs))
            .fold(0.0f64, f64::max);
        if dev < 1e-15 {
            return Some(ScaledFloat::from_f64(1.0).div(mu.sqrt()));
        }
    }
    None
}

/// Carlson symmetric elliptic integral RD(x, y, z), x,y >= 0,
/// z > 0, by the duplication algorithm (scaled arithmetic,
/// as in [`carlson_rf`]).
pub fn carlson_rd(x: f64, y: f64, z: f64) -> Option<f64> {
    use crate::numeric::ScaledFloat;
    if !finite(x) || !finite(y) || !finite(z) || x < 0.0 || y < 0.0 || z <= 0.0 {
        return None;
    }
    carlson_rd_scaled(
        ScaledFloat::from_f64(x),
        ScaledFloat::from_f64(y),
        ScaledFloat::from_f64(z),
    )?
    .to_f64()
}

fn carlson_rd_scaled(
    x: crate::numeric::ScaledFloat,
    y: crate::numeric::ScaledFloat,
    z: crate::numeric::ScaledFloat,
) -> Option<crate::numeric::ScaledFloat> {
    use crate::numeric::ScaledFloat;
    if x.is_negative() || y.is_negative() || z.is_negative() || z.is_zero() {
        return None;
    }
    if x.is_zero() && y.is_zero() {
        return None;
    }
    let (mut x, mut y, mut z) = (x, y, z);
    let mut sum = ScaledFloat::zero();
    let mut factor = ScaledFloat::from_f64(1.0);
    for _ in 0..200 {
        let (sx, sy, sz) = (x.sqrt(), y.sqrt(), z.sqrt());
        let lambda = sx.mul(sy).add(sy.mul(sz)).add(sz.mul(sx));
        sum = sum.add(factor.div(sz.mul(z.add(lambda))));
        factor = factor.shifted(-2);
        x = x.add(lambda).shifted(-2);
        y = y.add(lambda).shifted(-2);
        z = z.add(lambda).shifted(-2);
        let mu = x.add(y).add(z.mul_f64(3.0)).div_f64(5.0);
        if mu.is_zero() {
            return None;
        }
        let dev = [x, y, z]
            .iter()
            .map(|v| mu.sub(*v).div(mu).to_f64().map_or(f64::INFINITY, f64::abs))
            .fold(0.0f64, f64::max);
        if dev < 1e-15 {
            return Some(sum.mul_f64(3.0).add(factor.div(mu.mul(mu.sqrt()))));
        }
    }
    None
}

/// RF and RD together in BigFloat, for the `E(m -> 1)`
/// cancellation `RF - (m/3) RD` (~19.75 against ~18.75
/// leaving `1 + 1e-15`): f64 Carlson values each carry
/// ~1e-15 absolute error there, so the difference read
/// the wrong side of 1 (proof23). Arguments are the
/// represented f64 values; only used for `0.9 < m <= 1`,
/// where every argument is in `[0, 1]`.
fn carlson_rf_rd_big(
    x: f64,
    y: f64,
    z: f64,
) -> Option<(crate::leap14::BigFloat, crate::leap14::BigFloat)> {
    use crate::leap14::BigFloat;
    let prec = 256usize;
    let bf = |v: f64| BigFloat::from_f64(v, prec);
    let (mut x, mut y, mut z) = (bf(x)?, bf(y)?, bf(z)?);
    let mut sum = BigFloat::zero(prec)?;
    let mut factor = BigFloat::one(prec)?;
    let quarter = bf(0.25)?;
    for _ in 0..200 {
        let (sx, sy, sz) = (x.sqrt()?, y.sqrt()?, z.sqrt()?);
        let lambda = sx.mul(&sy)?.add(&sy.mul(&sz)?)?.add(&sz.mul(&sx)?)?;
        sum = sum.add(&factor.div(&sz.mul(&z.add(&lambda)?)?)?)?;
        factor = factor.mul(&quarter)?;
        x = x.add(&lambda)?.mul(&quarter)?;
        y = y.add(&lambda)?.mul(&quarter)?;
        z = z.add(&lambda)?.mul(&quarter)?;
        let mu_rf = x.add(&y)?.add(&z)?.div(&bf(3.0)?)?;
        let mu_rd = x.add(&y)?.add(&z.mul(&bf(3.0)?)?)?.div(&bf(5.0)?)?;
        if mu_rf.is_zero() || mu_rd.is_zero() {
            return None;
        }
        let dev = [&x, &y, &z]
            .iter()
            .map(|v| {
                mu_rf
                    .sub(v)
                    .and_then(|d| d.div(&mu_rf))
                    .and_then(|d| d.to_f64())
                    .map_or(f64::INFINITY, f64::abs)
            })
            .fold(0.0f64, f64::max);
        if dev < 1e-30 {
            let rf = BigFloat::one(prec)?.div(&mu_rf.sqrt()?)?;
            let rd = sum
                .mul(&bf(3.0)?)?
                .add(&factor.div(&mu_rd.mul(&mu_rd.sqrt()?)?)?)?;
            return Some((rf, rd));
        }
    }
    None
}

/// Complete elliptic integral of the first kind K(m),
/// parameter `m = k² < 1` (negative `m` included, proof23:
/// K(-1) = 1.311..., K(-1e308) = 3.56e-152), via Carlson
/// RF: K(m) = RF(0, 1-m, 1) in scaled arithmetic.
pub fn elliptic_k(m: f64) -> Option<f64> {
    use crate::numeric::ScaledFloat;
    if !finite(m) || m >= 1.0 {
        return None;
    }
    carlson_rf_scaled(
        ScaledFloat::zero(),
        ScaledFloat::from_f64(1.0).sub(ScaledFloat::from_f64(m)),
        ScaledFloat::from_f64(1.0),
    )?
    .to_f64()
}

/// Complete elliptic integral of the second kind E(m),
/// `m <= 1` (negative `m` included: E(-1e308) = 1e154),
/// via Carlson RF/RD; BigFloat near `m = 1`, where the
/// RF/RD difference cancels (proof23).
pub fn elliptic_e(m: f64) -> Option<f64> {
    use crate::numeric::ScaledFloat;
    if !finite(m) || m > 1.0 {
        return None;
    }
    if m == 1.0 {
        return Some(1.0);
    }
    if m > 0.9 {
        use crate::leap14::BigFloat;
        let prec = 256usize;
        let (rf, rd) = carlson_rf_rd_big(0.0, 1.0 - m, 1.0)?;
        return rf
            .sub(
                &BigFloat::from_f64(m, prec)?
                    .div(&BigFloat::from_i64(3, prec)?)?
                    .mul(&rd)?,
            )?
            .to_f64();
    }
    let y = ScaledFloat::from_f64(1.0).sub(ScaledFloat::from_f64(m));
    let rf = carlson_rf_scaled(ScaledFloat::zero(), y, ScaledFloat::from_f64(1.0))?;
    let rd = carlson_rd_scaled(ScaledFloat::zero(), y, ScaledFloat::from_f64(1.0))?;
    rf.sub(ScaledFloat::from_f64(m).div_f64(3.0).mul(rd))
        .to_f64()
}

/// Reduce `phi` by whole periods of pi in BigFloat,
/// returning `(periods, sin(reduced), cos(reduced)^2)`.
/// The f64 reduction `phi - round(phi/pi) * pi` carries
/// ~1e-8 of angle error at `phi ~ 3e8`, which the F
/// integrand `1/sqrt(1-m)` amplifies into whole units as
/// `m -> 1` (proof23). Near `|reduced| = pi/2` the cosine
/// comes from `delta = pi/2 - |reduced|` formed in
/// BigFloat, so `cos^2` keeps relative accuracy where
/// `(1-m) + m cos^2` is dominated by it.
fn elliptic_reduce(phi: f64) -> Option<(crate::leap14::BigFloat, usize, f64, f64)> {
    use crate::leap14::{bigfloat_pi, BigFloat, FloatRounding};
    let e = phi.abs().log2().ceil() as i32;
    let prec = (e + 220).clamp(320, 2048) as usize;
    let pi = bigfloat_pi(prec)?;
    let phi_bf = BigFloat::from_f64(phi, prec)?;
    let q = phi_bf.div(&pi)?;
    let int_bits = q.exponent() + q.precision() as i32;
    let periods = if int_bits < 8 {
        BigFloat::from_f64(q.to_f64()?.round(), prec)?
    } else {
        q.round_to(int_bits as usize, FloatRounding::NearestEven)?
    };
    let reduced_bf = phi_bf.sub(&periods.mul(&pi)?)?;
    let reduced = reduced_bf.to_f64()?;
    let (s, c2) = if reduced.abs() > 0.7 {
        // delta = pi/2 - |reduced| in [0, pi/4].
        let delta = pi
            .div(&BigFloat::from_i64(2, prec)?)?
            .sub(&reduced_bf.abs())?
            .to_f64()?;
        let sign = if reduced < 0.0 { -1.0 } else { 1.0 };
        (sign * delta.cos(), delta.sin().powi(2))
    } else {
        (reduced.sin(), reduced.cos().powi(2))
    };
    Some((periods, prec, s, c2))
}

/// Assemble `reduced_part + periods * 2 * complete` in
/// BigFloat so the period term does not round before the
/// (possibly cancelling) reduced part is added.
fn elliptic_assemble(
    periods: &crate::leap14::BigFloat,
    prec: usize,
    reduced_part: f64,
    complete: f64,
) -> Option<f64> {
    use crate::leap14::BigFloat;
    if periods.is_zero() {
        return finite(reduced_part).then_some(reduced_part);
    }
    periods
        .mul(&BigFloat::from_i64(2, prec)?)?
        .mul(&BigFloat::from_f64(complete, prec)?)?
        .add(&BigFloat::from_f64(reduced_part, prec)?)?
        .to_f64()
}

/// Incomplete elliptic integral of the first kind F(φ | m),
/// `m < 1` (negative `m` included) or `m = 1` on
/// `|φ| <= pi/2`, any finite φ (reduced by periodicity
/// in BigFloat, proof23).
pub fn elliptic_f(phi: f64, m: f64) -> Option<f64> {
    use crate::numeric::ScaledFloat;
    if !finite(phi) || !finite(m) || m > 1.0 {
        return None;
    }
    if m == 0.0 {
        return Some(phi);
    }
    if m == 1.0 {
        // F(phi | 1) = atanh(sin phi), divergent only at true
        // |phi| = pi/2. Represented pi/2 lies below true pi/2,
        // so F(pi/2, 1) = 38.025... is finite (proof22); one
        // ulp above represented pi/2 the integral diverges.
        if phi.abs() > std::f64::consts::FRAC_PI_2 {
            return None;
        }
        let s = phi.sin();
        let result = s.signum() * (s.abs().ln_1p() - phi.cos().abs().ln());
        return finite(result).then_some(result);
    }
    let (periods, prec, s, c2) = elliptic_reduce(phi)?;
    // 1 - m sin^2: for m in [0, 1) the (1 - m) + m cos^2
    // form avoids cancellation; for m < 0 that form loses
    // sin^2 entirely when cos^2 rounds to 1 (small phi)
    // while |m| sin^2 >> 1, cancelling y to 0 in
    // ScaledFloat (F(1e-8, -1e308) read 1.57e-8 for
    // 3.37e-152, proof24), so form 1 - m s^2 directly.
    let y = if m < 0.0 {
        ScaledFloat::from_f64(1.0).sub(ScaledFloat::from_f64(m).mul_f64(s).mul_f64(s))
    } else {
        ScaledFloat::from_f64(1.0)
            .sub(ScaledFloat::from_f64(m))
            .add(ScaledFloat::from_f64(m).mul_f64(c2))
    };
    let rf = carlson_rf_scaled(ScaledFloat::from_f64(c2), y, ScaledFloat::from_f64(1.0))?;
    let reduced_part = ScaledFloat::from_f64(s).mul(rf).to_f64()?;
    elliptic_assemble(&periods, prec, reduced_part, elliptic_k(m)?)
}

/// Incomplete elliptic integral of the second kind
/// E(φ | m), `m <= 1` (negative `m` included), any finite
/// φ (reduced by periodicity in BigFloat, proof23).
pub fn elliptic_e_incomplete(phi: f64, m: f64) -> Option<f64> {
    use crate::numeric::ScaledFloat;
    if !finite(phi) || !finite(m) || m > 1.0 {
        return None;
    }
    if m == 0.0 {
        return Some(phi);
    }
    let (periods, prec, s, c2) = elliptic_reduce(phi)?;
    let reduced_part = if m == 1.0 {
        // Integral of |cos| over the reduced interval.
        s
    } else if m > 0.9 {
        // Same RF/RD cancellation as elliptic_e.
        use crate::leap14::BigFloat;
        let bprec = 256usize;
        let y = (1.0 - m) + m * c2;
        let (rf, rd) = carlson_rf_rd_big(c2, y, 1.0)?;
        let s_bf = BigFloat::from_f64(s, bprec)?;
        s_bf.mul(&rf)?
            .sub(
                &BigFloat::from_f64(m, bprec)?
                    .mul(&s_bf)?
                    .mul(&s_bf)?
                    .mul(&s_bf)?
                    .div(&BigFloat::from_i64(3, bprec)?)?
                    .mul(&rd)?,
            )?
            .to_f64()?
    } else {
        // y as in elliptic_f (proof24 small-phi negative-m).
        let y = if m < 0.0 {
            ScaledFloat::from_f64(1.0).sub(ScaledFloat::from_f64(m).mul_f64(s).mul_f64(s))
        } else {
            ScaledFloat::from_f64(1.0)
                .sub(ScaledFloat::from_f64(m))
                .add(ScaledFloat::from_f64(m).mul_f64(c2))
        };
        let rf = carlson_rf_scaled(ScaledFloat::from_f64(c2), y, ScaledFloat::from_f64(1.0))?;
        let rd = carlson_rd_scaled(ScaledFloat::from_f64(c2), y, ScaledFloat::from_f64(1.0))?;
        ScaledFloat::from_f64(s)
            .mul(rf)
            .sub(
                ScaledFloat::from_f64(m)
                    .mul_f64(s)
                    .mul_f64(s)
                    .mul_f64(s)
                    .div_f64(3.0)
                    .mul(rd),
            )
            .to_f64()?
    };
    elliptic_assemble(&periods, prec, reduced_part, elliptic_e(m)?)
}

/// Hurwitz zeta ζ(s, a) for `s > 1`, `a > 0`, by Euler–Maclaurin
/// summation with Bernoulli corrections through B₁₀. No
/// magnitude caps (proof22: zeta(201, 1) = 1, zeta(2, 1e7)
/// and zeta(1.5, 1e308) are ordinary; overflow of the true
/// value still refuses via the finiteness check).
pub fn hurwitz_zeta(s: f64, a: f64) -> Option<f64> {
    if !finite(s) || !finite(a) || s <= 1.0 || a <= 0.0 {
        return None;
    }
    const N: usize = 64;
    let mut total = 0.0;
    for n in 0..N {
        total += (n as f64 + a).powf(-s);
    }
    let t = N as f64 + a;
    total += t.powf(1.0 - s) / (s - 1.0) + 0.5 * t.powf(-s);
    // Bernoulli numbers B2..B10.
    const BERNOULLI: [f64; 5] = [1.0 / 6.0, -1.0 / 30.0, 1.0 / 42.0, -1.0 / 30.0, 5.0 / 66.0];
    let mut rising = 1.0; // s (s+1) ... (s+2k-2)
    let mut factorial = 1.0;
    for (k, &b) in BERNOULLI.iter().enumerate() {
        let k = k + 1; // term uses B_{2k}
        if k == 1 {
            rising *= s;
        } else {
            rising *= (s + (2 * k - 3) as f64) * (s + (2 * k - 2) as f64);
        }
        factorial *= ((2 * k - 1) * (2 * k)) as f64;
        // At huge s the rising product overflows while the
        // t^(-s-...) factor underflows to 0; skip the term
        // instead of forming inf * 0 = NaN (proof22).
        let tail = t.powf(-s - (2 * k - 1) as f64);
        if tail != 0.0 {
            total += b / factorial * rising * tail;
        }
    }
    if total.is_finite() {
        Some(total)
    } else {
        None
    }
}

/// Dirichlet eta η(s) = Σ (-1)^(n-1) n^(-s) for `s > 0`
/// (η(1) = ln 2), by Borwein's accelerated alternating series.
/// No upper cap: eta(s) -> 1 as s -> infinity (proof22).
pub fn dirichlet_eta(s: f64) -> Option<f64> {
    if !finite(s) || s <= 0.0 {
        return None;
    }
    if s > 1.0 {
        // η(s) = (1 - 2^(1-s)) ζ(s), with ζ = Hurwitz at a = 1.
        let zeta = hurwitz_zeta(s, 1.0)?;
        // -expm1((1-s) ln 2): 1 - 2^(1-s) cancelled just
        // above s = 1 (~2e-5 relative error at s-1 = 1e-12).
        let result = (-((1.0 - s) * std::f64::consts::LN_2).exp_m1()) * zeta;
        return if result.is_finite() {
            Some(result)
        } else {
            None
        };
    }
    // Borwein: d_k = Σ_{i=0}^k C(n, i) ... with n = 48 the
    // truncation error is far below f64 epsilon for s in (0, 1].
    const N: usize = 48;
    // d_k = sum_{i=0}^k binom(N, i); compute binom iteratively.
    let mut binom = 1.0f64; // C(N, 0)
    let mut d = Vec::with_capacity(N + 1);
    let mut running = 0.0;
    for k in 0..=N {
        if k > 0 {
            binom *= (N - k + 1) as f64 / k as f64;
        }
        running += binom;
        d.push(running);
    }
    let d_n = d[N];
    let mut total = 0.0;
    for k in 0..N {
        let term = (d[k] - d_n) / ((k + 1) as f64).powf(s);
        if k % 2 == 0 {
            total += term;
        } else {
            total -= term;
        }
    }
    let result = -total / d_n;
    if result.is_finite() {
        Some(result)
    } else {
        None
    }
}

/// Spherical Bessel function of the first kind j_n(x),
/// `n <= 65536` (any finite x; proof21 lifted the |x| <= 1e4,
/// proof23 the order cap 128 -> 4096, proof24 4096 ->
/// 65536: j_65536(65536) is an ordinary O(1/x) value and
/// every regime below is O(n), at most ~131k recurrence
/// steps)
/// cap — past it n << x and upward recurrence from the
/// closed forms is stable, down to subnormal results at
/// x ~ 1e308), by downward (Miller) recurrence normalised
/// against whichever of j_0(x) = sin(x)/x and the j_1 closed
/// form is larger (normalising against j_0 alone inherited
/// its cancellation near sin x = 0: j_2(pi) read 0.210
/// against the true 0.304).
pub fn spherical_bessel_j(n: usize, x: f64) -> Option<f64> {
    if n > MAX_BESSEL_ORDER || !finite(x) {
        return None;
    }
    if x == 0.0 {
        return Some(if n == 0 { 1.0 } else { 0.0 });
    }
    let sign = if x < 0.0 && n % 2 == 1 { -1.0 } else { 1.0 };
    let x = x.abs();
    if x <= 1.0 {
        // Power series j_n = x^n/(2n+1)!! * (1 - x^2/(2(2n+3))
        // + ...): the closed forms cancel/overflow at tiny x
        // (j_1(5e-324) was NaN, not ~0).
        let mut lead = if n == 0 { 1.0 } else { x / 3.0 };
        for k in 2..=n {
            lead *= x / (2 * k + 1) as f64;
        }
        let mut factor = 1.0;
        let mut term = 1.0;
        for m in 1..100usize {
            term *= -x * x / (2.0 * m as f64 * (2 * n + 2 * m + 1) as f64);
            factor += term;
            if term.abs() < 1e-18 {
                break;
            }
        }
        let result = sign * lead * factor;
        return if result.is_finite() {
            Some(result)
        } else {
            None
        };
    }
    if n == 0 {
        return Some(sign * x.sin() / x);
    }
    if n == 1 {
        // Closed form; Miller normalisation loses ~1e-8
        // absolute at large x.
        return Some(sign * (x.sin() / (x * x) - x.cos() / x));
    }
    if (n as f64) <= x {
        // Upward recurrence from the j0/j1 closed forms is
        // stable in this regime and avoids the Miller
        // recurrence's ~x-step rounding accumulation
        // (j_2(100 pi) was 7e-8 off after 346 steps).
        let mut j_prev = x.sin() / x;
        let mut j_cur = x.sin() / (x * x) - x.cos() / x;
        for k in 1..n {
            let j_next = (2 * k + 1) as f64 / x * j_cur - j_prev;
            j_prev = j_cur;
            j_cur = j_next;
        }
        let result = sign * j_cur;
        return if result.is_finite() {
            Some(result)
        } else {
            None
        };
    }
    // Start well above n and x so the downward recurrence has
    // converged by the time it reaches n.
    // Start above both n and x: capping the x term at 200
    // left the recurrence unconverged for large x
    // (j_5(500) had the wrong sign). This branch has
    // n > x, so x < 65536 here and this is ~131k cheap steps.
    let start = n + 30 + x as usize;
    let mut j_next = 0.0; // j_{k+1}
    let mut j_cur = 1.0; // j_k (unnormalised)
    let mut j_n = 0.0;
    let mut j_0 = 0.0;
    let mut j_1 = 0.0;
    for k in (0..=start).rev() {
        if k == n {
            j_n = j_cur;
        }
        if k == 1 {
            j_1 = j_cur;
        }
        if k == 0 {
            j_0 = j_cur;
            break;
        }
        let j_prev = (2 * k + 1) as f64 / x * j_cur - j_next;
        j_next = j_cur;
        j_cur = j_prev;
        // Rescale to avoid overflow for small x.
        if j_cur.abs() > 1e200 {
            j_cur *= 1e-200;
            j_next *= 1e-200;
            j_n *= 1e-200;
            j_1 *= 1e-200;
        }
    }
    let j0_true = x.sin() / x;
    let j1_true = x.sin() / (x * x) - x.cos() / x;
    let (ref_unnorm, ref_true) = if j0_true.abs() >= j1_true.abs() {
        (j_0, j0_true)
    } else {
        (j_1, j1_true)
    };
    if ref_unnorm == 0.0 || !ref_unnorm.is_finite() {
        return None;
    }
    let result = sign * j_n * (ref_true / ref_unnorm);
    if result.is_finite() {
        Some(result)
    } else {
        None
    }
}

/// Spherical Bessel function of the second kind y_n(x), x ≠ 0
/// (any finite x, proof21), by upward recurrence (stable
/// for y).
pub fn spherical_bessel_y(n: usize, x: f64) -> Option<f64> {
    if n > MAX_BESSEL_ORDER || !finite(x) || x == 0.0 {
        return None;
    }
    let sign = if x < 0.0 {
        if n % 2 == 0 {
            -1.0
        } else {
            1.0
        }
    } else {
        1.0
    };
    let x = x.abs();
    let mut y_prev = -x.cos() / x; // y_0
    if n == 0 {
        // y_0(5e-324) overflows: None, not Some(-inf).
        let r = sign * y_prev;
        return if r.is_finite() { Some(r) } else { None };
    }
    let mut y_cur = -x.cos() / (x * x) - x.sin() / x; // y_1
    if n == 1 {
        let r = sign * y_cur;
        return if r.is_finite() { Some(r) } else { None };
    }
    for k in 1..n {
        let y_next = (2 * k + 1) as f64 / x * y_cur - y_prev;
        y_prev = y_cur;
        y_cur = y_next;
        if !y_cur.is_finite() {
            return None;
        }
    }
    let result = sign * y_cur;
    if result.is_finite() {
        Some(result)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Interior-point LP (Mehrotra) and NNLS (Lawson–Hanson)
// ---------------------------------------------------------------------------

/// Result of an interior-point LP solve.
#[derive(Debug, Clone, PartialEq)]
pub struct InteriorPointResult {
    /// Optimal primal variables.
    pub x: Vec<f64>,
    /// Objective value `cᵀx`.
    pub objective: f64,
    /// Dual variables for the equality rows.
    pub duals: Vec<f64>,
    /// Final duality gap `xᵀs`.
    pub duality_gap: f64,
    /// Predictor–corrector iterations performed.
    pub iterations: usize,
}

fn cholesky_solve(matrix: &[Vec<f64>], rhs: &[f64]) -> Option<Vec<f64>> {
    let n = rhs.len();
    if matrix.len() != n || matrix.iter().any(|r| r.len() != n) {
        return None;
    }
    // Try plain, then with escalating diagonal jitter: the
    // normal matrix A Θ Aᵀ is SPD in exact arithmetic but can
    // be numerically singular near the optimum.
    for jitter_exp in [None, Some(-12), Some(-10), Some(-8), Some(-6)] {
        let jitter = jitter_exp.map_or(0.0, |e| 10f64.powi(e));
        let mut l = vec![vec![0.0; n]; n];
        let mut ok = true;
        for i in 0..n {
            for j in 0..=i {
                let mut sum = matrix[i][j] + if i == j { jitter } else { 0.0 };
                for k in 0..j {
                    sum -= l[i][k] * l[j][k];
                }
                if i == j {
                    if sum <= 0.0 || !sum.is_finite() {
                        ok = false;
                        break;
                    }
                    l[i][j] = sum.sqrt();
                } else {
                    l[i][j] = sum / l[j][j];
                }
            }
            if !ok {
                break;
            }
        }
        if !ok {
            continue;
        }
        let mut y = vec![0.0; n];
        for i in 0..n {
            let mut sum = rhs[i];
            for k in 0..i {
                sum -= l[i][k] * y[k];
            }
            y[i] = sum / l[i][i];
        }
        let mut x = vec![0.0; n];
        for i in (0..n).rev() {
            let mut sum = y[i];
            for k in i + 1..n {
                sum -= l[k][i] * x[k];
            }
            x[i] = sum / l[i][i];
        }
        if all_finite(&x) {
            return Some(x);
        }
    }
    None
}

/// Solve `min cᵀx` subject to `Ax = b`, `x >= 0` by a primal–dual
/// interior-point method with Mehrotra's predictor–corrector.
/// Returns `None` for malformed input and for programs that are
/// infeasible, unbounded, or too ill-conditioned to certify
/// (residuals and gap below 1e-8 relative) within the iteration
/// cap — it never returns an uncertified point as optimal.
pub fn interior_point_lp(c: &[f64], a: &[Vec<f64>], b: &[f64]) -> Option<InteriorPointResult> {
    let n = c.len();
    let m = a.len();
    if n == 0 || n > MAX_IP_VARIABLES || m == 0 || m > MAX_IP_CONSTRAINTS || b.len() != m {
        return None;
    }
    if a.iter().any(|row| row.len() != n || !all_finite(row)) || !all_finite(c) || !all_finite(b) {
        return None;
    }
    charge(MAX_IP_WORK, m, n)?;
    charge(MAX_IP_WORK, m * m, n)?;
    // Normal-matrix builder: A Θ Aᵀ for diagonal Θ.
    let normal = |theta: &[f64]| -> Vec<Vec<f64>> {
        let mut out = vec![vec![0.0; m]; m];
        for i in 0..m {
            for j in 0..=i {
                let mut sum = 0.0;
                for k in 0..n {
                    sum += a[i][k] * theta[k] * a[j][k];
                }
                out[i][j] = sum;
                out[j][i] = sum;
            }
        }
        out
    };
    let matvec_a = |x: &[f64]| -> Vec<f64> {
        a.iter()
            .map(|row| row.iter().zip(x).map(|(aij, xj)| aij * xj).sum())
            .collect()
    };
    let matvec_at = |y: &[f64]| -> Vec<f64> {
        (0..n)
            .map(|k| (0..m).map(|i| a[i][k] * y[i]).sum())
            .collect()
    };
    // Starting point: least-squares-ish x0 = Aᵀ(AAᵀ)⁻¹b shifted
    // into the interior; likewise y0, s0 from c.
    let identity_theta = vec![1.0; n];
    let aat = normal(&identity_theta);
    let y_b = cholesky_solve(&aat, b)?;
    let mut x = matvec_at(&y_b);
    let y_c = cholesky_solve(&aat, &matvec_a(c))?;
    let mut y = y_c;
    let aty = matvec_at(&y);
    let mut s: Vec<f64> = c.iter().zip(&aty).map(|(ci, v)| ci - v).collect();
    let shift = |v: &mut [f64]| {
        let min = v.iter().copied().fold(f64::INFINITY, f64::min);
        let delta = if min < 1.0 { 1.0 - min } else { 0.0 };
        for vi in v.iter_mut() {
            *vi += delta;
        }
    };
    shift(&mut x);
    shift(&mut s);
    if !all_finite(&x) || !all_finite(&s) {
        return None;
    }
    let b_norm = 1.0 + b.iter().map(|v| v.abs()).fold(0.0, f64::max);
    let c_norm = 1.0 + c.iter().map(|v| v.abs()).fold(0.0, f64::max);
    for iteration in 0..200usize {
        let ax = matvec_a(&x);
        let rp: Vec<f64> = b.iter().zip(&ax).map(|(bi, v)| bi - v).collect();
        let aty = matvec_at(&y);
        let rd: Vec<f64> = (0..n).map(|k| c[k] - aty[k] - s[k]).collect();
        let mu: f64 = x.iter().zip(&s).map(|(xi, si)| xi * si).sum::<f64>() / n as f64;
        let rp_inf = rp.iter().map(|v| v.abs()).fold(0.0, f64::max);
        let rd_inf = rd.iter().map(|v| v.abs()).fold(0.0, f64::max);
        if rp_inf / b_norm < 1e-10 && rd_inf / c_norm < 1e-10 && mu < 1e-11 {
            let objective: f64 = c.iter().zip(&x).map(|(ci, xi)| ci * xi).sum();
            if !objective.is_finite() {
                return None;
            }
            return Some(InteriorPointResult {
                x,
                objective,
                duals: y,
                duality_gap: mu * n as f64,
                iterations: iteration,
            });
        }
        // One predictor–corrector step. Directions solve
        //   A dx = rp,  Aᵀ dy + ds = rd,  S dx + X ds = rhs_c
        // via dx = Θ(Aᵀdy - rd) + X⁻¹rhs_c with Θ = X/S, giving
        // (A Θ Aᵀ) dy = rp - A(X⁻¹rhs_c - Θ rd).
        let theta: Vec<f64> = x.iter().zip(&s).map(|(xi, si)| xi / si).collect();
        if !all_finite(&theta) {
            return None;
        }
        let normal_matrix = normal(&theta);
        let direction = |rhs_c: &[f64]| -> Option<(Vec<f64>, Vec<f64>, Vec<f64>)> {
            let inner: Vec<f64> = (0..n).map(|k| rhs_c[k] / s[k] - theta[k] * rd[k]).collect();
            let a_inner = matvec_a(&inner);
            let rhs: Vec<f64> = rp.iter().zip(&a_inner).map(|(r, v)| r - v).collect();
            let dy = cholesky_solve(&normal_matrix, &rhs)?;
            let atdy = matvec_at(&dy);
            let ds: Vec<f64> = (0..n).map(|k| rd[k] - atdy[k]).collect();
            let dx: Vec<f64> = (0..n).map(|k| (rhs_c[k] - x[k] * ds[k]) / s[k]).collect();
            if all_finite(&dx) && all_finite(&dy) && all_finite(&ds) {
                Some((dx, dy, ds))
            } else {
                None
            }
        };
        let step_to_boundary = |v: &[f64], dv: &[f64]| -> f64 {
            let mut alpha = 1.0f64;
            for k in 0..n {
                if dv[k] < 0.0 {
                    alpha = alpha.min(-v[k] / dv[k]);
                }
            }
            alpha
        };
        // Affine (predictor) direction.
        let rhs_aff: Vec<f64> = x.iter().zip(&s).map(|(xi, si)| -xi * si).collect();
        let (dx_aff, _dy_aff, ds_aff) = direction(&rhs_aff)?;
        let alpha_pri_aff = step_to_boundary(&x, &dx_aff);
        let alpha_dua_aff = step_to_boundary(&s, &ds_aff);
        let mu_aff: f64 = (0..n)
            .map(|k| (x[k] + alpha_pri_aff * dx_aff[k]) * (s[k] + alpha_dua_aff * ds_aff[k]))
            .sum::<f64>()
            / n as f64;
        if !mu_aff.is_finite() || mu <= 0.0 {
            return None;
        }
        let sigma = (mu_aff / mu).powi(3).clamp(0.0, 1.0);
        // Corrector with Mehrotra centering.
        let rhs_cor: Vec<f64> = (0..n)
            .map(|k| -x[k] * s[k] - dx_aff[k] * ds_aff[k] + sigma * mu)
            .collect();
        let (dx, dy, ds) = direction(&rhs_cor)?;
        let eta = 0.99;
        let alpha_pri = (eta * step_to_boundary(&x, &dx)).min(1.0);
        let alpha_dua = (eta * step_to_boundary(&s, &ds)).min(1.0);
        if alpha_pri <= 0.0 || alpha_dua <= 0.0 {
            return None;
        }
        for k in 0..n {
            x[k] += alpha_pri * dx[k];
            s[k] += alpha_dua * ds[k];
        }
        for i in 0..m {
            y[i] += alpha_dua * dy[i];
        }
        if !all_finite(&x) || !all_finite(&s) || !all_finite(&y) {
            return None;
        }
        // Divergence guard: infeasible/unbounded programs drive
        // iterates to enormous magnitudes.
        if x.iter().chain(&s).any(|v| v.abs() > 1e14) {
            return None;
        }
    }
    None
}

/// Maximisation form: `max cᵀx` subject to `Ax <= b`, `x >= 0`,
/// with `b >= 0`, solved by adding slack variables and calling
/// [`interior_point_lp`]. Returns the primal optimum only.
pub fn interior_point_lp_max(c: &[f64], a: &[Vec<f64>], b: &[f64]) -> Option<InteriorPointResult> {
    let n = c.len();
    let m = a.len();
    if b.iter().any(|v| !finite(*v) || *v < 0.0) {
        return None;
    }
    let mut c_std: Vec<f64> = c.iter().map(|v| -v).collect();
    c_std.resize(n + m, 0.0);
    let mut a_std: Vec<Vec<f64>> = Vec::with_capacity(m);
    for (i, row) in a.iter().enumerate() {
        if row.len() != n {
            return None;
        }
        let mut r = row.clone();
        r.resize(n + m, 0.0);
        r[n + i] = 1.0;
        a_std.push(r);
    }
    let mut result = interior_point_lp(&c_std, &a_std, b)?;
    result.x.truncate(n);
    result.objective = -result.objective;
    Some(result)
}

/// Non-negative least squares `min ||Ax - b||₂`, `x >= 0`, by
/// the Lawson–Hanson active-set method. Returns `(x, residual
/// norm)`.
pub fn nnls(a: &[Vec<f64>], b: &[f64]) -> Option<(Vec<f64>, f64)> {
    let m = a.len();
    if m == 0 || m > MAX_IP_CONSTRAINTS * 2 || b.len() != m || !all_finite(b) {
        return None;
    }
    let n = a[0].len();
    if n == 0 || n > MAX_IP_VARIABLES || a.iter().any(|r| r.len() != n || !all_finite(r)) {
        return None;
    }
    charge(MAX_IP_WORK, m * n, n)?;
    // Scale A and b by a common factor (x is unchanged,
    // the residual norm scales back): the absolute gradient
    // threshold and Gram squares otherwise refuse or
    // overflow at tiny/huge scales.
    let scale = a
        .iter()
        .flatten()
        .chain(b.iter())
        .fold(0.0_f64, |acc, v| acc.max(v.abs()));
    if scale == 0.0 {
        return Some((vec![0.0; n], 0.0));
    }
    let a_owned: Vec<Vec<f64>> = a
        .iter()
        .map(|row| row.iter().map(|v| v / scale).collect())
        .collect();
    let b_owned: Vec<f64> = b.iter().map(|v| v / scale).collect();
    let (a, b) = (&a_owned[..], &b_owned[..]);
    let column = |j: usize| -> Vec<f64> { a.iter().map(|row| row[j]).collect() };
    let solve_passive = |passive: &[bool]| -> Option<Vec<f64>> {
        // Least squares on passive columns via normal equations.
        let idx: Vec<usize> = (0..n).filter(|&j| passive[j]).collect();
        let p = idx.len();
        let mut gram = vec![vec![0.0; p]; p];
        let mut rhs = vec![0.0; p];
        for (ii, &ji) in idx.iter().enumerate() {
            let ci = column(ji);
            rhs[ii] = ci.iter().zip(b).map(|(u, v)| u * v).sum();
            for (jj, &jj_idx) in idx.iter().enumerate().take(ii + 1) {
                let cj = column(jj_idx);
                let dot: f64 = ci.iter().zip(&cj).map(|(u, v)| u * v).sum();
                gram[ii][jj] = dot;
                gram[jj][ii] = dot;
            }
        }
        let sol = cholesky_solve(&gram, &rhs)?;
        let mut z = vec![0.0; n];
        for (ii, &ji) in idx.iter().enumerate() {
            z[ji] = sol[ii];
        }
        Some(z)
    };
    let mut x = vec![0.0; n];
    let mut passive = vec![false; n];
    // Outer iterations each add one variable; inner iterations
    // each remove one. Both are hard-capped.
    for _outer in 0..(3 * n + 3) {
        // Gradient w = Aᵀ(b - Ax); stop when no inactive
        // variable wants to enter.
        let residual: Vec<f64> = (0..m)
            .map(|i| b[i] - a[i].iter().zip(&x).map(|(aij, xj)| aij * xj).sum::<f64>())
            .collect();
        let mut best_j: Option<usize> = None;
        let w_scale = (0..n)
            .map(|j| (0..m).map(|i| a[i][j] * b[i]).sum::<f64>().abs())
            .fold(0.0_f64, f64::max);
        let mut best_w = 1e-12 * w_scale;
        for j in 0..n {
            if passive[j] {
                continue;
            }
            let w: f64 = (0..m).map(|i| a[i][j] * residual[i]).sum();
            if w > best_w {
                best_w = w;
                best_j = Some(j);
            }
        }
        let Some(j) = best_j else {
            let norm = residual.iter().fold(0.0_f64, |acc, r| acc.hypot(*r)) * scale;
            return if norm.is_finite() && x.iter().all(|v| v.is_finite()) {
                Some((x, norm))
            } else {
                None
            };
        };
        passive[j] = true;
        for _inner in 0..(3 * n + 3) {
            let z = solve_passive(&passive)?;
            if (0..n).all(|k| !passive[k] || z[k] > 0.0) {
                x = z;
                break;
            }
            // Move toward z until the first passive variable
            // hits zero, then deactivate it.
            let mut alpha = 1.0f64;
            for k in 0..n {
                if passive[k] && z[k] <= 0.0 && x[k] > z[k] {
                    alpha = alpha.min(x[k] / (x[k] - z[k]));
                }
            }
            let x_scale = x.iter().fold(0.0_f64, |acc, v| acc.max(v.abs()));
            for k in 0..n {
                x[k] += alpha * (z[k] - x[k]);
                if passive[k] && x[k] <= 1e-14 * x_scale {
                    x[k] = 0.0;
                    passive[k] = false;
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Exact combinatorics and scheduling / packing
// ---------------------------------------------------------------------------

fn adjacency_bitsets(n: usize, edges: &[(usize, usize)]) -> Option<Vec<Vec<u64>>> {
    if n > MAX_EXACT_VERTICES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    let words = n.div_ceil(64).max(1);
    let mut adj = vec![vec![0u64; words]; n];
    for &(u, v) in edges {
        if u >= n || v >= n {
            return None;
        }
        if u == v {
            continue;
        }
        adj[u][v / 64] |= 1u64 << (v % 64);
        adj[v][u / 64] |= 1u64 << (u % 64);
    }
    Some(adj)
}

fn bitset_contains(set: &[u64], v: usize) -> bool {
    set[v / 64] >> (v % 64) & 1 == 1
}

/// Maximum clique by Tomita-style branch-and-bound with greedy
/// colouring bounds. Returns the clique vertices (sorted).
/// Refuses (`None`) beyond the vertex cap or node budget rather
/// than returning a suboptimal clique.
pub fn maximum_clique(n: usize, edges: &[(usize, usize)]) -> Option<Vec<usize>> {
    if n == 0 {
        // Edges on an empty vertex set are invalid, not ignored.
        return edges.is_empty().then_some(Vec::new());
    }
    let adj = adjacency_bitsets(n, edges)?;
    // Greedy colouring of a candidate list gives per-vertex
    // colour bounds for pruning (Tomita MCQ).
    fn colour_sort(candidates: &mut Vec<usize>, adj: &[Vec<u64>]) -> Vec<usize> {
        let mut colours = vec![0usize; candidates.len()];
        let mut colour_classes: Vec<Vec<usize>> = Vec::new();
        for i in 0..candidates.len() {
            let v = candidates[i];
            let mut c = 0;
            loop {
                if c == colour_classes.len() {
                    colour_classes.push(Vec::new());
                }
                if colour_classes[c]
                    .iter()
                    .all(|&u| !bitset_contains(&adj[v], u))
                {
                    colour_classes[c].push(v);
                    colours[i] = c + 1;
                    break;
                }
                c += 1;
            }
        }
        // Reorder candidates by colour ascending (stable), and
        // return matching colour numbers.
        let mut order: Vec<usize> = (0..candidates.len()).collect();
        order.sort_by_key(|&i| colours[i]);
        let sorted: Vec<usize> = order.iter().map(|&i| candidates[i]).collect();
        let sorted_colours: Vec<usize> = order.iter().map(|&i| colours[i]).collect();
        *candidates = sorted;
        sorted_colours
    }
    fn expand(
        current: &mut Vec<usize>,
        mut candidates: Vec<usize>,
        adj: &[Vec<u64>],
        best: &mut Vec<usize>,
        nodes: &mut usize,
    ) -> Option<()> {
        let colours = colour_sort(&mut candidates, adj);
        for i in (0..candidates.len()).rev() {
            if current.len() + colours[i] <= best.len() {
                return Some(());
            }
            *nodes += 1;
            if *nodes > MAX_EXACT_NODES {
                return None;
            }
            let v = candidates[i];
            let next: Vec<usize> = candidates[..i]
                .iter()
                .copied()
                .filter(|&u| bitset_contains(&adj[v], u))
                .collect();
            current.push(v);
            if next.is_empty() {
                if current.len() > best.len() {
                    *best = current.clone();
                }
            } else {
                expand(current, next, adj, best, nodes)?;
            }
            current.pop();
        }
        Some(())
    }
    let mut best: Vec<usize> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut nodes = 0usize;
    expand(&mut current, (0..n).collect(), &adj, &mut best, &mut nodes)?;
    best.sort_unstable();
    Some(best)
}

/// Minimum vertex cover, via maximum independent set on the
/// complement graph (equivalently maximum clique there).
/// Returns the cover vertices (sorted).
pub fn minimum_vertex_cover(n: usize, edges: &[(usize, usize)]) -> Option<Vec<usize>> {
    if n == 0 {
        return edges.is_empty().then_some(Vec::new());
    }
    let adj = adjacency_bitsets(n, edges)?;
    // A self-loop forces its vertex into every cover; the
    // adjacency bitsets drop self-loops, so handle them
    // explicitly instead of reporting a cover that leaves
    // the loop uncovered.
    let mut forced = vec![false; n];
    for &(u, v) in edges {
        if u == v {
            forced[u] = true;
        }
    }
    let remaining: Vec<usize> = (0..n).filter(|v| !forced[*v]).collect();
    let mut remap = vec![usize::MAX; n];
    for (new, &old) in remaining.iter().enumerate() {
        remap[old] = new;
    }
    let mut complement_edges = Vec::new();
    for (i, &u) in remaining.iter().enumerate() {
        for (j, &v) in remaining.iter().enumerate().skip(i + 1) {
            if !bitset_contains(&adj[u], v) {
                complement_edges.push((i, j));
            }
        }
    }
    let independent = maximum_clique(remaining.len(), &complement_edges)?;
    let mut in_independent = vec![false; remaining.len()];
    for v in independent {
        in_independent[v] = true;
    }
    let mut cover: Vec<usize> = (0..n).filter(|v| forced[*v]).collect();
    for (i, &old) in remaining.iter().enumerate() {
        if !in_independent[i] {
            cover.push(old);
        }
    }
    cover.sort_unstable();
    Some(cover)
}

/// Exact chromatic number and a witnessing colouring, by DSATUR
/// branch-and-bound seeded with a greedy colouring. Returns
/// `(chromatic_number, colours)` with colours in `0..chi`.
pub fn chromatic_number(n: usize, edges: &[(usize, usize)]) -> Option<(usize, Vec<usize>)> {
    if n == 0 {
        return edges.is_empty().then_some((0, Vec::new()));
    }
    // A self-loop is uncolourable; dropping it reported a
    // colouring of a graph that has none.
    if edges.iter().any(|&(u, v)| u == v) {
        return None;
    }
    if n > 64 {
        return None; // exact colouring budget guard
    }
    let adj = adjacency_bitsets(n, edges)?;
    let neighbours: Vec<Vec<usize>> = (0..n)
        .map(|u| (0..n).filter(|&v| bitset_contains(&adj[u], v)).collect())
        .collect();
    // Greedy by descending degree for the initial upper bound.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&u| std::cmp::Reverse(neighbours[u].len()));
    let mut greedy = vec![usize::MAX; n];
    for &u in &order {
        let mut used = vec![false; n + 1];
        for &v in &neighbours[u] {
            if greedy[v] != usize::MAX {
                used[greedy[v]] = true;
            }
        }
        greedy[u] = (0..=n).find(|c| !used[*c])?;
    }
    let mut best_count = greedy.iter().max().copied().unwrap_or(0) + 1;
    let mut best = greedy;
    // Lower bound: size of a maximum clique.
    let lower = maximum_clique(n, edges)?.len().max(1);
    if lower == best_count {
        return Some((best_count, best));
    }
    fn dsatur(
        colours: &mut [usize],
        neighbours: &[Vec<usize>],
        coloured: usize,
        used_count: usize,
        best_count: &mut usize,
        best: &mut Vec<usize>,
        nodes: &mut usize,
    ) -> Option<()> {
        if used_count >= *best_count {
            return Some(());
        }
        if coloured == colours.len() {
            *best_count = used_count;
            *best = colours.to_vec();
            return Some(());
        }
        *nodes += 1;
        if *nodes > MAX_EXACT_NODES {
            return None;
        }
        // Pick the uncoloured vertex with highest saturation
        // (distinct neighbour colours), tie-broken by degree.
        let mut pick = usize::MAX;
        let mut pick_key = (0usize, 0usize);
        for u in 0..colours.len() {
            if colours[u] != usize::MAX {
                continue;
            }
            let mut seen = vec![false; colours.len() + 1];
            let mut saturation = 0;
            for &v in &neighbours[u] {
                if colours[v] != usize::MAX && !seen[colours[v]] {
                    seen[colours[v]] = true;
                    saturation += 1;
                }
            }
            let key = (saturation, neighbours[u].len());
            if pick == usize::MAX || key > pick_key {
                pick = u;
                pick_key = key;
            }
        }
        let u = pick;
        let mut forbidden = vec![false; colours.len() + 1];
        for &v in &neighbours[u] {
            if colours[v] != usize::MAX {
                forbidden[colours[v]] = true;
            }
        }
        for c in 0..used_count {
            if !forbidden[c] {
                colours[u] = c;
                dsatur(
                    colours,
                    neighbours,
                    coloured + 1,
                    used_count,
                    best_count,
                    best,
                    nodes,
                )?;
                colours[u] = usize::MAX;
            }
        }
        // Open a new colour class if it could still beat best.
        if used_count + 1 < *best_count {
            colours[u] = used_count;
            dsatur(
                colours,
                neighbours,
                coloured + 1,
                used_count + 1,
                best_count,
                best,
                nodes,
            )?;
            colours[u] = usize::MAX;
        }
        Some(())
    }
    let mut colours = vec![usize::MAX; n];
    let mut nodes = 0usize;
    dsatur(
        &mut colours,
        &neighbours,
        0,
        0,
        &mut best_count,
        &mut best,
        &mut nodes,
    )?;
    Some((best_count, best))
}

/// Exact minimum set cover by branch-and-bound (branch on an
/// uncovered element). `sets[i]` lists elements of set `i`;
/// returns chosen set indices, or `None` if some element of
/// `0..universe` is in no set (or budgets are exceeded).
pub fn minimum_set_cover(universe: usize, sets: &[Vec<usize>]) -> Option<Vec<usize>> {
    if universe > MAX_EXACT_VERTICES || sets.len() > 256 {
        return None;
    }
    // Charge every listed element, duplicates included: a
    // single set repeating one element millions of times
    // otherwise scans unboundedly under a universe*sets
    // charge of almost nothing.
    let listed: usize = sets.iter().map(|set| set.len()).sum();
    if listed > MAX_GRAPH_WORK {
        return None;
    }
    charge(MAX_GRAPH_WORK, universe.max(1), sets.len().max(1))?;
    let words = universe.div_ceil(64).max(1);
    let mut bitsets: Vec<Vec<u64>> = Vec::with_capacity(sets.len());
    for set in sets {
        let mut bits = vec![0u64; words];
        for &e in set {
            if e >= universe {
                return None;
            }
            bits[e / 64] |= 1u64 << (e % 64);
        }
        bitsets.push(bits);
    }
    if universe == 0 {
        return Some(Vec::new());
    }
    // Greedy upper bound.
    let mut covered = vec![0u64; words];
    let mut greedy: Vec<usize> = Vec::new();
    loop {
        let mut best: Option<(usize, usize)> = None; // (gain, set)
        for (i, bits) in bitsets.iter().enumerate() {
            let gain: usize = (0..words)
                .map(|w| (bits[w] & !covered[w]).count_ones() as usize)
                .sum();
            if gain > 0 && best.is_none_or(|(g, _)| gain > g) {
                best = Some((gain, i));
            }
        }
        let Some((_, i)) = best else {
            return None; // uncoverable element
        };
        greedy.push(i);
        for w in 0..words {
            covered[w] |= bitsets[i][w];
        }
        if (0..universe).all(|e| bitset_contains(&covered, e)) {
            break;
        }
    }
    let mut best = greedy;
    fn search(
        covered: &mut Vec<u64>,
        chosen: &mut Vec<usize>,
        bitsets: &[Vec<u64>],
        universe: usize,
        best: &mut Vec<usize>,
        nodes: &mut usize,
    ) -> Option<()> {
        if chosen.len() >= best.len() {
            return Some(());
        }
        let Some(element) = (0..universe).find(|&e| !bitset_contains(covered, e)) else {
            *best = chosen.clone();
            return Some(());
        };
        *nodes += 1;
        if *nodes > MAX_EXACT_NODES {
            return None;
        }
        // Lower bound: uncovered / max set size, rounded up.
        let uncovered = (0..universe)
            .filter(|&e| !bitset_contains(covered, e))
            .count();
        let max_gain = bitsets
            .iter()
            .map(|bits| {
                (0..bits.len())
                    .map(|w| (bits[w] & !covered[w]).count_ones() as usize)
                    .sum::<usize>()
            })
            .max()
            .unwrap_or(0);
        if max_gain == 0 || chosen.len() + uncovered.div_ceil(max_gain) >= best.len() {
            return Some(());
        }
        for (i, bits) in bitsets.iter().enumerate() {
            if !bitset_contains(bits, element) {
                continue;
            }
            let saved = covered.clone();
            for w in 0..covered.len() {
                covered[w] |= bits[w];
            }
            chosen.push(i);
            search(covered, chosen, bitsets, universe, best, nodes)?;
            chosen.pop();
            *covered = saved;
        }
        Some(())
    }
    let mut covered = vec![0u64; words];
    let mut chosen: Vec<usize> = Vec::new();
    let mut nodes = 0usize;
    search(
        &mut covered,
        &mut chosen,
        &bitsets,
        universe,
        &mut best,
        &mut nodes,
    )?;
    best.sort_unstable();
    Some(best)
}

/// First-fit-decreasing bin packing: returns the bins, each a
/// list of item indices. Item sizes must lie in `(0, capacity]`.
pub fn bin_packing_ffd(items: &[f64], capacity: f64) -> Option<Vec<Vec<usize>>> {
    bin_packing(items, capacity, true)
}

/// Best-fit-decreasing bin packing.
pub fn bin_packing_bfd(items: &[f64], capacity: f64) -> Option<Vec<Vec<usize>>> {
    bin_packing(items, capacity, false)
}

fn bin_packing(items: &[f64], capacity: f64, first_fit: bool) -> Option<Vec<Vec<usize>>> {
    if items.len() > MAX_SCHEDULE_ITEMS || !finite(capacity) || capacity <= 0.0 {
        return None;
    }
    if items
        .iter()
        .any(|s| !finite(*s) || *s <= 0.0 || *s > capacity)
    {
        return None;
    }
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by(|&a, &b| items[b].total_cmp(&items[a]));
    // Slack for subtraction rounding in `remaining`, a few
    // ulps per item: a flat 1e-12 relative slack packed
    // items totalling 1 + 5e-13 into a unit bin.
    let slack = (items.len() + 2) as f64 * f64::EPSILON * capacity;
    let mut bins: Vec<Vec<usize>> = Vec::new();
    let mut remaining: Vec<f64> = Vec::new();
    for item in order {
        let size = items[item];
        let mut target: Option<usize> = None;
        for (i, &rem) in remaining.iter().enumerate() {
            if rem + slack >= size {
                if first_fit {
                    target = Some(i);
                    break;
                }
                let better = target.is_none_or(|t| rem < remaining[t]);
                if better {
                    target = Some(i);
                }
            }
        }
        match target {
            Some(i) => {
                bins[i].push(item);
                remaining[i] -= size;
            }
            None => {
                bins.push(vec![item]);
                remaining.push(capacity - size);
            }
        }
    }
    Some(bins)
}

/// Exact minimum bin count for small instances (branch-and-bound
/// assignment in decreasing size order, symmetry-broken by
/// skipping bins with equal remaining space). Capped at 34 items.
pub fn bin_packing_exact(items: &[f64], capacity: f64) -> Option<usize> {
    if items.len() > 34 || !finite(capacity) || capacity <= 0.0 {
        return None;
    }
    if items
        .iter()
        .any(|s| !finite(*s) || *s <= 0.0 || *s > capacity)
    {
        return None;
    }
    if items.is_empty() {
        return Some(0);
    }
    let mut sizes: Vec<f64> = items.to_vec();
    sizes.sort_by(|a, b| b.total_cmp(a));
    // Total in units of capacity: the raw sum overflowed
    // to inf, the lower bound became usize::MAX, and the
    // FFD upper bound was returned as "exact". The small
    // subtraction keeps rounding in the scaled sum from
    // raising the bound past a feasible packing (an
    // underestimated bound only costs a search round).
    let total_scaled: f64 = sizes.iter().map(|size| size / capacity).sum();
    let lower = ((total_scaled - (sizes.len() + 2) as f64 * f64::EPSILON).ceil() as usize).max(1);
    let upper = bin_packing_ffd(items, capacity)?.len();
    // Decision problem: can `k` bins hold everything?
    fn search(
        sizes: &[f64],
        idx: usize,
        remaining: &mut [f64],
        capacity: f64,
        slack: f64,
        nodes: &mut usize,
    ) -> Option<bool> {
        if idx == sizes.len() {
            return Some(true);
        }
        *nodes += 1;
        if *nodes > MAX_EXACT_NODES {
            return None;
        }
        let size = sizes[idx];
        let mut tried: Vec<f64> = Vec::new();
        for i in 0..remaining.len() {
            if remaining[i] + slack < size {
                continue;
            }
            if tried.iter().any(|&r| (r - remaining[i]).abs() <= slack) {
                continue;
            }
            tried.push(remaining[i]);
            let was_empty = remaining[i] == capacity;
            remaining[i] -= size;
            if search(sizes, idx + 1, remaining, capacity, slack, nodes)? {
                return Some(true);
            }
            remaining[i] += size;
            if was_empty {
                break;
            }
        }
        Some(false)
    }
    let slack = (sizes.len() + 2) as f64 * f64::EPSILON * capacity;
    for k in lower..=upper {
        let mut remaining = vec![capacity; k];
        let mut nodes = 0usize;
        if search(&sizes, 0, &mut remaining, capacity, slack, &mut nodes)? {
            return Some(k);
        }
    }
    Some(upper)
}

/// Moore–Hodgson: maximise the number of on-time jobs on one
/// machine. Jobs are `(processing_time, deadline)`; returns
/// `(on_time job indices in schedule order, late count)`.
pub fn moore_hodgson(jobs: &[(f64, f64)]) -> Option<(Vec<usize>, usize)> {
    if jobs.len() > MAX_SCHEDULE_ITEMS {
        return None;
    }
    if jobs
        .iter()
        .any(|&(p, d)| !finite(p) || !finite(d) || p < 0.0 || d < 0.0)
    {
        return None;
    }
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_by(|&a, &b| jobs[a].1.total_cmp(&jobs[b].1));
    // Max-heap of processing times of scheduled jobs.
    let mut scheduled: Vec<usize> = Vec::new();
    let mut late = 0usize;
    // Recompute the total from the scheduled set (sorted,
    // compensated) each step: a running total stuck at
    // inf after a drop (inf - 1e308 = inf), judging even
    // zero-time jobs late.
    let total_of = |scheduled: &[usize]| -> f64 {
        let mut times: Vec<f64> = scheduled.iter().map(|&j| jobs[j].0).collect();
        times.sort_by(|a, b| a.total_cmp(b));
        let (mut total, mut comp) = (0.0f64, 0.0f64);
        for w in times {
            let sum = total + w;
            if !sum.is_finite() {
                // All times are non-negative, so an infinite
                // partial sum is a genuinely infinite total
                // (compensation would turn it into NaN, and
                // NaN > deadline is false: nothing dropped).
                return f64::INFINITY;
            }
            if total.abs() >= w.abs() {
                comp += (total - sum) + w;
            } else {
                comp += (w - sum) + total;
            }
            total = sum;
        }
        total + comp
    };
    for job in order {
        scheduled.push(job);
        let total = total_of(&scheduled);
        // Slack relative to the deadline: an absolute
        // 1e-12 declared a 6e-13 job with a 5e-13
        // deadline on-time.
        if total > jobs[job].1 + 1e-12 * jobs[job].1 {
            // Drop the longest job scheduled so far.
            let mut worst = 0usize;
            for (i, &j) in scheduled.iter().enumerate() {
                if jobs[j].0 > jobs[scheduled[worst]].0 {
                    worst = i;
                }
            }
            scheduled.remove(worst);
            late += 1;
        }
    }
    Some((scheduled, late))
}

/// Johnson's rule for the two-machine flow shop: minimise
/// makespan. Jobs are `(time_on_machine_1, time_on_machine_2)`;
/// returns `(job order, makespan)`.
pub fn johnson_flow_shop(jobs: &[(f64, f64)]) -> Option<(Vec<usize>, f64)> {
    if jobs.len() > MAX_SCHEDULE_ITEMS {
        return None;
    }
    if jobs
        .iter()
        .any(|&(a, b)| !finite(a) || !finite(b) || a < 0.0 || b < 0.0)
    {
        return None;
    }
    let mut front: Vec<usize> = (0..jobs.len())
        .filter(|&j| jobs[j].0 <= jobs[j].1)
        .collect();
    let mut back: Vec<usize> = (0..jobs.len()).filter(|&j| jobs[j].0 > jobs[j].1).collect();
    front.sort_by(|&a, &b| jobs[a].0.total_cmp(&jobs[b].0));
    back.sort_by(|&a, &b| jobs[b].1.total_cmp(&jobs[a].1));
    let order: Vec<usize> = front.into_iter().chain(back).collect();
    let mut machine1_done: f64 = 0.0;
    let mut machine2_done: f64 = 0.0;
    for &job in &order {
        machine1_done += jobs[job].0;
        machine2_done = machine2_done.max(machine1_done) + jobs[job].1;
    }
    if machine2_done.is_finite() {
        Some((order, machine2_done))
    } else {
        None
    }
}

/// Smith's WSPT rule: order jobs `(processing_time, weight)` by
/// increasing ratio p/w to minimise weighted completion time.
/// Returns `(order, weighted completion sum)`.
pub fn wspt_schedule(jobs: &[(f64, f64)]) -> Option<(Vec<usize>, f64)> {
    if jobs.len() > MAX_SCHEDULE_ITEMS {
        return None;
    }
    if jobs
        .iter()
        .any(|&(p, w)| !finite(p) || !finite(w) || p < 0.0 || w <= 0.0)
    {
        return None;
    }
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_by(|&a, &b| (jobs[a].0 * jobs[b].1).total_cmp(&(jobs[b].0 * jobs[a].1)));
    let mut time = 0.0;
    let mut weighted = 0.0;
    for &job in &order {
        time += jobs[job].0;
        weighted += jobs[job].1 * time;
    }
    if weighted.is_finite() {
        Some((order, weighted))
    } else {
        None
    }
}

/// CPM critical-path analysis. Tasks have durations; edges
/// `(before, after)` are precedence constraints. Returns
/// `(project_duration, earliest_start, latest_start, slack,
/// one critical path)`; `None` on cycles or malformed input.
pub fn critical_path(
    durations: &[f64],
    precedence: &[(usize, usize)],
) -> Option<(f64, Vec<f64>, Vec<f64>, Vec<f64>, Vec<usize>)> {
    let n = durations.len();
    if n == 0 || n > MAX_SCHEDULE_ITEMS || precedence.len() > MAX_FLOW_EDGES {
        return None;
    }
    charge(MAX_GRAPH_WORK, n, precedence.len().max(1))?;
    if durations.iter().any(|d| !finite(*d) || *d < 0.0) {
        return None;
    }
    let mut successors: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indegree = vec![0usize; n];
    for &(u, v) in precedence {
        if u >= n || v >= n || u == v {
            return None;
        }
        successors[u].push(v);
        indegree[v] += 1;
    }
    // Kahn topological order.
    let mut queue: Vec<usize> = (0..n).filter(|&u| indegree[u] == 0).collect();
    let mut topo: Vec<usize> = Vec::with_capacity(n);
    let mut head = 0;
    while head < queue.len() {
        let u = queue[head];
        head += 1;
        topo.push(u);
        for &v in &successors[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                queue.push(v);
            }
        }
    }
    if topo.len() != n {
        return None; // cycle
    }
    let mut earliest: Vec<f64> = vec![0.0; n];
    for &u in &topo {
        for &v in &successors[u] {
            earliest[v] = earliest[v].max(earliest[u] + durations[u]);
        }
    }
    let project = (0..n)
        .map(|u| earliest[u] + durations[u])
        .fold(0.0, f64::max);
    if !project.is_finite() {
        return None;
    }
    let mut latest_finish = vec![project; n];
    for &u in topo.iter().rev() {
        for &v in &successors[u] {
            latest_finish[u] = latest_finish[u].min(latest_finish[v] - durations[v]);
        }
    }
    let latest: Vec<f64> = (0..n).map(|u| latest_finish[u] - durations[u]).collect();
    let slack: Vec<f64> = (0..n).map(|u| latest[u] - earliest[u]).collect();
    // Walk one critical path: start at a zero-slack source, then
    // follow zero-slack successors that start exactly when this
    // task finishes.
    // Relative to the project duration: the absolute
    // floor read a task with slack equal to half a
    // 1e-12 project as critical.
    let eps = 1e-9 * project;
    let mut path: Vec<usize> = Vec::new();
    if let Some(start) = (0..n).find(|&u| slack[u].abs() <= eps && earliest[u].abs() <= eps) {
        let mut cur = start;
        path.push(cur);
        for _ in 0..n {
            let finish = earliest[cur] + durations[cur];
            match successors[cur]
                .iter()
                .copied()
                .find(|&v| slack[v].abs() <= eps && (earliest[v] - finish).abs() <= eps)
            {
                Some(next) => {
                    path.push(next);
                    cur = next;
                }
                None => break,
            }
        }
    }
    Some((project, earliest, latest, slack, path))
}

/// Transportation problem with integer supplies, demands and
/// unit costs, solved exactly as a min-cost flow. Total supply
/// must equal total demand. Returns `(total_cost, shipments)`
/// with `shipments[i][j]` sent from source `i` to sink `j`.
pub fn transportation_problem(
    supply: &[i64],
    demand: &[i64],
    costs: &[Vec<i64>],
) -> Option<(i64, Vec<Vec<i64>>)> {
    let m = supply.len();
    let n = demand.len();
    if m == 0 || n == 0 || m + n + 2 > MAX_FLOW_NODES || costs.len() != m {
        return None;
    }
    charge(MAX_GRAPH_WORK, m, n)?;
    if supply.iter().any(|s| *s < 0) || demand.iter().any(|d| *d < 0) {
        return None;
    }
    let total_supply: i64 = supply.iter().try_fold(0i64, |acc, s| acc.checked_add(*s))?;
    let total_demand: i64 = demand.iter().try_fold(0i64, |acc, d| acc.checked_add(*d))?;
    if total_supply != total_demand || total_supply > MAX_FLOW_MAGNITUDE {
        return None;
    }
    // Nodes: 0 = super source, 1..=m supplies, m+1..=m+n
    // demands, last = super sink.
    let source = 0;
    let sink = m + n + 1;
    let mut edges: Vec<(usize, usize, i64, i64)> = Vec::new();
    for (i, &s) in supply.iter().enumerate() {
        edges.push((source, 1 + i, s, 0));
    }
    let mut shipment_edge = vec![vec![0usize; n]; m];
    for i in 0..m {
        if costs[i].len() != n {
            return None;
        }
        for j in 0..n {
            let cap = supply[i].min(demand[j]);
            shipment_edge[i][j] = edges.len();
            edges.push((1 + i, 1 + m + j, cap, costs[i][j]));
        }
    }
    for (j, &d) in demand.iter().enumerate() {
        edges.push((1 + m + j, sink, d, 0));
    }
    let result = min_cost_flow(m + n + 2, &edges, source, sink, total_supply)?;
    let shipments: Vec<Vec<i64>> = (0..m)
        .map(|i| {
            (0..n)
                .map(|j| result.edge_flows[shipment_edge[i][j]])
                .collect()
        })
        .collect();
    Some((result.cost, shipments))
}

/// Maximum-weight bipartite matching of cardinality exactly
/// `min(n_left, n_right)`... in fact of the smaller side, via
/// min-cost flow. `weights[i][j]` may be negative, in which case
/// a forced match can lower the total; callers wanting optional
/// matches should pad with zeros. Returns `(total, match_left)`.
pub fn max_weight_bipartite_matching(weights: &[Vec<i64>]) -> Option<(i64, Vec<Option<usize>>)> {
    let m = weights.len();
    if m == 0 {
        return Some((0, Vec::new()));
    }
    let n = weights[0].len();
    if n == 0 || m + n + 2 > MAX_FLOW_NODES || weights.iter().any(|r| r.len() != n) {
        return None;
    }
    charge(MAX_GRAPH_WORK, m, n)?;
    let source = 0;
    let sink = m + n + 1;
    let mut edges: Vec<(usize, usize, i64, i64)> = Vec::new();
    for i in 0..m {
        edges.push((source, 1 + i, 1, 0));
    }
    let mut pair_edge = vec![vec![0usize; n]; m];
    for i in 0..m {
        for j in 0..n {
            pair_edge[i][j] = edges.len();
            // Negate for min-cost flow; magnitude is validated
            // inside min_cost_flow, but negation itself must not
            // overflow first.
            edges.push((1 + i, 1 + m + j, 1, weights[i][j].checked_neg()?));
        }
    }
    for j in 0..n {
        edges.push((1 + m + j, sink, 1, 0));
    }
    let want = m.min(n) as i64;
    let result = min_cost_flow(m + n + 2, &edges, source, sink, want)?;
    let mut match_left = vec![None; m];
    for i in 0..m {
        for j in 0..n {
            if result.edge_flows[pair_edge[i][j]] == 1 {
                match_left[i] = Some(j);
            }
        }
    }
    Some((-result.cost, match_left))
}

/// Minimum mean-weight directed cycle (Karp's algorithm).
/// Returns the minimum cycle mean, or `None` when the graph
/// has no directed cycle.
pub fn minimum_mean_weight_cycle(n: usize, edges: &[(usize, usize, f64)]) -> Option<f64> {
    if n == 0 || n > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    charge(MAX_GRAPH_WORK, n, edges.len().max(1))?;
    for &(u, v, w) in edges {
        if u >= n || v >= n || !finite(w) {
            return None;
        }
    }
    // dp[k][v] = min weight of a walk of exactly k edges ending
    // at v, starting anywhere (dp[0][v] = 0 for all v).
    let mut dp = vec![vec![0.0f64; n]];
    for k in 1..=n {
        let mut row = vec![f64::INFINITY; n];
        for &(u, v, w) in edges {
            if dp[k - 1][u].is_finite() {
                row[v] = row[v].min(dp[k - 1][u] + w);
            }
        }
        dp.push(row);
    }
    let mut answer = f64::INFINITY;
    for v in 0..n {
        if !dp[n][v].is_finite() {
            continue;
        }
        // max over k<n of (dp[n][v] - dp[k][v]) / (n - k)
        let mut worst = f64::NEG_INFINITY;
        for k in 0..n {
            if dp[k][v].is_finite() {
                worst = worst.max((dp[n][v] - dp[k][v]) / (n - k) as f64);
            }
        }
        answer = answer.min(worst);
    }
    if answer.is_finite() {
        Some(answer)
    } else {
        None
    }
}

/// Exponential integral E1(x) = ∫ₓ^∞ e⁻ᵗ/t dt for x > 0, by
/// series for small x and a continued fraction (Lentz) for
/// large x. No upper cap (proof22: E1(701) is an ordinary
/// 5.17e-308, E1(720) subnormal, past ~739 correctly 0).
pub fn expint_e1(x: f64) -> Option<f64> {
    if !finite(x) || x <= 0.0 {
        return None;
    }
    const EULER_GAMMA: f64 = 0.577_215_664_901_532_9;
    let result = if x < 2.0 {
        // E1(x) = -γ - ln x - Σ_{k>=1} (-x)^k / (k · k!)
        let mut sum = 0.0;
        let mut term = 1.0; // (-x)^k / k! updated below
        for k in 1..200usize {
            term *= -x / k as f64;
            let add = term / k as f64;
            sum += add;
            if add.abs() < 1e-18 {
                break;
            }
        }
        -EULER_GAMMA - x.ln() - sum
    } else {
        // Continued fraction for e^x E1(x) (modified Lentz).
        let tiny = 1e-300;
        let mut b = x + 1.0;
        let mut c = 1.0 / tiny;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..500usize {
            let a = -(i as f64) * (i as f64);
            b += 2.0;
            d = 1.0 / (a * d + b);
            c = b + a / c;
            if c == 0.0 {
                c = tiny;
            }
            let delta = c * d;
            h *= delta;
            if (delta - 1.0).abs() < 1e-16 {
                break;
            }
        }
        (-x).exp() * h
    };
    if result.is_finite() && result >= 0.0 {
        Some(result)
    } else {
        None
    }
}

/// Adaptive Simpson integral of `f` on `[0, x]` (x <= 40),
/// absolute tolerance ~1e-14. Used for Si/Ci between the
/// series and asymptotic regimes.
fn adaptive_simpson_0(f: &dyn Fn(f64) -> f64, x: f64) -> f64 {
    fn simpson(f: &dyn Fn(f64) -> f64, lo: f64, hi: f64) -> f64 {
        (hi - lo) / 6.0 * (f(lo) + 4.0 * f(0.5 * (lo + hi)) + f(hi))
    }
    fn adapt(f: &dyn Fn(f64) -> f64, lo: f64, hi: f64, whole: f64, tol: f64, depth: u32) -> f64 {
        let mid = 0.5 * (lo + hi);
        let left = simpson(f, lo, mid);
        let right = simpson(f, mid, hi);
        if depth == 0 || (left + right - whole).abs() <= 15.0 * tol {
            left + right + (left + right - whole) / 15.0
        } else {
            adapt(f, lo, mid, left, tol / 2.0, depth - 1)
                + adapt(f, mid, hi, right, tol / 2.0, depth - 1)
        }
    }
    // Split at period boundaries so each piece is a single
    // hump; adaptivity then only resolves the 1/t envelope.
    let mut total = 0.0;
    let mut lo = 0.0;
    while lo < x {
        let hi = (lo + std::f64::consts::PI).min(x);
        total += adapt(f, lo, hi, simpson(f, lo, hi), 1e-15, 24);
        lo = hi;
    }
    total
}

/// Sine integral Si(x) = ∫₀ˣ sin(t)/t dt, by series for
/// `|x| <= 8`, quadrature to 40, asymptotic auxiliary
/// functions beyond. No magnitude cap (proof22: Si(1e308)
/// is exactly pi/2; libm reduces the phase, which is x
/// itself, accurately at represented inputs).
pub fn sine_integral(x: f64) -> Option<f64> {
    if !finite(x) {
        return None;
    }
    let sign = x.signum();
    let a = x.abs();
    let result = if a <= 8.0 {
        // Si(x) = Σ (-1)^k x^(2k+1) / ((2k+1)(2k+1)!)
        let mut sum = 0.0;
        let mut term = a; // x^(2k+1)/(2k+1)! for k = 0
        for k in 0..200usize {
            let add = term / (2 * k + 1) as f64;
            if k % 2 == 0 {
                sum += add;
            } else {
                sum -= add;
            }
            if add.abs() < 1e-18 && k > 4 {
                break;
            }
            term *= a * a / ((2 * k + 2) * (2 * k + 3)) as f64;
        }
        sum
    } else if a < 40.0 {
        // The asymptotic series' smallest term at a = 8 is
        // ~3e-4, so switching there jumped by ~1e-4 relative;
        // at a = 30 it was still ~5e-13 off (proof22). It
        // reaches f64 accuracy near a = 40 (smallest term
        // ~e^-a). In between, integrate sin(t)/t directly
        // (proof20, same pattern as Dawson above).
        adaptive_simpson_0(&|t: f64| if t == 0.0 { 1.0 } else { t.sin() / t }, a)
    } else {
        // Si(x) = π/2 - f(x)cos x - g(x)sin x with asymptotic
        // f ~ Σ (-1)^k (2k)!/x^(2k+1), g ~ Σ (-1)^k (2k+1)!/x^(2k+2),
        // truncated while terms decrease.
        let mut f = 0.0;
        let mut term = 1.0 / a;
        let mut prev = f64::INFINITY;
        for k in 0..100usize {
            if term.abs() > prev {
                break;
            }
            if k % 2 == 0 {
                f += term;
            } else {
                f -= term;
            }
            prev = term.abs();
            term *= ((2 * k + 1) * (2 * k + 2)) as f64 / (a * a);
        }
        let mut g = 0.0;
        let mut term = 1.0 / (a * a);
        let mut prev = f64::INFINITY;
        for k in 0..100usize {
            if term.abs() > prev {
                break;
            }
            if k % 2 == 0 {
                g += term;
            } else {
                g -= term;
            }
            prev = term.abs();
            term *= ((2 * k + 2) * (2 * k + 3)) as f64 / (a * a);
        }
        std::f64::consts::FRAC_PI_2 - f * a.cos() - g * a.sin()
    };
    let result = sign * result;
    if result.is_finite() {
        Some(result)
    } else {
        None
    }
}

/// Cosine integral Ci(x) = γ + ln x + ∫₀ˣ (cos t - 1)/t dt
/// for x > 0, series / quadrature / asymptotic as in
/// [`sine_integral`] (no magnitude cap, proof22).
pub fn cosine_integral(x: f64) -> Option<f64> {
    if !finite(x) || x <= 0.0 {
        return None;
    }
    const EULER_GAMMA: f64 = 0.577_215_664_901_532_9;
    let result = if x <= 8.0 {
        // Ci(x) = γ + ln x + Σ (-1)^k x^(2k) / (2k (2k)!)
        let mut sum = 0.0;
        let mut term = 1.0; // x^(2k)/(2k)! updated in loop
        for k in 1..200usize {
            term *= x * x / ((2 * k - 1) * (2 * k)) as f64;
            let add = term / (2 * k) as f64;
            if k % 2 == 1 {
                sum -= add;
            } else {
                sum += add;
            }
            if add.abs() < 1e-18 && k > 4 {
                break;
            }
        }
        EULER_GAMMA + x.ln() + sum
    } else if x < 40.0 {
        // As in Si: integrate (cos t - 1)/t in the gap
        // between series and asymptotic accuracy (proof20).
        EULER_GAMMA
            + x.ln()
            + adaptive_simpson_0(
                &|t: f64| {
                    if t == 0.0 {
                        0.0
                    } else {
                        // (cos t - 1)/t = -2 sin^2(t/2)/t, no
                        // cancellation near t = 0.
                        -2.0 * (0.5 * t).sin().powi(2) / t
                    }
                },
                x,
            )
    } else {
        // Ci(x) = f(x) sin x - g(x) cos x, f/g as in Si.
        let mut f = 0.0;
        let mut term = 1.0 / x;
        let mut prev = f64::INFINITY;
        for k in 0..100usize {
            if term.abs() > prev {
                break;
            }
            if k % 2 == 0 {
                f += term;
            } else {
                f -= term;
            }
            prev = term.abs();
            term *= ((2 * k + 1) * (2 * k + 2)) as f64 / (x * x);
        }
        let mut g = 0.0;
        let mut term = 1.0 / (x * x);
        let mut prev = f64::INFINITY;
        for k in 0..100usize {
            if term.abs() > prev {
                break;
            }
            if k % 2 == 0 {
                g += term;
            } else {
                g -= term;
            }
            prev = term.abs();
            term *= ((2 * k + 2) * (2 * k + 3)) as f64 / (x * x);
        }
        f * x.sin() - g * x.cos()
    };
    if result.is_finite() {
        Some(result)
    } else {
        None
    }
}

/// Dawson's integral F(x) = e^(-x²) ∫₀ˣ e^(t²) dt, by series
/// for `|x| <= 2`, quadrature to 6, asymptotic expansion
/// beyond. No magnitude cap (proof22: F(1e308) = 5e-309).
pub fn dawson_integral(x: f64) -> Option<f64> {
    if !finite(x) {
        return None;
    }
    let sign = x.signum();
    let a = x.abs();
    let result = if a <= 2.0 {
        // Series rel error is 1.8e-16 at a = 2 but 1.6e-13
        // at the old a = 3 switch, where quadrature just
        // above was exact: the function jumped (proof22).
        // F(x) = Σ (-1)^k 2^k x^(2k+1) / (1·3·5···(2k+1))
        let mut sum = 0.0;
        let mut term = a;
        for k in 0..300usize {
            if k % 2 == 0 {
                sum += term;
            } else {
                sum -= term;
            }
            if term.abs() < 1e-18 && k > 4 {
                break;
            }
            term *= 2.0 * a * a / (2 * k + 3) as f64;
        }
        sum
    } else if a < 6.0 {
        // The asymptotic series' smallest term at a = 2 is
        // ~1e-3, so switching there jumped by that much;
        // it only reaches f64 accuracy near a = 6. In
        // between, integrate F(a) = ∫₀ᵃ e^(u²-2au) du
        // (substituting u = a - t) by adaptive Simpson:
        // the integrand is smooth and decays from 1.
        fn simpson(f: &dyn Fn(f64) -> f64, lo: f64, hi: f64) -> f64 {
            (hi - lo) / 6.0 * (f(lo) + 4.0 * f(0.5 * (lo + hi)) + f(hi))
        }
        fn adapt(
            f: &dyn Fn(f64) -> f64,
            lo: f64,
            hi: f64,
            whole: f64,
            tol: f64,
            depth: u32,
        ) -> f64 {
            let mid = 0.5 * (lo + hi);
            let left = simpson(f, lo, mid);
            let right = simpson(f, mid, hi);
            if depth == 0 || (left + right - whole).abs() <= 15.0 * tol {
                left + right + (left + right - whole) / 15.0
            } else {
                adapt(f, lo, mid, left, tol / 2.0, depth - 1)
                    + adapt(f, mid, hi, right, tol / 2.0, depth - 1)
            }
        }
        let f = |u: f64| (u * u - 2.0 * a * u).exp();
        adapt(&f, 0.0, a, simpson(&f, 0.0, a), 1e-15, 24)
    } else {
        // F(x) ~ 1/(2x) + 1/(4x³) + 3/(8x⁵) + 15/(16x⁷) + ...
        let mut sum = 0.0;
        // 0.5/a, not 1/(2a): 2a overflows at a = 1e308 and
        // flushed the subnormal answer to 0 (proof22).
        let mut term = 0.5 / a;
        let mut prev = f64::INFINITY;
        for k in 0..100usize {
            if term.abs() > prev {
                break;
            }
            sum += term;
            prev = term.abs();
            term *= (2 * k + 1) as f64 / (2.0 * a * a);
        }
        sum
    };
    let result = sign * result;
    if result.is_finite() {
        Some(result)
    } else {
        None
    }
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

    // -- flows -------------------------------------------------------

    #[test]
    fn dinic_classic_network() {
        // CLRS-style network; max flow 23.
        let edges = [
            (0, 1, 16),
            (0, 2, 13),
            (1, 2, 10),
            (2, 1, 4),
            (1, 3, 12),
            (3, 2, 9),
            (2, 4, 14),
            (4, 3, 7),
            (3, 5, 20),
            (4, 5, 4),
        ];
        let (flow, flows) = dinic_max_flow(6, &edges, 0, 5).unwrap();
        assert_eq!(flow, 23);
        // Conservation at intermediate nodes, capacity respected.
        for node in 1..5 {
            let inflow: i64 = edges
                .iter()
                .zip(&flows)
                .filter(|(e, _)| e.1 == node)
                .map(|(_, f)| f)
                .sum();
            let outflow: i64 = edges
                .iter()
                .zip(&flows)
                .filter(|(e, _)| e.0 == node)
                .map(|(_, f)| f)
                .sum();
            assert_eq!(inflow, outflow, "node {node}");
        }
        for (e, f) in edges.iter().zip(&flows) {
            assert!(*f >= 0 && *f <= e.2);
        }
    }

    #[test]
    fn dinic_hostile_inputs() {
        assert!(dinic_max_flow(0, &[], 0, 0).is_none());
        assert!(dinic_max_flow(2, &[(0, 1, -1)], 0, 1).is_none());
        assert!(dinic_max_flow(2, &[(0, 2, 1)], 0, 1).is_none());
        assert!(dinic_max_flow(2, &[(0, 1, i64::MAX)], 0, 1).is_none());
        assert_eq!(dinic_max_flow(2, &[], 0, 1).unwrap().0, 0);
    }

    #[test]
    fn min_cost_flow_picks_cheap_routes() {
        // Two disjoint routes: direct cost 5/unit cap 10, via 1
        // cost 2/unit cap 3. Sending 5 costs 3*2 + 2*5 = 16.
        let edges = [(0, 2, 10, 5), (0, 1, 3, 1), (1, 2, 3, 1)];
        let result = min_cost_flow(3, &edges, 0, 2, 5).unwrap();
        assert_eq!(result.flow, 5);
        assert_eq!(result.cost, 16);
        assert_eq!(result.edge_flows, vec![2, 3, 3]);
        // More than total capacity refuses.
        assert!(min_cost_flow(3, &edges, 0, 2, 14).is_none());
        assert_eq!(min_cost_flow(3, &edges, 0, 2, 0).unwrap().cost, 0);
    }

    #[test]
    fn min_cost_flow_negative_edges_no_cycle() {
        // Negative edge on the cheap route, no negative cycle.
        let edges = [(0, 1, 2, -3), (1, 2, 2, 1), (0, 2, 2, 4)];
        let result = min_cost_flow(3, &edges, 0, 2, 2).unwrap();
        assert_eq!(result.cost, -4);
        // Negative cycle is refused.
        let cyclic = [(0, 1, 1, -2), (1, 0, 1, 1), (1, 2, 1, 0)];
        assert!(min_cost_flow(3, &cyclic, 0, 2, 1).is_none());
    }

    #[test]
    fn hopcroft_karp_matching() {
        let edges = [(0, 0), (0, 1), (1, 0), (2, 1), (2, 2)];
        let (size, match_l, match_r) = hopcroft_karp(3, 3, &edges).unwrap();
        assert_eq!(size, 3);
        for (u, v) in match_l.iter().enumerate() {
            let v = v.unwrap();
            assert_eq!(match_r[v], Some(u));
            assert!(edges.contains(&(u, v)));
        }
        // Hall-deficient instance.
        let (size, _, _) = hopcroft_karp(3, 2, &[(0, 0), (1, 0), (2, 0)]).unwrap();
        assert_eq!(size, 1);
        assert!(hopcroft_karp(2, 2, &[(0, 2)]).is_none());
        assert_eq!(hopcroft_karp(0, 0, &[]).unwrap().0, 0);
    }

    #[test]
    fn feasible_circulation_lower_bounds() {
        // Triangle with lower bounds forcing circulation of 2.
        let edges = [(0, 1, 2, 5), (1, 2, 0, 5), (2, 0, 0, 5)];
        let flows = feasible_circulation(3, &edges).unwrap();
        assert!(flows[0] >= 2);
        for node in 0..3 {
            let inflow: i64 = edges
                .iter()
                .zip(&flows)
                .filter(|(e, _)| e.1 == node)
                .map(|(_, f)| f)
                .sum();
            let outflow: i64 = edges
                .iter()
                .zip(&flows)
                .filter(|(e, _)| e.0 == node)
                .map(|(_, f)| f)
                .sum();
            assert_eq!(inflow, outflow);
        }
        // Lower bound into a dead end is infeasible.
        assert!(feasible_circulation(2, &[(0, 1, 1, 1)]).is_none());
        assert!(feasible_circulation(2, &[(0, 1, 3, 2)]).is_none());
    }

    // -- shortest paths ----------------------------------------------

    #[test]
    fn a_star_finds_optimum_and_validates() {
        let edges = [
            (0, 1, 1.0),
            (1, 3, 2.0),
            (0, 2, 4.0),
            (2, 3, 1.0),
            (0, 3, 10.0),
        ];
        let h = [3.0, 2.0, 1.0, 0.0];
        let (cost, path) = a_star_search(4, &edges, 0, 3, &h).unwrap();
        close(cost, 3.0, 1e-12);
        assert_eq!(path, vec![0, 1, 3]);
        // Unreachable goal, bad heuristic, negative weight.
        assert!(a_star_search(4, &edges[..1], 0, 3, &h).is_none());
        assert!(a_star_search(4, &edges, 0, 3, &[0.0, 0.0, 0.0, 1.0]).is_none());
        assert!(a_star_search(4, &[(0, 3, -1.0)], 0, 3, &[0.0; 4]).is_none());
        assert!(a_star_search(4, &edges, 0, 3, &[f64::NAN; 4]).is_none());
    }

    #[test]
    fn johnson_negative_edges() {
        let edges = [
            (0, 1, 3.0),
            (0, 2, 8.0),
            (1, 2, -4.0),
            (2, 3, 2.0),
            (1, 3, 7.0),
        ];
        let d = johnson_all_pairs(4, &edges).unwrap();
        close(d[0][2].unwrap(), -1.0, 1e-12);
        close(d[0][3].unwrap(), 1.0, 1e-12);
        assert!(d[3][0].is_none());
        close(d[2][2].unwrap(), 0.0, 1e-12);
        // Negative cycle refused.
        let cyclic = [(0, 1, 1.0), (1, 0, -3.0)];
        assert!(johnson_all_pairs(2, &cyclic).is_none());
        assert!(johnson_all_pairs(2, &[(0, 1, f64::INFINITY)]).is_none());
    }

    #[test]
    fn yen_k_shortest_ordered_loopless() {
        let edges = [
            (0, 1, 1.0),
            (1, 3, 1.0),
            (0, 2, 1.0),
            (2, 3, 2.0),
            (0, 3, 5.0),
            (1, 2, 1.0),
        ];
        let paths = yen_k_shortest_paths(4, &edges, 0, 3, 4).unwrap();
        let costs: Vec<f64> = paths.iter().map(|p| p.0).collect();
        assert_eq!(costs, vec![2.0, 3.0, 4.0, 5.0]);
        for (_, path) in &paths {
            let mut seen = path.clone();
            seen.sort_unstable();
            seen.dedup();
            assert_eq!(seen.len(), path.len(), "loopless");
        }
        // Asking for more than exist returns what exists.
        assert_eq!(yen_k_shortest_paths(4, &edges, 0, 3, 64).unwrap().len(), 4);
        assert!(yen_k_shortest_paths(4, &edges, 0, 3, 0).is_none());
        assert!(yen_k_shortest_paths(4, &edges, 3, 0, 2).unwrap().is_empty());
    }

    #[test]
    fn boruvka_mst_and_disconnected() {
        let edges = [
            (0, 1, 1.0),
            (1, 2, 2.0),
            (0, 2, 3.0),
            (2, 3, 1.0),
            (1, 3, 4.0),
        ];
        let (total, chosen) = boruvka_mst(4, &edges).unwrap();
        close(total, 4.0, 1e-12);
        assert_eq!(chosen.len(), 3);
        assert!(boruvka_mst(4, &edges[..2]).is_none());
        assert_eq!(boruvka_mst(1, &[]).unwrap().0, 0.0);
        assert!(boruvka_mst(2, &[(0, 1, f64::NAN)]).is_none());
        // Equal weights: still a valid spanning tree.
        let square = [
            (0, 1, 1.0),
            (1, 2, 1.0),
            (2, 3, 1.0),
            (3, 0, 1.0),
            (0, 2, 1.0),
        ];
        let (total, chosen) = boruvka_mst(4, &square).unwrap();
        close(total, 3.0, 1e-12);
        assert_eq!(chosen.len(), 3);
    }

    // -- special functions -------------------------------------------

    #[test]
    fn airy_known_values_and_wronskian() {
        close(airy_ai(0.0).unwrap(), 0.355_028_053_887_817, 1e-14);
        close(airy_bi(0.0).unwrap(), 0.614_926_627_446_001, 1e-14);
        close(airy_ai(1.0).unwrap(), 0.135_292_416_312_881, 1e-12);
        close(airy_bi(1.0).unwrap(), 1.207_423_594_952_871, 1e-12);
        close(airy_ai(-1.0).unwrap(), 0.535_560_883_292_352, 1e-12);
        // Wronskian Ai Bi' - Ai' Bi = 1/pi everywhere.
        for x in [-5.0, -2.0, 0.3, 2.0, 6.0] {
            let w = airy_ai(x).unwrap() * airy_bi_prime(x).unwrap()
                - airy_ai_prime(x).unwrap() * airy_bi(x).unwrap();
            // Series cancellation at |x| = 5..6 limits this to ~1e-9.
            close(w, 1.0 / std::f64::consts::PI, 5e-9);
        }
        // Past the old |x| <= 12 cap (proof22).
        assert!(airy_ai(13.0).is_some());
        assert!(airy_ai(f64::NAN).is_none());
    }

    #[test]
    fn fresnel_known_values() {
        close(fresnel_c(1.0).unwrap(), 0.779_893_400_376_823, 1e-10);
        close(fresnel_s(1.0).unwrap(), 0.438_259_147_390_355, 1e-10);
        close(fresnel_c(0.0).unwrap(), 0.0, 0.0);
        // Odd functions, limit 1/2 at infinity.
        close(fresnel_c(-1.0).unwrap(), -fresnel_c(1.0).unwrap(), 1e-12);
        close(fresnel_c(20.0).unwrap(), 0.5, 0.02);
        close(fresnel_s(20.0).unwrap(), 0.5, 0.02);
        close(fresnel_c(21.0).unwrap(), 0.515_157_589_937_680_5, 1e-12);
    }

    #[test]
    fn elliptic_known_values() {
        close(elliptic_k(0.0).unwrap(), std::f64::consts::FRAC_PI_2, 1e-14);
        close(elliptic_e(0.0).unwrap(), std::f64::consts::FRAC_PI_2, 1e-14);
        close(elliptic_k(0.5).unwrap(), 1.854_074_677_301_372, 1e-12);
        close(elliptic_e(0.5).unwrap(), 1.350_643_881_047_676, 1e-12);
        close(elliptic_e(1.0).unwrap(), 1.0, 0.0);
        assert!(elliptic_k(1.0).is_none());
        // Negative m is in domain since proof23.
        close(elliptic_k(-0.1).unwrap(), 1.533_592_819_713_456_9, 1e-12);
        // Incomplete at pi/2 equals complete; at 0 is 0.
        let half_pi = std::f64::consts::FRAC_PI_2;
        close(
            elliptic_f(half_pi, 0.5).unwrap(),
            elliptic_k(0.5).unwrap(),
            1e-12,
        );
        close(
            elliptic_e_incomplete(half_pi, 0.5).unwrap(),
            elliptic_e(0.5).unwrap(),
            1e-12,
        );
        close(elliptic_f(0.0, 0.5).unwrap(), 0.0, 1e-15);
        // Periodicity: F(phi + pi) = F(phi) + 2K.
        close(
            elliptic_f(0.4 + std::f64::consts::PI, 0.3).unwrap() - elliptic_f(0.4, 0.3).unwrap(),
            2.0 * elliptic_k(0.3).unwrap(),
            1e-12,
        );
        // Carlson RF(x,x,x) = 1/sqrt(x).
        close(carlson_rf(2.0, 2.0, 2.0).unwrap(), 1.0 / 2f64.sqrt(), 1e-14);
        assert!(carlson_rf(-1.0, 1.0, 1.0).is_none());
        assert!(carlson_rd(1.0, 1.0, 0.0).is_none());
    }

    #[test]
    fn hurwitz_and_eta_known_values() {
        let pi2 = std::f64::consts::PI.powi(2);
        close(hurwitz_zeta(2.0, 1.0).unwrap(), pi2 / 6.0, 1e-12);
        close(hurwitz_zeta(2.0, 0.5).unwrap(), pi2 / 2.0, 1e-12);
        close(hurwitz_zeta(4.0, 1.0).unwrap(), pi2 * pi2 / 90.0, 1e-12);
        assert!(hurwitz_zeta(1.0, 1.0).is_none());
        assert!(hurwitz_zeta(2.0, 0.0).is_none());
        close(dirichlet_eta(1.0).unwrap(), std::f64::consts::LN_2, 1e-12);
        close(dirichlet_eta(2.0).unwrap(), pi2 / 12.0, 1e-12);
        close(dirichlet_eta(0.5).unwrap(), 0.604_898_643_421_630, 1e-9);
        assert!(dirichlet_eta(0.0).is_none());
        assert!(dirichlet_eta(-1.0).is_none());
    }

    #[test]
    fn spherical_bessel_known_values() {
        // j0 = sin x / x, j1 = sin x/x^2 - cos x/x.
        let x = 2.0;
        close(spherical_bessel_j(0, x).unwrap(), x.sin() / x, 1e-15);
        close(
            spherical_bessel_j(1, x).unwrap(),
            x.sin() / (x * x) - x.cos() / x,
            1e-14,
        );
        // Recurrence identity for a higher order, small x
        // (where upward recurrence would be unstable for j).
        let (n, x) = (8usize, 1.5f64);
        let lhs = spherical_bessel_j(n - 1, x).unwrap() + spherical_bessel_j(n + 1, x).unwrap();
        let rhs = (2 * n + 1) as f64 / x * spherical_bessel_j(n, x).unwrap();
        close(lhs, rhs, 1e-12);
        close(spherical_bessel_j(3, 0.0).unwrap(), 0.0, 0.0);
        // y0 = -cos x / x; Wronskian j y' - j' y = 1/x^2 checked
        // via the cross identity j_{n+1} y_n - j_n y_{n+1} = 1/x^2.
        close(spherical_bessel_y(0, x).unwrap(), -x.cos() / x, 1e-15);
        let cross = spherical_bessel_j(4, x).unwrap() * spherical_bessel_y(3, x).unwrap()
            - spherical_bessel_j(3, x).unwrap() * spherical_bessel_y(4, x).unwrap();
        close(cross, 1.0 / (x * x), 1e-12);
        assert!(spherical_bessel_y(0, 0.0).is_none());
        assert!(spherical_bessel_j(MAX_BESSEL_ORDER + 1, 1.0).is_none());
    }

    // -- interior point / NNLS ----------------------------------------

    #[test]
    fn interior_point_standard_form() {
        // min -3x - 5y  s.t. x + y + s1 = 4, 2x + y + s2 = 6,
        // x, y, s >= 0. Optimum x=0? vertices: (0,4):-20,
        // (2,2):-16, (3,0):-9 => (0,4) value -20.
        let c = [-3.0, -5.0, 0.0, 0.0];
        let a = vec![vec![1.0, 1.0, 1.0, 0.0], vec![2.0, 1.0, 0.0, 1.0]];
        let b = [4.0, 6.0];
        let result = interior_point_lp(&c, &a, &b).unwrap();
        close(result.objective, -20.0, 1e-7);
        close(result.x[0], 0.0, 1e-6);
        close(result.x[1], 4.0, 1e-6);
        assert!(result.duality_gap < 1e-8);
    }

    #[test]
    fn interior_point_max_wrapper_and_refusals() {
        // max 3x + 5y, x + y <= 4, 2x + y <= 6 => 20 at (0,4).
        let result =
            interior_point_lp_max(&[3.0, 5.0], &[vec![1.0, 1.0], vec![2.0, 1.0]], &[4.0, 6.0])
                .unwrap();
        close(result.objective, 20.0, 1e-7);
        assert_eq!(result.x.len(), 2);
        // Infeasible: x = 1 and x = 2.
        assert!(interior_point_lp(&[1.0], &[vec![1.0], vec![1.0]], &[1.0, 2.0]).is_none());
        // Unbounded: min -x, x - s = 0.
        assert!(interior_point_lp(&[-1.0, 0.0], &[vec![1.0, -1.0]], &[0.0]).is_none());
        // Malformed.
        assert!(interior_point_lp(&[1.0], &[vec![1.0, 2.0]], &[1.0]).is_none());
        assert!(interior_point_lp(&[f64::NAN], &[vec![1.0]], &[1.0]).is_none());
        assert!(interior_point_lp_max(&[1.0], &[vec![1.0]], &[-1.0]).is_none());
    }

    #[test]
    fn nnls_active_set() {
        // Unconstrained optimum has a negative component.
        let a = vec![vec![1.0, 0.0], vec![0.0, 1.0], vec![1.0, 1.0]];
        let (x, residual) = nnls(&a, &[1.0, -1.0, 0.0]).unwrap();
        close(x[0], 0.5, 1e-10);
        close(x[1], 0.0, 1e-12);
        close(residual, (0.25f64 + 1.0 + 0.25).sqrt(), 1e-10);
        // Exact non-negative fit.
        let (x, residual) = nnls(&a, &[1.0, 2.0, 3.0]).unwrap();
        close(x[0], 1.0, 1e-10);
        close(x[1], 2.0, 1e-10);
        close(residual, 0.0, 1e-10);
        assert!(nnls(&[vec![1.0]], &[1.0, 2.0]).is_none());
        assert!(nnls(&[vec![f64::INFINITY]], &[1.0]).is_none());
    }

    // -- combinatorics / scheduling -----------------------------------

    #[test]
    fn clique_cover_colouring() {
        // Petersen graph: clique number 2, chi = 3, min vertex
        // cover = 10 - alpha = 10 - 4 = 6.
        let mut edges = Vec::new();
        for i in 0..5 {
            edges.push((i, (i + 1) % 5)); // outer cycle
            edges.push((i, i + 5)); // spokes
            edges.push((5 + i, 5 + (i + 2) % 5)); // inner star
        }
        assert_eq!(maximum_clique(10, &edges).unwrap().len(), 2);
        assert_eq!(minimum_vertex_cover(10, &edges).unwrap().len(), 6);
        let (chi, colours) = chromatic_number(10, &edges).unwrap();
        assert_eq!(chi, 3);
        for &(u, v) in &edges {
            assert_ne!(colours[u], colours[v]);
        }
        // K5: clique 5, cover 4, chi 5.
        let k5: Vec<(usize, usize)> = (0..5)
            .flat_map(|u| ((u + 1)..5).map(move |v| (u, v)))
            .collect();
        assert_eq!(maximum_clique(5, &k5).unwrap().len(), 5);
        assert_eq!(minimum_vertex_cover(5, &k5).unwrap().len(), 4);
        assert_eq!(chromatic_number(5, &k5).unwrap().0, 5);
        // Empty graph.
        assert_eq!(maximum_clique(4, &[]).unwrap().len(), 1);
        assert_eq!(minimum_vertex_cover(4, &[]).unwrap().len(), 0);
        assert_eq!(chromatic_number(4, &[]).unwrap().0, 1);
        assert!(maximum_clique(3, &[(0, 3)]).is_none());
    }

    #[test]
    fn set_cover_exact_beats_greedy() {
        // Greedy picks the size-4 set first and needs 3 sets;
        // optimum is 2.
        let sets = vec![
            vec![0, 1, 2, 3],
            vec![0, 1, 4],
            vec![2, 3, 5],
            vec![4],
            vec![5],
        ];
        let cover = minimum_set_cover(6, &sets).unwrap();
        assert_eq!(cover.len(), 2);
        let covered: std::collections::HashSet<usize> =
            cover.iter().flat_map(|&i| sets[i].clone()).collect();
        assert_eq!(covered.len(), 6);
        assert!(minimum_set_cover(3, &[vec![0], vec![1]]).is_none());
        assert_eq!(minimum_set_cover(0, &[]).unwrap().len(), 0);
        assert!(minimum_set_cover(2, &[vec![0, 2]]).is_none());
    }

    #[test]
    fn bin_packing_heuristics_and_exact() {
        let items = [0.6, 0.6, 0.4, 0.4, 0.5, 0.5];
        assert_eq!(bin_packing_exact(&items, 1.0).unwrap(), 3);
        assert!(bin_packing_ffd(&items, 1.0).unwrap().len() >= 3);
        assert!(bin_packing_bfd(&items, 1.0).unwrap().len() >= 3);
        // Classic FFD-suboptimal instance still packs exactly.
        let items2 = [0.5, 0.5, 0.4, 0.4, 0.3, 0.3, 0.3];
        assert_eq!(bin_packing_exact(&items2, 1.0).unwrap(), 3);
        assert_eq!(bin_packing_exact(&[], 1.0).unwrap(), 0);
        assert!(bin_packing_ffd(&[1.5], 1.0).is_none());
        assert!(bin_packing_ffd(&[f64::NAN], 1.0).is_none());
        assert!(bin_packing_exact(&[0.5; 35], 1.0).is_none());
    }

    #[test]
    fn scheduling_rules() {
        // Moore–Hodgson: deadlines force one drop.
        let jobs = [(3.0, 4.0), (2.0, 3.0), (4.0, 9.0), (2.0, 5.0)];
        let (on_time, late) = moore_hodgson(&jobs).unwrap();
        assert_eq!(late, 1);
        assert_eq!(on_time.len(), 3);
        let mut time = 0.0;
        for &j in &on_time {
            time += jobs[j].0;
            assert!(time <= jobs[j].1 + 1e-12);
        }
        // Johnson flow shop known instance.
        let jobs = [(3.0, 2.0), (1.0, 4.0), (2.0, 3.0)];
        let (order, makespan) = johnson_flow_shop(&jobs).unwrap();
        assert_eq!(order.len(), 3);
        close(makespan, 10.0, 1e-12);
        // WSPT: ratios 2/1, 1/2, 3/1 -> order 1, 0, 2.
        let jobs = [(2.0, 1.0), (1.0, 2.0), (3.0, 1.0)];
        let (order, weighted) = wspt_schedule(&jobs).unwrap();
        assert_eq!(order, vec![1, 0, 2]);
        close(weighted, 2.0 * 1.0 + 1.0 * 3.0 + 1.0 * 6.0, 1e-12);
        assert!(moore_hodgson(&[(-1.0, 2.0)]).is_none());
        assert!(wspt_schedule(&[(1.0, 0.0)]).is_none());
        assert!(johnson_flow_shop(&[(f64::NAN, 1.0)]).is_none());
    }

    #[test]
    fn critical_path_cpm() {
        // A(3) -> C(2), B(4) -> C, C -> D(1): duration 7 via B.
        let durations = [3.0, 4.0, 2.0, 1.0];
        let precedence = [(0, 2), (1, 2), (2, 3)];
        let (project, earliest, _latest, slack, path) =
            critical_path(&durations, &precedence).unwrap();
        close(project, 7.0, 1e-12);
        close(earliest[2], 4.0, 1e-12);
        close(slack[0], 1.0, 1e-12);
        close(slack[1], 0.0, 1e-12);
        assert_eq!(path, vec![1, 2, 3]);
        // Cycle refused.
        assert!(critical_path(&durations, &[(0, 1), (1, 0)]).is_none());
        assert!(critical_path(&[], &[]).is_none());
        assert!(critical_path(&[-1.0], &[]).is_none());
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        // Oversized dimensions are refused before allocation
        // proportional to the forged size.
        assert!(dinic_max_flow(MAX_FLOW_NODES + 1, &[], 0, 1).is_none());
        assert!(maximum_clique(MAX_EXACT_VERTICES + 1, &[]).is_none());
        assert!(
            interior_point_lp(&vec![1.0; MAX_IP_VARIABLES + 1], &[vec![1.0]], &[1.0]).is_none()
        );
        assert!(a_star_search(usize::MAX, &[], 0, 1, &[]).is_none());
        assert!(yen_k_shortest_paths(2, &[(0, 1, 1.0)], 0, 1, MAX_K_PATHS + 1).is_none());
        assert!(hurwitz_zeta(f64::INFINITY, 1.0).is_none());
        assert!(elliptic_f(f64::NAN, 0.5).is_none());
        assert!(spherical_bessel_j(2, f64::INFINITY).is_none());
    }
    #[test]
    fn transportation_and_assignment_via_flow() {
        // Supplies 20/30, demands 25/25.
        let (cost, shipments) =
            transportation_problem(&[20, 30], &[25, 25], &[vec![8, 6], vec![4, 9]]).unwrap();
        // Optimal: ship 20 of (0->1) at 6, 25 of (1->0) at 4,
        // 5 of (1->1) at 9 => 120 + 100 + 45 = 265.
        assert_eq!(cost, 265);
        assert_eq!(shipments[0][0] + shipments[0][1], 20);
        assert_eq!(shipments[0][0] + shipments[1][0], 25);
        // Unbalanced refused.
        assert!(transportation_problem(&[10], &[5], &[vec![1]]).is_none());
        // Assignment: max weight perfect matching.
        let weights = vec![vec![9, 2, 7], vec![6, 4, 3], vec![5, 8, 1]];
        let (total, matching) = max_weight_bipartite_matching(&weights).unwrap();
        assert_eq!(total, 7 + 6 + 8);
        let mut used: Vec<usize> = matching.iter().map(|m| m.unwrap()).collect();
        used.sort_unstable();
        assert_eq!(used, vec![0, 1, 2]);
        assert!(max_weight_bipartite_matching(&[vec![i64::MIN]]).is_none());
    }

    #[test]
    fn minimum_mean_cycle_karp() {
        // Cycle 0->1->0 mean (1+3)/2 = 2; cycle 1->2->1 mean
        // (0+0)/2 = 0; self loop at 2 mean 5. Minimum is 0.
        let edges = [
            (0, 1, 1.0),
            (1, 0, 3.0),
            (1, 2, 0.0),
            (2, 1, 0.0),
            (2, 2, 5.0),
        ];
        close(minimum_mean_weight_cycle(3, &edges).unwrap(), 0.0, 1e-12);
        // Negative mean cycle.
        let edges = [(0, 1, -2.0), (1, 0, 0.0)];
        close(minimum_mean_weight_cycle(2, &edges).unwrap(), -1.0, 1e-12);
        // Acyclic refused.
        assert!(minimum_mean_weight_cycle(3, &[(0, 1, 1.0), (1, 2, 1.0)]).is_none());
        assert!(minimum_mean_weight_cycle(2, &[(0, 1, f64::NAN)]).is_none());
    }

    #[test]
    fn expint_sine_cosine_dawson_values() {
        close(expint_e1(1.0).unwrap(), 0.219_383_934_395_520, 1e-12);
        close(expint_e1(2.0).unwrap(), 0.048_900_510_708_061, 1e-12);
        close(expint_e1(5.0).unwrap(), 0.001_148_295_591_275, 1e-12);
        assert!(expint_e1(0.0).is_none());
        close(sine_integral(1.0).unwrap(), 0.946_083_070_367_183, 1e-12);
        close(sine_integral(2.0).unwrap(), 1.605_412_976_802_695, 1e-12);
        close(
            sine_integral(100.0).unwrap(),
            std::f64::consts::FRAC_PI_2,
            0.02,
        );
        close(
            sine_integral(-1.0).unwrap(),
            -sine_integral(1.0).unwrap(),
            1e-14,
        );
        close(cosine_integral(1.0).unwrap(), 0.337_403_922_900_968, 1e-12);
        close(cosine_integral(2.0).unwrap(), 0.422_980_828_774_865, 1e-12);
        assert!(cosine_integral(0.0).is_none());
        assert!(cosine_integral(-1.0).is_none());
        close(dawson_integral(1.0).unwrap(), 0.538_079_506_912_768, 1e-12);
        close(dawson_integral(0.5).unwrap(), 0.424_436_383_502_022, 1e-12);
        close(
            dawson_integral(-1.0).unwrap(),
            -dawson_integral(1.0).unwrap(),
            1e-14,
        );
        close(dawson_integral(10.0).unwrap(), 0.050_253_847_187, 1e-9);
    }
}
