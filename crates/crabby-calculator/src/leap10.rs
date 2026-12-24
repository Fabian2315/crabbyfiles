//! Leap-10 depth: graph algorithms beyond Leap-8 (max flow /
//! min cut, bipartite matching, Hungarian assignment, PageRank,
//! strongly connected components, Eulerian circuits,
//! articulation points and bridges, Held–Karp TSP, greedy
//! colouring), Markov-chain depth (n-step distributions,
//! communicating classes, absorbing-chain fundamental matrix,
//! mean hitting times and hitting probabilities, exact
//! stationary distributions, continuous-time chains by
//! uniformisation, entropy rate), queueing theory (Erlang B/C,
//! M/M/1, M/M/c, M/M/c/K, M/G/1 Pollaczek–Khinchine, priority
//! queues, birth–death stationary laws, staffing search),
//! continued fractions and Pell equations (periodic expansion
//! of √d, exact convergents, fundamental and further Pell
//! solutions, negative Pell, exact periodic-CF values), and
//! amortisation depth (extra principal and lump sums, balloon
//! and graduated-payment loans, adjustable-rate schedules,
//! APR with fees, biweekly payments, refinance NPV).
//!
//! Everything is pure and deterministic: no clock, no OS RNG,
//! no I/O. Hostile inputs — non-finite floats, overflow-sized
//! integers, oversized graphs/matrices, non-stochastic rows,
//! unstable queues (ρ ≥ 1 where a steady state is required),
//! singular systems — are refused (`None`) instead of
//! panicking; every list result is bounded by the `MAX_*`
//! constants below. Honest limits: flow/matching/assignment
//! are exact for the supplied `f64` capacities/costs but
//! inherit floating-point rounding on huge magnitudes; the
//! Held–Karp TSP is exponential and capped at 15 cities;
//! PageRank and uniformisation iterate to a stated tolerance
//! with a bounded budget and refuse rather than returning an
//! unconverged vector; Pell solutions are exact `i128` values
//! and overflow (very large fundamental units) is `None`.

/// Most nodes in a Leap-10 graph input.
pub const MAX_FLOW_NODES: usize = 2_048;
/// Most edges in a Leap-10 graph input.
pub const MAX_FLOW_EDGES: usize = 65_536;
/// Largest side of an assignment cost matrix.
pub const MAX_ASSIGNMENT_DIM: usize = 256;
/// Most states in a Markov chain / generator matrix.
pub const MAX_MARKOV_STATES: usize = 128;
/// Most steps in an n-step Markov distribution (binary powering).
pub const MAX_MARKOV_STEPS: u64 = 1_000_000_000;
/// Most servers in a queueing model.
pub const MAX_SERVERS: u32 = 10_000;
/// Largest finite queue capacity (system size).
pub const MAX_QUEUE_CAPACITY: u32 = 1_000_000;
/// Most priority classes in a priority queue.
pub const MAX_PRIORITY_CLASSES: usize = 64;
/// Largest `d` for √d continued fractions / Pell equations.
pub const MAX_PELL_D: u64 = 1_000_000_000;
/// Most continued-fraction terms handled exactly.
pub const MAX_CF_TERMS: usize = 4_096;
/// Most Pell solutions generated in one call.
pub const MAX_PELL_SOLUTIONS: usize = 256;
/// Most months in an amortisation schedule (100 years).
pub const MAX_AMORT_MONTHS: u32 = 1_200;
/// Most lump sums / rate changes in a schedule input.
pub const MAX_SCHEDULE_EVENTS: usize = 1_200;
/// Most cities in the exact Held–Karp TSP.
pub const MAX_TSP_CITIES: usize = 15;

fn fin(v: f64) -> bool {
    v.is_finite()
}

/// Finite-or-None guard for computed results.
fn some_fin(v: f64) -> Option<f64> {
    if fin(v) {
        Some(v)
    } else {
        None
    }
}

/// Solve `A x = b` by Gaussian elimination with partial
/// pivoting. `None` on shape mismatch, non-finite entries, or
/// a (near-)singular pivot relative to the matrix scale.
fn solve_linear(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    let n = b.len();
    if n == 0 || n > MAX_MARKOV_STATES.max(MAX_ASSIGNMENT_DIM) || a.len() != n {
        return None;
    }
    if a.iter().any(|r| r.len() != n) || !b.iter().all(|v| fin(*v)) {
        return None;
    }
    if a.iter().flatten().any(|v| !fin(*v)) {
        return None;
    }
    // Equilibrate each row by its largest coefficient: a
    // global-scale pivot floor rejected slow-mixing
    // Markov chains whose balance row is ~1e-15 beside
    // the unit sum row (proof25).
    let mut m: Vec<Vec<f64>> = Vec::with_capacity(n);
    for (row, &rhs) in a.iter().zip(b) {
        let scale = row.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        if scale == 0.0 {
            return None;
        }
        let mut r: Vec<f64> = row.iter().map(|v| v / scale).collect();
        r.push(rhs / scale);
        if !fin(r[n]) {
            return None;
        }
        m.push(r);
    }
    let scale = 1.0f64;
    for col in 0..n {
        let mut pivot = col;
        for r in col + 1..n {
            if m[r][col].abs() > m[pivot][col].abs() {
                pivot = r;
            }
        }
        if m[pivot][col].abs() <= 1e-12 * scale {
            return None;
        }
        m.swap(col, pivot);
        let d = m[col][col];
        for r in 0..n {
            if r != col && m[r][col] != 0.0 {
                let f = m[r][col] / d;
                for c in col..=n {
                    m[r][c] -= f * m[col][c];
                }
            }
        }
    }
    let x: Vec<f64> = (0..n).map(|i| m[i][n] / m[i][i]).collect();
    if x.iter().all(|v| fin(*v)) {
        Some(x)
    } else {
        None
    }
}

/// Invert a small square matrix via `solve_linear` columns.
fn invert_matrix(a: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let n = a.len();
    let mut cols = Vec::with_capacity(n);
    for j in 0..n {
        let mut e = vec![0.0; n];
        e[j] = 1.0;
        cols.push(solve_linear(a, &e)?);
    }
    Some(
        (0..n)
            .map(|i| (0..n).map(|j| cols[j][i]).collect())
            .collect(),
    )
}

// ---------------------------------------------------------------------
// Graph depth: flow, matching, assignment, PageRank, SCC, Eulerian,
// articulation/bridges, TSP, colouring
// ---------------------------------------------------------------------

/// A directed capacitated edge for max-flow.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FlowEdge {
    pub from: usize,
    pub to: usize,
    pub capacity: f64,
}

/// Result of a max-flow computation.
#[derive(Clone, Debug, PartialEq)]
pub struct MaxFlow {
    /// Total flow value out of the source.
    pub value: f64,
    /// Flow carried by each input edge, in input order.
    pub flows: Vec<f64>,
    /// Nodes reachable from the source in the final residual
    /// graph: the source side of a minimum s–t cut.
    pub reachable: Vec<bool>,
}

fn flow_inputs_ok(nodes: usize, edges: &[FlowEdge], source: usize, sink: usize) -> bool {
    nodes >= 2
        && nodes <= MAX_FLOW_NODES
        && edges.len() <= MAX_FLOW_EDGES
        && source < nodes
        && sink < nodes
        && source != sink
        && edges
            .iter()
            .all(|e| e.from < nodes && e.to < nodes && fin(e.capacity) && e.capacity >= 0.0)
}

/// Maximum s–t flow by Edmonds–Karp (BFS augmenting paths, so
/// the path count is polynomially bounded; a hard iteration
/// cap also applies). Capacities must be finite and
/// non-negative. The returned `reachable` set certifies a
/// minimum cut of the same value.
pub fn max_flow(nodes: usize, edges: &[FlowEdge], source: usize, sink: usize) -> Option<MaxFlow> {
    if !flow_inputs_ok(nodes, edges, source, sink) {
        return None;
    }
    // Residual adjacency: (to, residual capacity, reverse index,
    // input edge index or usize::MAX for reverse arcs).
    #[derive(Clone, Copy)]
    struct Arc {
        to: usize,
        cap: f64,
        rev: usize,
        edge: usize,
    }
    let mut adj: Vec<Vec<Arc>> = vec![Vec::new(); nodes];
    for (i, e) in edges.iter().enumerate() {
        if e.from == e.to {
            continue; // self-loops never carry s-t flow
        }
        let fwd = adj[e.from].len();
        let rev = adj[e.to].len();
        adj[e.from].push(Arc {
            to: e.to,
            cap: e.capacity,
            rev,
            edge: i,
        });
        adj[e.to].push(Arc {
            to: e.from,
            cap: 0.0,
            rev: fwd,
            edge: usize::MAX,
        });
    }
    // Relative to the smallest positive capacity: an
    // absolute 1e-12 erased tiny-capacity arcs, and
    // scaling with the largest capacity erased a
    // capacity-4 path beside a 2^53 arc, falsely
    // certifying the min cut without it (proof25).
    let min_cap = edges
        .iter()
        .map(|e| e.capacity)
        .filter(|c| *c > 0.0)
        .fold(f64::INFINITY, f64::min);
    let eps = if min_cap.is_finite() {
        min_cap * f64::EPSILON * 4.0
    } else {
        0.0
    };
    let mut value = 0.0f64;
    // Edmonds-Karp needs at most O(VE) augmentations.
    let max_augmentations = nodes.saturating_mul(edges.len().max(1)).min(4_000_000);
    for _ in 0..max_augmentations {
        // BFS for a shortest augmenting path.
        let mut parent: Vec<Option<(usize, usize)>> = vec![None; nodes];
        let mut queue = std::collections::VecDeque::new();
        parent[source] = Some((source, usize::MAX));
        queue.push_back(source);
        while let Some(u) = queue.pop_front() {
            if u == sink {
                break;
            }
            for (ai, arc) in adj[u].iter().enumerate() {
                if arc.cap > eps && parent[arc.to].is_none() {
                    parent[arc.to] = Some((u, ai));
                    queue.push_back(arc.to);
                }
            }
        }
        if parent[sink].is_none() {
            // No augmenting path: optimal. Collect flows/cut.
            let reachable: Vec<bool> = parent.iter().map(|p| p.is_some()).collect();
            let mut flows = vec![0.0f64; edges.len()];
            for arcs in &adj {
                for arc in arcs {
                    if arc.edge != usize::MAX {
                        flows[arc.edge] = edges[arc.edge].capacity - arc.cap;
                    }
                }
            }
            if !fin(value) || flows.iter().any(|f| !fin(*f)) {
                return None;
            }
            return Some(MaxFlow {
                value,
                flows,
                reachable,
            });
        }
        // Bottleneck along the path.
        let mut bottleneck = f64::INFINITY;
        let mut cur = sink;
        while cur != source {
            let (prev, ai) = parent[cur]?;
            bottleneck = bottleneck.min(adj[prev][ai].cap);
            cur = prev;
        }
        if !fin(bottleneck) || bottleneck <= eps {
            return None;
        }
        let mut cur = sink;
        while cur != source {
            let (prev, ai) = parent[cur]?;
            let rev = adj[prev][ai].rev;
            adj[prev][ai].cap -= bottleneck;
            adj[cur][rev].cap += bottleneck;
            cur = prev;
        }
        value += bottleneck;
        if !fin(value) {
            return None;
        }
    }
    None // augmentation budget exhausted (should not happen)
}

/// Indices of input edges crossing the minimum cut certified
/// by a [`MaxFlow`] result (source side → sink side).
pub fn min_cut_edges(edges: &[FlowEdge], flow: &MaxFlow) -> Option<Vec<usize>> {
    if edges.len() != flow.flows.len()
        || edges
            .iter()
            .any(|e| e.from >= flow.reachable.len() || e.to >= flow.reachable.len())
    {
        return None;
    }
    Some(
        edges
            .iter()
            .enumerate()
            .filter(|(_, e)| flow.reachable[e.from] && !flow.reachable[e.to])
            .map(|(i, _)| i)
            .collect(),
    )
}

/// Maximum bipartite matching (Kuhn's augmenting-path method).
/// `edges` are `(left, right)` pairs. Returns, per left vertex,
/// the matched right vertex if any. Duplicate edges are fine.
pub fn bipartite_matching(
    left: usize,
    right: usize,
    edges: &[(usize, usize)],
) -> Option<Vec<Option<usize>>> {
    if left > MAX_FLOW_NODES || right > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    if edges.iter().any(|&(l, r)| l >= left || r >= right) {
        return None;
    }
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); left];
    for &(l, r) in edges {
        if !adj[l].contains(&r) {
            adj[l].push(r);
        }
    }
    fn try_augment(
        u: usize,
        adj: &[Vec<usize>],
        seen: &mut [bool],
        match_r: &mut [Option<usize>],
        depth: usize,
    ) -> bool {
        if depth > adj.len() + 1 {
            return false;
        }
        for &v in &adj[u] {
            if seen[v] {
                continue;
            }
            seen[v] = true;
            match match_r[v] {
                None => {
                    match_r[v] = Some(u);
                    return true;
                }
                Some(other) => {
                    if try_augment(other, adj, seen, match_r, depth + 1) {
                        match_r[v] = Some(u);
                        return true;
                    }
                }
            }
        }
        false
    }
    let mut match_r: Vec<Option<usize>> = vec![None; right];
    for u in 0..left {
        let mut seen = vec![false; right];
        try_augment(u, &adj, &mut seen, &mut match_r, 0);
    }
    let mut result: Vec<Option<usize>> = vec![None; left];
    for (r, l) in match_r.into_iter().enumerate() {
        if let Some(l) = l {
            result[l] = Some(r);
        }
    }
    Some(result)
}

/// Size of a maximum bipartite matching.
pub fn bipartite_matching_size(
    left: usize,
    right: usize,
    edges: &[(usize, usize)],
) -> Option<usize> {
    bipartite_matching(left, right, edges).map(|m| m.iter().filter(|x| x.is_some()).count())
}

/// Minimum-cost assignment (Hungarian algorithm, O(n²·m)).
/// `cost[i][j]` is the cost of assigning row `i` to column
/// `j`; costs must be finite and non-negative. Rectangular
/// matrices are supported: every member of the smaller side
/// is assigned a distinct partner. Returns the column chosen
/// for each row (rows beyond the column count get `usize::MAX`
/// when there are more rows than columns) and the total cost.
pub fn hungarian_assignment(cost: &[Vec<f64>]) -> Option<(Vec<usize>, f64)> {
    let rows = cost.len();
    if rows == 0 || rows > MAX_ASSIGNMENT_DIM {
        return None;
    }
    let cols = cost[0].len();
    if cols == 0
        || cols > MAX_ASSIGNMENT_DIM
        || cost.iter().any(|r| r.len() != cols)
        || cost.iter().flatten().any(|v| !fin(*v) || *v < 0.0)
    {
        return None;
    }
    if rows > cols {
        // Transpose so the core algorithm's rows <= cols holds,
        // then invert the assignment.
        let t: Vec<Vec<f64>> = (0..cols)
            .map(|j| (0..rows).map(|i| cost[i][j]).collect())
            .collect();
        let (assign_t, total) = hungarian_assignment(&t)?;
        let mut assign = vec![usize::MAX; rows];
        for (j, &i) in assign_t.iter().enumerate() {
            assign[i] = j;
        }
        return Some((assign, total));
    }
    // Potentials method (1-indexed columns).
    let n = rows;
    let m = cols;
    let mut u = vec![0.0f64; n + 1];
    let mut v = vec![0.0f64; m + 1];
    let mut p = vec![0usize; m + 1]; // p[j] = row matched to column j (0 = none)
    let mut way = vec![0usize; m + 1];
    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0usize;
        let mut minv = vec![f64::INFINITY; m + 1];
        let mut used = vec![false; m + 1];
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let mut delta = f64::INFINITY;
            let mut j1 = 0usize;
            for j in 1..=m {
                if !used[j] {
                    let cur = cost[i0 - 1][j - 1] - u[i0] - v[j];
                    if cur < minv[j] {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if minv[j] < delta {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }
            if !fin(delta) {
                return None;
            }
            for j in 0..=m {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }
    let mut assign = vec![usize::MAX; n];
    for j in 1..=m {
        if p[j] > 0 {
            assign[p[j] - 1] = j - 1;
        }
    }
    if assign.iter().any(|&j| j == usize::MAX) {
        return None;
    }
    let total: f64 = (0..n).map(|i| cost[i][assign[i]]).sum();
    some_fin(total).map(|t| (assign, t))
}

fn directed_adjacency(nodes: usize, edges: &[(usize, usize)]) -> Option<Vec<Vec<usize>>> {
    if nodes == 0 || nodes > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    if edges.iter().any(|&(a, b)| a >= nodes || b >= nodes) {
        return None;
    }
    let mut adj = vec![Vec::new(); nodes];
    for &(a, b) in edges {
        adj[a].push(b);
    }
    Some(adj)
}

/// PageRank with uniform teleportation. `damping` in [0, 1);
/// dangling nodes redistribute uniformly. Iterates until the
/// L1 change is below 1e-13 (bounded budget; refusal instead
/// of an unconverged vector).
pub fn pagerank(nodes: usize, edges: &[(usize, usize)], damping: f64) -> Option<Vec<f64>> {
    // Cap before allocating the teleport vector: a hostile
    // node count must be refused, not allocated (usize::MAX
    // panicked on capacity overflow).
    if nodes == 0 || nodes > MAX_FLOW_NODES {
        return None;
    }
    let teleport = vec![1.0 / nodes as f64; nodes];
    pagerank_personalized(nodes, edges, damping, &teleport)
}

/// PageRank with a personalised teleport distribution
/// (non-negative, summing to 1 within 1e-9).
pub fn pagerank_personalized(
    nodes: usize,
    edges: &[(usize, usize)],
    damping: f64,
    teleport: &[f64],
) -> Option<Vec<f64>> {
    let adj = directed_adjacency(nodes, edges)?;
    if !fin(damping) || !(0.0..1.0).contains(&damping) || teleport.len() != nodes {
        return None;
    }
    if teleport.iter().any(|v| !fin(*v) || *v < 0.0)
        || (teleport.iter().sum::<f64>() - 1.0).abs() > 1e-9
    {
        return None;
    }
    let mut rank = teleport.to_vec();
    for _ in 0..10_000 {
        let dangling: f64 = (0..nodes)
            .filter(|&i| adj[i].is_empty())
            .map(|i| rank[i])
            .sum();
        let mut next: Vec<f64> = teleport
            .iter()
            .map(|t| (1.0 - damping) * t + damping * dangling * t)
            .collect();
        for (u, outs) in adj.iter().enumerate() {
            if outs.is_empty() {
                continue;
            }
            let share = damping * rank[u] / outs.len() as f64;
            for &w in outs {
                next[w] += share;
            }
        }
        let change: f64 = next.iter().zip(&rank).map(|(a, b)| (a - b).abs()).sum();
        rank = next;
        if change < 1e-13 {
            if rank.iter().all(|v| fin(*v)) {
                return Some(rank);
            }
            return None;
        }
    }
    None
}

/// Strongly connected components (Kosaraju, iterative so deep
/// graphs cannot overflow the stack). Components and their
/// members are sorted for determinism.
pub fn strongly_connected_components(
    nodes: usize,
    edges: &[(usize, usize)],
) -> Option<Vec<Vec<usize>>> {
    let adj = directed_adjacency(nodes, edges)?;
    let mut radj = vec![Vec::new(); nodes];
    for &(a, b) in edges {
        radj[b].push(a);
    }
    let mut visited = vec![false; nodes];
    let mut order = Vec::with_capacity(nodes);
    for start in 0..nodes {
        if visited[start] {
            continue;
        }
        // Iterative DFS recording finish order.
        let mut stack = vec![(start, 0usize)];
        visited[start] = true;
        while let Some(&(u, idx)) = stack.last() {
            if idx < adj[u].len() {
                let w = adj[u][idx];
                if let Some(top) = stack.last_mut() {
                    top.1 += 1;
                }
                if !visited[w] {
                    visited[w] = true;
                    stack.push((w, 0));
                }
            } else {
                order.push(u);
                stack.pop();
            }
        }
    }
    let mut assigned = vec![false; nodes];
    let mut components = Vec::new();
    for &start in order.iter().rev() {
        if assigned[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut stack = vec![start];
        assigned[start] = true;
        while let Some(u) = stack.pop() {
            comp.push(u);
            for &w in &radj[u] {
                if !assigned[w] {
                    assigned[w] = true;
                    stack.push(w);
                }
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    components.sort();
    Some(components)
}

fn undirected_adjacency(
    nodes: usize,
    edges: &[(usize, usize)],
) -> Option<Vec<Vec<(usize, usize)>>> {
    if nodes == 0 || nodes > MAX_FLOW_NODES || edges.len() > MAX_FLOW_EDGES {
        return None;
    }
    if edges.iter().any(|&(a, b)| a >= nodes || b >= nodes) {
        return None;
    }
    let mut adj = vec![Vec::new(); nodes];
    for (i, &(a, b)) in edges.iter().enumerate() {
        adj[a].push((b, i));
        if a != b {
            adj[b].push((a, i));
        }
    }
    Some(adj)
}

/// Eulerian circuit in an undirected graph (Hierholzer), as a
/// vertex sequence of length `edges + 1` starting and ending
/// at the same vertex. `None` unless every vertex has even
/// degree (a self-loop contributes 2) and all edges lie in one
/// connected component (isolated vertices are allowed).
pub fn eulerian_circuit(nodes: usize, edges: &[(usize, usize)]) -> Option<Vec<usize>> {
    let adj = undirected_adjacency(nodes, edges)?;
    if edges.is_empty() {
        return Some(vec![0]);
    }
    let mut degree = vec![0usize; nodes];
    for &(a, b) in edges {
        if a == b {
            degree[a] += 2;
        } else {
            degree[a] += 1;
            degree[b] += 1;
        }
    }
    if degree.iter().any(|d| d % 2 == 1) {
        return None;
    }
    let start = (0..nodes).find(|&i| degree[i] > 0)?;
    // Connectivity of the edge-bearing part.
    let mut seen = vec![false; nodes];
    let mut stack = vec![start];
    seen[start] = true;
    while let Some(u) = stack.pop() {
        for &(w, _) in &adj[u] {
            if !seen[w] {
                seen[w] = true;
                stack.push(w);
            }
        }
    }
    if (0..nodes).any(|i| degree[i] > 0 && !seen[i]) {
        return None;
    }
    let mut adj = adj;
    let mut used = vec![false; edges.len()];
    let mut circuit = Vec::with_capacity(edges.len() + 1);
    let mut stack = vec![start];
    while let Some(&u) = stack.last() {
        // Pop unused incident edges off the adjacency list.
        let mut advanced = false;
        while let Some((w, ei)) = adj[u].pop() {
            if !used[ei] {
                used[ei] = true;
                stack.push(w);
                advanced = true;
                break;
            }
        }
        if !advanced {
            circuit.push(u);
            stack.pop();
        }
    }
    circuit.reverse();
    if circuit.len() == edges.len() + 1 {
        Some(circuit)
    } else {
        None
    }
}

/// Articulation points and bridges of an undirected graph
/// (iterative DFS lowlink). Returns `(articulation_points,
/// bridge_edge_indices)`, both sorted. Parallel edges are
/// handled correctly (neither is a bridge); self-loops are
/// ignored.
pub fn articulation_and_bridges(
    nodes: usize,
    edges: &[(usize, usize)],
) -> Option<(Vec<usize>, Vec<usize>)> {
    let adj = undirected_adjacency(nodes, edges)?;
    let mut disc = vec![usize::MAX; nodes];
    let mut low = vec![0usize; nodes];
    let mut parent_edge = vec![usize::MAX; nodes];
    let mut is_articulation = vec![false; nodes];
    let mut bridges = Vec::new();
    let mut timer = 0usize;
    for root in 0..nodes {
        if disc[root] != usize::MAX {
            continue;
        }
        let mut root_children = 0usize;
        // Stack frames: (node, next adjacency index).
        disc[root] = timer;
        low[root] = timer;
        timer += 1;
        let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
        while let Some(&(u, idx)) = stack.last() {
            if idx < adj[u].len() {
                let (w, ei) = adj[u][idx];
                if let Some(top) = stack.last_mut() {
                    top.1 += 1;
                }
                if ei == parent_edge[u] || w == u {
                    continue;
                }
                if disc[w] != usize::MAX {
                    // Back edge.
                    low[u] = low[u].min(disc[w]);
                } else {
                    disc[w] = timer;
                    low[w] = timer;
                    timer += 1;
                    parent_edge[w] = ei;
                    if u == root {
                        root_children += 1;
                    }
                    stack.push((w, 0));
                }
            } else {
                stack.pop();
                if let Some(&(parent, _)) = stack.last() {
                    // Propagate lowlink to the parent and test
                    // the articulation / bridge conditions.
                    if low[u] > disc[parent] {
                        bridges.push(parent_edge[u]);
                    }
                    if parent != root && low[u] >= disc[parent] {
                        is_articulation[parent] = true;
                    }
                    low[parent] = low[parent].min(low[u]);
                }
            }
        }
        if root_children > 1 {
            is_articulation[root] = true;
        }
    }
    let points: Vec<usize> = (0..nodes).filter(|&i| is_articulation[i]).collect();
    bridges.sort_unstable();
    Some((points, bridges))
}

/// Exact travelling-salesman tour by Held–Karp dynamic
/// programming (≤ [`MAX_TSP_CITIES`] cities). `dist` must be a
/// square matrix of finite non-negative distances with a zero
/// diagonal (symmetry is not required). Returns the tour
/// starting and ending at city 0 and its total length.
pub fn tsp_held_karp(dist: &[Vec<f64>]) -> Option<(Vec<usize>, f64)> {
    let n = dist.len();
    if n == 0 || n > MAX_TSP_CITIES {
        return None;
    }
    if dist.iter().any(|r| r.len() != n)
        || dist.iter().flatten().any(|v| !fin(*v) || *v < 0.0)
        || (0..n).any(|i| dist[i][i] != 0.0)
    {
        return None;
    }
    if n == 1 {
        return Some((vec![0, 0], 0.0));
    }
    let subsets = 1usize << n;
    let mut dp = vec![vec![f64::INFINITY; n]; subsets];
    let mut prev = vec![vec![usize::MAX; n]; subsets];
    dp[1][0] = 0.0;
    for mask in 1..subsets {
        if mask & 1 == 0 {
            continue;
        }
        for last in 0..n {
            if mask & (1 << last) == 0 || !fin(dp[mask][last]) {
                continue;
            }
            for next in 1..n {
                if mask & (1 << next) != 0 {
                    continue;
                }
                let nmask = mask | (1 << next);
                let cand = dp[mask][last] + dist[last][next];
                if cand < dp[nmask][next] {
                    dp[nmask][next] = cand;
                    prev[nmask][next] = last;
                }
            }
        }
    }
    let full = subsets - 1;
    let mut best_last = usize::MAX;
    let mut best = f64::INFINITY;
    for last in 1..n {
        let cand = dp[full][last] + dist[last][0];
        if cand < best {
            best = cand;
            best_last = last;
        }
    }
    if best_last == usize::MAX || !fin(best) {
        return None;
    }
    let mut tour = vec![0usize];
    let mut mask = full;
    let mut cur = best_last;
    let mut tail = Vec::new();
    while cur != 0 {
        tail.push(cur);
        let p = prev[mask][cur];
        if p == usize::MAX {
            return None;
        }
        mask &= !(1 << cur);
        cur = p;
    }
    tail.reverse();
    tour.extend(tail);
    tour.push(0);
    Some((tour, best))
}

/// Greedy graph colouring in Welsh–Powell order (descending
/// degree): each vertex gets the smallest colour not used by
/// its already-coloured neighbours. Returns the colour per
/// vertex and the number of colours used. This is an upper
/// bound on the chromatic number, not always optimal.
pub fn greedy_coloring(nodes: usize, edges: &[(usize, usize)]) -> Option<(Vec<usize>, usize)> {
    let adj = undirected_adjacency(nodes, edges)?;
    if edges.iter().any(|&(a, b)| a == b) {
        return None; // a self-loop is uncolourable
    }
    let mut order: Vec<usize> = (0..nodes).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(adj[i].len()));
    let mut color = vec![usize::MAX; nodes];
    let mut used_colors = 0usize;
    for &u in &order {
        let mut forbidden = vec![false; nodes + 1];
        for &(w, _) in &adj[u] {
            if color[w] != usize::MAX {
                forbidden[color[w]] = true;
            }
        }
        let c = (0..=nodes).find(|&c| !forbidden[c])?;
        color[u] = c;
        used_colors = used_colors.max(c + 1);
    }
    Some((color, used_colors))
}

/// Two-colouring if the undirected graph is bipartite:
/// `Some(colors)` with colours 0/1, `None` if an odd cycle or
/// self-loop makes it non-bipartite (or inputs are invalid —
/// check bounds first if the distinction matters).
pub fn bipartite_coloring(nodes: usize, edges: &[(usize, usize)]) -> Option<Vec<usize>> {
    let adj = undirected_adjacency(nodes, edges)?;
    if edges.iter().any(|&(a, b)| a == b) {
        return None;
    }
    let mut color = vec![usize::MAX; nodes];
    for start in 0..nodes {
        if color[start] != usize::MAX {
            continue;
        }
        color[start] = 0;
        let mut queue = std::collections::VecDeque::from([start]);
        while let Some(u) = queue.pop_front() {
            for &(w, _) in &adj[u] {
                if color[w] == usize::MAX {
                    color[w] = 1 - color[u];
                    queue.push_back(w);
                } else if color[w] == color[u] {
                    return None;
                }
            }
        }
    }
    Some(color)
}

// ---------------------------------------------------------------------
// Markov-chain depth
// ---------------------------------------------------------------------

/// Validate a row-stochastic matrix: square, 1..=128 states,
/// entries in [0, 1], rows summing to 1 within 1e-9.
fn stochastic_ok(p: &[Vec<f64>]) -> bool {
    let n = p.len();
    n >= 1
        && n <= MAX_MARKOV_STATES
        && p.iter().all(|row| {
            row.len() == n
                && row
                    .iter()
                    .all(|v| fin(*v) && *v >= 0.0 && *v <= 1.0 + 1e-12)
                && (row.iter().sum::<f64>() - 1.0).abs() <= 1e-9
        })
}

fn distribution_ok(v: &[f64], n: usize) -> bool {
    v.len() == n
        && v.iter().all(|x| fin(*x) && *x >= 0.0)
        && (v.iter().sum::<f64>() - 1.0).abs() <= 1e-9
}

fn mat_mul(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let n = a.len();
    let mut out = vec![vec![0.0f64; n]; n];
    for i in 0..n {
        for k in 0..n {
            if a[i][k] == 0.0 {
                continue;
            }
            for j in 0..n {
                out[i][j] += a[i][k] * b[k][j];
            }
        }
    }
    if out.iter().flatten().all(|v| fin(*v)) {
        Some(out)
    } else {
        None
    }
}

fn vec_mul_mat(v: &[f64], m: &[Vec<f64>]) -> Option<Vec<f64>> {
    let n = v.len();
    let mut out = vec![0.0f64; n];
    for i in 0..n {
        if v[i] == 0.0 {
            continue;
        }
        for j in 0..n {
            out[j] += v[i] * m[i][j];
        }
    }
    if out.iter().all(|x| fin(*x)) {
        Some(out)
    } else {
        None
    }
}

/// The `steps`-step transition matrix `P^steps` by binary
/// powering (`steps = 0` is the identity).
pub fn markov_transition_power(p: &[Vec<f64>], steps: u64) -> Option<Vec<Vec<f64>>> {
    if !stochastic_ok(p) || steps > MAX_MARKOV_STEPS {
        return None;
    }
    let n = p.len();
    let mut result: Vec<Vec<f64>> = (0..n)
        .map(|i| (0..n).map(|j| if i == j { 1.0 } else { 0.0 }).collect())
        .collect();
    let mut base = p.to_vec();
    let mut e = steps;
    while e > 0 {
        if e & 1 == 1 {
            result = mat_mul(&result, &base)?;
        }
        e >>= 1;
        if e > 0 {
            base = mat_mul(&base, &base)?;
        }
    }
    Some(result)
}

/// Distribution after `steps` steps from an initial
/// distribution, by binary powering.
pub fn markov_n_step_distribution(p: &[Vec<f64>], initial: &[f64], steps: u64) -> Option<Vec<f64>> {
    if !stochastic_ok(p) || !distribution_ok(initial, p.len()) || steps > MAX_MARKOV_STEPS {
        return None;
    }
    let power = markov_transition_power(p, steps)?;
    vec_mul_mat(initial, &power)
}

/// Communicating classes of the chain (states that can reach
/// each other), via SCCs of the positive-probability digraph.
/// Classes and members are sorted.
pub fn markov_communicating_classes(p: &[Vec<f64>]) -> Option<Vec<Vec<usize>>> {
    if !stochastic_ok(p) {
        return None;
    }
    let n = p.len();
    let mut edges = Vec::new();
    for i in 0..n {
        for j in 0..n {
            if p[i][j] > 0.0 {
                edges.push((i, j));
            }
        }
    }
    strongly_connected_components(n, &edges)
}

/// `(recurrent, transient)` state lists: a state is recurrent
/// iff its communicating class is closed (no positive
/// probability of leaving it).
pub fn markov_recurrent_transient(p: &[Vec<f64>]) -> Option<(Vec<usize>, Vec<usize>)> {
    let classes = markov_communicating_classes(p)?;
    let n = p.len();
    let mut class_of = vec![usize::MAX; n];
    for (ci, class) in classes.iter().enumerate() {
        for &s in class {
            class_of[s] = ci;
        }
    }
    let mut closed = vec![true; classes.len()];
    for i in 0..n {
        for j in 0..n {
            if p[i][j] > 0.0 && class_of[i] != class_of[j] {
                closed[class_of[i]] = false;
            }
        }
    }
    let mut recurrent = Vec::new();
    let mut transient = Vec::new();
    for s in 0..n {
        if closed[class_of[s]] {
            recurrent.push(s);
        } else {
            transient.push(s);
        }
    }
    Some((recurrent, transient))
}

/// Exact stationary distribution: solves πP = π with Σπ = 1
/// by linear algebra (unlike the power-iteration steady state
/// in `applied`, this also handles periodic chains, but
/// refuses when the stationary law is not unique — e.g. two
/// closed classes — because the system is then singular).
pub fn markov_stationary_exact(p: &[Vec<f64>]) -> Option<Vec<f64>> {
    if !stochastic_ok(p) {
        return None;
    }
    let n = p.len();
    // Balance form pi_i * (outflow_i) = sum_{j != i} pi_j
    // p_ji, last row replaced by the sum constraint. The
    // (P^T - I) diagonal p_ii - 1 inherits the rounding
    // of p_ii itself: for p_00 = 1 - 1e-15 the represented
    // escape rate is 9.99e-16, shifting pi by ~2e-4 even
    // though the off-diagonal rates 1e-15 / 2e-15 are
    // represented accurately (proof25). Equivalent to
    // P^T - I whenever rows sum to exactly 1.
    let mut a: Vec<Vec<f64>> = (0..n)
        .map(|i| {
            (0..n)
                .map(|j| {
                    if i == j {
                        -(0..n).filter(|&k| k != i).map(|k| p[i][k]).sum::<f64>()
                    } else {
                        p[j][i]
                    }
                })
                .collect()
        })
        .collect();
    let mut b = vec![0.0f64; n];
    a[n - 1] = vec![1.0; n];
    b[n - 1] = 1.0;
    let pi = solve_linear(&a, &b)?;
    if pi.iter().any(|v| *v < -1e-9) || (pi.iter().sum::<f64>() - 1.0).abs() > 1e-6 {
        return None;
    }
    Some(pi.iter().map(|v| v.max(0.0)).collect())
}

/// Absorbing-chain analysis via the fundamental matrix
/// `N = (I − Q)⁻¹` over the transient states.
#[derive(Clone, Debug, PartialEq)]
pub struct AbsorbingChain {
    /// Transient state indices, ascending.
    pub transient: Vec<usize>,
    /// Absorbing state indices (P[i][i] = 1), ascending.
    pub absorbing: Vec<usize>,
    /// `fundamental[i][j]`: expected visits to transient state
    /// `transient[j]` starting from `transient[i]`.
    pub fundamental: Vec<Vec<f64>>,
    /// `absorption[i][k]`: probability of eventual absorption
    /// in `absorbing[k]` starting from `transient[i]`.
    pub absorption: Vec<Vec<f64>>,
    /// Expected steps to absorption from each transient state.
    pub expected_steps: Vec<f64>,
}

/// Analyse an absorbing chain. `None` unless there is at
/// least one absorbing state and every transient state can
/// reach absorption (equivalently `I − Q` is invertible; a
/// closed non-absorbing class makes it singular and is
/// refused).
pub fn markov_absorbing_analysis(p: &[Vec<f64>]) -> Option<AbsorbingChain> {
    if !stochastic_ok(p) {
        return None;
    }
    let n = p.len();
    // Absorbing means no escape probability at all: a
    // 1e-12 tolerance on P[i][i] swallowed a genuine
    // 1e-13 escape and misclassified the state.
    let absorbing: Vec<usize> = (0..n)
        .filter(|&i| (0..n).all(|j| j == i || p[i][j] == 0.0) && p[i][i] > 0.0)
        .collect();
    let transient: Vec<usize> = (0..n).filter(|i| !absorbing.contains(i)).collect();
    if absorbing.is_empty() {
        return None;
    }
    if transient.is_empty() {
        return Some(AbsorbingChain {
            transient,
            absorbing,
            fundamental: Vec::new(),
            absorption: Vec::new(),
            expected_steps: Vec::new(),
        });
    }
    let t = transient.len();
    let imq: Vec<Vec<f64>> = (0..t)
        .map(|i| {
            (0..t)
                .map(|j| (if i == j { 1.0 } else { 0.0 }) - p[transient[i]][transient[j]])
                .collect()
        })
        .collect();
    let fundamental = invert_matrix(&imq)?;
    // Absorption probabilities B = N R.
    let mut absorption = vec![vec![0.0f64; absorbing.len()]; t];
    for i in 0..t {
        for (k, &a) in absorbing.iter().enumerate() {
            let mut s = 0.0;
            for j in 0..t {
                s += fundamental[i][j] * p[transient[j]][a];
            }
            absorption[i][k] = s;
        }
    }
    let expected_steps: Vec<f64> = fundamental.iter().map(|row| row.iter().sum()).collect();
    if fundamental.iter().flatten().any(|v| !fin(*v) || *v < -1e-9)
        || absorption.iter().flatten().any(|v| !fin(*v))
        || expected_steps.iter().any(|v| !fin(*v) || *v < 0.0)
    {
        return None;
    }
    Some(AbsorbingChain {
        transient,
        absorbing,
        fundamental,
        absorption,
        expected_steps,
    })
}

/// Mean hitting time of `target` from every state
/// (`h[target] = 0`, `h[i] = 1 + Σⱼ P[i][j] h[j]`).
/// `None` when some state cannot reach the target with
/// probability 1 (the linear system is singular or the
/// solution goes negative).
pub fn markov_mean_hitting_times(p: &[Vec<f64>], target: usize) -> Option<Vec<f64>> {
    if !stochastic_ok(p) || target >= p.len() {
        return None;
    }
    let n = p.len();
    if n == 1 {
        return Some(vec![0.0]);
    }
    let others: Vec<usize> = (0..n).filter(|&i| i != target).collect();
    let m = others.len();
    let a: Vec<Vec<f64>> = (0..m)
        .map(|i| {
            (0..m)
                .map(|j| (if i == j { 1.0 } else { 0.0 }) - p[others[i]][others[j]])
                .collect()
        })
        .collect();
    let b = vec![1.0f64; m];
    let sol = solve_linear(&a, &b)?;
    if sol.iter().any(|v| *v < -1e-9) {
        return None;
    }
    let mut h = vec![0.0f64; n];
    for (idx, &state) in others.iter().enumerate() {
        h[state] = sol[idx].max(0.0);
    }
    Some(h)
}

/// Probability that the chain, starting from `start`, hits
/// the `good` set before the `bad` set. Boundary states
/// resolve immediately (1 on good, 0 on bad; a state in both
/// sets is refused). Solves the harmonic equations; states
/// that can reach neither set make the system singular and
/// are refused rather than guessed.
pub fn markov_hit_probability_before(
    p: &[Vec<f64>],
    start: usize,
    good: &[usize],
    bad: &[usize],
) -> Option<f64> {
    if !stochastic_ok(p) || start >= p.len() {
        return None;
    }
    let n = p.len();
    // Deduplicate via state flags first: the overlap check
    // was good x bad `contains`, quadratic on duplicate-
    // padded lists (1e10 comparisons for a 2-state chain).
    if good.is_empty() || good.iter().chain(bad).any(|&s| s >= n) {
        return None;
    }
    let mut is_good = vec![false; n];
    let mut is_bad = vec![false; n];
    for &s in good {
        is_good[s] = true;
    }
    for &s in bad {
        if is_good[s] {
            return None;
        }
        is_bad[s] = true;
    }
    let good: Vec<usize> = (0..n).filter(|&s| is_good[s]).collect();
    if is_good[start] {
        return Some(1.0);
    }
    if is_bad[start] {
        return Some(0.0);
    }
    let interior: Vec<usize> = (0..n).filter(|s| !is_good[*s] && !is_bad[*s]).collect();
    let m = interior.len();
    let a: Vec<Vec<f64>> = (0..m)
        .map(|i| {
            (0..m)
                .map(|j| (if i == j { 1.0 } else { 0.0 }) - p[interior[i]][interior[j]])
                .collect()
        })
        .collect();
    let b: Vec<f64> = interior
        .iter()
        .map(|&i| good.iter().map(|&g| p[i][g]).sum())
        .collect();
    let sol = solve_linear(&a, &b)?;
    let idx = interior.iter().position(|&s| s == start)?;
    let v = sol[idx];
    if fin(v) && (-1e-9..=1.0 + 1e-9).contains(&v) {
        Some(v.clamp(0.0, 1.0))
    } else {
        None
    }
}

/// Entropy rate of a stationary chain, in bits per step:
/// `−Σᵢ πᵢ Σⱼ P[i][j] log₂ P[i][j]`.
pub fn markov_entropy_rate(p: &[Vec<f64>], stationary: &[f64]) -> Option<f64> {
    if !stochastic_ok(p) || !distribution_ok(stationary, p.len()) {
        return None;
    }
    let mut rate = 0.0f64;
    for (i, row) in p.iter().enumerate() {
        if stationary[i] == 0.0 {
            continue;
        }
        for &prob in row {
            if prob > 0.0 {
                rate -= stationary[i] * prob * prob.log2();
            }
        }
    }
    some_fin(rate)
}

/// Validate a CTMC generator: square, off-diagonal entries
/// ≥ 0, diagonal ≤ 0, rows summing to 0 within a tolerance
/// relative to the row scale. An absolute 1e-9 tolerance
/// accepted a mass-leaking generator whose entries were
/// themselves ~1e-12.
fn generator_ok(q: &[Vec<f64>]) -> bool {
    let n = q.len();
    n >= 1
        && n <= MAX_MARKOV_STATES
        && q.iter().enumerate().all(|(i, row)| {
            if row.len() != n {
                return false;
            }
            let scale = row.iter().fold(0.0f64, |m, v| m.max(v.abs()));
            row.iter().enumerate().all(|(j, v)| {
                fin(*v)
                    && if i == j {
                        *v <= 1e-12 * scale
                    } else {
                        *v >= 0.0
                    }
            }) && row.iter().sum::<f64>().abs() <= 1e-9 * scale
        })
}

/// Stationary distribution of a continuous-time chain with
/// generator `q` (solves πQ = 0, Σπ = 1; refuses when not
/// unique).
pub fn ctmc_stationary(q: &[Vec<f64>]) -> Option<Vec<f64>> {
    if !generator_ok(q) {
        return None;
    }
    let n = q.len();
    let mut a: Vec<Vec<f64>> = (0..n).map(|i| (0..n).map(|j| q[j][i]).collect()).collect();
    let mut b = vec![0.0f64; n];
    a[n - 1] = vec![1.0; n];
    b[n - 1] = 1.0;
    let pi = solve_linear(&a, &b)?;
    if pi.iter().any(|v| *v < -1e-9) || (pi.iter().sum::<f64>() - 1.0).abs() > 1e-6 {
        return None;
    }
    Some(pi.iter().map(|v| v.max(0.0)).collect())
}

/// Distribution of a CTMC after time `t ≥ 0`, by uniformisation:
/// with Λ ≥ max exit rate, `π(t) = Σₖ e^(−Λt)(Λt)ᵏ/k! · π₀Pᵏ`
/// for the embedded chain `P = I + Q/Λ`. The Poisson tail is
/// truncated once terms fall below 1e-15 (bounded iterations;
/// very large Λt is refused instead of looping).
pub fn ctmc_distribution(q: &[Vec<f64>], initial: &[f64], t: f64) -> Option<Vec<f64>> {
    if !generator_ok(q) || !distribution_ok(initial, q.len()) || !fin(t) || t < 0.0 {
        return None;
    }
    let n = q.len();
    if t == 0.0 {
        return Some(initial.to_vec());
    }
    let lambda = (0..n).map(|i| -q[i][i]).fold(0.0f64, f64::max);
    if lambda == 0.0 {
        return Some(initial.to_vec()); // no transitions at all
    }
    let lt = lambda * t;
    if !fin(lt) || lt > 100_000.0 {
        return None;
    }
    let embedded: Vec<Vec<f64>> = (0..n)
        .map(|i| {
            (0..n)
                .map(|j| (if i == j { 1.0 } else { 0.0 }) + q[i][j] / lambda)
                .collect()
        })
        .collect();
    // Poisson weights by recurrence from k = 0; for large lt
    // the early weights underflow to 0, which is fine because
    // the recurrence re-grows them (w_{k+1} = w_k * lt/(k+1)
    // starting from exp(-lt) can stay 0 if exp(-lt) underflows,
    // so seed at the mode instead when lt is large).
    let mut result = vec![0.0f64; n];
    let mut vec_k = initial.to_vec();
    if lt <= 700.0 {
        let mut weight = (-lt).exp();
        for k in 0..200_000usize {
            for i in 0..n {
                result[i] += weight * vec_k[i];
            }
            if k as f64 > lt && weight < 1e-16 {
                break;
            }
            weight *= lt / (k + 1) as f64;
            vec_k = vec_mul_mat(&vec_k, &embedded)?;
            if !fin(weight) {
                return None;
            }
        }
    } else {
        // Seed at k0 = floor(lt) with a log-weight, walk both
        // directions. vec_k needs P^k0 applied first.
        let k0 = lt.floor() as u64;
        let log_w0 = -lt + k0 as f64 * lt.ln() - log_factorial(k0);
        let w0 = log_w0.exp();
        if !fin(w0) || w0 == 0.0 {
            return None;
        }
        let power = markov_transition_power(&embedded, k0)?;
        let vec_k0 = vec_mul_mat(initial, &power)?;
        // Upward from k0.
        let mut weight = w0;
        let mut v = vec_k0.clone();
        for k in k0..k0 + 200_000 {
            for i in 0..n {
                result[i] += weight * v[i];
            }
            if weight < 1e-16 && (k as f64) > lt {
                break;
            }
            weight *= lt / (k + 1) as f64;
            v = vec_mul_mat(&v, &embedded)?;
        }
        // Downward from k0-1: need P^(k0-1), P^(k0-2), ... —
        // recompute each from the initial vector would be
        // quadratic; instead step the weight down and apply
        // one fewer power by tracking vectors from scratch is
        // also quadratic. Bounded alternative: only the tail
        // below k0 - 12*sqrt(lt) is negligible, and lt <= 1e5
        // keeps the direct recomputation of those vectors via
        // binary powering acceptable (<= ~4000 terms).
        let spread = (12.0 * lt.sqrt()).ceil() as u64 + 10;
        let lo = k0.saturating_sub(spread);
        let mut weight = w0;
        // weight at k = lo, by walking the recurrence down.
        for k in (lo + 1..=k0).rev() {
            weight *= k as f64 / lt;
        }
        let mut v = vec_mul_mat(initial, &markov_transition_power(&embedded, lo)?)?;
        for k in lo..k0 {
            for i in 0..n {
                result[i] += weight * v[i];
            }
            weight *= lt / (k + 1) as f64;
            v = vec_mul_mat(&v, &embedded)?;
        }
    }
    if result.iter().all(|v| fin(*v) && *v >= -1e-9) {
        Some(result.iter().map(|v| v.max(0.0)).collect())
    } else {
        None
    }
}

fn log_factorial(k: u64) -> f64 {
    // Lanczos-free: direct sum is fine for k <= 1e5 but slow
    // in a loop; use Stirling with correction terms.
    if k < 2 {
        return 0.0;
    }
    let x = k as f64;
    x * x.ln() - x + 0.5 * (2.0 * std::f64::consts::PI * x).ln() + 1.0 / (12.0 * x)
        - 1.0 / (360.0 * x * x * x)
}

// ---------------------------------------------------------------------
// Queueing theory
// ---------------------------------------------------------------------

/// Steady-state metrics for a queue. Times are in the same
/// units as `1/rate`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QueueMetrics {
    /// Traffic intensity ρ = λ/(cμ) (per-server utilisation
    /// for work-conserving models; for finite-capacity models
    /// this is the offered load per server, which may exceed 1).
    pub utilization: f64,
    /// Probability an arrival must wait (all servers busy);
    /// for loss/finite systems, the blocking probability is in
    /// `prob_blocked`.
    pub prob_wait: f64,
    /// Probability an arrival is turned away (finite capacity
    /// or loss systems; 0 otherwise).
    pub prob_blocked: f64,
    /// Probability the system is empty.
    pub prob_empty: f64,
    /// Mean number in system.
    pub mean_in_system: f64,
    /// Mean number waiting in queue.
    pub mean_in_queue: f64,
    /// Mean sojourn (wait + service) time.
    pub mean_sojourn: f64,
    /// Mean waiting time before service.
    pub mean_wait: f64,
}

fn queue_rates_ok(lambda: f64, mu: f64) -> bool {
    fin(lambda) && fin(mu) && lambda > 0.0 && mu > 0.0
}

fn metrics_finite(m: &QueueMetrics) -> bool {
    [
        m.utilization,
        m.prob_wait,
        m.prob_blocked,
        m.prob_empty,
        m.mean_in_system,
        m.mean_in_queue,
        m.mean_sojourn,
        m.mean_wait,
    ]
    .iter()
    .all(|v| fin(*v))
}

/// Erlang B blocking probability for offered load `a = λ/μ`
/// erlangs and `c` servers (loss system M/M/c/c), by the
/// stable recurrence — no factorials, so large `c` is safe.
pub fn erlang_b(offered_load: f64, servers: u32) -> Option<f64> {
    if !fin(offered_load) || offered_load < 0.0 || servers == 0 || servers > MAX_SERVERS {
        return None;
    }
    if offered_load == 0.0 {
        return Some(0.0);
    }
    // Stable form b = 1 / (1 + k/(a*b)): a*b overflowed to
    // inf/inf at huge offered load although B -> 1.
    let mut b = 1.0f64;
    for k in 1..=servers {
        b = 1.0 / (1.0 + (k as f64 / offered_load) / b);
    }
    some_fin(b)
}

/// Erlang C probability that an arrival waits, for offered
/// load `a` and `c` servers. Requires `a < c` (stable queue).
pub fn erlang_c(offered_load: f64, servers: u32) -> Option<f64> {
    if !fin(offered_load)
        || offered_load < 0.0
        || servers == 0
        || servers > MAX_SERVERS
        || offered_load >= servers as f64
    {
        return None;
    }
    let b = erlang_b(offered_load, servers)?;
    // Denominator (1-rho) + rho*b with 1-rho formed as
    // (c-a)/c: c-a is exact near saturation (Sterbenz),
    // the rounded rho was not.
    let c = servers as f64;
    some_fin(b / ((c - offered_load) / c + (offered_load / c) * b))
}

/// M/M/1 steady state. Requires λ < μ.
pub fn mm1_queue(lambda: f64, mu: f64) -> Option<QueueMetrics> {
    if !queue_rates_ok(lambda, mu) || lambda >= mu {
        return None;
    }
    let rho = lambda / mu;
    // delta = mu-lambda first: 1-rho from the rounded
    // ratio cost 10% at lambda = 1e16, mu = 1e16+2
    // (proof25).
    let delta = mu - lambda;
    let mean_system = lambda / delta;
    let m = QueueMetrics {
        utilization: rho,
        prob_wait: rho,
        prob_blocked: 0.0,
        prob_empty: delta / mu,
        mean_in_system: mean_system,
        // rho^2/(1-rho) directly: mean_system - rho
        // cancelled to 0 for tiny rho.
        mean_in_queue: mean_system * rho,
        mean_sojourn: 1.0 / (mu - lambda),
        mean_wait: rho / (mu - lambda),
    };
    if metrics_finite(&m) {
        Some(m)
    } else {
        None
    }
}

/// M/M/c steady state via Erlang C. Requires λ < cμ.
pub fn mmc_queue(lambda: f64, mu: f64, servers: u32) -> Option<QueueMetrics> {
    if !queue_rates_ok(lambda, mu) || servers == 0 || servers > MAX_SERVERS {
        return None;
    }
    let a = lambda / mu;
    let c = servers as f64;
    if a >= c {
        return None;
    }
    let prob_wait = erlang_c(a, servers)?;
    // Scale-invariant forms: c*mu overflowed to inf at huge
    // rates, zeroing the wait/queue of a stable queue.
    // mean_queue = a*C/(c-a); mean_wait = mean_queue/lambda
    // formed as (C/(c-a))/mu to avoid the same overflow.
    // Gap c - lambda/mu in scaled arithmetic: the rounded
    // a lost it near saturation, as in mm1 (proof25).
    let gap = crate::numeric::ScaledFloat::from_f64(c)
        .sub(
            crate::numeric::ScaledFloat::from_f64(lambda)
                .div(crate::numeric::ScaledFloat::from_f64(mu)),
        )
        .to_f64()?;
    if gap <= 0.0 {
        return None;
    }
    let mean_queue = a * prob_wait / gap;
    let mean_wait = (prob_wait / gap) / mu;
    // P(empty): from the normalising sum, computed by
    // recurrence with periodic rescaling. The terms peak
    // near e^a, which overflows for a >~ 710 although
    // P(empty) itself is still representable (subnormal)
    // up to a ~ 744; the rescale exponent is carried in
    // log space and folded back at the end.
    let mut term = 1.0f64;
    let mut sum = 1.0f64;
    let mut log_scale = 0.0f64;
    for k in 1..servers {
        term *= a / k as f64;
        sum += term;
        if term > 1e200 {
            term *= 1e-200;
            sum *= 1e-200;
            log_scale += 200.0 * std::f64::consts::LN_10;
        }
    }
    term *= a / c; // a^c / c!
    sum += term * c / gap;
    let prob_empty = (-sum.ln() - log_scale).exp();
    let m = QueueMetrics {
        utilization: a / c,
        prob_wait,
        prob_blocked: 0.0,
        prob_empty,
        mean_in_system: mean_queue + a,
        mean_in_queue: mean_queue,
        mean_sojourn: mean_wait + 1.0 / mu,
        mean_wait,
    };
    if metrics_finite(&m) {
        Some(m)
    } else {
        None
    }
}

/// M/M/c/K steady state: `servers` servers, system capacity
/// `capacity ≥ servers` (arrivals finding `capacity` present
/// are blocked). Always stable, including ρ ≥ 1. Stationary
/// probabilities are built by a normalised recurrence so
/// large capacities do not overflow.
pub fn mmck_queue(lambda: f64, mu: f64, servers: u32, capacity: u32) -> Option<QueueMetrics> {
    if !queue_rates_ok(lambda, mu)
        || servers == 0
        || servers > MAX_SERVERS
        || capacity < servers
        || capacity > MAX_QUEUE_CAPACITY
    {
        return None;
    }
    let a = lambda / mu;
    // Unnormalised weights w_n = a^n / n! (n <= c),
    // a^n / (c! c^(n-c)) (n > c), built relative to the peak
    // weight. The ratios w_n / w_{n-1} = a / min(n, c) fall
    // monotonically, so the peak is at capacity when a >= c
    // and near n = a otherwise; walking outward from it
    // every weight is <= 1 and the aggregates accumulate in
    // one O(K) pass. (Rescaling the stored weights whenever
    // w overflowed rescanned all of them per step at high
    // load: O(K^2), and w stayed infinite anyway.)
    let servers = servers as usize;
    let capacity = capacity as usize;
    let peak = if a >= servers as f64 {
        capacity
    } else {
        (a.floor() as usize).min(capacity)
    };
    let (mut total, mut system_sum, mut busy_sum, mut wait_sum, mut queue_sum) =
        (0.0, 0.0, 0.0, 0.0, 0.0);
    let (mut empty_weight, mut blocked_weight) = (0.0, 0.0);
    let mut add = |n: usize, w: f64| {
        total += w;
        system_sum += n as f64 * w;
        busy_sum += n.min(servers) as f64 * w;
        // Queue sum accumulated directly: mean_system -
        // mean_busy cancelled to 0 at tiny load (both round
        // to a = lambda/mu), reporting an empty queue/wait
        // although the queue is ~a^(c+1)-scale representable.
        queue_sum += n.saturating_sub(servers) as f64 * w;
        if n >= servers {
            wait_sum += w;
        }
        if n == 0 {
            empty_weight = w;
        }
        if n == capacity {
            blocked_weight = w;
        }
    };
    let mut w = 1.0f64;
    for n in (0..=peak).rev() {
        add(n, w);
        if n > 0 {
            w *= n.min(servers) as f64 / a;
        }
    }
    let mut w = 1.0f64;
    for n in (peak + 1)..=capacity {
        w *= a / n.min(servers) as f64;
        add(n, w);
    }
    if !fin(total) || total <= 0.0 {
        return None;
    }
    let prob_blocked = blocked_weight / total;
    let mean_system = system_sum / total;
    let mean_busy = busy_sum / total;
    // Throughput = mu * mean busy servers. The textbook
    // lambda * (1 - prob_blocked) cancels to exactly 0
    // when blocking rounds to 1 at high load, reporting
    // zero sojourn/wait for a permanently full system.
    let lambda_eff = mu * mean_busy;
    let mean_queue = queue_sum / total;
    let prob_wait = wait_sum / total;
    let m = QueueMetrics {
        utilization: a / servers as f64,
        prob_wait,
        prob_blocked,
        prob_empty: empty_weight / total,
        mean_in_system: mean_system,
        mean_in_queue: mean_queue,
        mean_sojourn: if lambda_eff > 0.0 {
            mean_system / lambda_eff
        } else {
            0.0
        },
        mean_wait: if lambda_eff > 0.0 {
            mean_queue / lambda_eff
        } else {
            0.0
        },
    };
    if metrics_finite(&m) {
        Some(m)
    } else {
        None
    }
}

/// M/G/1 steady state by the Pollaczek–Khinchine formula.
/// `mean_service` = E[S], `second_moment_service` = E[S²]
/// (must satisfy E[S²] ≥ E[S]²). Requires ρ = λE[S] < 1.
pub fn mg1_queue(
    lambda: f64,
    mean_service: f64,
    second_moment_service: f64,
) -> Option<QueueMetrics> {
    if !fin(lambda)
        || lambda <= 0.0
        || !fin(mean_service)
        || mean_service <= 0.0
        || !fin(second_moment_service)
        // E[S^2] >= E[S]^2 compared as a ratio: mean^2
        // underflowed to 0 for tiny mean_service, accepting
        // an impossible E[S^2] = 0.
        || second_moment_service / mean_service < mean_service * (1.0 - 1e-12)
    {
        return None;
    }
    let rho = lambda * mean_service;
    if rho >= 1.0 {
        return None;
    }
    // (lambda * E[S^2]) * lambda: lambda^2 overflowed
    // before a tiny second moment could shrink it.
    let mean_queue = (lambda * second_moment_service) * lambda / (2.0 * (1.0 - rho));
    let mean_wait = mean_queue / lambda;
    let m = QueueMetrics {
        utilization: rho,
        prob_wait: rho,
        prob_blocked: 0.0,
        prob_empty: 1.0 - rho,
        mean_in_system: mean_queue + rho,
        mean_in_queue: mean_queue,
        mean_sojourn: mean_wait + mean_service,
        mean_wait,
    };
    if metrics_finite(&m) {
        Some(m)
    } else {
        None
    }
}

/// M/D/1 (deterministic service): M/G/1 with E[S²] = E[S]².
pub fn md1_queue(lambda: f64, mu: f64) -> Option<QueueMetrics> {
    if !queue_rates_ok(lambda, mu) {
        return None;
    }
    // Direct M/D/1 formulas: E[S]^2 underflowed to 0 at
    // mu = 1e200 (and overflowed at tiny mu), refusing a
    // queue whose metrics are all representable.
    let rho = lambda / mu;
    if rho >= 1.0 {
        return None;
    }
    let mean_queue = rho * rho / (2.0 * (1.0 - rho));
    let mean_wait = mean_queue / lambda;
    let m = QueueMetrics {
        utilization: rho,
        prob_wait: rho,
        prob_blocked: 0.0,
        prob_empty: 1.0 - rho,
        mean_in_system: mean_queue + rho,
        mean_in_queue: mean_queue,
        mean_sojourn: mean_wait + 1.0 / mu,
        mean_wait,
    };
    if metrics_finite(&m) {
        Some(m)
    } else {
        None
    }
}

/// One priority class for [`priority_queue_waits`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PriorityClass {
    pub lambda: f64,
    pub mean_service: f64,
    pub second_moment_service: f64,
}

/// Mean queueing wait per class in an M/G/1 non-preemptive
/// priority queue (Cobham's formula), classes ordered from
/// highest priority (index 0) to lowest. Requires total
/// utilisation < 1.
pub fn priority_queue_waits(classes: &[PriorityClass]) -> Option<Vec<f64>> {
    if classes.is_empty() || classes.len() > MAX_PRIORITY_CLASSES {
        return None;
    }
    let mut rho_total = 0.0f64;
    let mut residual = 0.0f64; // (1/2) Σ λᵢ E[Sᵢ²]
    for c in classes {
        if !fin(c.lambda)
            || c.lambda <= 0.0
            || !fin(c.mean_service)
            || c.mean_service <= 0.0
            || !fin(c.second_moment_service)
            || c.second_moment_service / c.mean_service < c.mean_service * (1.0 - 1e-12)
        {
            return None;
        }
        rho_total += c.lambda * c.mean_service;
        residual += 0.5 * c.lambda * c.second_moment_service;
    }
    if rho_total >= 1.0 || !fin(residual) {
        return None;
    }
    let mut waits = Vec::with_capacity(classes.len());
    let mut sigma_prev = 0.0f64; // Σ_{i<k} ρᵢ
    for c in classes {
        let sigma = sigma_prev + c.lambda * c.mean_service;
        let wait = residual / ((1.0 - sigma_prev) * (1.0 - sigma));
        waits.push(some_fin(wait)?);
        sigma_prev = sigma;
    }
    Some(waits)
}

/// Stationary distribution of a finite birth–death process:
/// `birth[n]` is the rate n → n+1 and `death[n]` the rate
/// n+1 → n, for n = 0..K-1, giving probabilities over
/// 0..=K states. Rates must be positive (a zero rate splits
/// the chain and is refused).
pub fn birth_death_stationary(birth: &[f64], death: &[f64]) -> Option<Vec<f64>> {
    let k = birth.len();
    if k == 0 || k > MAX_QUEUE_CAPACITY as usize || death.len() != k {
        return None;
    }
    if birth.iter().chain(death).any(|v| !fin(*v) || *v <= 0.0) {
        return None;
    }
    // Log weights, shifted by their max before
    // exponentiating: the plain recurrence underflowed to
    // 0 in a deep valley and never recovered when later
    // ratios climbed back (weights 1, 1e-200, 1e-400,
    // 1e-200, 1 reported the last state as impossible).
    // Kahan summation keeps the log-weight accurate when
    // large positive and negative log-ratios cancel.
    let mut log_weights = Vec::with_capacity(k + 1);
    let (mut log_w, mut compensation) = (0.0f64, 0.0f64);
    log_weights.push(log_w);
    for n in 0..k {
        let step = birth[n].ln() - death[n].ln() - compensation;
        let next = log_w + step;
        compensation = (next - log_w) - step;
        log_w = next;
        if !fin(log_w) {
            return None;
        }
        log_weights.push(log_w);
    }
    let max_log = log_weights.iter().fold(f64::NEG_INFINITY, |m, v| m.max(*v));
    let weights: Vec<f64> = log_weights.iter().map(|v| (v - max_log).exp()).collect();
    let total: f64 = weights.iter().sum();
    if !fin(total) || total <= 0.0 {
        return None;
    }
    Some(weights.iter().map(|x| x / total).collect())
}

/// M/M/1 sojourn-time CDF: P(T ≤ t) = 1 − e^(−(μ−λ)t).
pub fn mm1_sojourn_cdf(lambda: f64, mu: f64, t: f64) -> Option<f64> {
    if !queue_rates_ok(lambda, mu) || lambda >= mu || !fin(t) || t < 0.0 {
        return None;
    }
    // -expm1: 1 - exp(-tiny) cancelled to 0.
    some_fin(-(-(mu - lambda) * t).exp_m1())
}

/// M/M/1 waiting-time (in queue) CDF:
/// P(W ≤ t) = 1 − ρ e^(−(μ−λ)t) for t ≥ 0 (atom 1−ρ at 0).
pub fn mm1_wait_cdf(lambda: f64, mu: f64, t: f64) -> Option<f64> {
    if !queue_rates_ok(lambda, mu) || lambda >= mu || !fin(t) || t < 0.0 {
        return None;
    }
    // (1 - rho) - rho*expm1(-x): the direct form lost the
    // increment over the atom at 0 for tiny t.
    let rho = lambda / mu;
    some_fin((1.0 - rho) - rho * (-(mu - lambda) * t).exp_m1())
}

/// Smallest server count `c` (searched up to [`MAX_SERVERS`])
/// whose M/M/c mean wait is at most `max_mean_wait`.
pub fn required_servers(lambda: f64, mu: f64, max_mean_wait: f64) -> Option<u32> {
    if !queue_rates_ok(lambda, mu) || !fin(max_mean_wait) || max_mean_wait < 0.0 {
        return None;
    }
    let start = ((lambda / mu).floor() as u32).saturating_add(1).max(1);
    for c in start..=MAX_SERVERS {
        if let Some(m) = mmc_queue(lambda, mu, c) {
            if m.mean_wait <= max_mean_wait {
                return Some(c);
            }
        }
    }
    None
}

/// Little's law: mean number from arrival rate and mean time
/// in system (or any consistent pair). Trivial but checked.
pub fn littles_law_mean_number(lambda: f64, mean_time: f64) -> Option<f64> {
    if fin(lambda) && fin(mean_time) && lambda >= 0.0 && mean_time >= 0.0 {
        some_fin(lambda * mean_time)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Continued fractions and Pell equations
// ---------------------------------------------------------------------

fn isqrt_u64(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = (n as f64).sqrt() as u64;
    // Correct the float estimate (at most a few steps).
    while (x as u128 + 1) * (x as u128 + 1) <= n as u128 {
        x += 1;
    }
    while (x as u128) * (x as u128) > n as u128 {
        x -= 1;
    }
    x
}

/// Periodic continued fraction of √d: returns `(a0, period)`
/// with √d = [a0; period, period, …]. `None` for d = 0, a
/// perfect square, or d above [`MAX_PELL_D`].
pub fn sqrt_continued_fraction(d: u64) -> Option<(u64, Vec<u64>)> {
    if d == 0 || d > MAX_PELL_D {
        return None;
    }
    let a0 = isqrt_u64(d);
    if a0 * a0 == d {
        return None;
    }
    let mut period = Vec::new();
    let (mut m, mut den, mut a) = (0i128, 1i128, a0 as i128);
    loop {
        m = den * a - m;
        den = (d as i128 - m * m) / den;
        if den == 0 {
            return None;
        }
        a = (a0 as i128 + m) / den;
        period.push(a as u64);
        if a == 2 * a0 as i128 {
            break;
        }
        if period.len() > MAX_CF_TERMS {
            return None;
        }
    }
    Some((a0, period))
}

/// Exact convergents `p/q` of a continued-fraction term list
/// `[a0; a1, …]`, in order, with checked `i128` arithmetic.
/// Terms after the first must be positive. Stops (refuses)
/// on overflow rather than wrapping.
pub fn cf_convergents(terms: &[i128]) -> Option<Vec<(i128, i128)>> {
    if terms.is_empty() || terms.len() > MAX_CF_TERMS {
        return None;
    }
    if terms[1..].iter().any(|&a| a <= 0) {
        return None;
    }
    let mut out = Vec::with_capacity(terms.len());
    let (mut p_prev, mut p_cur) = (0i128, 1i128);
    let (mut q_prev, mut q_cur) = (1i128, 0i128);
    for &a in terms {
        let p = a.checked_mul(p_cur)?.checked_add(p_prev)?;
        let q = a.checked_mul(q_cur)?.checked_add(q_prev)?;
        out.push((p, q));
        p_prev = p_cur;
        p_cur = p;
        q_prev = q_cur;
        q_cur = q;
    }
    Some(out)
}

/// Exact continued fraction of a rational `num/den`
/// (floor form, matching `analysis::continued_fraction`).
pub fn rational_continued_fraction(num: i128, den: i128) -> Option<Vec<i128>> {
    if den == 0 {
        return None;
    }
    let (mut n, mut d) = (num, den);
    if d < 0 {
        n = n.checked_neg()?;
        d = d.checked_neg()?;
    }
    let mut terms = Vec::new();
    loop {
        let a = n.div_euclid(d);
        terms.push(a);
        let r = n.rem_euclid(d);
        if r == 0 {
            break;
        }
        n = d;
        d = r;
        if terms.len() > MAX_CF_TERMS {
            return None;
        }
    }
    Some(terms)
}

/// Floating value of a finite continued fraction, evaluated
/// from the tail. Terms after the first must be positive.
pub fn cf_value(terms: &[i128]) -> Option<f64> {
    if terms.is_empty() || terms.len() > MAX_CF_TERMS || terms[1..].iter().any(|&a| a <= 0) {
        return None;
    }
    let mut value = *terms.last()? as f64;
    for &a in terms[..terms.len() - 1].iter().rev() {
        if value == 0.0 {
            return None;
        }
        value = a as f64 + 1.0 / value;
        if !fin(value) {
            return None;
        }
    }
    some_fin(value)
}

/// An exact quadratic irrational `(p + √d) / q`, normalised
/// with `q > 0` and common factors removed where possible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuadraticIrrational {
    pub p: i128,
    pub d: i128,
    pub q: i128,
}

impl QuadraticIrrational {
    /// Floating approximation.
    pub fn to_f64(&self) -> Option<f64> {
        if self.q == 0 || self.d < 0 {
            return None;
        }
        some_fin((self.p as f64 + (self.d as f64).sqrt()) / self.q as f64)
    }
}

fn gcd_i128(a: i128, b: i128) -> i128 {
    // unsigned_abs: i128::MIN has no positive i128 absolute
    // value. The gcd itself only reaches 2^127 when both
    // inputs are i128::MIN/0, where saturating is the honest
    // i128 answer and callers' checked divisions refuse.
    let (mut a, mut b) = (a.unsigned_abs(), b.unsigned_abs());
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    i128::try_from(a).unwrap_or(i128::MAX)
}

/// Exact value of a purely periodic continued fraction
/// `[a0; period, period, …]` as a [`QuadraticIrrational`].
/// Derived from the period matrix: with convergents of the
/// period giving `x = (P x + P') / (Q x + Q')` shifted by
/// `a0`, solving the resulting quadratic. All arithmetic is
/// checked `i128`.
pub fn periodic_cf_value(a0: i128, period: &[i128]) -> Option<QuadraticIrrational> {
    if period.is_empty() || period.len() > 64 || period.iter().any(|&a| a <= 0) {
        return None;
    }
    // Matrix M = prod [[a_i, 1], [1, 0]] over the period; the
    // tail y = [period; period...] satisfies
    // y = (M00 y + M01) / (M10 y + M11).
    let (mut m00, mut m01, mut m10, mut m11) = (1i128, 0i128, 0i128, 1i128);
    for &a in period {
        let n00 = a.checked_mul(m00)?.checked_add(m01)?;
        let n01 = m00;
        let n10 = a.checked_mul(m10)?.checked_add(m11)?;
        let n11 = m10;
        m00 = n00;
        m01 = n01;
        m10 = n10;
        m11 = n11;
    }
    // M10 y^2 + (M11 - M00) y - M01 = 0, positive root:
    // y = ((M00 - M11) + sqrt((M00-M11)^2 + 4 M10 M01)) / (2 M10)
    if m10 <= 0 {
        return None;
    }
    let b = m00.checked_sub(m11)?;
    let disc = b
        .checked_mul(b)?
        .checked_add(4i128.checked_mul(m10)?.checked_mul(m01)?)?;
    if disc < 0 {
        return None;
    }
    // x = a0 + 1/y. Rationalise: 1/y = 2 M10 / (b + sqrt(disc))
    // = 2 M10 (sqrt(disc) - b) / (disc - b^2), and
    // disc - b^2 = 4 M10 M01, so 1/y = (sqrt(disc) - b)/(2 M01)
    // when M01 > 0. (M01 is the period's numerator convergent
    // tail and is positive for a non-empty period.)
    if m01 <= 0 {
        return None;
    }
    // x = a0 + (sqrt(disc) - b) / (2 M01)
    //   = ((2 M01 a0 - b) + sqrt(disc)) / (2 M01)
    let p = 2i128.checked_mul(m01)?.checked_mul(a0)?.checked_sub(b)?;
    let q = 2i128.checked_mul(m01)?;
    // Reduce by gcd(p, q) when it also divides... only safe to
    // divide through if gcd divides the sqrt coefficient (1),
    // i.e. never unless gcd = 1; but we can extract square
    // factors from disc to shrink d.
    let mut d = disc;
    let mut scale = 1i128;
    let mut f = 2i128;
    while f.checked_mul(f).map(|sq| sq <= d).unwrap_or(false) {
        let sq = f * f;
        while d % sq == 0 {
            d /= sq;
            scale *= f;
        }
        f += 1;
        if f > 1_000_000 {
            break;
        }
    }
    // x = (p + scale*sqrt(d)) / q; divide p, scale, q by
    // their common gcd.
    let g = gcd_i128(gcd_i128(p, scale), q);
    if g > 1 {
        // (p/g + (scale/g) sqrt(d)) / (q/g) is not of the
        // (P + sqrt(D))/Q form unless scale/g == 1; fold the
        // remaining scale into D instead.
        let p2 = p / g;
        let s2 = scale / g;
        let q2 = q / g;
        return Some(QuadraticIrrational {
            p: p2,
            d: d.checked_mul(s2.checked_mul(s2)?)?,
            q: q2,
        });
    }
    Some(QuadraticIrrational {
        p,
        d: d.checked_mul(scale.checked_mul(scale)?)?,
        q,
    })
}

/// Fundamental (smallest x > 1) solution of the Pell equation
/// `x² − d·y² = 1`, exactly, via the period of √d: if the
/// period length is even the convergent at `period_len − 1`
/// solves it, if odd the one at `2·period_len − 1`. `None`
/// for square/invalid `d` or `i128` overflow (d with a huge
/// fundamental unit, e.g. d = 61 fits, d = 109 does not).
pub fn pell_fundamental(d: u64) -> Option<(i128, i128)> {
    let (a0, period) = sqrt_continued_fraction(d)?;
    let take = if period.len() % 2 == 0 {
        period.len()
    } else {
        2 * period.len()
    };
    let mut terms: Vec<i128> = vec![a0 as i128];
    for i in 0..take - 1 {
        terms.push(period[i % period.len()] as i128);
    }
    let convergents = cf_convergents(&terms)?;
    let (x, y) = *convergents.last()?;
    // Verify exactly before returning.
    let lhs = x.checked_mul(x)?;
    let rhs = (d as i128).checked_mul(y.checked_mul(y)?)?.checked_add(1)?;
    if lhs == rhs && x > 1 && y > 0 {
        Some((x, y))
    } else {
        None
    }
}

/// The first `count` positive solutions of `x² − d·y² = 1`
/// (powers of the fundamental unit), exact `i128`. Stops
/// early — returning fewer — if the next power overflows.
pub fn pell_solutions(d: u64, count: usize) -> Option<Vec<(i128, i128)>> {
    if count == 0 || count > MAX_PELL_SOLUTIONS {
        return None;
    }
    let (x1, y1) = pell_fundamental(d)?;
    let mut out = vec![(x1, y1)];
    while out.len() < count {
        let (x, y) = *out.last()?;
        let nx = x
            .checked_mul(x1)?
            .checked_add((d as i128).checked_mul(y)?.checked_mul(y1)?);
        let ny = x.checked_mul(y1)?.checked_add(y.checked_mul(x1)?);
        match (nx, ny) {
            (Some(nx), Some(ny)) => out.push((nx, ny)),
            _ => break,
        }
    }
    Some(out)
}

/// Whether the negative Pell equation `x² − d·y² = −1` is
/// solvable: exactly when the period of √d has odd length.
pub fn negative_pell_solvable(d: u64) -> Option<bool> {
    let (_, period) = sqrt_continued_fraction(d)?;
    Some(period.len() % 2 == 1)
}

/// Smallest positive solution of `x² − d·y² = −1` when one
/// exists (the convergent at `period_len − 1` for odd
/// periods); `None` when unsolvable, invalid, or overflowing.
/// Use [`negative_pell_solvable`] to distinguish.
pub fn negative_pell(d: u64) -> Option<(i128, i128)> {
    let (a0, period) = sqrt_continued_fraction(d)?;
    if period.len() % 2 == 0 {
        return None;
    }
    let mut terms: Vec<i128> = vec![a0 as i128];
    for &a in &period[..period.len() - 1] {
        terms.push(a as i128);
    }
    let convergents = cf_convergents(&terms)?;
    let (x, y) = *convergents.last()?;
    let lhs = x.checked_mul(x)?;
    let rhs = (d as i128).checked_mul(y.checked_mul(y)?)?.checked_sub(1)?;
    if lhs == rhs && x > 0 && y > 0 {
        Some((x, y))
    } else {
        None
    }
}

/// Best rational approximation `p/q` to √d with
/// `1 ≤ q ≤ max_denominator`, chosen among convergents and
/// intermediate (semi-)convergents of the periodic expansion
/// — the complete candidate set for best approximations.
/// Ties break toward the smaller denominator.
pub fn sqrt_best_approximation(d: u64, max_denominator: u64) -> Option<(i128, i128)> {
    if max_denominator == 0 || max_denominator > 1_000_000_000_000 {
        return None;
    }
    let (a0, period) = sqrt_continued_fraction(d)?;
    let mut best: Option<(i128, i128)> = None;
    let consider = |p: i128, q: i128, best: &mut Option<(i128, i128)>| {
        if q >= 1 && q <= max_denominator as i128 {
            // Exact error comparison: once p/q rounds to
            // sqrt(d) in f64, every better candidate ties at
            // err 0 and the smaller denominator wrongly won.
            let better = match best {
                None => true,
                Some((bp, bq)) => {
                    sqrt_approx_error_cmp(d, p, q, *bp, *bq) == std::cmp::Ordering::Less
                        || (p == *bp && q < *bq)
                }
            };
            if better {
                *best = Some((p, q));
            }
        }
    };
    // Walk terms, tracking the last two convergents, and test
    // semiconvergents (k p_{n-1} + p_{n-2})/(k q_{n-1}+q_{n-2})
    // for 1 <= k <= a_n.
    let (mut p_prev, mut p_cur) = (0i128, 1i128);
    let (mut q_prev, mut q_cur) = (1i128, 0i128);
    for step in 0..(MAX_CF_TERMS) {
        let a = if step == 0 {
            a0 as i128
        } else {
            period[(step - 1) % period.len()] as i128
        };
        for k in 1..=a {
            let p = k.checked_mul(p_cur)?.checked_add(p_prev)?;
            let q = k.checked_mul(q_cur)?.checked_add(q_prev)?;
            if q > max_denominator as i128 && k == a {
                // Full convergent already too big; semiconvergents
                // with smaller k were considered above.
            }
            consider(p, q, &mut best);
        }
        let p = a.checked_mul(p_cur)?.checked_add(p_prev)?;
        let q = a.checked_mul(q_cur)?.checked_add(q_prev)?;
        p_prev = p_cur;
        p_cur = p;
        q_prev = q_cur;
        q_cur = q;
        if q > max_denominator as i128 {
            break;
        }
    }
    best
}

/// Compare `|p1/q1 - sqrt(d)|` with `|p2/q2 - sqrt(d)|`
/// exactly. With `A = |p^2 - d q^2|` the error is
/// `A / (q (p + q sqrt(d)))`; cross-multiplying gives a
/// comparison of `X1 + Y1 sqrt(d)` against `X2 + Y2 sqrt(d)`
/// in integers, decided with [`crate::leap12::BigInt`]
/// (the products overflow i128 at the denominator cap).
fn sqrt_approx_error_cmp(d: u64, p1: i128, q1: i128, p2: i128, q2: i128) -> std::cmp::Ordering {
    use crate::leap12::BigInt;
    use std::cmp::Ordering;
    let a = |p: i128, q: i128| -> BigInt {
        let v = p.checked_mul(p).and_then(|pp| {
            (d as i128)
                .checked_mul(q)
                .and_then(|dq| dq.checked_mul(q))
                .map(|dqq| pp - dqq)
        });
        match v {
            Some(v) => BigInt::from_i128(v).abs(),
            None => BigInt::from_i128(p)
                .mul(&BigInt::from_i128(p))
                .and_then(|pp| {
                    BigInt::from_u64(d)
                        .mul(&BigInt::from_i128(q))
                        .and_then(|dq| dq.mul(&BigInt::from_i128(q)))
                        .and_then(|dqq| pp.sub(&dqq))
                })
                .map(|v| v.abs())
                .unwrap_or_else(BigInt::zero),
        }
    };
    let (a1, a2) = (a(p1, q1), a(p2, q2));
    // X_i = A_i * q_j * p_j, Y_i = A_i * q_j^2 (j = other).
    let xy = |a: &BigInt, q: i128, p: i128| -> (BigInt, BigInt) {
        let aq = a.mul(&BigInt::from_i128(q)).unwrap_or_else(BigInt::zero);
        (
            aq.mul(&BigInt::from_i128(p)).unwrap_or_else(BigInt::zero),
            aq.mul(&BigInt::from_i128(q)).unwrap_or_else(BigInt::zero),
        )
    };
    let (x1, y1) = xy(&a1, q2, p2);
    let (x2, y2) = xy(&a2, q1, p1);
    let u = x1.sub(&x2).unwrap_or_else(BigInt::zero);
    let v = y1.sub(&y2).unwrap_or_else(BigInt::zero);
    // Sign of u + v*sqrt(d).
    let (su, sv) = (u.signum(), v.signum());
    if su == 0 {
        return sv.cmp(&0);
    }
    if sv == 0 || su == sv {
        return su.cmp(&0);
    }
    // Opposite signs: compare u^2 with d*v^2.
    let lhs = u.mul(&u).unwrap_or_else(BigInt::zero);
    let rhs = v
        .mul(&v)
        .and_then(|vv| vv.mul(&BigInt::from_u64(d)))
        .unwrap_or_else(BigInt::zero);
    let ord = lhs.sub(&rhs).map(|diff| diff.signum()).unwrap_or(0);
    if ord == 0 {
        Ordering::Equal
    } else if su > 0 {
        // u > 0 > v: positive iff u^2 > d v^2.
        if ord > 0 {
            Ordering::Greater
        } else {
            Ordering::Less
        }
    } else if ord > 0 {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

/// Exact floor square root of a non-negative `i128`:
/// f64 seed, two Newton steps, then unit correction
/// (comparisons by division so no square overflows).
fn isqrt_i128(value: i128) -> i128 {
    if value <= 0 {
        return 0;
    }
    let mut x = ((value as f64).sqrt() as i128).max(1);
    for _ in 0..2 {
        let y = (x + value / x) / 2;
        if y == x {
            break;
        }
        x = y.max(1);
    }
    while x + 1 <= value / (x + 1) {
        x += 1;
    }
    while x > value / x {
        x -= 1;
    }
    x
}

/// All solutions of `x² − d·y² = n` with `0 ≤ y ≤ y_max` by
/// direct exact search (bounded: `y_max ≤ 10⁷`). Useful for
/// small generalised Pell equations; not a completeness proof
/// beyond the bound.
pub fn pell_generalized_search(d: u64, n: i128, y_max: u64) -> Option<Vec<(i128, i128)>> {
    if d == 0 || d > MAX_PELL_D || y_max > 10_000_000 {
        return None;
    }
    let mut out = Vec::new();
    for y in 0..=y_max {
        let value = (d as i128)
            .checked_mul((y as i128).checked_mul(y as i128)?)?
            .checked_add(n)?;
        if value < 0 {
            continue;
        }
        // i128 square root: converting to u64 aborted the
        // search once d*y^2 passed u64::MAX (proof25).
        let x = isqrt_i128(value);
        if x.checked_mul(x) == Some(value) {
            out.push((x, y as i128));
        }
        if out.len() > 100_000 {
            return None;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Amortisation depth
// ---------------------------------------------------------------------

/// One period of an extended amortisation schedule.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ExtendedAmortRow {
    pub period: u32,
    pub payment: f64,
    pub interest: f64,
    pub principal_paid: f64,
    pub extra_paid: f64,
    pub balance: f64,
}

/// A full extended schedule with totals.
#[derive(Clone, Debug, PartialEq)]
pub struct ExtendedSchedule {
    pub rows: Vec<ExtendedAmortRow>,
    /// Contractual monthly payment (before extras).
    pub payment: f64,
    pub total_interest: f64,
    pub total_paid: f64,
    /// Period in which the balance reaches zero.
    pub payoff_period: u32,
    /// Interest saved versus the plain schedule with no extras
    /// (0 for schedules without an extra-payment baseline).
    pub interest_saved: f64,
}

fn loan_inputs_ok(principal: f64, annual_rate_percent: f64, months: u32) -> bool {
    fin(principal)
        && principal > 0.0
        && fin(annual_rate_percent)
        && annual_rate_percent >= 0.0
        && annual_rate_percent <= 1_000.0
        && months >= 1
        && months <= MAX_AMORT_MONTHS
}

/// Level monthly payment amortising `principal` over `months`
/// at a nominal annual rate in percent (monthly compounding).
pub fn level_payment(principal: f64, annual_rate_percent: f64, months: u32) -> Option<f64> {
    if !loan_inputs_ok(principal, annual_rate_percent, months) {
        return None;
    }
    let r = annual_rate_percent / 1200.0;
    if r == 0.0 {
        return some_fin(principal / months as f64);
    }
    // expm1(months * log1p(r)) keeps factor - 1 accurate for
    // tiny r, where (1 + r)^months rounds to exactly 1.0 and
    // the payment was refused. Payment = P*r*(1 + 1/(f-1)).
    // For large exponents growth overflows although the
    // payment tends to P*r: use the discount form
    // P*r / (1 - exp(-months*log1p(r))) there.
    let exponent = months as f64 * r.ln_1p();
    if exponent > 700.0 {
        return some_fin(principal * r / (1.0 - (-exponent).exp()));
    }
    let growth = exponent.exp_m1();
    if !fin(growth) || growth <= 0.0 {
        return None;
    }
    some_fin(principal * r * (1.0 + 1.0 / growth))
}

fn schedule_totals(rows: &[ExtendedAmortRow]) -> Option<(f64, f64)> {
    let interest: f64 = rows.iter().map(|r| r.interest).sum();
    let paid: f64 = rows.iter().map(|r| r.payment + r.extra_paid).sum();
    if fin(interest) && fin(paid) {
        Some((interest, paid))
    } else {
        None
    }
}

/// Amortisation with a fixed extra principal payment each
/// month plus dated lump sums `(month, amount)` (1-based
/// months). The contractual payment is the plain level
/// payment; extras shorten the term. Reports interest saved
/// against the no-extra baseline.
pub fn amortization_with_extra(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
    extra_monthly: f64,
    lump_sums: &[(u32, f64)],
) -> Option<ExtendedSchedule> {
    if !loan_inputs_ok(principal, annual_rate_percent, months)
        || !fin(extra_monthly)
        || extra_monthly < 0.0
        || lump_sums.len() > MAX_SCHEDULE_EVENTS
        || lump_sums
            .iter()
            .any(|&(m, amt)| m == 0 || m > MAX_AMORT_MONTHS || !fin(amt) || amt < 0.0)
    {
        return None;
    }
    let payment = level_payment(principal, annual_rate_percent, months)?;
    let r = annual_rate_percent / 1200.0;
    let mut balance = principal;
    let mut rows = Vec::new();
    for period in 1..=months {
        let interest = balance * r;
        let due = balance + interest;
        let pay = payment.min(due);
        let principal_paid = pay - interest;
        balance -= principal_paid;
        let mut extra = extra_monthly;
        for &(m, amt) in lump_sums {
            if m == period {
                extra += amt;
            }
        }
        extra = extra.min(balance);
        balance -= extra;
        // Relative snap: an absolute 1e-9 repaid a
        // 1e-12 loan in month 1.
        if balance <= principal * 1e-12 {
            balance = 0.0;
        }
        rows.push(ExtendedAmortRow {
            period,
            payment: pay,
            interest,
            principal_paid,
            extra_paid: extra,
            balance,
        });
        if balance == 0.0 {
            break;
        }
    }
    if rows.last().map(|row| row.balance) != Some(0.0) {
        return None;
    }
    let (total_interest, total_paid) = schedule_totals(&rows)?;
    // Baseline interest with no extras.
    let baseline = amortization_with_extra_baseline(principal, annual_rate_percent, months)?;
    Some(ExtendedSchedule {
        payoff_period: rows.len() as u32,
        rows,
        payment,
        total_interest,
        total_paid,
        interest_saved: (baseline - total_interest).max(0.0),
    })
}

fn amortization_with_extra_baseline(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
) -> Option<f64> {
    let payment = level_payment(principal, annual_rate_percent, months)?;
    let r = annual_rate_percent / 1200.0;
    let mut balance = principal;
    let mut interest_total = 0.0f64;
    for _ in 1..=months {
        let interest = balance * r;
        interest_total += interest;
        balance -= payment.min(balance + interest) - interest;
        // Relative snap: an absolute 1e-9 repaid a
        // 1e-12 loan in month 1.
        if balance <= principal * 1e-12 {
            break;
        }
    }
    some_fin(interest_total)
}

/// Remaining balance after `paid_months` level payments
/// (closed form; 0 once the term is complete).
pub fn balance_after_payments(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
    paid_months: u32,
) -> Option<f64> {
    if !loan_inputs_ok(principal, annual_rate_percent, months) {
        return None;
    }
    if paid_months >= months {
        return Some(0.0);
    }
    let payment = level_payment(principal, annual_rate_percent, months)?;
    let r = annual_rate_percent / 1200.0;
    if r == 0.0 {
        return some_fin(principal - payment * paid_months as f64);
    }
    // Discounted form: payment * (1 - (1+r)^-remaining)/r.
    // The growth form rounded (1+r)^paid to exactly 1 for
    // tiny r (balance read as the full principal halfway
    // through) and overflowed for large exponents.
    let remaining = (months - paid_months) as f64;
    let balance = payment * (-(-remaining * r.ln_1p()).exp_m1()) / r;
    if fin(balance) {
        Some(balance.max(0.0))
    } else {
        None
    }
}

/// Balloon loan: payments are sized as if amortising over
/// `amort_months`, but the whole remaining balance falls due
/// at `balloon_month ≤ amort_months`. Returns the schedule
/// (final row's payment includes the balloon) — the balloon
/// amount itself is the final row's `payment` minus the
/// regular payment, also returned via `interest_saved`'s
/// sibling field misuse avoided: use
/// [`balloon_amount`] for the figure directly.
pub fn balloon_schedule(
    principal: f64,
    annual_rate_percent: f64,
    amort_months: u32,
    balloon_month: u32,
) -> Option<ExtendedSchedule> {
    if !loan_inputs_ok(principal, annual_rate_percent, amort_months)
        || balloon_month == 0
        || balloon_month > amort_months
    {
        return None;
    }
    let payment = level_payment(principal, annual_rate_percent, amort_months)?;
    let r = annual_rate_percent / 1200.0;
    let mut balance = principal;
    let mut rows = Vec::new();
    for period in 1..=balloon_month {
        let interest = balance * r;
        if period == balloon_month {
            let due = balance + interest;
            rows.push(ExtendedAmortRow {
                period,
                payment: due,
                interest,
                principal_paid: balance,
                extra_paid: 0.0,
                balance: 0.0,
            });
            balance = 0.0;
        } else {
            let principal_paid = payment - interest;
            balance -= principal_paid;
            rows.push(ExtendedAmortRow {
                period,
                payment,
                interest,
                principal_paid,
                extra_paid: 0.0,
                balance,
            });
        }
    }
    let _ = balance;
    let (total_interest, total_paid) = schedule_totals(&rows)?;
    Some(ExtendedSchedule {
        payoff_period: balloon_month,
        rows,
        payment,
        total_interest,
        total_paid,
        interest_saved: 0.0,
    })
}

/// The balloon amount due at `balloon_month` (remaining
/// balance plus that month's interest, replacing the regular
/// payment).
pub fn balloon_amount(
    principal: f64,
    annual_rate_percent: f64,
    amort_months: u32,
    balloon_month: u32,
) -> Option<f64> {
    if balloon_month == 0 || balloon_month > amort_months {
        return None;
    }
    let balance = balance_after_payments(
        principal,
        annual_rate_percent,
        amort_months,
        balloon_month - 1,
    )?;
    some_fin(balance * (1.0 + annual_rate_percent / 1200.0))
}

/// Initial monthly payment for a graduated-payment loan whose
/// payment grows by `annual_growth_percent` every 12 months
/// and exactly amortises over `months`. Solved in closed
/// form by discounting the growing payment stream.
pub fn graduated_initial_payment(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
    annual_growth_percent: f64,
) -> Option<f64> {
    if !loan_inputs_ok(principal, annual_rate_percent, months)
        || !fin(annual_growth_percent)
        || annual_growth_percent <= -100.0
        || annual_growth_percent > 1_000.0
    {
        return None;
    }
    let r = annual_rate_percent / 1200.0;
    let g = annual_growth_percent / 100.0;
    // PV of 1 unit of initial payment.
    let mut pv = 0.0f64;
    for month in 1..=months {
        let year = (month - 1) / 12;
        let payment = (1.0 + g).powi(year as i32);
        pv += payment / (1.0 + r).powi(month as i32);
    }
    if !fin(pv) || pv <= 0.0 {
        return None;
    }
    some_fin(principal / pv)
}

/// Graduated-payment schedule (payment steps up annually).
/// The final payment is trimmed to the amount due.
pub fn graduated_schedule(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
    annual_growth_percent: f64,
) -> Option<ExtendedSchedule> {
    let initial = graduated_initial_payment(
        principal,
        annual_rate_percent,
        months,
        annual_growth_percent,
    )?;
    let r = annual_rate_percent / 1200.0;
    let g = annual_growth_percent / 100.0;
    let mut balance = principal;
    let mut rows = Vec::new();
    for period in 1..=months {
        let interest = balance * r;
        let scheduled = initial * (1.0 + g).powi(((period - 1) / 12) as i32);
        let pay = if period == months {
            balance + interest
        } else {
            scheduled.min(balance + interest)
        };
        let principal_paid = pay - interest;
        balance -= principal_paid;
        // Relative snap: an absolute 1e-9 repaid a
        // 1e-12 loan in month 1.
        if balance <= principal * 1e-12 {
            balance = 0.0;
        }
        rows.push(ExtendedAmortRow {
            period,
            payment: pay,
            interest,
            principal_paid,
            extra_paid: 0.0,
            balance,
        });
        if balance == 0.0 {
            break;
        }
    }
    if rows.last().map(|row| row.balance) != Some(0.0) {
        return None;
    }
    let (total_interest, total_paid) = schedule_totals(&rows)?;
    Some(ExtendedSchedule {
        payoff_period: rows.len() as u32,
        rows,
        payment: initial,
        total_interest,
        total_paid,
        interest_saved: 0.0,
    })
}

/// Adjustable-rate schedule: `rate_changes` lists
/// `(start_month, annual_rate_percent)` segments (first must
/// start at month 1, strictly increasing). At each change the
/// payment is recalculated to amortise the remaining balance
/// over the remaining term.
pub fn adjustable_rate_schedule(
    principal: f64,
    months: u32,
    rate_changes: &[(u32, f64)],
) -> Option<ExtendedSchedule> {
    if !fin(principal)
        || principal <= 0.0
        || months == 0
        || months > MAX_AMORT_MONTHS
        || rate_changes.is_empty()
        || rate_changes.len() > MAX_SCHEDULE_EVENTS
        || rate_changes[0].0 != 1
        || rate_changes
            .windows(2)
            .any(|w| w[1].0 <= w[0].0 || w[1].0 > months)
        || rate_changes
            .iter()
            .any(|&(_, rate)| !fin(rate) || rate < 0.0 || rate > 1_000.0)
    {
        return None;
    }
    let mut balance = principal;
    let mut rows = Vec::new();
    let mut current_rate = rate_changes[0].1;
    let mut payment = level_payment(principal, current_rate, months)?;
    let first_payment = payment;
    for period in 1..=months {
        if let Some(&(_, rate)) = rate_changes.iter().find(|&&(m, _)| m == period) {
            if period > 1 {
                current_rate = rate;
                payment = level_payment(balance, current_rate, months - period + 1)?;
            }
        }
        let interest = balance * current_rate / 1200.0;
        let pay = if period == months {
            balance + interest
        } else {
            payment.min(balance + interest)
        };
        let principal_paid = pay - interest;
        balance -= principal_paid;
        // Relative snap: an absolute 1e-9 repaid a
        // 1e-12 loan in month 1.
        if balance <= principal * 1e-12 {
            balance = 0.0;
        }
        rows.push(ExtendedAmortRow {
            period,
            payment: pay,
            interest,
            principal_paid,
            extra_paid: 0.0,
            balance,
        });
        if balance == 0.0 {
            break;
        }
    }
    if rows.last().map(|row| row.balance) != Some(0.0) {
        return None;
    }
    let (total_interest, total_paid) = schedule_totals(&rows)?;
    Some(ExtendedSchedule {
        payoff_period: rows.len() as u32,
        rows,
        payment: first_payment,
        total_interest,
        total_paid,
        interest_saved: 0.0,
    })
}

/// Interest-only period followed by amortisation: interest
/// only for `interest_only_months`, then level payments over
/// the remaining term.
pub fn interest_only_schedule(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
    interest_only_months: u32,
) -> Option<ExtendedSchedule> {
    if !loan_inputs_ok(principal, annual_rate_percent, months) || interest_only_months >= months {
        return None;
    }
    let r = annual_rate_percent / 1200.0;
    let amort_payment = level_payment(
        principal,
        annual_rate_percent,
        months - interest_only_months,
    )?;
    let mut balance = principal;
    let mut rows = Vec::new();
    for period in 1..=months {
        let interest = balance * r;
        let pay = if period <= interest_only_months {
            interest
        } else if period == months {
            balance + interest
        } else {
            amort_payment.min(balance + interest)
        };
        let principal_paid = pay - interest;
        balance -= principal_paid;
        // Relative snap: an absolute 1e-9 repaid a
        // 1e-12 loan in month 1.
        if balance <= principal * 1e-12 {
            balance = 0.0;
        }
        rows.push(ExtendedAmortRow {
            period,
            payment: pay,
            interest,
            principal_paid,
            extra_paid: 0.0,
            balance,
        });
        if balance == 0.0 {
            break;
        }
    }
    if rows.last().map(|row| row.balance) != Some(0.0) {
        return None;
    }
    let (total_interest, total_paid) = schedule_totals(&rows)?;
    Some(ExtendedSchedule {
        payoff_period: rows.len() as u32,
        rows,
        payment: amort_payment,
        total_interest,
        total_paid,
        interest_saved: 0.0,
    })
}

/// APR (nominal annual percent, monthly compounding) of a
/// loan with upfront `fees` deducted from proceeds: the rate
/// at which the level payments discount to
/// `principal − fees`. Solved by bisection on the monthly
/// rate. Fees must be below the principal.
pub fn apr_with_fees(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
    fees: f64,
) -> Option<f64> {
    if !loan_inputs_ok(principal, annual_rate_percent, months)
        || !fin(fees)
        || fees < 0.0
        || fees >= principal
    {
        return None;
    }
    if fees == 0.0 {
        return Some(annual_rate_percent);
    }
    let payment = level_payment(principal, annual_rate_percent, months)?;
    let proceeds = principal - fees;
    let pv = |monthly: f64| -> f64 {
        if monthly == 0.0 {
            payment * months as f64
        } else {
            // -expm1(-months ln1p(r)): 1 - (1+r)^-months
            // cancelled for the tiny monthly rates a tiny
            // fee implies, walking bisection to a wrong APR.
            payment * (-(-(months as f64) * monthly.ln_1p()).exp_m1()) / monthly
        }
    };
    // PV decreases in the rate; bracket and bisect. The
    // bracket doubles past 100%/month: fees close to the
    // principal imply APRs in the tens of thousands of
    // percent, which the old fixed cap refused (proof20).
    // pv(hi) ~ payment/hi there, so doubling terminates
    // unless the APR itself overflows f64 (then refuse).
    let (mut lo, mut hi) = (0.0f64, 1.0f64);
    while pv(hi) > proceeds {
        lo = hi;
        if hi > f64::MAX / 2.0 {
            return None;
        }
        hi *= 2.0;
    }
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if pv(mid) > proceeds {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    some_fin(0.5 * (lo + hi) * 1200.0)
}

/// Biweekly-payment comparison: paying half the monthly
/// payment every two weeks (26 half-payments a year, interest
/// accrued per biweekly period at annual_rate/26). Returns
/// `(periods_to_payoff, total_interest, interest_saved)`
/// against the plain monthly schedule.
pub fn biweekly_payoff(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
) -> Option<(u32, f64, f64)> {
    if !loan_inputs_ok(principal, annual_rate_percent, months) {
        return None;
    }
    let half = level_payment(principal, annual_rate_percent, months)? / 2.0;
    let r = annual_rate_percent / 2600.0;
    let mut balance = principal;
    let mut periods = 0u32;
    let mut total_interest = 0.0f64;
    // 26 periods/year; cap at twice the monthly term in years.
    let max_periods = months.saturating_mul(3);
    while balance > 0.0 && periods < max_periods {
        let interest = balance * r;
        total_interest += interest;
        let pay = half.min(balance + interest);
        balance -= pay - interest;
        // Relative snap: an absolute 1e-9 repaid a
        // 1e-12 loan in month 1.
        if balance <= principal * 1e-12 {
            balance = 0.0;
        }
        periods += 1;
        if !fin(balance) || !fin(total_interest) {
            return None;
        }
    }
    if balance != 0.0 {
        return None;
    }
    let baseline = amortization_with_extra_baseline(principal, annual_rate_percent, months)?;
    Some((
        periods,
        total_interest,
        (baseline - total_interest).max(0.0),
    ))
}

/// Refinance analysis over a holding horizon: NPV (at
/// `discount_annual_percent`) of refinancing `balance` from
/// the old loan (`old_rate_percent`, `old_remaining_months`)
/// into a new loan (`new_rate_percent`, `new_months`) paying
/// `closing_costs` upfront, assuming sale/refinance again at
/// `horizon_months` (remaining balances count at the horizon).
/// Positive means refinancing wins over the horizon. Also
/// returns the monthly payment change (new − old).
pub fn refinance_npv(
    balance: f64,
    old_rate_percent: f64,
    old_remaining_months: u32,
    new_rate_percent: f64,
    new_months: u32,
    closing_costs: f64,
    horizon_months: u32,
    discount_annual_percent: f64,
) -> Option<(f64, f64)> {
    if !loan_inputs_ok(balance, old_rate_percent, old_remaining_months)
        || !loan_inputs_ok(balance, new_rate_percent, new_months)
        || !fin(closing_costs)
        || closing_costs < 0.0
        || horizon_months == 0
        || horizon_months > MAX_AMORT_MONTHS
        || !fin(discount_annual_percent)
        || discount_annual_percent < 0.0
        || discount_annual_percent > 1_000.0
    {
        return None;
    }
    let old_payment = level_payment(balance, old_rate_percent, old_remaining_months)?;
    let new_payment = level_payment(balance, new_rate_percent, new_months)?;
    let d = discount_annual_percent / 1200.0;
    let mut npv = -closing_costs;
    for month in 1..=horizon_months {
        let old_pay = if month <= old_remaining_months {
            old_payment
        } else {
            0.0
        };
        let new_pay = if month <= new_months {
            new_payment
        } else {
            0.0
        };
        npv += (old_pay - new_pay) / (1.0 + d).powi(month as i32);
    }
    let old_balance = balance_after_payments(
        balance,
        old_rate_percent,
        old_remaining_months,
        horizon_months,
    )?;
    let new_balance =
        balance_after_payments(balance, new_rate_percent, new_months, horizon_months)?;
    npv += (old_balance - new_balance) / (1.0 + d).powi(horizon_months as i32);
    if fin(npv) {
        Some((npv, new_payment - old_payment))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    // ---- graph depth ----

    #[test]
    fn max_flow_classic_network_and_min_cut() {
        // CLRS-style network; max flow 23.
        let e = |from, to, capacity| FlowEdge { from, to, capacity };
        let edges = vec![
            e(0, 1, 16.0),
            e(0, 2, 13.0),
            e(1, 2, 10.0),
            e(2, 1, 4.0),
            e(1, 3, 12.0),
            e(2, 4, 14.0),
            e(3, 2, 9.0),
            e(4, 3, 7.0),
            e(3, 5, 20.0),
            e(4, 5, 4.0),
        ];
        let flow = max_flow(6, &edges, 0, 5).unwrap();
        assert!(close(flow.value, 23.0, 1e-9));
        // Flow conservation at intermediates, capacity respected.
        for (i, edge) in edges.iter().enumerate() {
            assert!(flow.flows[i] >= -1e-9 && flow.flows[i] <= edge.capacity + 1e-9);
        }
        for node in 1..5 {
            let inflow: f64 = edges
                .iter()
                .zip(&flow.flows)
                .filter(|(e, _)| e.to == node)
                .map(|(_, f)| f)
                .sum();
            let outflow: f64 = edges
                .iter()
                .zip(&flow.flows)
                .filter(|(e, _)| e.from == node)
                .map(|(_, f)| f)
                .sum();
            assert!(close(inflow, outflow, 1e-9), "node {node}");
        }
        let cut = min_cut_edges(&edges, &flow).unwrap();
        let cut_capacity: f64 = cut.iter().map(|&i| edges[i].capacity).sum();
        assert!(close(cut_capacity, 23.0, 1e-9));
        assert!(flow.reachable[0] && !flow.reachable[5]);
    }

    #[test]
    fn max_flow_refusals_and_disconnected() {
        let e = |from, to, capacity| FlowEdge { from, to, capacity };
        assert!(max_flow(2, &[e(0, 1, -1.0)], 0, 1).is_none());
        assert!(max_flow(2, &[e(0, 1, f64::NAN)], 0, 1).is_none());
        assert!(max_flow(2, &[e(0, 2, 1.0)], 0, 1).is_none());
        assert!(max_flow(2, &[e(0, 1, 1.0)], 0, 0).is_none());
        let flow = max_flow(3, &[e(0, 1, 5.0)], 0, 2).unwrap();
        assert_eq!(flow.value, 0.0);
        // Parallel edges sum.
        let flow = max_flow(2, &[e(0, 1, 3.0), e(0, 1, 4.0)], 0, 1).unwrap();
        assert!(close(flow.value, 7.0, 1e-12));
    }

    #[test]
    fn bipartite_matching_maximum() {
        // Left 0:{0,1} 1:{0} 2:{1,2} 3:{2} -> perfect matching.
        let edges = vec![(0, 0), (0, 1), (1, 0), (2, 1), (2, 2), (3, 2)];
        assert_eq!(bipartite_matching_size(4, 3, &edges), Some(3));
        let m = bipartite_matching(4, 4, &edges).unwrap();
        assert_eq!(m.iter().filter(|x| x.is_some()).count(), 3);
        let mut used: Vec<usize> = m.iter().flatten().copied().collect();
        used.sort_unstable();
        used.dedup();
        assert_eq!(used.len(), 3);
        assert!(bipartite_matching(2, 2, &[(0, 5)]).is_none());
        assert_eq!(bipartite_matching_size(3, 3, &[]), Some(0));
    }

    #[test]
    fn hungarian_assignment_optimal() {
        let cost = vec![
            vec![9.0, 2.0, 7.0, 8.0],
            vec![6.0, 4.0, 3.0, 7.0],
            vec![5.0, 8.0, 1.0, 8.0],
            vec![7.0, 6.0, 9.0, 4.0],
        ];
        let (assign, total) = hungarian_assignment(&cost).unwrap();
        // Brute-force check.
        let mut best = f64::INFINITY;
        for a in 0..4 {
            for b in 0..4 {
                for c in 0..4 {
                    for d in 0..4 {
                        let cols = [a, b, c, d];
                        let mut sorted = cols;
                        sorted.sort_unstable();
                        if sorted == [0, 1, 2, 3] {
                            let t: f64 = (0..4).map(|i| cost[i][cols[i]]).sum();
                            best = best.min(t);
                        }
                    }
                }
            }
        }
        assert!(close(total, best, 1e-9));
        let mut cols = assign.clone();
        cols.sort_unstable();
        assert_eq!(cols, vec![0, 1, 2, 3]);
        // Rectangular: 2 rows, 4 cols.
        let (assign, total) =
            hungarian_assignment(&[vec![5.0, 1.0, 9.0, 2.0], vec![3.0, 8.0, 4.0, 6.0]]).unwrap();
        assert_eq!(assign, vec![1, 0]);
        assert!(close(total, 4.0, 1e-12));
        // More rows than columns: one row unassigned.
        let (assign, total) =
            hungarian_assignment(&[vec![1.0, 9.0], vec![9.0, 1.0], vec![5.0, 5.0]]).unwrap();
        assert!(close(total, 2.0, 1e-12));
        assert_eq!(assign.iter().filter(|&&j| j == usize::MAX).count(), 1);
        assert!(hungarian_assignment(&[vec![-1.0]]).is_none());
        assert!(hungarian_assignment(&[vec![f64::INFINITY]]).is_none());
        assert!(hungarian_assignment(&[]).is_none());
    }

    #[test]
    fn pagerank_sums_and_orders() {
        // 0 -> 1, 1 -> 2, 2 -> 1, 3 dangling.
        let edges = vec![(0, 1), (1, 2), (2, 1)];
        let rank = pagerank(4, &edges, 0.85).unwrap();
        assert!(close(rank.iter().sum(), 1.0, 1e-12));
        assert!(rank[1] > rank[2] && rank[2] > rank[0]);
        // Symmetric cycle: uniform.
        let rank = pagerank(3, &[(0, 1), (1, 2), (2, 0)], 0.85).unwrap();
        assert!(rank.iter().all(|r| close(*r, 1.0 / 3.0, 1e-12)));
        // Personalised teleport concentrates rank.
        let rank =
            pagerank_personalized(3, &[(0, 1), (1, 2), (2, 0)], 0.85, &[1.0, 0.0, 0.0]).unwrap();
        assert!(rank[0] > rank[1] && rank[1] > rank[2]);
        assert!(pagerank(3, &[], 1.0).is_none());
        assert!(pagerank_personalized(2, &[], 0.5, &[0.5, 0.6]).is_none());
    }

    #[test]
    fn scc_and_eulerian_and_articulation() {
        let edges = vec![(0, 1), (1, 2), (2, 0), (2, 3), (3, 4), (4, 3)];
        let scc = strongly_connected_components(5, &edges).unwrap();
        assert_eq!(scc, vec![vec![0, 1, 2], vec![3, 4]]);
        // Square with a diagonal pair: degrees 3,3,3,3 -> no circuit.
        assert!(eulerian_circuit(4, &[(0, 1), (1, 2), (2, 3), (3, 0), (0, 2)]).is_none());
        let circuit =
            eulerian_circuit(5, &[(0, 1), (1, 2), (2, 0), (0, 3), (3, 4), (4, 0)]).unwrap();
        assert_eq!(circuit.len(), 7);
        assert_eq!(circuit.first(), circuit.last());
        // Two disjoint triangles: disconnected.
        assert!(eulerian_circuit(6, &[(0, 1), (1, 2), (2, 0), (3, 4), (4, 5), (5, 3)]).is_none());
        // Path 0-1-2-3: articulations 1,2; all bridges.
        let (points, bridges) = articulation_and_bridges(4, &[(0, 1), (1, 2), (2, 3)]).unwrap();
        assert_eq!(points, vec![1, 2]);
        assert_eq!(bridges, vec![0, 1, 2]);
        // Triangle with a tail: articulation at the join, one bridge.
        let (points, bridges) =
            articulation_and_bridges(4, &[(0, 1), (1, 2), (2, 0), (2, 3)]).unwrap();
        assert_eq!(points, vec![2]);
        assert_eq!(bridges, vec![3]);
        // Parallel edges: neither is a bridge.
        let (_, bridges) = articulation_and_bridges(2, &[(0, 1), (0, 1)]).unwrap();
        assert!(bridges.is_empty());
    }

    #[test]
    fn tsp_and_coloring() {
        // Square corners: perimeter tour length 4.
        let dist = vec![
            vec![0.0, 1.0, 2.0f64.sqrt(), 1.0],
            vec![1.0, 0.0, 1.0, 2.0f64.sqrt()],
            vec![2.0f64.sqrt(), 1.0, 0.0, 1.0],
            vec![1.0, 2.0f64.sqrt(), 1.0, 0.0],
        ];
        let (tour, length) = tsp_held_karp(&dist).unwrap();
        assert!(close(length, 4.0, 1e-12));
        assert_eq!(tour.len(), 5);
        assert_eq!(tour[0], 0);
        assert_eq!(tour[4], 0);
        assert!(tsp_held_karp(&[vec![0.0, -1.0], vec![1.0, 0.0]]).is_none());
        assert_eq!(tsp_held_karp(&[vec![0.0]]), Some((vec![0, 0], 0.0)));
        // Odd cycle needs 3 colours greedily; bipartite fails.
        let c5 = vec![(0, 1), (1, 2), (2, 3), (3, 4), (4, 0)];
        let (colors, used) = greedy_coloring(5, &c5).unwrap();
        assert_eq!(used, 3);
        for &(a, b) in &c5 {
            assert_ne!(colors[a], colors[b]);
        }
        assert!(bipartite_coloring(5, &c5).is_none());
        let path = vec![(0, 1), (1, 2), (2, 3)];
        assert_eq!(bipartite_coloring(4, &path), Some(vec![0, 1, 0, 1]));
        assert!(greedy_coloring(2, &[(0, 0)]).is_none());
    }

    // ---- Markov depth ----

    fn two_state() -> Vec<Vec<f64>> {
        vec![vec![0.9, 0.1], vec![0.5, 0.5]]
    }

    #[test]
    fn markov_n_step_and_stationary() {
        let p = two_state();
        let dist = markov_n_step_distribution(&p, &[1.0, 0.0], 1).unwrap();
        assert!(close(dist[0], 0.9, 1e-12) && close(dist[1], 0.1, 1e-12));
        let dist = markov_n_step_distribution(&p, &[1.0, 0.0], 10_000).unwrap();
        assert!(close(dist[0], 5.0 / 6.0, 1e-9));
        let pi = markov_stationary_exact(&p).unwrap();
        assert!(close(pi[0], 5.0 / 6.0, 1e-12) && close(pi[1], 1.0 / 6.0, 1e-12));
        // Periodic chain: exact stationary still works.
        let periodic = vec![vec![0.0, 1.0], vec![1.0, 0.0]];
        let pi = markov_stationary_exact(&periodic).unwrap();
        assert!(close(pi[0], 0.5, 1e-12));
        // Two closed classes: not unique.
        let split = vec![vec![1.0, 0.0], vec![0.0, 1.0]];
        assert!(markov_stationary_exact(&split).is_none());
        // Non-stochastic refused.
        assert!(markov_stationary_exact(&[vec![0.5, 0.6], vec![0.5, 0.5]]).is_none());
        let power = markov_transition_power(&p, 0).unwrap();
        assert_eq!(power, vec![vec![1.0, 0.0], vec![0.0, 1.0]]);
    }

    #[test]
    fn markov_classes_absorbing_hitting() {
        // Gambler's ruin on 0..=4, fair coin, absorbing ends.
        let mut p = vec![vec![0.0; 5]; 5];
        p[0][0] = 1.0;
        p[4][4] = 1.0;
        for i in 1..4 {
            p[i][i - 1] = 0.5;
            p[i][i + 1] = 0.5;
        }
        let (recurrent, transient) = markov_recurrent_transient(&p).unwrap();
        assert_eq!(recurrent, vec![0, 4]);
        assert_eq!(transient, vec![1, 2, 3]);
        let analysis = markov_absorbing_analysis(&p).unwrap();
        assert_eq!(analysis.absorbing, vec![0, 4]);
        // From state 2: absorption 50/50, expected duration 4.
        assert!(close(analysis.absorption[1][0], 0.5, 1e-12));
        assert!(close(analysis.absorption[1][1], 0.5, 1e-12));
        assert!(close(analysis.expected_steps[1], 4.0, 1e-9));
        // From state 1: P(hit 4) = 1/4, duration 3.
        assert!(close(analysis.absorption[0][1], 0.25, 1e-12));
        assert!(close(analysis.expected_steps[0], 3.0, 1e-9));
        let prob = markov_hit_probability_before(&p, 3, &[4], &[0]).unwrap();
        assert!(close(prob, 0.75, 1e-12));
        assert_eq!(markov_hit_probability_before(&p, 4, &[4], &[0]), Some(1.0));
        assert!(markov_hit_probability_before(&p, 2, &[2], &[2]).is_none());
        // Mean hitting time of 4 from the fair walk is infinite
        // (may be absorbed at 0): refused.
        assert!(markov_mean_hitting_times(&p, 4).is_none());
        // Biased walk that always reaches the target.
        let q = vec![
            vec![0.0, 1.0, 0.0],
            vec![0.25, 0.0, 0.75],
            vec![0.0, 0.0, 1.0],
        ];
        let h = markov_mean_hitting_times(&q, 2).unwrap();
        assert_eq!(h[2], 0.0);
        // h1 = 1 + 0.25 h0, h0 = 1 + h1 => h1 = 1.25/0.75 = 5/3.
        assert!(close(h[1], 5.0 / 3.0, 1e-12));
        assert!(close(h[0], 8.0 / 3.0, 1e-12));
        // No absorbing state: refused.
        assert!(markov_absorbing_analysis(&two_state()).is_none());
    }

    #[test]
    fn markov_entropy_and_ctmc() {
        let p = two_state();
        let pi = markov_stationary_exact(&p).unwrap();
        let rate = markov_entropy_rate(&p, &pi).unwrap();
        let expected =
            (5.0 / 6.0) * (-0.9 * 0.9f64.log2() - 0.1 * 0.1f64.log2()) + (1.0 / 6.0) * 1.0;
        assert!(close(rate, expected, 1e-12));
        // Two-state CTMC: 0 -> 1 at rate 2, 1 -> 0 at rate 3.
        let q = vec![vec![-2.0, 2.0], vec![3.0, -3.0]];
        let pi = ctmc_stationary(&q).unwrap();
        assert!(close(pi[0], 0.6, 1e-12) && close(pi[1], 0.4, 1e-12));
        // P(X_t = 0 | X_0 = 0) = 0.6 + 0.4 e^{-5t}.
        let dist = ctmc_distribution(&q, &[1.0, 0.0], 0.5).unwrap();
        assert!(close(dist[0], 0.6 + 0.4 * (-2.5f64).exp(), 1e-10));
        assert!(close(dist.iter().sum(), 1.0, 1e-10));
        let dist = ctmc_distribution(&q, &[1.0, 0.0], 0.0).unwrap();
        assert_eq!(dist, vec![1.0, 0.0]);
        // Long time approaches stationarity (large Lambda t path).
        let dist = ctmc_distribution(&q, &[1.0, 0.0], 500.0).unwrap();
        assert!(close(dist[0], 0.6, 1e-9));
        assert!(ctmc_stationary(&[vec![-1.0, 0.5], vec![1.0, -1.0]]).is_none());
        assert!(ctmc_distribution(&q, &[1.0, 0.0], -1.0).is_none());
    }

    // ---- queueing ----

    #[test]
    fn erlang_b_and_c_known_values() {
        // B(1, 1) = 1/2; B(2, 2) = 0.4; C(1, 2) = 1/3.
        assert!(close(erlang_b(1.0, 1).unwrap(), 0.5, 1e-12));
        assert!(close(erlang_b(2.0, 2).unwrap(), 0.4, 1e-12));
        assert!(close(erlang_c(1.0, 2).unwrap(), 1.0 / 3.0, 1e-12));
        assert!(erlang_c(2.0, 2).is_none()); // unstable
        assert!(erlang_b(-1.0, 2).is_none());
        // Large system stays finite and sane.
        let b = erlang_b(900.0, 1000).unwrap();
        assert!(b > 0.0 && b < 0.01);
    }

    #[test]
    fn mm1_mmc_mg1_metrics() {
        let m = mm1_queue(2.0, 3.0).unwrap();
        assert!(close(m.utilization, 2.0 / 3.0, 1e-12));
        assert!(close(m.mean_in_system, 2.0, 1e-12));
        assert!(close(m.mean_sojourn, 1.0, 1e-12));
        assert!(close(m.mean_wait, 2.0 / 3.0, 1e-12));
        assert!(mm1_queue(3.0, 3.0).is_none());
        assert!(mm1_queue(f64::NAN, 3.0).is_none());
        // M/M/1 as M/M/c with c=1 agrees.
        let c1 = mmc_queue(2.0, 3.0, 1).unwrap();
        assert!(close(c1.mean_wait, m.mean_wait, 1e-12));
        assert!(close(c1.prob_empty, m.prob_empty, 1e-12));
        // M/M/2, lambda=1, mu=1: Erlang C = 1/3, wait = (1/3)/(2-1).
        let c2 = mmc_queue(1.0, 1.0, 2).unwrap();
        assert!(close(c2.prob_wait, 1.0 / 3.0, 1e-12));
        assert!(close(c2.mean_wait, 1.0 / 3.0, 1e-12));
        assert!(close(c2.mean_in_system, 1.0 + 1.0 / 3.0, 1e-12));
        // Little's law consistency.
        assert!(close(c2.mean_in_queue, 1.0 * c2.mean_wait, 1e-12));
        // M/D/1 wait is half of M/M/1 wait.
        let d = md1_queue(2.0, 3.0).unwrap();
        assert!(close(d.mean_wait, m.mean_wait / 2.0, 1e-12));
        // M/G/1 with exponential service (E[S^2]=2/mu^2) = M/M/1.
        let g = mg1_queue(2.0, 1.0 / 3.0, 2.0 / 9.0).unwrap();
        assert!(close(g.mean_wait, m.mean_wait, 1e-12));
        assert!(mg1_queue(2.0, 1.0, 0.5).is_none()); // E[S^2] < E[S]^2
        assert!(mg1_queue(4.0, 1.0 / 3.0, 2.0 / 9.0).is_none()); // rho > 1
    }

    #[test]
    fn mmck_priority_birth_death_and_staffing() {
        // M/M/1/1 loss system: blocking = rho/(1+rho).
        let m = mmck_queue(2.0, 1.0, 1, 1).unwrap();
        assert!(close(m.prob_blocked, 2.0 / 3.0, 1e-12));
        assert!(close(m.mean_in_system, 2.0 / 3.0, 1e-12));
        // Large capacity approaches M/M/c.
        let big = mmck_queue(2.0, 3.0, 1, 500).unwrap();
        let inf = mm1_queue(2.0, 3.0).unwrap();
        assert!(close(big.mean_in_system, inf.mean_in_system, 1e-6));
        assert!(big.prob_blocked < 1e-9);
        // Overloaded finite system still works.
        let over = mmck_queue(10.0, 1.0, 2, 5).unwrap();
        assert!(over.prob_blocked > 0.5);
        assert!(over.mean_in_system <= 5.0);
        // Priority: high class waits less than low class; a
        // single class reduces to M/G/1 PK wait.
        let classes = [
            PriorityClass {
                lambda: 0.5,
                mean_service: 1.0,
                second_moment_service: 2.0,
            },
            PriorityClass {
                lambda: 0.25,
                mean_service: 1.0,
                second_moment_service: 2.0,
            },
        ];
        let waits = priority_queue_waits(&classes).unwrap();
        assert!(waits[0] < waits[1]);
        // Residual = 0.5*(0.5*2 + 0.25*2) = 0.75.
        // W1 = 0.75/((1)(0.5)) = 1.5; W2 = 0.75/(0.5*0.25) = 6.
        assert!(close(waits[0], 1.5, 1e-12));
        assert!(close(waits[1], 6.0, 1e-12));
        // Birth-death: M/M/1/2 weights 1, 2, 4 for rho=2.
        let probs = birth_death_stationary(&[2.0, 2.0], &[1.0, 1.0]).unwrap();
        assert!(close(probs[0], 1.0 / 7.0, 1e-12));
        assert!(close(probs[2], 4.0 / 7.0, 1e-12));
        assert!(birth_death_stationary(&[0.0], &[1.0]).is_none());
        // Staffing: lambda=9, mu=1 needs at least 10 servers;
        // a loose wait target is met at 10.
        assert_eq!(required_servers(9.0, 1.0, 10.0), Some(10));
        let tighter = required_servers(9.0, 1.0, 0.01).unwrap();
        assert!(tighter > 10);
        assert!(mmc_queue(9.0, 1.0, tighter).unwrap().mean_wait <= 0.01);
        // Sojourn/wait CDFs.
        assert!(close(
            mm1_sojourn_cdf(2.0, 3.0, 1.0).unwrap(),
            1.0 - (-1.0f64).exp(),
            1e-12
        ));
        assert!(close(
            mm1_wait_cdf(2.0, 3.0, 0.0).unwrap(),
            1.0 / 3.0,
            1e-12
        ));
        assert_eq!(littles_law_mean_number(2.0, 3.0), Some(6.0));
    }

    // ---- Pell / continued fractions ----

    #[test]
    fn sqrt_cf_and_convergents() {
        assert_eq!(sqrt_continued_fraction(2), Some((1, vec![2])));
        assert_eq!(sqrt_continued_fraction(3), Some((1, vec![1, 2])));
        assert_eq!(sqrt_continued_fraction(13), Some((3, vec![1, 1, 1, 1, 6])));
        assert!(sqrt_continued_fraction(16).is_none());
        assert!(sqrt_continued_fraction(0).is_none());
        // Convergents of sqrt(2): 1, 3/2, 7/5, 17/12, 41/29.
        let conv = cf_convergents(&[1, 2, 2, 2, 2]).unwrap();
        assert_eq!(conv, vec![(1, 1), (3, 2), (7, 5), (17, 12), (41, 29)]);
        assert_eq!(rational_continued_fraction(415, 93), Some(vec![4, 2, 6, 7]));
        assert_eq!(rational_continued_fraction(-7, 5), Some(vec![-2, 1, 1, 2]));
        assert!(rational_continued_fraction(1, 0).is_none());
        assert!(close(
            cf_value(&[1, 2, 2, 2, 2]).unwrap(),
            41.0 / 29.0,
            1e-15
        ));
        assert!(cf_convergents(&[1, 0]).is_none());
    }

    #[test]
    fn pell_equations() {
        assert_eq!(pell_fundamental(2), Some((3, 2)));
        assert_eq!(pell_fundamental(3), Some((2, 1)));
        assert_eq!(pell_fundamental(61), Some((1_766_319_049, 226_153_980)));
        assert!(pell_fundamental(4).is_none());
        let sols = pell_solutions(2, 4).unwrap();
        assert_eq!(sols, vec![(3, 2), (17, 12), (99, 70), (577, 408)]);
        for (x, y) in &sols {
            assert_eq!(x * x - 2 * y * y, 1);
        }
        assert_eq!(negative_pell_solvable(2), Some(true));
        assert_eq!(negative_pell(2), Some((1, 1)));
        assert_eq!(negative_pell_solvable(3), Some(false));
        assert!(negative_pell(3).is_none());
        assert_eq!(negative_pell(5), Some((2, 1)));
        // Best approximation to sqrt(2) with q <= 10 is 17/12? No:
        // q <= 10 gives 7/5 (err .0142) vs 10/7 semiconvergent
        // (err .01436) vs 3/2 (.0858): 7/5 wins.
        assert_eq!(sqrt_best_approximation(2, 10), Some((7, 5)));
        assert_eq!(sqrt_best_approximation(2, 12), Some((17, 12)));
        // Generalised search x^2 - 2y^2 = -1 up to y=10: (1,1),(7,5).
        assert_eq!(
            pell_generalized_search(2, -1, 10),
            Some(vec![(1, 1), (7, 5)])
        );
    }

    #[test]
    fn periodic_cf_exact_value() {
        // sqrt(2) = [1; 2,2,...]
        let v = periodic_cf_value(1, &[2]).unwrap();
        assert!(close(v.to_f64().unwrap(), 2.0f64.sqrt(), 1e-12));
        // sqrt(3) = [1; 1,2,...]
        let v = periodic_cf_value(1, &[1, 2]).unwrap();
        assert!(close(v.to_f64().unwrap(), 3.0f64.sqrt(), 1e-12));
        // Golden ratio [1; 1,1,...] = (1+sqrt5)/2.
        let v = periodic_cf_value(1, &[1]).unwrap();
        assert_eq!(v, QuadraticIrrational { p: 1, d: 5, q: 2 });
        assert!(periodic_cf_value(1, &[]).is_none());
        assert!(periodic_cf_value(1, &[0]).is_none());
    }

    // ---- amortisation depth ----

    #[test]
    fn extra_payments_shorten_and_save() {
        let plain = amortization_with_extra(200_000.0, 6.0, 360, 0.0, &[]).unwrap();
        assert_eq!(plain.payoff_period, 360);
        assert!(close(plain.payment, 1199.10, 0.01));
        assert!(close(plain.interest_saved, 0.0, 1e-6));
        let extra = amortization_with_extra(200_000.0, 6.0, 360, 200.0, &[]).unwrap();
        assert!(extra.payoff_period < 360);
        assert!(extra.interest_saved > 10_000.0);
        assert_eq!(extra.rows.last().unwrap().balance, 0.0);
        // Lump sum at month 12 also helps, less than monthly extra.
        let lump = amortization_with_extra(200_000.0, 6.0, 360, 0.0, &[(12, 10_000.0)]).unwrap();
        assert!(lump.payoff_period < 360 && lump.interest_saved > 0.0);
        // Zero rate: exact division.
        let free = amortization_with_extra(1_200.0, 0.0, 12, 0.0, &[]).unwrap();
        assert!(close(free.payment, 100.0, 1e-12));
        assert!(close(free.total_interest, 0.0, 1e-12));
        assert!(amortization_with_extra(-1.0, 6.0, 360, 0.0, &[]).is_none());
        assert!(amortization_with_extra(1_000.0, f64::NAN, 12, 0.0, &[]).is_none());
        assert!(amortization_with_extra(1_000.0, 6.0, 12, -5.0, &[]).is_none());
    }

    #[test]
    fn balloon_graduated_adjustable_interest_only() {
        let balloon = balloon_schedule(100_000.0, 6.0, 360, 60).unwrap();
        assert_eq!(balloon.rows.len(), 60);
        assert_eq!(balloon.rows.last().unwrap().balance, 0.0);
        let amount = balloon_amount(100_000.0, 6.0, 360, 60).unwrap();
        assert!(close(balloon.rows[59].payment, amount, 1e-6));
        assert!(amount > 90_000.0 && amount < 100_000.0);
        // Balance after 60 payments matches schedule arithmetic.
        let bal = balance_after_payments(100_000.0, 6.0, 360, 59).unwrap();
        assert!(close(amount, bal * 1.005, 1e-6));
        assert_eq!(balance_after_payments(100_000.0, 6.0, 360, 360), Some(0.0));
        // Graduated: starts below level payment, still amortises.
        let grad = graduated_schedule(100_000.0, 6.0, 360, 3.0).unwrap();
        let level = level_payment(100_000.0, 6.0, 360).unwrap();
        assert!(grad.payment < level);
        assert_eq!(grad.rows.last().unwrap().balance, 0.0);
        assert!(grad.rows[12].payment > grad.rows[0].payment);
        // Zero growth = level payment.
        let flat = graduated_initial_payment(100_000.0, 6.0, 360, 0.0).unwrap();
        assert!(close(flat, level, 1e-6));
        // Adjustable: rate rise at month 61 raises the payment.
        let arm = adjustable_rate_schedule(100_000.0, 360, &[(1, 5.0), (61, 8.0)]).unwrap();
        assert_eq!(arm.rows.last().unwrap().balance, 0.0);
        assert!(arm.rows[60].payment > arm.rows[59].payment);
        assert!(adjustable_rate_schedule(100_000.0, 360, &[(2, 5.0)]).is_none());
        // Interest-only 60 months: balance flat, then amortises.
        let io = interest_only_schedule(100_000.0, 6.0, 360, 60).unwrap();
        assert!(close(io.rows[59].balance, 100_000.0, 1e-9));
        assert!(close(io.rows[0].payment, 500.0, 1e-9));
        assert_eq!(io.rows.last().unwrap().balance, 0.0);
        assert!(io.payment > level);
    }

    #[test]
    fn apr_biweekly_refinance() {
        // No fees: APR = note rate.
        assert_eq!(apr_with_fees(100_000.0, 6.0, 360, 0.0), Some(6.0));
        let apr = apr_with_fees(100_000.0, 6.0, 360, 2_000.0).unwrap();
        assert!(apr > 6.0 && apr < 6.3);
        // Verify: payments discount to proceeds at the APR.
        let payment = level_payment(100_000.0, 6.0, 360).unwrap();
        let r = apr / 1200.0;
        let pv = payment * (1.0 - (1.0 + r).powi(-360)) / r;
        assert!(close(pv, 98_000.0, 1e-4));
        assert!(apr_with_fees(100_000.0, 6.0, 360, 100_000.0).is_none());
        // Biweekly pays off years early and saves interest.
        let (periods, interest, saved) = biweekly_payoff(200_000.0, 6.0, 360).unwrap();
        assert!(periods < 26 * 30);
        assert!(saved > 0.0 && interest > 0.0);
        // Refinance to a much lower rate wins; to a higher rate loses.
        let (npv, delta) = refinance_npv(200_000.0, 8.0, 300, 5.0, 300, 3_000.0, 120, 4.0).unwrap();
        assert!(npv > 0.0 && delta < 0.0);
        let (npv_up, _) = refinance_npv(200_000.0, 5.0, 300, 8.0, 300, 3_000.0, 120, 4.0).unwrap();
        assert!(npv_up < 0.0);
        // Identical loan with closing costs: NPV = -costs.
        let (npv_same, delta_same) =
            refinance_npv(200_000.0, 6.0, 300, 6.0, 300, 3_000.0, 120, 4.0).unwrap();
        assert!(close(npv_same, -3_000.0, 1e-6));
        assert!(close(delta_same, 0.0, 1e-12));
    }

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        assert!(max_flow(MAX_FLOW_NODES + 1, &[], 0, 1).is_none());
        assert!(pagerank(0, &[], 0.85).is_none());
        assert!(markov_n_step_distribution(&two_state(), &[0.5, 0.6], 3).is_none());
        assert!(mmc_queue(1.0, 1.0, 0).is_none());
        assert!(mmck_queue(1.0, 1.0, 3, 2).is_none());
        assert!(pell_fundamental(MAX_PELL_D + 1).is_none());
        assert!(sqrt_best_approximation(2, 0).is_none());
        assert!(level_payment(1_000.0, 6.0, 0).is_none());
        assert!(tsp_held_karp(&vec![vec![0.0; 16]; 16]).is_none());
        assert!(hungarian_assignment(&[vec![1.0], vec![1.0, 2.0]]).is_none());
    }
}
