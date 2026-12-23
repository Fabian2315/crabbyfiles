//! Multi-job orchestration planning (Leap-19).
//!
//! The daemon tick (`crate::daemon`) runs due jobs one after
//! another in jobs-file order. That is safe but wasteful and
//! blind: two jobs writing to the same slow disk serialize
//! behind a third that could have run beside them, a job that
//! must finish before another (snapshot the database export,
//! then back up the export folder) has no way to say so, and
//! nothing stops a tick from starting more work than the
//! maintenance window can hold.
//!
//! This module is the pure planner for that gap. Given job
//! nodes (estimates, resource needs, dependencies, exclusive
//! groups such as "same destination disk", due times) and a
//! policy (parallelism, CPU/IO budgets, byte budget, window),
//! it produces deterministic **waves**: sets of jobs that may
//! run concurrently, dependencies always in earlier waves,
//! budgets never exceeded inside a wave, exclusive-group
//! members never sharing a wave. Jobs that cannot fit the
//! window or byte budget are deferred with a named reason,
//! never silently dropped; a job whose own resource need
//! exceeds the whole budget is a blocker, because no wave
//! could ever run it and the operator must fix the policy.
//!
//! Priority aging keeps a low-priority job from starving
//! forever behind fresh high-priority work: every
//! `aging_secs_per_point` seconds past due adds one effective
//! priority point (capped), so an overdue job eventually wins.
//!
//! [`simulate_outcomes`] then answers the follow-up question
//! before anything runs: if these jobs fail, which dependents
//! are skipped (transitively), which still run, and what is
//! the exact rerun set? Nothing here runs a backup, takes a
//! lock, or touches the filesystem; the daemon/host executes
//! waves and keeps owning locks and backoff.

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Most jobs one orchestration plan will consider.
pub const MAX_ORCHESTRATION_JOBS: usize = 512;
/// Most dependency edges across one plan.
pub const MAX_ORCHESTRATION_EDGES: usize = 4_096;
/// Cap on aging bonus so a job forgotten for a year does not
/// outrank an explicitly critical job by an absurd margin.
pub const MAX_AGING_BONUS: i64 = 100;

/// One job as the planner sees it. Estimates are the caller's
/// (last run's bytes/seconds are a good source); zero means
/// "unknown" and is treated as the smallest unit, never as
/// free, so unknown jobs still consume a parallel slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobNode {
    pub job_id: String,
    /// Higher runs earlier within its ready set.
    pub priority: i32,
    pub est_bytes: u64,
    pub est_secs: u64,
    /// Abstract CPU units (1 = one core's worth of hashing).
    pub cpu_units: u32,
    /// Abstract IO units (1 = one destination device).
    pub io_units: u32,
    /// Jobs that must complete in an earlier wave.
    pub depends_on: Vec<String>,
    /// Jobs sharing a group never share a wave (same disk,
    /// same network uplink, same source volume).
    pub exclusive_group: Option<String>,
    /// When the job became/will become due (unix seconds).
    pub due_unix: Option<u64>,
    pub enabled: bool,
}

/// Per-job orchestration settings persisted in the jobs file
/// (Leap-22). The planner's [`JobNode`] is built from this plus
/// live due/enabled state at tick time; estimates are the
/// operator's (0 = unknown, treated as the smallest unit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobOrchestration {
    pub priority: i32,
    pub depends_on: Vec<String>,
    pub exclusive_group: Option<String>,
    pub cpu_units: u32,
    pub io_units: u32,
    pub est_bytes: u64,
    pub est_secs: u64,
}

impl Default for JobOrchestration {
    fn default() -> Self {
        Self {
            priority: 0,
            depends_on: Vec::new(),
            exclusive_group: None,
            cpu_units: 1,
            io_units: 1,
            est_bytes: 0,
            est_secs: 0,
        }
    }
}

impl JobOrchestration {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    /// Shape checks (no filesystem): bounded, slug-shaped ids,
    /// no duplicate/self dependency (self needs the job id).
    pub fn validate(&self, job_id: &str) -> Result<(), String> {
        if self.depends_on.len() > 64 {
            return Err("more than 64 orchestration dependencies".into());
        }
        let mut seen = BTreeSet::new();
        for dep in &self.depends_on {
            if !id_ok(dep) {
                return Err(format!("bad dependency job id {dep:?}"));
            }
            if dep == job_id {
                return Err(format!("{job_id} depends on itself"));
            }
            if !seen.insert(dep.as_str()) {
                return Err(format!("dependency {dep} listed twice"));
            }
        }
        if let Some(group) = &self.exclusive_group {
            if !id_ok(group) {
                return Err(format!("bad exclusive group {group:?}"));
            }
        }
        if self.cpu_units == 0 || self.cpu_units > 1024 {
            return Err("cpu_units must be 1..=1024".into());
        }
        if self.io_units == 0 || self.io_units > 1024 {
            return Err("io_units must be 1..=1024".into());
        }
        if !(-10_000..=10_000).contains(&self.priority) {
            return Err("priority must be -10000..=10000".into());
        }
        Ok(())
    }
    pub fn node(&self, job_id: &str, enabled: bool, due_unix: Option<u64>) -> JobNode {
        JobNode {
            job_id: job_id.to_string(),
            priority: self.priority,
            est_bytes: self.est_bytes,
            est_secs: self.est_secs,
            cpu_units: self.cpu_units,
            io_units: self.io_units,
            depends_on: self.depends_on.clone(),
            exclusive_group: self.exclusive_group.clone(),
            due_unix,
            enabled,
        }
    }
}

impl JobNode {
    pub fn new(job_id: impl Into<String>) -> Self {
        Self {
            job_id: job_id.into(),
            priority: 0,
            est_bytes: 0,
            est_secs: 0,
            cpu_units: 1,
            io_units: 1,
            depends_on: Vec::new(),
            exclusive_group: None,
            due_unix: None,
            enabled: true,
        }
    }
}

/// What a dependent does when a dependency fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Skip dependents of failed jobs, transitively. The
    /// safe default: backing up a stale export is worse
    /// than not backing it up, because it looks fresh.
    SkipDependents,
    /// Run dependents anyway (independent content that only
    /// preferred the dependency to go first).
    RunDependents,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrchestrationPolicy {
    pub now_unix: u64,
    pub max_parallel: usize,
    pub cpu_budget: u32,
    pub io_budget: u32,
    /// Total estimated bytes across the whole plan.
    pub byte_budget: Option<u64>,
    /// Maintenance window: estimated makespan must fit.
    pub window_secs: Option<u64>,
    /// Seconds overdue per +1 effective priority; 0 disables.
    pub aging_secs_per_point: u64,
    pub failure_policy: FailurePolicy,
}

impl Default for OrchestrationPolicy {
    fn default() -> Self {
        Self {
            now_unix: 0,
            max_parallel: 2,
            cpu_budget: 4,
            io_budget: 2,
            byte_budget: None,
            window_secs: None,
            aging_secs_per_point: 3600,
            failure_policy: FailurePolicy::SkipDependents,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedJob {
    pub job_id: String,
    pub effective_priority: i64,
    pub aging_bonus: i64,
    pub est_bytes: u64,
    pub est_secs: u64,
    pub cpu_units: u32,
    pub io_units: u32,
    /// Why this job sits where it does, human-readable.
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wave {
    pub index: usize,
    pub jobs: Vec<PlannedJob>,
    pub cpu_units: u32,
    pub io_units: u32,
    pub est_bytes: u64,
    /// Longest job in the wave (jobs run concurrently).
    pub est_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredJob {
    pub job_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrchestrationPlan {
    pub waves: Vec<Wave>,
    pub deferred: Vec<DeferredJob>,
    /// Configuration errors no wave can fix (cycles, a job
    /// bigger than the whole budget, unknown dependency).
    pub blockers: Vec<String>,
    pub total_est_bytes: u64,
    /// Sum of wave durations (sequential waves, parallel jobs).
    pub makespan_secs: u64,
    /// Longest dependency chain by estimated seconds: the
    /// floor no amount of parallelism can beat.
    pub critical_path: Vec<String>,
    pub critical_path_secs: u64,
}

impl OrchestrationPlan {
    pub fn planned_count(&self) -> usize {
        self.waves.iter().map(|w| w.jobs.len()).sum()
    }
    pub fn can_run(&self) -> bool {
        self.blockers.is_empty() && self.planned_count() > 0
    }
    /// Deterministic fingerprint of the plan shape, for a
    /// confirm-before-run prompt: if jobs or policy change,
    /// the fingerprint changes and the confirmation is stale.
    /// FNV-1a over canonical lines; this is a change detector,
    /// not a security digest.
    pub fn fingerprint(&self) -> String {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |bytes: &[u8]| {
            for b in bytes {
                hash ^= u64::from(*b);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        for wave in &self.waves {
            mix(format!("wave {}\n", wave.index).as_bytes());
            for job in &wave.jobs {
                mix(format!(
                    "{}|{}|{}|{}\n",
                    job.job_id, job.effective_priority, job.est_bytes, job.est_secs
                )
                .as_bytes());
            }
        }
        for d in &self.deferred {
            mix(format!("deferred {}\n", d.job_id).as_bytes());
        }
        format!("{hash:016x}")
    }
    pub fn report_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "orchestration plan: {} job(s) in {} wave(s), {} deferred, {} blocker(s), est {} bytes, makespan {}s, critical path {}s ({})\n",
            self.planned_count(),
            self.waves.len(),
            self.deferred.len(),
            self.blockers.len(),
            self.total_est_bytes,
            self.makespan_secs,
            self.critical_path_secs,
            if self.critical_path.is_empty() {
                "-".to_string()
            } else {
                self.critical_path.join(" -> ")
            }
        ));
        for wave in &self.waves {
            out.push_str(&format!(
                "wave {}: {} job(s), cpu {}, io {}, est {} bytes / {}s\n",
                wave.index,
                wave.jobs.len(),
                wave.cpu_units,
                wave.io_units,
                wave.est_bytes,
                wave.est_secs
            ));
            for job in &wave.jobs {
                out.push_str(&format!(
                    "  {} (priority {}, est {} bytes / {}s): {}\n",
                    job.job_id, job.effective_priority, job.est_bytes, job.est_secs, job.reason
                ));
            }
        }
        for d in &self.deferred {
            out.push_str(&format!("deferred {}: {}\n", d.job_id, d.reason));
        }
        for b in &self.blockers {
            out.push_str(&format!("blocker: {b}\n"));
        }
        out.push_str(&format!("fingerprint {}\n", self.fingerprint()));
        out
    }
}

impl OrchestrationPlan {
    /// Bounded display lines for GUI/agent surfaces
    /// (Leap-30): summary, one line per wave, deferred and
    /// blockers with reasons, critical path. Exact counts
    /// stay in the summary even when rows are bounded.
    pub fn report_lines(&self, max_rows: usize) -> Vec<String> {
        let mut lines = vec![format!(
            "{} job(s) in {} wave(s), {} deferred, {} blocker(s); makespan {}s, critical path {}s",
            self.planned_count(),
            self.waves.len(),
            self.deferred.len(),
            self.blockers.len(),
            self.makespan_secs,
            self.critical_path_secs
        )];
        if !self.critical_path.is_empty() {
            lines.push(format!(
                "critical path: {}",
                self.critical_path.join(" -> ")
            ));
        }
        for wave in &self.waves {
            if lines.len() >= max_rows {
                break;
            }
            lines.push(format!(
                "wave {}: {} (cpu {}, io {}, est {}s)",
                wave.index + 1,
                wave.jobs
                    .iter()
                    .map(|j| j.job_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                wave.cpu_units,
                wave.io_units,
                wave.est_secs
            ));
        }
        for d in &self.deferred {
            if lines.len() >= max_rows {
                break;
            }
            lines.push(format!("deferred {}: {}", d.job_id, d.reason));
        }
        for b in &self.blockers {
            if lines.len() >= max_rows {
                break;
            }
            lines.push(format!("blocker: {b}"));
        }
        lines.push(format!("plan fingerprint {}", self.fingerprint()));
        lines
    }
}

impl OutcomeSimulation {
    /// Display lines for a what-if failure simulation
    /// (Leap-30 GUI/agent): who succeeds, who is skipped
    /// with root cause, and the exact rerun set.
    pub fn report_lines(&self, failed_job: &str) -> Vec<String> {
        let mut lines = vec![format!(
            "if {failed_job} fails: {} succeed, {} skipped, rerun {} job(s)",
            self.succeeded.len(),
            self.skipped.len(),
            self.rerun.len()
        )];
        for s in &self.skipped {
            lines.push(format!("skipped {}: {}", s.job_id, s.reason));
        }
        if !self.rerun.is_empty() {
            lines.push(format!("rerun set: {}", self.rerun.join(", ")));
        }
        lines
    }
}

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn aging_bonus(node: &JobNode, policy: &OrchestrationPolicy) -> i64 {
    if policy.aging_secs_per_point == 0 {
        return 0;
    }
    let Some(due) = node.due_unix else { return 0 };
    if policy.now_unix <= due {
        return 0;
    }
    let overdue = policy.now_unix - due;
    i64::try_from(overdue / policy.aging_secs_per_point)
        .unwrap_or(MAX_AGING_BONUS)
        .min(MAX_AGING_BONUS)
}

/// Find one dependency cycle among `nodes`, returned as a path
/// `a -> b -> a`, or `None`. Deterministic (sorted start).
fn find_cycle(nodes: &BTreeMap<&str, &JobNode>) -> Option<Vec<String>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    fn visit<'a>(
        id: &'a str,
        nodes: &BTreeMap<&str, &'a JobNode>,
        marks: &mut HashMap<&'a str, Mark>,
        stack: &mut Vec<&'a str>,
    ) -> Option<Vec<String>> {
        marks.insert(id, Mark::Visiting);
        stack.push(id);
        let mut deps: Vec<&str> = nodes[id].depends_on.iter().map(String::as_str).collect();
        deps.sort_unstable();
        for dep in deps {
            match marks.get(dep) {
                Some(Mark::Visiting) => {
                    let start = stack.iter().position(|s| *s == dep).unwrap_or(0);
                    let mut cycle: Vec<String> =
                        stack[start..].iter().map(|s| s.to_string()).collect();
                    cycle.push(dep.to_string());
                    return Some(cycle);
                }
                Some(Mark::Done) => {}
                None => {
                    if let Some(c) = visit(dep, nodes, marks, stack) {
                        return Some(c);
                    }
                }
            }
        }
        stack.pop();
        marks.insert(id, Mark::Done);
        None
    }
    let mut marks = HashMap::new();
    let mut stack = Vec::new();
    for id in nodes.keys() {
        if !marks.contains_key(id) {
            if let Some(c) = visit(id, nodes, &mut marks, &mut stack) {
                return Some(c);
            }
        }
    }
    None
}

/// Longest dependency chain (by estimated seconds) ending at
/// each node; returns the overall longest path. Caller has
/// already refused cycles.
fn critical_path(nodes: &BTreeMap<&str, &JobNode>) -> (Vec<String>, u64) {
    fn best<'a>(
        id: &'a str,
        nodes: &BTreeMap<&str, &'a JobNode>,
        memo: &mut HashMap<&'a str, (Vec<String>, u64)>,
    ) -> (Vec<String>, u64) {
        if let Some(hit) = memo.get(id) {
            return hit.clone();
        }
        let node = nodes[id];
        let mut chosen: (Vec<String>, u64) = (Vec::new(), 0);
        for dep in &node.depends_on {
            let cand = best(dep, nodes, memo);
            if cand.1 > chosen.1 || (cand.1 == chosen.1 && cand.0.join("/") < chosen.0.join("/")) {
                chosen = cand;
            }
        }
        chosen.0.push(id.to_string());
        chosen.1 = chosen.1.saturating_add(node.est_secs.max(1));
        memo.insert(id, chosen.clone());
        chosen
    }
    let mut memo = HashMap::new();
    let mut overall: (Vec<String>, u64) = (Vec::new(), 0);
    for id in nodes.keys() {
        let cand = best(id, nodes, &mut memo);
        if cand.1 > overall.1 {
            overall = cand;
        }
    }
    overall
}

/// Build the wave plan. See module docs for the discipline.
pub fn plan_orchestration(nodes: &[JobNode], policy: &OrchestrationPolicy) -> OrchestrationPlan {
    let mut plan = OrchestrationPlan::default();
    if nodes.len() > MAX_ORCHESTRATION_JOBS {
        plan.blockers.push(format!(
            "{} jobs exceeds the {MAX_ORCHESTRATION_JOBS} cap",
            nodes.len()
        ));
        return plan;
    }
    if policy.max_parallel == 0 || policy.cpu_budget == 0 || policy.io_budget == 0 {
        plan.blockers
            .push("policy budgets must be non-zero (max_parallel, cpu_budget, io_budget)".into());
        return plan;
    }
    let edges: usize = nodes.iter().map(|n| n.depends_on.len()).sum();
    if edges > MAX_ORCHESTRATION_EDGES {
        plan.blockers.push(format!(
            "{edges} dependency edges exceeds the {MAX_ORCHESTRATION_EDGES} cap"
        ));
        return plan;
    }
    let mut by_id: BTreeMap<&str, &JobNode> = BTreeMap::new();
    let mut folded_ids: BTreeSet<String> = BTreeSet::new();
    for node in nodes {
        if !id_ok(&node.job_id) {
            plan.blockers.push(format!("bad job id {:?}", node.job_id));
        }
        // Case-fold duplicates: job folders collide on
        // case-insensitive filesystems (proof100).
        if !folded_ids.insert(node.job_id.to_ascii_lowercase())
            && !by_id.contains_key(node.job_id.as_str())
        {
            plan.blockers
                .push(format!("duplicate job id {}", node.job_id));
        }
        if by_id.insert(node.job_id.as_str(), node).is_some() {
            plan.blockers
                .push(format!("duplicate job id {}", node.job_id));
        }
    }
    if !plan.blockers.is_empty() {
        return plan;
    }
    for node in nodes {
        let mut seen = BTreeSet::new();
        for dep in &node.depends_on {
            if dep == &node.job_id {
                plan.blockers
                    .push(format!("{} depends on itself", node.job_id));
            } else if !by_id.contains_key(dep.as_str()) {
                plan.blockers
                    .push(format!("{} depends on unknown job {dep}", node.job_id));
            }
            if !seen.insert(dep.as_str()) {
                plan.blockers
                    .push(format!("{} lists dependency {dep} twice", node.job_id));
            }
        }
        if node.enabled
            && (node.cpu_units.max(1) > policy.cpu_budget
                || node.io_units.max(1) > policy.io_budget)
        {
            plan.blockers.push(format!(
                "{} needs cpu {} / io {} but the whole budget is cpu {} / io {}; no wave could ever run it",
                node.job_id,
                node.cpu_units.max(1),
                node.io_units.max(1),
                policy.cpu_budget,
                policy.io_budget
            ));
        }
    }
    if !plan.blockers.is_empty() {
        return plan;
    }
    if let Some(cycle) = find_cycle(&by_id) {
        plan.blockers
            .push(format!("dependency cycle: {}", cycle.join(" -> ")));
        return plan;
    }
    let (path, secs) = critical_path(&by_id);
    plan.critical_path = path;
    plan.critical_path_secs = secs;

    // Disabled jobs defer, and anything depending on them
    // defers too (transitively): running a dependent whose
    // prerequisite is switched off would back up stale input.
    let mut deferred: BTreeMap<String, String> = BTreeMap::new();
    for node in nodes {
        if !node.enabled {
            deferred.insert(node.job_id.clone(), "job is disabled".into());
        }
    }
    loop {
        let mut added = false;
        for node in nodes {
            if deferred.contains_key(&node.job_id) {
                continue;
            }
            if let Some(dep) = node
                .depends_on
                .iter()
                .find(|d| deferred.contains_key(d.as_str()))
            {
                deferred.insert(
                    node.job_id.clone(),
                    format!("depends on deferred job {dep}"),
                );
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    let mut scheduled: BTreeSet<String> = BTreeSet::new();
    let mut remaining: BTreeSet<String> = nodes
        .iter()
        .map(|n| n.job_id.clone())
        .filter(|id| !deferred.contains_key(id))
        .collect();
    let mut spent_bytes: u64 = 0;
    let mut spent_secs: u64 = 0;

    while !remaining.is_empty() {
        // Ready = every dependency scheduled in an earlier wave.
        let mut ready: Vec<&JobNode> = remaining
            .iter()
            .map(|id| by_id[id.as_str()])
            .filter(|n| n.depends_on.iter().all(|d| scheduled.contains(d)))
            .collect();
        if ready.is_empty() {
            // Unreachable after cycle/deferred checks; refuse
            // rather than loop forever if invariants change.
            plan.blockers.push(format!(
                "no ready jobs but {} remain unscheduled",
                remaining.len()
            ));
            break;
        }
        ready.sort_by(|a, b| {
            let pa = i64::from(a.priority) + aging_bonus(a, policy);
            let pb = i64::from(b.priority) + aging_bonus(b, policy);
            pb.cmp(&pa)
                .then_with(|| a.due_unix.cmp(&b.due_unix))
                .then_with(|| a.job_id.cmp(&b.job_id))
        });
        let mut wave = Wave {
            index: plan.waves.len(),
            ..Wave::default()
        };
        let mut groups_in_wave: BTreeSet<String> = BTreeSet::new();
        let mut window_full = false;
        for node in ready {
            if wave.jobs.len() >= policy.max_parallel {
                break;
            }
            let cpu = node.cpu_units.max(1);
            let io = node.io_units.max(1);
            if wave.cpu_units + cpu > policy.cpu_budget || wave.io_units + io > policy.io_budget {
                continue; // a smaller job later may still fit
            }
            // Case-fold: "Disk1"/"disk1" is one disk spelled
            // twice and must never share a wave (proof100).
            if let Some(group) = node.exclusive_group.as_deref() {
                if groups_in_wave.contains(&group.to_ascii_lowercase()) {
                    continue;
                }
            }
            if let Some(budget) = policy.byte_budget {
                if spent_bytes
                    .saturating_add(wave.est_bytes)
                    .saturating_add(node.est_bytes)
                    > budget
                {
                    deferred.insert(
                        node.job_id.clone(),
                        format!(
                            "byte budget {budget} would be exceeded ({} already planned)",
                            spent_bytes + wave.est_bytes
                        ),
                    );
                    continue;
                }
            }
            if let Some(window) = policy.window_secs {
                let wave_secs = wave.est_secs.max(node.est_secs.max(1));
                if spent_secs.saturating_add(wave_secs) > window {
                    // Only defer outright when even an empty
                    // wave cannot fit it in what remains;
                    // otherwise let it try the next wave.
                    if wave.jobs.is_empty()
                        || spent_secs.saturating_add(node.est_secs.max(1)) > window
                    {
                        deferred.insert(
                            node.job_id.clone(),
                            format!(
                                "maintenance window {window}s would be exceeded ({spent_secs}s already planned)"
                            ),
                        );
                        window_full = true;
                        continue;
                    }
                    continue;
                }
            }
            if let Some(group) = node.exclusive_group.as_deref() {
                groups_in_wave.insert(group.to_ascii_lowercase());
            }
            let bonus = aging_bonus(node, policy);
            let reason = if node.depends_on.is_empty() {
                if bonus > 0 {
                    format!("ready; aged +{bonus} for being overdue")
                } else {
                    "ready; no dependencies".to_string()
                }
            } else {
                format!(
                    "dependencies {} scheduled earlier",
                    node.depends_on.join(", ")
                )
            };
            wave.cpu_units += cpu;
            wave.io_units += io;
            wave.est_bytes = wave.est_bytes.saturating_add(node.est_bytes);
            wave.est_secs = wave.est_secs.max(node.est_secs.max(1));
            wave.jobs.push(PlannedJob {
                job_id: node.job_id.clone(),
                effective_priority: i64::from(node.priority) + bonus,
                aging_bonus: bonus,
                est_bytes: node.est_bytes,
                est_secs: node.est_secs.max(1),
                cpu_units: cpu,
                io_units: io,
                reason,
            });
        }
        // Jobs deferred this round leave the remaining set;
        // their dependents defer in the sweep below.
        let newly_deferred: Vec<String> = deferred
            .keys()
            .filter(|id| remaining.contains(*id))
            .cloned()
            .collect();
        for id in &newly_deferred {
            remaining.remove(id);
        }
        if wave.jobs.is_empty() {
            if newly_deferred.is_empty() && !window_full {
                plan.blockers
                    .push("ready jobs fit no wave under the current budgets".into());
            }
            // Propagate deferrals to dependents, then retry:
            // other branches may still be schedulable.
            loop {
                let mut added = false;
                for id in remaining.clone() {
                    let node = by_id[id.as_str()];
                    if let Some(dep) = node
                        .depends_on
                        .iter()
                        .find(|d| deferred.contains_key(d.as_str()))
                    {
                        deferred.insert(id.clone(), format!("depends on deferred job {dep}"));
                        remaining.remove(&id);
                        added = true;
                    }
                }
                if !added {
                    break;
                }
            }
            if remaining.is_empty() {
                break;
            }
            if newly_deferred.is_empty() {
                break;
            }
            continue;
        }
        spent_bytes = spent_bytes.saturating_add(wave.est_bytes);
        spent_secs = spent_secs.saturating_add(wave.est_secs);
        for job in &wave.jobs {
            scheduled.insert(job.job_id.clone());
            remaining.remove(&job.job_id);
        }
        plan.waves.push(wave);
        // Dependents of jobs deferred for budget/window also
        // defer: their prerequisite is not running this tick.
        loop {
            let mut added = false;
            for id in remaining.clone() {
                let node = by_id[id.as_str()];
                if let Some(dep) = node
                    .depends_on
                    .iter()
                    .find(|d| deferred.contains_key(d.as_str()))
                {
                    deferred.insert(id.clone(), format!("depends on deferred job {dep}"));
                    remaining.remove(&id);
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
    }
    plan.total_est_bytes = spent_bytes;
    plan.makespan_secs = spent_secs;
    plan.deferred = deferred
        .into_iter()
        .map(|(job_id, reason)| DeferredJob { job_id, reason })
        .collect();
    plan
}

/// Outcome of one planned job, for [`simulate_outcomes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimulatedOutcome {
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutcomeSimulation {
    pub succeeded: Vec<String>,
    pub failed: Vec<String>,
    /// Planned jobs that would not run because a dependency
    /// failed (or was itself skipped), with the root cause.
    pub skipped: Vec<DeferredJob>,
    /// Failed + skipped, in plan order: exactly what a rerun
    /// must cover, nothing already succeeded.
    pub rerun: Vec<String>,
}

/// Given a plan and the outcomes of the jobs that ran, work
/// out what the failure policy does to the rest. Jobs with no
/// stated outcome are assumed to succeed if they run; a job
/// whose dependency failed is skipped under
/// [`FailurePolicy::SkipDependents`] even if it has a stated
/// outcome, because in reality it never ran.
pub fn simulate_outcomes(
    plan: &OrchestrationPlan,
    nodes: &[JobNode],
    outcomes: &BTreeMap<String, SimulatedOutcome>,
    policy: &OrchestrationPolicy,
) -> OutcomeSimulation {
    let deps: HashMap<&str, &[String]> = nodes
        .iter()
        .map(|n| (n.job_id.as_str(), n.depends_on.as_slice()))
        .collect();
    let mut sim = OutcomeSimulation::default();
    let mut bad: BTreeMap<String, String> = BTreeMap::new(); // id -> root cause
    for wave in &plan.waves {
        for job in &wave.jobs {
            let failed_dep = deps
                .get(job.job_id.as_str())
                .and_then(|ds| ds.iter().find(|d| bad.contains_key(d.as_str())));
            if policy.failure_policy == FailurePolicy::SkipDependents {
                if let Some(dep) = failed_dep {
                    let root = bad[dep.as_str()].clone();
                    sim.skipped.push(DeferredJob {
                        job_id: job.job_id.clone(),
                        reason: format!("dependency {dep} did not succeed (root cause {root})"),
                    });
                    bad.insert(job.job_id.clone(), root);
                    sim.rerun.push(job.job_id.clone());
                    continue;
                }
            }
            match outcomes.get(&job.job_id) {
                Some(SimulatedOutcome::Failed) => {
                    sim.failed.push(job.job_id.clone());
                    bad.insert(job.job_id.clone(), job.job_id.clone());
                    sim.rerun.push(job.job_id.clone());
                }
                _ => sim.succeeded.push(job.job_id.clone()),
            }
        }
    }
    sim
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str) -> JobNode {
        JobNode::new(id)
    }
    fn policy() -> OrchestrationPolicy {
        OrchestrationPolicy {
            now_unix: 10_000,
            ..OrchestrationPolicy::default()
        }
    }
    fn wave_ids(plan: &OrchestrationPlan, wave: usize) -> Vec<&str> {
        plan.waves[wave]
            .jobs
            .iter()
            .map(|j| j.job_id.as_str())
            .collect()
    }

    #[test]
    fn dependencies_land_in_earlier_waves() {
        let mut export = node("export");
        export.est_secs = 60;
        let mut backup = node("backup");
        backup.depends_on = vec!["export".into()];
        let plan = plan_orchestration(&[backup, export, node("photos")], &policy());
        assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
        assert_eq!(plan.planned_count(), 3);
        let wave_of = |id: &str| {
            plan.waves
                .iter()
                .position(|w| w.jobs.iter().any(|j| j.job_id == id))
                .unwrap()
        };
        assert!(wave_of("export") < wave_of("backup"));
        assert_eq!(plan.critical_path, vec!["export", "backup"]);
        assert_eq!(plan.critical_path_secs, 61);
    }

    #[test]
    fn budgets_and_parallelism_cap_each_wave() {
        let nodes: Vec<JobNode> = (0..6)
            .map(|i| {
                let mut n = node(&format!("job{i}"));
                n.cpu_units = 2;
                n
            })
            .collect();
        let plan = plan_orchestration(&nodes, &policy());
        // cpu budget 4, max_parallel 2: two jobs per wave.
        assert_eq!(plan.waves.len(), 3);
        for wave in &plan.waves {
            assert!(wave.jobs.len() <= 2);
            assert!(wave.cpu_units <= 4);
            assert!(wave.io_units <= 2);
        }
    }

    #[test]
    fn exclusive_group_never_shares_a_wave() {
        let nodes: Vec<JobNode> = ["a", "b", "c"]
            .iter()
            .map(|id| {
                let mut n = node(id);
                n.exclusive_group = Some("disk1".into());
                n
            })
            .collect();
        let mut p = policy();
        p.max_parallel = 3;
        p.io_budget = 3;
        let plan = plan_orchestration(&nodes, &p);
        assert_eq!(plan.waves.len(), 3);
        assert!(plan.waves.iter().all(|w| w.jobs.len() == 1));
    }

    #[test]
    fn priority_then_aging_orders_ready_jobs() {
        let mut low = node("low");
        low.priority = 0;
        low.due_unix = Some(0); // 10000s overdue, +2 at 3600/pt
        let mut mid = node("mid");
        mid.priority = 1;
        let mut high = node("high");
        high.priority = 5;
        let mut p = policy();
        p.max_parallel = 1;
        let plan = plan_orchestration(&[low, mid, high], &p);
        assert_eq!(wave_ids(&plan, 0), vec!["high"]);
        assert_eq!(wave_ids(&plan, 1), vec!["low"]); // aged past mid
        assert_eq!(wave_ids(&plan, 2), vec!["mid"]);
        assert_eq!(plan.waves[1].jobs[0].aging_bonus, 2);
    }

    #[test]
    fn cycle_unknown_and_duplicate_are_blockers() {
        let mut a = node("a");
        a.depends_on = vec!["b".into()];
        let mut b = node("b");
        b.depends_on = vec!["a".into()];
        let plan = plan_orchestration(&[a, b], &policy());
        assert!(plan.blockers[0].contains("cycle"), "{:?}", plan.blockers);
        assert!(!plan.can_run());

        let mut c = node("c");
        c.depends_on = vec!["ghost".into()];
        let plan = plan_orchestration(&[c], &policy());
        assert!(plan.blockers[0].contains("unknown job ghost"));

        let plan = plan_orchestration(&[node("x"), node("x")], &policy());
        assert!(plan.blockers[0].contains("duplicate"));
    }

    #[test]
    fn oversized_job_is_a_blocker_not_a_deferral() {
        let mut big = node("big");
        big.cpu_units = 99;
        let plan = plan_orchestration(&[big, node("small")], &policy());
        assert_eq!(plan.blockers.len(), 1);
        assert!(plan.blockers[0].contains("no wave could ever run it"));
    }

    #[test]
    fn byte_budget_defers_with_reason_and_dependents_follow() {
        let mut a = node("a");
        a.est_bytes = 900;
        a.priority = 10;
        let mut b = node("b");
        b.est_bytes = 900;
        let mut c = node("c");
        c.depends_on = vec!["b".into()];
        let mut p = policy();
        p.byte_budget = Some(1000);
        let plan = plan_orchestration(&[a, b, c], &p);
        assert_eq!(plan.planned_count(), 1);
        let deferred: Vec<&str> = plan.deferred.iter().map(|d| d.job_id.as_str()).collect();
        assert_eq!(deferred, vec!["b", "c"]);
        assert!(plan.deferred[0].reason.contains("byte budget"));
        assert!(plan.deferred[1].reason.contains("depends on deferred"));
    }

    #[test]
    fn window_defers_what_cannot_fit() {
        let mut a = node("a");
        a.est_secs = 500;
        a.priority = 10;
        let mut b = node("b");
        b.est_secs = 500;
        let mut p = policy();
        p.max_parallel = 1;
        p.window_secs = Some(600);
        let plan = plan_orchestration(&[a, b], &p);
        assert_eq!(plan.planned_count(), 1);
        assert_eq!(plan.makespan_secs, 500);
        assert!(plan.deferred[0].reason.contains("maintenance window"));
    }

    #[test]
    fn disabled_jobs_and_dependents_defer() {
        let mut off = node("off");
        off.enabled = false;
        let mut dep = node("dep");
        dep.depends_on = vec!["off".into()];
        let plan = plan_orchestration(&[off, dep, node("on")], &policy());
        assert_eq!(plan.planned_count(), 1);
        assert_eq!(plan.deferred.len(), 2);
        assert!(
            plan.deferred[0].reason.contains("depends on deferred")
                || plan.deferred[1].reason.contains("disabled")
        );
    }

    #[test]
    fn simulate_skip_dependents_transitively() {
        let mut b = node("b");
        b.depends_on = vec!["a".into()];
        let mut c = node("c");
        c.depends_on = vec!["b".into()];
        let nodes = vec![node("a"), b, c, node("side")];
        let p = policy();
        let plan = plan_orchestration(&nodes, &p);
        let outcomes = BTreeMap::from([("a".to_string(), SimulatedOutcome::Failed)]);
        let sim = simulate_outcomes(&plan, &nodes, &outcomes, &p);
        assert_eq!(sim.failed, vec!["a"]);
        assert_eq!(sim.skipped.len(), 2);
        assert!(sim.skipped[1].reason.contains("root cause a"));
        assert_eq!(sim.rerun, vec!["a", "b", "c"]);
        assert_eq!(sim.succeeded, vec!["side"]);
    }

    #[test]
    fn simulate_run_dependents_policy() {
        let mut b = node("b");
        b.depends_on = vec!["a".into()];
        let nodes = vec![node("a"), b];
        let mut p = policy();
        p.failure_policy = FailurePolicy::RunDependents;
        let plan = plan_orchestration(&nodes, &p);
        let outcomes = BTreeMap::from([("a".to_string(), SimulatedOutcome::Failed)]);
        let sim = simulate_outcomes(&plan, &nodes, &outcomes, &p);
        assert!(sim.skipped.is_empty());
        assert_eq!(sim.succeeded, vec!["b"]);
        assert_eq!(sim.rerun, vec!["a"]);
    }

    #[test]
    fn fingerprint_is_stable_and_sensitive() {
        let nodes = vec![node("a"), node("b")];
        let one = plan_orchestration(&nodes, &policy());
        let two = plan_orchestration(&nodes, &policy());
        assert_eq!(one.fingerprint(), two.fingerprint());
        let mut changed = nodes.clone();
        changed[0].est_bytes = 5;
        let three = plan_orchestration(&changed, &policy());
        assert_ne!(one.fingerprint(), three.fingerprint());
        assert!(one.report_text().contains("fingerprint"));
    }

    #[test]
    fn empty_and_zero_budget_inputs() {
        let plan = plan_orchestration(&[], &policy());
        assert_eq!(plan.planned_count(), 0);
        assert!(!plan.can_run());
        let mut p = policy();
        p.max_parallel = 0;
        let plan = plan_orchestration(&[node("a")], &p);
        assert!(plan.blockers[0].contains("non-zero"));
    }

    #[test]
    fn smaller_job_fills_wave_when_big_one_cannot() {
        let mut big = node("big");
        big.cpu_units = 4;
        big.priority = 10;
        let mut med = node("med");
        med.cpu_units = 3;
        med.priority = 5;
        let small = node("small");
        let mut p = policy();
        p.max_parallel = 3;
        p.cpu_budget = 5;
        p.io_budget = 3;
        let plan = plan_orchestration(&[big, med, small], &p);
        // Wave 0: big alone would waste the wave; greedy by
        // priority takes big first, then small (cpu 1) fits.
        assert_eq!(wave_ids(&plan, 0), vec!["big", "small"]);
        assert_eq!(wave_ids(&plan, 1), vec!["med"]);
    }
    #[test]
    fn report_lines_bounded_with_exact_summary() {
        let mut b = node("b");
        b.depends_on = vec!["a".into()];
        let nodes = vec![node("a"), b, node("side")];
        let p = policy();
        let plan = plan_orchestration(&nodes, &p);
        let lines = plan.report_lines(3);
        assert!(lines[0].contains("3 job(s)"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("wave 1:")));
        assert!(lines.last().unwrap().contains("fingerprint"));
        let outcomes = BTreeMap::from([("a".to_string(), SimulatedOutcome::Failed)]);
        let sim = simulate_outcomes(&plan, &nodes, &outcomes, &p);
        let lines = sim.report_lines("a");
        assert!(lines[0].contains("if a fails"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("rerun set: a, b")));
    }
}
