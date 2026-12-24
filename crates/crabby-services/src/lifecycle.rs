//! Service lifecycle logic: the runtime state machine, dependency
//! graph (start/stop order, cycle detection, failure propagation),
//! systemd dependency parsing, and restart policies with backoff.
//!
//! Everything here is pure decision logic over the model in the
//! crate root. It never starts or stops a real service by itself;
//! execution stays behind the confirmation gate + `run_action`,
//! which reports privilege failures honestly and never uses sudo.

use std::collections::{HashMap, HashSet};

use crate::{validate_service_id, Action, ServiceState};

// ------------------------------------------------------------ state machine

/// The runtime state a service enters when `action` is accepted from
/// `state`, or why the transition is invalid. This is the single
/// source of truth the UI/agent availability checks mirror:
/// e.g. you cannot pause a stopped service, resume one that is not
/// paused, or start one that is already running.
///
/// Enable/Disable change boot-time startup, not runtime state, so
/// they are rejected here rather than silently returning `state`.
pub fn transition(state: ServiceState, action: Action) -> Result<ServiceState, String> {
    use Action::*;
    use ServiceState::*;
    match (state, action) {
        (_, Enable | Disable) => Err(format!(
            "{} changes boot-time startup, not the runtime state",
            action.label()
        )),
        (Stopped | Failed | Exited, Start) => Ok(Starting),
        (Running, Start) => Err("already running".into()),
        (Paused, Start) => Err("paused; resume it instead of starting".into()),
        (Starting, Start) => Err("already starting".into()),
        (Running | Paused | Failed, Stop) => Ok(Stopping),
        (Stopped | Exited, Stop) => Err("not running".into()),
        (Stopping, Stop) => Err("already stopping".into()),
        // systemd/launchd restart also starts a stopped unit.
        (Running | Paused | Failed | Stopped | Exited, Restart) => Ok(Starting),
        (Running, Pause) => Ok(Paused),
        (Paused, Pause) => Err("already paused".into()),
        (_, Pause) => Err("only a running service can be paused".into()),
        (Paused, Resume) => Ok(Running),
        (_, Resume) => Err("only a paused service can be resumed".into()),
        (Unknown, _) => Err("state is unknown; refresh before acting".into()),
        (Starting | Stopping, _) => Err(format!(
            "service is {}; wait for it to settle",
            state.label().to_ascii_lowercase()
        )),
    }
}

/// Can `action` be attempted from `state` at all? (Backend/startup
/// restrictions such as masked/static are checked separately by
/// [`Action::availability`].)
pub fn can_transition(state: ServiceState, action: Action) -> bool {
    transition(state, action).is_ok()
}

// ------------------------------------------------------------ dependencies

/// Dependency lists parsed from `systemctl show <unit>` output.
/// `requires`/`wants` are pull-in dependencies; `after`/`before` are
/// ordering only. Keeping them distinct matters: an `After=` unit
/// that fails does not block this unit, a `Requires=` unit does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitDependencies {
    pub requires: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
}

pub fn parse_systemd_dependencies(show_text: &str) -> UnitDependencies {
    let mut deps = UnitDependencies::default();
    // Bounded, validated, de-duplicated: hostile `show` text must not
    // allocate an unbounded list or smuggle path/flag-shaped ids into
    // the graph (where they would read as missing-but-plausible deps).
    // Exact show grammar (proof147): unpadded `Key=` lines and
    // single-ASCII-space separated values. A padded key does not
    // claim ahead of the real line; a tab/NBSP/double-space join
    // mints no list at all.
    let mut seen_keys: HashSet<&str> = HashSet::new();
    for line in show_text.split('\n').take(4096) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !matches!(key, "Requires" | "Wants" | "After" | "Before" | "Conflicts")
            || !seen_keys.insert(key)
        {
            continue;
        }
        let malformed = !value.is_empty()
            && (value.starts_with(' ')
                || value.ends_with(' ')
                || value.contains("  ")
                || value.chars().any(|c| c.is_whitespace() && c != ' '));
        let mut seen: HashSet<&str> = HashSet::new();
        let list: Vec<String> = if malformed {
            Vec::new()
        } else if value.is_empty() {
            Vec::new()
        } else {
            value
                .split(' ')
                .filter(|v| validate_service_id(v).is_ok() && v.contains('.') && seen.insert(v))
                .take(256)
                .map(str::to_string)
                .collect()
        };
        match key {
            "Requires" => deps.requires = list,
            "Wants" => deps.wants = list,
            "After" => deps.after = list,
            "Before" => deps.before = list,
            "Conflicts" => deps.conflicts = list,
            _ => {}
        }
    }
    deps
}

/// A directed graph of hard dependencies: an edge A -> B means
/// "A needs B running before A can start" (systemd Requires= plus
/// ordering, Windows SCM DependOnService, launchd is flat).
#[derive(Clone, Debug, Default)]
pub struct DependencyGraph {
    deps: HashMap<String, Vec<String>>,
    /// Edge set for O(1) duplicate checks (a Vec scan per insert is
    /// quadratic on a unit with many dependencies).
    edges: HashSet<(String, String)>,
}

impl DependencyGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_service(&mut self, id: &str) -> Result<(), String> {
        validate_service_id(id)?;
        self.deps.entry(id.to_string()).or_default();
        Ok(())
    }

    /// Record that `id` needs `dependency` running first.
    /// Self-dependencies and invalid ids are rejected; cycles are
    /// detected (with the offending path) by [`Self::start_order`].
    pub fn add_dependency(&mut self, id: &str, dependency: &str) -> Result<(), String> {
        validate_service_id(id)?;
        validate_service_id(dependency)?;
        if id == dependency {
            return Err(format!("{id} cannot depend on itself"));
        }
        self.deps.entry(dependency.to_string()).or_default();
        if self.edges.insert((id.to_string(), dependency.to_string())) {
            self.deps
                .entry(id.to_string())
                .or_default()
                .push(dependency.to_string());
        } else {
            self.deps.entry(id.to_string()).or_default();
        }
        Ok(())
    }

    pub fn dependencies_of(&self, id: &str) -> &[String] {
        self.deps.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Services that directly depend on `id`.
    pub fn dependents_of(&self, id: &str) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .deps
            .iter()
            .filter(|(_, ds)| ds.iter().any(|d| d == id))
            .map(|(k, _)| k.as_str())
            .collect();
        out.sort_unstable();
        out
    }

    /// Order in which `targets` and their transitive dependencies
    /// must start: every dependency before its dependents, each
    /// service once. Unknown targets and dependency cycles are
    /// errors naming the problem; nothing is silently dropped.
    pub fn start_order(&self, targets: &[&str]) -> Result<Vec<String>, String> {
        // Iterative DFS with an explicit stack + position map: a deep
        // chain (hostile unit set) must not overflow the call stack,
        // and cycle checks must not be a linear scan per node.
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            Visiting,
            Done,
        }
        let mut order: Vec<String> = Vec::new();
        let mut marks: HashMap<&str, Mark> = HashMap::new();
        for target in targets {
            if !self.deps.contains_key(*target) {
                return Err(format!("unknown service {target}"));
            }
            if marks.get(target) == Some(&Mark::Done) {
                continue;
            }
            // (node, next dependency index)
            let mut stack: Vec<(&str, usize)> = vec![(target, 0)];
            let mut pos: HashMap<&str, usize> = HashMap::new();
            pos.insert(target, 0);
            marks.insert(target, Mark::Visiting);
            while let Some(&(node, idx)) = stack.last() {
                let deps = self.dependencies_of(node);
                if idx < deps.len() {
                    stack.last_mut().expect("stack non-empty").1 += 1;
                    let dep = deps[idx].as_str();
                    match marks.get(dep) {
                        Some(Mark::Done) => {}
                        Some(Mark::Visiting) => {
                            if let Some(&p) = pos.get(dep) {
                                let mut cycle: Vec<&str> =
                                    stack[p..].iter().map(|(n, _)| *n).collect();
                                cycle.push(dep);
                                return Err(format!("dependency cycle: {}", cycle.join(" -> ")));
                            }
                        }
                        None => {
                            if !self.deps.contains_key(dep) {
                                return Err(format!("unknown service {dep}"));
                            }
                            pos.insert(dep, stack.len());
                            marks.insert(dep, Mark::Visiting);
                            stack.push((dep, 0));
                        }
                    }
                } else {
                    stack.pop();
                    pos.remove(node);
                    marks.insert(node, Mark::Done);
                    order.push(node.to_string());
                }
            }
        }
        Ok(order)
    }

    /// Safe stop order for `targets` (+ transitive dependents that
    /// are in the graph): dependents stop before the services they
    /// need. This is the reverse of the start order of the whole
    /// affected set, restricted to services that are not already
    /// stopped/exited when `states` is provided.
    pub fn stop_order(
        &self,
        targets: &[&str],
        states: &HashMap<String, ServiceState>,
    ) -> Result<Vec<String>, String> {
        // Affected = targets + everything that transitively needs them.
        // Reverse index built once: dependents_of() per node rescans
        // every edge, which is quadratic on a large graph.
        let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();
        for (id, ds) in &self.deps {
            for d in ds {
                dependents.entry(d.as_str()).or_default().push(id.as_str());
            }
        }
        let mut affected: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = targets.iter().map(|s| s.to_string()).collect();
        while let Some(id) = queue.pop() {
            if !self.deps.contains_key(&id) {
                return Err(format!("unknown service {id}"));
            }
            if affected.insert(id.clone()) {
                if let Some(ds) = dependents.get(id.as_str()) {
                    queue.extend(ds.iter().map(|s| s.to_string()));
                }
            }
        }
        let affected_refs: Vec<&str> = affected.iter().map(String::as_str).collect();
        let mut order = self.start_order(&affected_refs)?;
        order.reverse();
        order.retain(|id| {
            !matches!(
                states.get(id),
                Some(ServiceState::Stopped | ServiceState::Exited)
            )
        });
        Ok(order)
    }

    /// Which of `targets` (and their dependency closure) cannot
    /// start because a dependency is in `failed`: failure propagates
    /// to dependents, transitively. The failed services themselves
    /// are not listed (they are the cause, not the consequence).
    pub fn blocked_by_failure(
        &self,
        targets: &[&str],
        failed: &HashSet<String>,
    ) -> Result<Vec<String>, String> {
        let order = self.start_order(targets)?;
        let mut blocked: HashSet<String> = HashSet::new();
        for id in &order {
            if failed.contains(id) {
                continue;
            }
            if self
                .dependencies_of(id)
                .iter()
                .any(|d| failed.contains(d) || blocked.contains(d))
            {
                blocked.insert(id.clone());
            }
        }
        Ok(order
            .into_iter()
            .filter(|id| blocked.contains(id))
            .collect())
    }
}

/// One step of a start plan: start it, or skip it with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedStart {
    pub id: String,
    pub skip_reason: Option<String>,
}

/// Plan starting `targets`: dependencies first, already-running
/// services skipped, and anything whose dependency failed (or is
/// itself blocked) skipped with that reason instead of being
/// started into a known-broken state.
pub fn start_plan(
    graph: &DependencyGraph,
    targets: &[&str],
    states: &HashMap<String, ServiceState>,
) -> Result<Vec<PlannedStart>, String> {
    let order = graph.start_order(targets)?;
    let failed: HashSet<String> = states
        .iter()
        .filter(|(_, s)| **s == ServiceState::Failed)
        .map(|(id, _)| id.clone())
        .collect();
    let blocked: HashSet<String> = graph
        .blocked_by_failure(targets, &failed)?
        .into_iter()
        .collect();
    // Dependencies come first in `order`, so a dependency's skip
    // is known before its dependents are planned. Any dependency
    // that will not be running after this plan — paused, unknown,
    // transitional, or missing from the state evidence — blocks
    // dependents too; previously only failure propagated, so an
    // app was planned to start on top of a paused/absent db.
    let mut plan: Vec<PlannedStart> = Vec::with_capacity(order.len());
    for id in order {
        let dep_blocked = graph.dependencies_of(&id).iter().any(|dep| {
            plan.iter().any(|p| {
                &p.id == dep
                    && p.skip_reason
                        .as_deref()
                        .is_some_and(|r| r != "already running")
            })
        });
        let skip_reason = if blocked.contains(&id) {
            Some("a dependency failed; fix it before starting this".into())
        } else if dep_blocked {
            Some("a dependency will not be running; resolve it before starting this".into())
        } else {
            match states.get(&id) {
                Some(ServiceState::Running) => Some("already running".into()),
                Some(ServiceState::Paused) => Some("paused; resume it instead of starting".into()),
                Some(ServiceState::Failed) => Some("failed; inspect its logs, then restart".into()),
                Some(ServiceState::Stopped | ServiceState::Exited) => None,
                Some(ServiceState::Starting | ServiceState::Stopping) => {
                    Some("state is transitional; wait for it to settle".into())
                }
                Some(ServiceState::Unknown) | None => {
                    Some("state is unknown; refresh before starting".into())
                }
            }
        };
        plan.push(PlannedStart { id, skip_reason });
    }
    Ok(plan)
}

// ------------------------------------------------------------ restart policy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartMode {
    Never,
    OnFailure,
    OnSuccess,
    Always,
}

impl RestartMode {
    /// systemd `Restart=` values (on-abnormal/on-abort/on-watchdog
    /// count as failure restarts here; the distinction needs exit
    /// signal detail this model does not carry).
    pub fn parse_systemd(s: &str) -> Option<RestartMode> {
        // Exact value only: padded spellings are not systemd's.
        match s {
            "no" => Some(RestartMode::Never),
            "on-failure" | "on-abnormal" | "on-abort" | "on-watchdog" => {
                Some(RestartMode::OnFailure)
            }
            "on-success" => Some(RestartMode::OnSuccess),
            "always" => Some(RestartMode::Always),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RestartMode::Never => "Never",
            RestartMode::OnFailure => "On failure",
            RestartMode::OnSuccess => "On success",
            RestartMode::Always => "Always",
        }
    }
}

/// Restart policy with exponential backoff and a restart budget.
/// `reset_after_secs`: a run that stayed up at least this long
/// resets the consecutive-restart counter (a service that ran fine
/// for a day and then crashed once is not a crash loop).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartPolicy {
    pub mode: RestartMode,
    /// None = unlimited (still backoff-capped).
    pub max_restarts: Option<u32>,
    pub base_delay_secs: u64,
    pub max_delay_secs: u64,
    pub reset_after_secs: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        RestartPolicy {
            mode: RestartMode::OnFailure,
            max_restarts: Some(5),
            base_delay_secs: 1,
            max_delay_secs: 60,
            reset_after_secs: 300,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestartDecision {
    Restart { delay_secs: u64, attempt: u32 },
    NoRestart { reason: String },
    GiveUp { reason: String },
}

impl RestartPolicy {
    /// Delay before restart attempt `attempt` (1-based): base,
    /// doubling, capped. Saturating so huge attempts cannot wrap.
    pub fn delay_for_attempt(&self, attempt: u32) -> u64 {
        let shift = attempt.saturating_sub(1).min(32);
        self.base_delay_secs
            .saturating_mul(1u64 << shift)
            .min(self.max_delay_secs.max(self.base_delay_secs))
    }

    /// Decide after an exit. `restarts_so_far` counts consecutive
    /// restarts; `uptime_secs` is how long this run stayed up.
    pub fn decide(
        &self,
        exit_success: bool,
        restarts_so_far: u32,
        uptime_secs: u64,
    ) -> RestartDecision {
        let wanted = match self.mode {
            RestartMode::Never => false,
            RestartMode::OnFailure => !exit_success,
            RestartMode::OnSuccess => exit_success,
            RestartMode::Always => true,
        };
        if !wanted {
            return RestartDecision::NoRestart {
                reason: format!(
                    "policy is '{}' and the service exited {}",
                    self.mode.label(),
                    if exit_success {
                        "cleanly"
                    } else {
                        "with failure"
                    }
                ),
            };
        }
        let effective = if uptime_secs >= self.reset_after_secs && self.reset_after_secs > 0 {
            0
        } else {
            restarts_so_far
        };
        if let Some(max) = self.max_restarts {
            if effective >= max {
                return RestartDecision::GiveUp {
                    reason: format!(
                        "restart budget exhausted ({effective} consecutive restarts); \
                         leaving it failed for a human to inspect"
                    ),
                };
            }
        }
        let Some(attempt) = effective.checked_add(1) else {
            return RestartDecision::GiveUp {
                reason: "restart counter exhausted; leaving it failed for a human to inspect"
                    .into(),
            };
        };
        RestartDecision::Restart {
            delay_secs: self.delay_for_attempt(attempt),
            attempt,
        }
    }
}

/// Parse `Restart=` / `RestartSec=` from `systemctl show` text.
/// RestartSec may be `5`, `5s`, `1min 30s` style systemd spans;
/// plain seconds and `Ns`/`Nmin` are handled, anything else keeps
/// the default delay rather than guessing.
pub fn parse_restart_policy(show_text: &str) -> RestartPolicy {
    let mut policy = RestartPolicy::default();
    // First occurrence wins (even when malformed): a duplicated
    // key later in hostile `show` text must not replace the real
    // restart mode/delay with a spoofed one.
    let mut seen: HashSet<&str> = HashSet::new();
    for line in show_text.split('\n').take(4096) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        // Exact key claims even with a malformed/padded value;
        // a padded key does not claim ahead of the real line.
        if !matches!(key, "Restart" | "RestartSec") || !seen.insert(key) {
            continue;
        }
        match key {
            "Restart" => {
                if let Some(mode) = RestartMode::parse_systemd(value) {
                    policy.mode = mode;
                }
            }
            "RestartSec" => {
                // Clamped variant: a syntactically valid huge span
                // must not collapse to the 1s default (rapid loop).
                if let Some(secs) = parse_systemd_span_secs_clamped(value) {
                    policy.base_delay_secs = secs;
                    policy.max_delay_secs = policy.max_delay_secs.max(secs);
                }
            }
            _ => {}
        }
    }
    policy
}

/// Canonical unsigned spelling: digits only, no sign, no leading
/// zeros (`+5`/`05` are not spellings systemd prints).
fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn parse_systemd_span_secs(s: &str) -> Option<u64> {
    // Exact parser: an overflowing span is refused, not wrapped.
    match parse_systemd_span_secs_inner(s) {
        Some((secs, false)) => Some(secs),
        _ => None,
    }
}

fn parse_systemd_span_secs_clamped(s: &str) -> Option<u64> {
    parse_systemd_span_secs_inner(s).map(|(secs, _)| secs)
}

/// (seconds clamped to the sanity cap, exceeded-the-cap)
fn parse_systemd_span_secs_inner(s: &str) -> Option<(u64, bool)> {
    // A span past the sanity cap clamps to the cap instead of
    // failing: falling back to the 1s default would turn a huge
    // configured delay into a rapid restart loop.
    const MAX_SPAN_SECS: u64 = 366 * 86_400;
    if let Some(n) = parse_canonical_u64(s) {
        return Some((n.min(MAX_SPAN_SECS), n > MAX_SPAN_SECS));
    }
    if s.bytes().all(|b| b.is_ascii_digit()) && !s.is_empty() {
        // All digits but non-canonical/overflowing: leading zeros
        // are refused, a plain overflow clamps.
        return if s.len() > 1 && s.starts_with('0') {
            None
        } else {
            Some((MAX_SPAN_SECS, true))
        };
    }
    let mut total = 0u64;
    let mut any = false;
    let mut seen_units: HashSet<&str> = HashSet::new();
    for (i, part) in s.split(' ').enumerate() {
        if i >= 64 || part.is_empty() {
            return None;
        }
        let (num, unit, mult) = if let Some(n) = part.strip_suffix("min") {
            (n, "min", 60u64)
        } else if let Some(n) = part.strip_suffix('s') {
            (n, "s", 1)
        } else {
            (part.strip_suffix('h')?, "h", 3600)
        };
        // `5s 5s` is not a span systemd prints; refuse rather
        // than summing a spliced value.
        if !seen_units.insert(unit) {
            return None;
        }
        let n = match parse_canonical_u64(num) {
            Some(n) => n,
            None if !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && !num.starts_with('0') =>
            {
                return Some((MAX_SPAN_SECS, true));
            }
            None => return None,
        };
        total = total.saturating_add(n.saturating_mul(mult));
        any = true;
    }
    any.then_some((total.min(MAX_SPAN_SECS), total > MAX_SPAN_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_valid_and_invalid() {
        use Action::*;
        use ServiceState::*;
        assert_eq!(transition(Stopped, Start), Ok(Starting));
        assert_eq!(transition(Failed, Restart), Ok(Starting));
        assert_eq!(transition(Running, Pause), Ok(Paused));
        assert_eq!(transition(Paused, Resume), Ok(Running));
        assert_eq!(transition(Paused, Stop), Ok(Stopping));
        assert!(transition(Running, Start).is_err());
        assert!(transition(Stopped, Pause).is_err());
        assert!(transition(Running, Resume).is_err());
        assert!(transition(Stopped, Stop).is_err());
        assert!(transition(Unknown, Start).is_err());
        assert!(transition(Running, Enable).is_err());
        assert!(can_transition(Failed, Start));
    }

    fn graph() -> DependencyGraph {
        // app -> db, app -> cache, cache -> db, worker -> app
        let mut g = DependencyGraph::new();
        g.add_dependency("app.service", "db.service").unwrap();
        g.add_dependency("app.service", "cache.service").unwrap();
        g.add_dependency("cache.service", "db.service").unwrap();
        g.add_dependency("worker.service", "app.service").unwrap();
        g
    }

    #[test]
    fn start_order_dependencies_first_deduped() {
        let g = graph();
        let order = g.start_order(&["worker.service"]).unwrap();
        assert_eq!(order.last().unwrap(), "worker.service");
        let pos = |id: &str| order.iter().position(|x| x == id).unwrap();
        assert!(pos("db.service") < pos("cache.service"));
        assert!(pos("db.service") < pos("app.service"));
        assert!(pos("cache.service") < pos("app.service"));
        assert!(pos("app.service") < pos("worker.service"));
        assert_eq!(order.len(), 4);
        assert!(g.start_order(&["nope.service"]).is_err());
    }

    #[test]
    fn cycle_detection_names_the_path() {
        let mut g = DependencyGraph::new();
        g.add_dependency("a.service", "b.service").unwrap();
        g.add_dependency("b.service", "c.service").unwrap();
        g.add_dependency("c.service", "a.service").unwrap();
        let err = g.start_order(&["a.service"]).unwrap_err();
        assert!(err.contains("cycle"), "{err}");
        assert!(err.contains("a.service"), "{err}");
        assert!(g.add_dependency("x.service", "x.service").is_err());
        assert!(g.add_dependency("-evil", "a.service").is_err());
    }

    #[test]
    fn failure_propagates_to_dependents() {
        let g = graph();
        let failed: HashSet<String> = ["db.service".to_string()].into_iter().collect();
        let blocked = g.blocked_by_failure(&["worker.service"], &failed).unwrap();
        assert_eq!(
            blocked,
            vec!["cache.service", "app.service", "worker.service"]
        );
    }

    #[test]
    fn stop_order_dependents_first_skips_stopped() {
        let g = graph();
        let mut states = HashMap::new();
        states.insert("cache.service".to_string(), ServiceState::Stopped);
        let order = g.stop_order(&["db.service"], &states).unwrap();
        assert_eq!(order.first().unwrap(), "worker.service");
        assert_eq!(order.last().unwrap(), "db.service");
        assert!(!order.iter().any(|id| id == "cache.service"));
    }

    #[test]
    fn start_plan_skips_running_and_blocked() {
        let g = graph();
        let mut states = HashMap::new();
        states.insert("db.service".to_string(), ServiceState::Failed);
        states.insert("cache.service".to_string(), ServiceState::Running);
        let plan = start_plan(&g, &["app.service"], &states).unwrap();
        let by_id: HashMap<&str, &Option<String>> = plan
            .iter()
            .map(|p| (p.id.as_str(), &p.skip_reason))
            .collect();
        assert!(by_id["db.service"].is_some());
        // cache is running but blocked by failed db: blocked wins,
        // because starting app on top would still be wrong.
        assert!(by_id["cache.service"]
            .as_ref()
            .unwrap()
            .contains("dependency failed"));
        assert!(by_id["app.service"].is_some());
    }

    #[test]
    fn parse_dependencies_and_restart_policy() {
        let show = "Requires=network.target db.service\nWants=\nAfter=network.target\nBefore=shutdown.target\nRestart=on-failure\nRestartSec=5s\n";
        let deps = parse_systemd_dependencies(show);
        assert_eq!(deps.requires, vec!["network.target", "db.service"]);
        assert_eq!(deps.after, vec!["network.target"]);
        let policy = parse_restart_policy(show);
        assert_eq!(policy.mode, RestartMode::OnFailure);
        assert_eq!(policy.base_delay_secs, 5);
        assert_eq!(parse_systemd_span_secs("1min 30s"), Some(90));
        assert_eq!(parse_systemd_span_secs("soon"), None);
    }

    #[test]
    fn restart_backoff_budget_and_reset() {
        let p = RestartPolicy {
            mode: RestartMode::OnFailure,
            max_restarts: Some(3),
            base_delay_secs: 2,
            max_delay_secs: 10,
            reset_after_secs: 300,
        };
        assert_eq!(
            p.decide(false, 0, 5),
            RestartDecision::Restart {
                delay_secs: 2,
                attempt: 1
            }
        );
        assert_eq!(
            p.decide(false, 2, 5),
            RestartDecision::Restart {
                delay_secs: 8,
                attempt: 3
            }
        );
        assert!(matches!(
            p.decide(false, 3, 5),
            RestartDecision::GiveUp { .. }
        ));
        // Long healthy run resets the budget.
        assert_eq!(
            p.decide(false, 3, 86_400),
            RestartDecision::Restart {
                delay_secs: 2,
                attempt: 1
            }
        );
        // Clean exit under on-failure: no restart.
        assert!(matches!(
            p.decide(true, 0, 5),
            RestartDecision::NoRestart { .. }
        ));
        assert_eq!(p.delay_for_attempt(30), 10);
    }

    #[test]
    fn hostile_span_restart_and_deps_do_not_overflow_or_spoof() {
        assert_eq!(parse_systemd_span_secs("18446744073709551615h"), None);
        assert_eq!(parse_systemd_span_secs("18446744073709551615s 1s"), None);
        let p = RestartPolicy {
            max_restarts: None,
            ..RestartPolicy::default()
        };
        assert!(matches!(
            p.decide(false, u32::MAX, 0),
            RestartDecision::GiveUp { .. }
        ));
        // Exact single-space show grammar (proof147): the bound /
        // dedup / invalid-drop intent is pinned with canonical
        // separators; a double-space join mints no list at all.
        let many = format!(
            "Requires={}a.service ../../etc x.service x.service\nRequires=evil.service\n",
            "a.service ".repeat(999)
        );
        let d = parse_systemd_dependencies(&many);
        assert!(d.requires.len() <= 256);
        assert!(!d.requires.iter().any(|x| x.contains('/')));
        assert_eq!(d.requires.iter().filter(|x| *x == "x.service").count(), 1);
    }

    #[test]
    fn deep_dependency_chain_and_stop_order() {
        let mut g = DependencyGraph::new();
        let n = 20_000;
        for i in 0..n - 1 {
            g.add_dependency(&format!("s{i}.service"), &format!("s{}.service", i + 1))
                .unwrap();
        }
        let order = g.start_order(&["s0.service"]).unwrap();
        assert_eq!(order.len(), n);
        assert_eq!(order[0], format!("s{}.service", n - 1));
        let stop = g
            .stop_order(&[&format!("s{}.service", n - 1)], &HashMap::new())
            .unwrap();
        assert_eq!(stop.len(), n);
        assert_eq!(stop[0], "s0.service");
    }
    #[test]
    fn proof16_restart_policy_first_wins_and_huge_span_not_default() {
        // Duplicate keys: a later spoof must not replace the real policy.
        let p = parse_restart_policy("Restart=no\nRestart=always\nRestartSec=30s\nRestartSec=1s\n");
        assert_eq!(p.mode, RestartMode::Never);
        assert_eq!(p.base_delay_secs, 30);
        // Malformed first values also block later spoofs.
        let p = parse_restart_policy(
            "Restart=bogus\nRestart=always\nRestartSec=bogus\nRestartSec=1s\n",
        );
        assert_eq!(
            p.mode,
            RestartMode::OnFailure,
            "default kept, spoof ignored"
        );
        assert_eq!(p.base_delay_secs, 1);
        // An overflowing span must not collapse to the 1s default
        // (rapid restart loop); it clamps to a large delay.
        let p = parse_restart_policy("RestartSec=999999999999999999h\n");
        assert!(p.base_delay_secs >= 86_400, "{p:?}");
        // Non-canonical numbers are not systemd spans we guess at.
        assert_eq!(parse_systemd_span_secs("+5s"), None);
        assert_eq!(parse_systemd_span_secs("05s"), None);
        assert_eq!(parse_systemd_span_secs("5s 5s"), None);
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_start_plan_dependency_skip_propagates() {
        for dep_state in [
            Some(ServiceState::Paused),
            Some(ServiceState::Unknown),
            Some(ServiceState::Starting),
            Some(ServiceState::Stopping),
            None,
        ] {
            let mut g = DependencyGraph::new();
            g.add_dependency("app.service", "db.service").unwrap();
            let mut states = HashMap::new();
            states.insert("app.service".to_string(), ServiceState::Stopped);
            if let Some(s) = dep_state {
                states.insert("db.service".to_string(), s);
            }
            let plan = start_plan(&g, &["app.service"], &states).unwrap();
            let app = plan.iter().find(|p| p.id == "app.service").unwrap();
            assert!(
                app.skip_reason.is_some(),
                "dep state {dep_state:?} must block dependent start: {plan:?}"
            );
        }
        // Running dependency does not block; stopped dependency is planned.
        let mut g = DependencyGraph::new();
        g.add_dependency("app.service", "db.service").unwrap();
        for dep in [
            ServiceState::Running,
            ServiceState::Stopped,
            ServiceState::Exited,
        ] {
            let states = HashMap::from([
                ("app.service".to_string(), ServiceState::Stopped),
                ("db.service".to_string(), dep),
            ]);
            let plan = start_plan(&g, &["app.service"], &states).unwrap();
            let app = plan.iter().find(|p| p.id == "app.service").unwrap();
            assert!(app.skip_reason.is_none(), "{dep:?}: {plan:?}");
        }
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_show_exact_key_and_separator_grammar() {
        // Padded keys are not systemctl-show spelling and do not
        // claim the key ahead of the real line.
        let d = parse_systemd_dependencies(
            " Requires=evil.service\nRequires=db.service\nWants =evil.service\nWants=cache.service\n",
        );
        assert_eq!(d.requires, vec!["db.service"]);
        assert_eq!(d.wants, vec!["cache.service"]);
        // Only single ASCII spaces separate show list entries:
        // NBSP/tab/double-space/edge-space joins mint nothing.
        for bad in [
            "Requires=db.service\u{a0}cache.service\n",
            "Requires=db.service\tcache.service\n",
            "Requires=db.service  cache.service\n",
            "Requires= db.service\n",
            "Requires=db.service \n",
        ] {
            assert!(
                parse_systemd_dependencies(bad).requires.is_empty(),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse_systemd_dependencies("Requires=db.service cache.service\n").requires,
            vec!["db.service", "cache.service"]
        );
        // Exact key, padded value: claims the key, mints no verdict,
        // and the later spoof is ignored (first-wins).
        let p =
            parse_restart_policy("Restart= always\nRestart=no\nRestartSec= 30s\nRestartSec=5s\n");
        assert_eq!(p.mode, RestartMode::OnFailure);
        assert_eq!(p.base_delay_secs, 1);
        let p = parse_restart_policy(" Restart=no\nRestart=always\n");
        assert_eq!(p.mode, RestartMode::Always);
        assert_eq!(RestartMode::parse_systemd(" always"), None);
        assert_eq!(RestartMode::parse_systemd("always "), None);
        assert_eq!(
            RestartMode::parse_systemd("always"),
            Some(RestartMode::Always)
        );
    }

    #[test]
    fn proof147_span_ascii_space_only() {
        assert_eq!(parse_systemd_span_secs("1min\u{a0}30s"), None);
        assert_eq!(parse_systemd_span_secs("1min\t30s"), None);
        assert_eq!(parse_systemd_span_secs("1min  30s"), None);
        assert_eq!(parse_systemd_span_secs(" 1min 30s"), None);
        assert_eq!(parse_systemd_span_secs("1min 30s "), None);
        assert_eq!(parse_systemd_span_secs("1min 30s"), Some(90));
    }
}
