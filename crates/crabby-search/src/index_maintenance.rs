//! Leap-13: search index maintenance planner.
//!
//! Distinct from the neighbours, deliberately:
//! - `file_search` opens/builds/refreshes the persistent
//!   CrabbyFiles index and answers queries from it. It has
//!   no policy for WHEN a root is stale enough to refresh,
//!   when incremental refresh is no longer enough and a full
//!   rebuild is warranted, or how to order roots under a
//!   time/file budget. This module is that policy, as a pure
//!   planner over caller-supplied root statistics.
//! - `federation` (Leap-12) ranks results across sources
//!   with privacy gates at query time. This module applies
//!   privacy at INDEX time: exclusion patterns decide what
//!   must never enter (or must be purged from) the index, so
//!   a private path cannot surface even as a count.
//! - `overlay` models provider health for display; it does
//!   not score index staleness or schedule maintenance.
//!
//! What the planner decides, purely and deterministically:
//! - Per-root action: fresh (skip), incremental refresh,
//!   full rebuild (schema drift, high error/corruption
//!   ratio, or churn so large incremental costs more),
//!   purge-excluded (privacy patterns now cover indexed
//!   entries), or defer (battery, low disk, budget).
//! - Priority ordering under a run budget (max files and
//!   estimated milliseconds): stalest, most-queried,
//!   most-changed roots first; the rest defer with a
//!   reason instead of being silently dropped.
//! - Index health score (0..=100) with a grade and notes:
//!   staleness, error ratio, excluded-but-indexed entries,
//!   and roots never indexed all count against it.
//! - Next-run suggestion: when the earliest root crosses
//!   the staleness threshold, so the host can arm one timer
//!   instead of polling.
//!
//! Honest planner only: nothing here walks a filesystem,
//! opens the index, or deletes entries. Root labels and
//! statistics are caller-supplied; estimates are labelled
//! estimates (files/sec is a policy input, not a benchmark
//! claim). No telemetry; exclusion matching is local string
//! matching over labels the caller already holds.

use std::collections::BTreeSet;

pub const MAX_ROOTS: usize = 256;
pub const MAX_LABEL_CHARS: usize = 512;
pub const MAX_PATTERNS: usize = 128;
pub const MAX_PATTERN_CHARS: usize = 256;
/// A root refreshed within this window is fresh by default.
pub const DEFAULT_STALE_AFTER_SECS: i64 = 6 * 3600;
/// Error ratio (per-mille) at/above which incremental
/// refresh is distrusted and a full rebuild is planned.
pub const DEFAULT_REBUILD_ERROR_PERMILLE: u32 = 100;
/// Changed ratio (per-mille) at/above which incremental
/// bookkeeping costs more than rebuilding the root.
pub const DEFAULT_REBUILD_CHURN_PERMILLE: u32 = 600;

// ---------------------------------------------------------------- inputs

/// What kind of root this is; affects default priority only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RootKind {
    /// User documents/home subset: highest value.
    Documents,
    /// Installed-app metadata.
    Apps,
    /// Settings/catalog data.
    Catalog,
    /// Removable/network volume: expensive, defer-prone.
    Removable,
    Other,
}

impl RootKind {
    pub fn id(self) -> &'static str {
        match self {
            Self::Documents => "documents",
            Self::Apps => "apps",
            Self::Catalog => "catalog",
            Self::Removable => "removable",
            Self::Other => "other",
        }
    }
    fn priority_bonus(self) -> i64 {
        match self {
            Self::Documents => 30,
            Self::Apps => 20,
            Self::Catalog => 10,
            Self::Other => 0,
            Self::Removable => -20,
        }
    }
}

/// Caller-supplied statistics for one indexed root.
/// Counts only; the planner never sees file contents.
#[derive(Clone, Debug, PartialEq)]
pub struct RootState {
    /// Display label (path or name) supplied by the caller.
    pub label: String,
    pub kind: RootKind,
    /// Entries currently in the index for this root.
    pub indexed_files: u64,
    /// Entries known changed/added/removed since last index.
    pub changed_files: u64,
    /// Entries that errored on the last pass.
    pub error_files: u64,
    /// Indexed entries now covered by exclusion patterns.
    pub excluded_indexed_files: u64,
    /// Unix seconds of last completed index pass; None =
    /// never indexed.
    pub last_indexed_at: Option<i64>,
    /// Schema version this root's segment was built with.
    pub schema_version: u32,
    /// Queries that hit this root recently (local counter).
    pub recent_query_hits: u64,
    /// Root currently reachable (volume mounted, etc.).
    pub available: bool,
}

impl RootState {
    pub fn new(label: &str, kind: RootKind) -> Self {
        Self {
            label: label.to_string(),
            kind,
            indexed_files: 0,
            changed_files: 0,
            error_files: 0,
            excluded_indexed_files: 0,
            last_indexed_at: None,
            schema_version: 0,
            recent_query_hits: 0,
            available: true,
        }
    }
    fn error_permille(&self) -> u32 {
        if self.indexed_files == 0 {
            return 0;
        }
        ((self.error_files.min(self.indexed_files) as u128 * 1000) / self.indexed_files as u128)
            as u32
    }
    fn churn_permille(&self) -> u32 {
        if self.indexed_files == 0 {
            return if self.changed_files > 0 { 1000 } else { 0 };
        }
        ((self.changed_files as u128 * 1000) / self.indexed_files as u128).min(1000) as u32
    }
}

/// Machine conditions at plan time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceConditions {
    pub now: i64,
    pub on_battery: bool,
    /// User is actively using the machine (not idle).
    pub user_active: bool,
    /// Free disk bytes where the index lives.
    pub disk_free_bytes: u64,
    /// Current index size, bytes.
    pub index_bytes: u64,
}

impl Default for MaintenanceConditions {
    fn default() -> Self {
        Self {
            now: 0,
            on_battery: false,
            user_active: false,
            disk_free_bytes: u64::MAX,
            index_bytes: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MaintenancePolicy {
    /// Age after which a root counts as stale.
    pub stale_after_secs: i64,
    /// Schema version the current build writes.
    pub current_schema_version: u32,
    pub rebuild_error_permille: u32,
    pub rebuild_churn_permille: u32,
    /// Run budget: max files processed in one run.
    pub max_files_per_run: u64,
    /// Run budget: max estimated milliseconds in one run.
    pub max_estimated_ms_per_run: u64,
    /// Estimate input, files/sec for incremental work.
    /// An assumption for budgeting, not a measured claim.
    pub estimated_files_per_sec: u64,
    /// Defer non-urgent work on battery.
    pub defer_on_battery: bool,
    /// Defer full rebuilds while the user is active
    /// (incremental refresh may still run).
    pub defer_rebuild_when_active: bool,
    /// Refuse rebuilds when free disk is below this
    /// multiple of current index size (per-mille; 1500 =
    /// need 1.5x the index size free for the swap).
    pub min_free_disk_permille_of_index: u32,
    /// Privacy exclusion patterns (see `pattern_matches`).
    pub exclusion_patterns: Vec<String>,
}

impl Default for MaintenancePolicy {
    fn default() -> Self {
        Self {
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            current_schema_version: 1,
            rebuild_error_permille: DEFAULT_REBUILD_ERROR_PERMILLE,
            rebuild_churn_permille: DEFAULT_REBUILD_CHURN_PERMILLE,
            max_files_per_run: 50_000,
            max_estimated_ms_per_run: 120_000,
            estimated_files_per_sec: 2_000,
            defer_on_battery: true,
            defer_rebuild_when_active: true,
            min_free_disk_permille_of_index: 1500,
            exclusion_patterns: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------- exclusions

/// Privacy exclusion matching over a root-relative label.
/// Supported forms, deliberately small and auditable:
/// - `name/` or `name` — any path component equal to `name`
///   (case-insensitive), e.g. `.git`, `node_modules`.
/// - `*.ext` — file-name suffix, e.g. `*.key`, `*.pem`.
/// - `prefix/**` — everything under a directory prefix.
/// - otherwise exact label match (case-insensitive).
/// No other glob syntax: a pattern the user cannot predict
/// is a privacy bug waiting to happen.
pub fn pattern_matches(pattern: &str, label: &str) -> bool {
    // Component grammar, not string grammar: redundant
    // separators, `.` components and a trailing slash spell
    // the same path, and a privacy exclusion must not be
    // evaded by respelling it. `..` stays a real component
    // (it changes where the path points). Case folding is
    // full Unicode lowercase plus ß->ss, matching how the
    // filesystems this guards fold names.
    fn fold(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            if matches!(c, 'ß' | 'ẞ') {
                out.push_str("ss");
            } else {
                out.extend(c.to_lowercase());
            }
        }
        out
    }
    fn components(s: &str) -> Vec<String> {
        s.replace('\\', "/")
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .map(fold)
            .collect()
    }
    let pattern = pattern.trim().replace('\\', "/");
    let pattern = pattern.trim_matches('/');
    if pattern.is_empty() || label.is_empty() {
        return false;
    }
    let label_parts = components(label);
    if label_parts.is_empty() {
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        let prefix_parts = components(prefix);
        if prefix_parts.is_empty() {
            return false;
        }
        // The prefix directory itself (at any depth, with or
        // without trailing slash) and everything under it.
        return label_parts
            .windows(prefix_parts.len())
            .any(|w| w == prefix_parts.as_slice());
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        // "*.key" style only; a bare "*" matches everything
        // and is almost certainly a mistake, so refuse it.
        if suffix.is_empty() || !suffix.starts_with('.') {
            return false;
        }
        let suffix = fold(suffix);
        // Last real component: `x.key/` and `x.key/.` are the
        // excluded directory itself. `*.key` also covers the
        // dotfile literally named `.key`.
        let file_name = label_parts.last().unwrap();
        return file_name.ends_with(&suffix);
    }
    let pattern_parts = components(pattern);
    if pattern_parts.is_empty() {
        return false;
    }
    if pattern_parts.len() > 1 {
        // Anchored at the label root, component-wise.
        return label_parts.len() >= pattern_parts.len()
            && label_parts[..pattern_parts.len()] == pattern_parts[..];
    }
    label_parts.iter().any(|c| c == &pattern_parts[0])
}
/// First exclusion pattern covering `label`, if any.
/// Patterns are capped and length-limited before matching.
pub fn exclusion_for<'a>(patterns: &'a [String], label: &str) -> Option<&'a str> {
    patterns
        .iter()
        .take(MAX_PATTERNS)
        .filter(|p| p.chars().count() <= MAX_PATTERN_CHARS)
        .find(|p| pattern_matches(p, label))
        .map(|p| p.as_str())
}

// ---------------------------------------------------------------- plan

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootAction {
    /// Fresh enough; do nothing this run.
    SkipFresh,
    /// Refresh changed entries only.
    Incremental,
    /// Rebuild the root's segment from scratch.
    FullRebuild,
    /// Remove excluded entries from the index (privacy;
    /// runs even on battery / while active).
    PurgeExcluded,
    /// Work is due but conditions say wait.
    Defer,
    /// Root unreachable; keep existing entries, retry later.
    Unavailable,
}

impl RootAction {
    pub fn id(self) -> &'static str {
        match self {
            Self::SkipFresh => "skip-fresh",
            Self::Incremental => "incremental",
            Self::FullRebuild => "full-rebuild",
            Self::PurgeExcluded => "purge-excluded",
            Self::Defer => "defer",
            Self::Unavailable => "unavailable",
        }
    }
    /// Privacy purges outrank everything: excluded entries
    /// must not stay searchable while other work queues.
    fn urgency(self) -> i64 {
        match self {
            Self::PurgeExcluded => 10_000,
            Self::FullRebuild => 1_000,
            Self::Incremental => 500,
            Self::Defer => 0,
            Self::Unavailable => -500,
            Self::SkipFresh => -1_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RootPlan {
    pub label: String,
    pub kind: RootKind,
    pub action: RootAction,
    /// Higher runs earlier. Deterministic; ties break on
    /// label so equal inputs give equal plans.
    pub priority: i64,
    /// Files this action would process (estimate input).
    pub estimated_files: u64,
    /// Estimated milliseconds at the policy rate.
    pub estimated_ms: u64,
    /// Seconds since last index; None = never indexed.
    pub age_secs: Option<i64>,
    pub staleness_permille: u32,
    pub reason: String,
}

impl RootPlan {
    pub fn label_line(&self) -> String {
        format!("{} {}: {}", self.action.id(), self.label, self.reason)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthGrade {
    Healthy,
    Fair,
    Stale,
    Unhealthy,
}

impl HealthGrade {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Fair => "fair",
            Self::Stale => "stale",
            Self::Unhealthy => "unhealthy",
        }
    }
    fn from_score(score: u32) -> Self {
        match score {
            85..=100 => Self::Healthy,
            65..=84 => Self::Fair,
            40..=64 => Self::Stale,
            _ => Self::Unhealthy,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexHealth {
    /// 0..=100 across all roots.
    pub score: u32,
    pub grade: HealthGrade,
    pub total_indexed_files: u64,
    pub total_changed_files: u64,
    pub total_error_files: u64,
    pub total_excluded_indexed_files: u64,
    pub never_indexed_roots: usize,
    pub stale_roots: usize,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MaintenancePlan {
    /// Roots in run order (actionable first by priority).
    pub roots: Vec<RootPlan>,
    pub health: IndexHealth,
    pub warnings: Vec<String>,
    /// Budget actually consumed by planned work.
    pub planned_files: u64,
    pub planned_estimated_ms: u64,
    /// When the next root goes stale (unix secs), if any
    /// root is currently fresh; the host arms one timer.
    pub next_run_at: Option<i64>,
}

impl MaintenancePlan {
    pub fn actionable(&self) -> usize {
        self.roots
            .iter()
            .filter(|r| {
                matches!(
                    r.action,
                    RootAction::Incremental | RootAction::FullRebuild | RootAction::PurgeExcluded
                )
            })
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "index maintenance: health {} ({}/100), {} root(s) actionable, ~{} file(s), ~{}ms estimated",
            self.health.grade.label(),
            self.health.score,
            self.actionable(),
            self.planned_files,
            self.planned_estimated_ms
        )
    }
}

// ---------------------------------------------------------------- planner

fn estimate_ms(files: u64, policy: &MaintenancePolicy) -> u64 {
    let rate = policy.estimated_files_per_sec.max(1);
    files.saturating_mul(1000) / rate
}

fn staleness_permille(age_secs: Option<i64>, policy: &MaintenancePolicy) -> u32 {
    match age_secs {
        None => 1000,
        Some(age) => {
            let horizon = policy.stale_after_secs.max(1) as i128;
            ((age.max(0) as i128 * 1000) / horizon).clamp(0, 1000) as u32
        }
    }
}

pub fn assess_index_health(
    roots: &[RootState],
    policy: &MaintenancePolicy,
    now: i64,
) -> IndexHealth {
    let mut health = IndexHealth {
        score: 100,
        grade: HealthGrade::Healthy,
        total_indexed_files: 0,
        total_changed_files: 0,
        total_error_files: 0,
        total_excluded_indexed_files: 0,
        never_indexed_roots: 0,
        stale_roots: 0,
        notes: Vec::new(),
    };
    let mut penalty: i64 = 0;
    for root in roots.iter().take(MAX_ROOTS) {
        health.total_indexed_files = health
            .total_indexed_files
            .saturating_add(root.indexed_files);
        health.total_changed_files = health
            .total_changed_files
            .saturating_add(root.changed_files);
        health.total_error_files = health.total_error_files.saturating_add(root.error_files);
        health.total_excluded_indexed_files = health
            .total_excluded_indexed_files
            .saturating_add(root.excluded_indexed_files);
        let age = root.last_indexed_at.map(|at| now.saturating_sub(at));
        if root.last_indexed_at.is_none() {
            health.never_indexed_roots += 1;
        }
        if staleness_permille(age, policy) >= 1000 || age.is_some_and(|a| a < -300) {
            health.stale_roots += 1;
        }
        // Per-root penalty, capped so one bad root cannot
        // zero an otherwise healthy index on its own.
        let mut root_penalty = (staleness_permille(age, policy) / 40) as i64; // 0..=25
        if age.is_some_and(|a| a < -300) {
            root_penalty += 25; // far-future timestamp: untrusted
        }
        root_penalty += (root.error_permille() / 20) as i64; // 0..=50
        if root.excluded_indexed_files > 0 {
            root_penalty += 15;
        }
        if root.schema_version != policy.current_schema_version && root.last_indexed_at.is_some() {
            root_penalty += 10;
        }
        penalty += root_penalty.min(40);
    }
    let root_count = roots.len().min(MAX_ROOTS).max(1) as i64;
    // Average penalty, but excluded-but-indexed entries are
    // a privacy fault and always cost extra, un-averaged.
    penalty = penalty / root_count;
    if health.total_excluded_indexed_files > 0 {
        penalty += 15;
        health.notes.push(format!(
            "{} excluded file(s) are still indexed and searchable; purge planned first",
            health.total_excluded_indexed_files
        ));
    }
    if health.never_indexed_roots > 0 {
        health.notes.push(format!(
            "{} root(s) have never been indexed",
            health.never_indexed_roots
        ));
    }
    if health.stale_roots > 0 {
        health.notes.push(format!(
            "{} root(s) are beyond the {}s staleness threshold",
            health.stale_roots,
            policy.stale_after_secs.max(0)
        ));
    }
    if roots.len() > MAX_ROOTS {
        health.notes.push(format!(
            "{} roots supplied; only the first {MAX_ROOTS} are considered",
            roots.len()
        ));
    }
    health.score = (100 - penalty).clamp(0, 100) as u32;
    health.grade = HealthGrade::from_score(health.score);
    health
}

/// Plan one maintenance run. Pure and deterministic.
pub fn plan_index_maintenance(
    roots: &[RootState],
    conditions: &MaintenanceConditions,
    policy: &MaintenancePolicy,
) -> MaintenancePlan {
    let health = assess_index_health(roots, policy, conditions.now);
    let mut warnings: Vec<String> = Vec::new();
    let mut plans: Vec<RootPlan> = Vec::new();
    let mut seen_labels: BTreeSet<String> = BTreeSet::new();
    let mut next_run_at: Option<i64> = None;

    // Disk guard for rebuilds: a rebuild writes a new
    // segment beside the old one before swapping.
    let rebuild_disk_ok = {
        let need = (conditions.index_bytes as u128
            * policy.min_free_disk_permille_of_index as u128)
            / 1000;
        conditions.disk_free_bytes as u128 >= need
    };

    for root in roots.iter().take(MAX_ROOTS) {
        let label: String = root.label.chars().take(MAX_LABEL_CHARS).collect();
        if !seen_labels.insert(label.to_ascii_lowercase()) {
            warnings.push(format!("duplicate root label {label:?} ignored"));
            continue;
        }
        let age = root
            .last_indexed_at
            .map(|at| conditions.now.saturating_sub(at));
        let stale_pm = staleness_permille(age, policy);
        let excluded_root = exclusion_for(&policy.exclusion_patterns, &label);
        let mut plan = RootPlan {
            label: label.clone(),
            kind: root.kind,
            action: RootAction::SkipFresh,
            priority: 0,
            estimated_files: 0,
            estimated_ms: 0,
            age_secs: age,
            staleness_permille: stale_pm,
            reason: String::new(),
        };

        // Decide the wanted action first, then apply
        // condition/budget deferrals to it.
        let (wanted, reason, files) = if root.excluded_indexed_files > 0 || excluded_root.is_some()
        {
            let files = if excluded_root.is_some() {
                root.indexed_files
            } else {
                root.excluded_indexed_files
            };
            (
                RootAction::PurgeExcluded,
                match excluded_root {
                    Some(p) => format!(
                        "root matches exclusion pattern {p:?}; its {} indexed file(s) must be purged",
                        root.indexed_files
                    ),
                    None => format!(
                        "{} indexed file(s) now match exclusion patterns and must be purged",
                        root.excluded_indexed_files
                    ),
                },
                files,
            )
        } else if !root.available {
            (
                RootAction::Unavailable,
                "root is not currently available; existing entries kept".to_string(),
                0,
            )
        } else if root.last_indexed_at.is_none() {
            (
                RootAction::FullRebuild,
                "never indexed; initial build".to_string(),
                root.changed_files.max(root.indexed_files),
            )
        } else if root.schema_version != policy.current_schema_version {
            (
                RootAction::FullRebuild,
                format!(
                    "segment schema v{} != current v{}; rebuild required",
                    root.schema_version, policy.current_schema_version
                ),
                root.indexed_files.max(root.changed_files),
            )
        } else if root.error_permille() >= policy.rebuild_error_permille && root.error_files > 0 {
            (
                RootAction::FullRebuild,
                format!(
                    "error ratio {} permille is at/above the {} permille rebuild threshold",
                    root.error_permille(),
                    policy.rebuild_error_permille
                ),
                root.indexed_files.max(root.changed_files),
            )
        } else if root.churn_permille() >= policy.rebuild_churn_permille && root.changed_files > 0 {
            (
                RootAction::FullRebuild,
                format!(
                    "churn {} permille is at/above the {} permille threshold; rebuilding is cheaper than incremental bookkeeping",
                    root.churn_permille(),
                    policy.rebuild_churn_permille
                ),
                root.indexed_files.max(root.changed_files),
            )
        } else if age.is_some_and(|a| a < -300) {
            // Far-future last-indexed is untrusted (clock
            // skew/hostile stats), never "fresh".
            (
                RootAction::Incremental,
                format!(
                    "last indexed {}s in the future; timestamp untrusted, refreshing",
                    age.unwrap_or(0).saturating_neg()
                ),
                root.changed_files,
            )
        } else if stale_pm >= 1000 || root.changed_files > 0 {
            (
                RootAction::Incremental,
                if root.changed_files > 0 {
                    format!("{} changed file(s) since last index", root.changed_files)
                } else {
                    format!(
                        "last indexed {}s ago, beyond the {}s threshold",
                        age.unwrap_or(0),
                        policy.stale_after_secs.max(0)
                    )
                },
                root.changed_files,
            )
        } else {
            (
                RootAction::SkipFresh,
                format!(
                    "indexed {}s ago; fresh for another {}s",
                    age.unwrap_or(0),
                    (policy.stale_after_secs.max(0) - age.unwrap_or(0)).max(0)
                ),
                0,
            )
        };

        plan.action = wanted;
        plan.reason = reason;
        plan.estimated_files = files;
        plan.estimated_ms = estimate_ms(files, policy);

        // Condition deferrals. Privacy purge is never
        // deferred: excluded entries staying searchable is
        // worse than battery/user-activity cost.
        if matches!(wanted, RootAction::Incremental | RootAction::FullRebuild) {
            if conditions.on_battery && policy.defer_on_battery {
                plan.action = RootAction::Defer;
                plan.reason = format!("{}; deferred while on battery", plan.reason);
            } else if wanted == RootAction::FullRebuild
                && conditions.user_active
                && policy.defer_rebuild_when_active
            {
                plan.action = RootAction::Defer;
                plan.reason = format!(
                    "{}; full rebuild deferred while the user is active",
                    plan.reason
                );
            } else if wanted == RootAction::FullRebuild && !rebuild_disk_ok {
                plan.action = RootAction::Defer;
                plan.reason = format!(
                    "{}; deferred: free disk is below {} permille of index size",
                    plan.reason, policy.min_free_disk_permille_of_index
                );
                warnings.push(format!(
                    "rebuild of {label:?} deferred for low disk; freeing space unblocks it"
                ));
            }
        }
        if plan.action == RootAction::Defer {
            plan.estimated_files = 0;
            plan.estimated_ms = 0;
        }

        // Priority: action urgency, then staleness, query
        // demand (log-ish via capped hits), and kind.
        plan.priority = plan.action.urgency()
            + stale_pm as i64
            + (root.recent_query_hits.min(1000) as i64) / 10
            + root.kind.priority_bonus();

        if plan.action == RootAction::SkipFresh {
            if let Some(at) = root.last_indexed_at {
                let due = at.saturating_add(policy.stale_after_secs.max(0));
                next_run_at = Some(match next_run_at {
                    Some(current) => current.min(due),
                    None => due,
                });
            }
        }
        plans.push(plan);
    }

    // Run order, then budget: walk in priority order and
    // defer whatever no longer fits, with the reason on the
    // root instead of a silent cut.
    plans.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.label.cmp(&b.label))
    });
    let mut planned_files: u64 = 0;
    let mut planned_ms: u64 = 0;
    for plan in &mut plans {
        if !matches!(
            plan.action,
            RootAction::Incremental | RootAction::FullRebuild | RootAction::PurgeExcluded
        ) {
            continue;
        }
        // Purges ignore the budget: privacy first, and a
        // purge is deletion, not indexing work.
        if plan.action == RootAction::PurgeExcluded {
            planned_files = planned_files.saturating_add(plan.estimated_files);
            planned_ms = planned_ms.saturating_add(plan.estimated_ms);
            continue;
        }
        let over_files =
            planned_files.saturating_add(plan.estimated_files) > policy.max_files_per_run.max(1);
        let over_ms =
            planned_ms.saturating_add(plan.estimated_ms) > policy.max_estimated_ms_per_run.max(1);
        if (over_files || over_ms) && planned_files > 0 {
            plan.reason = format!(
                "{}; deferred: run budget ({} file(s) / {}ms) already committed",
                plan.reason, policy.max_files_per_run, policy.max_estimated_ms_per_run
            );
            plan.action = RootAction::Defer;
            plan.estimated_files = 0;
            plan.estimated_ms = 0;
            continue;
        }
        // A single root larger than the whole budget still
        // runs (splitting a root is the executor's job);
        // say so instead of deferring it forever.
        if over_files || over_ms {
            warnings.push(format!(
                "root {:?} alone exceeds the run budget; planned anyway so it cannot starve",
                plan.label
            ));
        }
        planned_files = planned_files.saturating_add(plan.estimated_files);
        planned_ms = planned_ms.saturating_add(plan.estimated_ms);
    }
    // Re-sort after budget deferrals so actionable work
    // stays ahead of deferred work in the reported order.
    plans.sort_by(|a, b| {
        b.action
            .urgency()
            .cmp(&a.action.urgency())
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.label.cmp(&b.label))
    });

    MaintenancePlan {
        roots: plans,
        health,
        warnings,
        planned_files,
        planned_estimated_ms: planned_ms,
        next_run_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn conditions() -> MaintenanceConditions {
        MaintenanceConditions {
            now: NOW,
            ..MaintenanceConditions::default()
        }
    }

    fn root(label: &str, age_secs: i64, indexed: u64, changed: u64) -> RootState {
        let mut r = RootState::new(label, RootKind::Documents);
        r.indexed_files = indexed;
        r.changed_files = changed;
        r.last_indexed_at = Some(NOW - age_secs);
        r.schema_version = 1;
        r
    }

    #[test]
    fn fresh_root_skips_and_sets_next_run() {
        let roots = vec![root("Documents", 600, 1000, 0)];
        let plan = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        assert_eq!(plan.roots[0].action, RootAction::SkipFresh);
        assert_eq!(plan.actionable(), 0);
        assert_eq!(plan.next_run_at, Some(NOW - 600 + DEFAULT_STALE_AFTER_SECS));
        assert_eq!(plan.health.grade, HealthGrade::Healthy);
    }

    #[test]
    fn stale_or_changed_root_gets_incremental() {
        let roots = vec![
            root("stale", DEFAULT_STALE_AFTER_SECS + 10, 1000, 0),
            root("changed", 60, 1000, 25),
        ];
        let plan = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        assert!(plan
            .roots
            .iter()
            .all(|r| r.action == RootAction::Incremental));
        // Stalest first.
        assert_eq!(plan.roots[0].label, "stale");
        assert_eq!(plan.planned_files, 25);
    }

    #[test]
    fn schema_drift_errors_and_churn_force_rebuild() {
        let mut schema = root("schema", 60, 1000, 0);
        schema.schema_version = 0;
        let mut errors = root("errors", 60, 1000, 0);
        errors.error_files = 200; // 200 permille >= 100
        let churn = root("churn", 60, 1000, 700); // 700 >= 600
        let never = RootState::new("never", RootKind::Apps);
        let plan = plan_index_maintenance(
            &[schema, errors, churn, never],
            &conditions(),
            &MaintenancePolicy::default(),
        );
        assert!(plan
            .roots
            .iter()
            .all(|r| r.action == RootAction::FullRebuild));
        assert_eq!(plan.health.never_indexed_roots, 1);
    }

    #[test]
    fn privacy_purge_outranks_and_never_defers() {
        let mut docs = root("Documents", DEFAULT_STALE_AFTER_SECS + 10, 5000, 500);
        docs.excluded_indexed_files = 12;
        let other = root("Apps", DEFAULT_STALE_AFTER_SECS + 10, 100, 10);
        let mut cond = conditions();
        cond.on_battery = true;
        cond.user_active = true;
        let plan = plan_index_maintenance(&[other, docs], &cond, &MaintenancePolicy::default());
        assert_eq!(plan.roots[0].label, "Documents");
        assert_eq!(plan.roots[0].action, RootAction::PurgeExcluded);
        // Non-privacy work defers on battery.
        assert_eq!(plan.roots[1].action, RootAction::Defer);
        assert!(plan.roots[1].reason.contains("battery"));
        assert!(plan.health.score <= 85);
    }

    #[test]
    fn excluded_root_label_plans_full_purge() {
        let policy = MaintenancePolicy {
            exclusion_patterns: vec![".ssh".into(), "*.key".into()],
            ..MaintenancePolicy::default()
        };
        let roots = vec![root("home/.ssh", 60, 40, 0), root("Documents", 60, 100, 0)];
        let plan = plan_index_maintenance(&roots, &conditions(), &policy);
        let ssh = plan.roots.iter().find(|r| r.label == "home/.ssh").unwrap();
        assert_eq!(ssh.action, RootAction::PurgeExcluded);
        assert_eq!(ssh.estimated_files, 40);
    }

    #[test]
    fn exclusion_pattern_forms() {
        assert!(pattern_matches(".git", "repo/.git/config"));
        assert!(pattern_matches(
            "node_modules",
            "a/node_modules/pkg/index.js"
        ));
        assert!(!pattern_matches(".git", "repo/.github/workflows"));
        assert!(pattern_matches("*.pem", "certs/server.pem"));
        assert!(!pattern_matches("*.pem", "certs/pem"));
        assert!(!pattern_matches("*", "anything"));
        assert!(pattern_matches("private/**", "private/notes/todo.txt"));
        assert!(pattern_matches("private/**", "home/private/notes.txt"));
        assert!(!pattern_matches("private/**", "home/privateer/notes.txt"));
        assert!(pattern_matches("Home/Secret", "home/secret/file.txt"));
        assert!(!pattern_matches("", "x"));
        assert!(!pattern_matches(".ssh", ""));
    }

    #[test]
    fn budget_defers_lower_priority_roots_with_reason() {
        let policy = MaintenancePolicy {
            max_files_per_run: 1000,
            ..MaintenancePolicy::default()
        };
        let mut hot = root("hot", DEFAULT_STALE_AFTER_SECS * 2, 5000, 900);
        hot.recent_query_hits = 900;
        let cold = root("cold", DEFAULT_STALE_AFTER_SECS + 1, 5000, 900);
        let plan = plan_index_maintenance(&[cold, hot], &conditions(), &policy);
        assert_eq!(plan.roots[0].label, "hot");
        assert_eq!(plan.roots[0].action, RootAction::Incremental);
        let cold_plan = plan.roots.iter().find(|r| r.label == "cold").unwrap();
        assert_eq!(cold_plan.action, RootAction::Defer);
        assert!(cold_plan.reason.contains("budget"));
        assert_eq!(plan.planned_files, 900);
    }

    #[test]
    fn oversized_single_root_still_plans() {
        let policy = MaintenancePolicy {
            max_files_per_run: 10,
            ..MaintenancePolicy::default()
        };
        let roots = vec![root("big", DEFAULT_STALE_AFTER_SECS + 1, 100_000, 50_000)];
        let plan = plan_index_maintenance(&roots, &conditions(), &policy);
        // Churn 500 permille < 600, so incremental, over
        // budget alone: planned with a warning, not starved.
        assert_eq!(plan.roots[0].action, RootAction::Incremental);
        assert!(plan.warnings.iter().any(|w| w.contains("starve")));
    }

    #[test]
    fn rebuild_defers_when_active_or_low_disk_but_incremental_runs() {
        let mut schema = root("schema", 60, 1000, 0);
        schema.schema_version = 0;
        let changed = root("changed", 60, 1000, 5);
        let mut cond = conditions();
        cond.user_active = true;
        let plan = plan_index_maintenance(
            &[schema.clone(), changed.clone()],
            &cond,
            &MaintenancePolicy::default(),
        );
        let by_label = |l: &str| plan.roots.iter().find(|r| r.label == l).unwrap().action;
        assert_eq!(by_label("schema"), RootAction::Defer);
        assert_eq!(by_label("changed"), RootAction::Incremental);
        // Low disk defers rebuild even when idle.
        cond.user_active = false;
        cond.index_bytes = 1_000_000;
        cond.disk_free_bytes = 100_000;
        let plan = plan_index_maintenance(&[schema], &cond, &MaintenancePolicy::default());
        assert_eq!(plan.roots[0].action, RootAction::Defer);
        assert!(plan.roots[0].reason.contains("disk"));
    }

    #[test]
    fn unavailable_root_keeps_entries_and_duplicates_ignored() {
        let mut gone = root("usb", DEFAULT_STALE_AFTER_SECS * 3, 100, 50);
        gone.available = false;
        gone.kind = RootKind::Removable;
        let dup = root("USB", 60, 100, 0);
        let plan =
            plan_index_maintenance(&[gone, dup], &conditions(), &MaintenancePolicy::default());
        assert_eq!(plan.roots.len(), 1);
        assert_eq!(plan.roots[0].action, RootAction::Unavailable);
        assert!(plan.warnings.iter().any(|w| w.contains("duplicate")));
    }

    #[test]
    fn health_score_drops_with_staleness_and_errors() {
        let mut bad = root("bad", DEFAULT_STALE_AFTER_SECS * 4, 1000, 500);
        bad.error_files = 500;
        bad.excluded_indexed_files = 3;
        let health = assess_index_health(&[bad], &MaintenancePolicy::default(), NOW);
        assert!(health.score < 65, "score {}", health.score);
        assert_eq!(health.stale_roots, 1);
        assert!(health.notes.iter().any(|n| n.contains("excluded")));
        let good = root("good", 60, 1000, 0);
        let health = assess_index_health(&[good], &MaintenancePolicy::default(), NOW);
        assert_eq!(health.score, 100);
        assert_eq!(health.grade, HealthGrade::Healthy);
    }

    #[test]
    fn deterministic_and_capped() {
        let roots: Vec<RootState> = (0..1000)
            .map(|i| root(&format!("root{i}"), DEFAULT_STALE_AFTER_SECS + i, 100, 1))
            .collect();
        let a = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        let b = plan_index_maintenance(&roots, &conditions(), &MaintenancePolicy::default());
        assert_eq!(a, b);
        assert_eq!(a.roots.len(), MAX_ROOTS);
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_pattern_backslash_dotfile_future_and_overflow() {
        // Windows-spelled patterns match like POSIX ones.
        assert!(pattern_matches("home\\secret", "home/secret/file.txt"));
        assert!(pattern_matches("private\\**", "private/notes.txt"));
        // `*.key` covers the dotfile literally named `.key`.
        assert!(pattern_matches("*.key", "certs/.key"));
        assert!(!pattern_matches("*.key", "certs/key"));
        // A last-indexed time far in the future is untrusted,
        // never "fresh".
        let mut future = RootState::new("future", RootKind::Documents);
        future.indexed_files = 10;
        future.last_indexed_at = Some(NOW + 86_400);
        future.schema_version = 1;
        let cond = MaintenanceConditions {
            now: NOW,
            ..MaintenanceConditions::default()
        };
        let plan = plan_index_maintenance(&[future], &cond, &MaintenancePolicy::default());
        assert_ne!(plan.roots[0].action, RootAction::SkipFresh);
        // Hostile counts saturate instead of overflowing.
        let mut a = RootState::new("a", RootKind::Documents);
        a.indexed_files = u64::MAX;
        a.changed_files = u64::MAX;
        a.error_files = u64::MAX;
        a.excluded_indexed_files = u64::MAX;
        let mut b = a.clone();
        b.label = "b".into();
        let health =
            assess_index_health(&[a.clone(), b.clone()], &MaintenancePolicy::default(), NOW);
        assert_eq!(health.total_indexed_files, u64::MAX);
        let plan = plan_index_maintenance(&[a, b], &cond, &MaintenancePolicy::default());
        assert_eq!(plan.planned_files, u64::MAX);
    }
    const NOW: i64 = 1_700_000_000;
}

#[cfg(test)]
mod chief0025_lane5_tests {
    use super::*;
    #[test]
    fn chief0025_pattern_component_grammar_privacy() {
        // Privacy exclusions must not be evaded by spelling the
        // same path with redundant separators / dot components,
        // a trailing slash on the excluded directory itself, or
        // non-ASCII case folding.
        assert!(pattern_matches("*.key", "certs/x.key/"));
        assert!(pattern_matches("*.key", "certs/x.key/."));
        assert!(pattern_matches("private/**", "a/private"));
        assert!(pattern_matches("private/**", "a/private/"));
        assert!(pattern_matches("home/secret", "home//secret/id"));
        assert!(pattern_matches("home/secret", "home/./secret/id"));
        assert!(pattern_matches("home/secret", "./home/secret/id"));
        assert!(pattern_matches("straße/**", "STRASSE/id"));
        assert!(pattern_matches("strasse", "Straße/id"));
        assert!(pattern_matches("geheim", "GEHEIM/id"));
        // Anchoring / suffix exactness pins stay.
        assert!(!pattern_matches("home/secret", "x/home/secret"));
        assert!(!pattern_matches("*.key", "certs/x.key.bak"));
        assert!(!pattern_matches("private/**", "privatex/id"));
        assert!(!pattern_matches("private/**", "a/privatex"));
        assert!(!pattern_matches("home/secret", "home/../secret/id"));
    }
}
