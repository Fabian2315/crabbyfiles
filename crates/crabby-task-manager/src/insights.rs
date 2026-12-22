//! Insights & health (Leap-2): pure, snapshot-only analysis over
//! the rows the sampler already produced — threshold findings,
//! process-state census, per-name/per-user rollups, zombie /
//! orphan / stopped detection, and cycle-safe subtree rollups.
//!
//! Honesty rules, same as the rest of the crate:
//! - A finding is only raised from a measured value in the
//!   snapshot. An unavailable sampler, zero cores, or a missing
//!   memory total produces an explicit "cannot assess" finding
//!   instead of a clean bill of health.
//! - CPU % is per-core (100% = one busy core); thresholds say so.
//! - Nothing here signals, renices, or writes anything. Findings
//!   name the process so a human (or a confirmed agent verb)
//!   can act; the analysis itself never does.

use std::collections::{HashMap, HashSet};

use crate::proctree;
use crate::{human_kb, ProcRow, SystemSnapshot};

/// User-tunable alert thresholds. Defaults are deliberately
/// conservative (a busy compile should not read as an incident);
/// the GUI cycles them and persists the choice, the agent facade
/// accepts overrides per call.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AlertThresholds {
    /// Total CPU busy % (0..=100 across all cores) at/above
    /// which a warning is raised.
    pub cpu_pct: f32,
    /// Memory used % at/above which a warning is raised.
    pub mem_pct: f32,
    /// Swap used % at/above which a warning is raised (only
    /// when swap exists).
    pub swap_pct: f32,
    /// 1-minute load per core at/above which a warning is
    /// raised (1.0 = every core has a runnable task queued).
    pub load_per_core: f32,
    /// Single-process CPU % (per-core scale) at/above which
    /// the process is named in a finding.
    pub proc_cpu_pct: f32,
    /// Single-process RSS as % of total RAM at/above which
    /// the process is named in a finding.
    pub proc_mem_pct: f32,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            cpu_pct: 90.0,
            mem_pct: 90.0,
            swap_pct: 50.0,
            load_per_core: 2.0,
            proc_cpu_pct: 150.0,
            proc_mem_pct: 25.0,
        }
    }
}

impl AlertThresholds {
    /// Clamp every field into its sane range; non-finite input
    /// falls back to the default for that field, never to a
    /// threshold that fires (or never fires) by accident.
    pub fn sanitized(self) -> Self {
        let d = Self::default();
        let pct = |v: f32, fallback: f32| {
            if v.is_finite() {
                v.clamp(1.0, 100.0)
            } else {
                fallback
            }
        };
        Self {
            cpu_pct: pct(self.cpu_pct, d.cpu_pct),
            mem_pct: pct(self.mem_pct, d.mem_pct),
            swap_pct: pct(self.swap_pct, d.swap_pct),
            load_per_core: if self.load_per_core.is_finite() {
                self.load_per_core.clamp(0.1, 64.0)
            } else {
                d.load_per_core
            },
            proc_cpu_pct: if self.proc_cpu_pct.is_finite() {
                self.proc_cpu_pct.clamp(1.0, 6400.0)
            } else {
                d.proc_cpu_pct
            },
            proc_mem_pct: pct(self.proc_mem_pct, d.proc_mem_pct),
        }
    }

    /// One step stricter/looser for the GUI cycle button.
    /// `raise` = alert sooner (lower thresholds).
    pub fn stepped(self, raise: bool) -> Self {
        let f = if raise { 0.9 } else { 1.0 / 0.9 };
        Self {
            cpu_pct: self.cpu_pct * f,
            mem_pct: self.mem_pct * f,
            swap_pct: self.swap_pct * f,
            load_per_core: self.load_per_core * f,
            proc_cpu_pct: self.proc_cpu_pct * f,
            proc_mem_pct: self.proc_mem_pct * f,
        }
        .sanitized()
    }

    pub fn summary_label(&self) -> String {
        format!(
            "alerts at CPU {:.0}% · mem {:.0}% · swap {:.0}% · load/core {:.1} · proc CPU {:.0}% · proc mem {:.0}%",
            self.cpu_pct,
            self.mem_pct,
            self.swap_pct,
            self.load_per_core,
            self.proc_cpu_pct,
            self.proc_mem_pct
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub severity: Severity,
    /// Stable machine code (`cpu_high`, `zombie`, ...).
    pub code: &'static str,
    pub message: String,
    /// Process the finding names, when it names one.
    pub pid: Option<u32>,
    pub name: Option<String>,
}

/// Process-state census for one snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateCounts {
    pub running: usize,
    pub sleeping: usize,
    pub disk_sleep: usize,
    pub zombie: usize,
    pub stopped: usize,
    pub idle: usize,
    pub other: usize,
}

impl StateCounts {
    pub fn total(&self) -> usize {
        self.running
            + self.sleeping
            + self.disk_sleep
            + self.zombie
            + self.stopped
            + self.idle
            + self.other
    }
    pub fn summary_label(&self) -> String {
        format!(
            "{} running · {} sleeping · {} disk-sleep · {} zombie · {} stopped",
            self.running, self.sleeping, self.disk_sleep, self.zombie, self.stopped
        )
    }
}

pub fn state_counts(rows: &[ProcRow]) -> StateCounts {
    // Canonical model: one pid counted once, pid 0 never.
    let mut c = StateCounts::default();
    for r in proctree::canonical_rows(rows) {
        match r.proc.state {
            'R' => c.running += 1,
            'S' => c.sleeping += 1,
            'D' => c.disk_sleep += 1,
            'Z' => c.zombie += 1,
            'T' | 't' => c.stopped += 1,
            'I' => c.idle += 1,
            _ => c.other += 1,
        }
    }
    c
}

/// One rollup group (by process name or by user).
#[derive(Clone, Debug, PartialEq)]
pub struct Rollup {
    pub key: String,
    pub count: usize,
    pub cpu_pct: f32,
    pub rss_kb: u64,
    pub threads: u64,
    pub swap_kb: u64,
}

fn rollup_by(rows: &[ProcRow], key: impl Fn(&ProcRow) -> &str) -> Vec<Rollup> {
    // Canonical model: a duplicated pid must not double-count
    // CPU/RSS in the accounting (first row wins, as in tree).
    let mut map: HashMap<String, Rollup> = HashMap::new();
    for r in proctree::canonical_rows(rows) {
        let bounded_key = crate::bounded::truncate_chars(key(r), crate::bounded::MAX_NAME_CHARS);
        let e = map.entry(bounded_key.clone()).or_insert_with(|| Rollup {
            key: bounded_key,
            count: 0,
            cpu_pct: 0.0,
            rss_kb: 0,
            threads: 0,
            swap_kb: 0,
        });
        e.count += 1;
        if r.cpu_pct.is_finite() {
            e.cpu_pct = (e.cpu_pct + r.cpu_pct.clamp(0.0, 100_000.0)).min(1_000_000.0);
        }
        e.rss_kb = e.rss_kb.saturating_add(r.proc.rss_kb);
        e.threads = e.threads.saturating_add(r.proc.threads as u64);
        e.swap_kb = e.swap_kb.saturating_add(r.proc.swap_kb);
    }
    let mut out: Vec<Rollup> = map.into_values().collect();
    // CPU first, then RSS, then key: deterministic, no jitter
    // between refreshes when two groups tie.
    out.sort_by(|a, b| {
        b.cpu_pct
            .total_cmp(&a.cpu_pct)
            .then_with(|| b.rss_kb.cmp(&a.rss_kb))
            .then_with(|| a.key.cmp(&b.key))
    });
    out
}

pub fn rollup_by_name(rows: &[ProcRow]) -> Vec<Rollup> {
    rollup_by(rows, |r| &r.proc.name)
}

pub fn rollup_by_user(rows: &[ProcRow]) -> Vec<Rollup> {
    rollup_by(rows, |r| &r.proc.user)
}

/// Cycle-safe subtree rollup for one pid: the process plus all
/// descendants present in the snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct SubtreeSummary {
    pub pid: u32,
    pub name: String,
    /// Descendants only (root excluded).
    pub descendant_count: usize,
    pub cpu_pct: f32,
    pub rss_kb: u64,
    pub threads: u64,
    pub swap_kb: u64,
    /// I/O totals; `None` when any member's counters are
    /// unreadable — a partial sum presented as a total would
    /// understate, so the whole figure is unavailable then.
    pub io_read_bytes: Option<u64>,
    pub io_write_bytes: Option<u64>,
    /// Descendant pids, bounded by the caller's cap in
    /// [`subtree_summary`]; `descendant_count` is always exact.
    pub descendant_pids: Vec<u32>,
    pub truncated: bool,
}

pub fn subtree_summary(rows: &[ProcRow], pid: u32, pid_cap: usize) -> Option<SubtreeSummary> {
    // Canonical model: root identity and aggregates come from
    // the same (first) row per pid, and descent follows only
    // plausible parent links (no reused-pid adoption).
    let canonical = proctree::canonical_rows(rows);
    let root = canonical.iter().copied().find(|r| r.proc.pid == pid)?;
    let by_pid = proctree::index_by_pid(&canonical);
    let children: HashMap<u32, Vec<u32>> = proctree::children_map(&canonical)
        .into_iter()
        .map(|(parent, kids)| (parent, kids.iter().map(|k| k.proc.pid).collect()))
        .collect();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut stack = vec![pid];
    seen.insert(pid);
    let mut members: Vec<&ProcRow> = Vec::new();
    while let Some(cur) = stack.pop() {
        if let Some(row) = by_pid.get(&cur) {
            members.push(row);
        }
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if seen.insert(*kid) {
                    stack.push(*kid);
                }
            }
        }
    }
    let mut io_read: Option<u64> = Some(0);
    let mut io_write: Option<u64> = Some(0);
    for m in &members {
        io_read = match (io_read, m.proc.io_read_bytes) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            _ => None,
        };
        io_write = match (io_write, m.proc.io_write_bytes) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            _ => None,
        };
    }
    let descendant_count = members.len().saturating_sub(1);
    let mut descendant_pids: Vec<u32> = members
        .iter()
        .map(|m| m.proc.pid)
        .filter(|p| *p != pid)
        .collect();
    descendant_pids.sort_unstable();
    let truncated = descendant_pids.len() > pid_cap;
    descendant_pids.truncate(pid_cap);
    Some(SubtreeSummary {
        pid,
        name: crate::bounded::truncate_chars(&root.proc.name, crate::bounded::MAX_NAME_CHARS),
        descendant_count,
        // Saturating throughout: hostile counters near
        // u64::MAX must saturate, never overflow-panic (debug)
        // or wrap to a small believable total (release).
        cpu_pct: members.iter().fold(0.0f32, |acc, m| {
            if m.cpu_pct.is_finite() {
                (acc + m.cpu_pct.clamp(0.0, 100_000.0)).min(1_000_000.0)
            } else {
                acc
            }
        }),
        rss_kb: members
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.proc.rss_kb)),
        threads: members
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.proc.threads as u64)),
        swap_kb: members
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.proc.swap_kb)),
        io_read_bytes: io_read,
        io_write_bytes: io_write,
        descendant_pids,
        truncated,
    })
}

/// Ancestor chain of `pid`, nearest parent first, cycle-safe
/// and bounded. Empty when the pid or its parent is absent.
pub fn ancestor_chain(rows: &[ProcRow], pid: u32, cap: usize) -> Vec<(u32, String)> {
    let canonical = proctree::canonical_rows(rows);
    let by_pid = proctree::index_by_pid(&canonical);
    let mut out = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    seen.insert(pid);
    let mut cur = match by_pid.get(&pid) {
        Some(row) => *row,
        None => return out,
    };
    while out.len() < cap {
        // Effective parent only: a reused parent pid ends the
        // chain rather than naming an unrelated process.
        let Some(parent) = proctree::effective_parent(cur, &by_pid) else {
            break;
        };
        if !seen.insert(parent.proc.pid) {
            break;
        }
        out.push((
            parent.proc.pid,
            crate::bounded::truncate_chars(&parent.proc.name, crate::bounded::MAX_NAME_CHARS),
        ));
        cur = parent;
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct HealthReport {
    /// Worst finding severity; `Info` with no findings = healthy
    /// as far as this snapshot can tell.
    pub level: Severity,
    pub findings: Vec<Finding>,
    pub states: StateCounts,
    pub thresholds: AlertThresholds,
    /// False when the sampler could not produce a snapshot:
    /// findings then say "cannot assess", never "healthy".
    pub assessable: bool,
}

impl HealthReport {
    pub fn summary_label(&self) -> String {
        if !self.assessable {
            return "health cannot be assessed (sampler unavailable)".into();
        }
        match self.findings.len() {
            0 => "no findings at current thresholds".into(),
            1 => format!("1 finding ({})", self.level.label()),
            n => format!("{n} findings (worst: {})", self.level.label()),
        }
    }
}

/// Cap on per-process findings of one kind, so a fork bomb of
/// zombies cannot flood the report; the overflow is itself
/// reported as a count finding.
pub const MAX_FINDINGS_PER_KIND: usize = 8;

fn push_capped(findings: &mut Vec<Finding>, mut group: Vec<Finding>, code: &'static str) {
    if group.len() > MAX_FINDINGS_PER_KIND {
        let extra = group.len() - MAX_FINDINGS_PER_KIND;
        let severity = group[0].severity;
        group.truncate(MAX_FINDINGS_PER_KIND);
        group.push(Finding {
            severity,
            code,
            message: format!("…and {extra} more of the same kind (list capped)"),
            pid: None,
            name: None,
        });
    }
    findings.extend(group);
}

/// Evaluate one snapshot against thresholds. `cpu_pct` is the
/// tracker's total busy % (the snapshot alone has no delta).
pub fn evaluate_health(
    rows: &[ProcRow],
    snap: &SystemSnapshot,
    cpu_pct: f32,
    thresholds: AlertThresholds,
) -> HealthReport {
    let thresholds = thresholds.sanitized();
    let states = state_counts(rows);
    let assessable = snap.sampler_error.is_none() && !rows.is_empty();
    let mut findings: Vec<Finding> = Vec::new();
    if !assessable {
        findings.push(Finding {
            severity: Severity::Warning,
            code: "sampler_unavailable",
            message: match &snap.sampler_error {
                Some(e) => format!(
                    "cannot assess health: sampler failed ({})",
                    crate::bounded::truncate_chars(e, 512)
                ),
                None => "cannot assess health: snapshot has no processes".into(),
            },
            pid: None,
            name: None,
        });
        return HealthReport {
            level: Severity::Warning,
            findings,
            states,
            thresholds,
            assessable,
        };
    }
    macro_rules! add {
        ($severity:expr, $code:expr, $message:expr, $pid:expr, $name:expr $(,)?) => {
            findings.push(Finding {
                severity: $severity,
                code: $code,
                message: $message,
                pid: $pid,
                name: $name,
            })
        };
    }
    if cpu_pct.is_finite() && cpu_pct >= thresholds.cpu_pct {
        add!(
            if cpu_pct >= 98.0 {
                Severity::Critical
            } else {
                Severity::Warning
            },
            "cpu_high",
            format!(
                "total CPU {cpu_pct:.0}% at/above {:.0}% threshold",
                thresholds.cpu_pct
            ),
            None,
            None,
        );
    }
    let mem_pct = snap.mem.used_pct();
    if snap.mem.total_kb > 0 && mem_pct >= thresholds.mem_pct {
        add!(
            if mem_pct >= 97.0 {
                Severity::Critical
            } else {
                Severity::Warning
            },
            "memory_high",
            format!(
                "memory {mem_pct:.0}% used ({} of {}) at/above {:.0}% threshold",
                human_kb(snap.mem.used_kb()),
                human_kb(snap.mem.total_kb),
                thresholds.mem_pct
            ),
            None,
            None,
        );
    }
    if snap.mem.swap_total_kb > 0 {
        let swap_pct = snap.mem.swap_used_pct();
        if swap_pct >= thresholds.swap_pct {
            add!(
                Severity::Warning,
                "swap_high",
                format!(
                    "swap {swap_pct:.0}% used ({} of {}) at/above {:.0}% threshold",
                    human_kb(snap.mem.swap_used_kb()),
                    human_kb(snap.mem.swap_total_kb),
                    thresholds.swap_pct
                ),
                None,
                None,
            );
        }
    }
    let cores = snap.cores.len();
    if cores > 0 && snap.load.0.is_finite() {
        let per_core = snap.load.0 / cores as f32;
        if per_core >= thresholds.load_per_core {
            add!(
                Severity::Warning,
                "load_high",
                format!(
                    "load {:.2} over {cores} cores ({per_core:.1}/core) at/above {:.1}/core threshold",
                    snap.load.0, thresholds.load_per_core
                ),
                None,
                None,
            );
        }
    }
    // Pressure stall (Linux PSI) when the sampler reported it.
    for (label, value) in [
        ("CPU", snap.pressure.cpu_some_avg10),
        ("memory", snap.pressure.memory_some_avg10),
        ("I/O", snap.pressure.io_some_avg10),
    ] {
        if let Some(v) = value {
            if v.is_finite() && v >= 25.0 {
                add!(
                    if v >= 50.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    "pressure_stall",
                    format!("{label} pressure stall {v:.1}% (10s avg)"),
                    None,
                    None,
                );
            }
        }
    }
    // Per-process findings run over canonical rows: a
    // duplicated pid is one process, reported once.
    let canonical = proctree::canonical_rows(rows);
    // Per-process hot spots, hottest first.
    let mut hot: Vec<&ProcRow> = canonical
        .iter()
        .copied()
        .filter(|r| r.cpu_pct.is_finite() && r.cpu_pct >= thresholds.proc_cpu_pct)
        .collect();
    hot.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
    push_capped(
        &mut findings,
        hot.iter()
            .map(|r| Finding {
                severity: Severity::Warning,
                code: "process_cpu_high",
                message: format!(
                    "{} (pid {}) at {:.0}% CPU (per-core scale)",
                    crate::bounded::truncate_chars(&r.proc.name, crate::bounded::MAX_NAME_CHARS),
                    r.proc.pid,
                    r.cpu_pct.min(1_000_000.0)
                ),
                pid: Some(r.proc.pid),
                name: Some(crate::bounded::truncate_chars(
                    &r.proc.name,
                    crate::bounded::MAX_NAME_CHARS,
                )),
            })
            .collect(),
        "process_cpu_high",
    );
    if snap.mem.total_kb > 0 {
        let mut big: Vec<&ProcRow> = canonical
            .iter()
            .copied()
            .filter(|r| {
                r.proc.rss_kb as f64 / snap.mem.total_kb as f64 * 100.0
                    >= thresholds.proc_mem_pct as f64
            })
            .collect();
        big.sort_by_key(|r| std::cmp::Reverse(r.proc.rss_kb));
        push_capped(
            &mut findings,
            big.iter()
                .map(|r| Finding {
                    severity: Severity::Warning,
                    code: "process_memory_high",
                    message: format!(
                        "{} (pid {}) holds {} RSS ({:.0}% of RAM)",
                        r.proc.name,
                        r.proc.pid,
                        human_kb(r.proc.rss_kb),
                        r.proc.rss_kb as f64 / snap.mem.total_kb as f64 * 100.0
                    ),
                    pid: Some(r.proc.pid),
                    name: Some(crate::bounded::truncate_chars(
                        &r.proc.name,
                        crate::bounded::MAX_NAME_CHARS,
                    )),
                })
                .collect(),
            "process_memory_high",
        );
    }
    // Zombies: dead, parent has not reaped. Name the parent so
    // the human knows who to fix; never suggest killing the
    // zombie itself (it is already dead).
    let by_pid = proctree::index_by_pid(&canonical);
    push_capped(
        &mut findings,
        canonical
            .iter()
            .copied()
            .filter(|r| r.proc.state == 'Z')
            .map(|r| {
                // Name the parent only when the link is
                // plausible; a reused ppid is not the parent
                // that failed to reap.
                let parent = proctree::effective_parent(r, &by_pid)
                    .map(|p| {
                        format!(
                            "{} (pid {})",
                            crate::bounded::truncate_chars(
                                &p.proc.name,
                                crate::bounded::MAX_NAME_CHARS
                            ),
                            p.proc.pid
                        )
                    })
                    .unwrap_or_else(|| format!("pid {} (not in snapshot)", r.proc.ppid));
                Finding {
                    severity: Severity::Warning,
                    code: "zombie",
                    message: format!(
                        "{} (pid {}) is a zombie; parent {parent} has not reaped it",
                        crate::bounded::truncate_chars(
                            &r.proc.name,
                            crate::bounded::MAX_NAME_CHARS
                        ),
                        r.proc.pid
                    ),
                    pid: Some(r.proc.pid),
                    name: Some(crate::bounded::truncate_chars(
                        &r.proc.name,
                        crate::bounded::MAX_NAME_CHARS,
                    )),
                }
            })
            .collect(),
        "zombie",
    );
    // Disk sleep pile-up can mean a stuck device; a few D-state
    // processes are normal, a crowd is not.
    if states.disk_sleep >= 4 {
        add!(
            Severity::Warning,
            "disk_sleep_pileup",
            format!(
                "{} processes in uninterruptible disk sleep",
                states.disk_sleep
            ),
            None,
            None,
        );
    }
    // Orphans reparented to init are normal on Linux; only
    // report a process whose parent is missing from the
    // snapshot entirely (sampler race or another pid namespace)
    // as info, and only in aggregate.
    let orphans = canonical
        .iter()
        .filter(|r| {
            r.proc.pid > 1 && r.proc.ppid > 1 && proctree::effective_parent(r, &by_pid).is_none()
        })
        .count();
    if orphans > 0 {
        add!(
            Severity::Info,
            "parent_not_in_snapshot",
            format!(
                "{orphans} process(es) with no parent in this snapshot (race, pid reuse, or pid namespace)"
            ),
            None,
            None,
        );
    }
    let level = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);
    HealthReport {
        level,
        findings,
        states,
        thresholds,
        assessable,
    }
}

/// Findings as CSV (severity,code,pid,name,message) with the
/// same formula-injection guard as the process export: a
/// process named `=...` must not become a spreadsheet formula.
pub fn export_findings_csv(report: &HealthReport) -> String {
    fn field(s: &str) -> String {
        let s = if s.trim_start().starts_with(['=', '+', '-', '@', '\t', '\r']) {
            format!("'{s}")
        } else {
            s.to_string()
        };
        if s.contains([',', '"', '\n', '\r'])
            || s.starts_with(char::is_whitespace)
            || s.ends_with(char::is_whitespace)
        {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s
        }
    }
    let mut out = String::from("severity,code,pid,name,message\n");
    for f in &report.findings {
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            f.severity.label(),
            f.code,
            f.pid.map(|p| p.to_string()).unwrap_or_default(),
            field(&crate::bounded::truncate_chars(
                f.name.as_deref().unwrap_or(""),
                crate::bounded::MAX_NAME_CHARS,
            )),
            field(&crate::bounded::truncate_chars(&f.message, 512)),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemInfo, ProcInfo};

    fn row(pid: u32, ppid: u32, name: &str, state: char, cpu: f32, rss_kb: u64) -> ProcRow {
        ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                user: "tejaswi".into(),
                state,
                rss_kb,
                threads: 2,
                ..Default::default()
            },
            cpu_pct: cpu,
        }
    }

    fn snap(rows: &[ProcRow]) -> SystemSnapshot {
        SystemSnapshot {
            cores: vec![Default::default(); 4],
            mem: MemInfo {
                total_kb: 16_000_000,
                avail_kb: 8_000_000,
                swap_total_kb: 4_000_000,
                swap_free_kb: 4_000_000,
                ..Default::default()
            },
            load: (1.0, 1.0, 1.0),
            procs: rows.iter().map(|r| r.proc.clone()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn healthy_snapshot_has_no_findings() {
        let rows = vec![
            row(1, 0, "init", 'S', 0.0, 1000),
            row(10, 1, "shell", 'S', 2.0, 5000),
        ];
        let report = evaluate_health(&rows, &snap(&rows), 12.0, AlertThresholds::default());
        assert!(report.assessable);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(report.level, Severity::Info);
    }

    #[test]
    fn unavailable_sampler_is_never_healthy() {
        let mut s = snap(&[]);
        s.sampler_error = Some("boom".into());
        let report = evaluate_health(&[], &s, 0.0, AlertThresholds::default());
        assert!(!report.assessable);
        assert_eq!(report.findings[0].code, "sampler_unavailable");
    }

    #[test]
    fn thresholds_fire_and_name_processes() {
        let rows = vec![
            row(1, 0, "init", 'S', 0.0, 1000),
            row(42, 1, "compiler", 'R', 320.0, 8_000_000),
            row(43, 42, "dead-child", 'Z', 0.0, 0),
        ];
        let mut s = snap(&rows);
        s.load = (12.0, 9.0, 9.0);
        s.mem.avail_kb = 800_000; // 95% used
        s.mem.swap_free_kb = 400_000; // 90% swap used
        let report = evaluate_health(&rows, &s, 96.0, AlertThresholds::default());
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code).collect();
        for want in [
            "cpu_high",
            "memory_high",
            "swap_high",
            "load_high",
            "process_cpu_high",
            "process_memory_high",
            "zombie",
        ] {
            assert!(codes.contains(&want), "missing {want}: {codes:?}");
        }
        let zombie = report.findings.iter().find(|f| f.code == "zombie").unwrap();
        assert!(
            zombie.message.contains("compiler (pid 42)"),
            "{}",
            zombie.message
        );
        assert_eq!(report.states.zombie, 1);
    }

    #[test]
    fn finding_lists_are_capped_with_overflow_count() {
        let mut rows = vec![row(1, 0, "init", 'S', 0.0, 1000)];
        for i in 0..20 {
            rows.push(row(100 + i, 1, "z", 'Z', 0.0, 0));
        }
        let report = evaluate_health(&rows, &snap(&rows), 1.0, AlertThresholds::default());
        let zombies: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.code == "zombie")
            .collect();
        assert_eq!(zombies.len(), MAX_FINDINGS_PER_KIND + 1);
        assert!(zombies.last().unwrap().message.contains("12 more"));
    }

    #[test]
    fn subtree_rollup_is_cycle_safe_and_io_honest() {
        let mut a = row(10, 11, "a", 'S', 10.0, 100);
        a.proc.io_read_bytes = Some(5);
        a.proc.io_write_bytes = Some(6);
        let mut b = row(11, 10, "b", 'S', 20.0, 200); // ppid cycle a<->b
        b.proc.io_read_bytes = None; // unreadable member
        b.proc.io_write_bytes = Some(1);
        let rows = vec![a, b, row(12, 11, "c", 'S', 1.0, 50)];
        let sub = subtree_summary(&rows, 10, 1).unwrap();
        assert_eq!(sub.descendant_count, 2);
        assert_eq!(sub.rss_kb, 350);
        assert_eq!(
            sub.io_read_bytes, None,
            "partial IO sum must not pose as total"
        );
        assert!(sub.truncated);
        assert_eq!(sub.descendant_pids.len(), 1);
        assert!(subtree_summary(&rows, 999, 10).is_none());
        // Ancestor chain terminates on the cycle.
        assert_eq!(ancestor_chain(&rows, 12, 10).len(), 2);
    }

    #[test]
    fn rollups_group_and_order_deterministically() {
        let rows = vec![
            row(1, 0, "init", 'S', 0.0, 100),
            row(2, 1, "browser", 'S', 30.0, 900),
            row(3, 1, "browser", 'S', 25.0, 800),
            row(4, 1, "editor", 'S', 55.0, 100),
        ];
        let by_name = rollup_by_name(&rows);
        assert_eq!(by_name[0].key, "browser"); // 55% tie -> RSS wins
        assert_eq!(by_name[0].count, 2);
        assert_eq!(by_name[0].rss_kb, 1700);
        let by_user = rollup_by_user(&rows);
        assert_eq!(by_user.len(), 1);
        assert_eq!(by_user[0].count, 4);
    }

    #[test]
    fn thresholds_sanitize_and_step() {
        let bad = AlertThresholds {
            cpu_pct: f32::NAN,
            mem_pct: 500.0,
            load_per_core: -1.0,
            ..Default::default()
        }
        .sanitized();
        assert_eq!(bad.cpu_pct, 90.0);
        assert_eq!(bad.mem_pct, 100.0);
        assert_eq!(bad.load_per_core, 0.1);
        let stricter = AlertThresholds::default().stepped(true);
        assert!(stricter.cpu_pct < 90.0);
        let looser = stricter.stepped(false);
        assert!((looser.cpu_pct - 90.0).abs() < 0.01);
    }

    #[test]
    fn leap5_subtree_and_rollup_saturate_hostile_counters() {
        let mut a = row(10, 1, "a", 'S', f32::INFINITY, u64::MAX);
        a.proc.threads = u32::MAX;
        a.proc.swap_kb = u64::MAX;
        let mut b = row(11, 10, "a", 'S', 1e30, u64::MAX);
        b.proc.threads = u32::MAX;
        b.proc.swap_kb = u64::MAX;
        let rows = vec![a, b];
        let sub = subtree_summary(&rows, 10, 10).unwrap();
        assert_eq!(sub.rss_kb, u64::MAX);
        assert_eq!(sub.swap_kb, u64::MAX);
        assert!(sub.cpu_pct.is_finite());
        let roll = rollup_by_name(&rows);
        assert_eq!(roll[0].rss_kb, u64::MAX);
        assert!(roll[0].cpu_pct.is_finite());
    }

    #[test]
    fn findings_csv_guards_formula_names() {
        let rows = vec![
            row(1, 0, "init", 'S', 0.0, 1),
            row(2, 1, "=evil", 'Z', 0.0, 0),
        ];
        let report = evaluate_health(&rows, &snap(&rows), 1.0, AlertThresholds::default());
        let csv = export_findings_csv(&report);
        assert!(csv.starts_with("severity,code,pid,name,message\n"));
        assert!(csv.contains("'=evil"), "{csv}");
    }
}
