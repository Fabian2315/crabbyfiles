//! Semantic agent API: a UI-free facade over system/process
//! sampling for agents and automation, following the suite
//! pattern (crabby-clock / crabby-clipboard / crabby-notes):
//! explicit permissions, confirmation for state-changing
//! control actions, and an audit entry for every control
//! attempt and every sensitive read, allowed or refused.
//!
//! Killing a process is, with terminal execution, the
//! highest-risk verb in the suite, so it is shaped narrowly:
//!
//! - Default grant is read-only: system summary and process
//!   metadata (name, pid, user, state, CPU, memory). Command
//!   lines are withheld — argv routinely contains paths,
//!   tokens and document names — behind the separate
//!   default-off `can_read_cmdline` grant, and every cmdline
//!   read (including a search that matches on cmdlines) is
//!   audited. Without that grant, search matches name/user/pid
//!   only, so it cannot be used as an oracle for argv contents.
//! - `kill_process` needs the separate default-off `can_kill`
//!   grant **and** explicit confirmation on every call, even
//!   when the host disabled confirmation for ordinary control.
//!   It takes an exact `(pid, expected_name)` pair and refuses
//!   unless the latest snapshot has that pid with exactly that
//!   name (case-sensitive), so a reused pid or a name-only
//!   guess cannot kill the wrong process. PID 0/1, kernel
//!   threads (ppid 0), the task manager itself and its
//!   ancestors in the snapshot are refused before the OS is
//!   asked. The reversible verbs have their own default-off
//!   grants so a host need not grant killing to allow them:
//!   `suspend_process`/`resume_process` (SIGSTOP/SIGCONT on
//!   Unix, `NtSuspendProcess`/`NtResumeProcess` on Windows)
//!   need `can_suspend`, and `set_priority` (nice value, via
//!   `renice` on Unix and mapped to a priority class via
//!   `SetPriorityClass` on Windows) and `step_priority`
//!   (raise/lower one GUI Priority +/- step) need
//!   `can_priority`. `can_kill` implies both lesser grants
//!   (killing is strictly more destructive, and existing
//!   hosts that granted only `can_kill` keep working); the
//!   converse never holds. All of them share kill's
//!   confirmation-on-every-call and exact pid+name check, and
//!   every attempt is audited. The previous nice value is
//!   captured where readable so the host can undo (restoring
//!   a lower nice value may need privilege the OS will refuse
//!   honestly). There is no kill-by-name or kill-all verb.
//! - Audit details carry pid, process name and signal. Command
//!   lines are never written to the audit.
//! - `list_startup_apps` is read-only under `can_read`; an
//!   entry's `Exec=` line is a command line, so it is withheld
//!   behind `can_read_cmdline` and audited when included, same
//!   as process cmdlines. There is no agent verb to enable or
//!   disable a startup app: that writes a login-persistence
//!   file, which stays a human action in the Startup tab.
//!
//! The facade holds a snapshot; `refresh` re-samples. A
//! `live` facade also re-samples immediately before a kill so
//! the pid+name check runs against fresh state; an injected
//! snapshot (tests, hosts with their own sampler) checks
//! against the snapshot it was given, so hosts should refresh
//! right before confirming a kill. Linux samples `/proc`,
//! Windows samples `NtQuerySystemInformation`; on platforms
//! without a sampler (or when sampling fails) the snapshot is
//! honestly empty and labelled (see `sample_system`/`SamplerKind`)
//! and summaries say so instead of inventing numbers.
//!
//! Library facade only, not a network service or MCP endpoint.

use crate::history::{history_path_from_env, load_history, AppUsage, SystemPoint, UsageHistory};
use crate::insights::{
    ancestor_chain, evaluate_health, subtree_summary, AlertThresholds, HealthReport, SubtreeSummary,
};
use crate::inspector::{inspect_process, ProcessInspection};
use crate::report::{build_process_report, ProcessReport, ReportOptions};
use crate::resource::{sample_resources, CounterSource, ResourceSnapshot, ResourceTracker};
use crate::startup::{scan_startup, StartupScan};
use crate::{
    ancestors_of, filter_rows, kill_guard, sample_system, sort_rows, KillSignal, ProcRow, SortKey,
    SystemSnapshot, Tracker,
};

/// Cap on process rows returned by one read.
pub const MAX_RESULTS: usize = 200;
/// Audit ring capacity: oldest entries drop (counted in
/// [`AgentApi::audit_dropped`]) so a hostile or looping
/// caller cannot grow the facade without bound.
pub const MAX_AUDIT_ENTRIES: usize = 512;
/// Longest agent-supplied string honoured (query,
/// expected_name). Process names are capped far below this
/// at ingestion; anything longer is refused/truncated
/// before it reaches comparisons or the audit.
pub const MAX_AGENT_INPUT_CHARS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// System summary and process metadata (no command lines).
    pub can_read: bool,
    /// Full command lines and cmdline search. Separate from
    /// `can_read` on purpose; every cmdline read is audited.
    pub can_read_cmdline: bool,
    /// Refresh the snapshot. (There is no other ordinary
    /// control; killing has its own grant.)
    pub can_control: bool,
    /// `kill_process`. Separate from `can_control`; always
    /// requires explicit confirmation and exact pid+name.
    /// Implies `can_suspend` and `can_priority`.
    pub can_kill: bool,
    /// `suspend_process`/`resume_process` without granting
    /// killing. Always explicit confirmation + exact pid+name.
    pub can_suspend: bool,
    /// `set_priority`/`step_priority` without granting
    /// killing. Always explicit confirmation + exact pid+name.
    pub can_priority: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_cmdline: false,
            can_control: false,
            can_kill: false,
            can_suspend: false,
            can_priority: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SystemSummary {
    /// False when the platform sampler is the empty stub
    /// (non-Linux today): numbers are then zeroes, honestly.
    pub sampler_available: bool,
    pub cpu_pct: f32,
    pub core_pct: Vec<f32>,
    pub mem_used_pct: f32,
    pub mem_total_kb: u64,
    pub mem_used_kb: u64,
    pub swap_used_pct: f32,
    pub load: (f32, f32, f32),
    pub uptime_secs: u64,
    pub process_count: usize,
    pub thread_count: u64,
    pub running_count: usize,
}

/// Process metadata. `cmdline` is populated only by
/// `list_processes` under `can_read_cmdline` (audited);
/// `process_detail` always leaves it empty — use the
/// audited `read_cmdline` verb for one process.
#[derive(Clone, Debug, PartialEq)]
pub struct ProcessSummary {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub user: String,
    pub state: char,
    pub state_label: &'static str,
    pub cpu_pct: f32,
    pub cpu_time_secs: f64,
    pub rss_kb: u64,
    pub threads: u32,
    /// Storage I/O totals + open FDs; `None` = not readable for
    /// this process (never reported as zero).
    pub io_read_bytes: Option<u64>,
    pub io_write_bytes: Option<u64>,
    pub fd_count: Option<u32>,
    /// Process start ticks (identity with pid; 0 = unknown
    /// on Windows/macOS). Lets a host confirm it is acting
    /// on the same instance it listed.
    pub start_ticks: u64,
    pub cmdline: String,
}

/// One startup app. `exec` is empty unless the caller holds
/// `can_read_cmdline` (an `Exec=` line is a command line).
/// `supported` is false when the platform has no startup
/// backend yet; the list is then empty and `note` says why,
/// rather than looking like nothing starts at login.
#[derive(Clone, Debug, PartialEq)]
pub struct StartupSummary {
    pub id: String,
    pub name: String,
    pub comment: String,
    pub exec: String,
    /// Mechanism label, e.g. "LaunchAgent" / "LaunchDaemon"
    /// (empty on the unsupported-platform placeholder row).
    pub kind: &'static str,
    pub source: &'static str,
    pub status: &'static str,
    pub enabled: bool,
    pub overrides_system: bool,
    pub restriction: Option<String>,
    pub supported: bool,
    pub note: Option<String>,
}

/// Network/disk counter summary. Rates are `None` when not
/// measured yet (first sample, reset, source unavailable) —
/// never a fabricated zero. Per-source state and reasons are
/// carried so an agent can tell "unsupported" from "unreadable".
#[derive(Clone, Debug, PartialEq)]
pub struct ResourceSummary {
    pub available: bool,
    pub net_source: &'static str,
    pub disk_source: &'static str,
    pub net_reason: Option<String>,
    pub disk_reason: Option<String>,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub read_bps: Option<f64>,
    pub write_bps: Option<f64>,
    pub interface_count: usize,
    pub disk_count: usize,
    pub cpu_pressure_pct: Option<f32>,
    pub mem_pressure_pct: Option<f32>,
    pub io_pressure_pct: Option<f32>,
}

/// One process's subtree rollup plus its ancestor chain
/// (nearest parent first, bounded).
#[derive(Clone, Debug, PartialEq)]
pub struct ProcessTreeSummary {
    pub subtree: SubtreeSummary,
    pub ancestors: Vec<(u32, String)>,
}

/// Recorded app usage history (Leap-3). `available` is false
/// when no history was injected and none could be read (no
/// file yet is available-but-empty: recording simply has not
/// happened). Names only — the history store never holds
/// command lines, so no cmdline grant is involved.
#[derive(Clone, Debug, PartialEq)]
pub struct HistorySummary {
    pub available: bool,
    pub note: Option<String>,
    pub total_samples: u64,
    pub gap_count: u64,
    pub total_cpu_secs: f64,
    pub apps: Vec<AppUsage>,
    pub points: Vec<SystemPoint>,
}

type Killer = Box<dyn FnMut(u32, KillSignal) -> Result<String, String> + Send>;

/// Priority backend: returns `(previous_nice, message)`.
/// Previous nice is `None` when it cannot be read (unreadable
/// `/proc`, refused priority-class read, unsupported platform),
/// in which case no undo is offered. On Windows it is the
/// representative nice of the previous priority class.
type Renicer = Box<dyn FnMut(u32, i32) -> Result<(Option<i32>, String), String> + Send>;

/// Priority-step backend: returns `(previous_nice, new_nice,
/// message)`. Either nice is `None` when unreadable (see
/// [`Renicer`]); the step itself may still have landed, so an
/// unknown new nice is reported as unknown, never guessed.
type Stepper =
    Box<dyn FnMut(u32, bool) -> Result<(Option<i32>, Option<i32>, String), String> + Send>;

/// Result of one `step_priority` call.
#[derive(Clone, Debug, PartialEq)]
pub struct PriorityStep {
    pub pid: u32,
    /// True = priority raised (nice lowered / class stepped up).
    pub raise: bool,
    pub previous_nice: Option<i32>,
    pub new_nice: Option<i32>,
    pub message: String,
}

/// Result of one `set_priority` call.
#[derive(Clone, Debug, PartialEq)]
pub struct PriorityChange {
    pub pid: u32,
    pub nice: i32,
    pub previous_nice: Option<i32>,
    pub message: String,
}

/// Result of one `set_efficiency_mode` call.
#[derive(Clone, Debug, PartialEq)]
pub struct EfficiencyChange {
    pub pid: u32,
    pub enabled: bool,
    pub previous_nice: Option<i32>,
    pub message: String,
}

/// Result of one `set_affinity` call.
#[derive(Clone, Debug, PartialEq)]
pub struct AffinityChange {
    pub pid: u32,
    pub cpus: Vec<u32>,
    pub previous_cpus: Option<Vec<u32>>,
    pub message: String,
}

/// Deep per-process inspection (`process_inspector`).
/// Thread rows, memory composition, signal masks, affinity,
/// limits and fd *counts by kind* are metadata under
/// `can_read`. Path-bearing fields (`exe`, `cwd`, fd targets)
/// are populated only under `can_read_cmdline` and audited,
/// exactly like command lines: an open-file list names the
/// user's documents.
#[derive(Clone, Debug, PartialEq)]
pub struct InspectorSummary {
    pub pid: u32,
    pub available: bool,
    pub notes: Vec<String>,
    pub summary: String,
    pub exe: Option<String>,
    pub cwd: Option<String>,
    pub wait_channel: Option<String>,
    pub cgroup: Option<String>,
    pub affinity: Option<Vec<u32>>,
    pub voluntary_ctx_switches: Option<u64>,
    pub nonvoluntary_ctx_switches: Option<u64>,
    pub peak_rss_kb: Option<u64>,
    pub pss_kb: Option<u64>,
    pub uss_kb: Option<u64>,
    pub shared_kb: Option<u64>,
    pub swap_kb: Option<u64>,
    pub blocked_signals: Vec<&'static str>,
    pub ignored_signals: Vec<&'static str>,
    pub caught_signals: Vec<&'static str>,
    pub pending_signals: Vec<&'static str>,
    /// (tid, name, state, cpu_time_secs), busiest first, capped.
    pub threads: Vec<(u32, String, char, f64)>,
    pub thread_total: usize,
    pub threads_truncated: bool,
    /// (kind label, count) over listed fds.
    pub fd_kinds: Vec<(&'static str, usize)>,
    /// (fd, kind label, target); empty without cmdline grant.
    pub fds: Vec<(u32, &'static str, String)>,
    pub fd_total: usize,
    pub fds_truncated: bool,
    /// (name, soft, hard, units).
    pub limits: Vec<(String, String, String, String)>,
}

/// Efficiency backend: `(pid, enable) -> (previous_nice, msg)`.
type EfficiencyBackend = Box<dyn FnMut(u32, bool) -> Result<(Option<i32>, String), String> + Send>;
/// Affinity backend: `(pid, cpus) -> message`.
type AffinityBackend = Box<dyn FnMut(u32, &[u32]) -> Result<String, String> + Send>;
/// Inspector backend: `pid -> inspection`.
type InspectorBackend = Box<dyn FnMut(u32) -> ProcessInspection + Send>;

pub struct AgentApi {
    pub snapshot: SystemSnapshot,
    pub permissions: AgentPermissions,
    tracker: Tracker,
    rows: Vec<ProcRow>,
    self_pid: u32,
    /// Re-sample immediately before a kill (live facades).
    resample_before_kill: bool,
    killer: Killer,
    renicer: Renicer,
    stepper: Stepper,
    efficiency: EfficiencyBackend,
    affinity: AffinityBackend,
    inspector: InspectorBackend,
    /// Injected startup scan (tests/hosts); `None` scans live.
    startup_scan: Option<StartupScan>,
    /// Injected resource state (tests/hosts); `None` samples
    /// live on a live facade, unavailable on an injected one.
    resources: Option<(ResourceTracker, ResourceSnapshot)>,
    /// Injected usage history (tests/hosts); `None` reads the
    /// persisted file on a live facade.
    history: Option<UsageHistory>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
}

impl AgentApi {
    /// Facade over an injected snapshot (tests, host samplers).
    /// Kills check pid+name against this snapshot.
    pub fn new(mut snapshot: SystemSnapshot, permissions: AgentPermissions) -> Self {
        // Bound injected state like sampler state, so no verb
        // clones/sorts/searches an unbounded snapshot. The
        // sampler already caps below these limits.
        snapshot.procs.truncate(crate::bounded::MAX_PROCESSES);
        snapshot.cores.truncate(1_024);
        if let Some(e) = &snapshot.sampler_error {
            snapshot.sampler_error = Some(crate::bounded::truncate_chars(e, 512));
        }
        let mut tracker = Tracker::new();
        let rows = tracker.update(&snapshot, 1.0);
        Self {
            snapshot,
            permissions,
            tracker,
            rows,
            self_pid: std::process::id(),
            resample_before_kill: false,
            killer: Box::new(crate::kill_process),
            renicer: Box::new(|pid, nice| {
                let previous = crate::process_nice(pid);
                crate::set_priority(pid, nice).map(|msg| (previous, msg))
            }),
            stepper: Box::new(|pid, raise| {
                let previous = crate::process_nice(pid);
                crate::step_process_priority(pid, raise)
                    .map(|msg| (previous, crate::process_nice(pid), msg))
            }),
            efficiency: Box::new(crate::set_efficiency_mode),
            affinity: Box::new(crate::set_affinity),
            inspector: Box::new(inspect_process),
            startup_scan: None,
            resources: None,
            history: None,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    /// Facade over the live system. Re-samples immediately
    /// before a kill so the pid+name check is fresh.
    pub fn live(permissions: AgentPermissions) -> Self {
        let mut api = Self::new(sample_system(), permissions);
        api.resample_before_kill = true;
        api
    }

    /// Override the kill backend (tests, host policy). The
    /// permission, confirmation and pid+name gates still run
    /// before it is called.
    pub fn with_killer(mut self, killer: Killer) -> Self {
        self.killer = killer;
        self
    }

    /// Override the priority backend (tests, host policy). The
    /// permission, confirmation and pid+name gates still run
    /// before it is called.
    pub fn with_renicer(mut self, renicer: Renicer) -> Self {
        self.renicer = renicer;
        self
    }

    /// Override the priority-step backend (tests, host policy).
    /// The permission, confirmation and pid+name gates still run
    /// before it is called.
    pub fn with_stepper(mut self, stepper: Stepper) -> Self {
        self.stepper = stepper;
        self
    }

    /// Override the efficiency-mode backend (tests, host policy).
    pub fn with_efficiency_backend(mut self, backend: EfficiencyBackend) -> Self {
        self.efficiency = backend;
        self
    }

    /// Override the affinity backend (tests, host policy).
    pub fn with_affinity_backend(mut self, backend: AffinityBackend) -> Self {
        self.affinity = backend;
        self
    }

    /// Override the inspector backend (tests, host sampler).
    pub fn with_inspector_backend(mut self, backend: InspectorBackend) -> Self {
        self.inspector = backend;
        self
    }

    fn can_suspend(&self) -> bool {
        self.permissions.can_suspend || self.permissions.can_kill
    }

    fn can_priority(&self) -> bool {
        self.permissions.can_priority || self.permissions.can_kill
    }

    /// Inject the startup scan `list_startup_apps` reports
    /// (tests, hosts with their own autostart source). Without
    /// it, each call scans the live autostart directories.
    pub fn with_startup_scan(mut self, mut scan: StartupScan) -> Self {
        scan.entries.truncate(8_192);
        self.startup_scan = Some(scan);
        self
    }

    /// Inject the resource-monitor state `resource_summary`
    /// reports (tests, hosts sampling counters themselves).
    pub fn with_resources(
        mut self,
        mut tracker: ResourceTracker,
        mut snapshot: ResourceSnapshot,
    ) -> Self {
        tracker.net_rates.truncate(1_024);
        tracker.disk_rates.truncate(1_024);
        snapshot.net.truncate(1_024);
        snapshot.disks.truncate(1_024);
        self.resources = Some((tracker, snapshot));
        self
    }

    /// Inject the usage history the history verbs report.
    pub fn with_history(mut self, mut history: UsageHistory) -> Self {
        // Same bounds the persisted store enforces.
        while history.points.len() > crate::history::MAX_HISTORY_POINTS {
            history.points.pop_front();
        }
        history.unknown_lines.truncate(64);
        if history.apps.len() > crate::history::MAX_HISTORY_APPS {
            let keep: std::collections::HashSet<String> = history
                .top("", crate::history::MAX_HISTORY_APPS)
                .into_iter()
                .map(|a| a.name)
                .collect();
            history.apps.retain(|name, _| keep.contains(name));
        }
        self.history = Some(history);
        self
    }

    pub fn with_self_pid(mut self, self_pid: u32) -> Self {
        self.self_pid = self_pid;
        self
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Entries dropped from the audit ring at capacity.
    /// Non-zero means the visible audit is a recent window,
    /// not the whole history — hosts that need completeness
    /// must drain it.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            // Detail can embed caller/process strings; bound it.
            detail: crate::bounded::truncate_chars(&detail, 512),
            ok,
            undo_note: crate::bounded::truncate_chars(undo, 256),
        });
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read process state".into())
        }
    }

    fn sampler_available(&self) -> bool {
        // Provenance, not row count: a supported sampler that
        // failed (or an unsupported platform) is unavailable even
        // though both also produce zero rows, and a supported
        // sampler reporting rows is available. Injected snapshots
        // (tests/hosts) with rows but no sampler tag still count.
        (self.snapshot.sampler.is_supported() && self.snapshot.sampler_error.is_none())
            || !self.snapshot.procs.is_empty()
    }

    pub fn system_summary(&self) -> Result<SystemSummary, String> {
        self.read_gate()?;
        let pct = |v: f32| {
            if v.is_finite() {
                v.clamp(0.0, 100.0)
            } else {
                0.0
            }
        };
        let load = |v: f32| {
            if v.is_finite() {
                v.clamp(0.0, 100_000.0)
            } else {
                0.0
            }
        };
        Ok(SystemSummary {
            sampler_available: self.sampler_available(),
            cpu_pct: pct(self.tracker.cpu_pct),
            core_pct: self
                .tracker
                .core_pct
                .iter()
                .take(1_024)
                .map(|v| pct(*v))
                .collect(),
            mem_used_pct: pct(self.snapshot.mem.used_pct()),
            mem_total_kb: self.snapshot.mem.total_kb,
            mem_used_kb: self.snapshot.mem.used_kb(),
            swap_used_pct: pct(self.snapshot.mem.swap_used_pct()),
            load: (
                load(self.snapshot.load.0),
                load(self.snapshot.load.1),
                load(self.snapshot.load.2),
            ),
            uptime_secs: self.snapshot.uptime_secs,
            process_count: self.snapshot.procs.len(),
            thread_count: self.snapshot.thread_count(),
            running_count: self.snapshot.running_count(),
        })
    }

    /// Threshold health report over the latest snapshot.
    /// Read-only under `can_read`; findings name processes but
    /// never act on them. `None` thresholds = defaults.
    pub fn health(&self, thresholds: Option<AlertThresholds>) -> Result<HealthReport, String> {
        self.read_gate()?;
        Ok(evaluate_health(
            &self.rows,
            &self.snapshot,
            self.tracker.cpu_pct,
            thresholds.unwrap_or_default(),
        ))
    }

    /// Subtree rollup + ancestor chain for one pid.
    /// Read-only under `can_read`; descendant pids capped.
    pub fn process_tree(&self, pid: u32) -> Result<ProcessTreeSummary, String> {
        self.read_gate()?;
        let subtree = subtree_summary(&self.rows, pid, MAX_RESULTS)
            .ok_or_else(|| format!("no process with pid {pid} in the latest snapshot"))?;
        Ok(ProcessTreeSummary {
            subtree,
            ancestors: ancestor_chain(&self.rows, pid, 32),
        })
    }

    /// Network/disk rates and pressure. Read-only under
    /// `can_read`. A live facade samples counters on each call
    /// (two samples a short interval apart, so rates are
    /// measured); an injected facade reports its injected
    /// state, or an honest unavailable summary when it has none.
    pub fn resource_summary(&mut self) -> Result<ResourceSummary, String> {
        self.read_gate()?;
        if self.resources.is_none() && self.resample_before_kill {
            let mut tracker = ResourceTracker::new();
            tracker.update(&sample_resources(), 1.0);
            std::thread::sleep(std::time::Duration::from_millis(200));
            let snap = sample_resources();
            tracker.update(&snap, 0.2);
            self.resources = Some((tracker, snap));
        }
        let label = |src: CounterSource| match src {
            CounterSource::Available => "available",
            CounterSource::UnsupportedPlatform => "unsupported",
            CounterSource::Unreadable => "unreadable",
        };
        match &self.resources {
            Some((tracker, snap)) => Ok(ResourceSummary {
                available: tracker.available,
                net_source: label(tracker.net_source),
                disk_source: label(tracker.disk_source),
                net_reason: tracker
                    .net_reason
                    .as_deref()
                    .map(|r| crate::bounded::truncate_chars(r, 512)),
                disk_reason: tracker
                    .disk_reason
                    .as_deref()
                    .map(|r| crate::bounded::truncate_chars(r, 512)),
                rx_bps: tracker.total_rx_bps().filter(|v| v.is_finite()),
                tx_bps: tracker.total_tx_bps().filter(|v| v.is_finite()),
                read_bps: tracker.total_read_bps().filter(|v| v.is_finite()),
                write_bps: tracker.total_write_bps().filter(|v| v.is_finite()),
                interface_count: tracker.net_rates.len(),
                disk_count: tracker.disk_rates.len(),
                cpu_pressure_pct: snap
                    .cpu_pressure
                    .map(|p| p.some_avg10)
                    .filter(|v| v.is_finite())
                    .map(|v| v.clamp(0.0, 100.0)),
                mem_pressure_pct: snap
                    .mem_pressure
                    .map(|p| p.some_avg10)
                    .filter(|v| v.is_finite())
                    .map(|v| v.clamp(0.0, 100.0)),
                io_pressure_pct: snap
                    .io_pressure
                    .map(|p| p.some_avg10)
                    .filter(|v| v.is_finite())
                    .map(|v| v.clamp(0.0, 100.0)),
            }),
            None => Ok(ResourceSummary {
                available: false,
                net_source: "unreadable",
                disk_source: "unreadable",
                net_reason: Some(
                    "no resource state injected into this facade; use a live facade".into(),
                ),
                disk_reason: Some(
                    "no resource state injected into this facade; use a live facade".into(),
                ),
                rx_bps: None,
                tx_bps: None,
                read_bps: None,
                write_bps: None,
                interface_count: 0,
                disk_count: 0,
                cpu_pressure_pct: None,
                mem_pressure_pct: None,
                io_pressure_pct: None,
            }),
        }
    }

    fn history_state(&self) -> Result<UsageHistory, String> {
        if let Some(h) = &self.history {
            return Ok(h.clone());
        }
        if self.resample_before_kill {
            // Live facade: read what the GUI recorded. A
            // missing file is empty history; a corrupt/foreign
            // file is an honest error, never empty.
            return match history_path_from_env(|k| std::env::var(k).ok()) {
                Some(path) => load_history(&path),
                None => Err("usage-history recording is disabled (no history path)".into()),
            };
        }
        Err("no usage history injected into this facade; use a live facade".into())
    }

    /// Top recorded app consumers by credited CPU seconds.
    /// Read-only under `can_read`; names only, no cmdlines.
    pub fn usage_history(
        &self,
        query: Option<&str>,
        limit: usize,
    ) -> Result<HistorySummary, String> {
        self.read_gate()?;
        match self.history_state() {
            Ok(h) => Ok(HistorySummary {
                available: true,
                note: if h.is_empty() {
                    Some("no usage recorded yet; recording runs while the GUI is open".into())
                } else {
                    None
                },
                total_samples: h.total_samples,
                gap_count: h.gap_count,
                total_cpu_secs: h.total_cpu_secs(),
                apps: h
                    .top(
                        &crate::bounded::truncate_chars(query.unwrap_or(""), MAX_AGENT_INPUT_CHARS),
                        limit.clamp(1, MAX_RESULTS),
                    )
                    .into_iter()
                    .map(|mut a| {
                        a.name =
                            crate::bounded::truncate_chars(&a.name, crate::bounded::MAX_NAME_CHARS);
                        if !a.cpu_secs.is_finite() {
                            a.cpu_secs = 0.0;
                        }
                        if !a.peak_cpu_pct.is_finite() {
                            a.peak_cpu_pct = 0.0;
                        }
                        a
                    })
                    .collect(),
                points: Vec::new(),
            }),
            Err(e) => Ok(HistorySummary {
                available: false,
                note: Some(crate::bounded::truncate_chars(&e, 512)),
                total_samples: 0,
                gap_count: 0,
                total_cpu_secs: 0.0,
                apps: Vec::new(),
                points: Vec::new(),
            }),
        }
    }

    /// Recorded system series (CPU/memory/load per sample,
    /// most recent `limit` points, oldest first). Gaps are
    /// counted in the summary, never interpolated.
    pub fn history_series(&self, limit: usize) -> Result<HistorySummary, String> {
        self.read_gate()?;
        match self.history_state() {
            Ok(h) => {
                let limit = limit.clamp(1, crate::history::MAX_HISTORY_POINTS);
                let skip = h.points.len().saturating_sub(limit);
                Ok(HistorySummary {
                    available: true,
                    note: if h.is_empty() {
                        Some("no usage recorded yet; recording runs while the GUI is open".into())
                    } else {
                        None
                    },
                    total_samples: h.total_samples,
                    gap_count: h.gap_count,
                    total_cpu_secs: h.total_cpu_secs(),
                    apps: Vec::new(),
                    points: h.points.iter().skip(skip).copied().collect(),
                })
            }
            Err(e) => Ok(HistorySummary {
                available: false,
                note: Some(crate::bounded::truncate_chars(&e, 512)),
                total_samples: 0,
                gap_count: 0,
                total_cpu_secs: 0.0,
                apps: Vec::new(),
                points: Vec::new(),
            }),
        }
    }

    fn summary(&self, row: &ProcRow, include_cmdline: bool) -> ProcessSummary {
        let p = &row.proc;
        ProcessSummary {
            pid: p.pid,
            ppid: p.ppid,
            name: crate::bounded::truncate_chars(&p.name, crate::bounded::MAX_NAME_CHARS),
            user: crate::bounded::truncate_chars(&p.user, crate::bounded::MAX_USER_CHARS),
            state: p.state,
            state_label: p.state_label(),
            cpu_pct: if row.cpu_pct.is_finite() {
                row.cpu_pct.clamp(0.0, 1_000_000.0)
            } else {
                0.0
            },
            cpu_time_secs: {
                let v = p.cpu_time_secs();
                if v.is_finite() {
                    v.min(1e12)
                } else {
                    0.0
                }
            },
            rss_kb: p.rss_kb,
            threads: p.threads,
            io_read_bytes: p.io_read_bytes,
            io_write_bytes: p.io_write_bytes,
            fd_count: p.fd_count,
            start_ticks: p.start_ticks,
            cmdline: if include_cmdline && self.permissions.can_read_cmdline {
                // Redacted/truncated at the boundary too, so an
                // injected snapshot cannot bypass ingestion.
                crate::bounded::truncate_chars(
                    &crate::bounded::redact_cmdline(&p.cmdline),
                    crate::bounded::MAX_CMDLINE_CHARS,
                )
            } else {
                String::new()
            },
        }
    }

    /// List processes, optionally filtered and sorted. Without
    /// `can_read_cmdline` the query matches name/user/pid only
    /// and cmdlines are withheld; with it, the query may match
    /// cmdlines and the search is audited (query text is not:
    /// it may itself be a secret being searched for).
    pub fn list_processes(
        &mut self,
        query: Option<&str>,
        sort: SortKey,
        descending: bool,
        limit: usize,
        now: i64,
    ) -> Result<Vec<ProcessSummary>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "list_processes",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read process state".into());
        }
        let mut rows = self.rows.clone();
        sort_rows(&mut rows, sort, descending);
        let query_owned =
            query.map(|q| crate::bounded::truncate_chars(q.trim(), MAX_AGENT_INPUT_CHARS));
        let query = query_owned.as_deref().filter(|q| !q.is_empty());
        let filtered: Vec<ProcRow> = match query {
            None => rows,
            Some(q) if self.permissions.can_read_cmdline => {
                // Search matches the redacted form only: the
                // grant must not become an oracle for credential
                // values embedded in argv.
                let redacted: Vec<ProcRow> = rows
                    .iter()
                    .map(|r| {
                        let mut r = r.clone();
                        r.proc.cmdline = crate::bounded::redact_cmdline(&r.proc.cmdline);
                        r
                    })
                    .collect();
                let hits: Vec<ProcRow> = filter_rows(&redacted, q).into_iter().cloned().collect();
                self.log(
                    now,
                    "list_processes",
                    format!(
                        "cmdline search ({} chars): {} processes returned",
                        q.chars().count(),
                        hits.len().min(limit.clamp(1, MAX_RESULTS))
                    ),
                    true,
                    "read-only",
                );
                hits
            }
            Some(q) => {
                let ql = q.to_lowercase();
                rows.into_iter()
                    .filter(|r| {
                        r.proc.name.to_lowercase().contains(&ql)
                            || r.proc.user.to_lowercase().contains(&ql)
                            || r.proc.pid.to_string() == q
                    })
                    .collect()
            }
        };
        let returned: Vec<ProcessSummary> = filtered
            .iter()
            .take(limit.clamp(1, MAX_RESULTS))
            .map(|r| self.summary(r, true))
            .collect();
        // Cmdlines in the result are a cmdline read whether
        // or not a query was given: audit it (the search
        // branch above already logged its own entry).
        if self.permissions.can_read_cmdline && query.is_none() {
            self.log(
                now,
                "list_processes",
                format!("listed {} processes with cmdlines", returned.len()),
                true,
                "read-only",
            );
        }
        Ok(returned)
    }

    /// One process's metadata. `cmdline` is always empty
    /// here: this verb has no audit timestamp, and every
    /// cmdline read must be audited — use `read_cmdline`
    /// (or `list_processes`, which audits) for argv.
    pub fn process_detail(&self, pid: u32) -> Result<ProcessSummary, String> {
        self.read_gate()?;
        self.rows
            .iter()
            .find(|r| r.proc.pid == pid)
            .map(|r| self.summary(r, false))
            .ok_or_else(|| format!("no process with pid {pid} in the latest snapshot"))
    }

    /// List startup apps (Linux XDG autostart, macOS
    /// LaunchAgents/LaunchDaemons, Windows Startup folders
    /// and registry Run/RunOnce with `StartupApproved` state;
    /// other platforms report one `supported: false` row
    /// explaining why). Each row's `kind` names the mechanism
    /// (e.g. "Windows registry Run").
    /// Read-only under `can_read`; `Exec=` lines need
    /// `can_read_cmdline` and are audited when included. There
    /// is deliberately no enable/disable verb here.
    pub fn list_startup_apps(&mut self, now: i64) -> Result<Vec<StartupSummary>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "list_startup_apps",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read process state".into());
        }
        let scan = self.startup_scan.clone().unwrap_or_else(scan_startup);
        if !scan.supported {
            return Ok(vec![StartupSummary {
                id: String::new(),
                name: String::new(),
                comment: String::new(),
                exec: String::new(),
                kind: "",
                source: "",
                status: "",
                enabled: false,
                overrides_system: false,
                restriction: None,
                supported: false,
                note: scan
                    .note
                    .as_deref()
                    .map(|n| crate::bounded::truncate_chars(n, 512)),
            }]);
        }
        if self.permissions.can_read_cmdline {
            self.log(
                now,
                "list_startup_apps",
                format!("listed {} startup apps with Exec lines", scan.entries.len()),
                true,
                "read-only",
            );
        }
        Ok(scan
            .entries
            .iter()
            .take(MAX_RESULTS)
            .map(|e| StartupSummary {
                id: crate::bounded::truncate_chars(&e.id, crate::bounded::MAX_NAME_CHARS),
                name: crate::bounded::truncate_chars(&e.name, crate::bounded::MAX_NAME_CHARS),
                comment: crate::bounded::truncate_chars(&e.comment, crate::bounded::MAX_NAME_CHARS),
                exec: if self.permissions.can_read_cmdline {
                    crate::bounded::truncate_chars(
                        &crate::bounded::redact_cmdline(&e.exec),
                        crate::bounded::MAX_CMDLINE_CHARS,
                    )
                } else {
                    String::new()
                },
                kind: e.kind.label(),
                source: e.source.label(),
                status: e.status.label(),
                enabled: e.status.is_enabled(),
                overrides_system: e.overrides_system,
                restriction: e
                    .restriction_label()
                    .map(|r| crate::bounded::truncate_chars(&r, 512)),
                supported: true,
                note: None,
            })
            .collect())
    }

    /// Shareable diagnostic report for one pid: sampler row,
    /// ancestor chain, subtree totals, deep inspection, and
    /// health findings naming it. Read-only under `can_read`.
    /// By default the report is redacted (exe/cwd/fd targets
    /// and cmdline omitted); `include_paths` is a sensitive
    /// read needing `can_read_cmdline`, audited either way,
    /// and refused (not silently downgraded) without it, so a
    /// caller never mistakes a redacted report for a full one
    /// or vice versa.
    pub fn process_report(
        &mut self,
        pid: u32,
        include_paths: bool,
        now: i64,
    ) -> Result<ProcessReport, String> {
        self.read_gate()?;
        if include_paths && !self.permissions.can_read_cmdline {
            self.log(
                now,
                "process_report",
                format!("refused unredacted report of pid {pid}: no cmdline permission"),
                false,
                "no state changed",
            );
            return Err(
                "permission denied: unredacted process report needs the cmdline grant".into(),
            );
        }
        let Some(row) = self.rows.iter().find(|r| r.proc.pid == pid) else {
            if include_paths {
                self.log(
                    now,
                    "process_report",
                    format!("no process {pid}"),
                    false,
                    "no state changed",
                );
            }
            return Err(format!("no process with pid {pid} in the latest snapshot"));
        };
        let name = crate::bounded::truncate_chars(&row.proc.name, crate::bounded::MAX_NAME_CHARS);
        let inspection = (self.inspector)(pid);
        let health = evaluate_health(
            &self.rows,
            &self.snapshot,
            self.tracker.cpu_pct,
            AlertThresholds::default(),
        );
        let report = build_process_report(
            &self.rows,
            pid,
            Some(&inspection),
            &health.findings,
            ReportOptions {
                include_paths,
                ..ReportOptions::default()
            },
        )
        .ok_or_else(|| format!("no process with pid {pid} in the latest snapshot"))?;
        if include_paths {
            self.log(
                now,
                "process_report",
                format!(
                    "unredacted report of pid {pid} {name:?} ({} chars, {} findings)",
                    report.text.chars().count(),
                    report.findings
                ),
                true,
                "read-only",
            );
        }
        Ok(report)
    }

    /// Read one process's full command line. Sensitive: needs
    /// `can_read_cmdline`, audited either way, and the audit
    /// detail never contains the command line.
    pub fn read_cmdline(&mut self, pid: u32, now: i64) -> Result<String, String> {
        if !self.permissions.can_read_cmdline {
            self.log(
                now,
                "read_cmdline",
                format!("refused cmdline read of pid {pid}: no cmdline permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read command lines".into());
        }
        match self.rows.iter().find(|r| r.proc.pid == pid) {
            Some(row) => {
                let (name, cmdline) = (
                    crate::bounded::truncate_chars(&row.proc.name, crate::bounded::MAX_NAME_CHARS),
                    row.proc.cmdline.clone(),
                );
                self.log(
                    now,
                    "read_cmdline",
                    format!(
                        "read cmdline of pid {pid} {name:?} ({} chars)",
                        cmdline.chars().count()
                    ),
                    true,
                    "read-only",
                );
                Ok(crate::bounded::truncate_chars(
                    &crate::bounded::redact_cmdline(&cmdline),
                    crate::bounded::MAX_CMDLINE_CHARS,
                ))
            }
            None => {
                self.log(
                    now,
                    "read_cmdline",
                    format!("no process {pid}"),
                    false,
                    "no state changed",
                );
                Err(format!("no process with pid {pid} in the latest snapshot"))
            }
        }
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let cmdline_reason = if p.can_read_cmdline {
            "allowed; every cmdline read is audited".to_string()
        } else {
            "permission denied: command lines need their own grant".to_string()
        };
        let control_reason = if !p.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let kill_reason = if p.can_kill {
            "allowed with explicit confirmation and exact pid+name on every call".to_string()
        } else {
            "permission denied: killing needs its own grant".to_string()
        };
        let suspend_reason = if self.can_suspend() {
            "allowed with explicit confirmation and exact pid+name on every call".to_string()
        } else {
            "permission denied: suspend/resume needs its own grant".to_string()
        };
        let priority_reason = if self.can_priority() {
            "allowed with explicit confirmation and exact pid+name on every call".to_string()
        } else {
            "permission denied: priority changes need their own grant".to_string()
        };
        let info = |name, description, allowed, requires_confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
        };
        vec![
            info(
                "system_summary",
                "CPU, memory, load, uptime, counts",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_processes",
                "List/search process metadata (cmdlines need their grant)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "process_detail",
                "One process's metadata by pid (cmdline via read_cmdline)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_startup_apps",
                "List startup apps (Exec lines need the cmdline grant; no enable/disable verb)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "health",
                "Threshold health findings (CPU/memory/swap/load, hot processes, zombies); read-only, never acts",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "process_tree",
                "Subtree rollup (CPU/RSS/threads/IO) and ancestor chain for one pid",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "resource_summary",
                "Network/disk rates and pressure stall; unmeasured rates are null, never zero",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "usage_history",
                "Recorded per-app usage history (CPU seconds, peak CPU/RSS, I/O; names only, gaps counted)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "history_series",
                "Recorded system CPU/memory/load series; gaps counted, never interpolated",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "process_inspector",
                "Deep inspection of one pid: threads, memory composition (PSS/USS), signal masks, affinity, limits, fd counts; exe/cwd/fd targets need the cmdline grant and are audited",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "process_report",
                "Shareable diagnostic report for one pid (ancestors, subtree, inspection, health findings); redacted by default, unredacted paths/cmdline need the cmdline grant and are audited",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "read_cmdline",
                "Read one process's command line (audited)",
                p.can_read_cmdline,
                false,
                cmdline_reason,
            ),
            info(
                "refresh",
                "Re-sample the system snapshot",
                p.can_control,
                p.require_confirmation,
                control_reason,
            ),
            info(
                "kill_process",
                "End one process by exact pid+name (SIGTERM/SIGKILL)",
                p.can_kill,
                true,
                kill_reason.clone(),
            ),
            info(
                "kill_by_name",
                "End processes by name",
                false,
                false,
                "not available to agents: names are ambiguous; kill by exact pid+name".into(),
            ),
            info(
                "kill_all",
                "End many processes at once",
                false,
                false,
                "not available to agents: one exact pid+name per confirmed call".into(),
            ),
            info(
                "suspend_process",
                "Suspend one process by exact pid+name (SIGSTOP/NtSuspendProcess; undo resumes it)",
                self.can_suspend(),
                true,
                suspend_reason.clone(),
            ),
            info(
                "resume_process",
                "Resume one suspended process by exact pid+name (SIGCONT/NtResumeProcess; undo suspends it)",
                self.can_suspend(),
                true,
                suspend_reason,
            ),
            info(
                "set_priority",
                "Set one process's nice value by exact pid+name (Windows: mapped to a priority class; undo restores the previous nice where readable)",
                self.can_priority(),
                true,
                priority_reason.clone(),
            ),
            info(
                "step_priority",
                "Raise or lower one process's priority by one step by exact pid+name (nice -/+ 5 on Unix, one priority class on Windows; undo steps back)",
                self.can_priority(),
                true,
                priority_reason.clone(),
            ),
            info(
                "set_efficiency_mode",
                "Toggle efficiency mode by exact pid+name (nice 19 on Unix, Idle class on Windows; undo restores the previous nice where readable)",
                self.can_priority(),
                true,
                priority_reason.clone(),
            ),
            info(
                "set_affinity",
                "Set CPU affinity by exact pid+name (Linux taskset with read-back verification; other platforms refuse honestly)",
                self.can_priority(),
                true,
                priority_reason,
            ),
            info(
                "start_process",
                "Start a program",
                false,
                false,
                "not available to agents here: execution belongs to the terminal facade".into(),
            ),
            info(
                "read_process_memory",
                "Read process memory/environment",
                false,
                false,
                "not available to agents: no such machinery, and it would expose secrets".into(),
            ),
        ]
    }

    /// Re-sample the live system into the snapshot.
    pub fn refresh(&mut self, dt_secs: f32, confirmed: bool, now: i64) -> Result<usize, String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "refresh",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "refresh",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        self.snapshot = sample_system();
        self.rows = self.tracker.update(&self.snapshot, dt_secs);
        let count = self.snapshot.procs.len();
        self.log(
            now,
            "refresh",
            format!("re-sampled: {count} processes"),
            true,
            "read-only",
        );
        Ok(count)
    }

    /// End one process. Needs `can_kill`, explicit confirmation
    /// on every call, and an exact `(pid, expected_name)` match
    /// in the latest snapshot (re-sampled first on a live
    /// facade). PID 0/1, kernel threads, this process and its
    /// ancestors are refused before the OS is asked.
    pub fn kill_process(
        &mut self,
        pid: u32,
        expected_name: &str,
        signal: KillSignal,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        if matches!(signal, KillSignal::Stop | KillSignal::Cont) {
            self.log(
                now,
                "kill_process",
                format!("refused kill_process of pid {pid}: suspend/resume signal"),
                false,
                "no state changed",
            );
            return Err(
                "kill_process takes SIGTERM/SIGKILL; use suspend_process to suspend".into(),
            );
        }
        self.signal_process("kill_process", pid, expected_name, signal, confirmed, now)
    }

    /// Suspend one process (SIGSTOP / NtSuspendProcess). Needs
    /// `can_suspend` (or `can_kill`, which implies it), explicit
    /// confirmation on every call, and an exact
    /// `(pid, expected_name)` in the latest snapshot. Undoable
    /// by [`Self::resume_process`].
    pub fn suspend_process(
        &mut self,
        pid: u32,
        expected_name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.signal_process(
            "suspend_process",
            pid,
            expected_name,
            KillSignal::Stop,
            confirmed,
            now,
        )
    }

    /// Resume a suspended process (SIGCONT / NtResumeProcess).
    /// Same gate as [`Self::suspend_process`]; also serves as
    /// its undo, with the same exact pid+name check.
    pub fn resume_process(
        &mut self,
        pid: u32,
        expected_name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.signal_process(
            "resume_process",
            pid,
            expected_name,
            KillSignal::Cont,
            confirmed,
            now,
        )
    }

    fn signal_process(
        &mut self,
        action: &str,
        pid: u32,
        expected_name: &str,
        signal: KillSignal,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        let (granted, denied) = if action == "kill_process" {
            (
                self.permissions.can_kill,
                "permission denied: agent may not kill processes",
            )
        } else {
            (
                self.can_suspend(),
                "permission denied: agent may not suspend or resume processes",
            )
        };
        if !granted {
            self.log(
                now,
                action,
                format!("refused {action} of pid {pid}: no permission grant"),
                false,
                "no state changed",
            );
            return Err(denied.into());
        }
        if !confirmed {
            self.log(
                now,
                action,
                format!("refused {action} of pid {pid}: confirmation required"),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let _identity = self.guard_target(action, pid, expected_name, now)?;
        match (self.killer)(pid, signal) {
            Ok(msg) => {
                self.log(
                    now,
                    action,
                    format!(
                        "sent {} to pid {pid} {expected_name:?}",
                        signal.platform_label()
                    ),
                    true,
                    match signal {
                        KillSignal::Stop => "resume the process to undo",
                        KillSignal::Cont => "suspend the process to undo",
                        _ => "a killed process cannot be unkilled; restart it to undo",
                    },
                );
                Ok(crate::bounded::truncate_chars(&msg, 512))
            }
            Err(e) => {
                self.log(
                    now,
                    action,
                    format!("{action} of pid {pid} {expected_name:?} failed"),
                    false,
                    "no state changed",
                );
                Err(crate::bounded::truncate_chars(&e, 512))
            }
        }
    }

    /// Shared exact-target guard for every signal/priority
    /// verb, run after the permission and confirmation gates:
    /// re-sample on a live facade, then refuse PID 0/1 and
    /// self ([`kill_guard`]), a pid absent from the latest
    /// snapshot, an exact-name mismatch, protected rows
    /// (kernel/system and Windows critical processes, see
    /// [`crate::protected_reason`]) and ancestors of this
    /// process. Every refusal is audited under `action`; success is audited by the
    /// caller once the backend reports.
    fn guard_target(
        &mut self,
        action: &str,
        pid: u32,
        expected_name: &str,
        now: i64,
    ) -> Result<crate::ProcessIdentity, String> {
        if expected_name.chars().count() > MAX_AGENT_INPUT_CHARS {
            self.log(
                now,
                action,
                format!("refused {action} of pid {pid}: expected_name over input cap"),
                false,
                "no state changed",
            );
            return Err("expected_name is over the input cap".into());
        }
        if self.resample_before_kill {
            self.snapshot = sample_system();
            self.rows = self.tracker.update(&self.snapshot, 1.0);
        }
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, action, detail, false, "no state changed");
            err
        };
        if let Err(e) = kill_guard(pid, self.self_pid) {
            return Err(refuse(
                self,
                format!("refused {action} of pid {pid}: {e}"),
                e,
            ));
        }
        let Some(row) = self.rows.iter().find(|r| r.proc.pid == pid) else {
            return Err(refuse(
                self,
                format!("refused {action} of pid {pid}: not in latest snapshot"),
                format!("no process with pid {pid} in the latest snapshot; refresh and retry"),
            ));
        };
        if row.proc.name != expected_name {
            // Do not echo the actual name back into the error:
            // the caller must already know it to signal.
            return Err(refuse(
                self,
                format!("refused {action} of pid {pid}: name mismatch"),
                format!("pid {pid} does not have the expected name; refresh and retry"),
            ));
        }
        if let Some(reason) = crate::protected_reason(row, self.self_pid) {
            return Err(refuse(
                self,
                format!("refused {action} of pid {pid} {expected_name:?}: {reason}"),
                format!("refusing to act on pid {pid} ({reason})"),
            ));
        }
        if ancestors_of(&self.rows, self.self_pid).contains(&pid) {
            return Err(refuse(
                self,
                format!("refused {action} of pid {pid} {expected_name:?}: ancestor of self"),
                format!("refusing to act on pid {pid} (ancestor of Crabby Task Manager)"),
            ));
        }
        let identity = crate::ProcessIdentity::of(&row.proc);
        if self.resample_before_kill {
            // Last-moment live re-check (pid+name+start): a
            // pid reused since the re-sample is refused here,
            // audited, and never reaches the backend.
            if let Err(e) = crate::verify_process_identity(&identity) {
                return Err(refuse(
                    self,
                    format!("refused {action} of pid {pid}: identity changed"),
                    e,
                ));
            }
        }
        Ok(identity)
    }

    /// Permission + confirmation gate shared by the priority
    /// verbs. Audits and returns the refusal, like kill's.
    fn priority_gate(
        &mut self,
        action: &str,
        pid: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        if !self.can_priority() {
            self.log(
                now,
                action,
                format!("refused {action} of pid {pid}: no priority permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not change process priority".into());
        }
        if !confirmed {
            self.log(
                now,
                action,
                format!("refused {action} of pid {pid}: confirmation required"),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    /// Set one process's nice value (-20..=19). Needs
    /// `can_priority` (or `can_kill`, which implies it),
    /// explicit confirmation on every call, and an exact
    /// `(pid, expected_name)` in the latest snapshot
    /// (re-sampled first on a live facade). PID 0/1, kernel
    /// threads, this process and its ancestors are refused.
    /// The previous nice value is returned when readable so
    /// the host can offer undo; restoring a lower nice value
    /// may be refused by the OS without privilege.
    pub fn set_priority(
        &mut self,
        pid: u32,
        expected_name: &str,
        nice: i32,
        confirmed: bool,
        now: i64,
    ) -> Result<PriorityChange, String> {
        self.priority_gate("set_priority", pid, confirmed, now)?;
        if !(-20..=19).contains(&nice) {
            self.log(
                now,
                "set_priority",
                format!("refused set_priority of pid {pid}: nice {nice} out of range"),
                false,
                "no state changed",
            );
            return Err(format!("nice value {nice} out of range -20..=19"));
        }
        let _identity = self.guard_target("set_priority", pid, expected_name, now)?;
        match (self.renicer)(pid, nice) {
            Ok((previous_nice, message)) => {
                let previous_nice = previous_nice.filter(|n| (-20..=19).contains(n));
                let message = crate::bounded::truncate_chars(&message, 512);
                let undo_note = match previous_nice {
                    Some(prev) => {
                        format!("set nice back to {prev} to undo (may need privilege)")
                    }
                    None => "previous nice unknown; no undo".to_string(),
                };
                self.log(
                    now,
                    "set_priority",
                    format!(
                        "set pid {pid} {expected_name:?} nice to {nice} (was {})",
                        previous_nice
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "unknown".into())
                    ),
                    true,
                    &undo_note,
                );
                Ok(PriorityChange {
                    pid,
                    nice,
                    previous_nice,
                    message,
                })
            }
            Err(e) => {
                self.log(
                    now,
                    "set_priority",
                    format!("set_priority of pid {pid} {expected_name:?} failed"),
                    false,
                    "no state changed",
                );
                Err(crate::bounded::truncate_chars(&e, 512))
            }
        }
    }

    /// Raise (`raise = true`) or lower one process's priority
    /// by one GUI Priority +/- step (nice -/+ 5 on Unix, one
    /// priority class on Windows, never into Realtime). Same
    /// gate as [`Self::set_priority`]. The backend re-reads
    /// the current priority, so a stale preview cannot apply
    /// a stale target; already-at-the-limit and unreadable
    /// priority are honest backend refusals, audited like
    /// every other attempt. Previous/new nice are returned
    /// where readable so the host can step back to undo.
    pub fn step_priority(
        &mut self,
        pid: u32,
        expected_name: &str,
        raise: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<PriorityStep, String> {
        self.priority_gate("step_priority", pid, confirmed, now)?;
        let _identity = self.guard_target("step_priority", pid, expected_name, now)?;
        let direction = if raise { "raise" } else { "lower" };
        match (self.stepper)(pid, raise) {
            Ok((previous_nice, new_nice, message)) => {
                let previous_nice = previous_nice.filter(|n| (-20..=19).contains(n));
                let new_nice = new_nice.filter(|n| (-20..=19).contains(n));
                let message = crate::bounded::truncate_chars(&message, 512);
                let fmt_nice =
                    |n: Option<i32>| n.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into());
                self.log(
                    now,
                    "step_priority",
                    format!(
                        "stepped pid {pid} {expected_name:?} priority {direction} (nice {} -> {})",
                        fmt_nice(previous_nice),
                        fmt_nice(new_nice)
                    ),
                    true,
                    if raise {
                        "step priority down to undo"
                    } else {
                        "step priority up to undo (may need privilege)"
                    },
                );
                Ok(PriorityStep {
                    pid,
                    raise,
                    previous_nice,
                    new_nice,
                    message,
                })
            }
            Err(e) => {
                self.log(
                    now,
                    "step_priority",
                    format!("step_priority ({direction}) of pid {pid} {expected_name:?} failed"),
                    false,
                    "no state changed",
                );
                Err(crate::bounded::truncate_chars(&e, 512))
            }
        }
    }

    /// Deep inspection of one pid in the snapshot. Metadata
    /// under `can_read`; path-bearing fields only under
    /// `can_read_cmdline`, audited like a cmdline read.
    pub fn process_inspector(&mut self, pid: u32, now: i64) -> Result<InspectorSummary, String> {
        self.read_gate()?;
        let Some(row) = self.rows.iter().find(|r| r.proc.pid == pid) else {
            return Err(format!("pid {pid} is not in the latest snapshot"));
        };
        let name = row.proc.name.clone();
        let start_ticks = row.proc.start_ticks;
        let insp = (self.inspector)(pid);
        // The backend reads by bare pid; if the pid was reused
        // since the snapshot, the inspection belongs to a
        // different process and none of it (exe/cwd/fd paths
        // above all) may be disclosed under this row's name.
        // Unknown identity fields (empty/0) cannot disprove.
        if insp.available
            && ((!insp.name.is_empty() && insp.name != name)
                || (insp.start_ticks != 0 && start_ticks != 0 && insp.start_ticks != start_ticks))
        {
            self.log(
                now,
                "process_inspector",
                format!("refused inspection of pid {pid}: identity changed since snapshot"),
                false,
                "read-only",
            );
            return Err(format!(
                "pid {pid} changed identity since the snapshot; refusing to report a reused pid"
            ));
        }
        let paths_allowed = self.permissions.can_read_cmdline;
        if paths_allowed {
            self.log(
                now,
                "process_inspector",
                format!("inspected pid {pid} {name:?} including exe/cwd/fd targets"),
                true,
                "read-only",
            );
        }
        Ok(InspectorSummary {
            pid,
            available: insp.available,
            notes: insp.notes.clone(),
            summary: insp.summary_line(),
            exe: if paths_allowed {
                insp.exe.clone()
            } else {
                None
            },
            cwd: if paths_allowed {
                insp.cwd.clone()
            } else {
                None
            },
            wait_channel: insp.wait_channel.clone(),
            cgroup: insp.cgroup.clone(),
            affinity: insp.affinity.clone(),
            voluntary_ctx_switches: insp.voluntary_ctx_switches,
            nonvoluntary_ctx_switches: insp.nonvoluntary_ctx_switches,
            peak_rss_kb: insp.peak_rss_kb,
            pss_kb: insp.memory.pss_kb,
            uss_kb: insp.memory.uss_kb(),
            shared_kb: insp.memory.shared_kb(),
            swap_kb: insp.memory.swap_kb,
            blocked_signals: insp.signals.blocked.clone(),
            ignored_signals: insp.signals.ignored.clone(),
            caught_signals: insp.signals.caught.clone(),
            pending_signals: insp.signals.pending.clone(),
            threads: insp
                .threads
                .iter()
                .map(|t| (t.tid, t.name.clone(), t.state, t.cpu_time_secs()))
                .collect(),
            thread_total: insp.thread_total,
            threads_truncated: insp.threads_truncated,
            fd_kinds: insp
                .fd_kind_counts()
                .into_iter()
                .map(|(k, n)| (k.label(), n))
                .collect(),
            fds: if paths_allowed {
                insp.fds
                    .iter()
                    .map(|f| (f.fd, f.kind.label(), f.target.clone()))
                    .collect()
            } else {
                Vec::new()
            },
            fd_total: insp.fd_total,
            fds_truncated: insp.fds_truncated,
            limits: insp
                .limits
                .iter()
                .map(|l| {
                    (
                        l.name.clone(),
                        l.soft.clone(),
                        l.hard.clone(),
                        l.units.clone(),
                    )
                })
                .collect(),
        })
    }

    /// Toggle efficiency mode by exact pid+name. Same gate as
    /// [`Self::set_priority`]: `can_priority` (or `can_kill`),
    /// confirmation on every call, guarded target, audited.
    pub fn set_efficiency_mode(
        &mut self,
        pid: u32,
        expected_name: &str,
        enable: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<EfficiencyChange, String> {
        self.priority_gate("set_efficiency_mode", pid, confirmed, now)?;
        let _identity = self.guard_target("set_efficiency_mode", pid, expected_name, now)?;
        match (self.efficiency)(pid, enable) {
            Ok((previous_nice, message)) => {
                let previous_nice = previous_nice.filter(|n| (-20..=19).contains(n));
                let undo_note = match previous_nice {
                    Some(prev) => format!("set nice back to {prev} to undo (may need privilege)"),
                    None => "previous nice unknown; disable efficiency mode to undo".into(),
                };
                self.log(
                    now,
                    "set_efficiency_mode",
                    format!(
                        "efficiency mode {} for pid {pid} {expected_name:?} (was nice {})",
                        if enable { "on" } else { "off" },
                        previous_nice
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "unknown".into())
                    ),
                    true,
                    &undo_note,
                );
                Ok(EfficiencyChange {
                    pid,
                    enabled: enable,
                    previous_nice,
                    message: crate::bounded::truncate_chars(&message, 512),
                })
            }
            Err(e) => {
                self.log(
                    now,
                    "set_efficiency_mode",
                    format!("set_efficiency_mode of pid {pid} {expected_name:?} failed"),
                    false,
                    "no state changed",
                );
                Err(crate::bounded::truncate_chars(&e, 512))
            }
        }
    }

    /// Set CPU affinity by exact pid+name. Same gate as
    /// [`Self::set_priority`]. The CPU set is validated before
    /// the backend runs; the previous mask is captured where
    /// readable for undo.
    pub fn set_affinity(
        &mut self,
        pid: u32,
        expected_name: &str,
        cpus: &[u32],
        confirmed: bool,
        now: i64,
    ) -> Result<AffinityChange, String> {
        self.priority_gate("set_affinity", pid, confirmed, now)?;
        let cpus = match crate::validate_affinity(cpus) {
            Ok(c) => c,
            Err(e) => {
                self.log(
                    now,
                    "set_affinity",
                    format!("refused set_affinity of pid {pid}: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let _identity = self.guard_target("set_affinity", pid, expected_name, now)?;
        let previous_cpus = crate::process_affinity(pid);
        match (self.affinity)(pid, &cpus) {
            Ok(message) => {
                let undo_note = match &previous_cpus {
                    Some(prev) => format!(
                        "set affinity back to CPUs {} to undo",
                        crate::inspector::format_cpu_list(prev)
                    ),
                    None => "previous affinity unknown; no undo".into(),
                };
                self.log(
                    now,
                    "set_affinity",
                    format!(
                        "set pid {pid} {expected_name:?} affinity to CPUs {}",
                        crate::inspector::format_cpu_list(&cpus)
                    ),
                    true,
                    &undo_note,
                );
                Ok(AffinityChange {
                    pid,
                    cpus,
                    previous_cpus,
                    message: crate::bounded::truncate_chars(&message, 512),
                })
            }
            Err(e) => {
                self.log(
                    now,
                    "set_affinity",
                    format!("set_affinity of pid {pid} {expected_name:?} failed"),
                    false,
                    "no state changed",
                );
                Err(crate::bounded::truncate_chars(&e, 512))
            }
        }
    }

    /// Honest stub: name-only killing is ambiguous and refused.
    pub fn kill_by_name(&mut self, _name: &str, now: i64) -> Result<(), String> {
        self.log(
            now,
            "kill_by_name",
            "refused: kill by name is not available to agents".into(),
            false,
            "no state changed",
        );
        Err("not available to agents: kill by exact pid+name".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemInfo, ProcInfo};
    use std::sync::atomic::{AtomicU32, Ordering};

    fn proc(pid: u32, ppid: u32, name: &str, cmdline: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            name: name.into(),
            cmdline: cmdline.into(),
            user: "roshan".into(),
            uid: 1000,
            state: 'S',
            ticks: 500,
            rss_kb: 1024,
            vsize_kb: 4096,
            swap_kb: 0,
            threads: 2,
            start_ticks: pid as u64 * 1000,
            io_read_bytes: Some(4096),
            io_write_bytes: Some(8192),
            fd_count: Some(12),
            handle_count: None,
        }
    }

    fn snapshot() -> SystemSnapshot {
        SystemSnapshot {
            mem: MemInfo {
                total_kb: 16_000_000,
                avail_kb: 8_000_000,
                ..Default::default()
            },
            load: (0.5, 0.4, 0.3),
            uptime_secs: 3600,
            procs: vec![
                proc(1, 0, "init", "/sbin/init"),
                proc(
                    4242,
                    1,
                    "crabbyfiles",
                    "crabbyfiles --token secret-token-xyz",
                ),
                proc(4243, 1, "bash", "bash"),
                proc(99, 0, "kthreadd", "[kthreadd]"),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn default_grant_reads_metadata_without_cmdlines() {
        let mut api = AgentApi::new(snapshot(), AgentPermissions::default());
        let now = 1_700_000_100;
        let summary = api.system_summary().unwrap();
        assert_eq!(summary.process_count, 4);
        let rows = api
            .list_processes(None, SortKey::Pid, false, 10, now)
            .unwrap();
        assert!(rows.iter().all(|r| r.cmdline.is_empty()));
        // Search cannot probe cmdline contents without the grant.
        assert!(api
            .list_processes(Some("secret-token-xyz"), SortKey::Pid, false, 10, now)
            .unwrap()
            .is_empty());
        assert_eq!(
            api.list_processes(Some("crabby"), SortKey::Pid, false, 10, now)
                .unwrap()
                .len(),
            1
        );
        assert!(api.read_cmdline(4242, now).is_err());
        assert!(api.refresh(1.0, true, now).is_err());
        assert!(api
            .kill_process(4242, "crabbyfiles", KillSignal::Term, true, now)
            .is_err());
        assert!(api.audit().iter().all(|e| !e.ok));
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secret-token")));
    }

    #[test]
    fn cmdline_grant_audits_without_cmdline_in_detail() {
        let perms = AgentPermissions {
            can_read_cmdline: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms);
        let now = 1_700_000_100;
        let cmdline = api.read_cmdline(4242, now).unwrap();
        // Leap-4: even with the grant, credential-shaped
        // values are redacted and search cannot probe them.
        assert!(cmdline.contains("--token •••"), "{cmdline}");
        assert!(!cmdline.contains("secret-token-xyz"));
        let hits = api
            .list_processes(Some("secret-token-xyz"), SortKey::Pid, false, 10, now)
            .unwrap();
        assert_eq!(hits.len(), 0, "search must not oracle credential values");
        let hits = api
            .list_processes(Some("crabbyfiles"), SortKey::Pid, false, 10, now)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(api.audit().iter().all(|e| e.ok));
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secret-token")));
    }

    #[test]
    fn process_report_redacted_by_default_unredacted_gated_and_audited() {
        let now = 1_700_000_100;
        let mut api = AgentApi::new(snapshot(), AgentPermissions::default());
        let report = api.process_report(4242, false, now).unwrap();
        assert!(report.redacted);
        assert!(report.text.contains("crabbyfiles (pid 4242)"));
        assert!(!report.text.contains("secret-token-xyz"));
        assert!(!report.text.contains("command line:"));
        assert!(
            api.audit().is_empty(),
            "redacted report is an ordinary read"
        );
        // Unredacted without the cmdline grant: refused, audited.
        assert!(api.process_report(4242, true, now).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        assert!(api.process_report(31337, false, now).is_err());

        let perms = AgentPermissions {
            can_read_cmdline: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms);
        let report = api.process_report(4242, true, now).unwrap();
        assert!(!report.redacted);
        assert!(report.text.contains("command line: crabbyfiles --token"));
        // Credential-shaped values stay masked even unredacted,
        // and the audit detail never carries the cmdline.
        assert!(!report.text.contains("secret-token-xyz"));
        assert_eq!(api.audit().len(), 1);
        assert!(api.audit()[0].ok);
        assert!(!api.audit()[0].detail.contains("secret-token"));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "process_report" && a.allowed));
    }

    #[test]
    fn leap5_every_cmdline_read_is_audited_and_detail_withholds() {
        let perms = AgentPermissions {
            can_read_cmdline: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms);
        let now = 1_700_000_100;
        // No-query list includes cmdlines: audited.
        let rows = api
            .list_processes(None, SortKey::Pid, false, 10, now)
            .unwrap();
        assert!(rows.iter().any(|r| r.cmdline.contains("--token")));
        assert_eq!(api.audit().len(), 1);
        assert_eq!(api.audit()[0].action, "list_processes");
        // process_detail never carries cmdline (no audit
        // timestamp on that verb); read_cmdline is the path.
        let detail = api.process_detail(4242).unwrap();
        assert!(detail.cmdline.is_empty());
        assert_eq!(api.audit().len(), 1, "detail added no unaudited read");
    }

    #[test]
    fn kill_needs_grant_confirmation_and_exact_pid_name() {
        static KILLED: AtomicU32 = AtomicU32::new(0);
        let perms = AgentPermissions {
            can_kill: true,
            require_confirmation: false, // kill must still confirm
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms)
            .with_self_pid(7777)
            .with_killer(Box::new(|pid, _signal| {
                KILLED.store(pid, Ordering::SeqCst);
                Ok(format!("sent to {pid}"))
            }));
        let now = 1_700_000_100;
        // No confirmation, wrong name, unknown pid, pid 1,
        // kernel thread, self: all refused, killer never runs.
        assert!(api
            .kill_process(4242, "crabbyfiles", KillSignal::Term, false, now)
            .is_err());
        assert!(api
            .kill_process(4242, "bash", KillSignal::Term, true, now)
            .is_err());
        assert!(api
            .kill_process(4242, "CrabbyFiles", KillSignal::Term, true, now)
            .is_err());
        assert!(api
            .kill_process(5555, "ghost", KillSignal::Term, true, now)
            .is_err());
        assert!(api
            .kill_process(1, "init", KillSignal::Kill, true, now)
            .is_err());
        assert!(api
            .kill_process(99, "kthreadd", KillSignal::Kill, true, now)
            .is_err());
        assert!(api
            .kill_process(7777, "crabby-task-manager", KillSignal::Term, true, now)
            .is_err());
        assert_eq!(KILLED.load(Ordering::SeqCst), 0);
        // Exact pid+name with confirmation goes through.
        api.kill_process(4242, "crabbyfiles", KillSignal::Term, true, now)
            .unwrap();
        assert_eq!(KILLED.load(Ordering::SeqCst), 4242);
        assert!(api.kill_by_name("bash", now).is_err());
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secret-token")));
    }

    #[test]
    fn actions_catalog_marks_unavailable_verbs() {
        let api = AgentApi::new(snapshot(), AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(find("list_processes").allowed);
        assert!(find("list_startup_apps").allowed);
        for verb in ["health", "process_tree", "resource_summary"] {
            assert!(
                find(verb).allowed && !find(verb).requires_confirmation,
                "{verb}"
            );
        }
        assert!(!find("read_cmdline").allowed);
        assert!(!find("kill_process").allowed && find("kill_process").requires_confirmation);
        assert!(!find("kill_by_name").allowed);
        assert!(!find("start_process").allowed);
    }

    #[test]
    fn suspend_and_resume_share_kill_gate_and_exact_name() {
        use std::sync::Mutex;
        let signals: std::sync::Arc<Mutex<Vec<(u32, KillSignal)>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&signals);
        let perms = AgentPermissions {
            can_kill: true,
            require_confirmation: false, // suspend must still confirm
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms)
            .with_self_pid(7777)
            .with_killer(Box::new(move |pid, signal| {
                recorded.lock().unwrap().push((pid, signal));
                Ok(format!("sent {} to {pid}", signal.label()))
            }));
        let now = 1_700_000_100;
        assert!(api
            .suspend_process(4242, "crabbyfiles", false, now)
            .is_err());
        assert!(api.suspend_process(4242, "bash", true, now).is_err());
        assert!(api.suspend_process(1, "init", true, now).is_err());
        // kill_process refuses suspend/resume signals.
        assert!(api
            .kill_process(4242, "crabbyfiles", KillSignal::Stop, true, now)
            .is_err());
        assert!(signals.lock().unwrap().is_empty());
        api.suspend_process(4242, "crabbyfiles", true, now).unwrap();
        api.resume_process(4242, "crabbyfiles", true, now).unwrap();
        assert_eq!(
            *signals.lock().unwrap(),
            vec![(4242, KillSignal::Stop), (4242, KillSignal::Cont)]
        );
        // Without the grant both refuse.
        let mut denied = AgentApi::new(snapshot(), AgentPermissions::default());
        assert!(denied
            .suspend_process(4242, "crabbyfiles", true, now)
            .is_err());
    }

    #[test]
    fn set_priority_shares_kill_gate_and_captures_previous_nice() {
        use std::sync::Mutex;
        let calls: std::sync::Arc<Mutex<Vec<(u32, i32)>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&calls);
        let perms = AgentPermissions {
            can_kill: true,
            require_confirmation: false, // renice must still confirm
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms)
            .with_self_pid(7777)
            .with_renicer(Box::new(move |pid, nice| {
                recorded.lock().unwrap().push((pid, nice));
                Ok((Some(0), format!("reniced {pid} to {nice}")))
            }));
        let now = 1_700_000_100;
        // No confirmation, wrong name, unknown pid, pid 1, kernel
        // thread, out-of-range nice: refused, backend never runs.
        assert!(api
            .set_priority(4242, "crabbyfiles", 5, false, now)
            .is_err());
        assert!(api.set_priority(4242, "bash", 5, true, now).is_err());
        assert!(api.set_priority(5555, "ghost", 5, true, now).is_err());
        assert!(api.set_priority(1, "init", 5, true, now).is_err());
        assert!(api.set_priority(99, "kthreadd", 5, true, now).is_err());
        assert!(api
            .set_priority(4242, "crabbyfiles", 20, true, now)
            .is_err());
        assert!(api
            .set_priority(4242, "crabbyfiles", -21, true, now)
            .is_err());
        assert!(calls.lock().unwrap().is_empty());
        let change = api.set_priority(4242, "crabbyfiles", 5, true, now).unwrap();
        assert_eq!(change.previous_nice, Some(0));
        assert_eq!(change.nice, 5);
        assert_eq!(*calls.lock().unwrap(), vec![(4242, 5)]);
        // Without can_kill the verb refuses even confirmed.
        let mut ro = AgentApi::new(snapshot(), AgentPermissions::default());
        assert!(ro.set_priority(4242, "crabbyfiles", 5, true, now).is_err());
        let find = |api: &AgentApi| {
            api.actions()
                .into_iter()
                .find(|a| a.name == "set_priority")
                .unwrap()
        };
        assert!(find(&api).allowed && find(&api).requires_confirmation);
        assert!(!find(&ro).allowed);
    }

    #[test]
    fn separate_suspend_and_priority_grants_do_not_grant_kill() {
        use std::sync::Mutex;
        let now = 1_700_000_100;
        // can_suspend alone: suspend/resume work, kill and
        // priority verbs refuse, catalog says exactly that.
        let signals: std::sync::Arc<Mutex<Vec<(u32, KillSignal)>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&signals);
        let perms = AgentPermissions {
            can_suspend: true,
            require_confirmation: false, // still confirms per call
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms)
            .with_self_pid(7777)
            .with_killer(Box::new(move |pid, signal| {
                recorded.lock().unwrap().push((pid, signal));
                Ok(format!("sent {} to {pid}", signal.label()))
            }));
        api.suspend_process(4242, "crabbyfiles", true, now).unwrap();
        api.resume_process(4242, "crabbyfiles", true, now).unwrap();
        assert!(api
            .kill_process(4242, "crabbyfiles", KillSignal::Term, true, now)
            .is_err());
        assert!(api.set_priority(4242, "crabbyfiles", 5, true, now).is_err());
        assert!(api
            .step_priority(4242, "crabbyfiles", true, true, now)
            .is_err());
        assert_eq!(
            *signals.lock().unwrap(),
            vec![(4242, KillSignal::Stop), (4242, KillSignal::Cont)]
        );
        let find = |api: &AgentApi, name: &str| {
            api.actions().into_iter().find(|a| a.name == name).unwrap()
        };
        assert!(find(&api, "suspend_process").allowed);
        assert!(find(&api, "resume_process").allowed);
        assert!(find(&api, "resume_process").requires_confirmation);
        assert!(!find(&api, "kill_process").allowed);
        assert!(!find(&api, "set_priority").allowed);
        assert!(!find(&api, "step_priority").allowed);
        assert!(find(&api, "step_priority").requires_confirmation);
        // Every attempt above audited: 2 ok, 3 refused.
        assert_eq!(api.audit().len(), 5);
        assert_eq!(api.audit().iter().filter(|e| e.ok).count(), 2);

        // can_priority alone: set/step work, suspend/kill refuse.
        let perms = AgentPermissions {
            can_priority: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms)
            .with_self_pid(7777)
            .with_renicer(Box::new(|pid, nice| {
                Ok((Some(0), format!("reniced {pid} to {nice}")))
            }))
            .with_stepper(Box::new(|pid, raise| {
                Ok((
                    Some(0),
                    Some(if raise { -5 } else { 5 }),
                    format!("stepped {pid}"),
                ))
            }));
        api.set_priority(4242, "crabbyfiles", 5, true, now).unwrap();
        let step = api
            .step_priority(4242, "crabbyfiles", false, true, now)
            .unwrap();
        assert_eq!((step.previous_nice, step.new_nice), (Some(0), Some(5)));
        assert!(api.suspend_process(4242, "crabbyfiles", true, now).is_err());
        assert!(api.resume_process(4242, "crabbyfiles", true, now).is_err());
        assert!(api
            .kill_process(4242, "crabbyfiles", KillSignal::Kill, true, now)
            .is_err());
        assert!(find(&api, "set_priority").allowed && find(&api, "step_priority").allowed);
        assert!(!find(&api, "suspend_process").allowed);
        assert!(!find(&api, "resume_process").allowed);
        assert_eq!(api.audit().len(), 5);

        // can_kill implies both lesser grants (existing hosts).
        let perms = AgentPermissions {
            can_kill: true,
            ..Default::default()
        };
        let api = AgentApi::new(snapshot(), perms);
        for name in [
            "kill_process",
            "suspend_process",
            "resume_process",
            "set_priority",
            "step_priority",
        ] {
            let a = find(&api, name);
            assert!(a.allowed && a.requires_confirmation, "{name}");
        }
        // Default grant: none of them.
        let api = AgentApi::new(snapshot(), AgentPermissions::default());
        for name in [
            "suspend_process",
            "resume_process",
            "set_priority",
            "step_priority",
        ] {
            assert!(!find(&api, name).allowed, "{name}");
        }
    }

    #[test]
    fn step_priority_mirrors_kill_gate_and_audits_every_attempt() {
        use std::sync::Mutex;
        let calls: std::sync::Arc<Mutex<Vec<(u32, bool)>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&calls);
        let perms = AgentPermissions {
            can_priority: true,
            require_confirmation: false, // step must still confirm
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms)
            .with_self_pid(7777)
            .with_stepper(Box::new(move |pid, raise| {
                recorded.lock().unwrap().push((pid, raise));
                if pid == 4243 {
                    Err("already at the limit".into())
                } else {
                    Ok((Some(5), Some(0), format!("stepped {pid}")))
                }
            }));
        let now = 1_700_000_100;
        // No confirmation, wrong/case-mismatched name, unknown
        // pid, pid 0/1, kernel thread, self: refused, backend
        // never runs, each attempt audited.
        assert!(api
            .step_priority(4242, "crabbyfiles", true, false, now)
            .is_err());
        assert!(api.step_priority(4242, "bash", true, true, now).is_err());
        assert!(api
            .step_priority(4242, "CrabbyFiles", false, true, now)
            .is_err());
        assert!(api.step_priority(5555, "ghost", true, true, now).is_err());
        assert!(api.step_priority(0, "swapper", true, true, now).is_err());
        assert!(api.step_priority(1, "init", false, true, now).is_err());
        assert!(api.step_priority(99, "kthreadd", true, true, now).is_err());
        assert!(api
            .step_priority(7777, "crabby-task-manager", true, true, now)
            .is_err());
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(api.audit().len(), 8);
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.ok && e.action == "step_priority"));
        // Backend refusal (at limit) is audited, not faked.
        assert!(api.step_priority(4243, "bash", false, true, now).is_err());
        // Exact pid+name with confirmation goes through, both ways.
        let up = api
            .step_priority(4242, "crabbyfiles", true, true, now)
            .unwrap();
        assert!(up.raise);
        assert_eq!((up.previous_nice, up.new_nice), (Some(5), Some(0)));
        api.step_priority(4242, "crabbyfiles", false, true, now)
            .unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            vec![(4243, false), (4242, true), (4242, false)]
        );
        assert_eq!(api.audit().len(), 11);
        assert_eq!(api.audit().iter().filter(|e| e.ok).count(), 2);
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("secret-token")));
    }

    #[test]
    fn signal_and_priority_verbs_refuse_ancestors_of_self() {
        use std::sync::atomic::AtomicBool;
        static RAN: AtomicBool = AtomicBool::new(false);
        // 5000 -> 5001 (self) -> 5002; 4242 is unrelated.
        let snap = SystemSnapshot {
            procs: vec![
                proc(1, 0, "init", "/sbin/init"),
                proc(5000, 1, "shell", "shell"),
                proc(5001, 5000, "crabby-task-manager", "crabby-task-manager"),
                proc(5002, 5001, "child", "child"),
                proc(4242, 1, "crabbyfiles", "crabbyfiles"),
            ],
            ..Default::default()
        };
        let perms = AgentPermissions {
            can_kill: true,
            can_suspend: true,
            can_priority: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(snap, perms)
            .with_self_pid(5001)
            .with_killer(Box::new(|pid, _| {
                RAN.store(true, Ordering::SeqCst);
                Ok(format!("sent to {pid}"))
            }))
            .with_renicer(Box::new(|pid, nice| {
                RAN.store(true, Ordering::SeqCst);
                Ok((Some(0), format!("reniced {pid} to {nice}")))
            }))
            .with_stepper(Box::new(|pid, _raise| {
                RAN.store(true, Ordering::SeqCst);
                Ok((Some(0), Some(5), format!("stepped {pid}")))
            }));
        let now = 1_700_000_100;
        // Ancestor (5000) and grand-ancestor via init chain is
        // pid 1 (already refused); self refused too. All verbs.
        assert!(api
            .kill_process(5000, "shell", KillSignal::Term, true, now)
            .is_err());
        assert!(api.suspend_process(5000, "shell", true, now).is_err());
        assert!(api.resume_process(5000, "shell", true, now).is_err());
        assert!(api.set_priority(5000, "shell", 5, true, now).is_err());
        assert!(api.step_priority(5000, "shell", false, true, now).is_err());
        assert!(api
            .suspend_process(5001, "crabby-task-manager", true, now)
            .is_err());
        assert!(!RAN.load(Ordering::SeqCst), "no backend may run");
        assert_eq!(api.audit().len(), 6);
        assert!(api.audit().iter().all(|e| !e.ok));
        assert!(
            api.audit()
                .iter()
                .filter(|e| e.detail.contains("ancestor"))
                .count()
                >= 5
        );
        // A descendant and an unrelated process are not ancestors.
        api.suspend_process(5002, "child", true, now).unwrap();
        api.step_priority(4242, "crabbyfiles", false, true, now)
            .unwrap();
        assert!(RAN.load(Ordering::SeqCst));
    }

    #[test]
    fn kill_with_suspend_signal_is_refused_and_audited() {
        let perms = AgentPermissions {
            can_kill: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms).with_self_pid(7777);
        let now = 1_700_000_100;
        assert!(api
            .kill_process(4242, "crabbyfiles", KillSignal::Stop, true, now)
            .is_err());
        assert!(api
            .kill_process(4242, "crabbyfiles", KillSignal::Cont, true, now)
            .is_err());
        assert_eq!(api.audit().len(), 2);
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.ok && e.action == "kill_process"));
    }

    #[test]
    fn startup_apps_withhold_exec_without_cmdline_grant() {
        use crate::startup::{StartupEntry, StartupKind, StartupSource, StartupStatus};
        let scan = StartupScan {
            kind: StartupKind::XdgDesktop,
            entries: vec![StartupEntry {
                id: "sync.desktop".into(),
                name: "Sync Thing".into(),
                comment: "Keeps files in sync".into(),
                exec: "sync-thing --token secret-token-xyz".into(),
                icon: "sync-thing".into(),
                path: "/etc/xdg/autostart/sync.desktop".into(),
                source: StartupSource::System,
                kind: StartupKind::XdgDesktop,
                status: StartupStatus::Enabled,
                overrides_system: false,
                only_show_in: Vec::new(),
                not_show_in: Vec::new(),
            }],
            user_dir: "/home/u/.config/autostart".into(),
            system_dirs: vec!["/etc/xdg/autostart".into()],
            daemon_dirs: Vec::new(),
            supported: true,
            note: None,
        };
        let now = 1_700_000_200;
        let mut api =
            AgentApi::new(snapshot(), AgentPermissions::default()).with_startup_scan(scan.clone());
        let listed = api.list_startup_apps(now).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].enabled && listed[0].supported);
        assert_eq!(listed[0].kind, "XDG autostart");
        assert_eq!(listed[0].exec, "", "Exec is a command line: withheld");
        assert!(api.audit().is_empty(), "no cmdline read, no audit entry");
        // With the cmdline grant the Exec line is included + audited,
        // and the audit detail never carries the line itself.
        let perms = AgentPermissions {
            can_read_cmdline: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms).with_startup_scan(scan);
        let listed = api.list_startup_apps(now).unwrap();
        assert!(listed[0].exec.contains("sync-thing"));
        assert!(
            !listed[0].exec.contains("secret-token-xyz"),
            "Exec redacted"
        );
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].detail.contains("secret-token-xyz"));
        // Unsupported platform: one explaining row, not a fake empty list.
        let unsupported = StartupScan {
            supported: false,
            note: Some("no backend".into()),
            ..Default::default()
        };
        let mut api =
            AgentApi::new(snapshot(), AgentPermissions::default()).with_startup_scan(unsupported);
        let listed = api.list_startup_apps(now).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].supported);
        assert_eq!(listed[0].note.as_deref(), Some("no backend"));
        // No read grant: refused and audited.
        let perms = AgentPermissions {
            can_read: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms);
        assert!(api.list_startup_apps(now).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
    }

    #[test]
    fn health_tree_and_resource_verbs_are_read_gated_and_honest() {
        let mut api = AgentApi::new(snapshot(), AgentPermissions::default());
        let report = api.health(None).unwrap();
        assert!(report.assessable);
        // Stricter thresholds surface findings without acting.
        let strict = AlertThresholds {
            mem_pct: 10.0,
            ..Default::default()
        };
        let report = api.health(Some(strict)).unwrap();
        assert!(report.findings.iter().any(|f| f.code == "memory_high"));
        let tree = api.process_tree(4242).unwrap();
        assert_eq!(tree.subtree.pid, 4242);
        assert!(api.process_tree(999_999).is_err());
        // Injected facade with no resource state: unavailable,
        // rates None, never zero.
        let res = api.resource_summary().unwrap();
        assert!(!res.available);
        assert_eq!(res.rx_bps, None);
        assert!(res.net_reason.is_some());
        // Injected resource state is reported as-is.
        let mut tracker = ResourceTracker::new();
        let snap = ResourceSnapshot {
            net_source: CounterSource::UnsupportedPlatform,
            disk_source: CounterSource::UnsupportedPlatform,
            ..Default::default()
        };
        tracker.update(&snap, 1.0);
        let mut api =
            AgentApi::new(snapshot(), AgentPermissions::default()).with_resources(tracker, snap);
        let res = api.resource_summary().unwrap();
        assert_eq!(res.net_source, "unsupported");
        assert_eq!(res.read_bps, None);
        // No read grant: all three refuse.
        let perms = AgentPermissions {
            can_read: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(snapshot(), perms);
        assert!(api.health(None).is_err());
        assert!(api.process_tree(4242).is_err());
        assert!(api.resource_summary().is_err());
        assert!(api.usage_history(None, 10).is_err());
        assert!(api.history_series(10).is_err());
    }

    #[test]
    fn history_verbs_report_injected_and_unavailable_honestly() {
        // Injected facade, nothing injected: unavailable + note.
        let api = AgentApi::new(snapshot(), AgentPermissions::default());
        let h = api.usage_history(None, 10).unwrap();
        assert!(!h.available && h.note.is_some() && h.apps.is_empty());
        // Injected sample history: top consumer first, series bounded.
        let api = AgentApi::new(snapshot(), AgentPermissions::default())
            .with_history(crate::history::sample_history());
        let h = api.usage_history(None, 2).unwrap();
        assert!(h.available);
        assert_eq!(h.apps.len(), 2);
        assert_eq!(h.apps[0].name, "crabbyfiles");
        assert_eq!(h.gap_count, 1);
        let s = api.history_series(5).unwrap();
        assert_eq!(s.points.len(), 5);
        assert!(s.points.windows(2).all(|w| w[0].at_unix < w[1].at_unix));
        for verb in ["usage_history", "history_series"] {
            let info = api.actions().into_iter().find(|a| a.name == verb).unwrap();
            assert!(info.allowed && !info.requires_confirmation, "{verb}");
        }
    }
    #[test]
    fn leap4_audit_ring_and_input_caps() {
        let mut api = AgentApi::new(snapshot(), AgentPermissions::default());
        // Oversized expected_name refused before comparison,
        // audited, backend never reached.
        let huge = "x".repeat(MAX_AGENT_INPUT_CHARS + 1);
        let perms = AgentPermissions {
            can_kill: true,
            ..Default::default()
        };
        let mut killer_api = AgentApi::new(snapshot(), perms)
            .with_killer(Box::new(|_, _| panic!("backend must not be reached")));
        assert!(killer_api
            .kill_process(4242, &huge, KillSignal::Term, true, 1)
            .is_err());
        // Audit ring: bounded, drops counted, details bounded.
        for i in 0..(MAX_AUDIT_ENTRIES + 50) {
            let _ = api.kill_by_name(&"y".repeat(5_000), i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 50);
        assert!(api.audit().iter().all(|e| e.detail.chars().count() <= 513));
    }

    #[test]
    fn inspector_refuses_reused_pid_identity() {
        // Backend returns an inspection belonging to a different
        // process instance than the snapshot row (pid reused):
        // nothing may be disclosed under the row's name, even
        // with the cmdline grant.
        let backend = |pid: u32| ProcessInspection {
            pid,
            name: "someone-else".into(),
            start_ticks: 999_999,
            available: true,
            exe: Some("/home/u/secret".into()),
            ..ProcessInspection::default()
        };
        let mut api = AgentApi::new(
            snapshot(),
            AgentPermissions {
                can_read_cmdline: true,
                ..AgentPermissions::default()
            },
        )
        .with_inspector_backend(Box::new(backend));
        let err = api.process_inspector(4242, 1_700_000_200).unwrap_err();
        assert!(err.contains("reused pid"), "{err}");
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "process_inspector" && !e.ok));
    }

    #[test]
    fn inspector_paths_need_cmdline_grant() {
        let now = 1_700_000_200;
        let backend = |pid: u32| {
            let mut insp = ProcessInspection {
                pid,
                available: true,
                exe: Some("/usr/bin/app".into()),
                cwd: Some("/home/u/docs".into()),
                thread_total: 1,
                fd_total: 1,
                ..ProcessInspection::default()
            };
            insp.fds.push(crate::inspector::FdInfo {
                fd: 3,
                kind: crate::inspector::FdKind::File,
                target: "/home/u/docs/secret-plan.txt".into(),
            });
            insp
        };
        // Default grant: metadata yes, paths no, no audit entry.
        let mut api = AgentApi::new(snapshot(), AgentPermissions::default())
            .with_inspector_backend(Box::new(backend));
        let summary = api.process_inspector(4242, now).unwrap();
        assert!(summary.available);
        assert_eq!(summary.exe, None);
        assert!(summary.fds.is_empty());
        assert_eq!(summary.fd_kinds, vec![("file", 1)]);
        assert!(api.audit().is_empty());
        // Cmdline grant: paths flow and the read is audited,
        // without the path itself entering the audit detail.
        let perms = AgentPermissions {
            can_read_cmdline: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(snapshot(), perms).with_inspector_backend(Box::new(backend));
        let summary = api.process_inspector(4242, now).unwrap();
        assert_eq!(summary.exe.as_deref(), Some("/usr/bin/app"));
        assert_eq!(summary.fds.len(), 1);
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].detail.contains("secret-plan"));
        assert!(api.process_inspector(7777, now).is_err());
    }

    #[test]
    fn efficiency_and_affinity_share_priority_gate() {
        let now = 1_700_000_300;
        // No grant: refused before any backend runs.
        let mut api = AgentApi::new(snapshot(), AgentPermissions::default());
        assert!(api
            .set_efficiency_mode(4242, "crabbyfiles", true, true, now)
            .is_err());
        assert!(api
            .set_affinity(4242, "crabbyfiles", &[0, 1], true, now)
            .is_err());
        let perms = AgentPermissions {
            can_priority: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(snapshot(), perms)
            .with_efficiency_backend(Box::new(|pid, enable| {
                Ok((Some(0), format!("efficiency {enable} for {pid}")))
            }))
            .with_affinity_backend(Box::new(|pid, cpus| {
                Ok(format!("affinity {cpus:?} for {pid}"))
            }));
        // Confirmation still required on every call.
        assert!(api
            .set_efficiency_mode(4242, "crabbyfiles", true, false, now)
            .is_err());
        // Exact pid+name required.
        assert!(api.set_affinity(4242, "bash", &[0], true, now).is_err());
        // Empty affinity refused by validation.
        assert!(api
            .set_affinity(4242, "crabbyfiles", &[], true, now)
            .is_err());
        let change = api
            .set_efficiency_mode(4242, "crabbyfiles", true, true, now)
            .unwrap();
        assert!(change.enabled);
        assert_eq!(change.previous_nice, Some(0));
        let change = api
            .set_affinity(4242, "crabbyfiles", &[2, 0, 2], true, now)
            .unwrap();
        assert_eq!(change.cpus, vec![0, 2]);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in ["process_inspector", "set_efficiency_mode", "set_affinity"] {
            assert!(names.contains(&verb), "missing {verb}");
        }
    }
}
