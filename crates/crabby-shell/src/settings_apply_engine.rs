//! Transactional batch apply for Settings backend plans.
//!
//! Single-row apply already exists (`settings::system_plan_suffix`
//! executes one [`BackendPlan`] and renders an honest suffix).
//! What was missing is the multi-row story profiles, bundle
//! import, and "apply all" need:
//!
//! - **Ordered execution with dependencies**: a step may
//!   declare `depends_on` ids; steps run in topological order
//!   and a step whose dependency did not apply is skipped with
//!   that reason instead of running against a half-applied
//!   system (e.g. set Wi-Fi network only after radio on).
//! - **Confirmation aggregation**: plans flagged
//!   `confirmation_required` are collected up front so the UI
//!   asks once ("3 changes need confirmation") instead of
//!   prompting per row; unconfirmed gated steps are reported
//!   `NeedsConfirmation`, never silently run or dropped.
//! - **Verify-after-apply**: after a step applies, the engine
//!   re-reads the system and compares. Read-back checks are
//!   derived from the applied plan's own argv
//!   ([`read_back_checks`]: `gsettings set` -> `gsettings
//!   get`, `defaults write` -> `defaults read`, audio writes
//!   -> the same tool's volume/mute query, `lpoptions`
//!   default/options -> `lpstat -d` / `lpoptions` listing,
//!   radios -> `nmcli radio` / `rfkill list` parsed state,
//!   time zone/locale -> each tool's get form, display
//!   mode -> the `*` current mode in `xrandr --query`,
//!   Windows volume/brightness/culture -> the same fixed
//!   PowerShell templates in get mode, and the other stock
//!   tools with a query form); a step
//!   may instead carry
//!   an explicit `verify_key` for the caller-supplied
//!   verifier. A mismatch is reported `VerifyFailed` even
//!   though the command exited 0 (some tools exit 0 and
//!   change nothing). Plans with no derivable read-back apply
//!   unverified and say so (`verified: false`), never
//!   silently upgraded.
//! - **Rollback**: each step may carry an inverse plan. On
//!   failure, policy decides: stop and roll back everything
//!   already applied (reverse order), continue best-effort,
//!   or stop without rollback. Rollback outcomes are reported
//!   per step; a failed rollback is loud, never hidden.
//! - **Dry run**: full ordering/gating report, zero execution.
//! - **Journal**: every run appends bounded, redacted journal
//!   entries (ids + outcomes only, no values) that persist as
//!   plain text and reload tolerantly, so Settings can show
//!   "last applied 12 changes, 1 stored-only" honestly.
//!
//! Honesty contract unchanged: `Applied` only when a backend
//! actually ran and succeeded (and verified, when a verifier
//! is supplied). No telemetry, argv only via the existing
//! [`CommandRunner`] seam; tests inject [`MockRunner`].

use crate::settings::{Settings, Snapshot};
use crate::settings_backends::{execute_plan, ApplyOutcome, BackendPlan, CommandRunner};

pub const MAX_STEPS: usize = 128;
pub const MAX_JOURNAL_ENTRIES: usize = 512;
pub const MAX_ID_CHARS: usize = 96;

/// One change in a batch: the plan to run, optional inverse
/// for rollback, optional dependency ids, optional read-back
/// expectation key the verifier understands.
#[derive(Clone, Debug)]
pub struct ApplyStep {
    pub plan: BackendPlan,
    pub inverse: Option<BackendPlan>,
    pub depends_on: Vec<&'static str>,
    /// Key passed to the verifier after a successful run,
    /// e.g. "volume=60". None = no read-back for this step.
    pub verify_key: Option<String>,
}

impl ApplyStep {
    pub fn new(plan: BackendPlan) -> Self {
        Self {
            plan,
            inverse: None,
            depends_on: Vec::new(),
            verify_key: None,
        }
    }
    pub fn with_inverse(mut self, inverse: BackendPlan) -> Self {
        self.inverse = Some(inverse);
        self
    }
    pub fn depends_on(mut self, ids: &[&'static str]) -> Self {
        self.depends_on = ids.to_vec();
        self
    }
    pub fn verify(mut self, key: impl Into<String>) -> Self {
        self.verify_key = Some(key.into());
        self
    }
    pub fn id(&self) -> &'static str {
        self.plan.id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Stop at first failure, roll back applied steps.
    RollbackOnFailure,
    /// Stop at first failure, leave applied steps in place.
    StopOnFailure,
    /// Run everything runnable; report each outcome.
    BestEffort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchOptions {
    pub confirmed: bool,
    pub dry_run: bool,
    pub policy: FailurePolicy,
}

impl Default for BatchOptions {
    fn default() -> Self {
        Self {
            confirmed: false,
            dry_run: false,
            policy: FailurePolicy::RollbackOnFailure,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    Applied {
        via: &'static str,
        verified: bool,
    },
    StoredOnly {
        reason: String,
    },
    /// A multi-leg host surface applied some legs and refused
    /// or failed others; detail lists both, by name.
    Partial {
        detail: String,
    },
    NeedsConfirmation,
    /// Dependency did not apply; step never ran.
    SkippedDependency {
        dependency: &'static str,
    },
    /// Command succeeded but read-back disagreed.
    VerifyFailed {
        detail: String,
    },
    /// Applied, then rolled back after a later failure.
    RolledBack {
        via: &'static str,
    },
    /// Rollback was attempted and itself failed.
    RollbackFailed {
        reason: String,
    },
    /// Dry run: would run (or would be gated) as labelled.
    DryRun {
        gated: bool,
    },
    /// Never reached (earlier failure + stop policy).
    NotRun,
}

impl StepOutcome {
    pub fn applied(&self) -> bool {
        matches!(self, StepOutcome::Applied { .. })
    }
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            StepOutcome::StoredOnly { .. }
                | StepOutcome::VerifyFailed { .. }
                | StepOutcome::Partial { .. }
                | StepOutcome::RollbackFailed { .. }
        )
    }
    pub fn label(&self) -> String {
        match self {
            StepOutcome::Applied { via, verified } => {
                if *verified {
                    format!("applied via {via}, verified")
                } else {
                    format!("applied via {via}")
                }
            }
            StepOutcome::StoredOnly { reason } => format!("stored only ({reason})"),
            StepOutcome::Partial { detail } => format!("partially applied ({detail})"),
            StepOutcome::NeedsConfirmation => "needs confirmation".into(),
            StepOutcome::SkippedDependency { dependency } => {
                format!("skipped (dependency {dependency} did not apply)")
            }
            StepOutcome::VerifyFailed { detail } => format!("verify failed ({detail})"),
            StepOutcome::RolledBack { via } => format!("rolled back via {via}"),
            StepOutcome::RollbackFailed { reason } => format!("rollback failed ({reason})"),
            StepOutcome::DryRun { gated } => {
                if *gated {
                    "dry run (confirmation required)".into()
                } else {
                    "dry run".into()
                }
            }
            StepOutcome::NotRun => "not run".into(),
        }
    }
    fn journal_code(&self) -> &'static str {
        match self {
            StepOutcome::Applied { .. } => "applied",
            StepOutcome::StoredOnly { .. } => "stored",
            StepOutcome::Partial { .. } => "partial",
            StepOutcome::NeedsConfirmation => "needs-confirmation",
            StepOutcome::SkippedDependency { .. } => "skipped-dependency",
            StepOutcome::VerifyFailed { .. } => "verify-failed",
            StepOutcome::RolledBack { .. } => "rolled-back",
            StepOutcome::RollbackFailed { .. } => "rollback-failed",
            StepOutcome::DryRun { .. } => "dry-run",
            StepOutcome::NotRun => "not-run",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepReport {
    pub id: &'static str,
    pub label: String,
    pub outcome: StepOutcome,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchReport {
    /// Reports in execution (topological) order.
    pub steps: Vec<StepReport>,
    pub dry_run: bool,
}

impl BatchReport {
    pub fn applied_count(&self) -> usize {
        self.steps.iter().filter(|s| s.outcome.applied()).count()
    }
    pub fn verified_count(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::Applied { verified: true, .. }))
            .count()
    }
    pub fn failure_count(&self) -> usize {
        self.steps.iter().filter(|s| s.outcome.is_failure()).count()
    }
    pub fn needs_confirmation(&self) -> Vec<&'static str> {
        self.steps
            .iter()
            .filter(|s| s.outcome == StepOutcome::NeedsConfirmation)
            .map(|s| s.id)
            .collect()
    }
    pub fn all_applied(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|s| s.outcome.applied())
    }
    /// One-line honest summary for the Settings status bar.
    pub fn summary(&self) -> String {
        if self.dry_run {
            let gated = self
                .steps
                .iter()
                .filter(|s| matches!(s.outcome, StepOutcome::DryRun { gated: true }))
                .count();
            return format!(
                "Dry run: {} change{} planned, {} need confirmation",
                self.steps.len(),
                if self.steps.len() == 1 { "" } else { "s" },
                gated
            );
        }
        let applied = self.applied_count();
        let stored = self
            .steps
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::StoredOnly { .. }))
            .count();
        let gated = self.needs_confirmation().len();
        let rolled = self
            .steps
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::RolledBack { .. }))
            .count();
        let verified = self.verified_count();
        let mut parts = vec![if verified > 0 {
            format!("{applied} applied ({verified} verified)")
        } else {
            format!("{applied} applied")
        }];
        if stored > 0 {
            parts.push(format!("{stored} stored only"));
        }
        let partial = self
            .steps
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::Partial { .. }))
            .count();
        if partial > 0 {
            parts.push(format!("{partial} partially applied"));
        }
        if gated > 0 {
            parts.push(format!("{gated} need confirmation"));
        }
        if rolled > 0 {
            parts.push(format!("{rolled} rolled back"));
        }
        let failed = self.failure_count() - stored - partial;
        if failed > 0 {
            parts.push(format!("{failed} failed"));
        }
        parts.join(", ")
    }
}

/// Validation errors refuse the whole batch before anything
/// runs (a malformed batch must not half-apply).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchError {
    TooManySteps(usize),
    DuplicateId(&'static str),
    UnknownDependency {
        step: &'static str,
        dependency: &'static str,
    },
    DependencyCycle(Vec<&'static str>),
    IdTooLong(&'static str),
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BatchError::TooManySteps(n) => write!(f, "batch has {n} steps (max {MAX_STEPS})"),
            BatchError::DuplicateId(id) => write!(f, "duplicate step id {id}"),
            BatchError::UnknownDependency { step, dependency } => {
                write!(f, "step {step} depends on unknown {dependency}")
            }
            BatchError::DependencyCycle(ids) => {
                write!(f, "dependency cycle among {}", ids.join(", "))
            }
            BatchError::IdTooLong(id) => write!(f, "step id too long: {id}"),
        }
    }
}
impl std::error::Error for BatchError {}

/// Topological order (Kahn, stable by input order). Validates
/// size, duplicate ids, unknown dependencies, and cycles.
pub fn order_steps(steps: &[ApplyStep]) -> Result<Vec<usize>, BatchError> {
    if steps.len() > MAX_STEPS {
        return Err(BatchError::TooManySteps(steps.len()));
    }
    for (i, s) in steps.iter().enumerate() {
        if s.id().chars().count() > MAX_ID_CHARS {
            return Err(BatchError::IdTooLong(s.id()));
        }
        if steps[..i].iter().any(|o| o.id() == s.id()) {
            return Err(BatchError::DuplicateId(s.id()));
        }
        for dep in &s.depends_on {
            if !steps.iter().any(|o| o.id() == *dep) {
                return Err(BatchError::UnknownDependency {
                    step: s.id(),
                    dependency: dep,
                });
            }
        }
    }
    let mut order = Vec::with_capacity(steps.len());
    let mut done = vec![false; steps.len()];
    loop {
        let mut progressed = false;
        for i in 0..steps.len() {
            if done[i] {
                continue;
            }
            let ready = steps[i].depends_on.iter().all(|dep| {
                steps
                    .iter()
                    .position(|o| o.id() == *dep)
                    .map(|p| done[p])
                    .unwrap_or(false)
            });
            if ready {
                done[i] = true;
                order.push(i);
                progressed = true;
            }
        }
        if order.len() == steps.len() {
            return Ok(order);
        }
        if !progressed {
            let stuck: Vec<&'static str> = steps
                .iter()
                .enumerate()
                .filter(|(i, _)| !done[*i])
                .map(|(_, s)| s.id())
                .collect();
            return Err(BatchError::DependencyCycle(stuck));
        }
    }
}

/// Ids in this batch that will need confirmation, for the
/// single up-front prompt. Empty when already confirmed.
pub fn confirmation_needed(steps: &[ApplyStep], confirmed: bool) -> Vec<&'static str> {
    if confirmed {
        return Vec::new();
    }
    steps
        .iter()
        .filter(|s| {
            s.plan.confirmation_required
                || s.inverse
                    .as_ref()
                    .is_some_and(|inv| inv.confirmation_required)
        })
        .map(|s| s.id())
        .collect()
}

/// Execute a batch. Verification, in order: a step with an
/// explicit `verify_key` goes to the caller-supplied
/// `verifier` (Ok = matches, Err(detail) = mismatch); a step
/// without one is verified by read-back checks derived from
/// the applied alternative's argv ([`verify_plan`]) through
/// the same runner. Steps whose plan has no derivable
/// read-back apply with `verified: false`.
pub fn run_batch(
    runner: &dyn CommandRunner,
    steps: &[ApplyStep],
    options: BatchOptions,
    verifier: &dyn Fn(&str) -> Result<(), String>,
) -> Result<BatchReport, BatchError> {
    let order = order_steps(steps)?;
    let mut outcomes: Vec<Option<StepOutcome>> = vec![None; steps.len()];
    let mut applied_stack: Vec<usize> = Vec::new();
    let mut stopped = false;

    for &i in &order {
        let step = &steps[i];
        if stopped {
            outcomes[i] = Some(StepOutcome::NotRun);
            continue;
        }
        // Dependency gate: every dependency must have applied
        // (dry-run counts as satisfied for ordering purposes).
        let bad_dep = step.depends_on.iter().find(|dep| {
            let pos = steps.iter().position(|o| o.id() == **dep).unwrap();
            match &outcomes[pos] {
                Some(StepOutcome::Applied { .. }) => false,
                Some(StepOutcome::DryRun { .. }) => false,
                _ => true,
            }
        });
        if let Some(dep) = bad_dep {
            outcomes[i] = Some(StepOutcome::SkippedDependency { dependency: dep });
            if options.policy != FailurePolicy::BestEffort {
                stopped = true;
            }
            continue;
        }
        if options.dry_run {
            outcomes[i] = Some(StepOutcome::DryRun {
                gated: step.plan.confirmation_required && !options.confirmed,
            });
            continue;
        }
        let outcome = match execute_plan(runner, &step.plan, options.confirmed) {
            ApplyOutcome::Applied { via } => {
                // The command ran: record it for rollback
                // before verification, so a verify mismatch
                // (applied, but read-back disagrees) is rolled
                // back like any other failure instead of being
                // left in place while earlier steps revert.
                applied_stack.push(i);
                let verified = match &step.verify_key {
                    Some(key) => match verifier(key) {
                        Ok(()) => true,
                        Err(detail) => {
                            outcomes[i] = Some(StepOutcome::VerifyFailed { detail });
                            if options.policy != FailurePolicy::BestEffort {
                                stopped = true;
                            }
                            continue;
                        }
                    },
                    None => match verify_plan(runner, &step.plan, via) {
                        VerifyOutcome::Verified { .. } => true,
                        VerifyOutcome::Unverifiable { .. } => false,
                        VerifyOutcome::Mismatch { detail } => {
                            outcomes[i] = Some(StepOutcome::VerifyFailed { detail });
                            if options.policy != FailurePolicy::BestEffort {
                                stopped = true;
                            }
                            continue;
                        }
                    },
                };
                StepOutcome::Applied { via, verified }
            }
            ApplyOutcome::StoredOnly { reason } => StepOutcome::StoredOnly { reason },
            ApplyOutcome::NeedsConfirmation => StepOutcome::NeedsConfirmation,
        };
        let failed = outcome.is_failure();
        outcomes[i] = Some(outcome);
        if failed && options.policy != FailurePolicy::BestEffort {
            stopped = true;
        }
    }

    // Rollback: only when something failed and policy says so.
    // NeedsConfirmation/Skipped alone do not roll back (nothing
    // went wrong; the user simply has not confirmed yet).
    let any_failure = outcomes
        .iter()
        .flatten()
        .any(|o| o.is_failure() && !matches!(o, StepOutcome::StoredOnly { .. }))
        || outcomes
            .iter()
            .flatten()
            .any(|o| matches!(o, StepOutcome::VerifyFailed { .. }));
    let stored_only_failure = outcomes
        .iter()
        .flatten()
        .any(|o| matches!(o, StepOutcome::StoredOnly { .. }));
    if options.policy == FailurePolicy::RollbackOnFailure
        && !options.dry_run
        && (any_failure || stored_only_failure)
    {
        for &i in applied_stack.iter().rev() {
            let Some(inverse) = &steps[i].inverse else {
                continue; // no inverse known: leave, report stays Applied
            };
            match execute_plan(runner, inverse, options.confirmed) {
                ApplyOutcome::Applied { via } => {
                    outcomes[i] = Some(StepOutcome::RolledBack { via });
                }
                ApplyOutcome::StoredOnly { reason } => {
                    outcomes[i] = Some(StepOutcome::RollbackFailed { reason });
                }
                ApplyOutcome::NeedsConfirmation => {
                    outcomes[i] = Some(StepOutcome::RollbackFailed {
                        reason: "inverse plan needs confirmation".into(),
                    });
                }
            }
        }
    }

    Ok(BatchReport {
        steps: order
            .iter()
            .map(|&i| StepReport {
                id: steps[i].id(),
                label: steps[i].plan.label.clone(),
                outcome: outcomes[i].clone().unwrap_or(StepOutcome::NotRun),
            })
            .collect(),
        dry_run: options.dry_run,
    })
}

// ---------- read-back verification ----------

/// One re-read of the system after a write: run `argv`,
/// compare its stdout against the value the write claimed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadBackCheck {
    pub argv: Vec<String>,
    pub expect: ReadBackExpect,
    /// Human label, e.g. "gsettings org.gnome.desktop.session idle-delay".
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadBackExpect {
    /// Normalized stdout equals this (quotes / `uint32`
    /// prefixes / whitespace stripped on both sides).
    Exact(String),
    /// Whitespace-collapsed stdout contains this.
    Contains(String),
    /// One whitespace-separated token equals this exactly
    /// (`lpoptions` lists `key=value` tokens; a substring
    /// match would let `sides=one-sided` pass for a longer
    /// value that merely starts the same way).
    Token(String),
    /// Audio volume/mute re-read through the same tool that
    /// wrote it. Percent compares within the tool's
    /// quantization tolerance (hardware mixer steps rarely
    /// land on the exact percent); mute compares exactly.
    /// `None` fields are not checked (a mute-only write does
    /// not claim a volume).
    Volume {
        tool: VolumeTool,
        pct: Option<u8>,
        muted: Option<bool>,
    },
    /// `lpstat -d` names exactly this default destination
    /// (parsed, not substring: `Laser` must not pass when
    /// the default is `LaserJet`).
    DefaultPrinter(String),
    /// `nmcli radio` table: this field (`wifi`/`wwan`, or
    /// `airplane` = wifi off and wwan not on) reads `on`.
    /// Parsed, not substring: the table's `enabled` words
    /// appear in several columns.
    NmcliRadio { field: &'static str, on: bool },
    /// `rfkill list`: `kind` (`wlan`/`bluetooth`/`all`)
    /// soft-block state equals `blocked`. `all` requires
    /// every listed device to agree.
    Rfkill { kind: &'static str, blocked: bool },
    /// `xrandr --query`: `output`'s current (`*`) mode is
    /// `mode`. A merely-advertised mode does not pass.
    DisplayMode { output: String, mode: String },
}

/// Which audio tool's query output a volume read-back parses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeTool {
    Wpctl,
    PactlVolume,
    PactlMute,
    Amixer,
    Osascript,
    /// Windows CoreAudio get script prints `<pct> <True|False>`.
    WinPowerShell,
}

impl VolumeTool {
    /// Percent tolerance for the re-read. PipeWire/CoreAudio
    /// report the set value back near-exactly; PulseAudio
    /// raw steps and ALSA hardware steps quantize coarsely.
    fn pct_tolerance(self) -> i32 {
        match self {
            VolumeTool::Wpctl | VolumeTool::Osascript | VolumeTool::WinPowerShell => 1,
            VolumeTool::PactlVolume | VolumeTool::PactlMute | VolumeTool::Amixer => 2,
        }
    }
}

/// Parse a written volume argument: `60%` (wpctl/pactl/
/// amixer plans) or a bare fraction `0.60` (wpctl also
/// accepts it). Anything else (relative `5%+`, dB) is not
/// an absolute claim and derives no check.
fn parse_written_pct(text: &str) -> Option<u8> {
    if let Some(pct) = text.strip_suffix('%') {
        // Out-of-range claims derive no check: clamping 150%
        // to 100 would verify a write that never claimed 100.
        return pct
            .parse::<i64>()
            .ok()
            .filter(|v| (0..=100).contains(v))
            .map(|v| v as u8);
    }
    let frac: f64 = text.parse().ok()?;
    if (0.0..=1.0).contains(&frac) {
        Some((frac * 100.0).round() as u8)
    } else {
        None
    }
}

fn parse_written_mute(text: &str) -> Option<bool> {
    match text {
        "1" | "true" | "yes" | "on" | "mute" => Some(true),
        "0" | "false" | "no" | "off" | "unmute" => Some(false),
        _ => None,
    }
}

/// Does one audio query output agree with the written
/// volume/mute? Unparseable output never agrees.
fn volume_matches(tool: VolumeTool, pct: Option<u8>, muted: Option<bool>, stdout: &str) -> bool {
    use crate::settings_backends as backends;
    let (got_pct, got_muted): (Option<u8>, Option<bool>) = match tool {
        VolumeTool::Wpctl => match backends::parse_wpctl_volume(stdout) {
            Some((p, m)) => (Some(p), Some(m)),
            None => (None, None),
        },
        VolumeTool::PactlVolume => (
            stdout.split_whitespace().find_map(|t| {
                t.strip_suffix('%')
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| (0..=100).contains(v))
                    .map(|v| v as u8)
            }),
            None,
        ),
        VolumeTool::PactlMute => {
            let lower = stdout.to_ascii_lowercase();
            let m = if lower.contains("mute: yes") {
                Some(true)
            } else if lower.contains("mute: no") {
                Some(false)
            } else {
                None
            };
            (None, m)
        }
        VolumeTool::Amixer => match backends::parse_amixer_volume(stdout) {
            Some((p, m)) => (Some(p), Some(m)),
            None => (None, None),
        },
        VolumeTool::Osascript => {
            match crate::settings_backends_platform::parse_osascript_volume(stdout) {
                Some((p, m)) => (Some(p), Some(m)),
                None => (None, None),
            }
        }
        VolumeTool::WinPowerShell => {
            match crate::settings_backends_platform::parse_win_volume(stdout) {
                Some((p, m)) => (Some(p), Some(m)),
                None => (None, None),
            }
        }
    };
    if let Some(want) = pct {
        match got_pct {
            Some(got) if (i32::from(got) - i32::from(want)).abs() <= tool.pct_tolerance() => {}
            _ => return false,
        }
    }
    if let Some(want) = muted {
        if got_muted != Some(want) {
            return false;
        }
    }
    pct.is_some() || muted.is_some()
}

/// `lpstat -d` output -> default destination name.
/// `system default destination: NAME`, or `no system
/// default destination` (None). Locale variants that do
/// not parse return None, which never matches a claim.
fn parse_lpstat_default(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        if let Some((_, name)) = line.split_once("default destination:") {
            let name = name.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Read-back checks for one `lpoptions` write argv, or
/// None when the argv is not a form we can verify:
/// - `lpoptions -d NAME` -> `lpstat -d` names NAME.
/// - `lpoptions [-p PR] -o k=v [-o k2=v2]` -> the
///   `lpoptions [-p PR]` listing carries each `k=v` token.
fn lpoptions_checks(a: &[&str]) -> Option<Vec<ReadBackCheck>> {
    if a.first() != Some(&"lpoptions") {
        return None;
    }
    if let ["lpoptions", "-d", name] = a {
        if name.is_empty() || name.starts_with('-') {
            return None;
        }
        return Some(vec![ReadBackCheck {
            argv: argv(&["lpstat", "-d"]),
            expect: ReadBackExpect::DefaultPrinter((*name).into()),
            label: format!("lpstat default printer {name}"),
        }]);
    }
    let mut printer: Option<&str> = None;
    let mut options: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < a.len() {
        match a[i] {
            "-p" => {
                printer = Some(*a.get(i + 1)?);
                i += 2;
            }
            "-o" => {
                let opt = *a.get(i + 1)?;
                // Only key=value claims are verifiable; a
                // bare boolean option lists differently.
                if !opt.contains('=') {
                    return None;
                }
                options.push(opt);
                i += 2;
            }
            _ => return None,
        }
    }
    if options.is_empty() {
        return None;
    }
    let mut query = vec!["lpoptions".to_string()];
    if let Some(pr) = printer {
        query.push("-p".into());
        query.push(pr.into());
    }
    Some(
        options
            .iter()
            .map(|opt| ReadBackCheck {
                argv: query.clone(),
                expect: ReadBackExpect::Token((*opt).into()),
                label: format!("lpoptions {opt}"),
            })
            .collect(),
    )
}

/// Read-back check for one `osascript` volume write:
/// `-e 'set volume output volume N'` and/or
/// `-e 'set volume output muted true|false'`, verified by
/// `get volume settings`. Any other script in the argv
/// makes the whole step unverifiable (we do not verify a
/// claim we only partly understood).
fn osascript_volume_check(a: &[&str]) -> Option<ReadBackCheck> {
    if a.first() != Some(&"osascript") {
        return None;
    }
    let mut pct = None;
    let mut muted = None;
    let mut i = 1;
    while i < a.len() {
        if a[i] != "-e" {
            return None;
        }
        let script = a.get(i + 1)?.trim();
        if let Some(v) = script.strip_prefix("set volume output volume ") {
            pct = Some(
                u8::try_from(v.trim().parse::<i64>().ok()?)
                    .ok()
                    .filter(|p| *p <= 100)?,
            );
        } else if let Some(v) = script.strip_prefix("set volume output muted ") {
            muted = Some(parse_written_mute(v.trim())?);
        } else {
            return None;
        }
        i += 2;
    }
    if pct.is_none() && muted.is_none() {
        return None;
    }
    Some(ReadBackCheck {
        argv: argv(&["osascript", "-e", "get volume settings"]),
        expect: ReadBackExpect::Volume {
            tool: VolumeTool::Osascript,
            pct,
            muted,
        },
        label: "osascript output volume".into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    Verified {
        checks: usize,
    },
    /// No read-back derivable for this plan; applied claim
    /// stands unverified and the UI must not say "verified".
    Unverifiable {
        reason: String,
    },
    Mismatch {
        detail: String,
    },
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Normalize a tool's printed scalar for comparison:
/// `uint32 600` -> `600`, `'value'` -> `value`,
/// `true`/`false` stay, surrounding whitespace gone.
pub fn normalize_scalar(text: &str) -> String {
    let mut t = text.trim();
    for prefix in ["uint32 ", "int32 ", "uint64 ", "int64 ", "double "] {
        if let Some(rest) = t.strip_prefix(prefix) {
            t = rest.trim();
            break;
        }
    }
    let t = t
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .unwrap_or(t);
    t.trim().to_string()
}

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn nmcli_radio_matches(field: &str, on: bool, stdout: &str) -> bool {
    let st = crate::settings_backends::parse_nmcli_radio(stdout);
    let got = match field {
        "wifi" => st.wifi,
        "wwan" => st.wwan,
        "airplane" => st.airplane,
        _ => None,
    };
    got == Some(on)
}

fn rfkill_matches(kind: &str, blocked: bool, stdout: &str) -> bool {
    // Parse every block: `all` must hold for each device,
    // a named kind for its first device of that kind.
    let mut cur = "";
    let mut seen = false;
    for line in stdout.lines() {
        let l = line.trim();
        if l.contains(": wlan") || l.ends_with("Wireless LAN") {
            cur = "wlan";
        } else if l.contains(": bluetooth") || l.ends_with("Bluetooth") {
            cur = "bluetooth";
        } else if l.contains(':') && !l.starts_with("Soft") && !l.starts_with("Hard") {
            cur = "other";
        } else if let Some(v) = l.strip_prefix("Soft blocked:") {
            if kind == "all" || cur == kind {
                seen = true;
                if (v.trim() == "yes") != blocked {
                    return false;
                }
                if kind != "all" {
                    return true;
                }
            }
        }
    }
    seen
}

/// Current mode of `output` in `xrandr --query`: the mode
/// line carrying `*` inside that output's block.
fn xrandr_current_mode_is(output: &str, mode: &str, stdout: &str) -> bool {
    let mut in_output = false;
    for line in stdout.lines() {
        if !line.starts_with(char::is_whitespace) {
            in_output = line.split_whitespace().next() == Some(output);
            continue;
        }
        if in_output {
            let mut fields = line.split_whitespace();
            if fields.next() == Some(mode) && line.contains('*') {
                return true;
            }
        }
    }
    false
}

/// Read-back for one fixed-template PowerShell write.
/// Only the exact templates Crabby itself plans derive a
/// check (volume Set, WmiSetBrightness, Set-Culture);
/// any other script is unverifiable, never guessed at.
fn powershell_check(a: &[&str]) -> Option<ReadBackCheck> {
    use crate::settings_backends_platform as pb;
    if a.first() != Some(&"powershell") {
        return None;
    }
    let script = *a.last()?;
    if let Some(rest) = script.split("[CrabbyAudio]::Set(").nth(1) {
        // `60 / 100.0, $true) } else { ...`
        let pct: i64 = rest.split_whitespace().next()?.parse().ok()?;
        let muted = if rest.contains("$true") {
            true
        } else if rest.contains("$false") {
            false
        } else {
            return None;
        };
        return Some(ReadBackCheck {
            argv: pb::win_volume_get_argv(),
            expect: ReadBackExpect::Volume {
                tool: VolumeTool::WinPowerShell,
                pct: Some(u8::try_from(pct).ok().filter(|p| *p <= 100)?),
                muted: Some(muted),
            },
            label: "powershell CoreAudio volume".into(),
        });
    }
    if script.contains("WmiSetBrightness") {
        let pct: i64 = script
            .split("Brightness=")
            .nth(1)?
            .trim_end_matches(['}', ' '])
            .parse()
            .ok()?;
        return Some(ReadBackCheck {
            argv: pb::win_brightness_get_argv(),
            expect: ReadBackExpect::Exact(
                u8::try_from(pct).ok().filter(|p| *p <= 100)?.to_string(),
            ),
            label: "powershell WMI brightness".into(),
        });
    }
    if let Some(tag) = script.split("Set-Culture -CultureInfo ").nth(1) {
        let tag = tag.trim();
        if !pb::valid_locale_tag(tag) {
            return None;
        }
        return Some(ReadBackCheck {
            argv: pb::win_culture_get_argv(),
            expect: ReadBackExpect::Exact(tag.into()),
            label: "powershell Get-Culture".into(),
        });
    }
    None
}

/// Derive read-back checks from the argv steps of the
/// alternative that actually applied (`via`). Only stock
/// tools with a trustworthy query form derive checks;
/// anything else yields no check for that step (the step
/// then applies unverified, honestly). Derivation is pure
/// so every mapping is unit-tested without hardware.
pub fn read_back_checks(plan: &BackendPlan, via: &str) -> Vec<ReadBackCheck> {
    let Some((_, steps)) = plan.alternatives.iter().find(|(name, _)| *name == via) else {
        return Vec::new();
    };
    let mut checks = Vec::new();
    for step in steps {
        let a: Vec<&str> = step.iter().map(|s| s.as_str()).collect();
        // lpoptions option writes derive one check per
        // option; everything else derives at most one.
        if let Some(multi) = lpoptions_checks(&a) {
            for check in multi {
                if !checks.contains(&check) {
                    checks.push(check);
                }
            }
            continue;
        }
        let check = match a.as_slice() {
            ["gsettings", "set", schema, key, value] => Some(ReadBackCheck {
                argv: argv(&["gsettings", "get", schema, key]),
                expect: ReadBackExpect::Exact(normalize_scalar(value)),
                label: format!("gsettings {schema} {key}"),
            }),
            ["defaults", "write", domain, key, "-bool", value] => Some(ReadBackCheck {
                argv: argv(&["defaults", "read", domain, key]),
                // `defaults read` prints booleans as 1/0.
                expect: ReadBackExpect::Exact(
                    if matches!(*value, "true" | "yes" | "1") {
                        "1"
                    } else {
                        "0"
                    }
                    .into(),
                ),
                label: format!("defaults {domain} {key}"),
            }),
            ["defaults", "write", domain, key, "-int" | "-float" | "-string", value] => {
                Some(ReadBackCheck {
                    argv: argv(&["defaults", "read", domain, key]),
                    expect: ReadBackExpect::Exact(normalize_scalar(value)),
                    label: format!("defaults {domain} {key}"),
                })
            }
            ["defaults", "write", domain, key, value] => Some(ReadBackCheck {
                argv: argv(&["defaults", "read", domain, key]),
                expect: ReadBackExpect::Exact(normalize_scalar(value)),
                label: format!("defaults {domain} {key}"),
            }),
            ["powerprofilesctl", "set", profile] => Some(ReadBackCheck {
                argv: argv(&["powerprofilesctl", "get"]),
                expect: ReadBackExpect::Exact((*profile).into()),
                label: "powerprofilesctl profile".into(),
            }),
            ["bluetoothctl", "discoverable", state] => Some(ReadBackCheck {
                argv: argv(&["bluetoothctl", "show"]),
                expect: ReadBackExpect::Contains(
                    if *state == "on" {
                        "Discoverable: yes"
                    } else {
                        "Discoverable: no"
                    }
                    .into(),
                ),
                label: "bluetoothctl discoverable".into(),
            }),
            ["blueutil", "--discoverable", state] => Some(ReadBackCheck {
                argv: argv(&["blueutil", "--discoverable"]),
                expect: ReadBackExpect::Exact((*state).into()),
                label: "blueutil discoverable".into(),
            }),
            ["nmcli", "connection", "modify", conn, "connection.metered", value] => {
                Some(ReadBackCheck {
                    argv: argv(&[
                        "nmcli",
                        "-g",
                        "connection.metered",
                        "connection",
                        "show",
                        conn,
                    ]),
                    expect: ReadBackExpect::Exact((*value).into()),
                    label: format!("nmcli {conn} connection.metered"),
                })
            }
            ["localectl", "set-x11-keymap", layout] => Some(ReadBackCheck {
                argv: argv(&["localectl", "status"]),
                expect: ReadBackExpect::Contains(format!("X11 Layout: {layout}")),
                label: "localectl X11 layout".into(),
            }),
            ["localectl", "set-locale", locale] => Some(ReadBackCheck {
                argv: argv(&["localectl", "status"]),
                // Plan argv is `LANG=en_US.UTF-8`; status
                // prints `System Locale: LANG=en_US.UTF-8`.
                expect: ReadBackExpect::Contains(format!("System Locale: {locale}")),
                label: "localectl locale".into(),
            }),
            ["xset", "dpms", _standby, _suspend, off] => Some(ReadBackCheck {
                argv: argv(&["xset", "q"]),
                // `xset q` prints "Standby: 0 Suspend: 0 Off: N"
                // (whitespace-collapsed before comparing).
                expect: ReadBackExpect::Contains(format!("Off: {off}")),
                label: "xset dpms off timeout".into(),
            }),
            ["pmset", "-a", key @ ("sleep" | "displaysleep" | "lowpowermode"), value] => {
                Some(ReadBackCheck {
                    argv: argv(&["pmset", "-g"]),
                    expect: ReadBackExpect::Contains(format!("{key} {value}")),
                    label: format!("pmset {key}"),
                })
            }
            ["wpctl", "set-volume", sink, volume] => {
                parse_written_pct(volume).map(|pct| ReadBackCheck {
                    argv: argv(&["wpctl", "get-volume", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::Wpctl,
                        pct: Some(pct),
                        muted: None,
                    },
                    label: format!("wpctl volume {sink}"),
                })
            }
            ["wpctl", "set-mute", sink, state] => {
                parse_written_mute(state).map(|muted| ReadBackCheck {
                    argv: argv(&["wpctl", "get-volume", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::Wpctl,
                        pct: None,
                        muted: Some(muted),
                    },
                    label: format!("wpctl mute {sink}"),
                })
            }
            ["pactl", "set-sink-volume", sink, volume] => {
                parse_written_pct(volume).map(|pct| ReadBackCheck {
                    argv: argv(&["pactl", "get-sink-volume", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::PactlVolume,
                        pct: Some(pct),
                        muted: None,
                    },
                    label: format!("pactl volume {sink}"),
                })
            }
            ["pactl", "set-sink-mute", sink, state] => {
                parse_written_mute(state).map(|muted| ReadBackCheck {
                    argv: argv(&["pactl", "get-sink-mute", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::PactlMute,
                        pct: None,
                        muted: Some(muted),
                    },
                    label: format!("pactl mute {sink}"),
                })
            }
            ["amixer", "sset", control, volume] => {
                parse_written_pct(volume).map(|pct| ReadBackCheck {
                    argv: argv(&["amixer", "sget", control]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::Amixer,
                        pct: Some(pct),
                        muted: None,
                    },
                    label: format!("amixer volume {control}"),
                })
            }
            ["amixer", "sset", control, volume, state] => {
                match (parse_written_pct(volume), parse_written_mute(state)) {
                    (Some(pct), Some(muted)) => Some(ReadBackCheck {
                        argv: argv(&["amixer", "sget", control]),
                        expect: ReadBackExpect::Volume {
                            tool: VolumeTool::Amixer,
                            pct: Some(pct),
                            muted: Some(muted),
                        },
                        label: format!("amixer volume {control}"),
                    }),
                    _ => None,
                }
            }
            ["osascript", ..] => osascript_volume_check(&a),
            ["powercfg", "/SETACVALUEINDEX" | "/SETDCVALUEINDEX", scheme, sub, setting, value] => {
                value.parse::<u32>().ok().map(|v| ReadBackCheck {
                    argv: argv(&["powercfg", "/QUERY", scheme, sub, setting]),
                    // Query prints "Current AC Power Setting
                    // Index: 0x00000001" (and the DC twin).
                    expect: ReadBackExpect::Contains(format!("0x{v:08x}")),
                    label: format!("powercfg {setting}"),
                })
            }
            ["nmcli", "radio", field @ ("wifi" | "bluetooth"), state] => {
                // nmcli has no bluetooth column in `nmcli
                // radio` on older versions; wifi is parsed,
                // bluetooth derives no check (honest).
                if *field == "wifi" {
                    Some(ReadBackCheck {
                        argv: argv(&["nmcli", "radio"]),
                        expect: ReadBackExpect::NmcliRadio {
                            field: "wifi",
                            on: *state == "on",
                        },
                        label: "nmcli radio wifi".into(),
                    })
                } else {
                    None
                }
            }
            ["nmcli", "radio", "all", state] => Some(ReadBackCheck {
                argv: argv(&["nmcli", "radio"]),
                expect: ReadBackExpect::NmcliRadio {
                    field: "airplane",
                    // Airplane on = radios off.
                    on: *state == "off",
                },
                label: "nmcli radio airplane".into(),
            }),
            ["rfkill", action @ ("block" | "unblock"), kind @ ("wlan" | "bluetooth" | "all")] => {
                Some(ReadBackCheck {
                    argv: argv(&["rfkill", "list"]),
                    expect: ReadBackExpect::Rfkill {
                        kind: match *kind {
                            "wlan" => "wlan",
                            "bluetooth" => "bluetooth",
                            _ => "all",
                        },
                        blocked: *action == "block",
                    },
                    label: format!("rfkill {kind}"),
                })
            }
            ["timedatectl", "set-timezone", zone] => Some(ReadBackCheck {
                argv: argv(&["timedatectl", "show"]),
                expect: ReadBackExpect::Contains(format!("Timezone={zone}")),
                label: "timedatectl timezone".into(),
            }),
            ["tzutil", "/s", zone] => Some(ReadBackCheck {
                argv: argv(&["tzutil", "/g"]),
                expect: ReadBackExpect::Exact((*zone).into()),
                label: "tzutil timezone".into(),
            }),
            ["systemsetup", "-settimezone", zone] => Some(ReadBackCheck {
                argv: argv(&["systemsetup", "-gettimezone"]),
                expect: ReadBackExpect::Contains(format!("Time Zone: {zone}")),
                label: "systemsetup timezone".into(),
            }),
            ["networksetup", "-setairportpower", dev, state] => Some(ReadBackCheck {
                argv: argv(&["networksetup", "-getairportpower", dev]),
                expect: ReadBackExpect::Contains(
                    if *state == "on" { ": On" } else { ": Off" }.into(),
                ),
                label: format!("networksetup airport power {dev}"),
            }),
            ["blueutil", "--power", state] => Some(ReadBackCheck {
                argv: argv(&["blueutil", "--power"]),
                expect: ReadBackExpect::Exact((*state).into()),
                label: "blueutil power".into(),
            }),
            ["xdg-mime", "default", desktop, mime] => Some(ReadBackCheck {
                argv: argv(&["xdg-mime", "query", "default", mime]),
                expect: ReadBackExpect::Exact((*desktop).into()),
                label: format!("xdg-mime default {mime}"),
            }),
            ["duti", "-s", bundle, scheme] => Some(ReadBackCheck {
                argv: argv(&["duti", "-x", scheme]),
                // `duti -x http` prints name/path/bundle-id
                // lines; the bundle id line must appear.
                expect: ReadBackExpect::Contains((*bundle).into()),
                label: format!("duti {scheme} handler"),
            }),
            ["defaults", "write", domain, key, "-array", value] => Some(ReadBackCheck {
                argv: argv(&["defaults", "read", domain, key]),
                expect: ReadBackExpect::Contains((*value).into()),
                label: format!("defaults {domain} {key}"),
            }),
            ["powercfg", "/change", kind, minutes] => {
                // standby/monitor timeouts, AC and DC: query
                // the matching setting; value is seconds hex.
                let mapped = match *kind {
                    "standby-timeout-ac" | "standby-timeout-dc" => {
                        Some(("SUB_SLEEP", "STANDBYIDLE"))
                    }
                    "monitor-timeout-ac" | "monitor-timeout-dc" => Some(("SUB_VIDEO", "VIDEOIDLE")),
                    _ => None,
                };
                match (mapped, minutes.parse::<u32>()) {
                    (Some((sub, setting)), Ok(mins)) => Some(ReadBackCheck {
                        argv: argv(&["powercfg", "/QUERY", "SCHEME_CURRENT", sub, setting]),
                        expect: ReadBackExpect::Contains(format!("0x{:08x}", mins * 60)),
                        label: format!(
                            "powercfg {}",
                            kind.trim_end_matches("-ac").trim_end_matches("-dc")
                        ),
                    }),
                    _ => None,
                }
            }
            ["xrandr", "--output", output, "--mode", mode, ..] => Some(ReadBackCheck {
                argv: argv(&["xrandr", "--query"]),
                expect: ReadBackExpect::DisplayMode {
                    output: (*output).into(),
                    mode: (*mode).into(),
                },
                label: format!("xrandr {output} mode"),
            }),
            ["powershell", ..] => powershell_check(&a),
            _ => None,
        };
        if let Some(check) = check {
            // AC+DC powercfg writes derive the same query;
            // run it once.
            if !checks.contains(&check) {
                checks.push(check);
            }
        }
    }
    checks
}

/// Run the derived read-back checks for an applied plan.
/// A check whose tool cannot run or exits non-zero is a
/// mismatch, not a pass: the write claimed success through
/// that same tool, so its silence proves nothing.
pub fn verify_plan(runner: &dyn CommandRunner, plan: &BackendPlan, via: &str) -> VerifyOutcome {
    let checks = read_back_checks(plan, via);
    if checks.is_empty() {
        return VerifyOutcome::Unverifiable {
            reason: format!("no read-back query for {via}"),
        };
    }
    for check in &checks {
        let out = match runner.run(&check.argv) {
            Ok(out) if out.success => out,
            Ok(out) => {
                return VerifyOutcome::Mismatch {
                    detail: format!(
                        "read-back {} failed: {}",
                        check.label,
                        out.stderr.trim().lines().next().unwrap_or("non-zero exit")
                    ),
                };
            }
            Err(e) => {
                return VerifyOutcome::Mismatch {
                    detail: format!("read-back {} unavailable ({e})", check.label),
                };
            }
        };
        let matched = match &check.expect {
            ReadBackExpect::Exact(want) => normalize_scalar(&out.stdout) == *want,
            ReadBackExpect::Contains(want) => collapse_ws(&out.stdout).contains(want.as_str()),
            ReadBackExpect::Token(want) => {
                out.stdout.split_whitespace().any(|t| t == want.as_str())
            }
            ReadBackExpect::Volume { tool, pct, muted } => {
                volume_matches(*tool, *pct, *muted, &out.stdout)
            }
            ReadBackExpect::DefaultPrinter(want) => {
                parse_lpstat_default(&out.stdout).as_deref() == Some(want.as_str())
            }
            ReadBackExpect::NmcliRadio { field, on } => {
                nmcli_radio_matches(field, *on, &out.stdout)
            }
            ReadBackExpect::Rfkill { kind, blocked } => rfkill_matches(kind, *blocked, &out.stdout),
            ReadBackExpect::DisplayMode { output, mode } => {
                xrandr_current_mode_is(output, mode, &out.stdout)
            }
        };
        if !matched {
            let got = collapse_ws(&out.stdout);
            let got: String = got.chars().take(80).collect();
            return VerifyOutcome::Mismatch {
                detail: format!("read back {} = {got:?}", check.label),
            };
        }
    }
    VerifyOutcome::Verified {
        checks: checks.len(),
    }
}

// ---------- journal ----------

/// One journal line: when, which step, what happened. Ids and
/// outcome codes only — never values, never argv.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub at_unix: i64,
    pub step_id: String,
    pub code: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyJournal {
    pub entries: Vec<JournalEntry>,
}

impl ApplyJournal {
    pub fn record(&mut self, report: &BatchReport, at_unix: i64) {
        if report.dry_run || at_unix < 0 {
            return; // dry runs are not history; epochs are non-negative
        }
        // Only the newest MAX entries survive; a forged huge
        // report must not be copied whole first.
        let skip = (self.entries.len() + report.steps.len()).saturating_sub(MAX_JOURNAL_ENTRIES);
        let mut seen = 0usize;
        for s in &report.steps {
            seen += 1;
            if seen <= skip.saturating_sub(self.entries.len()) {
                continue;
            }
            self.entries.push(JournalEntry {
                at_unix,
                step_id: s.id.to_string(),
                code: s.outcome.journal_code(),
            });
        }
        if self.entries.len() > MAX_JOURNAL_ENTRIES {
            let drop = self.entries.len() - MAX_JOURNAL_ENTRIES;
            self.entries.drain(..drop);
        }
    }
    /// `at\tid\tcode` lines, newest last.
    pub fn to_text(&self) -> String {
        // Only entries the strict parser would accept are
        // written: a forged id/code must not inject lines.
        self.entries
            .iter()
            .filter(|e| {
                e.at_unix >= 0
                    && !e.step_id.is_empty()
                    && e.step_id.chars().count() <= MAX_ID_CHARS
                    && e.step_id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    && matches!(
                        e.code,
                        // No "dry-run" (proof25): dry runs are
                        // never journaled.
                        "applied"
                            | "stored"
                            | "partial"
                            | "needs-confirmation"
                            | "skipped-dependency"
                            | "verify-failed"
                            | "rolled-back"
                            | "rollback-failed"
                            | "not-run"
                    )
            })
            .map(|e| format!("{}\t{}\t{}\n", e.at_unix, e.step_id, e.code))
            .collect()
    }
    /// Tolerant reload: malformed lines skipped, bounded.
    pub fn from_text(text: &str) -> Self {
        let mut entries = Vec::new();
        // Scan every line (callers bound the bytes): a junk
        // prefix must not hide the newest real entries.
        for line in text.lines() {
            // Exactly `at\tid\tcode`: extra fields or padded
            // ids are not our format and must not forge an
            // outcome for a real step id.
            let parts: Vec<&str> = line.split('\t').collect();
            let [at, id, code] = parts.as_slice() else {
                continue;
            };
            // Canonical non-negative epoch only (proof25).
            let canonical = !at.is_empty()
                && at.bytes().all(|b| b.is_ascii_digit())
                && (at.len() == 1 || !at.starts_with('0'));
            if !canonical {
                continue;
            }
            let Ok(at_unix) = at.parse::<i64>() else {
                continue;
            };
            if id.is_empty()
                || id.chars().count() > MAX_ID_CHARS
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                continue;
            }
            let code: &'static str = match *code {
                "applied" => "applied",
                "stored" => "stored",
                "partial" => "partial",
                "needs-confirmation" => "needs-confirmation",
                "skipped-dependency" => "skipped-dependency",
                "verify-failed" => "verify-failed",
                "rolled-back" => "rolled-back",
                "rollback-failed" => "rollback-failed",
                "not-run" => "not-run",
                _ => continue,
            };
            entries.push(JournalEntry {
                at_unix,
                step_id: id.to_string(),
                code,
            });
            if entries.len() > MAX_JOURNAL_ENTRIES * 2 {
                entries.drain(..MAX_JOURNAL_ENTRIES);
            }
        }
        if entries.len() > MAX_JOURNAL_ENTRIES {
            entries.drain(..entries.len() - MAX_JOURNAL_ENTRIES);
        }
        Self { entries }
    }
    /// Last outcome code recorded for a step id.
    pub fn last_outcome(&self, step_id: &str) -> Option<&'static str> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.step_id == step_id)
            .map(|e| e.code)
    }
    pub fn summary(&self) -> String {
        if self.entries.is_empty() {
            return "No settings batches applied yet".into();
        }
        let applied = self.entries.iter().filter(|e| e.code == "applied").count();
        format!(
            "{} journal entries, {} applied, last at {}",
            self.entries.len(),
            applied,
            self.entries.last().map(|e| e.at_unix).unwrap_or(0)
        )
    }
}

// ---------- host wiring: profile apply + bundle import ----------

/// Config-document key -> system-plan row id, for every key
/// whose change has a backend plan. Keys not listed are
/// stored preferences (theme, accent, ...) or handled by
/// their own effect path (volume/brightness/radios); the
/// batch engine must not claim them.
pub fn row_id_for_config_key(key: &str) -> Option<&'static str> {
    Some(match key {
        "power.sleep_min" => "power.sleep",
        "power.screen_off_min" => "power.screen_off",
        "time.language" => "time.language",
        "time.keyboard_layout" => "time.keyboard_layout",
        "display.night_light" => "display.night_light",
        "sound.system_sounds" => "sound.system_sounds",
        "network.metered" => "network.metered",
        "power.battery_saver" => "power.battery_saver",
        "bluetooth.discoverable" => "bluetooth.discoverable",
        "printers.duplex" => "printers.duplex",
        "printers.color" => "printers.color",
        "power.lid_action" => "power.lid_action",
        "accounts.lock_after_min" => "accounts.lock_after",
        "accounts.require_password_on_wake" => "accounts.require_password_on_wake",
        "privacy.location" => "privacy.location",
        "accessibility.reduce_motion" => "accessibility.reduce_motion",
        "accessibility.large_cursor" => "accessibility.large_cursor",
        "accessibility.sticky_keys" => "accessibility.sticky_keys",
        "accessibility.screen_reader" => "accessibility.screen_reader",
        _ => return None,
    })
}

/// Steps for a whole-document change (profile apply, bundle
/// import): one step per changed key that has a backend
/// plan, built from the NEW settings, with the inverse built
/// from the OLD settings for rollback. Keys whose value
/// cannot form a safe plan are returned in `unplannable`
/// (id + reason) so the caller reports them stored-only
/// instead of dropping them silently. Duplicate row ids
/// (two keys mapping to one row) collapse to one step.
pub fn steps_for_config_change(
    snap: &Snapshot,
    old: &Settings,
    new: &Settings,
    changed_keys: &[String],
) -> (Vec<ApplyStep>, Vec<(&'static str, String)>) {
    let mut steps: Vec<ApplyStep> = Vec::new();
    let mut unplannable: Vec<(&'static str, String)> = Vec::new();
    for key in changed_keys {
        let Some(row_id) = row_id_for_config_key(key) else {
            continue;
        };
        if steps.iter().any(|s| s.id() == row_id) || unplannable.iter().any(|(id, _)| *id == row_id)
        {
            continue;
        }
        match crate::settings::system_plan_for(snap, new, row_id) {
            Ok(Some(mut plan)) => {
                // Step identity is the row id, whatever the
                // platform planner labelled its plan.
                plan.id = row_id;
                let inverse = crate::settings::system_plan_for(snap, old, row_id)
                    .ok()
                    .flatten()
                    .map(|mut inv| {
                        inv.id = row_id;
                        inv
                    });
                let mut step = ApplyStep::new(plan);
                if let Some(inv) = inverse {
                    step = step.with_inverse(inv);
                }
                steps.push(step);
            }
            Ok(None) => {}
            Err(reason) => unplannable.push((row_id, reason)),
        }
    }
    (steps, unplannable)
}

/// Run the batch for a whole-document change and fold
/// unplannable keys into the report as stored-only steps, so
/// the summary the UI shows covers every system change the
/// document asked for. Policy is the caller's: hosts that
/// already committed the config document use BestEffort (a
/// rollback would desync system from stored config); the
/// dry-run preview uses the same steps with `dry_run`.
/// Host-executor surface a changed config key belongs to, if
/// any: extension overrides (`ext.<module>.*`) and the core
/// host-surface keys. One batch step per surface, however many
/// of its keys changed.
pub fn host_module_for_config_key(key: &str) -> Option<&'static str> {
    if let Some(rest) = key.strip_prefix("ext.") {
        let module = rest.split('.').next()?;
        // Apps extension keys (uninstall picker, agent toggle)
        // do not change host defaults/startup by themselves.
        if module == "apps" {
            return None;
        }
        return crate::settings_registry::HOST_MODULES
            .iter()
            .copied()
            .find(|m| *m == module);
    }
    Some(match key {
        "privacy.microphone" | "privacy.camera" | "privacy.activity_history" => "privacy_security",
        "storage.sense" | "storage.cleanup_schedule" => "storage",
        "accessibility.high_contrast" | "accessibility.text_scale_pct" => "accessibility",
        "time.time_format" | "time.date_format" | "time.first_day" => "time_language",
        // Round-2 surfaces: core keys the reconstruction overlays.
        "power.plan" | "power.battery_saver" | "power.screen_off_min" | "power.sleep_min" => {
            "power"
        }
        "bluetooth.enabled" | "bluetooth.discoverable" | "printers.default" => "devices",
        "gaming.game_mode" | "gaming.capture" => "gaming",
        "accounts.auto_login" => "accounts",
        "personalization.taskbar_clock" => "personalization",
        "sound.volume_pct" | "sound.muted" | "sound.system_sounds" => "sound",
        "update.channel" | "update.auto" => "system_update",
        _ => return None,
    })
}

pub(crate) fn host_step_id(module: &str) -> &'static str {
    match module {
        "input" => "host.input",
        "accessibility" => "host.accessibility",
        "time_language" => "host.time_language",
        "multitasking" => "host.multitasking",
        "privacy_security" => "host.privacy_security",
        "search" => "host.search",
        "storage" => "host.storage",
        "apps" => "host.apps",
        "notifications" => "host.notifications",
        "power" => "host.power",
        "devices" => "host.devices",
        "gaming" => "host.gaming",
        "accounts" => "host.accounts",
        "personalization" => "host.personalization",
        "sound" => "host.sound",
        "display" => "host.display",
        "system_update" => "host.system_update",
        "explorer_options" => "host.explorer_options",
        "speech" => "host.speech",
        "advanced" => "host.advanced",
        _ => "host.unknown",
    }
}

pub fn run_config_change_batch(
    runner: &dyn CommandRunner,
    snap: &Snapshot,
    old: &Settings,
    new: &Settings,
    changed_keys: &[String],
    options: BatchOptions,
) -> Result<BatchReport, BatchError> {
    run_config_change_batch_with_cfg(
        runner,
        snap,
        old,
        new,
        changed_keys,
        options,
        &crate::settings::load_config_file(),
    )
}

/// `run_config_change_batch` with the persisted config injected
/// (host-surface reconstruction reads extension overrides from
/// it; callers write the document before running the batch).
pub fn run_config_change_batch_with_cfg(
    runner: &dyn CommandRunner,
    snap: &Snapshot,
    old: &Settings,
    new: &Settings,
    changed_keys: &[String],
    options: BatchOptions,
    cfg: &foundation::Config,
) -> Result<BatchReport, BatchError> {
    let (steps, unplannable) = steps_for_config_change(snap, old, new, changed_keys);
    // Steps carry no explicit verify_key: the engine derives
    // read-back checks from each applied plan's argv and
    // re-reads the system through the same runner, so
    // "applied, verified" is measured, not assumed. Rows
    // whose backend has no query form apply unverified.
    let mut report = run_batch(runner, &steps, options, &|_| Ok(()))?;
    for (id, reason) in unplannable {
        report.steps.push(StepReport {
            id,
            label: id.to_string(),
            outcome: if options.dry_run {
                StepOutcome::DryRun { gated: false }
            } else {
                StepOutcome::StoredOnly { reason }
            },
        });
    }
    // Host-executor surfaces: one step per surface whose keys
    // changed. Confirmation-gated like every host write; a
    // partial outcome is reported as partial, never upgraded.
    // A key with a precise core plan above (power.sleep_min,
    // bluetooth.discoverable, sound.system_sounds, ...) must
    // not ALSO trigger the whole-page host executor: that
    // would double-apply the same preference, re-apply
    // unrelated stored page preferences the document never
    // asked to change, and bypass the core step's inverse.
    // The host step still runs when another key of the same
    // surface without a core plan changed.
    let mut host_modules: Vec<&'static str> = Vec::new();
    for key in changed_keys {
        if row_id_for_config_key(key).is_some() {
            continue;
        }
        if let Some(module) = host_module_for_config_key(key) {
            if !host_modules.contains(&module) {
                host_modules.push(module);
            }
        }
    }
    for module in host_modules {
        let id = host_step_id(module);
        let outcome = if options.dry_run {
            StepOutcome::DryRun { gated: true }
        } else if !options.confirmed {
            StepOutcome::NeedsConfirmation
        } else {
            match crate::settings_registry::host_apply_outcome(
                module,
                cfg,
                runner,
                crate::settings_personalization::OsKind::current(),
            ) {
                Some(out) => match out.status {
                    crate::settings_backends::HostStatus::Applied => StepOutcome::Applied {
                        via: "host executor",
                        verified: false,
                    },
                    crate::settings_backends::HostStatus::Partial => StepOutcome::Partial {
                        detail: out.message,
                    },
                    crate::settings_backends::HostStatus::Refused
                    | crate::settings_backends::HostStatus::Unavailable => {
                        StepOutcome::StoredOnly {
                            reason: out.message,
                        }
                    }
                },
                None => StepOutcome::StoredOnly {
                    reason: format!("no host executor for {module}"),
                },
            }
        };
        report.steps.push(StepReport {
            id,
            label: format!("{module} host surface"),
            outcome,
        });
    }
    Ok(report)
}

/// Where the apply journal persists beside the other shell
/// state (ids + outcome codes only, never values).
pub fn journal_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("settings-apply-journal.txt")
}

impl ApplyJournal {
    pub fn load_from(path: &std::path::Path) -> Self {
        // Bounded, regular files only: a planted FIFO must
        // not block the status read and an oversized file
        // must not be slurped whole (512 capped lines fit
        // well under this).
        use std::io::Read;
        const MAX_JOURNAL_BYTES: u64 = 512 * 1024;
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() && m.len() <= MAX_JOURNAL_BYTES => {}
            _ => return ApplyJournal::default(),
        }
        let Ok(mut f) = std::fs::File::open(path) else {
            return ApplyJournal::default();
        };
        let mut buf = Vec::new();
        if f.by_ref()
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() as u64 > MAX_JOURNAL_BYTES
        {
            return ApplyJournal::default();
        }
        String::from_utf8(buf)
            .map(|t| ApplyJournal::from_text(&t))
            .unwrap_or_default()
    }
    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        // Unique create_new temp + rename, owner-only on
        // Unix: a predictable temp name would let a
        // pre-planted symlink redirect the truncate onto
        // another file.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
        let write_tmp = |tmp: &std::path::Path| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(tmp)?;
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write_tmp(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
    /// Record a report and persist; returns the journal
    /// summary for the status line. A save failure is
    /// reported in the summary, never hidden.
    pub fn record_and_save(path: &std::path::Path, report: &BatchReport, at_unix: i64) -> String {
        let mut journal = ApplyJournal::load_from(path);
        journal.record(report, at_unix);
        match journal.save_to(path) {
            Ok(()) => journal.summary(),
            Err(e) => format!("{} (journal save failed: {e})", journal.summary()),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_volume_clamp_never_false_verifies() {
        // A write claiming 150% (or -5%) must not verify
        // against a clamped 100/0 read-back.
        assert_eq!(parse_written_pct("150%"), None);
        assert_eq!(parse_written_pct("-5%"), None);
        assert_eq!(parse_written_pct("1.5"), None);
        assert_eq!(parse_written_pct("100%"), Some(100));
        assert!(!volume_matches(
            VolumeTool::PactlVolume,
            Some(100),
            None,
            "Volume: front-left: 98304 / 150% / 10.00 dB"
        ));
    }

    #[test]
    fn proof8_rollback_inverse_confirmation_not_auto_granted() {
        let mut inverse = plan("a", &["tool", "a-off"]);
        inverse.confirmation_required = true;
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a-on"])).with_inverse(inverse),
            ApplyStep::new(plan("b", &["tool", "b-on"])),
        ];
        // The gated inverse is part of what confirmation covers.
        assert_eq!(confirmation_needed(&steps, false), vec!["a"]);
        let r = runner_ok(&["tool a-on", "tool a-off"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::RollbackFailed { .. }),
            "unconfirmed gated inverse ran: {:?}",
            report.steps[0].outcome
        );
        assert!(!r.calls().iter().any(|c| c.join(" ") == "tool a-off"));
        // With confirmation the same rollback proceeds.
        let r = runner_ok(&["tool a-on", "tool a-off"]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                confirmed: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::RolledBack { .. }
        ));
    }

    #[test]
    fn proof8_journal_junk_prefix_and_text_injection() {
        let mut text = "junk\n".repeat(MAX_JOURNAL_ENTRIES * 4 + 10);
        text.push_str("100\tstep.a\tapplied\n");
        let loaded = ApplyJournal::from_text(&text);
        assert_eq!(loaded.last_outcome("step.a"), Some("applied"));
        // Forged entries must not inject extra journal lines.
        let forged = ApplyJournal {
            entries: vec![
                JournalEntry {
                    at_unix: 1,
                    step_id: "a\t999\tstep.b\tapplied".into(),
                    code: "applied",
                },
                JournalEntry {
                    at_unix: 2,
                    step_id: "ok".into(),
                    code: "applied",
                },
            ],
        };
        let back = ApplyJournal::from_text(&forged.to_text());
        assert_eq!(back.entries.len(), 1);
        assert_eq!(back.entries[0].step_id, "ok");
        assert_eq!(back.last_outcome("step.b"), None);
    }

    #[test]
    fn proof8_partial_is_a_failure() {
        let outcome = StepOutcome::Partial {
            detail: "1 of 2 legs".into(),
        };
        assert!(outcome.is_failure());
        let report = BatchReport {
            steps: vec![StepReport {
                id: "a",
                label: "a".into(),
                outcome,
            }],
            dry_run: false,
        };
        assert_eq!(report.failure_count(), 1);
        assert!(
            report.summary().contains("1 partially applied"),
            "{}",
            report.summary()
        );
    }
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn plan(id: &'static str, argv: &[&str]) -> BackendPlan {
        BackendPlan {
            id,
            label: id.to_string(),
            alternatives: vec![("tool", vec![argv.iter().map(|s| s.to_string()).collect()])],
            confirmation_required: false,
        }
    }
    fn runner_ok(cmds: &[&str]) -> MockRunner {
        let mut r = MockRunner::default();
        for c in cmds {
            let argv: Vec<&str> = c.split(' ').collect();
            r = r.on(&argv, CommandOutput::ok(""));
        }
        r
    }
    const NO_VERIFY: &dyn Fn(&str) -> Result<(), String> = &|_| Ok(());

    #[test]
    fn dependency_order_and_skip() {
        let steps = vec![
            ApplyStep::new(plan("network.join", &["nmcli", "join"])).depends_on(&["network.wifi"]),
            ApplyStep::new(plan("network.wifi", &["nmcli", "wifi", "on"])),
        ];
        let r = runner_ok(&["nmcli wifi on", "nmcli join"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert_eq!(report.steps[0].id, "network.wifi");
        assert!(report.all_applied());
        // Wifi fails -> join skipped, not run.
        let r = runner_ok(&[]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(matches!(
            report.steps[1].outcome,
            StepOutcome::SkippedDependency { .. }
        ));
    }

    #[test]
    fn validation_refuses_bad_batches() {
        let dup = vec![
            ApplyStep::new(plan("a", &["x"])),
            ApplyStep::new(plan("a", &["y"])),
        ];
        assert_eq!(order_steps(&dup), Err(BatchError::DuplicateId("a")));
        let cycle = vec![
            ApplyStep::new(plan("a", &["x"])).depends_on(&["b"]),
            ApplyStep::new(plan("b", &["y"])).depends_on(&["a"]),
        ];
        assert!(matches!(
            order_steps(&cycle),
            Err(BatchError::DependencyCycle(_))
        ));
        let unknown = vec![ApplyStep::new(plan("a", &["x"])).depends_on(&["ghost"])];
        assert!(matches!(
            order_steps(&unknown),
            Err(BatchError::UnknownDependency { .. })
        ));
    }

    #[test]
    fn confirmation_aggregation_and_gating() {
        let mut gated = plan("power.sleep", &["pmset", "sleep", "10"]);
        gated.confirmation_required = true;
        let steps = vec![
            ApplyStep::new(plan("sound.volume", &["wpctl", "set", "60"])),
            ApplyStep::new(gated),
        ];
        assert_eq!(confirmation_needed(&steps, false), vec!["power.sleep"]);
        assert!(confirmation_needed(&steps, true).is_empty());
        let r = runner_ok(&["wpctl set 60", "pmset sleep 10"]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert_eq!(report.needs_confirmation(), vec!["power.sleep"]);
        assert_eq!(report.applied_count(), 1);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                confirmed: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(report.all_applied());
    }

    #[test]
    fn rollback_on_failure_reverse_order() {
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a-on"]))
                .with_inverse(plan("a.off", &["tool", "a-off"])),
            ApplyStep::new(plan("b", &["tool", "b-on"]))
                .with_inverse(plan("b.off", &["tool", "b-off"])),
            ApplyStep::new(plan("c", &["tool", "c-on"])), // will fail
        ];
        let r = runner_ok(&["tool a-on", "tool b-on", "tool a-off", "tool b-off"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::RolledBack { .. }
        ));
        assert!(matches!(
            report.steps[1].outcome,
            StepOutcome::RolledBack { .. }
        ));
        assert!(matches!(
            report.steps[2].outcome,
            StepOutcome::StoredOnly { .. }
        ));
        assert!(report.summary().contains("2 rolled back"));
        // Rollback itself failing is loud.
        let r = runner_ok(&["tool a-on", "tool b-on"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::RollbackFailed { .. }
        ));
    }

    #[test]
    fn verify_failed_counts_as_failure() {
        let steps =
            vec![ApplyStep::new(plan("sound.volume", &["wpctl", "set", "60"])).verify("volume=60")];
        let r = runner_ok(&["wpctl set 60"]);
        let verifier =
            |key: &str| -> Result<(), String> { Err(format!("read back volume=30, wanted {key}")) };
        let report = run_batch(&r, &steps, BatchOptions::default(), &verifier).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::VerifyFailed { .. }
        ));
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert_eq!(
            report.steps[0].outcome,
            StepOutcome::Applied {
                via: "tool",
                verified: true
            }
        );
    }

    #[test]
    fn dry_run_executes_nothing() {
        let mut gated = plan("b", &["tool", "b"]);
        gated.confirmation_required = true;
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a"])),
            ApplyStep::new(gated),
        ];
        let r = runner_ok(&[]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(report.summary().starts_with("Dry run: 2 changes"));
        assert_eq!(report.steps[1].outcome, StepOutcome::DryRun { gated: true });
        assert!(r.calls().is_empty());
    }

    #[test]
    fn stop_policy_marks_not_run() {
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a"])),
            ApplyStep::new(plan("b", &["tool", "b"])),
        ];
        let r = runner_ok(&["tool b"]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                policy: FailurePolicy::StopOnFailure,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert_eq!(report.steps[1].outcome, StepOutcome::NotRun);
    }

    #[test]
    fn journal_round_trip_and_bounds() {
        let steps = vec![ApplyStep::new(plan("a", &["tool", "a"]))];
        let r = runner_ok(&["tool a"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        let mut j = ApplyJournal::default();
        j.record(&report, 1_700_000_000);
        assert_eq!(j.last_outcome("a"), Some("applied"));
        let text = j.to_text();
        assert_eq!(ApplyJournal::from_text(&text), j);
        // Garbage tolerated, dry runs not journaled.
        let j2 = ApplyJournal::from_text("garbage\n1\ta\tbogus\n2\tb\tstored\n");
        assert_eq!(j2.entries.len(), 1);
        let dry = run_batch(
            &r,
            &steps,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        j.record(&dry, 1_700_000_100);
        assert_eq!(j.entries.len(), 1);
    }
    #[test]
    fn read_back_derivation_covers_stock_tools() {
        let gset = BackendPlan {
            id: "power.sleep",
            label: "sleep".into(),
            alternatives: vec![(
                "gsettings",
                vec![
                    vec![
                        "gsettings".into(),
                        "set".into(),
                        "org.gnome.settings-daemon.plugins.power".into(),
                        "sleep-inactive-ac-type".into(),
                        "suspend".into(),
                    ],
                    vec![
                        "gsettings".into(),
                        "set".into(),
                        "org.gnome.settings-daemon.plugins.power".into(),
                        "sleep-inactive-ac-timeout".into(),
                        "600".into(),
                    ],
                ],
            )],
            confirmation_required: false,
        };
        let checks = read_back_checks(&gset, "gsettings");
        assert_eq!(checks.len(), 2);
        assert_eq!(
            checks[1].argv,
            vec![
                "gsettings",
                "get",
                "org.gnome.settings-daemon.plugins.power",
                "sleep-inactive-ac-timeout"
            ]
        );
        assert_eq!(checks[1].expect, ReadBackExpect::Exact("600".into()));
        // Unknown via / unknown tool: no checks, honestly.
        assert!(read_back_checks(&gset, "pmset").is_empty());
        assert!(read_back_checks(&plan("a", &["tool", "a"]), "tool").is_empty());
        // defaults -bool reads back as 1/0.
        let d = plan(
            "accessibility.reduce_motion",
            &[
                "defaults",
                "write",
                "com.apple.universalaccess",
                "reduceMotion",
                "-bool",
                "true",
            ],
        );
        let mut d = d;
        d.alternatives[0].0 = "defaults";
        let checks = read_back_checks(&d, "defaults");
        assert_eq!(checks[0].expect, ReadBackExpect::Exact("1".into()));
        assert_eq!(normalize_scalar("uint32 600\n"), "600");
        assert_eq!(normalize_scalar("'suspend'"), "suspend");
    }

    fn plan_via(id: &'static str, via: &'static str, steps: &[&[&str]]) -> BackendPlan {
        BackendPlan {
            id,
            label: id.to_string(),
            alternatives: vec![(
                via,
                steps
                    .iter()
                    .map(|argv| argv.iter().map(|s| s.to_string()).collect())
                    .collect(),
            )],
            confirmation_required: false,
        }
    }

    #[test]
    fn read_back_derivation_covers_audio_and_lpoptions() {
        // wpctl volume+mute (the plan_volume shape).
        let p = plan_via(
            "sound.volume",
            "wpctl",
            &[
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "60%"],
            ],
        );
        let checks = read_back_checks(&p, "wpctl");
        assert_eq!(checks.len(), 2);
        assert!(checks
            .iter()
            .all(|c| c.argv == ["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"]));
        assert!(checks.iter().any(|c| c.expect
            == ReadBackExpect::Volume {
                tool: VolumeTool::Wpctl,
                pct: Some(60),
                muted: None
            }));
        assert!(checks.iter().any(|c| c.expect
            == ReadBackExpect::Volume {
                tool: VolumeTool::Wpctl,
                pct: None,
                muted: Some(false)
            }));
        // pactl + amixer + osascript shapes.
        let p = plan_via(
            "sound.volume",
            "pactl",
            &[
                &["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1"],
                &["pactl", "set-sink-volume", "@DEFAULT_SINK@", "45%"],
            ],
        );
        let checks = read_back_checks(&p, "pactl");
        assert_eq!(checks[0].argv, ["pactl", "get-sink-mute", "@DEFAULT_SINK@"]);
        assert_eq!(
            checks[1].argv,
            ["pactl", "get-sink-volume", "@DEFAULT_SINK@"]
        );
        let p = plan_via(
            "sound.volume",
            "amixer",
            &[&["amixer", "sset", "Master", "60%", "unmute"]],
        );
        let checks = read_back_checks(&p, "amixer");
        assert_eq!(checks[0].argv, ["amixer", "sget", "Master"]);
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::Volume {
                tool: VolumeTool::Amixer,
                pct: Some(60),
                muted: Some(false)
            }
        );
        let p = plan_via(
            "sound.volume",
            "osascript",
            &[&[
                "osascript",
                "-e",
                "set volume output volume 60",
                "-e",
                "set volume output muted true",
            ]],
        );
        let checks = read_back_checks(&p, "osascript");
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].argv, ["osascript", "-e", "get volume settings"]);
        // Relative / toggle writes claim no absolute state:
        // no check, honestly unverifiable.
        let p = plan_via(
            "sound.volume",
            "wpctl",
            &[&["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "5%+"]],
        );
        assert!(read_back_checks(&p, "wpctl").is_empty());
        let p = plan_via(
            "sound.volume",
            "amixer",
            &[&["amixer", "sset", "Master", "60%", "toggle"]],
        );
        assert!(read_back_checks(&p, "amixer").is_empty());
        // lpoptions default + options.
        let p = plan_via(
            "printers.default",
            "lpoptions",
            &[&["lpoptions", "-d", "Laser"]],
        );
        let checks = read_back_checks(&p, "lpoptions");
        assert_eq!(checks[0].argv, ["lpstat", "-d"]);
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::DefaultPrinter("Laser".into())
        );
        let p = plan_via(
            "printers.option",
            "lpoptions",
            &[&[
                "lpoptions",
                "-p",
                "Laser",
                "-o",
                "sides=two-sided-long-edge",
                "-o",
                "print-color-mode=monochrome",
            ]],
        );
        let checks = read_back_checks(&p, "lpoptions");
        assert_eq!(checks.len(), 2);
        assert!(checks
            .iter()
            .all(|c| c.argv == ["lpoptions", "-p", "Laser"]));
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::Token("sides=two-sided-long-edge".into())
        );
    }

    #[test]
    fn verify_plan_audio_and_printer_read_backs() {
        // wpctl: exact re-read verifies; a different volume
        // or a mute disagreement is a mismatch, and mixer
        // quantization within tolerance still verifies.
        let p = plan_via(
            "sound.volume",
            "wpctl",
            &[
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "60%"],
            ],
        );
        let ok = MockRunner::new().on(
            &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
            CommandOutput::ok("Volume: 0.60\n"),
        );
        assert_eq!(
            verify_plan(&ok, &p, "wpctl"),
            VerifyOutcome::Verified { checks: 2 }
        );
        let wrong = MockRunner::new().on(
            &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
            CommandOutput::ok("Volume: 0.30 [MUTED]\n"),
        );
        assert!(matches!(
            verify_plan(&wrong, &p, "wpctl"),
            VerifyOutcome::Mismatch { .. }
        ));
        // amixer hardware steps: 59% for a 60% write verifies,
        // muted-when-unmute-claimed does not.
        let p = plan_via(
            "sound.volume",
            "amixer",
            &[&["amixer", "sset", "Master", "60%", "unmute"]],
        );
        let ok = MockRunner::new().on(
            &["amixer", "sget", "Master"],
            CommandOutput::ok("  Front Left: Playback 40 [59%] [-20.00dB] [on]\n"),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "amixer"),
            VerifyOutcome::Verified { .. }
        ));
        let muted = MockRunner::new().on(
            &["amixer", "sget", "Master"],
            CommandOutput::ok("  Front Left: Playback 40 [60%] [-20.00dB] [off]\n"),
        );
        assert!(matches!(
            verify_plan(&muted, &p, "amixer"),
            VerifyOutcome::Mismatch { .. }
        ));
        // osascript re-read.
        let p = plan_via(
            "sound.volume",
            "osascript",
            &[&[
                "osascript",
                "-e",
                "set volume output volume 60",
                "-e",
                "set volume output muted false",
            ]],
        );
        let ok = MockRunner::new().on(
            &["osascript", "-e", "get volume settings"],
            CommandOutput::ok(
                "output volume:60, input volume:50, alert volume:100, output muted:false\n",
            ),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "osascript"),
            VerifyOutcome::Verified { .. }
        ));
        // Printer default: exact name verifies; a longer name
        // sharing the prefix, and no default, do not.
        let p = plan_via(
            "printers.default",
            "lpoptions",
            &[&["lpoptions", "-d", "Laser"]],
        );
        let ok = MockRunner::new().on(
            &["lpstat", "-d"],
            CommandOutput::ok("system default destination: Laser\n"),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "lpoptions"),
            VerifyOutcome::Verified { .. }
        ));
        let prefix = MockRunner::new().on(
            &["lpstat", "-d"],
            CommandOutput::ok("system default destination: LaserJet\n"),
        );
        assert!(matches!(
            verify_plan(&prefix, &p, "lpoptions"),
            VerifyOutcome::Mismatch { .. }
        ));
        let none = MockRunner::new().on(
            &["lpstat", "-d"],
            CommandOutput::ok("no system default destination\n"),
        );
        assert!(matches!(
            verify_plan(&none, &p, "lpoptions"),
            VerifyOutcome::Mismatch { .. }
        ));
        // Printer options: token must be present exactly.
        let p = plan_via(
            "printers.option",
            "lpoptions",
            &[&["lpoptions", "-p", "Laser", "-o", "sides=one-sided"]],
        );
        let ok = MockRunner::new().on(
            &["lpoptions", "-p", "Laser"],
            CommandOutput::ok("copies=1 sides=one-sided media=Letter\n"),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "lpoptions"),
            VerifyOutcome::Verified { .. }
        ));
        let other = MockRunner::new().on(
            &["lpoptions", "-p", "Laser"],
            CommandOutput::ok("copies=1 sides=two-sided-long-edge media=Letter\n"),
        );
        assert!(matches!(
            verify_plan(&other, &p, "lpoptions"),
            VerifyOutcome::Mismatch { .. }
        ));
    }

    #[test]
    fn batch_verifies_via_read_back() {
        let steps = vec![ApplyStep::new(BackendPlan {
            id: "display.night_light",
            label: "night light".into(),
            alternatives: vec![(
                "gsettings",
                vec![vec![
                    "gsettings".into(),
                    "set".into(),
                    "org.gnome.settings-daemon.plugins.color".into(),
                    "night-light-enabled".into(),
                    "true".into(),
                ]],
            )],
            confirmation_required: false,
        })];
        // Write exits 0 and read-back agrees: verified.
        let r = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                ],
                CommandOutput::ok("true\n"),
            );
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert_eq!(
            report.steps[0].outcome,
            StepOutcome::Applied {
                via: "gsettings",
                verified: true
            }
        );
        assert_eq!(report.verified_count(), 1);
        assert!(report.summary().contains("1 applied (1 verified)"));
        // Write exits 0 but read-back disagrees: verify failed.
        let r = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                ],
                CommandOutput::ok("false\n"),
            );
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::VerifyFailed { .. }
        ));
        // Read-back tool missing: also a failure, never a pass.
        let r = runner_ok(&[
            "gsettings set org.gnome.settings-daemon.plugins.color night-light-enabled true",
        ]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::VerifyFailed { .. }
        ));
    }

    #[test]
    fn config_key_mapping_covers_system_rows_only() {
        assert_eq!(
            row_id_for_config_key("power.sleep_min"),
            Some("power.sleep")
        );
        assert_eq!(
            row_id_for_config_key("accounts.lock_after_min"),
            Some("accounts.lock_after")
        );
        assert_eq!(
            row_id_for_config_key("display.night_light"),
            Some("display.night_light")
        );
        // Stored-only / own-effect keys never enter the batch.
        assert_eq!(row_id_for_config_key("personalization.theme"), None);
        assert_eq!(row_id_for_config_key("sound.volume_pct"), None);
        assert_eq!(row_id_for_config_key("network.wifi"), None);
        assert_eq!(row_id_for_config_key("ext.anything"), None);
    }

    #[test]
    fn config_change_batch_dry_run_and_journal() {
        let snap = Snapshot::default();
        let old = Settings::default();
        let mut new = Settings::default();
        new.night_light = !old.night_light;
        new.sleep_min = if old.sleep_min == 10 { 30 } else { 10 };
        let changed = vec![
            "display.night_light".to_string(),
            "power.sleep_min".to_string(),
            "personalization.theme".to_string(),
            // Duplicate mapping collapses to one step.
            "power.sleep_min".to_string(),
        ];
        let (steps, unplannable) = steps_for_config_change(&snap, &old, &new, &changed);
        assert_eq!(steps.len() + unplannable.len(), 2);
        // Every step carries an inverse from the old settings.
        assert!(steps.iter().all(|s| s.inverse.is_some()));
        let runner = MockRunner::new();
        let report = run_config_change_batch(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(report.steps.len(), 2);
        // power.sleep_min has a precise core plan, so it must
        // not also trigger the whole-page host.power executor.
        assert!(
            report.steps.iter().all(|s| s.id != "host.power"),
            "core-planned key double-applied via host page: {:?}",
            report.steps.iter().map(|s| s.id).collect::<Vec<_>>()
        );
        // A same-surface key without a core plan still runs
        // the host executor exactly once.
        let report = run_config_change_batch(
            &runner,
            &snap,
            &old,
            &new,
            &[
                "power.sleep_min".to_string(),
                "power.plan".to_string(),
                "power.plan".to_string(),
            ],
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            report.steps.iter().filter(|s| s.id == "host.power").count(),
            1
        );
        assert!(report.summary().contains("Dry run"));
        assert!(runner.calls().is_empty(), "dry run executes nothing");
        // Journal round-trips through disk shape.
        let mut journal = ApplyJournal::default();
        journal.record(&report, 100);
        assert!(journal.entries.is_empty(), "dry runs are not history");
    }

    #[test]
    fn read_back_derivation_covers_radios_timezone_defaults_display() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "nmcli",
                &["nmcli", "radio", "wifi", "off"],
                &["nmcli", "radio"],
            ),
            (
                "nmcli",
                &["nmcli", "radio", "all", "off"],
                &["nmcli", "radio"],
            ),
            ("rfkill", &["rfkill", "block", "all"], &["rfkill", "list"]),
            (
                "timedatectl",
                &["timedatectl", "set-timezone", "Europe/Paris"],
                &["timedatectl", "show"],
            ),
            (
                "tzutil",
                &["tzutil", "/s", "India Standard Time"],
                &["tzutil", "/g"],
            ),
            (
                "systemsetup",
                &["systemsetup", "-settimezone", "Europe/Paris"],
                &["systemsetup", "-gettimezone"],
            ),
            (
                "networksetup",
                &["networksetup", "-setairportpower", "en0", "on"],
                &["networksetup", "-getairportpower", "en0"],
            ),
            (
                "blueutil",
                &["blueutil", "--power", "1"],
                &["blueutil", "--power"],
            ),
            (
                "xdg-mime",
                &[
                    "xdg-mime",
                    "default",
                    "firefox.desktop",
                    "x-scheme-handler/https",
                ],
                &["xdg-mime", "query", "default", "x-scheme-handler/https"],
            ),
            (
                "duti",
                &["duti", "-s", "org.mozilla.firefox", "https"],
                &["duti", "-x", "https"],
            ),
            (
                "xrandr",
                &[
                    "xrandr",
                    "--output",
                    "eDP-1",
                    "--mode",
                    "1920x1080",
                    "--rate",
                    "60",
                ],
                &["xrandr", "--query"],
            ),
        ];
        for (via, write, query) in cases {
            let checks = read_back_checks(&plan_via("x", via, &[write]), via);
            assert_eq!(checks.len(), 1, "{write:?}");
            assert_eq!(checks[0].argv, *query, "{write:?}");
        }
        // defaults -array (AppleLanguages) verifies by containment.
        let checks = read_back_checks(
            &plan_via(
                "time.locale",
                "defaults",
                &[&[
                    "defaults",
                    "write",
                    "NSGlobalDomain",
                    "AppleLanguages",
                    "-array",
                    "es-ES",
                ]],
            ),
            "defaults",
        );
        assert_eq!(checks[0].expect, ReadBackExpect::Contains("es-ES".into()));
        // powercfg /change maps to the QUERY setting, seconds hex.
        let checks = read_back_checks(
            &plan_via(
                "power.sleep_timeout",
                "powercfg",
                &[
                    &["powercfg", "/change", "standby-timeout-ac", "10"],
                    &["powercfg", "/change", "standby-timeout-dc", "10"],
                ],
            ),
            "powercfg",
        );
        assert_eq!(checks.len(), 1, "AC+DC dedupe to one query");
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::Contains("0x00000258".into())
        );
        // Honestly unverifiable shapes derive nothing.
        for (via, write) in [
            ("nmcli", &["nmcli", "radio", "bluetooth", "on"][..]),
            (
                "netsh",
                &[
                    "netsh",
                    "interface",
                    "set",
                    "interface",
                    "name=Wi-Fi",
                    "admin=enabled",
                ][..],
            ),
            ("explorer", &["explorer.exe", "ms-settings:defaultapps"][..]),
            (
                "powercfg",
                &["powercfg", "/SETACTIVE", "SCHEME_CURRENT"][..],
            ),
        ] {
            assert!(
                read_back_checks(&plan_via("x", via, &[write]), via).is_empty(),
                "{write:?}"
            );
        }
    }

    #[test]
    fn radio_and_display_read_back_parsers_are_exact() {
        let table = "WIFI-HW  WIFI     WWAN-HW  WWAN\nenabled  disabled enabled  disabled\n";
        assert!(nmcli_radio_matches("wifi", false, table));
        assert!(!nmcli_radio_matches("wifi", true, table));
        assert!(nmcli_radio_matches("airplane", true, table));
        let rf = "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n1: hci0: Bluetooth\n\tSoft blocked: no\n";
        assert!(rfkill_matches("wlan", true, rf));
        assert!(!rfkill_matches("all", true, rf), "bluetooth unblocked");
        assert!(rfkill_matches("bluetooth", false, rf));
        assert!(!rfkill_matches("wlan", true, ""));
        let xr = "eDP-1 connected primary 1920x1080+0+0\n   1920x1080     60.00*+  59.94\n   1280x720      60.00\nHDMI-1 connected\n   1280x720      60.00*\n";
        assert!(xrandr_current_mode_is("eDP-1", "1920x1080", xr));
        assert!(
            !xrandr_current_mode_is("eDP-1", "1280x720", xr),
            "advertised, not current"
        );
        assert!(xrandr_current_mode_is("HDMI-1", "1280x720", xr));
    }

    #[test]
    fn powershell_template_read_back() {
        use crate::settings_backends_platform as pb;
        use crate::settings_display::Platform;
        let caps = pb::ToolCaps::all();
        // Real planned shapes derive checks through the same templates.
        let vol = pb::plan_volume_for(Platform::Windows, &caps, 60, true);
        let checks = read_back_checks(&vol, "powershell");
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].argv, pb::win_volume_get_argv());
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::Volume {
                tool: VolumeTool::WinPowerShell,
                pct: Some(60),
                muted: Some(true)
            }
        );
        let bright = pb::plan_brightness_for(Platform::Windows, &caps, 70);
        let checks = read_back_checks(&bright, "powershell");
        assert_eq!(checks[0].argv, pb::win_brightness_get_argv());
        assert_eq!(checks[0].expect, ReadBackExpect::Exact("70".into()));
        let locale = pb::plan_locale_for(Platform::Windows, &caps, "es").unwrap();
        let checks = read_back_checks(&locale, "powershell");
        assert_eq!(checks[0].argv, pb::win_culture_get_argv());
        assert_eq!(checks[0].expect, ReadBackExpect::Exact("es-ES".into()));
        // Arbitrary scripts derive nothing.
        let p = plan_via(
            "x",
            "powershell",
            &[&["powershell", "-Command", "Remove-Item C:\\"]],
        );
        assert!(read_back_checks(&p, "powershell").is_empty());
        // End to end: write ok, get-script agrees -> verified.
        let get_argv = pb::win_volume_get_argv();
        let get_refs: Vec<&str> = get_argv.iter().map(|s| s.as_str()).collect();
        let write_argv = &vol.alternatives[0].1[0];
        let write_refs: Vec<&str> = write_argv.iter().map(|s| s.as_str()).collect();
        let r = MockRunner::new()
            .on(&write_refs, CommandOutput::ok(""))
            .on(&get_refs, CommandOutput::ok("60 True\n"));
        assert_eq!(
            verify_plan(&r, &vol, "powershell"),
            VerifyOutcome::Verified { checks: 1 }
        );
        let r = MockRunner::new()
            .on(&write_refs, CommandOutput::ok(""))
            .on(&get_refs, CommandOutput::ok("30 False\n"));
        assert!(matches!(
            verify_plan(&r, &vol, "powershell"),
            VerifyOutcome::Mismatch { .. }
        ));
    }

    #[test]
    fn host_surface_batch_steps_gate_and_report() {
        let snap = Snapshot::default();
        let old = Settings::default();
        let mut new = Settings::default();
        new.camera = true;
        let changed = vec![
            "privacy.camera".to_string(),
            "ext.input.pointer.speed_pct".to_string(),
            "ext.input.keyboard.repeat_delay_ms".to_string(),
            "personalization.theme".to_string(),
        ];
        assert_eq!(
            host_module_for_config_key("ext.privacy_security.privacy.camera"),
            Some("privacy_security")
        );
        assert_eq!(host_module_for_config_key("personalization.theme"), None);
        // Round-2 surfaces: extension keys and mapped core keys.
        assert_eq!(
            host_module_for_config_key("ext.notifications.global.banners_enabled"),
            Some("notifications")
        );
        // Applet host surfaces (advanced / explorer_options /
        // speech) apply through the applet-backend sync, not a
        // batch host step: mapping them here would double-apply.
        assert_eq!(
            host_module_for_config_key("ext.advanced.env.expand_preview"),
            None
        );
        assert_eq!(
            host_module_for_config_key("ext.explorer_options.explorer.show_hidden"),
            None
        );
        assert_eq!(
            host_module_for_config_key("ext.speech.speech.enabled"),
            None
        );
        assert_eq!(host_module_for_config_key("power.plan"), Some("power"));
        assert_eq!(
            host_module_for_config_key("update.channel"),
            Some("system_update")
        );
        assert_eq!(host_step_id("notifications"), "host.notifications");
        assert_eq!(host_step_id("advanced"), "host.advanced");
        // Round-2 non-applet pages are batch host surfaces too,
        // each with its own step id (never host.unknown).
        for module in crate::settings_applet_backends::NON_APPLET_HOST_EXECUTOR_MODULES {
            let key = format!("ext.{module}.some.row");
            assert_eq!(host_module_for_config_key(&key), Some(*module), "{key}");
            assert_eq!(host_step_id(module), format!("host.{module}"), "{module}");
        }
        let cfg = foundation::Config::new();
        // Dry run: host steps planned + gated, nothing executes.
        let runner = MockRunner::new();
        let report = run_config_change_batch_with_cfg(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
            &cfg,
        )
        .unwrap();
        let host: Vec<_> = report
            .steps
            .iter()
            .filter(|s| s.id.starts_with("host."))
            .collect();
        assert_eq!(host.len(), 2, "one step per surface: {:?}", report.steps);
        assert!(host
            .iter()
            .all(|s| s.outcome == StepOutcome::DryRun { gated: true }));
        assert!(runner.calls().is_empty());
        // Unconfirmed: needs confirmation, never runs.
        let runner = MockRunner::new();
        let report = run_config_change_batch_with_cfg(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                confirmed: false,
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            &cfg,
        )
        .unwrap();
        assert!(report
            .steps
            .iter()
            .filter(|s| s.id.starts_with("host."))
            .all(|s| s.outcome == StepOutcome::NeedsConfirmation));
        assert!(
            runner.calls().is_empty(),
            "unconfirmed host steps must not run"
        );
        // Confirmed with no tools answering: stored-only with the
        // executor's reasons, never a fake applied.
        let runner = MockRunner::new();
        let report = run_config_change_batch_with_cfg(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                confirmed: true,
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            &cfg,
        )
        .unwrap();
        for step in report.steps.iter().filter(|s| s.id.starts_with("host.")) {
            assert!(
                matches!(
                    step.outcome,
                    StepOutcome::StoredOnly { .. } | StepOutcome::Partial { .. }
                ),
                "{}: {:?}",
                step.id,
                step.outcome
            );
        }
        assert!(report.summary().contains("stored only") || report.summary().contains("partially"));
    }

    #[test]
    fn proof4_verify_failed_step_is_rolled_back() {
        // The command applied, then read-back disagreed:
        // rollback must still run the inverse for that step,
        // not leave the unverified change in place.
        let steps = vec![ApplyStep::new(plan("a", &["tool", "a-on"]))
            .with_inverse(plan("a.off", &["tool", "a-off"]))
            .verify("a=on")];
        let r = runner_ok(&["tool a-on", "tool a-off"]);
        let verifier = |_: &str| -> Result<(), String> { Err("read back a=off".into()) };
        let report = run_batch(&r, &steps, BatchOptions::default(), &verifier).unwrap();
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::RolledBack { .. }),
            "got {:?}",
            report.steps[0].outcome
        );
    }

    #[test]
    fn proof4_apply_journal_partial_and_hostile_lines() {
        let mut journal = ApplyJournal::default();
        journal.record(
            &BatchReport {
                steps: vec![StepReport {
                    id: "host.display",
                    label: "display".into(),
                    outcome: StepOutcome::Partial {
                        detail: "some legs".into(),
                    },
                }],
                dry_run: false,
            },
            7,
        );
        let back = ApplyJournal::from_text(&journal.to_text());
        assert_eq!(back.last_outcome("host.display"), Some("partial"));
        // Extra fields / padded ids are not our format and
        // must not forge an applied outcome.
        let hostile = "7\thost.display\tapplied\textra\n8\t host.display\tapplied\n9\thost.display\tapplied\n";
        let loaded = ApplyJournal::from_text(hostile);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].at_unix, 9);
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_journal_canonical_epochs_and_no_dry_run_code() {
        let loaded = ApplyJournal::from_text(
            "007\ta\tapplied\n-0\tb\tapplied\n-5\tc\tapplied\n5\td\tdry-run\n6\te\tapplied\n",
        );
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].step_id, "e");
        let forged = ApplyJournal {
            entries: vec![
                JournalEntry {
                    at_unix: -1,
                    step_id: "a".into(),
                    code: "applied",
                },
                JournalEntry {
                    at_unix: 5,
                    step_id: "b".into(),
                    code: "dry-run",
                },
                JournalEntry {
                    at_unix: 6,
                    step_id: "c".into(),
                    code: "applied",
                },
            ],
        };
        assert_eq!(forged.to_text(), "6\tc\tapplied\n");
        // Recording at a negative epoch writes no history.
        let report = BatchReport {
            dry_run: false,
            steps: vec![StepReport {
                id: "a",
                label: "A".into(),
                outcome: StepOutcome::Applied {
                    via: "x",
                    verified: true,
                },
            }],
        };
        let mut journal = ApplyJournal::default();
        journal.record(&report, -5);
        assert!(journal.entries.is_empty());
    }
}
