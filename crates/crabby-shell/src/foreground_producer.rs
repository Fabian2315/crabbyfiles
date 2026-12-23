//! Foreground-app producer supervision: the plan/status
//! surface for auto-starting the `crabby-wm`
//! `--publish-foreground-app` producer, mirroring how
//! `crabby-session-services.service` is packaged.
//!
//! The producer itself exists (`crabby-wm
//! --publish-foreground-app FILE [--display NAME]
//! [--watch-secs 5..=120]`, guarded 0600 seam, explicit
//! `none` when no identity is established) and the
//! session-services loop already re-reads the seam every
//! tick, but until now nothing started the producer: an
//! operator had to know the seam path and watch cadence
//! and run it by hand. This module plus the packaged
//! `packaging/linux/systemd/crabby-foreground-app.service`
//! close that gap the same way the session-services unit
//! is packaged:
//!
//! * The unit is opt-in. Packaging/installing CrabbyFiles
//!   neither installs nor enables it; an operator copies
//!   it to `~/.config/systemd/user/` and runs
//!   `systemctl --user enable --now
//!   crabby-foreground-app.service`. That explicit choice
//!   matters: publishing a foreground identity changes the
//!   family gate from unchecked-unknown (fail-closed) to a
//!   real per-app verdict, and the identity is the active
//!   window's app-asserted `WM_CLASS`.
//! * [`producer_plan`] is the dry-run plan: the exact argv
//!   a real session would run (correct seam path, watch
//!   interval, optional display), whether the seam's
//!   parent/target state would let the producer publish,
//!   and — given a unit file — whether that file's
//!   `ExecStart` still matches the plan, so a hand-edited
//!   or stale unit cannot silently publish to the wrong
//!   seam. Planning writes, enables, and starts nothing.
//! * [`producer_status`] is the metadata-only status:
//!   freshness verdict, whether an app identity is present
//!   (never the identity itself), writer pid, and stamp
//!   age. File presence alone never reads as a live
//!   producer: `live` requires a stamp no older than the
//!   judged maximum age *and* a process with the writer
//!   pid under the proc root, mirroring the
//!   session-services status seam's freshness honesty.
//!
//! Honest limits: `live` only proves a process with the
//! writer pid exists — a recycled pid reads live after the
//! real producer died, and the proc root does not cross
//! pid namespaces — and the age/skew verdicts are only as
//! good as the writer's stamp and the reader's wall clock.
//! A fresh seam whose writer is gone (`writer-gone`) may
//! still be usable by seam readers until it ages past
//! 600s; it just is not evidence a producer is running.
//! Nothing here queries systemd, so neither surface claims
//! the unit is enabled or active; that is `systemctl
//! --user status crabby-foreground-app.service`. No live
//! X/systemd session behaviour is claimed from the unit
//! tests: they pin the plan, the packaged unit text, and
//! the status judgement against fixture seams/proc roots.

use std::path::{Component, Path, PathBuf};

use crate::foreground_app::{
    foreground_app_file, parse_foreground_app, MAX_FOREGROUND_APP_CLOCK_SKEW_SECS,
};
use crate::settings_applet_backends::{default_roots, read_bounded_regular};

/// Packaged systemd user unit that runs the producer.
pub const UNIT_NAME: &str = "crabby-foreground-app.service";

/// Watch interval the packaged unit uses, and the plan
/// default. Identity changes surface within this many
/// seconds; the producer also republishes at a 60s stamp
/// age, inside the seam's refresh-at-least-every-120s /
/// readers-fail-closed-past-600s contract. Pinned against
/// the packaged unit by a test below and by
/// `packaging/test-packaging.py`.
pub const DEFAULT_WATCH_SECS: u64 = 15;

/// `--watch-secs` bounds, mirroring `crabby-wm`: poll no
/// faster than 5s, and never let the stamp age past the
/// 120s producer refresh cadence between checks.
pub const MIN_WATCH_SECS: u64 = 5;
pub const MAX_WATCH_SECS: u64 = 120;

/// Default oldest stamp `--status` still calls a producer
/// live: the slowest legal watch interval (120s) plus the
/// producer's 60s refresh age plus a missed-cycle margin.
/// A producer checking every 120s can legitimately leave a
/// stamp approaching 180s old; 240s stays well inside the
/// 600s reader contract while still catching a wedged or
/// dead producer in minutes, not at reader expiry.
pub const DEFAULT_MAX_AGE_SECS: u64 = 240;

/// Largest `--max-age-secs` `--status` accepts: the seam
/// readers' own 600s trust bound. Judging liveness against
/// an older stamp than any reader trusts would claim a
/// live producer for a seam that already reads unknown.
pub const MAX_MAX_AGE_SECS: u64 = 600;

/// Whole-file cap for the seam, mirroring the reader in
/// [`crate::foreground_app`]: anything bigger is refused
/// whole rather than parsed partially.
const MAX_SEAM_BYTES: usize = 1024;

/// Whole-file cap for a unit file checked against the
/// plan. The packaged unit is a few KiB of comments;
/// anything bigger is not a unit this surface will judge.
const MAX_UNIT_BYTES: usize = 16 * 1024;

/// The argv a real session would run for the producer,
/// plus the inputs it was derived from. Building a plan
/// runs nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducerPlan {
    pub seam_path: PathBuf,
    pub watch_secs: u64,
    pub display: Option<String>,
    pub argv: Vec<String>,
}

/// Validate the plan inputs and build the producer argv:
/// `crabby-wm --publish-foreground-app <seam>
/// --watch-secs <n> [--display <name>]`. The seam path
/// must be non-empty, control-free (so the printed argv
/// stays one token per line), and free of `..` components
/// (the producer and the seam reader both refuse those, so
/// a plan through one could never publish a readable
/// seam). The display mirrors `crabby-wm`'s rule (no
/// control characters) and additionally refuses
/// whitespace, which would split the argv token.
pub fn producer_plan(
    seam_path: PathBuf,
    watch_secs: u64,
    display: Option<String>,
) -> Result<ProducerPlan, String> {
    if seam_path.as_os_str().is_empty() {
        return Err("--file must be non-empty".into());
    }
    if seam_path.to_string_lossy().chars().any(char::is_control) {
        return Err(format!(
            "invalid seam path {:?} (control characters)",
            seam_path.display()
        ));
    }
    if seam_path
        .components()
        .any(|comp| comp == Component::ParentDir)
    {
        return Err(format!(
            "{} contains a parent-directory component; refusing",
            seam_path.display()
        ));
    }
    if seam_path.file_name().is_none() {
        return Err(format!(
            "{} has no file name; refusing",
            seam_path.display()
        ));
    }
    if !(MIN_WATCH_SECS..=MAX_WATCH_SECS).contains(&watch_secs) {
        return Err(format!(
            "invalid --watch-secs {watch_secs} ({MIN_WATCH_SECS}..={MAX_WATCH_SECS})"
        ));
    }
    if let Some(display) = &display {
        if display.is_empty()
            || display.len() > 128
            || display.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(format!("invalid --display {display:?}"));
        }
    }
    let mut argv = vec![
        "crabby-wm".to_string(),
        "--publish-foreground-app".to_string(),
        seam_path.to_string_lossy().into_owned(),
        "--watch-secs".to_string(),
        watch_secs.to_string(),
    ];
    if let Some(display) = &display {
        argv.push("--display".to_string());
        argv.push(display.clone());
    }
    Ok(ProducerPlan {
        seam_path,
        watch_secs,
        display,
        argv,
    })
}

/// Whether the seam's parent/target state would let the
/// producer publish, judged from filesystem metadata only.
/// A missing parent is not blocked: the packaged unit's
/// `ExecStartPre` creates the applets directory (a direct
/// producer run without the unit would refuse, which the
/// plan output names). A symlinked parent component or
/// target, a non-directory parent component, or a
/// non-regular target is blocked — the producer refuses
/// those, so a unit started against them would only
/// restart-loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeamState {
    /// `present`, `missing`, or `blocked`.
    pub parent: &'static str,
    /// `present`, `absent`, or `blocked`.
    pub seam: &'static str,
    /// Why publishing would be refused, when blocked.
    pub blocked_reason: Option<String>,
}

pub fn seam_state(seam_path: &Path) -> SeamState {
    let parent = match seam_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut parent_state = "present";
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return SeamState {
                        parent: "blocked",
                        seam: "blocked",
                        blocked_reason: Some(format!(
                            "{} is a symlink; the producer refuses to publish through it",
                            cur.display()
                        )),
                    };
                }
                if !md.is_dir() {
                    return SeamState {
                        parent: "blocked",
                        seam: "blocked",
                        blocked_reason: Some(format!(
                            "{} is not a directory; the producer cannot publish under it",
                            cur.display()
                        )),
                    };
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Everything below a missing component is
                // missing too; the unit creates the tree.
                parent_state = "missing";
                break;
            }
            Err(e) => {
                return SeamState {
                    parent: "blocked",
                    seam: "blocked",
                    blocked_reason: Some(format!("could not stat {}: {e}", cur.display())),
                };
            }
        }
    }
    if parent_state == "missing" {
        return SeamState {
            parent: "missing",
            seam: "absent",
            blocked_reason: None,
        };
    }
    match std::fs::symlink_metadata(seam_path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                SeamState {
                    parent: "present",
                    seam: "blocked",
                    blocked_reason: Some(format!(
                        "{} is a symlink; the producer refuses to write through it",
                        seam_path.display()
                    )),
                }
            } else if !md.is_file() {
                SeamState {
                    parent: "present",
                    seam: "blocked",
                    blocked_reason: Some(format!(
                        "{} is not a regular file; the producer refuses it",
                        seam_path.display()
                    )),
                }
            } else {
                SeamState {
                    parent: "present",
                    seam: "present",
                    blocked_reason: None,
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SeamState {
            parent: "present",
            seam: "absent",
            blocked_reason: None,
        },
        Err(e) => SeamState {
            parent: "present",
            seam: "blocked",
            blocked_reason: Some(format!("could not stat {}: {e}", seam_path.display())),
        },
    }
}

/// How a unit file stands against the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnitCheck {
    /// `ExecStart` runs the planned producer argv (the
    /// program may live in any directory; `%h` in the seam
    /// token expands against the given home) and the unit
    /// installs into `graphical-session.target`.
    Match,
    /// The unit file is present and readable but does not
    /// run the planned argv; the reason names the drift.
    Mismatch(String),
    /// No unit file at the checked path.
    Absent,
    /// Present but unusable: symlinked, non-regular,
    /// oversize, or no/multiple `ExecStart` lines.
    Unusable(String),
}

impl UnitCheck {
    pub fn as_str(&self) -> &'static str {
        match self {
            UnitCheck::Match => "match",
            UnitCheck::Mismatch(_) => "mismatch",
            UnitCheck::Absent => "absent",
            UnitCheck::Unusable(_) => "unusable",
        }
    }

    fn reason(&self) -> Option<&str> {
        match self {
            UnitCheck::Mismatch(reason) | UnitCheck::Unusable(reason) => Some(reason),
            UnitCheck::Match | UnitCheck::Absent => None,
        }
    }
}

/// Judge unit-file text against the plan. Only the
/// `ExecStart` argv and the `[Install]` target are judged;
/// sandbox/restart pins live in the packaging tests. The
/// argv is split on whitespace exactly as the packaged
/// unit is written — systemd quoting/continuations are not
/// interpreted, so a unit using them reads as a mismatch
/// rather than being half-parsed into a match.
pub fn check_unit_text(text: &str, plan: &ProducerPlan, home: &Path) -> UnitCheck {
    if text.len() > MAX_UNIT_BYTES {
        return UnitCheck::Unusable(format!(
            "unit file exceeds {MAX_UNIT_BYTES} bytes; refusing whole"
        ));
    }
    // Section-aware, as systemd reads it: `ExecStart` only
    // counts under `[Service]` and `WantedBy` only under
    // `[Install]`; a key in the wrong section is ignored by
    // systemd, so it must not earn a Match here. Commented
    // lines (`#`/`;`) are not directives either.
    let mut section = "";
    let mut exec: Option<&str> = None;
    let mut multiple_exec = false;
    let mut installs = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.trim();
            continue;
        }
        match section {
            "Service" => {
                if let Some(value) = line.strip_prefix("ExecStart=") {
                    if exec.is_some() {
                        multiple_exec = true;
                    } else {
                        exec = Some(value);
                    }
                }
            }
            "Install" => {
                if line == "WantedBy=graphical-session.target" {
                    installs = true;
                }
            }
            _ => {}
        }
    }
    let Some(exec) = exec else {
        return UnitCheck::Unusable("unit file has no ExecStart line".into());
    };
    if multiple_exec {
        return UnitCheck::Unusable("unit file has more than one ExecStart line".into());
    }
    if !installs {
        return UnitCheck::Mismatch("unit does not install into graphical-session.target".into());
    }
    let argv: Vec<&str> = exec.split_whitespace().collect();
    let Some(program) = argv.first() else {
        return UnitCheck::Unusable("ExecStart is empty".into());
    };
    if Path::new(program).file_name().and_then(|n| n.to_str()) != Some("crabby-wm") {
        return UnitCheck::Mismatch(format!("ExecStart runs {program}, not crabby-wm"));
    }
    // Expand the one specifier the packaged unit uses in
    // the seam token; any other specifier stays literal
    // and therefore mismatches the planned path.
    let expand = |token: &str| -> String {
        match token.strip_prefix("%h/") {
            Some(rest) => home.join(rest).to_string_lossy().into_owned(),
            None if token == "%h" => home.to_string_lossy().into_owned(),
            None => token.to_string(),
        }
    };
    let value_after = |flag: &str| -> Option<&str> {
        argv.iter()
            .position(|token| *token == flag)
            .and_then(|i| argv.get(i + 1).copied())
    };
    match value_after("--publish-foreground-app") {
        None => {
            return UnitCheck::Mismatch("ExecStart does not pass --publish-foreground-app".into())
        }
        Some(seam) if expand(seam) != plan.seam_path.to_string_lossy() => {
            return UnitCheck::Mismatch(format!(
                "ExecStart publishes to {seam}, not the planned seam {}",
                plan.seam_path.display()
            ))
        }
        Some(_) => {}
    }
    match value_after("--watch-secs") {
        None => {
            return UnitCheck::Mismatch(
                "ExecStart has no --watch-secs; a one-shot publish ages out".into(),
            )
        }
        Some(watch) if watch != plan.watch_secs.to_string() => {
            return UnitCheck::Mismatch(format!(
                "ExecStart --watch-secs {watch} does not match the planned {}",
                plan.watch_secs
            ))
        }
        Some(_) => {}
    }
    match (value_after("--display"), &plan.display) {
        (None, None) => {}
        (Some(unit_display), Some(planned)) if unit_display == planned => {}
        (unit_display, planned) => {
            return UnitCheck::Mismatch(format!(
                "ExecStart --display {} does not match the planned {}",
                unit_display.unwrap_or("inherit"),
                planned.as_deref().unwrap_or("inherit")
            ))
        }
    }
    // Nothing beyond the planned argv: an extra flag is
    // drift this surface has not judged.
    let expected_len = if plan.display.is_some() { 7 } else { 5 };
    if argv.len() != expected_len {
        return UnitCheck::Mismatch(format!(
            "ExecStart has {} tokens, the planned argv has {expected_len}",
            argv.len()
        ));
    }
    UnitCheck::Match
}

/// Load a unit file through the guarded bounded read
/// (symlinked parent/target and non-regular files refused,
/// same as the other seams) and judge it against the plan.
pub fn check_unit_file(path: &Path, plan: &ProducerPlan, home: &Path) -> UnitCheck {
    match read_bounded_regular(path) {
        Ok(None) => UnitCheck::Absent,
        Ok(Some(text)) => check_unit_text(&text, plan, home),
        Err(error) => UnitCheck::Unusable(error),
    }
}

/// How a producer seam stands, judged from its stamp and
/// writer pid — never from file presence alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProducerFreshness {
    /// Fresh stamp and a process with the writer pid
    /// exists under the proc root.
    Live,
    /// No seam file: no producer has published (the normal
    /// state before the unit is enabled).
    Absent,
    /// A seam exists but no process with the writer pid
    /// does, however fresh the stamp: a one-shot publish or
    /// a dead producer, not a running one.
    WriterGone,
    /// Writer pid exists but the stamp is older than the
    /// judged maximum age: a wedged producer, or one whose
    /// watch loop stopped publishing.
    StaleAge,
    /// The stamp lies ahead of the reader's clock beyond
    /// the skew tolerance, so no age computed from it
    /// means anything.
    ClockSkew,
    /// Present but unusable: symlinked, non-regular,
    /// oversize, or malformed.
    Unusable,
}

impl ProducerFreshness {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProducerFreshness::Live => "live",
            ProducerFreshness::Absent => "absent",
            ProducerFreshness::WriterGone => "writer-gone",
            ProducerFreshness::StaleAge => "stale-age",
            ProducerFreshness::ClockSkew => "clock-skew",
            ProducerFreshness::Unusable => "unusable",
        }
    }
}

/// Metadata-only producer status: verdict, whether an app
/// identity is present (never the identity), writer pid,
/// and stamp age. `error` names why an unusable seam was
/// refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducerStatus {
    pub freshness: ProducerFreshness,
    pub app_present: Option<bool>,
    pub writer_pid: Option<u32>,
    pub age_secs: Option<u64>,
    pub error: Option<String>,
}

impl ProducerStatus {
    fn bare(freshness: ProducerFreshness) -> Self {
        ProducerStatus {
            freshness,
            app_present: None,
            writer_pid: None,
            age_secs: None,
            error: None,
        }
    }

    /// The one-line summary `--status` prints. Metadata
    /// only, mirroring the counts-only session-services
    /// status line: no app identity, no paths.
    pub fn summary_line(&self, max_age_secs: u64) -> String {
        let app = match self.app_present {
            Some(true) => "present",
            Some(false) => "none",
            None => "unknown",
        };
        let writer_pid = self
            .writer_pid
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "none".into());
        let age = self
            .age_secs
            .map(|age| age.to_string())
            .unwrap_or_else(|| "none".into());
        format!(
            "producer={} app={app} writer-pid={writer_pid} age-secs={age} max-age-secs={max_age_secs}",
            self.freshness.as_str()
        )
    }
}

/// Judge the producer seam at `seam_path` at
/// `now_epoch_secs` against `max_age_secs`, checking
/// writer liveness under `proc_root` (usually `/proc`).
/// Judgement order mirrors the session-services status
/// seam: a gone writer is proven not-running whatever the
/// clocks say, then clock skew, then stale age (an age
/// exactly `max_age_secs` is still live; a stamp within
/// the skew tolerance ahead of the reader reads as age 0).
pub fn producer_status(
    seam_path: &Path,
    proc_root: &Path,
    now_epoch_secs: i64,
    max_age_secs: u64,
) -> ProducerStatus {
    let text = match read_bounded_regular(seam_path) {
        Ok(None) => return ProducerStatus::bare(ProducerFreshness::Absent),
        Ok(Some(text)) => text,
        Err(error) => {
            let mut status = ProducerStatus::bare(ProducerFreshness::Unusable);
            status.error = Some(error);
            return status;
        }
    };
    if text.len() > MAX_SEAM_BYTES {
        let mut status = ProducerStatus::bare(ProducerFreshness::Unusable);
        status.error = Some(format!(
            "{} exceeds {MAX_SEAM_BYTES} bytes; refusing whole",
            seam_path.display()
        ));
        return status;
    }
    let parsed = match parse_foreground_app(&text) {
        Ok(parsed) => parsed,
        Err(error) => {
            let mut status = ProducerStatus::bare(ProducerFreshness::Unusable);
            status.error = Some(format!("{}: {error}", seam_path.display()));
            return status;
        }
    };
    let stamp = parsed.updated_epoch_secs as i64;
    let ahead_secs = stamp.saturating_sub(now_epoch_secs);
    let age_secs = now_epoch_secs.saturating_sub(stamp).max(0) as u64;
    let mut status = ProducerStatus {
        freshness: ProducerFreshness::Live,
        app_present: Some(parsed.app.is_some()),
        writer_pid: Some(parsed.writer_pid),
        age_secs: Some(age_secs),
        error: None,
    };
    if std::fs::symlink_metadata(proc_root.join(parsed.writer_pid.to_string())).is_err() {
        status.freshness = ProducerFreshness::WriterGone;
    } else if ahead_secs > MAX_FOREGROUND_APP_CLOCK_SKEW_SECS as i64 {
        status.freshness = ProducerFreshness::ClockSkew;
    } else if age_secs > max_age_secs {
        status.freshness = ProducerFreshness::StaleAge;
    }
    status
}

const USAGE: &str = "\
usage: crabby-shell foreground-producer [--plan] [--file PATH]
         [--watch-secs N] [--display NAME] [--unit-file PATH]
       crabby-shell foreground-producer --status [--file PATH]
         [--max-age-secs N]
  --plan       dry-run plan (the default): print the exact
               crabby-wm argv a session would run for the
               foreground-app producer, the seam parent/
               target state, and the opt-in enable step.
               Writes, enables, and starts nothing; the
               packaged unit is not enabled by packaging.
  --status     metadata-only producer status from the seam
               stamp + writer pid (app identity is never
               printed); exit 0 only when live, 1 when
               absent/writer-gone/stale-age/clock-skew/
               unusable. File presence alone is not live.
  --file PATH  seam path (default: applets/foreground-app.txt
               under the backend roots, the path the
               session-services loop reads each tick)
  --watch-secs N
               producer re-check cadence, 5..=120
               (default 15, the packaged unit's value)
  --display NAME
               pin the X display in the planned argv
               (default: inherit the session's DISPLAY)
  --unit-file PATH
               also judge this unit file's ExecStart
               against the plan (guarded bounded read)
  --max-age-secs N
               --status only: oldest stamp still live,
               0..=600 (default 240)";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Mode {
    Plan,
    Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Args {
    mode: Mode,
    file: Option<PathBuf>,
    watch_secs: Option<u64>,
    display: Option<String>,
    unit_file: Option<PathBuf>,
    max_age_secs: Option<u64>,
}

fn value(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    match args.get(*i + 1) {
        Some(value) if !value.starts_with("--") => {
            *i += 1;
            Ok(value.clone())
        }
        _ => Err(format!("{flag} needs a value")),
    }
}

/// Canonical decimal in range, mirroring `crabby-wm`'s
/// `--watch-secs` and the session-services `--max-age-secs`
/// rules: digits only, no sign, no leading zero unless the
/// value is exactly `0`.
fn canonical_in_range(flag: &str, raw: &str, min: u64, max: u64) -> Result<u64, String> {
    let canonical = !raw.is_empty()
        && raw.bytes().all(|b| b.is_ascii_digit())
        && (raw.len() == 1 || !raw.starts_with('0'));
    let parsed = if canonical {
        raw.parse::<u64>().ok()
    } else {
        None
    };
    match parsed {
        Some(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(format!("invalid {flag} {raw:?} ({min}..={max})")),
    }
}

/// Strict structural parse, mirroring the other shell
/// subcommands: unknown, repeated, conflicting, or
/// value-less flags are errors (caller prints usage, exits
/// 2). No mode flag means `--plan`, the dry-run default.
fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut plan = false;
    let mut status = false;
    let mut file: Option<PathBuf> = None;
    let mut watch_secs: Option<u64> = None;
    let mut display: Option<String> = None;
    let mut unit_file: Option<PathBuf> = None;
    let mut max_age_secs: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--plan" => {
                if plan {
                    return Err("--plan given more than once".into());
                }
                plan = true;
            }
            "--status" => {
                if status {
                    return Err("--status given more than once".into());
                }
                status = true;
            }
            "--file" => {
                if file.is_some() {
                    return Err("--file given more than once".into());
                }
                let raw = value(args, &mut i, "--file")?;
                if raw.is_empty() {
                    return Err("--file must be non-empty".into());
                }
                file = Some(PathBuf::from(raw));
            }
            "--watch-secs" => {
                if watch_secs.is_some() {
                    return Err("--watch-secs given more than once".into());
                }
                let raw = value(args, &mut i, "--watch-secs")?;
                watch_secs = Some(canonical_in_range(
                    "--watch-secs",
                    &raw,
                    MIN_WATCH_SECS,
                    MAX_WATCH_SECS,
                )?);
            }
            "--display" => {
                if display.is_some() {
                    return Err("--display given more than once".into());
                }
                display = Some(value(args, &mut i, "--display")?);
            }
            "--unit-file" => {
                if unit_file.is_some() {
                    return Err("--unit-file given more than once".into());
                }
                let raw = value(args, &mut i, "--unit-file")?;
                if raw.is_empty() {
                    return Err("--unit-file must be non-empty".into());
                }
                unit_file = Some(PathBuf::from(raw));
            }
            "--max-age-secs" => {
                if max_age_secs.is_some() {
                    return Err("--max-age-secs given more than once".into());
                }
                let raw = value(args, &mut i, "--max-age-secs")?;
                max_age_secs = Some(canonical_in_range(
                    "--max-age-secs",
                    &raw,
                    0,
                    MAX_MAX_AGE_SECS,
                )?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if plan && status {
        return Err("--plan conflicts with --status".into());
    }
    let mode = if status { Mode::Status } else { Mode::Plan };
    match mode {
        Mode::Plan => {
            if max_age_secs.is_some() {
                return Err("--max-age-secs requires --status".into());
            }
        }
        Mode::Status => {
            for (given, flag) in [
                (watch_secs.is_some(), "--watch-secs"),
                (display.is_some(), "--display"),
                (unit_file.is_some(), "--unit-file"),
            ] {
                if given {
                    return Err(format!("{flag} conflicts with --status"));
                }
            }
        }
    }
    Ok(Args {
        mode,
        file,
        watch_secs,
        display,
        unit_file,
        max_age_secs,
    })
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `crabby-shell foreground-producer` — plan/status surface
/// for the packaged producer unit. Exit 2 on structural
/// argument errors, 1 when the plan is blocked or the
/// producer is not live, 0 when the plan is ready or the
/// producer is live.
pub fn foreground_producer_cli(args: &[String]) -> i32 {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("crabby-shell foreground-producer: {error}");
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let seam_path = parsed
        .file
        .clone()
        .unwrap_or_else(|| foreground_app_file(&default_roots()));
    match parsed.mode {
        Mode::Plan => {
            let plan = match producer_plan(
                seam_path,
                parsed.watch_secs.unwrap_or(DEFAULT_WATCH_SECS),
                parsed.display.clone(),
            ) {
                Ok(plan) => plan,
                Err(error) => {
                    eprintln!("crabby-shell foreground-producer: {error}");
                    eprintln!("{USAGE}");
                    return 2;
                }
            };
            let state = seam_state(&plan.seam_path);
            let unit_check = parsed
                .unit_file
                .as_ref()
                .map(|path| check_unit_file(path, &plan, &crate::settings::home_dir()));
            let mut blocked: Vec<String> = Vec::new();
            if let Some(reason) = &state.blocked_reason {
                blocked.push(reason.clone());
            }
            if let Some(check) = &unit_check {
                if *check != UnitCheck::Match {
                    blocked.push(match check.reason() {
                        Some(reason) => format!("unit file {}: {reason}", check.as_str()),
                        None => format!("unit file {}", check.as_str()),
                    });
                }
            }
            println!("mode=plan");
            println!("dry-run=1");
            println!("unit={UNIT_NAME}");
            // Nothing here queries systemd; claiming an
            // enabled/active state would be invented.
            println!("unit-enabled=not-queried");
            if let Some(check) = &unit_check {
                println!("unit-file={}", check.as_str());
            }
            println!("seam-path={}", plan.seam_path.display());
            println!("watch-secs={}", plan.watch_secs);
            println!("display={}", plan.display.as_deref().unwrap_or("inherit"));
            for (index, token) in plan.argv.iter().enumerate() {
                println!("argv[{index}]={token}");
            }
            println!("parent-state={}", state.parent);
            if state.parent == "missing" {
                println!("parent-created-by=unit-exec-start-pre");
            }
            println!("seam-state={}", state.seam);
            println!(
                "plan-state={}",
                if blocked.is_empty() {
                    "ready"
                } else {
                    "blocked"
                }
            );
            for reason in &blocked {
                println!("blocked-reason={}", one_line(reason));
            }
            println!(
                "next-step=copy packaging/linux/systemd/{UNIT_NAME} to \
                 ~/.config/systemd/user/, then systemctl --user daemon-reload \
                 && systemctl --user enable --now {UNIT_NAME} (printed only; \
                 this plan enables nothing)"
            );
            if blocked.is_empty() {
                0
            } else {
                1
            }
        }
        Mode::Status => {
            let max_age_secs = parsed.max_age_secs.unwrap_or(DEFAULT_MAX_AGE_SECS);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let status = producer_status(&seam_path, Path::new("/proc"), now, max_age_secs);
            println!("{}", status.summary_line(max_age_secs));
            if let Some(error) = &status.error {
                eprintln!("crabby-shell foreground-producer: {}", one_line(error));
            }
            if status.freshness == ProducerFreshness::Live {
                0
            } else {
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foreground_app::publish_foreground_app;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        base: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir().join(format!(
                "crabby-shell-foreground-producer-{tag}-{}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&base).unwrap();
            TempDir { base }
        }

        fn seam(&self) -> PathBuf {
            self.base.join("foreground-app.txt")
        }

        fn proc_root(&self, live_pids: &[u32]) -> PathBuf {
            let root = self.base.join("proc");
            for pid in live_pids {
                std::fs::create_dir_all(root.join(pid.to_string())).unwrap();
            }
            root
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn plan_argv_defaults_and_validation() {
        let seam = PathBuf::from("/home/u/.config/crabby/applets/foreground-app.txt");
        let plan = producer_plan(seam.clone(), DEFAULT_WATCH_SECS, None).unwrap();
        assert_eq!(
            plan.argv,
            strings(&[
                "crabby-wm",
                "--publish-foreground-app",
                "/home/u/.config/crabby/applets/foreground-app.txt",
                "--watch-secs",
                "15",
            ])
        );
        let pinned = producer_plan(seam.clone(), 5, Some(":0".into())).unwrap();
        assert_eq!(pinned.argv[5..], strings(&["--display", ":0"])[..]);
        assert!(producer_plan(seam.clone(), 120, None).is_ok());
        for bad_watch in [0, 4, 121, u64::MAX] {
            assert!(
                producer_plan(seam.clone(), bad_watch, None).is_err(),
                "{bad_watch}"
            );
        }
        for bad_display in ["", ":0 :1", ":0\n", " :0", &"d".repeat(129)] {
            assert!(
                producer_plan(seam.clone(), 15, Some(bad_display.into())).is_err(),
                "{bad_display:?}"
            );
        }
        for bad_seam in [
            PathBuf::new(),
            PathBuf::from("/"),
            PathBuf::from("/home/u/../foreground-app.txt"),
            PathBuf::from("/home/u/fore\nground-app.txt"),
        ] {
            assert!(
                producer_plan(bad_seam.clone(), 15, None).is_err(),
                "{bad_seam:?}"
            );
        }
    }

    #[test]
    fn seam_state_matrix() {
        let temp = TempDir::new("state");
        // Missing parent: not blocked, the unit creates it.
        let missing = temp.base.join("nope").join("foreground-app.txt");
        let state = seam_state(&missing);
        assert_eq!(state.parent, "missing");
        assert_eq!(state.seam, "absent");
        assert_eq!(state.blocked_reason, None);
        // Present parent, absent then present seam.
        let state = seam_state(&temp.seam());
        assert_eq!((state.parent, state.seam), ("present", "absent"));
        publish_foreground_app(&temp.seam(), Some("Browser"), 4242, 1_000_000).unwrap();
        let state = seam_state(&temp.seam());
        assert_eq!((state.parent, state.seam), ("present", "present"));
        assert_eq!(state.blocked_reason, None);
        // Non-regular target blocks.
        let dir_target = temp.base.join("a-dir");
        std::fs::create_dir_all(&dir_target).unwrap();
        let state = seam_state(&dir_target);
        assert_eq!(state.seam, "blocked");
        assert!(state.blocked_reason.unwrap().contains("not a regular file"));
        // Parent component is a regular file.
        let file_parent = temp.base.join("a-file");
        std::fs::write(&file_parent, "x").unwrap();
        let state = seam_state(&file_parent.join("foreground-app.txt"));
        assert_eq!(state.parent, "blocked");
    }

    #[cfg(unix)]
    #[test]
    fn seam_state_refuses_symlinks() {
        let temp = TempDir::new("state-symlink");
        let victim = temp.base.join("victim.txt");
        publish_foreground_app(&victim, Some("Browser"), 7, 1_000_000).unwrap();
        std::os::unix::fs::symlink(&victim, temp.seam()).unwrap();
        let state = seam_state(&temp.seam());
        assert_eq!(state.seam, "blocked");
        assert!(state.blocked_reason.unwrap().contains("symlink"));
        // Symlinked parent component.
        let real_dir = temp.base.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let linked_dir = temp.base.join("linked");
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
        let state = seam_state(&linked_dir.join("foreground-app.txt"));
        assert_eq!(state.parent, "blocked");
        assert!(state.blocked_reason.unwrap().contains("symlink"));
    }

    fn unit_text(exec: &str) -> String {
        format!(
            "[Unit]\nDescription=x\nAfter=graphical-session.target\n\
             PartOf=graphical-session.target\n\n[Service]\nType=simple\n\
             ExecStart={exec}\nRestart=on-failure\n\n[Install]\n\
             WantedBy=graphical-session.target\n"
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unit_check_matrix() {
        let home = PathBuf::from("/home/u");
        let seam = home.join(".config/crabby/applets/foreground-app.txt");
        let plan = producer_plan(seam, DEFAULT_WATCH_SECS, None).unwrap();
        // Packaged form: %h seam, /usr/local/bin program.
        let packaged = unit_text(
            "/usr/local/bin/crabby-wm --publish-foreground-app \
             %h/.config/crabby/applets/foreground-app.txt --watch-secs 15",
        );
        assert_eq!(check_unit_text(&packaged, &plan, &home), UnitCheck::Match);
        // A per-user install directory is equally a match.
        let local = unit_text(
            "/home/u/.local/bin/crabby-wm --publish-foreground-app \
             /home/u/.config/crabby/applets/foreground-app.txt --watch-secs 15",
        );
        assert_eq!(check_unit_text(&local, &plan, &home), UnitCheck::Match);
        for (exec, needle) in [
            (
                "/usr/local/bin/crabby-shell --publish-foreground-app %h/.config/crabby/applets/foreground-app.txt --watch-secs 15",
                "not crabby-wm",
            ),
            (
                "/usr/local/bin/crabby-wm --publish-foreground-app %h/.config/crabby/applets/other.txt --watch-secs 15",
                "not the planned seam",
            ),
            (
                "/usr/local/bin/crabby-wm --publish-foreground-app %h/.config/crabby/applets/foreground-app.txt",
                "no --watch-secs",
            ),
            (
                "/usr/local/bin/crabby-wm --publish-foreground-app %h/.config/crabby/applets/foreground-app.txt --watch-secs 30",
                "does not match the planned 15",
            ),
            (
                "/usr/local/bin/crabby-wm --publish-foreground-app %h/.config/crabby/applets/foreground-app.txt --watch-secs 15 --display :0",
                "--display :0 does not match the planned inherit",
            ),
            (
                "/usr/local/bin/crabby-wm --publish-foreground-app %h/.config/crabby/applets/foreground-app.txt --watch-secs 15 --bogus",
                "tokens",
            ),
            ("/usr/local/bin/crabby-wm", "--publish-foreground-app"),
        ] {
            match check_unit_text(&unit_text(exec), &plan, &home) {
                UnitCheck::Mismatch(reason) => {
                    assert!(reason.contains(needle), "{exec}: {reason}")
                }
                other => panic!("{exec}: expected mismatch, got {other:?}"),
            }
        }
        // No Install target, no ExecStart, two ExecStarts,
        // oversize: never a match.
        let no_install = packaged.replace(
            "WantedBy=graphical-session.target",
            "WantedBy=default.target",
        );
        assert!(matches!(
            check_unit_text(&no_install, &plan, &home),
            UnitCheck::Mismatch(_)
        ));
        assert!(matches!(
            check_unit_text("[Service]\nType=simple\n", &plan, &home),
            UnitCheck::Unusable(_)
        ));
        // Second ExecStart inside [Service] (one appended
        // after [Install] would be ignored by systemd, like
        // the proof5 wrong-section case).
        let two = packaged.replace(
            "[Install]",
            "ExecStart=/usr/local/bin/crabby-wm\n\n[Install]",
        );
        assert!(matches!(
            check_unit_text(&two, &plan, &home),
            UnitCheck::Unusable(_)
        ));
        let oversize = format!("{packaged}# {}\n", "x".repeat(MAX_UNIT_BYTES));
        assert!(matches!(
            check_unit_text(&oversize, &plan, &home),
            UnitCheck::Unusable(_)
        ));
        // A display-pinned plan matches only a pinned unit.
        let pinned_plan = producer_plan(
            home.join(".config/crabby/applets/foreground-app.txt"),
            15,
            Some(":0".into()),
        )
        .unwrap();
        let pinned_unit = unit_text(
            "/usr/local/bin/crabby-wm --publish-foreground-app \
             %h/.config/crabby/applets/foreground-app.txt --watch-secs 15 --display :0",
        );
        assert_eq!(
            check_unit_text(&pinned_unit, &pinned_plan, &home),
            UnitCheck::Match
        );
        assert!(matches!(
            check_unit_text(&packaged, &pinned_plan, &home),
            UnitCheck::Mismatch(_)
        ));
    }

    #[test]
    fn packaged_unit_matches_default_plan() {
        // The packaged unit and the plan default must not
        // drift: judge the real unit file against the
        // default plan for a fixture home.
        // Ancestors, not `../..`: the guarded unit read
        // refuses `..` components, as it should.
        let unit_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate lives under <root>/crates/crabby-shell")
            .join("packaging/linux/systemd")
            .join(UNIT_NAME);
        let home = PathBuf::from("/home/u");
        let plan = producer_plan(
            home.join(".config/crabby/applets/foreground-app.txt"),
            DEFAULT_WATCH_SECS,
            None,
        )
        .unwrap();
        assert_eq!(
            check_unit_file(&unit_path, &plan, &home),
            UnitCheck::Match,
            "packaged unit {} drifted from the default plan",
            unit_path.display()
        );
        // Absent unit file is its own verdict, not a match.
        let temp = TempDir::new("unit-absent");
        assert_eq!(
            check_unit_file(&temp.base.join("nope.service"), &plan, &home),
            UnitCheck::Absent
        );
    }

    #[cfg(unix)]
    #[test]
    fn unit_file_symlink_refused() {
        let temp = TempDir::new("unit-symlink");
        let home = PathBuf::from("/home/u");
        let plan = producer_plan(
            home.join(".config/crabby/applets/foreground-app.txt"),
            DEFAULT_WATCH_SECS,
            None,
        )
        .unwrap();
        let real = temp.base.join("real.service");
        std::fs::write(
            &real,
            unit_text(
                "/usr/local/bin/crabby-wm --publish-foreground-app \
                 %h/.config/crabby/applets/foreground-app.txt --watch-secs 15",
            ),
        )
        .unwrap();
        let link = temp.base.join("link.service");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            check_unit_file(&link, &plan, &home),
            UnitCheck::Unusable(_)
        ));
    }

    #[test]
    fn status_matrix() {
        let temp = TempDir::new("status");
        let proc_root = temp.proc_root(&[4242]);
        // Absent: no producer has published.
        let status = producer_status(&temp.seam(), &proc_root, 1_000_000, 240);
        assert_eq!(status.freshness, ProducerFreshness::Absent);
        assert_eq!(
            status.summary_line(240),
            "producer=absent app=unknown writer-pid=none age-secs=none max-age-secs=240"
        );
        // Live, app present; the identity never leaks into
        // the metadata-only summary.
        publish_foreground_app(&temp.seam(), Some("Browser"), 4242, 1_000_000).unwrap();
        let status = producer_status(&temp.seam(), &proc_root, 1_000_060, 240);
        assert_eq!(status.freshness, ProducerFreshness::Live);
        assert_eq!(status.app_present, Some(true));
        assert_eq!(status.age_secs, Some(60));
        assert!(!status.summary_line(240).contains("Browser"));
        // Live publishing explicit none is still a live
        // producer.
        publish_foreground_app(&temp.seam(), None, 4242, 1_000_000).unwrap();
        let status = producer_status(&temp.seam(), &proc_root, 1_000_060, 240);
        assert_eq!(status.freshness, ProducerFreshness::Live);
        assert_eq!(status.app_present, Some(false));
        // Age exactly the maximum is live; one second past
        // is stale-age even though the pid exists.
        publish_foreground_app(&temp.seam(), Some("Browser"), 4242, 1_000_000).unwrap();
        assert_eq!(
            producer_status(&temp.seam(), &proc_root, 1_000_240, 240).freshness,
            ProducerFreshness::Live
        );
        assert_eq!(
            producer_status(&temp.seam(), &proc_root, 1_000_241, 240).freshness,
            ProducerFreshness::StaleAge
        );
        // Clock skew: within tolerance reads age 0/live,
        // beyond it is clock-skew, never brand-new.
        let status = producer_status(
            &temp.seam(),
            &proc_root,
            1_000_000 - MAX_FOREGROUND_APP_CLOCK_SKEW_SECS as i64,
            240,
        );
        assert_eq!(status.freshness, ProducerFreshness::Live);
        assert_eq!(status.age_secs, Some(0));
        assert_eq!(
            producer_status(
                &temp.seam(),
                &proc_root,
                1_000_000 - MAX_FOREGROUND_APP_CLOCK_SKEW_SECS as i64 - 1,
                240,
            )
            .freshness,
            ProducerFreshness::ClockSkew
        );
        // Fresh stamp, gone writer: file presence plus
        // freshness is not a live producer.
        publish_foreground_app(&temp.seam(), Some("Browser"), 4243, 1_000_000).unwrap();
        let status = producer_status(&temp.seam(), &proc_root, 1_000_010, 240);
        assert_eq!(status.freshness, ProducerFreshness::WriterGone);
        assert_eq!(status.writer_pid, Some(4243));
        // Gone writer wins over skew/stale judgements.
        assert_eq!(
            producer_status(&temp.seam(), &proc_root, 900_000, 240).freshness,
            ProducerFreshness::WriterGone
        );
    }

    #[test]
    fn status_unusable_matrix() {
        let temp = TempDir::new("status-unusable");
        let proc_root = temp.proc_root(&[4242]);
        for (tag, text) in [
            ("malformed", "not a seam\n"),
            (
                "oversize",
                &format!(
                    "crabby-foreground-app 1\napp\t{}\nwriter-pid\t4242\nupdated-epoch-secs\t1000000\n",
                    "P".repeat(MAX_SEAM_BYTES)
                ),
            ),
        ] {
            std::fs::write(temp.seam(), text).unwrap();
            let status = producer_status(&temp.seam(), &proc_root, 1_000_000, 240);
            assert_eq!(status.freshness, ProducerFreshness::Unusable, "{tag}");
            assert!(status.error.is_some(), "{tag}");
            assert_eq!(status.app_present, None, "{tag}");
        }
        // Non-regular target.
        let dir_target = temp.base.join("a-dir");
        std::fs::create_dir_all(&dir_target).unwrap();
        assert_eq!(
            producer_status(&dir_target, &proc_root, 1_000_000, 240).freshness,
            ProducerFreshness::Unusable
        );
    }

    #[cfg(unix)]
    #[test]
    fn status_refuses_symlinked_seam() {
        let temp = TempDir::new("status-symlink");
        let proc_root = temp.proc_root(&[4242]);
        let victim = temp.base.join("victim.txt");
        publish_foreground_app(&victim, Some("Browser"), 4242, 1_000_000).unwrap();
        std::os::unix::fs::symlink(&victim, temp.seam()).unwrap();
        let status = producer_status(&temp.seam(), &proc_root, 1_000_000, 240);
        assert_eq!(status.freshness, ProducerFreshness::Unusable);
        assert!(status.error.unwrap().contains("symlink"));
    }

    #[test]
    fn cli_parse_matrix() {
        // Bare invocation is the dry-run plan default.
        let parsed = parse_args(&[]).unwrap();
        assert_eq!(parsed.mode, Mode::Plan);
        assert_eq!(parsed.watch_secs, None);
        let parsed = parse_args(&strings(&[
            "--plan",
            "--file",
            "/tmp/fg.txt",
            "--watch-secs",
            "30",
            "--display",
            ":0",
            "--unit-file",
            "/tmp/u.service",
        ]))
        .unwrap();
        assert_eq!(parsed.mode, Mode::Plan);
        assert_eq!(parsed.watch_secs, Some(30));
        let parsed = parse_args(&strings(&["--status", "--max-age-secs", "0"])).unwrap();
        assert_eq!(parsed.mode, Mode::Status);
        assert_eq!(parsed.max_age_secs, Some(0));
        assert!(parse_args(&strings(&["--status", "--max-age-secs", "600"])).is_ok());
        for bad in [
            vec!["--plan", "--status"],
            vec!["--plan", "--plan"],
            vec!["--status", "--status"],
            vec!["--status", "--watch-secs", "15"],
            vec!["--status", "--display", ":0"],
            vec!["--status", "--unit-file", "/tmp/u.service"],
            vec!["--max-age-secs", "60"],
            vec!["--plan", "--max-age-secs", "60"],
            vec!["--file"],
            vec!["--file", "--status"],
            vec!["--file", "a", "--file", "b"],
            vec!["--watch-secs", "4"],
            vec!["--watch-secs", "121"],
            vec!["--watch-secs", "015"],
            vec!["--watch-secs", "+15"],
            vec!["--watch-secs", "15s"],
            vec!["--status", "--max-age-secs", "601"],
            vec!["--status", "--max-age-secs", "-1"],
            vec!["--status", "--max-age-secs", "060"],
            vec!["--bogus"],
            vec!["--help"],
            vec!["positional"],
        ] {
            assert!(parse_args(&strings(&bad)).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_unit_sections_must_match_systemd_semantics() {
        let home = PathBuf::from("/home/u");
        let seam = home.join(".config/crabby/applets/foreground-app.txt");
        let plan = producer_plan(seam, DEFAULT_WATCH_SECS, None).unwrap();
        // ExecStart under [Install], WantedBy under [Service]:
        // systemd would neither run nor install this as planned.
        let text = "[Unit]\nDescription=x\n\n[Service]\nType=simple\n\
                    WantedBy=graphical-session.target\n\n[Install]\n\
                    ExecStart=/usr/local/bin/crabby-wm --publish-foreground-app \
                    %h/.config/crabby/applets/foreground-app.txt --watch-secs 15\n";
        assert_ne!(check_unit_text(text, &plan, &home), UnitCheck::Match);
        // Commented-out ExecStart is not an ExecStart.
        let text = "[Service]\n#ExecStart=/usr/local/bin/crabby-wm \
                    --publish-foreground-app %h/.config/crabby/applets/foreground-app.txt \
                    --watch-secs 15\n\n[Install]\nWantedBy=graphical-session.target\n";
        assert_ne!(check_unit_text(text, &plan, &home), UnitCheck::Match);
    }
}
