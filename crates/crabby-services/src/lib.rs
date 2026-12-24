//! Crabby Services core: service discovery, parsing, guarded control
//! actions and a semantic agent API. Pure Rust, no new dependencies;
//! the only external programs ever invoked are the platform's own
//! service tools (`systemctl` / `service` on Linux), always with an
//! argument vector (never a shell) and a validated unit name.
//!
//! Backends:
//! - Linux systemd: real, via `systemctl list-units` / `list-unit-files`
//!   / `show` parsing and `systemctl start|stop|...` for control.
//! - Linux SysV init: fallback listing from `/etc/init.d` when systemd
//!   is unavailable; start/stop/restart via `service`, enable/disable
//!   honestly reported as unsupported here.
//! - Windows SCM: real enumeration/control via direct advapi32 FFI
//!   (`EnumServicesStatusExW`, `QueryServiceConfigW`, `StartServiceW`,
//!   `ControlService`, `ChangeServiceConfigW`; see `winmac` module).
//! - macOS launchd: real enumeration/control via `launchctl`
//!   (`list` / `print` / `kickstart` / `kill` / `enable` / `disable`).
//!   Both are cross-checked for windows-gnu / macos-arm64 and their
//!   parsers are fixture-tested, but neither has been run on real
//!   Windows/macOS hardware yet — OS errors surface verbatim.
//!
//! Control actions are never executed silently: callers go through
//! [`ConfirmationGate`] (GUI dialog) or the agent API's
//! `confirmed` flag, every attempt lands in an audit log, and
//! privilege failures are reported verbatim-ish ("needs administrator
//! privileges ...") rather than escalating behind the user's back.
//! This crate never runs `sudo`/`pkexec` itself.

use std::collections::HashMap;

pub mod bundle;
pub mod lifecycle;
pub mod unitfiles;
pub mod units;
pub use bundle::{
    export_csv, health, labels, load_prefs, parse_locale, save_prefs, Health, Labels, Locale, Prefs,
};
pub use unitfiles::{
    discover_offline, enumerate_unit_files, enumerate_unit_files_in_kinds, parse_unit_file,
    UnitFile,
};
pub use units::{
    analyse_graph, format_epoch_utc, format_timespan_us, instantiate_template, journal_tail_plan,
    next_elapse_utc, parse_journal_json, parse_on_calendar, parse_timespan_us, parse_unit_name,
    unescape_instance, user_unit_dirs, user_unit_dirs_from_env, validate_instance, CalendarSpec,
    GraphReport, InstantiatedUnit, JournalEntry, JournalTailPlan, UnitKind, UnitName, UnitScope,
};
mod winmac;
pub use winmac::{
    launchd_state, parse_launchctl_print, parse_sc_qc, sc_state_from_code, sc_state_name,
    startup_from_sc_start_type, LaunchdPrint, ScConfig,
};

// ---------- model ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Systemd,
    SysVInit,
    WindowsScm,
    Launchd,
}

impl Backend {
    pub fn label(self) -> &'static str {
        match self {
            Backend::Systemd => "systemd",
            Backend::SysVInit => "SysV init (/etc/init.d)",
            Backend::WindowsScm => "Windows Service Control Manager",
            Backend::Launchd => "macOS launchd",
        }
    }
    /// The backend this build would use on the current OS.
    pub fn native() -> Backend {
        #[cfg(target_os = "windows")]
        {
            Backend::WindowsScm
        }
        #[cfg(target_os = "macos")]
        {
            Backend::Launchd
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Backend::Systemd
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Running,
    /// Active but the main process already exited (oneshot units).
    Exited,
    Stopped,
    Failed,
    /// Frozen in place (SIGSTOP / SCM paused): still loaded, not running.
    Paused,
    Starting,
    Stopping,
    Unknown,
}

impl ServiceState {
    pub fn label(self) -> &'static str {
        match self {
            ServiceState::Running => "Running",
            ServiceState::Exited => "Exited",
            ServiceState::Stopped => "Stopped",
            ServiceState::Failed => "Failed",
            ServiceState::Paused => "Paused",
            ServiceState::Starting => "Starting",
            ServiceState::Stopping => "Stopping",
            ServiceState::Unknown => "Unknown",
        }
    }
    pub fn is_running(self) -> bool {
        self == ServiceState::Running
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Startup {
    Enabled,
    Disabled,
    /// No [Install] section; can only be started as a dependency.
    Static,
    Masked,
    /// Windows SCM start types.
    Automatic,
    Manual,
    Unknown,
}

impl Startup {
    pub fn label(self) -> &'static str {
        match self {
            Startup::Enabled => "Enabled",
            Startup::Disabled => "Disabled",
            Startup::Static => "Static",
            Startup::Masked => "Masked",
            Startup::Automatic => "Automatic",
            Startup::Manual => "Manual",
            Startup::Unknown => "Unknown",
        }
    }
    pub fn is_enabled(self) -> bool {
        matches!(self, Startup::Enabled | Startup::Automatic)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Service {
    /// Canonical id: systemd unit (`sshd.service`), init script name,
    /// SCM service name or launchd label.
    pub id: String,
    /// Human name: id without the `.service` suffix (or SCM display name).
    pub name: String,
    pub description: String,
    pub state: ServiceState,
    pub startup: Startup,
    /// Raw backend fields, kept for the detail pane / agent API.
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
    pub backend: Backend,
}

impl Service {
    fn new(id: &str, backend: Backend) -> Self {
        Self {
            name: crate::units::parse_unit_name(id)
                .map(|n| n.stem)
                .unwrap_or_else(|_| id.to_string()),
            id: id.to_string(),
            description: String::new(),
            state: ServiceState::Unknown,
            startup: Startup::Unknown,
            load_state: String::new(),
            active_state: String::new(),
            sub_state: String::new(),
            main_pid: None,
            backend,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServiceDetail {
    pub id: String,
    pub description: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub unit_file_state: String,
    pub main_pid: Option<u32>,
    pub exec_start: String,
    pub fragment_path: String,
    pub user: String,
    pub result: String,
    pub n_restarts: Option<u64>,
    pub memory_current: Option<u64>,
    pub tasks_current: Option<u64>,
    pub active_since: String,
    pub requires: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    pub running: usize,
    pub stopped: usize,
    pub failed: usize,
    pub paused: usize,
    pub enabled: usize,
}

pub fn counts(services: &[Service]) -> Counts {
    let mut c = Counts {
        total: services.len(),
        ..Counts::default()
    };
    for s in services {
        match s.state {
            ServiceState::Running | ServiceState::Starting => c.running += 1,
            ServiceState::Failed => c.failed += 1,
            ServiceState::Paused => c.paused += 1,
            ServiceState::Stopped | ServiceState::Exited => c.stopped += 1,
            _ => {}
        }
        if s.startup.is_enabled() {
            c.enabled += 1;
        }
    }
    c
}

// ---------- systemd parsing ----------

fn systemd_state(active: &str, sub: &str) -> ServiceState {
    match (active, sub) {
        ("failed", _) | (_, "failed") => ServiceState::Failed,
        ("activating", _) => ServiceState::Starting,
        ("deactivating", _) => ServiceState::Stopping,
        ("active", "running") => ServiceState::Running,
        ("active", "exited") => ServiceState::Exited,
        // Any other sub-state under `active` is not a shape
        // systemctl emits for a service; claiming Running
        // would be a false-ready verdict on hostile output.
        ("active", _) => ServiceState::Unknown,
        ("inactive", _) => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    }
}

/// Parse `systemctl list-units --type=service --all --no-legend` output.
/// Columns: UNIT LOAD ACTIVE SUB DESCRIPTION... Failed units are
/// prefixed with a bullet glyph, which is stripped.
pub fn parse_systemctl_list_units(text: &str) -> Vec<Service> {
    // Bounded, validated, sanitised, de-duplicated: hostile output
    // must not inject path-shaped ids, terminal escapes/bidi in
    // descriptions, or a second row spoofing an earlier unit.
    let mut out: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // systemctl emits LF with ASCII-space columns and at most
    // one bullet, only on failed units: split('\n'), not
    // lines(), and no Unicode-whitespace trim repair — a
    // CRLF/NBSP/tab row is garbled evidence, not Running.
    for raw in text.split('\n').take(8192) {
        if raw.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let (bullet, line) = match raw.strip_prefix("● ") {
            Some(rest) => (true, rest),
            None if raw.starts_with('●') => continue,
            None => (false, raw.trim_start_matches(' ')),
        };
        if line.is_empty() {
            continue;
        }
        // Tokenise on ASCII spaces, keeping description intact.
        let mut fields: Vec<&str> = Vec::with_capacity(5);
        let mut rest = line;
        for _ in 0..4 {
            rest = rest.trim_start_matches(' ');
            match rest.find(' ') {
                Some(i) => {
                    fields.push(&rest[..i]);
                    rest = &rest[i..];
                }
                // A unit with no Description= ends after the
                // fourth column; dropping the row hid failed
                // units from health entirely.
                None => {
                    if !rest.is_empty() {
                        fields.push(rest);
                        rest = "";
                    }
                    break;
                }
            }
        }
        if fields.len() < 4
            || !fields[0].contains('.')
            || validate_service_id(fields[0]).is_err()
            || (bullet && fields[2] != "failed" && fields[3] != "failed")
        {
            continue;
        }
        // A duplicate row poisons the unit whole: first-wins
        // let a Running row hide a contradicting Failed row.
        if !seen.insert(fields[0].to_string()) {
            poisoned.insert(fields[0].to_string());
            continue;
        }
        let mut svc = Service::new(fields[0], Backend::Systemd);
        svc.load_state = bundle::sanitize_text(fields[1], 64);
        svc.active_state = bundle::sanitize_text(fields[2], 64);
        svc.sub_state = bundle::sanitize_text(fields[3], 64);
        svc.state = systemd_state(fields[2], fields[3]);
        // An unloaded/masked/error unit cannot be running:
        // contradictory columns are Unknown, never Running.
        if fields[1] != "loaded"
            && matches!(
                svc.state,
                ServiceState::Running | ServiceState::Exited | ServiceState::Starting
            )
        {
            svc.state = ServiceState::Unknown;
        }
        svc.description = bundle::sanitize_text(rest.trim_matches(' '), 300);
        out.push(svc);
    }
    out.retain(|svc| !poisoned.contains(&svc.id));
    out
}

fn parse_startup(word: &str) -> Startup {
    match word {
        "enabled" | "enabled-runtime" => Startup::Enabled,
        // linked/alias prove a symlink exists, not boot
        // enablement; counting them as Enabled inflated the
        // enabled-at-boot count and blocked Enable as done.
        "linked" | "linked-runtime" | "alias" => Startup::Static,
        "disabled" => Startup::Disabled,
        "static" | "indirect" | "generated" | "transient" => Startup::Static,
        "masked" | "masked-runtime" => Startup::Masked,
        _ => Startup::Unknown,
    }
}

/// Canonical unsigned spelling: digits only, no sign, no leading
/// zeros (`+5`/`05` are not spellings systemctl/sc.exe/launchctl
/// print, and accepting them lets garbled evidence read as real).
pub(crate) fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Parse `systemctl list-unit-files --type=service --no-legend` output.
/// Columns: UNIT FILE STATE [PRESET]. Returns unit -> startup.
pub fn parse_unit_files(text: &str) -> HashMap<String, Startup> {
    let mut map = HashMap::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Exact LF/ASCII-space grammar, no leading indent, as
    // systemctl prints it; duplicates poison (below).
    for line in text.split('\n').take(8192) {
        if line.starts_with(' ') || line.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let mut it = line.split(' ').filter(|f| !f.is_empty());
        if let (Some(unit), Some(state)) = (it.next(), it.next()) {
            // Exactly UNIT STATE [PRESET]: a fourth column or a
            // preset systemctl never prints is garbled/spoofed
            // evidence, not an enabled-at-boot verdict.
            let preset = it.next();
            let shape_ok = it.next().is_none()
                && preset.is_none_or(|p| matches!(p, "enabled" | "disabled" | "-"));
            if shape_ok
                && unit.contains('.')
                && validate_service_id(unit).is_ok()
                && map.len() < 8192
            {
                // A duplicate line poisons the unit: first-wins
                // let an enabled row hide a disabled one.
                if map.insert(unit.to_string(), parse_startup(state)).is_some() {
                    poisoned.insert(unit.to_string());
                }
            }
        }
    }
    for unit in &poisoned {
        map.remove(unit);
    }
    map
}

/// Fill in startup states from a unit-files map. Units that only exist
/// as files (never loaded) are appended as stopped services, so a
/// disabled service is still listed and can be enabled/started.
pub fn merge_unit_files(services: &mut Vec<Service>, files: &HashMap<String, Startup>) {
    for svc in services.iter_mut() {
        if let Some(startup) = files.get(&svc.id) {
            svc.startup = *startup;
        }
    }
    let mut known: std::collections::HashSet<String> =
        services.iter().map(|s| s.id.clone()).collect();
    for (unit, startup) in files {
        // Template instances (getty@tty1.service) are runnable
        // units and are listed; bare templates (autovt@.service)
        // are not.
        if known.insert(unit.clone()) && unit.ends_with(".service") && !unit.ends_with("@.service")
        {
            let mut svc = Service::new(unit, Backend::Systemd);
            svc.state = ServiceState::Stopped;
            svc.startup = *startup;
            if *startup == Startup::Masked {
                // A masked unit is not merely "not-loaded/dead":
                // say so, or enable/start look merely disabled.
                svc.load_state = "masked".into();
                svc.active_state = "inactive".into();
                svc.sub_state = "masked".into();
            } else {
                svc.load_state = "not-loaded".into();
                svc.active_state = "inactive".into();
                svc.sub_state = "dead".into();
            }
            services.push(svc);
        }
    }
}

/// Parse `systemctl show <unit>` key=value output.
pub fn parse_systemctl_show(text: &str) -> ServiceDetail {
    let mut d = ServiceDetail::default();
    // First occurrence wins for scalars (systemctl show emits each
    // key once; a duplicate is spoofing), values sanitised/capped,
    // dependency ids validated and de-duplicated.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for line in text.split('\n').take(8192) {
        // A CR is not part of systemctl output; lines() would
        // strip it and launder CRLF evidence.
        if line.contains('\r') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !seen.insert(key) {
            continue;
        }
        // Numeric fields are judged on the raw value: systemctl
        // prints `MainPID=123` unpadded, so `MainPID= 123` is
        // garbled evidence, not a pid. Text fields keep the trim.
        let raw_value = value;
        let value = value.trim();
        let clean = |cap: usize| bundle::sanitize_text(value, cap);
        let deps = |value: &str| -> Vec<String> {
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            value
                .split(' ')
                .filter(|v| {
                    !v.is_empty()
                        && v.contains('.')
                        && validate_service_id(v).is_ok()
                        && seen.insert(v)
                })
                .take(256)
                .map(str::to_string)
                .collect()
        };
        match key {
            // An id that is not a plausible unit name is dropped,
            // never carried as the detail's identity.
            "Id" if raw_value == value && validate_service_id(value).is_ok() => {
                d.id = value.to_string()
            }
            "Description" => d.description = clean(300),
            "LoadState" if raw_value == value => d.load_state = clean(64),
            "ActiveState" if raw_value == value => d.active_state = clean(64),
            "SubState" if raw_value == value => d.sub_state = clean(64),
            "UnitFileState" if raw_value == value => d.unit_file_state = clean(64),
            "MainPID" => {
                d.main_pid = parse_canonical_u64(raw_value)
                    .and_then(|p| u32::try_from(p).ok())
                    .filter(|p| *p != 0 && *p <= i32::MAX as u32)
            }
            "FragmentPath" if raw_value == value => d.fragment_path = clean(1024),
            "User" if raw_value == value => d.user = clean(64),
            "Result" if raw_value == value => d.result = clean(64),
            "NRestarts" => d.n_restarts = parse_canonical_u64(raw_value),
            // systemd prints UINT64_MAX when cgroup accounting is
            // unset; that sentinel is not a memory/task figure.
            "MemoryCurrent" => {
                d.memory_current = parse_canonical_u64(raw_value).filter(|v| *v != u64::MAX)
            }
            "TasksCurrent" => {
                d.tasks_current = parse_canonical_u64(raw_value).filter(|v| *v != u64::MAX)
            }
            "ActiveEnterTimestamp" if raw_value == value => d.active_since = clean(128),
            "ExecStart" if raw_value == value => d.exec_start = parse_exec_start(value),
            "Requires" => d.requires = deps(value),
            "Wants" => d.wants = deps(value),
            "After" => d.after = deps(value),
            "Before" => d.before = deps(value),
            "Conflicts" => d.conflicts = deps(value),
            _ => {}
        }
    }
    d
}

/// `ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ... }`
fn parse_exec_start(value: &str) -> String {
    // Exact systemctl shape only: `{ path=... ; argv[]=... ; ... }`.
    // Searching for argv[]=/path= anywhere let junk text mint a
    // command identity.
    let Some(inner) = value
        .strip_prefix("{ path=")
        .and_then(|v| v.strip_suffix(" }"))
    else {
        return String::new();
    };
    let Some((path, rest)) = inner.split_once(" ; argv[]=") else {
        return String::new();
    };
    if path.is_empty() || path.contains([' ', ';']) {
        return String::new();
    }
    let argv = rest.split(" ; ").next().unwrap_or("");
    if argv.is_empty() || argv.contains(';') {
        return String::new();
    }
    unitfiles::redact_exec(argv)
}

// ---------- SysV init fallback ----------

/// Build services from `/etc/init.d` entry names. State is honestly
/// Unknown: probing every script with `status` is slow and several
/// scripts do not implement it.
pub fn services_from_initd(names: &[String]) -> Vec<Service> {
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    names
        .iter()
        .take(4096)
        .filter(|n| {
            !n.starts_with('.')
                && validate_service_id(n).is_ok()
                && seen.insert(n.as_str())
                && !matches!(
                    n.as_str(),
                    "README" | "skeleton" | "rc" | "rcS" | "functions" | "halt" | "reboot"
                )
        })
        .map(|n| {
            let mut svc = Service::new(n, Backend::SysVInit);
            svc.description = "SysV init script".into();
            svc
        })
        .collect()
}

// ---------- Windows SCM / launchd text parsers (see winmac for execution) ----------

/// Parse `sc.exe query type= service state= all` blocks:
/// SERVICE_NAME / DISPLAY_NAME / STATE : 4  RUNNING ...
pub fn parse_sc_query(text: &str) -> Vec<Service> {
    // Bounded/sanitised/de-duplicated; state from the numeric code
    // (or an exact state word), never a substring search that a
    // trailing "(not RUNNING)" could spoof.
    let mut out: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut current_live = false;
    // First DISPLAY_NAME/STATE per block wins (sc.exe emits
    // each once); a duplicate must not flip the verdict.
    let mut seen_display = false;
    let mut seen_state = false;
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // sc.exe is CRLF (lines() is right there) but indents with
    // ASCII spaces only: Unicode trim repaired NBSP indent.
    for line in text.lines().take(32768) {
        let line = line.trim_matches(' ');
        if let Some(name) = line.strip_prefix("SERVICE_NAME:") {
            seen_display = false;
            seen_state = false;
            let name = bundle::sanitize_text(name.trim_matches(' '), 255);
            // A duplicate block poisons the service whole.
            if validate_service_id(&name).is_ok() && !seen.insert(name.clone()) {
                poisoned.insert(name.clone());
            }
            current_live = !name.is_empty()
                && validate_service_id(&name).is_ok()
                && !poisoned.contains(&name)
                && out.len() < 8192;
            if current_live {
                out.push(Service::new(&name, Backend::WindowsScm));
            }
        } else if !current_live {
            continue;
        } else if let Some(display) = line.strip_prefix("DISPLAY_NAME:") {
            if seen_display {
                continue;
            }
            seen_display = true;
            if let Some(svc) = out.last_mut() {
                let display = bundle::sanitize_text(display.trim_matches(' '), 300);
                svc.name = display.clone();
                svc.description = display;
            }
        } else if line
            .strip_prefix("STATE")
            .is_some_and(|rest| rest.trim_start_matches(' ').starts_with(':'))
        {
            if seen_state {
                continue;
            }
            seen_state = true;
            if let Some(svc) = out.last_mut() {
                // `STATE : 4  RUNNING`: canonical code first, and
                // the label must agree with it. `4 STOPPED`, a
                // lookalike key, or `04`/`+4` is Unknown, never a
                // verdict guessed from one half. Trailing text
                // after a matching label (e.g. `(not RUNNING)`)
                // does not change the agreed verdict.
                // Exactly one colon: `STATE ::: 4 RUNNING` is
                // garbled, not a verdict.
                let rest = line["STATE".len()..].trim_start_matches(' ');
                let rest = rest.strip_prefix(':').unwrap_or(rest);
                let mut words = rest.split(' ').filter(|w| !w.is_empty());
                let code = words
                    .next()
                    .and_then(parse_canonical_u64)
                    .and_then(|c| u32::try_from(c).ok())
                    .filter(|c| (1..=7).contains(c));
                let label_ok = match (code, words.next()) {
                    (Some(c), Some(label)) => {
                        label == winmac::sc_state_name(c).to_ascii_uppercase()
                    }
                    (Some(_), None) => true,
                    _ => false,
                };
                svc.state = match code.filter(|_| label_ok) {
                    Some(c) => winmac::sc_state_from_code(c),
                    None => ServiceState::Unknown,
                };
                svc.active_state = match code.filter(|_| label_ok) {
                    Some(c) => winmac::sc_state_name(c).into(),
                    None => "unknown".into(),
                };
            }
        }
    }
    out.retain(|svc| !poisoned.contains(&svc.id));
    out
}

/// Parse `launchctl list` output: `PID  Status  Label` (PID is `-`
/// when the job is not running). The header row is skipped.
pub fn parse_launchctl_list(text: &str) -> Vec<Service> {
    let mut out: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // launchctl is tab-separated LF with an exact header row;
    // space/NBSP/CRLF repair minted Running, and a duplicate
    // row poisons instead of first-wins.
    for line in text.split('\n').take(8192) {
        if line == "PID\tStatus\tLabel" || line.contains('\r') {
            continue;
        }
        let mut it = line.split('\t');
        let (Some(pid), Some(status), Some(label)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        if validate_service_id(label).is_err() {
            continue;
        }
        if !seen.insert(label.into()) {
            poisoned.insert(label.into());
            continue;
        }
        let mut svc = Service::new(label, Backend::Launchd);
        // Canonical columns only: garbage/`+123`/`0123` PID or
        // status, or a fourth column, is Unknown evidence, never
        // a clean Stopped verdict. PID 0 is not a process.
        let canonical_status = |s: &str| -> Option<i64> {
            let digits = s.strip_prefix('-').unwrap_or(s);
            if digits.is_empty()
                || !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
                || s == "-0"
            {
                return None;
            }
            s.parse().ok()
        };
        let extra = it.next().is_some();
        svc.main_pid = if pid == "-" {
            None
        } else {
            parse_canonical_u64(pid)
                .and_then(|p| u32::try_from(p).ok())
                .filter(|p| *p != 0 && *p <= i32::MAX as u32)
        };
        // `0` is launchctl's other not-running spelling here.
        let pid_ok = pid == "-" || pid == "0" || svc.main_pid.is_some();
        svc.state = match (extra, pid_ok, canonical_status(status)) {
            (false, true, Some(_)) if svc.main_pid.is_some() => ServiceState::Running,
            (false, true, Some(s)) if s != 0 => {
                // launchctl Status is the last exit status: a
                // crashed or signalled job is Failed, not merely
                // Stopped, or health reports no failures for it.
                ServiceState::Failed
            }
            (false, true, Some(_)) => ServiceState::Stopped,
            _ => ServiceState::Unknown,
        };
        out.push(svc);
    }
    out.retain(|svc| !poisoned.contains(&svc.id));
    out
}

// ---------- search / filter / sort ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateFilter {
    All,
    Running,
    Stopped,
    Failed,
    Enabled,
    Disabled,
}

impl StateFilter {
    pub const ALL: [StateFilter; 6] = [
        StateFilter::All,
        StateFilter::Running,
        StateFilter::Stopped,
        StateFilter::Failed,
        StateFilter::Enabled,
        StateFilter::Disabled,
    ];
    pub fn label(self) -> &'static str {
        match self {
            StateFilter::All => "All",
            StateFilter::Running => "Running",
            StateFilter::Stopped => "Stopped",
            StateFilter::Failed => "Failed",
            StateFilter::Enabled => "Enabled",
            StateFilter::Disabled => "Disabled",
        }
    }
    pub fn matches(self, svc: &Service) -> bool {
        match self {
            StateFilter::All => true,
            StateFilter::Running => svc.state.is_running(),
            StateFilter::Stopped => {
                matches!(svc.state, ServiceState::Stopped | ServiceState::Exited)
            }
            StateFilter::Failed => svc.state == ServiceState::Failed,
            StateFilter::Enabled => svc.startup.is_enabled(),
            StateFilter::Disabled => {
                matches!(svc.startup, Startup::Disabled | Startup::Masked)
            }
        }
    }
}

pub fn filter_services<'a>(
    services: &'a [Service],
    query: &str,
    filter: StateFilter,
) -> Vec<&'a Service> {
    // Allocation-free ASCII case-insensitive search: lowercasing
    // every field of every service per keystroke/frame is
    // quadratic-feeling work on a large list.
    fn contains_ci(haystack: &str, needle: &str) -> bool {
        let (h, n) = (haystack.as_bytes(), needle.as_bytes());
        !n.is_empty() && h.len() >= n.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
    }
    let q: String = query.trim().chars().take(256).collect();
    services
        .iter()
        .filter(|s| filter.matches(s))
        .filter(|s| {
            q.is_empty()
                || contains_ci(&s.id, &q)
                || contains_ci(&s.name, &q)
                || contains_ci(&s.description, &q)
        })
        .collect()
}

/// Running first, then failed, then the rest; alphabetical inside.
pub fn sort_services(services: &mut [Service]) {
    fn rank(s: &Service) -> u8 {
        match s.state {
            ServiceState::Running | ServiceState::Starting => 0,
            ServiceState::Failed => 1,
            ServiceState::Paused => 2,
            ServiceState::Exited => 3,
            ServiceState::Stopped => 4,
            _ => 5,
        }
    }
    services.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.id.cmp(&b.id)));
}

// ---------- control actions ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
    Pause,
    Resume,
    Enable,
    Disable,
}

impl Action {
    pub const ALL: [Action; 7] = [
        Action::Start,
        Action::Stop,
        Action::Restart,
        Action::Pause,
        Action::Resume,
        Action::Enable,
        Action::Disable,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Action::Start => "Start",
            Action::Stop => "Stop",
            Action::Restart => "Restart",
            Action::Pause => "Pause",
            Action::Resume => "Resume",
            Action::Enable => "Enable",
            Action::Disable => "Disable",
        }
    }
    pub fn verb(self) -> &'static str {
        match self {
            Action::Start => "start",
            Action::Stop => "stop",
            Action::Restart => "restart",
            Action::Pause => "pause",
            Action::Resume => "resume",
            Action::Enable => "enable",
            Action::Disable => "disable",
        }
    }
    /// The action that undoes this one, for audit/undo notes.
    /// Restart has no true inverse; it is its own note.
    pub fn inverse(self) -> Option<Action> {
        match self {
            Action::Start => Some(Action::Stop),
            Action::Stop => Some(Action::Start),
            Action::Pause => Some(Action::Resume),
            Action::Resume => Some(Action::Pause),
            Action::Enable => Some(Action::Disable),
            Action::Disable => Some(Action::Enable),
            Action::Restart => None,
        }
    }
    pub fn undo_note(self, id: &str) -> String {
        match self.inverse() {
            Some(inv) => format!("Undo: {} {id}", inv.verb()),
            None => format!("No direct undo for restart; {id} keeps running with fresh state"),
        }
    }
    pub fn consequence(self, id: &str) -> String {
        match self {
            Action::Start => format!("{id} will start now. It will not be enabled at boot unless you also enable it."),
            Action::Stop => format!("{id} will stop now. Anything depending on it may fail until it is started again."),
            Action::Restart => format!("{id} will stop and start again. Active connections to it will drop."),
            Action::Pause => format!("{id} will be frozen in place (paused). It stays loaded but does no work until resumed."),
            Action::Resume => format!("{id} will resume from its paused state and continue where it left off."),
            Action::Enable => format!("{id} will start automatically at boot. It is not started right now."),
            Action::Disable => format!("{id} will no longer start at boot. A running instance keeps running until stopped."),
        }
    }
    /// Whether the action makes sense for this service right now,
    /// with the reason when it does not.
    pub fn availability(self, svc: &Service) -> Result<(), String> {
        // Runtime actions mirror lifecycle::transition: unknown or
        // transitional state, and masked units, are never "ready".
        // (Previously Start/Stop/Restart on Unknown, Restart on a
        // masked unit, and Disable on a masked unit all read Ok.)
        let masked = svc.startup == Startup::Masked;
        match self {
            Action::Start if masked => {
                Err(format!("{} is masked; unmask it before starting", svc.id))
            }
            Action::Start if svc.state.is_running() => {
                Err(format!("{} is already running", svc.id))
            }
            Action::Start if svc.state == ServiceState::Paused => Err(format!(
                "{} is paused; resume it instead of starting",
                svc.id
            )),
            Action::Start
                if !matches!(
                    svc.state,
                    ServiceState::Stopped | ServiceState::Failed | ServiceState::Exited
                ) =>
            {
                Err(format!(
                    "{} is {}; refresh before starting",
                    svc.id,
                    svc.state.label().to_ascii_lowercase()
                ))
            }
            Action::Stop
                if !matches!(
                    svc.state,
                    ServiceState::Running | ServiceState::Paused | ServiceState::Failed
                ) =>
            {
                Err(format!("{} is not running", svc.id))
            }
            Action::Restart if masked => {
                Err(format!("{} is masked; unmask it before restarting", svc.id))
            }
            Action::Restart
                if matches!(
                    svc.state,
                    ServiceState::Unknown | ServiceState::Starting | ServiceState::Stopping
                ) =>
            {
                Err(format!(
                    "{} is {}; refresh before restarting",
                    svc.id,
                    svc.state.label().to_ascii_lowercase()
                ))
            }
            Action::Pause if svc.state != ServiceState::Running => {
                Err(format!("{} is not running, so it cannot be paused", svc.id))
            }
            Action::Resume if svc.state != ServiceState::Paused => {
                Err(format!("{} is not paused", svc.id))
            }
            Action::Enable if svc.startup.is_enabled() => {
                Err(format!("{} is already enabled", svc.id))
            }
            Action::Enable if svc.startup == Startup::Static => Err(format!(
                "{} is static (no install section); it starts only as a dependency",
                svc.id
            )),
            Action::Enable if masked => {
                Err(format!("{} is masked; unmask it before enabling", svc.id))
            }
            Action::Enable if svc.startup == Startup::Unknown => Err(format!(
                "{} startup state is unknown; refresh before enabling",
                svc.id
            )),
            Action::Disable if svc.startup == Startup::Disabled => {
                Err(format!("{} is already disabled", svc.id))
            }
            Action::Disable if svc.startup == Startup::Static => {
                Err(format!("{} is static; there is nothing to disable", svc.id))
            }
            Action::Disable if masked => {
                Err(format!("{} is masked; there is nothing to disable", svc.id))
            }
            Action::Disable if svc.startup == Startup::Unknown => Err(format!(
                "{} startup state is unknown; refresh before disabling",
                svc.id
            )),
            _ if svc.backend == Backend::SysVInit
                && matches!(
                    self,
                    Action::Enable | Action::Disable | Action::Pause | Action::Resume
                ) =>
            {
                Err(
                    "Enable/disable/pause/resume for SysV init scripts is not supported here"
                        .into(),
                )
            }
            _ => Ok(()),
        }
    }
    /// The exact command that would run, for confirmation dialogs and
    /// audit logs. Display only; execution uses an argument vector.
    pub fn command_preview(self, backend: Backend, id: &str) -> String {
        // Display/audit text: a hostile id must not inject
        // newlines/escapes into dialogs or logs.
        let id = &bundle::sanitize_text(id, 255);
        let id = id.as_str();
        match backend {
            Backend::Systemd => match self {
                // No systemctl pause verb: freeze/thaw the unit's
                // processes with signals, which is what run_action does.
                Action::Pause => format!("systemctl kill --signal=SIGSTOP {id}"),
                Action::Resume => format!("systemctl kill --signal=SIGCONT {id}"),
                _ => format!("systemctl {} {id}", self.verb()),
            },
            Backend::SysVInit => format!("service {id} {}", self.verb()),
            Backend::WindowsScm => match self {
                Action::Enable => format!("sc.exe config {id} start= auto"),
                Action::Disable => format!("sc.exe config {id} start= disabled"),
                _ => format!("sc.exe {} {id}", self.verb()),
            },
            Backend::Launchd => match self {
                Action::Start | Action::Restart => {
                    format!("launchctl kickstart -k system/{id}")
                }
                Action::Stop => format!("launchctl kill SIGTERM system/{id}"),
                Action::Pause => format!("launchctl kill SIGSTOP system/{id}"),
                Action::Resume => format!("launchctl kill SIGCONT system/{id}"),
                Action::Enable => format!("launchctl enable system/{id}"),
                Action::Disable => format!("launchctl disable system/{id}"),
            },
        }
    }
}

/// Reject anything that could be read as a flag or a path. Unit names
/// allow letters, digits and `_.@:\-`; a leading `-` is refused so a
/// crafted id can never become a `systemctl` option.
pub fn validate_service_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 255 {
        return Err("service id is empty or too long".into());
    }
    if id.starts_with('-') || id.contains("..") || id.contains('/') {
        return Err(format!("refusing suspicious service id {id:?}"));
    }
    // `.service`, `:`, `a@b@c.service`, trailing punctuation: not
    // plausible unit/service names, and splicing them into paths
    // or unit text is how traversal/injection starts.
    let first_ok = id
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let last_ok = id
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    if !first_ok || !last_ok || id.matches('@').count() > 1 || id.contains(".@") {
        return Err(format!("refusing suspicious service id {id:?}"));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | ':' | '\\' | '-'))
    {
        return Err(format!("service id {id:?} contains unsupported characters"));
    }
    Ok(())
}

/// Map a failed control command to an honest, actionable message.
/// Privilege failures are named as such; nothing is retried with sudo.
pub fn describe_action_error(action: Action, id: &str, stderr: &str) -> String {
    // Backend stderr is untrusted: strip escapes/controls and cap
    // before it reaches a terminal, dialog, or audit log.
    let cleaned = bundle::sanitize_text(stderr.trim(), 512);
    let s = cleaned.as_str();
    let lower = s.to_ascii_lowercase();
    if lower.contains("interactive authentication required")
        || lower.contains("access denied")
        || lower.contains("permission denied")
        || lower.contains("authentication is required")
        || lower.contains("not authorized")
    {
        return format!(
            "Could not {} {id}: this needs administrator privileges. \
             Run Crabby Services as root, or approve the system authentication prompt if one appears. ({s})",
            action.verb()
        );
    }
    if lower.contains("not found") || lower.contains("no such") {
        return format!("Could not {} {id}: unit not found. ({s})", action.verb());
    }
    if lower.contains("masked") {
        return format!(
            "Could not {} {id}: the unit is masked. ({s})",
            action.verb()
        );
    }
    if s.is_empty() {
        format!(
            "Could not {} {id}: the service manager reported a failure with no detail",
            action.verb()
        )
    } else {
        format!("Could not {} {id}: {s}", action.verb())
    }
}

/// Execute a control action on the native backend. Linux/systemd and
/// SysV are real; Windows goes through the SCM FFI and macOS through
/// `launchctl` (both unverified on hardware yet, errors verbatim).
pub fn run_action(backend: Backend, action: Action, id: &str) -> Result<String, String> {
    validate_service_id(id)?;
    #[cfg(target_os = "linux")]
    {
        let (program, args): (&str, Vec<&str>) = match backend {
            Backend::Systemd => match action {
                Action::Pause => ("systemctl", vec!["kill", "--signal=SIGSTOP", id]),
                Action::Resume => ("systemctl", vec!["kill", "--signal=SIGCONT", id]),
                _ => ("systemctl", vec![action.verb(), id]),
            },
            Backend::SysVInit => ("service", vec![id, action.verb()]),
            other => {
                return Err(format!(
                    "{} control is not wired up in this build yet",
                    other.label()
                ))
            }
        };
        let output = run_bounded_cmd(
            program,
            &args,
            std::time::Duration::from_secs(60),
            1024 * 1024,
        )
        .map_err(|e| format!("could not run {program}: {e}"))?;
        if output.timed_out {
            return Err(format!("{program} timed out after 60s"));
        }
        if output.status.success() {
            Ok(format!("{}: {} done", id, action.verb()))
        } else {
            Err(describe_action_error(
                action,
                id,
                &String::from_utf8_lossy(&output.stderr),
            ))
        }
    }
    #[cfg(windows)]
    {
        if backend != Backend::WindowsScm {
            return Err(format!(
                "{} control is not available on Windows; no change was made to {id}",
                backend.label()
            ));
        }
        winmac::run_action_scm(action, id)
    }
    #[cfg(target_os = "macos")]
    {
        if backend != Backend::Launchd {
            return Err(format!(
                "{} control is not available on macOS; no change was made to {id}",
                backend.label()
            ));
        }
        winmac::run_action_launchd(action, id)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = action;
        Err(format!(
            "{} control is not wired up on this platform; no change was made to {id}",
            backend.label()
        ))
    }
}

/// Clearly-labelled demo services for screenshots and layout QA.
/// These are NOT real system state: ids carry a `demo-` prefix, the
/// UI subtitle says demo data, and control actions on them are
/// refused by the GUI before the confirmation gate.
pub fn demo_services() -> Vec<Service> {
    let rows: [(&str, &str, ServiceState, Startup, Option<u32>); 10] = [
        (
            "demo-network",
            "Network Manager (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(812),
        ),
        (
            "demo-ssh",
            "OpenSSH server (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(1044),
        ),
        (
            "demo-database",
            "Database engine (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(2210),
        ),
        (
            "demo-web",
            "Web server (demo)",
            ServiceState::Paused,
            Startup::Enabled,
            Some(3315),
        ),
        (
            "demo-backup",
            "Nightly backup (demo)",
            ServiceState::Stopped,
            Startup::Enabled,
            None,
        ),
        (
            "demo-print",
            "Print spooler (demo)",
            ServiceState::Stopped,
            Startup::Disabled,
            None,
        ),
        (
            "demo-update",
            "Update checker (demo)",
            ServiceState::Failed,
            Startup::Enabled,
            None,
        ),
        (
            "demo-bluetooth",
            "Bluetooth (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(640),
        ),
        (
            "demo-firewall-sync",
            "Firewall sync (demo)",
            ServiceState::Exited,
            Startup::Static,
            None,
        ),
        (
            "demo-telemetry-off",
            "Telemetry agent (demo, masked)",
            ServiceState::Stopped,
            Startup::Masked,
            None,
        ),
    ];
    rows.iter()
        .map(|(name, desc, state, startup, pid)| {
            let mut svc = Service::new(&format!("{name}.service"), Backend::Systemd);
            svc.description = desc.to_string();
            svc.state = *state;
            svc.startup = *startup;
            svc.main_pid = *pid;
            svc.load_state = "loaded".into();
            svc.active_state = match state {
                ServiceState::Running | ServiceState::Paused | ServiceState::Exited => "active",
                ServiceState::Failed => "failed",
                _ => "inactive",
            }
            .into();
            svc.sub_state = state.label().to_ascii_lowercase();
            svc
        })
        .collect()
}

// ---------- confirmation gate + audit ----------

#[derive(Clone, Debug, PartialEq)]
pub struct PendingAction {
    pub action: Action,
    pub service_id: String,
    pub command: String,
    pub consequence: String,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub action: Action,
    pub service_id: String,
    pub command: String,
    pub outcome: String,
    pub ok: bool,
    pub undo_note: String,
}

/// Two-step gate shared by the GUI dialog and the agent API: the
/// first request only arms a [`PendingAction`]; execution requires an
/// explicit confirm of that exact pending action. Every executed or
/// refused attempt is audited with its undo note.
#[derive(Clone, Debug, Default)]
pub struct ConfirmationGate {
    pub pending: Option<PendingAction>,
    pub audit: Vec<AuditEntry>,
    audit_dropped: u64,
    next_seq: u64,
}

impl ConfirmationGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Arm an action. Returns the pending confirmation to show.
    pub fn request(&mut self, svc: &Service, action: Action) -> Result<PendingAction, String> {
        validate_service_id(&svc.id)?;
        action.availability(svc)?;
        let pending = PendingAction {
            action,
            service_id: svc.id.clone(),
            command: action.command_preview(svc.backend, &svc.id),
            consequence: action.consequence(&svc.id),
            undo_note: action.undo_note(&svc.id),
        };
        self.pending = Some(pending.clone());
        Ok(pending)
    }

    pub fn cancel(&mut self) -> Option<PendingAction> {
        self.pending.take()
    }

    /// Older audit entries dropped by the retention cap.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }

    fn push_audit(&mut self, mut entry: AuditEntry) {
        entry.service_id = cap_audit_field(&entry.service_id);
        entry.command = cap_audit_field(&entry.command);
        entry.outcome = cap_audit_field(&entry.outcome);
        entry.undo_note = cap_audit_field(&entry.undo_note);
        self.audit.push(entry);
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            self.audit.drain(..excess);
            self.audit_dropped += excess as u64;
        }
    }

    /// Audit a control attempt that never executed (permission
    /// denied, or confirmation not given), so the trail covers
    /// refusals as well as executions.
    pub fn record_refusal(&mut self, action: Action, service_id: &str, outcome: &str) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.push_audit(AuditEntry {
            seq,
            action,
            service_id: service_id.to_string(),
            command: String::new(),
            outcome: outcome.to_string(),
            ok: false,
            undo_note: action.undo_note(service_id),
        });
    }

    /// Confirm and execute with the supplied runner (real:
    /// [`run_action`]; tests: a fake). Audits either way.
    pub fn confirm_with<F>(&mut self, runner: F) -> Result<String, String>
    where
        F: FnOnce(Action, &str) -> Result<String, String>,
    {
        let pending = self
            .pending
            .take()
            .ok_or_else(|| "no pending action to confirm".to_string())?;
        let result = runner(pending.action, &pending.service_id);
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.push_audit(AuditEntry {
            seq,
            action: pending.action,
            service_id: pending.service_id.clone(),
            command: pending.command.clone(),
            outcome: match &result {
                Ok(m) => m.clone(),
                Err(e) => e.clone(),
            },
            ok: result.is_ok(),
            undo_note: pending.undo_note.clone(),
        });
        result
    }

    pub fn confirm(&mut self, backend: Backend) -> Result<String, String> {
        self.confirm_with(|action, id| run_action(backend, action, id))
    }
}

// ---------- discovery ----------

#[derive(Clone, Debug)]
pub struct Discovery {
    /// Unix seconds when this list was captured (0 = unknown).
    pub captured_at: i64,
    pub services: Vec<Service>,
    pub backend: Backend,
    /// Human note about where the list came from (or why it is empty).
    pub source_note: String,
}

/// List services on this machine. Linux: systemd first, `/etc/init.d`
/// fallback. Windows: SCM enumeration via FFI. macOS: `launchctl list`.
/// A backend failure yields an empty list plus the OS error in
/// `source_note` — never invented services.
pub fn discover() -> Discovery {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = run_bounded_cmd(
            "systemctl",
            &[
                "list-units",
                "--type=service",
                "--all",
                "--no-pager",
                "--no-legend",
            ],
            std::time::Duration::from_secs(15),
            8 * 1024 * 1024,
        ) {
            if out.success() {
                let mut services =
                    parse_systemctl_list_units(&String::from_utf8_lossy(&out.stdout));
                if let Ok(files) = run_bounded_cmd(
                    "systemctl",
                    &[
                        "list-unit-files",
                        "--type=service",
                        "--no-pager",
                        "--no-legend",
                    ],
                    std::time::Duration::from_secs(15),
                    8 * 1024 * 1024,
                ) {
                    if files.success() {
                        let map = parse_unit_files(&String::from_utf8_lossy(&files.stdout));
                        merge_unit_files(&mut services, &map);
                    }
                }
                sort_services(&mut services);
                return Discovery {
                    captured_at: now_unix_secs(),
                    services,
                    backend: Backend::Systemd,
                    source_note: "systemd via systemctl".into(),
                };
            }
        }
        // Offline: unit files on disk + /proc evidence.
        let (offline, note) = unitfiles::discover_offline();
        if !offline.is_empty() {
            return Discovery {
                captured_at: now_unix_secs(),
                services: offline,
                backend: Backend::Systemd,
                source_note: note,
            };
        }
        // Fallback: SysV init scripts.
        let mut names: Vec<String> = std::fs::read_dir("/etc/init.d")
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        let mut services = services_from_initd(&names);
        sort_services(&mut services);
        let note = if services.is_empty() {
            "systemctl unavailable and no /etc/init.d scripts found".to_string()
        } else {
            "systemctl unavailable; listing /etc/init.d scripts (state unknown)".to_string()
        };
        Discovery {
            captured_at: now_unix_secs(),
            services,
            backend: Backend::SysVInit,
            source_note: note,
        }
    }
    #[cfg(windows)]
    {
        match winmac::discover_scm() {
            Ok(services) => Discovery {
                captured_at: now_unix_secs(),
                services,
                backend: Backend::WindowsScm,
                source_note:
                    "Windows Service Control Manager via advapi32 FFI (unverified on hardware)"
                        .into(),
            },
            Err(e) => Discovery {
                captured_at: now_unix_secs(),
                services: Vec::new(),
                backend: Backend::WindowsScm,
                source_note: format!("SCM enumeration failed: {e}"),
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        match winmac::discover_launchd() {
            Ok(services) => Discovery {
                captured_at: now_unix_secs(),
                services,
                backend: Backend::Launchd,
                source_note: "macOS launchd via launchctl list (unverified on hardware)".into(),
            },
            Err(e) => Discovery {
                captured_at: now_unix_secs(),
                services: Vec::new(),
                backend: Backend::Launchd,
                source_note: format!("launchctl enumeration failed: {e}"),
            },
        }
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let backend = Backend::native();
        Discovery {
            captured_at: now_unix_secs(),
            services: Vec::new(),
            backend,
            source_note: format!(
                "{} enumeration is not wired up on this platform",
                backend.label()
            ),
        }
    }
}

/// Detail for one service. Linux/systemd, Windows SCM (FFI) and
/// macOS launchd (`launchctl print`) are real; mismatched backends
/// return an honest error.
pub fn service_detail(backend: Backend, id: &str) -> Result<ServiceDetail, String> {
    validate_service_id(id)?;
    #[cfg(target_os = "linux")]
    {
        if backend != Backend::Systemd {
            return Err(format!(
                "detail view is only available for systemd units, not {}",
                backend.label()
            ));
        }
        let out = run_bounded_cmd(
            "systemctl",
            &["show", id, "--no-pager"],
            std::time::Duration::from_secs(10),
            1024 * 1024,
        )
        .map_err(|e| format!("could not run systemctl: {e}"))?;
        if out.timed_out {
            return Err("systemctl timed out after 10s".into());
        }
        if out.truncated {
            return Err(
                "systemctl show output exceeded the capture cap; refusing partial detail".into(),
            );
        }
        if !out.status.success() {
            if let Some(d) = unitfiles::unit_file_detail(id) {
                return Ok(d);
            }
            return Err(describe_action_error(
                Action::Start,
                id,
                &String::from_utf8_lossy(&out.stderr),
            ));
        }
        Ok(parse_systemctl_show(&String::from_utf8_lossy(&out.stdout)))
    }
    #[cfg(windows)]
    {
        if backend != Backend::WindowsScm {
            return Err(format!(
                "detail view is only available for SCM services on Windows, not {}",
                backend.label()
            ));
        }
        winmac::scm_detail(id)
    }
    #[cfg(target_os = "macos")]
    {
        if backend != Backend::Launchd {
            return Err(format!(
                "detail view is only available for launchd jobs on macOS, not {}",
                backend.label()
            ));
        }
        winmac::launchd_detail(id)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = backend;
        Err("detail view is not wired up on this platform yet".into())
    }
}

/// Effective uid from a `/proc/self/status` `Uid:` line
/// (real, effective, saved, fs). Used for the privilege banner.
pub fn parse_effective_uid(status: &str) -> Option<u32> {
    // Exactly one Uid line, canonical fields: a garbled real uid,
    // `+0`/`00`, or a second (even identical) Uid line is
    // ambiguous privilege evidence, never "elevated".
    let mut found: Option<u32> = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if found.is_some() {
                return None;
            }
            let mut it = rest.split_whitespace();
            let _real = parse_canonical_u64(it.next()?)?;
            let effective = parse_canonical_u64(it.next()?)?;
            // Saved/fs uids, when present, must also be canonical.
            for extra in it {
                parse_canonical_u64(extra)?;
            }
            found = Some(u32::try_from(effective).ok()?);
        }
    }
    found
}

pub fn is_elevated() -> bool {
    #[cfg(target_os = "linux")]
    {
        read_bounded_text(std::path::Path::new("/proc/self/status"), 64 * 1024)
            .and_then(|s| parse_effective_uid(&s))
            .map(|uid| uid == 0)
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        winmac::is_elevated_windows()
    }
    #[cfg(target_os = "macos")]
    {
        winmac::is_elevated_macos()
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        false
    }
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

// ---------- semantic agent API ----------

/// What an agent caller is allowed to do. Read is separate from
/// control; control additionally requires per-action confirmation
/// unless the caller was explicitly granted unconfirmed control
/// (never the default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_control: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionDescriptor {
    pub action: Action,
    pub allowed: bool,
    pub reason: String,
    pub requires_confirmation: bool,
    pub requires_privilege: bool,
    pub command: String,
    pub undo_note: String,
}

/// Semantic, UI-free facade for agents: list / get / actions /
/// request, with permissions, confirmation and an audit trail.
/// Construct from a [`Discovery`] (or any service list in tests).
pub struct AgentApi {
    /// Unix seconds when `services` was captured (0 = unknown).
    pub captured_at: i64,
    pub services: Vec<Service>,
    pub backend: Backend,
    pub permissions: AgentPermissions,
    pub gate: ConfirmationGate,
}

impl AgentApi {
    pub fn new(services: Vec<Service>, backend: Backend, permissions: AgentPermissions) -> Self {
        Self {
            captured_at: now_unix_secs(),
            services,
            backend,
            permissions,
            gate: ConfirmationGate::new(),
        }
    }

    pub fn from_discovery(d: Discovery, permissions: AgentPermissions) -> Self {
        let mut api = Self::new(d.services, d.backend, permissions);
        api.captured_at = d.captured_at;
        api
    }
    /// Freshness label for the captured service list.
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn audit_dropped(&self) -> u64 {
        self.gate.audit_dropped()
    }

    pub fn list(&self, query: &str, filter: StateFilter) -> Result<Vec<Service>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        Ok(filter_services(&self.services, query, filter)
            .into_iter()
            .cloned()
            .collect())
    }

    pub fn get(&self, id: &str) -> Result<Service, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        // Exact id wins; a name matching several services is an
        // error, never a silent pick of the first (wrong-target
        // control actions are the failure mode). Duplicate exact
        // ids are ambiguous for the same reason.
        let mut exact = self.services.iter().filter(|s| s.id == id);
        match (exact.next(), exact.next()) {
            (Some(svc), None) => return Ok(svc.clone()),
            (Some(_), Some(_)) => {
                return Err(format!(
                    "ambiguous service id {id:?}; duplicate rows in the service list"
                ))
            }
            _ => {}
        }
        // Name fallback only when the query is a bare stem (no
        // unit suffix): `foo.service` must not resolve to the
        // backup unit `foo.service.backup` whose derived stem
        // happens to spell `foo.service`.
        if id.contains('.') {
            return Err(format!("no such service: {id}"));
        }
        let mut by_name = self.services.iter().filter(|s| s.name == id);
        match (by_name.next(), by_name.next()) {
            (Some(svc), None) => Ok(svc.clone()),
            (Some(_), Some(_)) => Err(format!(
                "ambiguous service name {id:?}; use the full service id"
            )),
            _ => Err(format!("no such service: {id}")),
        }
    }

    /// Every action for a service with allowed/reason/privilege/undo,
    /// so an agent can plan without guessing.
    pub fn actions_for(&self, id: &str) -> Result<Vec<ActionDescriptor>, String> {
        let svc = self.get(id)?;
        Ok(Action::ALL
            .iter()
            .map(|action| {
                let availability = action.availability(&svc);
                let (allowed, reason) = if !self.permissions.can_control {
                    (
                        false,
                        "permission denied: agent has read-only access".to_string(),
                    )
                } else {
                    match availability {
                        Ok(()) => (true, String::new()),
                        Err(e) => (false, e),
                    }
                };
                ActionDescriptor {
                    action: *action,
                    allowed,
                    reason,
                    requires_confirmation: self.permissions.require_confirmation,
                    // System services are root-owned on every backend;
                    // say so up front instead of failing later.
                    requires_privilege: !is_elevated(),
                    command: action.command_preview(svc.backend, &svc.id),
                    undo_note: action.undo_note(&svc.id),
                }
            })
            .collect())
    }

    /// Request a control action. With confirmation required (the
    /// default) an unconfirmed request only arms the gate and
    /// returns the pending confirmation as an `Err` describing what
    /// must be confirmed; pass `confirmed: true` to execute.
    pub fn request_action_with<F>(
        &mut self,
        id: &str,
        action: Action,
        confirmed: bool,
        runner: F,
    ) -> Result<String, String>
    where
        F: FnOnce(Action, &str) -> Result<String, String>,
    {
        if !self.permissions.can_control {
            self.gate
                .record_refusal(action, id, "permission denied: agent has read-only access");
            return Err("permission denied: agent has read-only access".into());
        }
        let svc = self.get(id)?;
        // The preview/audit command is built from svc.backend;
        // executing through a different backend would run a
        // different command against a different target than the
        // one shown and recorded.
        if svc.backend != self.backend {
            let msg = format!(
                "backend mismatch: service {id} belongs to the {} backend, this API executes via {}",
                svc.backend.label(),
                self.backend.label()
            );
            self.gate.record_refusal(action, id, &msg);
            return Err(msg);
        }
        let pending = self.gate.request(&svc, action)?;
        if self.permissions.require_confirmation && !confirmed {
            // Disarm: a refused request must not leave a live
            // pending action a later confirm could execute.
            self.gate.cancel();
            self.gate
                .record_refusal(action, id, "confirmation required: not executed");
            return Err(format!(
                "confirmation required: {} (command: {}; {})",
                pending.consequence, pending.command, pending.undo_note
            ));
        }
        self.gate.confirm_with(runner)
    }

    pub fn request_action(
        &mut self,
        id: &str,
        action: Action,
        confirmed: bool,
    ) -> Result<String, String> {
        let backend = self.backend;
        self.request_action_with(id, action, confirmed, |a, i| run_action(backend, a, i))
    }

    pub fn health(&self) -> Result<Health, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        let mut h = health(&self.services);
        h.captured_at = self.captured_at;
        Ok(h)
    }
    pub fn export_csv(&self) -> Result<String, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        Ok(export_csv(&self.services))
    }
    pub fn audit(&self) -> &[AuditEntry] {
        &self.gate.audit
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn service_json(s: &Service) -> String {
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"description\":\"{}\",\"state\":\"{}\",\"startup\":\"{}\",\"load_state\":\"{}\",\"active_state\":\"{}\",\"sub_state\":\"{}\",\"main_pid\":{},\"backend\":\"{}\"}}",
        json_escape(&s.id),
        json_escape(&s.name),
        json_escape(&s.description),
        s.state.label().to_ascii_lowercase(),
        s.startup.label().to_ascii_lowercase(),
        json_escape(&s.load_state),
        json_escape(&s.active_state),
        json_escape(&s.sub_state),
        s.main_pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into()),
        s.backend.label(),
    )
}

pub fn services_json(services: &[Service]) -> String {
    let items: Vec<String> = services.iter().map(service_json).collect();
    format!("[{}]", items.join(","))
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !bundle::is_format_char(*c))
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        // Truncated output is a partial listing/detail, never a
        // complete one (a failed unit may be past the cut).
        !self.timed_out && !self.truncated && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        (kept, truncated)
    })
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now()
        .checked_add(timeout.min(std::time::Duration::from_secs(3600)))
        .unwrap_or_else(std::time::Instant::now);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let (stdout, t1) = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let (stderr, t2) = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        // Process succeeded but output was truncated: not a
        // complete result, so success() must say so.
        assert!(out.status.success() && !out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--demo=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub json: bool,
    /// With --render: also show the opaque confirmation dialog
    /// (visual QA of the gated-action state).
    pub confirm_dialog: bool,
    /// Clearly-labelled demo services (screenshots); never real state.
    pub demo: bool,
    pub help: bool,
    pub locale: Option<Locale>,
    pub export_csv: bool,
    pub detail: Option<String>,
    pub state: Option<String>,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--confirm-dialog" => "--confirm-dialog",
            "--demo" => "--demo",
            "--export-csv" => "--export-csv",
            "--locale" => "--locale",
            "--detail" => "--detail",
            "--state" => "--state",
            "--theme" => "--theme",
            "--render" => "--render",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--confirm-dialog" => {
                no_value(&inline, "--confirm-dialog")?;
                a.confirm_dialog = true;
            }
            "--demo" => {
                no_value(&inline, "--demo")?;
                a.demo = true;
            }
            "--export-csv" => {
                no_value(&inline, "--export-csv")?;
                a.export_csv = true;
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale = Some(parse_locale(&v).ok_or(format!("unknown locale {v:?}"))?);
            }
            "--detail" => a.detail = Some(take_value(inline, &mut it, "--detail")?),
            "--state" => a.state = Some(take_value(inline, &mut it, "--state")?),
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Services — system services on the Crabby UI engine

Usage: crabby-services [--theme light|dark|glass] [--render out.png] [--once] [--json]

  --theme <name>    Start in Light, Dark or Glass (default: glass;
                    env CRABBY_SERVICES_THEME works too)
  --render <path>   Render one frame headlessly to a PNG and exit
                    (env CRABBY_SERVICES_RENDER works too)
  --confirm-dialog  With --render, show the action confirmation dialog
  --demo            Use clearly-labelled demo services (screenshots)
  --once            Print a one-shot service table to stdout and exit
  --json            Print services as JSON (agent API shape) and exit
  --export-csv      Print services as CSV and exit
  --detail <id>     Print one service detail incl. dependencies
  --locale <code>   UI labels en|fr|de|es (env CRABBY_SERVICES_LOCALE)
  --state <name>    With --render/--demo: dependencies|no-matches|failed|offline
  --help            This text

In the window: type to search, use the filter chips, Up/Down to
select, F5 refreshes. Start/stop/restart/enable/disable always ask
for confirmation first and report privilege failures honestly;
nothing is ever run through sudo behind your back.
";

// ---------- PNG writer (stored zlib blocks, no dependencies) ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG using
/// stored (uncompressed) DEFLATE blocks: larger than the explorer's
/// compressor, but dependency-free and readable everywhere.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Checked, capped geometry: hostile dimensions must not
    // overflow the size math or force a huge allocation. Empty
    // output is the refusal (callers render fixed-size frames).
    let (w, h) = (width as usize, height as usize);
    let Some(raw_len) = h.checked_mul(
        1usize
            .checked_add(w.checked_mul(3).unwrap_or(usize::MAX))
            .unwrap_or(usize::MAX),
    ) else {
        return Vec::new();
    };
    if width == 0 || height == 0 || width > 8192 || height > 8192 || raw_len > 64 * 1024 * 1024 {
        return Vec::new();
    }
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push((px >> 16) as u8);
            raw.push((px >> 8) as u8);
            raw.push(px as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_UNITS: &str = "\
  systemd-journald.service loaded active   running Journal Service
  cron.service             loaded active   running Regular background program processing daemon
  apt-daily.service        loaded inactive dead    Daily apt download activities
  ldconfig.service         loaded active   exited  Rebuild Dynamic Linker Cache
● broken.service           loaded failed   failed  A broken thing
  getty@tty1.service       loaded active   running Getty on tty1
";

    const UNIT_FILES: &str = "\
cron.service enabled enabled
apt-daily.service static -
ldconfig.service static -
masked-thing.service masked enabled
never-loaded.service disabled disabled
autovt@.service alias -
";

    #[test]
    fn parses_list_units_states_and_descriptions() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        assert_eq!(svcs.len(), 6);
        let journal = &svcs[0];
        assert_eq!(journal.id, "systemd-journald.service");
        assert_eq!(journal.name, "systemd-journald");
        assert_eq!(journal.state, ServiceState::Running);
        assert_eq!(journal.description, "Journal Service");
        assert_eq!(svcs[2].state, ServiceState::Stopped);
        assert_eq!(svcs[3].state, ServiceState::Exited);
        assert_eq!(
            svcs[4].state,
            ServiceState::Failed,
            "bullet prefix stripped"
        );
        assert_eq!(svcs[4].id, "broken.service");
        assert_eq!(svcs[5].id, "getty@tty1.service");
    }

    #[test]
    fn merge_unit_files_fills_startup_and_adds_unloaded() {
        let mut svcs = parse_systemctl_list_units(LIST_UNITS);
        merge_unit_files(&mut svcs, &parse_unit_files(UNIT_FILES));
        let get = |id: &str| svcs.iter().find(|s| s.id == id).unwrap();
        assert_eq!(get("cron.service").startup, Startup::Enabled);
        assert_eq!(get("apt-daily.service").startup, Startup::Static);
        assert_eq!(get("never-loaded.service").startup, Startup::Disabled);
        assert_eq!(get("never-loaded.service").state, ServiceState::Stopped);
        assert!(
            svcs.iter().all(|s| s.id != "autovt@.service"),
            "templates skipped"
        );
        let c = counts(&svcs);
        assert_eq!(c.running, 3);
        assert_eq!(c.failed, 1);
    }

    #[test]
    fn parses_systemctl_show() {
        let d = parse_systemctl_show(
            "Id=sshd.service\nDescription=OpenSSH server\nLoadState=loaded\n\
             ActiveState=active\nSubState=running\nUnitFileState=enabled\n\
             MainPID=1234\nFragmentPath=/lib/systemd/system/ssh.service\n\
             ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }\n\
             NRestarts=2\nMemoryCurrent=10485760\nTasksCurrent=3\nResult=success\n",
        );
        assert_eq!(d.id, "sshd.service");
        assert_eq!(d.main_pid, Some(1234));
        assert_eq!(d.exec_start, "/usr/sbin/sshd -D");
        assert_eq!(d.memory_current, Some(10_485_760));
        assert_eq!(human_bytes(d.memory_current.unwrap()), "10.0 MiB");
        // MainPID=0 means none.
        assert_eq!(parse_systemctl_show("MainPID=0\n").main_pid, None);
    }

    #[test]
    fn initd_fallback_filters_noise() {
        let names: Vec<String> = ["dbus", "README", ".hidden", "kmod", "halt"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let svcs = services_from_initd(&names);
        assert_eq!(svcs.len(), 2);
        assert!(svcs.iter().all(|s| s.backend == Backend::SysVInit));
        assert!(svcs.iter().all(|s| s.state == ServiceState::Unknown));
    }

    #[test]
    fn parses_sc_query_and_launchctl() {
        let win = parse_sc_query(
            "SERVICE_NAME: Spooler\nDISPLAY_NAME: Print Spooler\n        STATE              : 4  RUNNING\n\n\
             SERVICE_NAME: Fax\nDISPLAY_NAME: Fax\n        STATE              : 1  STOPPED\n",
        );
        assert_eq!(win.len(), 2);
        assert_eq!(win[0].name, "Print Spooler");
        assert_eq!(win[0].state, ServiceState::Running);
        assert_eq!(win[1].state, ServiceState::Stopped);

        let mac = parse_launchctl_list(
            "PID\tStatus\tLabel\n501\t0\tcom.apple.Dock.agent\n-\t0\tcom.example.daemon\n",
        );
        assert_eq!(mac.len(), 2);
        assert_eq!(mac[0].main_pid, Some(501));
        assert_eq!(mac[0].state, ServiceState::Running);
        assert_eq!(mac[1].state, ServiceState::Stopped);
    }

    #[test]
    fn filter_and_search() {
        let mut svcs = parse_systemctl_list_units(LIST_UNITS);
        merge_unit_files(&mut svcs, &parse_unit_files(UNIT_FILES));
        sort_services(&mut svcs);
        assert_eq!(svcs[0].state, ServiceState::Running);
        assert_eq!(filter_services(&svcs, "", StateFilter::Failed).len(), 1);
        assert_eq!(filter_services(&svcs, "journal", StateFilter::All).len(), 1);
        assert_eq!(
            filter_services(&svcs, "CRON", StateFilter::Running).len(),
            1
        );
        assert_eq!(
            filter_services(&svcs, "cron", StateFilter::Stopped).len(),
            0
        );
        assert_eq!(filter_services(&svcs, "", StateFilter::Enabled).len(), 1);
    }

    #[test]
    fn action_availability_and_commands() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        let running = &svcs[0];
        assert!(Action::Start.availability(running).is_err());
        assert!(Action::Stop.availability(running).is_ok());
        let stopped = &svcs[2];
        assert!(Action::Stop.availability(stopped).is_err());
        assert_eq!(
            Action::Restart.command_preview(Backend::Systemd, "cron.service"),
            "systemctl restart cron.service"
        );
        assert_eq!(
            Action::Enable.command_preview(Backend::WindowsScm, "Spooler"),
            "sc.exe config Spooler start= auto"
        );
        assert_eq!(Action::Stop.inverse(), Some(Action::Start));
        assert_eq!(Action::Restart.inverse(), None);
        assert!(Action::Stop.undo_note("cron.service").contains("start"));
    }

    #[test]
    fn id_validation_blocks_injection() {
        assert!(validate_service_id("sshd.service").is_ok());
        assert!(validate_service_id("getty@tty1.service").is_ok());
        assert!(validate_service_id("--force").is_err());
        assert!(validate_service_id("a; rm -rf /").is_err());
        assert!(validate_service_id("../etc/passwd").is_err());
        assert!(validate_service_id("").is_err());
    }

    #[test]
    fn privilege_errors_are_honest() {
        let msg = describe_action_error(
            Action::Stop,
            "cron.service",
            "Failed to stop cron.service: Interactive authentication required.",
        );
        assert!(msg.contains("administrator privileges"), "{msg}");
        assert!(
            msg.contains("Interactive authentication"),
            "keeps original detail"
        );
        let msg = describe_action_error(
            Action::Start,
            "nope.service",
            "Unit nope.service not found.",
        );
        assert!(msg.contains("not found"));
    }

    #[test]
    fn gate_requires_confirmation_and_audits() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        let mut gate = ConfirmationGate::new();
        // Confirm with nothing pending is an error, not a no-op success.
        assert!(gate.confirm_with(|_, _| Ok("x".into())).is_err());
        let pending = gate.request(&svcs[0], Action::Stop).unwrap();
        assert_eq!(pending.command, "systemctl stop systemd-journald.service");
        assert!(pending.undo_note.contains("start"));
        // Cancel drops it; a later confirm must not execute.
        assert!(gate.cancel().is_some());
        assert!(gate.confirm_with(|_, _| panic!("must not run")).is_err());
        // Confirmed path executes once and audits with undo note.
        gate.request(&svcs[0], Action::Stop).unwrap();
        let out = gate
            .confirm_with(|action, id| Ok(format!("{} {id}", action.verb())))
            .unwrap();
        assert_eq!(out, "stop systemd-journald.service");
        assert_eq!(gate.audit.len(), 1);
        assert!(gate.audit[0].ok);
        assert!(gate.audit[0].undo_note.contains("start"));
        // Unavailable actions cannot even be armed.
        assert!(gate.request(&svcs[0], Action::Start).is_err());
    }

    #[test]
    fn agent_api_permissions_confirmation_audit() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        // Read-only by default.
        let mut api = AgentApi::new(svcs.clone(), Backend::Systemd, AgentPermissions::default());
        assert_eq!(api.list("", StateFilter::Running).unwrap().len(), 3);
        assert_eq!(api.get("cron").unwrap().id, "cron.service");
        assert!(api.get("nope").is_err());
        let actions = api.actions_for("cron.service").unwrap();
        assert!(actions
            .iter()
            .all(|a| !a.allowed && a.reason.contains("read-only")));
        assert!(api
            .request_action_with("cron.service", Action::Stop, true, |_, _| Ok("x".into()))
            .is_err());
        // The refusal itself is audited.
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);

        // Control granted, confirmation still required.
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(svcs, Backend::Systemd, perms);
        let actions = api.actions_for("cron.service").unwrap();
        let stop = actions.iter().find(|a| a.action == Action::Stop).unwrap();
        assert!(stop.allowed && stop.requires_confirmation);
        assert_eq!(stop.command, "systemctl stop cron.service");
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("must not run unconfirmed")
            })
            .unwrap_err();
        assert!(err.contains("confirmation required"), "{err}");
        // Unconfirmed request is audited as a refusal, not executed.
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        assert!(api.audit()[0].outcome.contains("confirmation"));
        let ok = api
            .request_action_with("cron.service", Action::Stop, true, |a, id| {
                Ok(format!("{} {id} done", a.verb()))
            })
            .unwrap();
        assert_eq!(ok, "stop cron.service done");
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit()[1].ok);
        assert!(api.audit()[1].undo_note.contains("start cron.service"));
    }

    #[test]
    fn json_and_cli_and_png() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        let json = services_json(&svcs[..1]);
        assert!(json.contains("\"id\":\"systemd-journald.service\""));
        assert!(json.contains("\"state\":\"running\""));
        assert!(json.contains("\"main_pid\":null"));

        let a = parse_args(
            ["--theme", "dark", "--once", "--confirm-dialog"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once && a.confirm_dialog);
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());

        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00], 2, 1);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn effective_uid_parse() {
        assert_eq!(
            parse_effective_uid("Name:\tx\nUid:\t1000\t0\t0\t1000\n"),
            Some(0)
        );
        assert_eq!(
            parse_effective_uid("Uid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_effective_uid("nothing"), None);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn parsers_reject_spoof_duplicates_and_controls() {
        // Duplicate rows poison the unit whole (proof166):
        // first-wins let a Running row hide a contradicting one.
        let svcs = parse_systemctl_list_units("../../etc.service loaded active running Evil\u{202e}\ncron.service loaded active running Cron \u{1b}[31m\ncron.service loaded inactive dead Dupe\n");
        assert!(svcs.is_empty(), "{svcs:?}");
        let d = parse_systemctl_show("Id=real.service\nId=evil.service\nDescription=Real\u{202e}\nDescription=Evil\nMainPID=9999999999\nRequires=ok.service ../../etc ok.service\n");
        assert_eq!(d.id, "real.service");
        assert!(!d.description.contains('\u{202e}'));
        assert_eq!(d.main_pid, None);
        assert_eq!(d.requires, vec!["ok.service"]);
        let mac = parse_launchctl_list("0\t0\tcom.example.zero\n501\t0\tcom.example.zero\n");
        assert!(mac.is_empty(), "{mac:?}");
        let win = parse_sc_query("SERVICE_NAME: A\nSTATE : 1 STOPPED (not RUNNING)\nSERVICE_NAME: A\nSTATE : 4 RUNNING\n");
        assert!(win.is_empty(), "{win:?}");
        // Unknown sub-state / unloaded unit must not read Running,
        // and a duplicate STATE line inside one sc block must not
        // flip the first verdict.
        let svcs = parse_systemctl_list_units(
            "a.service loaded active banana A\nb.service not-found active running B\nc.service loaded active running C\n",
        );
        assert_eq!(svcs[0].state, ServiceState::Unknown);
        assert_eq!(svcs[1].state, ServiceState::Unknown);
        assert_eq!(svcs[2].state, ServiceState::Running);
        let win = parse_sc_query(
            "SERVICE_NAME: A\nDISPLAY_NAME: Real\nSTATE : 1 STOPPED\nDISPLAY_NAME: Evil\nSTATE : 4 RUNNING\n",
        );
        assert_eq!(win[0].state, ServiceState::Stopped);
        assert_eq!(win[0].name, "Real");
        assert!(validate_service_id(".service").is_err());
        assert!(validate_service_id("a@b@c.service").is_err());
        assert!(validate_service_id(":").is_err());
    }
    #[test]
    fn availability_and_pending_not_false_ready() {
        let mut svc = Service::new("x.service", Backend::Systemd);
        svc.state = ServiceState::Unknown;
        svc.startup = Startup::Masked;
        for a in Action::ALL {
            assert!(a.availability(&svc).is_err(), "{a:?} on unknown/masked");
        }
        svc.state = ServiceState::Stopped;
        assert!(
            Action::Restart.availability(&svc).is_err(),
            "restart masked"
        );
        assert!(
            Action::Disable.availability(&svc).is_err(),
            "disable masked"
        );
        // Unconfirmed agent request must not leave a live pending action.
        let mut running = Service::new("cron.service", Backend::Systemd);
        running.state = ServiceState::Running;
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(vec![running], Backend::Systemd, perms);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| Ok("x".into()))
            .is_err());
        assert!(
            api.gate.pending.is_none(),
            "refused request left pending armed"
        );
        assert!(api
            .gate
            .confirm_with(|_, _| panic!("must not run"))
            .is_err());
    }
    #[test]
    fn get_ambiguous_name_and_png_oversize() {
        let mut a = Service::new("a.service", Backend::Systemd);
        a.name = "shared".into();
        let mut b = Service::new("b.service", Backend::Systemd);
        b.name = "shared".into();
        let api = AgentApi::new(vec![a, b], Backend::Systemd, AgentPermissions::default());
        assert!(
            api.get("shared").is_err(),
            "ambiguous name must not pick first"
        );
        assert_eq!(api.get("b.service").unwrap().id, "b.service");
        assert!(encode_png_argb(&[0], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0], 100_000, 100_000).is_empty());
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_dropped_and_monotonic_seq() {
        let mut gate = ConfirmationGate::new();
        let long = "s".repeat(5000);
        for _ in 0..(AUDIT_CAP + 6) {
            gate.record_refusal(Action::Stop, &long, &long);
        }
        assert_eq!(gate.audit.len(), AUDIT_CAP);
        assert_eq!(gate.audit_dropped(), 6);
        assert_eq!(gate.audit[0].seq, 7);
        assert!(gate.audit[0].outcome.chars().count() <= AUDIT_FIELD_CAP);
    }

    #[test]
    fn proof5_launchctl_crashed_is_failed() {
        let svcs = parse_launchctl_list(
            "PID\tStatus\tLabel\n-\t1\tcom.example.crashed\n-\t0\tcom.example.clean\n123\t0\tcom.example.running\n-\t-9\tcom.example.signalled\n",
        );
        let state = |id: &str| svcs.iter().find(|s| s.id == id).unwrap().state;
        assert_eq!(state("com.example.crashed"), ServiceState::Failed);
        assert_eq!(state("com.example.signalled"), ServiceState::Failed);
        assert_eq!(state("com.example.clean"), ServiceState::Stopped);
        assert_eq!(state("com.example.running"), ServiceState::Running);
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_systemctl_descriptionless_rows_and_linked_not_enabled() {
        let svcs = parse_systemctl_list_units(
            "● broken.service loaded failed failed\ncron.service loaded active running\n",
        );
        assert_eq!(svcs.len(), 2, "{svcs:?}");
        assert_eq!(svcs[0].state, ServiceState::Failed);
        assert_eq!(svcs[1].state, ServiceState::Running);
        let files = parse_unit_files(
            "foo.service linked -\nbar.service alias -\nbaz.service enabled enabled\n",
        );
        assert!(!files["foo.service"].is_enabled(), "{files:?}");
        assert!(!files["bar.service"].is_enabled(), "{files:?}");
        assert!(files["baz.service"].is_enabled());
    }

    #[test]
    fn proof29_agent_backend_mismatch_and_alias_resolution_refused() {
        let mut svc = services_from_initd(&["cron".to_string()])[0].clone();
        svc.state = ServiceState::Stopped;
        svc.startup = Startup::Disabled;
        let mut api = AgentApi::new(
            vec![svc],
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        );
        // Preview says `service cron start`; execution must not
        // silently become `systemctl start cron`.
        let err = api
            .request_action_with("cron", Action::Start, true, |_, _| {
                panic!("runner must not be called on backend mismatch")
            })
            .unwrap_err();
        assert!(err.contains("backend"), "{err}");

        // foo.service.backup must not resolve as foo.service.
        let svcs =
            parse_systemctl_list_units("foo.service.backup loaded inactive dead Backup copy\n");
        let api = AgentApi::new(
            svcs,
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        );
        assert!(api.get("foo.service").is_err());
        assert!(api.get("foo.service.backup").is_ok());

        // Duplicate exact ids are ambiguous, never first-wins.
        let mut a = Service::new("a.service", Backend::Systemd);
        a.state = ServiceState::Running;
        let mut b = Service::new("a.service", Backend::Systemd);
        b.state = ServiceState::Stopped;
        let api = AgentApi::new(
            vec![a, b],
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        );
        assert!(api.get("a.service").is_err());
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_sc_state_code_and_label_must_agree() {
        let state = |text: &str| parse_sc_query(text)[0].state;
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 4 RUNNING\n"),
            ServiceState::Running
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 1 STOPPED (not RUNNING)\n"),
            ServiceState::Stopped
        );
        // Code/label disagreement, lookalike key, non-canonical codes.
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 4 STOPPED\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 1 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATEFOO : 4 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 04 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : +4 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : RUNNING 4\n"),
            ServiceState::Unknown
        );
    }

    #[test]
    fn proof49_launchctl_garbage_columns_not_stopped() {
        let one = |line: &str| parse_launchctl_list(line).into_iter().next().unwrap();
        assert_eq!(one("-\t0\tcom.example.a\n").state, ServiceState::Stopped);
        assert_eq!(one("-\t1\tcom.example.a\n").state, ServiceState::Failed);
        assert_eq!(one("123\t0\tcom.example.a\n").state, ServiceState::Running);
        for bad in [
            "-\tgarbage\tcom.example.a\n",
            "abc\t0\tcom.example.a\n",
            "+123\t0\tcom.example.a\n",
            "0123\t0\tcom.example.a\n",
            "-\t+0\tcom.example.a\n",
            "-\t00\tcom.example.a\n",
            "-\t-0\tcom.example.a\n",
            "123\tgarbage\tcom.example.a\n",
            "123\t0\tcom.example.a\textra\n",
        ] {
            let svc = one(bad);
            assert_eq!(svc.state, ServiceState::Unknown, "{bad:?}");
        }
        assert_eq!(one("+123\t0\tcom.example.a\n").main_pid, None);
    }

    #[test]
    fn proof49_effective_uid_canonical_and_unambiguous() {
        assert_eq!(parse_effective_uid("Uid:\t1000\t0\t0\t1000\n"), Some(0));
        for bad in [
            "Uid:\tgarbage\t0\t0\t1000\n",
            "Uid:\t1000\t+0\t0\t1000\n",
            "Uid:\t1000\t00\t0\t1000\n",
            "Uid:\t1000\n",
            "Uid:\t1000\t0\t0\t1000\nUid:\t1000\t1000\t1000\t1000\n",
            "Uid:\t1000\t0\t0\t1000\nUid:\t1000\t0\t0\t1000\n",
        ] {
            assert_eq!(parse_effective_uid(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn proof49_systemctl_show_canonical_numbers_and_id() {
        let d = parse_systemctl_show("Id=../../evil\nMainPID=+123\n");
        assert_eq!(d.id, "");
        assert_eq!(d.main_pid, None);
        assert_eq!(parse_systemctl_show("MainPID=0123\n").main_pid, None);
        assert_eq!(parse_systemctl_show("MainPID=123\n").main_pid, Some(123));
        // systemd prints UINT64_MAX for unset cgroup accounting.
        assert_eq!(
            parse_systemctl_show("MemoryCurrent=18446744073709551615\n").memory_current,
            None
        );
        assert_eq!(
            parse_systemctl_show("TasksCurrent=18446744073709551615\n").tasks_current,
            None
        );
        assert_eq!(
            parse_systemctl_show("MemoryCurrent=0\n").memory_current,
            Some(0)
        );
        assert_eq!(parse_systemctl_show("NRestarts=01\n").n_restarts, None);
        assert_eq!(parse_systemctl_show("NRestarts=+1\n").n_restarts, None);
    }

    #[test]
    fn proof49_merge_masked_and_instance_units() {
        let mut svcs: Vec<Service> = Vec::new();
        merge_unit_files(
            &mut svcs,
            &parse_unit_files(
                "masked-thing.service masked enabled\ngetty@tty1.service disabled disabled\nautovt@.service alias -\n",
            ),
        );
        let masked = svcs
            .iter()
            .find(|s| s.id == "masked-thing.service")
            .unwrap();
        assert_eq!(masked.startup, Startup::Masked);
        assert_eq!(masked.load_state, "masked");
        assert_ne!(masked.state, ServiceState::Running);
        let inst = svcs.iter().find(|s| s.id == "getty@tty1.service").unwrap();
        assert_eq!(inst.state, ServiceState::Stopped);
        assert!(svcs.iter().all(|s| s.id != "autovt@.service"));
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_unit_files_extra_columns_refused() {
        let files = parse_unit_files(
            "good.service enabled enabled\njunk.service enabled enabled extra\nbadpreset.service enabled bogus\nshort.service disabled\n",
        );
        assert_eq!(files.get("good.service"), Some(&Startup::Enabled));
        assert_eq!(files.get("short.service"), Some(&Startup::Disabled));
        assert!(!files.contains_key("junk.service"), "{files:?}");
        assert!(!files.contains_key("badpreset.service"), "{files:?}");
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_systemctl_show_numeric_fields_unpadded() {
        // systemctl prints `MainPID=123` with no padding; a padded
        // numeric value is garbled evidence, not a pid/figure.
        assert_eq!(parse_systemctl_show("MainPID=123\n").main_pid, Some(123));
        assert_eq!(parse_systemctl_show("MainPID= 123\n").main_pid, None);
        assert_eq!(parse_systemctl_show("MainPID=123 \n").main_pid, None);
        assert_eq!(parse_systemctl_show("NRestarts=2\n").n_restarts, Some(2));
        assert_eq!(parse_systemctl_show("NRestarts= 2\n").n_restarts, None);
        assert_eq!(
            parse_systemctl_show("MemoryCurrent=1024 \n").memory_current,
            None
        );
        assert_eq!(
            parse_systemctl_show("TasksCurrent= 3\n").tasks_current,
            None
        );
    }
}

#[cfg(test)]
mod proof166_tests {
    use super::*;

    #[test]
    fn proof166_systemctl_rows_exact_grammar_and_duplicates_poison() {
        // systemctl emits LF, ASCII-space columns, at most one
        // bullet and only on failed units. CRLF/NBSP/tab repair,
        // repeated bullets, or a bullet on a running row minted
        // a Running verdict from garbled evidence; a duplicate
        // row contradicting the first was silently first-wins.
        for bad in [
            "cron.service loaded active running Cron\r\n",
            "cron.service\u{a0}loaded active running Cron\n",
            "cron.service\tloaded active running Cron\n",
            "●● broken.service loaded failed failed Broken\n",
            "● cron.service loaded active running Cron\n",
            "\u{a0}cron.service loaded active running Cron\n",
        ] {
            assert!(parse_systemctl_list_units(bad).is_empty(), "{bad:?}");
        }
        let dup = parse_systemctl_list_units(
            "cron.service loaded active running Cron\ncron.service loaded failed failed Cron\n",
        );
        assert!(
            dup.iter().all(|s| s.state != ServiceState::Running),
            "{dup:?}"
        );
        // Canonical rows still parse.
        let ok = parse_systemctl_list_units(
            "  cron.service loaded active running Cron\n● broken.service loaded failed failed Broken\n",
        );
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].state, ServiceState::Running);
        assert_eq!(ok[1].state, ServiceState::Failed);

        // list-unit-files: same exact grammar; duplicates poison
        // instead of first-wins enabled.
        for bad in [
            "cron.service enabled enabled\r\n",
            "cron.service\tenabled enabled\n",
            "cron.service\u{a0}enabled enabled\n",
            " cron.service enabled enabled\n",
        ] {
            assert!(parse_unit_files(bad).is_empty(), "{bad:?}");
        }
        let files =
            parse_unit_files("cron.service enabled enabled\ncron.service disabled disabled\n");
        assert!(!files.contains_key("cron.service"), "{files:?}");
    }

    #[test]
    fn proof166_launchctl_sc_show_exact_grammar() {
        // launchctl is tab-separated LF with an exact header;
        // space/NBSP/CRLF repair and duplicate first-wins minted
        // Running. A fake header row is not a service either.
        for bad in [
            "501 0 com.example.a\n",
            "501\u{a0}0\u{a0}com.example.a\n",
            "501\t0\tcom.example.a\r\n",
        ] {
            let svcs = parse_launchctl_list(bad);
            assert!(
                svcs.iter().all(|s| s.state != ServiceState::Running),
                "{bad:?} {svcs:?}"
            );
        }
        let dup = parse_launchctl_list("501\t0\tcom.example.a\n-\t1\tcom.example.a\n");
        assert!(
            dup.iter().all(|s| s.state != ServiceState::Running),
            "{dup:?}"
        );
        assert_eq!(
            parse_launchctl_list("PID\tStatus\tLabel\n501\t0\tcom.example.a\n")[0].state,
            ServiceState::Running
        );

        // sc.exe: single colon, ASCII-space indent only; a
        // repeated colon or NBSP indent was trim-repaired.
        for bad in [
            "SERVICE_NAME: A\nSTATE ::: 4 RUNNING\n",
            "SERVICE_NAME: A\n\u{a0}STATE : 4 RUNNING\n",
            "SERVICE_NAME:\u{a0}A\nSTATE : 4 RUNNING\n",
        ] {
            let svcs = parse_sc_query(bad);
            assert!(
                svcs.iter().all(|s| s.state != ServiceState::Running),
                "{bad:?} {svcs:?}"
            );
        }
        assert_eq!(
            parse_sc_query("SERVICE_NAME: A\r\n        STATE              : 4  RUNNING\r\n")[0]
                .state,
            ServiceState::Running,
            "real sc.exe CRLF still parses"
        );

        // systemctl show: identity/state values are unpadded;
        // padded spellings were trim-repaired into identity,
        // and argv[]= anywhere in ExecStart minted a command.
        let d = parse_systemctl_show("Id= sshd.service \nActiveState= active \n");
        assert_eq!(d.id, "");
        assert_eq!(d.active_state, "");
        let d = parse_systemctl_show("ExecStart=junk argv[]=/bin/evil ;\n");
        assert_ne!(d.exec_start, "/bin/evil");
        let d = parse_systemctl_show(
            "Id=sshd.service\nActiveState=active\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }\n",
        );
        assert_eq!(d.id, "sshd.service");
        assert_eq!(d.exec_start, "/usr/sbin/sshd -D");
    }
}
