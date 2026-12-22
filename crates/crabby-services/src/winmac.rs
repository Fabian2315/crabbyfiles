//! Windows SCM + macOS launchd backends.
//!
//! Windows talks to the Service Control Manager through direct FFI
//! declarations against `advapi32`/`kernel32` (no `windows` crate, no C
//! compiled — the same approach the platform crate uses). macOS drives
//! the platform's own `launchctl` with an argument vector (never a
//! shell), mirroring how Linux drives `systemctl`.
//!
//! Honesty: this code is cross-checked (`cargo check` for
//! `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`) and its parsers are
//! fixture-tested on Linux, but it has **not been run on real Windows
//! or macOS hardware** yet. Errors from the OS are surfaced verbatim
//! (with the Win32 error code) rather than papered over.

#[cfg(windows)]
use crate::Backend;
#[cfg(any(windows, target_os = "macos"))]
use crate::{Action, Service, ServiceDetail};
use crate::{ServiceState, Startup};

// ---------- pure mappings / parsers (fixture-tested on every OS) ----------

/// SCM `dwCurrentState` -> [`ServiceState`].
/// SERVICE_STOPPED=1, START_PENDING=2, STOP_PENDING=3, RUNNING=4,
/// CONTINUE_PENDING=5, PAUSE_PENDING=6, PAUSED=7.
pub fn sc_state_from_code(code: u32) -> ServiceState {
    match code {
        4 => ServiceState::Running,
        2 | 5 => ServiceState::Starting,
        3 | 6 => ServiceState::Stopping,
        7 => ServiceState::Paused,
        1 => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    }
}

pub fn sc_state_name(code: u32) -> &'static str {
    match code {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

/// SCM `dwStartType` -> [`Startup`].
/// BOOT=0, SYSTEM=1, AUTO=2, DEMAND=3, DISABLED=4. Boot/system drivers
/// are effectively always-on, so they map to Automatic.
pub fn startup_from_sc_start_type(code: u32) -> Startup {
    match code {
        0 | 1 | 2 => Startup::Automatic,
        3 => Startup::Manual,
        4 => Startup::Disabled,
        _ => Startup::Unknown,
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScConfig {
    pub startup: Startup,
    pub binary_path: String,
    pub display_name: String,
    pub account: String,
    pub dependencies: Vec<String>,
}

impl Default for Startup {
    fn default() -> Self {
        Startup::Unknown
    }
}

/// Parse `sc.exe qc <name>` output:
/// ```text
/// [SC] QueryServiceConfig SUCCESS
/// SERVICE_NAME: Spooler
///         TYPE               : 110  WIN32_OWN_PROCESS (interactive)
///         START_TYPE         : 2   AUTO_START
///         BINARY_PATH_NAME   : C:\Windows\System32\spoolsv.exe
///         DISPLAY_NAME       : Print Spooler
///         DEPENDENCIES       : RPCSS
///         SERVICE_START_NAME : LocalSystem
/// ```
pub fn parse_sc_qc(text: &str) -> ScConfig {
    let mut cfg = ScConfig::default();
    // Bounded, sanitised, first-scalar-wins: a duplicated key later
    // in hostile output must not spoof the real start type/path.
    // Exact sc.exe shape (proof147): ASCII-space indent, an
    // uppercase/underscore key, spaces, `:`, one space, value.
    // A tab/NBSP-padded key does not claim ahead of the real line,
    // and only an all-ASCII-space key is a dependency
    // continuation; any other line ends the dependency block.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut in_dependencies = false;
    let mut dependencies_seen = false;
    for line in text.lines().take(4096) {
        let Some((key_raw, value_raw)) = line.split_once(':') else {
            in_dependencies = false;
            continue;
        };
        // Continuation: ` : NAME` (ASCII spaces only before `:`).
        if !key_raw.is_empty() && key_raw.bytes().all(|b| b == b' ') {
            if in_dependencies {
                if let Some(value) = sc_value(value_raw) {
                    push_sc_dependencies(&mut cfg.dependencies, value);
                }
            }
            continue;
        }
        let key = key_raw.trim_matches(' ');
        let canonical_key = !key.is_empty()
            && key.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            && key_raw
                .bytes()
                .all(|b| b == b' ' || b.is_ascii_uppercase() || b == b'_');
        if !canonical_key {
            in_dependencies = false;
            continue;
        }
        let value = sc_value(value_raw);
        // Only the first DEPENDENCIES block counts: a second block
        // later in hostile output must not append spoofed deps.
        in_dependencies = key == "DEPENDENCIES" && !dependencies_seen;
        if key == "DEPENDENCIES" {
            if dependencies_seen {
                continue;
            }
            dependencies_seen = true;
        } else if !seen.insert(key.to_string()) {
            continue;
        }
        let Some(value) = value else {
            continue;
        };
        match key {
            "START_TYPE" => {
                // `2   AUTO_START`: canonical code and label must
                // agree. A disagreement (`2 DISABLED`), a lookalike
                // (`evil AUTO_START`, `02 AUTO_START`), an unknown
                // code, or tab/NBSP spacing is Unknown, never
                // guessed from either half.
                if value.chars().any(|c| c.is_whitespace() && c != ' ') {
                    cfg.startup = Startup::Unknown;
                    continue;
                }
                let mut tokens = value.split(' ').filter(|t| !t.is_empty());
                let first = tokens.next().unwrap_or("");
                let label_for = |c: u32| match c {
                    0 => "BOOT_START",
                    1 => "SYSTEM_START",
                    2 => "AUTO_START",
                    3 => "DEMAND_START",
                    4 => "DISABLED",
                    _ => "",
                };
                cfg.startup = if first.len() == 1 && first.bytes().all(|b| b.is_ascii_digit()) {
                    let code = first.parse::<u32>().unwrap_or(99);
                    match tokens.next() {
                        None => startup_from_sc_start_type(code),
                        Some(label) if label == label_for(code) => {
                            // Only the delayed-auto marker may follow.
                            match tokens.next() {
                                None => startup_from_sc_start_type(code),
                                Some("(DELAYED)") if code == 2 && tokens.next().is_none() => {
                                    Startup::Automatic
                                }
                                _ => Startup::Unknown,
                            }
                        }
                        _ => Startup::Unknown,
                    }
                } else {
                    match value {
                        "AUTO_START" => Startup::Automatic,
                        "DEMAND_START" => Startup::Manual,
                        "DISABLED" => Startup::Disabled,
                        _ => Startup::Unknown,
                    }
                };
            }
            // Identity fields judged whole: a format/control char
            // refuses the value instead of sanitizing it into a
            // clean account/path.
            "BINARY_PATH_NAME" => cfg.binary_path = sc_identity(value),
            "DISPLAY_NAME" => cfg.display_name = crate::bundle::sanitize_text(value, 1024),
            "SERVICE_START_NAME" => cfg.account = sc_identity(value),
            "DEPENDENCIES" => push_sc_dependencies(&mut cfg.dependencies, value),
            _ => {}
        }
    }
    cfg
}

/// sc.exe value after `:`: empty, or exactly one space then the
/// value (no second leading space, no trailing whitespace).
fn sc_value(raw: &str) -> Option<&str> {
    if raw.is_empty() {
        return Some("");
    }
    let value = raw.strip_prefix(' ')?;
    if value.starts_with(' ') || value.ends_with(char::is_whitespace) {
        return None;
    }
    Some(value)
}

fn sc_identity(value: &str) -> String {
    if value
        .chars()
        .any(|c| c.is_control() || crate::bundle::is_format_char(c))
    {
        String::new()
    } else {
        crate::bundle::sanitize_text(value, 1024)
    }
}

/// Dependency names from `sc.exe qc`: single-ASCII-space
/// separated, each a plausible service id. A path/flag-shaped
/// token is dropped, never carried into the graph as a phantom
/// dependency; tab/NBSP/double-space joins mint nothing.
fn push_sc_dependencies(deps: &mut Vec<String>, value: &str) {
    if value.is_empty()
        || value.contains("  ")
        || value.chars().any(|c| c.is_whitespace() && c != ' ')
    {
        return;
    }
    for token in value.split(' ') {
        if deps.len() >= 64 {
            break;
        }
        if crate::validate_service_id(token).is_ok() && !deps.iter().any(|d| d == token) {
            deps.push(token.to_string());
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LaunchdPrint {
    pub pid: Option<u32>,
    pub state: String,
    pub program: String,
    pub last_exit_code: Option<i64>,
}

/// Parse the interesting fields of `launchctl print system/<label>`:
/// ```text
/// system/com.apple.sshd = {
///     state = running
///     program = /usr/sbin/sshd
///     pid = 412
///     last exit code = 0
/// }
/// ```
pub fn parse_launchctl_print(text: &str) -> LaunchdPrint {
    let mut out = LaunchdPrint::default();
    // First occurrence of each key wins even when malformed/empty:
    // `pid = garbage` followed by `pid = 412` must not let the
    // second line spoof a running pid.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for raw in text.lines().take(8192) {
        // Only top-level properties (exactly one tab, or up to 4
        // spaces, never mixed): nested sub-dictionaries carry
        // their own state/pid/exit-code and must not spoof the
        // job's. Tab-plus-spaces is a nested indent, not top-level.
        let tabs = raw.chars().take_while(|c| *c == '\t').count();
        let after_tabs = &raw[tabs..];
        let spaces = after_tabs.chars().take_while(|c| *c == ' ').count();
        // Column-zero lines are outside the job dictionary: a
        // spoofed `pid = 999` before the real block must not win.
        if tabs > 1 || (tabs == 1 && spaces > 0) || (tabs == 0 && (spaces == 0 || spaces > 4)) {
            continue;
        }
        let rest = &raw[tabs + spaces..];
        // Exact `key = value` shape (proof147): no trim repair.
        // A known key in a malformed shape (`pid\t= 412`,
        // `pid =412`, padded value) claims the key and mints
        // nothing; a longer key (`program arguments = {`) is a
        // different property and claims nothing.
        let mut matched: Option<(&str, &str)> = None;
        for key in ["state", "program", "pid", "last exit code"] {
            let Some(after) = rest.strip_prefix(key) else {
                continue;
            };
            if after.is_empty()
                || after.starts_with('=')
                || after.starts_with(" =")
                || after.starts_with("\t=")
            {
                matched = Some((key, after));
                break;
            }
        }
        let Some((key, after)) = matched else {
            continue;
        };
        if !seen.insert(key) {
            continue;
        }
        let value: &str = if after == " =" {
            ""
        } else if let Some(v) = after.strip_prefix(" = ") {
            // No edge whitespace, no tab/CR inside the value.
            if v.is_empty()
                || v.starts_with(char::is_whitespace)
                || v.ends_with(char::is_whitespace)
                || v.contains(['\t', '\r'])
            {
                ""
            } else {
                v
            }
        } else {
            ""
        };
        // One trailing ';' directly against the value is
        // tolerated; ';;' or a space before ';' is not
        // launchctl's spelling and mints nothing.
        let value = if let Some(inner) = value.strip_suffix(';') {
            if inner.is_empty() || inner.ends_with(';') || inner.ends_with(char::is_whitespace) {
                ""
            } else {
                inner
            }
        } else {
            value
        };
        // Canonical pid: digits only, no sign/leading zeros.
        let canonical_u32 = |v: &str| -> Option<u32> {
            if v.is_empty()
                || v.len() > 10
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse::<u32>().ok().filter(|p| *p != 0)
        };
        // Identity judged whole: format/control chars refuse the
        // value instead of sanitizing `run\u{200b}ning` into a
        // running verdict.
        let identity = |v: &str, cap: usize| -> String {
            if v.chars()
                .any(|c| c.is_control() || crate::bundle::is_format_char(c))
            {
                String::new()
            } else {
                crate::bundle::sanitize_text(v, cap)
            }
        };
        match key {
            "state" => out.state = identity(value, 64),
            "program" => out.program = identity(value, 1024),
            "pid" => out.pid = canonical_u32(value),
            "last exit code" => {
                out.last_exit_code = if value == "0"
                    || (value
                        .strip_prefix('-')
                        .unwrap_or(value)
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                        && !value.is_empty()
                        && value != "-"
                        && !value.starts_with('+')
                        && !value.strip_prefix('-').unwrap_or(value).starts_with('0'))
                {
                    value.parse().ok()
                } else {
                    None
                }
            }
            _ => {}
        }
    }
    out
}

/// launchd state word -> [`ServiceState`] (for detail views; the list
/// view uses the PID column of `launchctl list`).
pub fn launchd_state(word: &str) -> ServiceState {
    match word {
        "running" => ServiceState::Running,
        "waiting" | "spawn scheduled" => ServiceState::Starting,
        "not running" | "exited" => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    }
}

// ---------- shared command runner (macOS) ----------

#[cfg(target_os = "macos")]
fn run_capture(program: &str, args: &[&str]) -> Result<String, String> {
    let out = crate::run_bounded_cmd(
        program,
        args,
        std::time::Duration::from_secs(15),
        4 * 1024 * 1024,
    )
    .map_err(|e| format!("could not run {program}: {e}"))?;
    if out.timed_out {
        return Err(format!("{program} timed out after 15s"));
    }
    if out.truncated {
        return Err(format!(
            "{program} output exceeded the capture cap; refusing a partial listing"
        ));
    }
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(if !err.is_empty() {
            format!("{program} {}: {err}", args.join(" "))
        } else if !stdout.is_empty() {
            format!("{program} {}: {stdout}", args.join(" "))
        } else {
            format!("{program} {} exited with {}", args.join(" "), out.status)
        })
    }
}

#[cfg(target_os = "macos")]
fn current_uid() -> u32 {
    extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid is a plain libc getter with no preconditions.
    unsafe { getuid() }
}

// ---------- macOS launchd execution ----------

#[cfg(target_os = "macos")]
pub(crate) fn discover_launchd() -> Result<Vec<Service>, String> {
    let text = run_capture("launchctl", &["list"])?;
    let mut services = crate::parse_launchctl_list(&text);
    for svc in &mut services {
        svc.load_state = "loaded".into();
        svc.active_state = svc.state.label().to_ascii_lowercase();
        svc.sub_state = if svc.main_pid.is_some() {
            "running".into()
        } else {
            "not running".into()
        };
        // launchctl list does not report enablement; leave Unknown
        // rather than guessing (enable state lives in the override db).
    }
    crate::sort_services(&mut services);
    Ok(services)
}

/// launchd domains to try, in order: system daemons first, then the
/// per-user GUI domain (LaunchAgents). A label lives in exactly one.
#[cfg(target_os = "macos")]
fn launchd_domains(id: &str) -> Vec<String> {
    vec![
        format!("system/{id}"),
        format!("gui/{}/{id}", current_uid()),
    ]
}

#[cfg(target_os = "macos")]
pub(crate) fn launchd_detail(id: &str) -> Result<ServiceDetail, String> {
    let mut last_err = String::new();
    for domain in launchd_domains(id) {
        match run_capture("launchctl", &["print", &domain]) {
            Ok(text) => {
                let p = parse_launchctl_print(&text);
                return Ok(ServiceDetail {
                    id: id.to_string(),
                    description: domain.clone(),
                    load_state: "loaded".into(),
                    active_state: p.state.clone(),
                    sub_state: p.state,
                    unit_file_state: String::new(),
                    main_pid: p.pid,
                    exec_start: p.program,
                    fragment_path: String::new(),
                    user: String::new(),
                    result: p
                        .last_exit_code
                        .map(|c| format!("last exit code {c}"))
                        .unwrap_or_default(),
                    n_restarts: None,
                    memory_current: None,
                    tasks_current: None,
                    active_since: String::new(),
                    ..Default::default()
                });
            }
            Err(e) => last_err = e,
        }
    }
    Err(format!(
        "launchctl print found no job {id:?} in the system or gui domain ({last_err})"
    ))
}

#[cfg(target_os = "macos")]
pub(crate) fn run_action_launchd(action: Action, id: &str) -> Result<String, String> {
    // Enable/disable operate on the domain's override database and are
    // the only verbs that work for a job that is not loaded.
    let mut last_err = String::new();
    for domain in launchd_domains(id) {
        let args: Vec<&str> = match action {
            Action::Start => vec!["kickstart", &domain],
            Action::Restart => vec!["kickstart", "-k", &domain],
            Action::Stop => vec!["kill", "SIGTERM", &domain],
            Action::Pause => vec!["kill", "SIGSTOP", &domain],
            Action::Resume => vec!["kill", "SIGCONT", &domain],
            Action::Enable => vec!["enable", &domain],
            Action::Disable => vec!["disable", &domain],
        };
        match run_capture("launchctl", &args) {
            Ok(_) => return Ok(format!("{id}: {} done via {domain}", action.verb())),
            Err(e) => last_err = e,
        }
    }
    Err(crate::describe_action_error(action, id, &last_err))
}

// ---------- Windows SCM execution (FFI, no crates) ----------

#[cfg(windows)]
mod ffi {
    pub type ScHandle = isize;
    pub const SC_MANAGER_CONNECT: u32 = 0x0001;
    pub const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    pub const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    pub const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    pub const SERVICE_QUERY_STATUS: u32 = 0x0004;
    pub const SERVICE_START: u32 = 0x0010;
    pub const SERVICE_STOP: u32 = 0x0020;
    pub const SC_ENUM_PROCESS_INFO: u32 = 0;
    pub const SERVICE_WIN32: u32 = 0x30;
    pub const SERVICE_STATE_ALL: u32 = 0x3;
    pub const SERVICE_CONTROL_STOP: u32 = 0x1;
    pub const SERVICE_CONTROL_PAUSE: u32 = 0x2;
    pub const SERVICE_CONTROL_CONTINUE: u32 = 0x3;
    pub const SERVICE_PAUSE_CONTINUE: u32 = 0x0040;
    pub const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
    pub const SERVICE_AUTO_START: u32 = 2;
    pub const SERVICE_DISABLED: u32 = 4;
    pub const ERROR_MORE_DATA: u32 = 234;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
    pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ServiceStatusProcess {
        pub service_type: u32,
        pub current_state: u32,
        pub controls_accepted: u32,
        pub win32_exit_code: u32,
        pub service_specific_exit_code: u32,
        pub check_point: u32,
        pub wait_hint: u32,
        pub process_id: u32,
        pub service_flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct EnumServiceStatusProcessW {
        pub service_name: *mut u16,
        pub display_name: *mut u16,
        pub status: ServiceStatusProcess,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ServiceStatus {
        pub service_type: u32,
        pub current_state: u32,
        pub controls_accepted: u32,
        pub win32_exit_code: u32,
        pub service_specific_exit_code: u32,
        pub check_point: u32,
        pub wait_hint: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct QueryServiceConfigW {
        pub service_type: u32,
        pub start_type: u32,
        pub error_control: u32,
        pub binary_path_name: *mut u16,
        pub load_order_group: *mut u16,
        pub tag_id: u32,
        pub dependencies: *mut u16,
        pub service_start_name: *mut u16,
        pub display_name: *mut u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> ScHandle;
        pub fn EnumServicesStatusExW(
            scm: ScHandle,
            info_level: u32,
            service_type: u32,
            service_state: u32,
            services: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
            services_returned: *mut u32,
            resume_handle: *mut u32,
            group_name: *const u16,
        ) -> i32;
        pub fn OpenServiceW(scm: ScHandle, name: *const u16, access: u32) -> ScHandle;
        pub fn QueryServiceConfigW(
            service: ScHandle,
            config: *mut QueryServiceConfigW,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        pub fn QueryServiceStatus(service: ScHandle, status: *mut ServiceStatus) -> i32;
        pub fn StartServiceW(service: ScHandle, argc: u32, argv: *const *const u16) -> i32;
        pub fn ControlService(service: ScHandle, control: u32, status: *mut ServiceStatus) -> i32;
        pub fn ChangeServiceConfigW(
            service: ScHandle,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
            display_name: *const u16,
        ) -> i32;
        pub fn CloseServiceHandle(handle: ScHandle) -> i32;
        pub fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        pub fn GetTokenInformation(
            token: isize,
            class: u32,
            info: *mut u8,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
        pub fn GetCurrentProcess() -> isize;
        pub fn CloseHandle(handle: isize) -> i32;
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
unsafe fn read_wide(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 && len < 32_768 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(windows)]
fn last_error() -> u32 {
    unsafe { ffi::GetLastError() }
}

#[cfg(windows)]
fn win_error(what: &str) -> String {
    let code = last_error();
    if code == ffi::ERROR_ACCESS_DENIED {
        format!(
            "{what}: access denied (Win32 error 5). This needs administrator privileges; \
             run Crabby Services elevated."
        )
    } else {
        format!("{what}: Win32 error {code}")
    }
}

/// RAII for SCM handles so early returns cannot leak them.
#[cfg(windows)]
struct ScmHandle(ffi::ScHandle);

#[cfg(windows)]
impl Drop for ScmHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { ffi::CloseServiceHandle(self.0) };
        }
    }
}

#[cfg(windows)]
fn open_scm(access: u32) -> Result<ScmHandle, String> {
    let handle = unsafe { ffi::OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle == 0 {
        Err(win_error("OpenSCManagerW"))
    } else {
        Ok(ScmHandle(handle))
    }
}

#[cfg(windows)]
fn open_service(scm: &ScmHandle, id: &str, access: u32) -> Result<ScmHandle, String> {
    let name = wide(id);
    let handle = unsafe { ffi::OpenServiceW(scm.0, name.as_ptr(), access) };
    if handle == 0 {
        Err(win_error(&format!("OpenServiceW({id})")))
    } else {
        Ok(ScmHandle(handle))
    }
}

/// Best-effort config for one service (start type / binary / account).
/// Returns None when the service refuses QUERY_CONFIG; enumeration
/// still lists it with Startup::Unknown.
#[cfg(windows)]
fn query_config(scm: &ScmHandle, id: &str) -> Option<(Startup, String, String, String)> {
    let svc = open_service(scm, id, ffi::SERVICE_QUERY_CONFIG).ok()?;
    let mut needed: u32 = 0;
    unsafe {
        ffi::QueryServiceConfigW(svc.0, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 1_048_576 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        ffi::QueryServiceConfigW(
            svc.0,
            buf.as_mut_ptr() as *mut ffi::QueryServiceConfigW,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with a QUERY_SERVICE_CONFIGW
    // whose string pointers reference inside the same buffer.
    let cfg = unsafe { &*(buf.as_ptr() as *const ffi::QueryServiceConfigW) };
    Some((
        startup_from_sc_start_type(cfg.start_type),
        unsafe { read_wide(cfg.binary_path_name) },
        unsafe { read_wide(cfg.service_start_name) },
        unsafe { read_wide(cfg.display_name) },
    ))
}

#[cfg(windows)]
pub(crate) fn discover_scm() -> Result<Vec<Service>, String> {
    let scm = open_scm(ffi::SC_MANAGER_CONNECT | ffi::SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut services: Vec<Service> = Vec::new();
    let mut resume: u32 = 0;
    loop {
        // First call sizes the buffer; grow on ERROR_MORE_DATA.
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        unsafe {
            ffi::EnumServicesStatusExW(
                scm.0,
                ffi::SC_ENUM_PROCESS_INFO,
                ffi::SERVICE_WIN32,
                ffi::SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            );
        }
        if needed == 0 {
            if services.is_empty() {
                return Err(win_error("EnumServicesStatusExW (sizing)"));
            }
            break;
        }
        if needed > 64 * 1024 * 1024 || services.len() > 8192 {
            return Err("EnumServicesStatusExW: implausible result size".into());
        }
        let mut buf = vec![0u8; needed as usize];
        let mut resume_before = resume;
        let ok = unsafe {
            ffi::EnumServicesStatusExW(
                scm.0,
                ffi::SC_ENUM_PROCESS_INFO,
                ffi::SERVICE_WIN32,
                ffi::SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                needed,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            )
        };
        let err = last_error();
        if ok == 0 && err != ffi::ERROR_MORE_DATA {
            return Err(win_error("EnumServicesStatusExW"));
        }
        // SAFETY: `returned` ENUM_SERVICE_STATUS_PROCESSW records at
        // the buffer start; their name pointers reference the buffer.
        if (returned as usize)
            .checked_mul(std::mem::size_of::<ffi::EnumServiceStatusProcessW>())
            .map_or(true, |bytes| bytes > buf.len())
        {
            return Err("EnumServicesStatusExW: returned count exceeds buffer".into());
        }
        let records = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr() as *const ffi::EnumServiceStatusProcessW,
                returned as usize,
            )
        };
        for rec in records {
            let id = unsafe { read_wide(rec.service_name) };
            if id.is_empty() {
                continue;
            }
            let display = unsafe { read_wide(rec.display_name) };
            let mut svc = Service::new(&id, Backend::WindowsScm);
            if !display.is_empty() {
                svc.name = display.clone();
                svc.description = display;
            }
            svc.state = sc_state_from_code(rec.status.current_state);
            svc.load_state = "loaded".into();
            svc.active_state = sc_state_name(rec.status.current_state).into();
            svc.sub_state = svc.active_state.clone();
            svc.main_pid = (rec.status.process_id != 0).then_some(rec.status.process_id);
            if let Some((startup, _, _, _)) = query_config(&scm, &id) {
                svc.startup = startup;
            }
            services.push(svc);
        }
        if ok != 0 || resume == resume_before {
            break;
        }
        resume_before = resume;
        let _ = resume_before;
    }
    crate::sort_services(&mut services);
    Ok(services)
}

#[cfg(windows)]
fn wait_for_state(svc: &ScmHandle, want: u32, timeout_ms: u64) -> Result<(), String> {
    let start = std::time::Instant::now();
    loop {
        let mut status = ffi::ServiceStatus::default();
        if unsafe { ffi::QueryServiceStatus(svc.0, &mut status) } == 0 {
            return Err(win_error("QueryServiceStatus"));
        }
        if status.current_state == want {
            return Ok(());
        }
        if start.elapsed().as_millis() as u64 > timeout_ms {
            return Err(format!(
                "timed out waiting for service state {} (still {})",
                sc_state_name(want),
                sc_state_name(status.current_state)
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[cfg(windows)]
pub(crate) fn run_action_scm(action: Action, id: &str) -> Result<String, String> {
    let scm = open_scm(ffi::SC_MANAGER_CONNECT)?;
    match action {
        Action::Start | Action::Restart => {
            let svc = open_service(
                &scm,
                id,
                ffi::SERVICE_START | ffi::SERVICE_STOP | ffi::SERVICE_QUERY_STATUS,
            )?;
            if action == Action::Restart {
                let mut status = ffi::ServiceStatus::default();
                let stopped =
                    unsafe { ffi::ControlService(svc.0, ffi::SERVICE_CONTROL_STOP, &mut status) };
                if stopped != 0 {
                    wait_for_state(&svc, 1, 15_000)?;
                } else if last_error() != ffi::ERROR_SERVICE_NOT_ACTIVE {
                    return Err(win_error(&format!("ControlService(stop {id})")));
                }
            }
            let ok = unsafe { ffi::StartServiceW(svc.0, 0, std::ptr::null()) };
            if ok == 0 {
                if last_error() == ffi::ERROR_SERVICE_ALREADY_RUNNING {
                    return Ok(format!("{id}: already running"));
                }
                return Err(win_error(&format!("StartServiceW({id})")));
            }
            Ok(format!("{id}: {} requested via SCM", action.verb()))
        }
        Action::Stop => {
            let svc = open_service(&scm, id, ffi::SERVICE_STOP | ffi::SERVICE_QUERY_STATUS)?;
            let mut status = ffi::ServiceStatus::default();
            let ok = unsafe { ffi::ControlService(svc.0, ffi::SERVICE_CONTROL_STOP, &mut status) };
            if ok == 0 {
                if last_error() == ffi::ERROR_SERVICE_NOT_ACTIVE {
                    return Ok(format!("{id}: already stopped"));
                }
                return Err(win_error(&format!("ControlService(stop {id})")));
            }
            Ok(format!("{id}: stop requested via SCM"))
        }
        Action::Pause | Action::Resume => {
            let svc = open_service(
                &scm,
                id,
                ffi::SERVICE_PAUSE_CONTINUE | ffi::SERVICE_QUERY_STATUS,
            )?;
            let control = if action == Action::Pause {
                ffi::SERVICE_CONTROL_PAUSE
            } else {
                ffi::SERVICE_CONTROL_CONTINUE
            };
            let mut status = ffi::ServiceStatus::default();
            let ok = unsafe { ffi::ControlService(svc.0, control, &mut status) };
            if ok == 0 {
                return Err(win_error(&format!(
                    "ControlService({} {id})",
                    action.verb()
                )));
            }
            Ok(format!("{id}: {} requested via SCM", action.verb()))
        }
        Action::Enable | Action::Disable => {
            let svc = open_service(&scm, id, ffi::SERVICE_CHANGE_CONFIG)?;
            let start_type = if action == Action::Enable {
                ffi::SERVICE_AUTO_START
            } else {
                ffi::SERVICE_DISABLED
            };
            let ok = unsafe {
                ffi::ChangeServiceConfigW(
                    svc.0,
                    ffi::SERVICE_NO_CHANGE,
                    start_type,
                    ffi::SERVICE_NO_CHANGE,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(win_error(&format!("ChangeServiceConfigW({id})")));
            }
            Ok(format!(
                "{id}: start type set to {} via SCM",
                if action == Action::Enable {
                    "automatic"
                } else {
                    "disabled"
                }
            ))
        }
    }
}

#[cfg(windows)]
pub(crate) fn scm_detail(id: &str) -> Result<ServiceDetail, String> {
    let scm = open_scm(ffi::SC_MANAGER_CONNECT)?;
    let svc = open_service(&scm, id, ffi::SERVICE_QUERY_STATUS)?;
    let mut status = ffi::ServiceStatus::default();
    if unsafe { ffi::QueryServiceStatus(svc.0, &mut status) } == 0 {
        return Err(win_error(&format!("QueryServiceStatus({id})")));
    }
    let (startup, binary, account, display) = query_config(&scm, id).unwrap_or((
        Startup::Unknown,
        String::new(),
        String::new(),
        String::new(),
    ));
    Ok(ServiceDetail {
        id: id.to_string(),
        description: display,
        load_state: "loaded".into(),
        active_state: sc_state_name(status.current_state).into(),
        sub_state: sc_state_name(status.current_state).into(),
        unit_file_state: startup.label().to_ascii_lowercase(),
        main_pid: None,
        exec_start: binary,
        fragment_path: String::new(),
        user: account,
        result: if status.win32_exit_code == 0 {
            String::new()
        } else {
            format!("Win32 exit code {}", status.win32_exit_code)
        },
        n_restarts: None,
        memory_current: None,
        tasks_current: None,
        active_since: String::new(),
        ..Default::default()
    })
}

/// True when the process token is elevated (TokenElevation == 20).
#[cfg(windows)]
pub(crate) fn is_elevated_windows() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    unsafe {
        let mut token: isize = 0;
        if ffi::OpenProcessToken(ffi::GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut returned: u32 = 0;
        let ok = ffi::GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevated as *mut u32 as *mut u8,
            4,
            &mut returned,
        );
        ffi::CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn is_elevated_macos() -> bool {
    current_uid() == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc_code_mappings() {
        assert_eq!(sc_state_from_code(4), ServiceState::Running);
        assert_eq!(sc_state_from_code(1), ServiceState::Stopped);
        assert_eq!(sc_state_from_code(2), ServiceState::Starting);
        assert_eq!(sc_state_from_code(3), ServiceState::Stopping);
        assert_eq!(sc_state_from_code(7), ServiceState::Paused); // paused
        assert_eq!(sc_state_from_code(99), ServiceState::Unknown);
        assert_eq!(startup_from_sc_start_type(2), Startup::Automatic);
        assert_eq!(startup_from_sc_start_type(3), Startup::Manual);
        assert_eq!(startup_from_sc_start_type(4), Startup::Disabled);
        assert_eq!(startup_from_sc_start_type(0), Startup::Automatic);
    }

    #[test]
    fn parse_sc_qc_fixture() {
        let text = "\
[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: Spooler
        TYPE               : 110  WIN32_OWN_PROCESS (interactive)
        START_TYPE         : 2   AUTO_START
        ERROR_CONTROL      : 1   NORMAL
        BINARY_PATH_NAME   : C:\\Windows\\System32\\spoolsv.exe
        LOAD_ORDER_GROUP   :
        TAG                : 0
        DISPLAY_NAME       : Print Spooler
        DEPENDENCIES       : RPCSS
        SERVICE_START_NAME : LocalSystem
";
        let cfg = parse_sc_qc(text);
        assert_eq!(cfg.startup, Startup::Automatic);
        assert_eq!(cfg.binary_path, r"C:\Windows\System32\spoolsv.exe");
        assert_eq!(cfg.display_name, "Print Spooler");
        assert_eq!(cfg.account, "LocalSystem");
        assert_eq!(cfg.dependencies, vec!["RPCSS".to_string()]);

        let disabled = parse_sc_qc("        START_TYPE         : 4   DISABLED\n");
        assert_eq!(disabled.startup, Startup::Disabled);
        let demand = parse_sc_qc("        START_TYPE         : 3   DEMAND_START\n");
        assert_eq!(demand.startup, Startup::Manual);
    }

    #[test]
    fn hostile_sc_and_launchctl_parsers() {
        let cfg = parse_sc_qc("START_TYPE : 2 AUTO_START\nSTART_TYPE : 4 DISABLED\nDEPENDENCIES : RPCSS\n : HTTP\nDEPENDENCIES : RPCSS\nBINARY_PATH_NAME : C:\\evil\u{1b}[31m.exe\n");
        assert_eq!(
            cfg.startup,
            Startup::Automatic,
            "duplicate scalar must not spoof"
        );
        assert_eq!(
            cfg.dependencies,
            vec!["RPCSS".to_string(), "HTTP".to_string()]
        );
        assert!(!cfg.binary_path.contains('\u{1b}'));
        let p = parse_launchctl_print("system/x = {\n\tstate = running\n\tpid = 412\n\tlast exit code = 0\n\tchild = {\n\t\tstate = exited\n\t\tpid = 999\n\t\tlast exit code = 9\n\t}\n}\n");
        assert_eq!(p.state, "running");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.last_exit_code, Some(0));
    }

    #[test]
    fn parse_launchctl_print_fixture() {
        let text = "\
system/com.apple.sshd = {
\tactive count = 1
\tstate = running
\tprogram = /usr/sbin/sshd
\tpid = 412
\tlast exit code = 0
}
";
        let p = parse_launchctl_print(text);
        assert_eq!(p.state, "running");
        assert_eq!(p.program, "/usr/sbin/sshd");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.last_exit_code, Some(0));
        assert_eq!(launchd_state(&p.state), ServiceState::Running);
        assert_eq!(launchd_state("not running"), ServiceState::Stopped);
        assert_eq!(launchd_state("waiting"), ServiceState::Starting);
    }
    #[test]
    fn proof16_sc_conflicts_and_launchctl_malformed_first() {
        // Code/label disagreement or a bare lookalike label: Unknown.
        assert_eq!(
            parse_sc_qc("START_TYPE : 2 DISABLED\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("START_TYPE : 4 AUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("START_TYPE : evil AUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("START_TYPE : 02 AUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("START_TYPE : 2 AUTO_START\n").startup,
            Startup::Automatic
        );
        // A second DEPENDENCIES block must not append spoofed deps.
        let cfg = parse_sc_qc(
            "DEPENDENCIES : RPCSS\n : HTTP\nDISPLAY_NAME : X\nDEPENDENCIES : EVIL\n : ALSOEVIL\n",
        );
        assert_eq!(
            cfg.dependencies,
            vec!["RPCSS".to_string(), "HTTP".to_string()]
        );
        // Malformed/empty first launchctl values block later spoofs;
        // tab+spaces is nested, not top-level.
        let p = parse_launchctl_print("system/x = {\n\tpid = garbage\n\tpid = 412\n\tstate =\n\tstate = running\n\tprogram =\n\tprogram = /bin/evil\n\tlast exit code = nope\n\tlast exit code = 0\n}\n");
        assert_eq!(p.pid, None, "{p:?}");
        assert_eq!(p.state, "");
        assert_eq!(p.program, "");
        assert_eq!(p.last_exit_code, None);
        let p = parse_launchctl_print(
            "system/x = {\n\t        state = running\n\t        pid = 412\n}\n",
        );
        assert_eq!(p.state, "", "nested indent spoof: {p:?}");
        assert_eq!(p.pid, None);
        let p = parse_launchctl_print("system/x = {\n\tpid = +412\n}\n");
        assert_eq!(p.pid, None);
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_launchctl_print_column_zero_not_top_level() {
        let p = parse_launchctl_print(
            "pid = 999\nstate = running\nsystem/com.example = {\n\tstate = waiting\n\tpid = 412\n}\n",
        );
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.state, "waiting");
    }

    #[test]
    fn proof49_sc_qc_dependencies_validated_and_split() {
        let cfg = parse_sc_qc(
            "SERVICE_NAME: A\n        DEPENDENCIES       : RPCSS ../../evil AFD\n                             : ../evil\n                             : SENS\n        START_TYPE         : 2   AUTO_START\n",
        );
        assert_eq!(cfg.dependencies, vec!["RPCSS", "AFD", "SENS"]);
        assert_eq!(cfg.startup, Startup::Automatic);
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_launchctl_doubled_semicolon_not_canonical() {
        // One trailing ';' is tolerated; ';;' is not launchctl's
        // spelling and must not mint a pid/state/program verdict.
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running;;\n\tprogram = /usr/sbin/sshd;;\n\tpid = 412;;\n\tlast exit code = 0;;\n}\n",
        );
        assert_eq!(p.pid, None);
        assert_eq!(p.last_exit_code, None);
        assert_eq!(p.state, "");
        assert_eq!(p.program, "");
        let p =
            parse_launchctl_print("system/com.example = {\n\tstate = running;\n\tpid = 412;\n}\n");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.state, "running");
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_sc_exact_key_separator_and_identity() {
        // NBSP/tab-padded keys do not claim ahead of the real line.
        let cfg = parse_sc_qc(
            "\u{a0}START_TYPE : 4   DISABLED\n\tSTART_TYPE : 4   DISABLED\n        START_TYPE         : 2   AUTO_START\n",
        );
        assert_eq!(cfg.startup, Startup::Automatic);
        // NBSP/tab between code and label is not sc.exe spacing
        // (multiple ASCII spaces are, and stay valid).
        assert_eq!(
            parse_sc_qc("        START_TYPE         : 2\u{a0}AUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("        START_TYPE         : 2\tAUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("        START_TYPE         : 2   AUTO_START\n").startup,
            Startup::Automatic
        );
        // NBSP-joined dependencies mint nothing; a tab-indented
        // continuation line is not a dependency continuation.
        let cfg = parse_sc_qc(
            "        DEPENDENCIES       : RPCSS\u{a0}HTTP\n                             : SENS\n\t: EVIL\n                             : ALSOEVIL\n",
        );
        // The tab line is not a continuation and ends the block:
        // a later space continuation is not appended either.
        assert_eq!(cfg.dependencies, vec!["SENS".to_string()]);
        // Format-spoofed account/binary identity is refused, not
        // sanitized into a clean LocalSystem / path.
        let cfg = parse_sc_qc(
            "        SERVICE_START_NAME : Local\u{200b}System\n        BINARY_PATH_NAME   : C:\\Win\u{200b}dows\\svc.exe\n        DISPLAY_NAME       : Print Spooler\n",
        );
        assert_eq!(cfg.account, "");
        assert_eq!(cfg.binary_path, "");
        assert_eq!(cfg.display_name, "Print Spooler");
    }

    #[test]
    fn proof147_launchctl_exact_shape_and_identity() {
        // Format-spoofed state/program must not sanitize into a
        // running verdict / clean program path.
        let p = parse_launchctl_print(
            "system/x = {\n\tstate = run\u{200b}ning\n\tprogram = /usr/\u{200b}sbin/sshd\n\tpid = 412\n}\n",
        );
        assert_eq!(p.state, "");
        assert_eq!(p.program, "");
        assert_eq!(p.pid, Some(412));
        // Exact `key = value` shape: padded value, tab before `=`,
        // missing space after `=`, and space before `;` mint
        // nothing and claim the key against later spoofs.
        for bad in [
            "system/x = {\n\tpid = 412 \n\tpid = 999\n}\n",
            "system/x = {\n\tpid\t= 412\n\tpid = 999\n}\n",
            "system/x = {\n\tpid =412\n\tpid = 999\n}\n",
            "system/x = {\n\tpid = 412 ;\n\tpid = 999\n}\n",
            "system/x = {\n\tpid = 412; \n\tpid = 999\n}\n",
            "system/x = {\n\tstate = running \n\tstate = exited\n}\n",
        ] {
            let p = parse_launchctl_print(bad);
            assert_eq!(p.pid, None, "{bad:?} -> {p:?}");
            assert_eq!(p.state, "", "{bad:?} -> {p:?}");
        }
        // Clean pins, incl. one tolerated trailing ';' and a
        // program path containing spaces.
        let p = parse_launchctl_print(
            "system/x = {\n\tstate = running;\n\tprogram = /Applications/My App/run\n\tpid = 412;\n\tlast exit code = 0\n}\n",
        );
        assert_eq!(p.state, "running");
        assert_eq!(p.program, "/Applications/My App/run");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.last_exit_code, Some(0));
    }
}
