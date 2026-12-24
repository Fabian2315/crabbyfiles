//! Adapters for the high-risk suite facades: Terminal, Task
//! Manager, Text Editor, Image Viewer.
//!
//! Security stance (stricter than the low-risk adapters in
//! `apps`):
//! - Descriptors are derived from each facade's own
//!   `actions()` so the registry cannot drift from what the
//!   facade enforces; verbs the facade lists as never offered
//!   (shell strings, keystroke injection, kill-by-name,
//!   delete/rename/run, EXIF-adjacent edits, ...) are listed
//!   with `available: false` and are never grantable, not
//!   even by `*`.
//! - Sensitive reads (screen text, cmdlines, document bodies,
//!   EXIF) are `sensitive: true`: excluded from `readonly`,
//!   and the facade capability behind them is a separate
//!   host flag, default off ([`SuiteCapabilities`]). An
//!   explicit bus grant alone cannot enable them.
//! - Destructive verbs (terminal open/run/close, kill,
//!   editor open/save/save-as/close, viewer open-gallery) are
//!   `host_confirmation_only`: a client-asserted
//!   `_confirmed` never approves them, even when the host
//!   trusts client confirmation for ordinary mutations. The
//!   host prompt (later: a host-issued confirmation token
//!   bound to the issued plan) is the only approval path.
//!   Agent arguments never carry actor/permissions/confirmed;
//!   the bus rejects those keys outright.
//! - Path-taking verbs are confined to host roots: editor
//!   open / viewer gallery to read roots, editor save-as /
//!   terminal cwd / editor+viewer rename to write roots
//!   (renames are basename-only within the file's directory). With no root configured
//!   they are denied, so these facades cannot be used to
//!   escape the files policy.
//! - Plans and audit details are redacted: program basenames
//!   and argument counts, byte/line counts, pids and names —
//!   never argv values, typed text, document text, cmdlines,
//!   screen text or EXIF values. The host prompt receives the
//!   full arguments separately and must render them for the
//!   human approving a host-confirmation-only call.
//!
//! State is session-local (empty terminal/editor/viewer, live
//! process snapshot), same caveat as the other adapters: a
//! host owning real app state should register adapters built
//! over that state instead of `register_suite`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Clipboard history shared between the clipboard adapter and
/// the image viewer's `copy_to_clipboard`, so a copied image
/// path lands in the same history `clipboard.list` reads.
pub type SharedClipboardHistory = Arc<Mutex<crabby_clipboard::History>>;

use crate::bus::{
    arg_bool, arg_str, arg_u64, classify, opt_arr, opt_bool, opt_bool_opt, opt_f64, opt_i64,
    opt_str, opt_u64, schema, ActionDescriptor, BusError, CallOutcome, SemanticApp, UndoToken,
};
use crate::json::Json;

/// Host-side capability flags for the high-risk facades.
/// Every flag defaults off; the bus grant is necessary but
/// not sufficient for the gated verbs.
#[derive(Clone, Debug, Default)]
pub struct SuiteCapabilities {
    pub terminal_read_output: bool,
    pub terminal_execute: bool,
    pub task_read_cmdline: bool,
    pub task_kill: bool,
    pub editor_read_body: bool,
    pub editor_save: bool,
    pub viewer_read_exif: bool,
    pub viewer_read_location: bool,
    /// Roots editor-open / viewer-gallery may read from.
    pub read_roots: Vec<PathBuf>,
    /// Roots editor-save-as / terminal cwd may write/run in.
    pub write_roots: Vec<PathBuf>,
    /// Shared clipboard history for `image_viewer.copy_to_clipboard`;
    /// `None` lists that verb unavailable in this host.
    pub clipboard: Option<SharedClipboardHistory>,
    /// Persist the shared clipboard history here after a copy
    /// (live hosting); `None` = session-only.
    pub clipboard_store: Option<PathBuf>,
}

struct Spec {
    mutates: bool,
    sensitive: bool,
    host_only: bool,
    schema: Json,
}

fn spec(mutates: bool, sensitive: bool, host_only: bool, schema: Json) -> Spec {
    Spec {
        mutates,
        sensitive,
        host_only,
        schema,
    }
}
fn read(schema: Json) -> Spec {
    spec(false, false, false, schema)
}
fn sensitive_read(schema: Json) -> Spec {
    spec(false, true, false, schema)
}
fn control(schema: Json) -> Spec {
    spec(true, false, false, schema)
}
fn destructive(schema: Json) -> Spec {
    spec(true, false, true, schema)
}

/// Build descriptors from a facade's `actions()`; `spec_for`
/// returns `None` for verbs never offered to agents.
fn descriptors(
    app: &str,
    actions: Vec<(&'static str, &'static str, bool)>,
    spec_for: &dyn Fn(&str) -> Option<Spec>,
) -> Vec<ActionDescriptor> {
    actions
        .into_iter()
        .map(|(name, description, facade_confirm)| match spec_for(name) {
            Some(s) => ActionDescriptor {
                id: format!("{app}.{name}"),
                app: app.to_string(),
                name: name.to_string(),
                description: description.to_string(),
                mutates: s.mutates,
                // Every mutation confirms on the bus, even
                // where the facade would allow plain control.
                requires_confirmation: s.mutates || facade_confirm,
                available: true,
                sensitive: s.sensitive,
                host_confirmation_only: s.host_only,
                input_schema: s.schema,
            },
            None => ActionDescriptor {
                id: format!("{app}.{name}"),
                app: app.to_string(),
                name: name.to_string(),
                description: format!("{description} (not available to agents)"),
                mutates: false,
                requires_confirmation: false,
                available: false,
                sensitive: false,
                host_confirmation_only: false,
                input_schema: schema(&[]),
            },
        })
        .collect()
}

fn undoable(result: Json, description: String, payload: Json) -> Result<CallOutcome, BusError> {
    Ok(CallOutcome::mutated(
        result,
        Some(UndoToken {
            description,
            payload,
        }),
        None,
    ))
}

fn no_undo(app: &str) -> BusError {
    BusError::Failed {
        reason: format!("{app} actions are not undoable through the bus"),
    }
}

fn arg_usize(args: &Json, key: &str) -> Result<usize, BusError> {
    Ok(arg_u64(args, key)? as usize)
}

/// Required pid argument. `as u32` would wrap 2^32+1 to
/// pid 1, so an out-of-range pid is refused, never
/// truncated onto a different process (kill/suspend/
/// resume/priority all take this path, plan included).
fn arg_pid(args: &Json) -> Result<u32, BusError> {
    u32::try_from(arg_u64(args, "pid")?).map_err(|_| BusError::InvalidInput {
        reason: "pid out of range".into(),
    })
}
fn arg_i64(args: &Json, key: &str) -> Result<i64, BusError> {
    args.get(key)
        .and_then(Json::as_i64)
        .ok_or_else(|| BusError::InvalidInput {
            reason: format!("missing integer argument {key:?}"),
        })
}
fn opt_usize(args: &Json, key: &str) -> Result<Option<usize>, BusError> {
    Ok(opt_u64(args, key)?.map(|n| n as usize))
}

/// Optional finite number argument; a present non-number or
/// non-finite value is an input error, never silently ignored.
fn opt_f32(args: &Json, key: &str) -> Result<Option<f32>, BusError> {
    match args.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => match v.as_f64() {
            Some(n) if n.is_finite() => Ok(Some(n as f32)),
            _ => Err(BusError::InvalidInput {
                reason: format!("argument {key:?} must be a finite number"),
            }),
        },
    }
}

/// Canonicalize `path` and require it inside a canonical root.
fn confine_existing(path: &Path, roots: &[PathBuf], what: &str) -> Result<PathBuf, BusError> {
    if roots.is_empty() {
        return Err(BusError::PermissionDenied {
            reason: format!("{what} is not granted (no host root configured)"),
        });
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| BusError::NotFound {
        reason: format!("{what}: path does not exist"),
    })?;
    for root in roots {
        if let Ok(root) = std::fs::canonicalize(root) {
            if canonical.starts_with(&root) {
                return Ok(canonical);
            }
        }
    }
    Err(BusError::PermissionDenied {
        reason: format!("{what}: path is outside the host-granted roots"),
    })
}

/// Confine a not-yet-existing file path by its parent.
fn confine_parent(path: &Path, roots: &[PathBuf], what: &str) -> Result<PathBuf, BusError> {
    let name = path.file_name().ok_or_else(|| BusError::InvalidInput {
        reason: format!("{what}: path has no file name"),
    })?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(confine_existing(parent, roots, what)?.join(name))
}

/// Previous-contents snapshot for undo, bounded *before*
/// allocating: a multi-GB target must not be read whole and
/// then discarded by a length filter. `None` when the file
/// is missing/unreadable or over the 4 MiB undo cap.
fn snapshot_capped(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    // Regular files only: opening a FIFO/device would block
    // forever waiting for a writer (cross-review #267).
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= 4 * 1024 * 1024).then_some(bytes)
}

fn basename(program: &str) -> &str {
    program.rsplit(['/', '\\']).next().unwrap_or(program)
}

// -------------------------------------------------------------- terminal

pub struct TerminalApp {
    api: crabby_terminal::AgentApi,
    write_roots: Vec<PathBuf>,
}

impl TerminalApp {
    pub fn new(caps: &SuiteCapabilities) -> TerminalApp {
        TerminalApp {
            api: crabby_terminal::AgentApi::empty(crabby_terminal::AgentPermissions {
                can_read: true,
                can_read_output: caps.terminal_read_output,
                can_control: true,
                can_execute: caps.terminal_execute,
                require_confirmation: true,
            }),
            write_roots: caps.write_roots.clone(),
        }
    }

    fn cwd(&self, args: &Json) -> Result<PathBuf, BusError> {
        match opt_str(args, "cwd")? {
            Some(cwd) => confine_existing(Path::new(cwd), &self.write_roots, "terminal cwd"),
            None => match self.write_roots.first() {
                Some(root) => confine_existing(root, &self.write_roots, "terminal cwd"),
                None => Err(BusError::PermissionDenied {
                    reason: "terminal execution is not granted (no host write root for cwd)".into(),
                }),
            },
        }
    }

    fn argv(args: &Json) -> Result<Vec<String>, BusError> {
        match args.get("args") {
            None => Ok(Vec::new()),
            Some(Json::Arr(items)) => items
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| BusError::InvalidInput {
                            reason: "args must be an array of strings".into(),
                        })
                })
                .collect(),
            Some(_) => Err(BusError::InvalidInput {
                reason: "args must be an array of strings".into(),
            }),
        }
    }
}

impl SemanticApp for TerminalApp {
    fn app_id(&self) -> &'static str {
        "terminal"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let actions = self
            .api
            .actions()
            .iter()
            .map(|a| (a.name, a.description, a.requires_confirmation))
            .collect();
        descriptors("terminal", actions, &|name| match name {
            "health" | "list_profiles" | "list_tabs" => Some(read(schema(&[]))),
            "read_output" => Some(sensitive_read(schema(&[
                ("index", "integer", true),
                ("max_lines", "integer", false),
            ]))),
            "read_scrollback" => Some(sensitive_read(schema(&[
                ("index", "integer", true),
                ("offset", "integer", false),
                ("max_lines", "integer", false),
            ]))),
            "activate_tab" => Some(control(schema(&[("index", "integer", true)]))),
            "scroll_tab" => Some(control(schema(&[
                ("index", "integer", true),
                ("lines", "integer", true),
            ]))),
            "close_tab" => Some(destructive(schema(&[("index", "integer", true)]))),
            "open_tab" => Some(destructive(schema(&[
                ("profile", "string", false),
                ("cwd", "string", false),
            ]))),
            "run_argv" => Some(destructive(schema(&[
                ("program", "string", true),
                ("args", "array", false),
                ("cwd", "string", false),
            ]))),
            _ => None,
        })
    }
    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        Ok(match action {
            "run_argv" => format!(
                "Run {} with {} argument(s) on a new terminal tab (no shell); \
                 host must review the exact argv",
                basename(arg_str(args, "program")?),
                Self::argv(args)?.len()
            ),
            "open_tab" => "Open a new shell tab (starts a process)".into(),
            "close_tab" => format!(
                "Close terminal tab {} (ends its session)",
                arg_usize(args, "index")?
            ),
            "read_output" => format!(
                "Read visible screen text of tab {}",
                arg_usize(args, "index")?
            ),
            "read_scrollback" => format!(
                "Read a bounded page of scrollback history of tab {}",
                arg_usize(args, "index")?
            ),
            other => format!("terminal.{other}"),
        })
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        match action {
            "health" => {
                let h = self.api.health().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("tabs", Json::Num(h.tabs as f64)),
                    (
                        "active_tab",
                        h.active_tab
                            .map(|i| Json::Num(i as f64))
                            .unwrap_or(Json::Null),
                    ),
                    ("exited_tabs", Json::Num(h.exited_tabs as f64)),
                    ("scrollback_lines", Json::Num(h.scrollback_lines as f64)),
                    ("tab_cap", Json::Num(h.tab_cap as f64)),
                    ("profiles_installed", Json::Num(h.profiles_installed as f64)),
                    ("can_read_output", Json::Bool(h.can_read_output)),
                    ("can_control", Json::Bool(h.can_control)),
                    ("can_execute", Json::Bool(h.can_execute)),
                    ("audit_entries", Json::Num(h.audit_entries as f64)),
                    ("audit_dropped", Json::Num(h.audit_dropped as f64)),
                ])))
            }
            "list_profiles" => {
                let profiles: Vec<Json> = self
                    .api
                    .list_profiles()
                    .map_err(classify)?
                    .iter()
                    .map(|p| {
                        Json::obj(vec![
                            ("label", Json::s(p.label)),
                            ("installed", Json::Bool(p.installed)),
                            ("program", Json::s(&p.program)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "profiles",
                    Json::Arr(profiles),
                )])))
            }
            "list_tabs" => {
                let tabs: Vec<Json> = self
                    .api
                    .list_tabs()
                    .map_err(classify)?
                    .iter()
                    .map(|t| {
                        Json::obj(vec![
                            ("index", Json::Num(t.index as f64)),
                            ("active", Json::Bool(t.active)),
                            ("label", Json::s(t.label)),
                            ("exited", Json::Bool(t.exited)),
                            ("cols", Json::Num(t.cols as f64)),
                            ("rows", Json::Num(t.rows as f64)),
                            ("scrollback_lines", Json::Num(t.scrollback_lines as f64)),
                            ("title", Json::s(&t.title)),
                            ("cwd", Json::s(&t.cwd)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "tabs",
                    Json::Arr(tabs),
                )])))
            }
            "read_output" => {
                let lines = self
                    .api
                    .read_output(
                        arg_usize(args, "index")?,
                        opt_usize(args, "max_lines")?.unwrap_or(usize::MAX),
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "lines",
                    Json::Arr(lines.iter().map(Json::s).collect()),
                )])))
            }
            "read_scrollback" => {
                let offset = opt_usize(args, "offset")?.unwrap_or(0);
                let (lines, total) = self
                    .api
                    .read_scrollback(
                        arg_usize(args, "index")?,
                        offset,
                        opt_usize(args, "max_lines")?.unwrap_or(usize::MAX),
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("lines", Json::Arr(lines.iter().map(Json::s).collect())),
                    ("offset", Json::Num(offset as f64)),
                    ("total_lines", Json::Num(total as f64)),
                ])))
            }
            "activate_tab" => {
                let index = arg_usize(args, "index")?;
                let previous = self
                    .api
                    .list_tabs()
                    .ok()
                    .and_then(|tabs| tabs.iter().find(|t| t.active).map(|t| t.index));
                self.api
                    .activate_tab(index, confirmed, now)
                    .map_err(classify)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("index", Json::Num(index as f64))]),
                        format!("Activate terminal tab {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("activate_tab")),
                            ("index", Json::Num(previous as f64)),
                        ]),
                    ),
                    None => Ok(CallOutcome::mutated(
                        Json::obj(vec![("index", Json::Num(index as f64))]),
                        None,
                        Some("no previously active tab to restore".into()),
                    )),
                }
            }
            "scroll_tab" => {
                let index = arg_usize(args, "index")?;
                let lines = opt_i64(args, "lines")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"lines\"".into(),
                })? as isize;
                self.api
                    .scroll_tab(index, lines, confirmed, now)
                    .map_err(classify)?;
                undoable(
                    Json::obj(vec![("index", Json::Num(index as f64))]),
                    format!("Scroll terminal tab {index} back"),
                    Json::obj(vec![
                        ("op", Json::s("scroll_tab")),
                        ("index", Json::Num(index as f64)),
                        ("lines", Json::Num((-lines) as f64)),
                    ]),
                )
            }
            "close_tab" => {
                let index = arg_usize(args, "index")?;
                self.api
                    .close_tab(index, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("closed", Json::Num(index as f64))]),
                    None,
                    Some("the session has ended; not undoable".into()),
                ))
            }
            "open_tab" => {
                let kind = match opt_str(args, "profile")? {
                    Some(p) => {
                        crabby_terminal::profiles::ProfileKind::parse(p).ok_or_else(|| {
                            BusError::InvalidInput {
                                reason: "profile must be powershell|bash".into(),
                            }
                        })?
                    }
                    None => crabby_terminal::profiles::ProfileKind::Bash,
                };
                let cwd = self.cwd(args)?;
                let (index, installed) = self
                    .api
                    .open_tab(kind, Some(&cwd), confirmed, now)
                    .map_err(classify)?;
                undoable(
                    Json::obj(vec![
                        ("index", Json::Num(index as f64)),
                        ("installed", Json::Bool(installed)),
                    ]),
                    format!("Close terminal tab {index}"),
                    Json::obj(vec![
                        ("op", Json::s("close_tab")),
                        ("index", Json::Num(index as f64)),
                    ]),
                )
            }
            "run_argv" => {
                let program = arg_str(args, "program")?.to_string();
                let argv = Self::argv(args)?;
                let cwd = self.cwd(args)?;
                let index = self
                    .api
                    .run_argv(&program, &argv, Some(&cwd), confirmed, now)
                    .map_err(classify)?;
                undoable(
                    Json::obj(vec![("index", Json::Num(index as f64))]),
                    format!(
                        "Close terminal tab {index} (stops the program; its effects are not undone)"
                    ),
                    Json::obj(vec![
                        ("op", Json::s("close_tab")),
                        ("index", Json::Num(index as f64)),
                    ]),
                )
            }
            other => Err(BusError::UnknownAction {
                id: format!("terminal.{other}"),
            }),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("activate_tab") => {
                let index = arg_usize(&token.payload, "index")?;
                self.api.activate_tab(index, true, now).map_err(classify)?;
                Ok(Json::obj(vec![("index", Json::Num(index as f64))]))
            }
            Some("scroll_tab") => {
                let index = arg_usize(&token.payload, "index")?;
                let lines = opt_i64(&token.payload, "lines")?.unwrap_or(0) as isize;
                self.api
                    .scroll_tab(index, lines, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![("index", Json::Num(index as f64))]))
            }
            Some("close_tab") => {
                let index = arg_usize(&token.payload, "index")?;
                self.api.close_tab(index, true, now).map_err(classify)?;
                Ok(Json::obj(vec![("closed", Json::Num(index as f64))]))
            }
            _ => Err(no_undo("terminal")),
        }
    }
}

// ---------------------------------------------------------- task manager

pub struct TaskManagerApp {
    api: crabby_task_manager::AgentApi,
}

impl TaskManagerApp {
    pub fn new(caps: &SuiteCapabilities) -> TaskManagerApp {
        TaskManagerApp {
            api: crabby_task_manager::AgentApi::live(crabby_task_manager::AgentPermissions {
                can_read: true,
                can_read_cmdline: caps.task_read_cmdline,
                can_control: true,
                can_kill: caps.task_kill,
                can_suspend: false,
                can_priority: false,
                require_confirmation: true,
            }),
        }
    }
}

fn process_json(p: &crabby_task_manager::ProcessSummary) -> Json {
    Json::obj(vec![
        ("pid", Json::Num(p.pid as f64)),
        ("ppid", Json::Num(p.ppid as f64)),
        ("name", Json::s(&p.name)),
        ("user", Json::s(&p.user)),
        ("state", Json::s(p.state.to_string())),
        ("state_label", Json::s(p.state_label)),
        ("cpu_pct", Json::Num(p.cpu_pct as f64)),
        ("cpu_time_secs", Json::Num(p.cpu_time_secs)),
        ("rss_kb", Json::Num(p.rss_kb as f64)),
        ("threads", Json::Num(p.threads as f64)),
        // Empty unless the host enabled cmdline reads.
        ("cmdline", Json::s(&p.cmdline)),
    ])
}

impl SemanticApp for TaskManagerApp {
    fn app_id(&self) -> &'static str {
        "task_manager"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let actions = self
            .api
            .actions()
            .iter()
            .map(|a| (a.name, a.description, a.requires_confirmation))
            .collect();
        descriptors("task_manager", actions, &|name| match name {
            "system_summary" => Some(read(schema(&[]))),
            "list_processes" => Some(read(schema(&[
                ("query", "string", false),
                ("sort", "string", false),
                ("descending", "boolean", false),
                ("limit", "integer", false),
            ]))),
            "process_detail" => Some(read(schema(&[("pid", "integer", true)]))),
            // Exec lines inside are withheld unless the host
            // enabled cmdline reads (facade-enforced + audited).
            "list_startup_apps" => Some(read(schema(&[]))),
            "health" => Some(read(schema(&[
                ("cpu_pct", "number", false),
                ("mem_pct", "number", false),
                ("swap_pct", "number", false),
                ("load_per_core", "number", false),
                ("proc_cpu_pct", "number", false),
                ("proc_mem_pct", "number", false),
            ]))),
            "process_tree" => Some(read(schema(&[("pid", "integer", true)]))),
            "resource_summary" => Some(read(schema(&[]))),
            "usage_history" => Some(read(schema(&[
                ("query", "string", false),
                ("limit", "integer", false),
            ]))),
            "history_series" => Some(read(schema(&[("limit", "integer", false)]))),
            "process_report" => Some(read(schema(&[
                ("pid", "integer", true),
                ("include_paths", "boolean", false),
            ]))),
            "read_cmdline" => Some(sensitive_read(schema(&[("pid", "integer", true)]))),
            "refresh" => Some(control(schema(&[("dt_secs", "number", false)]))),
            "kill_process" => Some(destructive(schema(&[
                ("pid", "integer", true),
                ("expected_name", "string", true),
                ("signal", "string", false),
            ]))),
            "suspend_process" => Some(destructive(schema(&[
                ("pid", "integer", true),
                ("expected_name", "string", true),
            ]))),
            "resume_process" => Some(destructive(schema(&[
                ("pid", "integer", true),
                ("expected_name", "string", true),
            ]))),
            "step_priority" => Some(destructive(schema(&[
                ("pid", "integer", true),
                ("expected_name", "string", true),
                ("raise", "boolean", true),
            ]))),
            "set_priority" => Some(destructive(schema(&[
                ("pid", "integer", true),
                ("expected_name", "string", true),
                ("nice", "integer", true),
            ]))),
            // Swoop inspector: path-bearing fields stay behind
            // the facade cmdline grant; the rest is process
            // metadata, sensitive like read_cmdline.
            "process_inspector" => Some(sensitive_read(schema(&[("pid", "integer", true)]))),
            "set_efficiency_mode" => Some(destructive(schema(&[
                ("pid", "integer", true),
                ("expected_name", "string", true),
                ("enable", "boolean", true),
            ]))),
            "set_affinity" => Some(destructive(schema(&[
                ("pid", "integer", true),
                ("expected_name", "string", true),
                ("cpus", "array", true),
            ]))),
            _ => None,
        })
    }
    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        Ok(match action {
            "kill_process" => format!(
                "Send {} to pid {} ({:?}); exact pid+name rechecked before signalling",
                match opt_str(args, "signal")?.unwrap_or("term") {
                    "term" => "SIGTERM",
                    "kill" => "SIGKILL",
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("signal must be term|kill, got {other:?}"),
                        })
                    }
                },
                arg_pid(args)?,
                arg_str(args, "expected_name")?
            ),
            "suspend_process" => format!(
                "Suspend pid {} ({:?}) (SIGSTOP on Unix, NtSuspendProcess on Windows); exact pid+name rechecked, undo resumes it",
                arg_pid(args)?,
                arg_str(args, "expected_name")?
            ),
            "resume_process" => format!(
                "Resume pid {} ({:?}); exact pid+name rechecked before signalling",
                arg_pid(args)?,
                arg_str(args, "expected_name")?
            ),
            "step_priority" => format!(
                "Step pid {} ({:?}) priority {}; exact pid+name rechecked",
                arg_pid(args)?,
                arg_str(args, "expected_name")?,
                if arg_bool(args, "raise")? { "up" } else { "down" }
            ),
            "set_priority" => format!(
                "Set pid {} ({:?}) nice to {} (Windows: mapped to a priority class); exact pid+name rechecked, undo restores the previous nice where readable",
                arg_pid(args)?,
                arg_str(args, "expected_name")?,
                arg_i64(args, "nice")?
            ),
            "read_cmdline" => format!("Read command line of pid {}", arg_pid(args)?),
            "process_report" => format!(
                "Build {} diagnostic report for pid {} (read-only)",
                if opt_bool(args, "include_paths", false)? {
                    "unredacted (paths/cmdline; needs cmdline capability, audited)"
                } else {
                    "redacted"
                },
                arg_pid(args)?
            ),
            "process_inspector" => format!(
                "Inspect pid {} in depth (paths/fd targets only with the cmdline capability)",
                arg_pid(args)?
            ),
            "set_efficiency_mode" => format!(
                "Turn efficiency mode {} for pid {} ({:?}); exact pid+name rechecked, undo restores the previous nice where readable",
                if arg_bool(args, "enable")? { "on" } else { "off" },
                arg_pid(args)?,
                arg_str(args, "expected_name")?
            ),
            "set_affinity" => format!(
                "Set pid {} ({:?}) CPU affinity to {:?}; exact pid+name rechecked, undo restores the previous mask where readable",
                arg_pid(args)?,
                arg_str(args, "expected_name")?,
                args.get("cpus")
            ),
            "health" => "Evaluate threshold health findings (read-only)".into(),
            "process_tree" => {
                format!("Read subtree rollup for pid {}", arg_pid(args)?)
            }
            "resource_summary" => "Read network/disk rates and pressure (read-only)".into(),
            "usage_history" => {
                "Read recorded per-app usage history (names only, read-only)".into()
            }
            "history_series" => {
                "Read recorded system CPU/memory/load series (read-only)".into()
            }
            "list_startup_apps" => {
                "List startup apps (Exec lines only with the cmdline capability)".into()
            }
            other => format!("task_manager.{other}"),
        })
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        use crabby_task_manager::{KillSignal, SortKey};
        match action {
            "system_summary" => {
                let s = self.api.system_summary().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("sampler_available", Json::Bool(s.sampler_available)),
                    ("cpu_pct", Json::Num(s.cpu_pct as f64)),
                    (
                        "core_pct",
                        Json::Arr(s.core_pct.iter().map(|v| Json::Num(*v as f64)).collect()),
                    ),
                    ("mem_used_pct", Json::Num(s.mem_used_pct as f64)),
                    ("mem_total_kb", Json::Num(s.mem_total_kb as f64)),
                    ("mem_used_kb", Json::Num(s.mem_used_kb as f64)),
                    ("swap_used_pct", Json::Num(s.swap_used_pct as f64)),
                    (
                        "load",
                        Json::Arr(vec![
                            Json::Num(s.load.0 as f64),
                            Json::Num(s.load.1 as f64),
                            Json::Num(s.load.2 as f64),
                        ]),
                    ),
                    ("uptime_secs", Json::Num(s.uptime_secs as f64)),
                    ("process_count", Json::Num(s.process_count as f64)),
                    ("thread_count", Json::Num(s.thread_count as f64)),
                    ("running_count", Json::Num(s.running_count as f64)),
                ])))
            }
            "list_processes" => {
                let sort = match opt_str(args, "sort")?.unwrap_or("cpu") {
                    "cpu" => SortKey::Cpu,
                    "memory" => SortKey::Memory,
                    "name" => SortKey::Name,
                    "pid" => SortKey::Pid,
                    "threads" => SortKey::Threads,
                    "cpu_time" => SortKey::CpuTime,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!(
                                "sort must be cpu|memory|name|pid|threads|cpu_time, got {other:?}"
                            ),
                        })
                    }
                };
                let rows = self
                    .api
                    .list_processes(
                        opt_str(args, "query")?,
                        sort,
                        opt_bool(args, "descending", true)?,
                        opt_usize(args, "limit")?.unwrap_or(usize::MAX),
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "processes",
                    Json::Arr(rows.iter().map(process_json).collect()),
                )])))
            }
            "process_detail" => {
                let p = self.api.process_detail(arg_pid(args)?).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "process",
                    process_json(&p),
                )])))
            }
            "list_startup_apps" => {
                let apps = self.api.list_startup_apps(now).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "startup_apps",
                    Json::Arr(
                        apps.iter()
                            .map(|a| {
                                Json::obj(vec![
                                    ("id", Json::s(&a.id)),
                                    ("name", Json::s(&a.name)),
                                    ("comment", Json::s(&a.comment)),
                                    // Empty unless host enabled cmdline reads.
                                    ("exec", Json::s(&a.exec)),
                                    ("kind", Json::s(a.kind)),
                                    ("source", Json::s(a.source)),
                                    ("status", Json::s(a.status)),
                                    ("enabled", Json::Bool(a.enabled)),
                                    ("overrides_system", Json::Bool(a.overrides_system)),
                                    (
                                        "restriction",
                                        a.restriction
                                            .as_ref()
                                            .map(|r| Json::s(r))
                                            .unwrap_or(Json::Null),
                                    ),
                                    ("supported", Json::Bool(a.supported)),
                                    (
                                        "note",
                                        a.note.as_ref().map(|n| Json::s(n)).unwrap_or(Json::Null),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                )])))
            }
            "health" => {
                let d = crabby_task_manager::AlertThresholds::default();
                let num = |key: &str, fallback: f32| -> Result<f32, BusError> {
                    match args.get(key) {
                        None => Ok(fallback),
                        Some(v) => v
                            .as_f64()
                            .filter(|n| n.is_finite())
                            .map(|n| n as f32)
                            .ok_or_else(|| BusError::InvalidInput {
                                reason: format!("argument {key:?} must be a finite number"),
                            }),
                    }
                };
                let thresholds = crabby_task_manager::AlertThresholds {
                    cpu_pct: num("cpu_pct", d.cpu_pct)?,
                    mem_pct: num("mem_pct", d.mem_pct)?,
                    swap_pct: num("swap_pct", d.swap_pct)?,
                    load_per_core: num("load_per_core", d.load_per_core)?,
                    proc_cpu_pct: num("proc_cpu_pct", d.proc_cpu_pct)?,
                    proc_mem_pct: num("proc_mem_pct", d.proc_mem_pct)?,
                };
                let report = self.api.health(Some(thresholds)).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("assessable", Json::Bool(report.assessable)),
                    ("level", Json::s(report.level.label())),
                    ("summary", Json::s(report.summary_label())),
                    (
                        "states",
                        Json::obj(vec![
                            ("running", Json::Num(report.states.running as f64)),
                            ("sleeping", Json::Num(report.states.sleeping as f64)),
                            ("disk_sleep", Json::Num(report.states.disk_sleep as f64)),
                            ("zombie", Json::Num(report.states.zombie as f64)),
                            ("stopped", Json::Num(report.states.stopped as f64)),
                        ]),
                    ),
                    (
                        "findings",
                        Json::Arr(
                            report
                                .findings
                                .iter()
                                .map(|f| {
                                    Json::obj(vec![
                                        ("severity", Json::s(f.severity.label())),
                                        ("code", Json::s(f.code)),
                                        ("message", Json::s(&f.message)),
                                        (
                                            "pid",
                                            f.pid
                                                .map(|p| Json::Num(p as f64))
                                                .unwrap_or(Json::Null),
                                        ),
                                        (
                                            "name",
                                            f.name
                                                .as_ref()
                                                .map(|n| Json::s(n))
                                                .unwrap_or(Json::Null),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "process_tree" => {
                let tree = self.api.process_tree(arg_pid(args)?).map_err(classify)?;
                let sub = &tree.subtree;
                let opt_u64_json =
                    |v: Option<u64>| v.map(|n| Json::Num(n as f64)).unwrap_or(Json::Null);
                Ok(CallOutcome::read(Json::obj(vec![
                    ("pid", Json::Num(sub.pid as f64)),
                    ("name", Json::s(&sub.name)),
                    ("descendant_count", Json::Num(sub.descendant_count as f64)),
                    ("cpu_pct", Json::Num(sub.cpu_pct as f64)),
                    ("rss_kb", Json::Num(sub.rss_kb as f64)),
                    ("threads", Json::Num(sub.threads as f64)),
                    ("swap_kb", Json::Num(sub.swap_kb as f64)),
                    ("io_read_bytes", opt_u64_json(sub.io_read_bytes)),
                    ("io_write_bytes", opt_u64_json(sub.io_write_bytes)),
                    (
                        "descendant_pids",
                        Json::Arr(
                            sub.descendant_pids
                                .iter()
                                .map(|p| Json::Num(*p as f64))
                                .collect(),
                        ),
                    ),
                    ("truncated", Json::Bool(sub.truncated)),
                    (
                        "ancestors",
                        Json::Arr(
                            tree.ancestors
                                .iter()
                                .map(|(pid, name)| {
                                    Json::obj(vec![
                                        ("pid", Json::Num(*pid as f64)),
                                        ("name", Json::s(name)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "process_report" => {
                let report = self
                    .api
                    .process_report(arg_pid(args)?, opt_bool(args, "include_paths", false)?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("pid", Json::Num(report.pid as f64)),
                    ("name", Json::s(&report.name)),
                    ("redacted", Json::Bool(report.redacted)),
                    ("truncated", Json::Bool(report.truncated)),
                    ("findings", Json::Num(report.findings as f64)),
                    ("report", Json::s(&report.text)),
                ])))
            }
            "resource_summary" => {
                let r = self.api.resource_summary().map_err(classify)?;
                let opt_f64_json = |v: Option<f64>| v.map(Json::Num).unwrap_or(Json::Null);
                let opt_f32 = |v: Option<f32>| v.map(|n| Json::Num(n as f64)).unwrap_or(Json::Null);
                let opt_s =
                    |v: &Option<String>| v.as_ref().map(|s| Json::s(s)).unwrap_or(Json::Null);
                Ok(CallOutcome::read(Json::obj(vec![
                    ("available", Json::Bool(r.available)),
                    ("net_source", Json::s(r.net_source)),
                    ("disk_source", Json::s(r.disk_source)),
                    ("net_reason", opt_s(&r.net_reason)),
                    ("disk_reason", opt_s(&r.disk_reason)),
                    ("rx_bps", opt_f64_json(r.rx_bps)),
                    ("tx_bps", opt_f64_json(r.tx_bps)),
                    ("read_bps", opt_f64_json(r.read_bps)),
                    ("write_bps", opt_f64_json(r.write_bps)),
                    ("interface_count", Json::Num(r.interface_count as f64)),
                    ("disk_count", Json::Num(r.disk_count as f64)),
                    ("cpu_pressure_pct", opt_f32(r.cpu_pressure_pct)),
                    ("mem_pressure_pct", opt_f32(r.mem_pressure_pct)),
                    ("io_pressure_pct", opt_f32(r.io_pressure_pct)),
                ])))
            }
            "usage_history" => {
                let h = self
                    .api
                    .usage_history(
                        opt_str(args, "query")?,
                        opt_usize(args, "limit")?.unwrap_or(usize::MAX),
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("available", Json::Bool(h.available)),
                    (
                        "note",
                        h.note.as_ref().map(|n| Json::s(n)).unwrap_or(Json::Null),
                    ),
                    ("total_samples", Json::Num(h.total_samples as f64)),
                    ("gap_count", Json::Num(h.gap_count as f64)),
                    ("total_cpu_secs", Json::Num(h.total_cpu_secs)),
                    (
                        "apps",
                        Json::Arr(
                            h.apps
                                .iter()
                                .map(|a| {
                                    Json::obj(vec![
                                        ("name", Json::s(&a.name)),
                                        ("samples", Json::Num(a.samples as f64)),
                                        ("cpu_secs", Json::Num(a.cpu_secs)),
                                        (
                                            "cpu_share_pct",
                                            Json::Num(a.cpu_share_pct(h.total_cpu_secs)),
                                        ),
                                        ("peak_cpu_pct", Json::Num(a.peak_cpu_pct as f64)),
                                        ("peak_rss_kb", Json::Num(a.peak_rss_kb as f64)),
                                        ("last_rss_kb", Json::Num(a.last_rss_kb as f64)),
                                        ("peak_instances", Json::Num(a.peak_instances as f64)),
                                        ("io_read_bytes", Json::Num(a.io_read_bytes as f64)),
                                        ("io_write_bytes", Json::Num(a.io_write_bytes as f64)),
                                        ("io_partial", Json::Bool(a.io_partial)),
                                        ("first_seen_unix", Json::Num(a.first_seen_unix as f64)),
                                        ("last_seen_unix", Json::Num(a.last_seen_unix as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "history_series" => {
                let h = self
                    .api
                    .history_series(opt_usize(args, "limit")?.unwrap_or(usize::MAX))
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("available", Json::Bool(h.available)),
                    (
                        "note",
                        h.note.as_ref().map(|n| Json::s(n)).unwrap_or(Json::Null),
                    ),
                    ("total_samples", Json::Num(h.total_samples as f64)),
                    ("gap_count", Json::Num(h.gap_count as f64)),
                    (
                        "points",
                        Json::Arr(
                            h.points
                                .iter()
                                .map(|pt| {
                                    Json::obj(vec![
                                        ("at_unix", Json::Num(pt.at_unix as f64)),
                                        ("cpu_pct", Json::Num(pt.cpu_pct as f64)),
                                        ("mem_pct", Json::Num(pt.mem_pct as f64)),
                                        ("load1", Json::Num(pt.load1 as f64)),
                                        ("processes", Json::Num(pt.processes as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "read_cmdline" => {
                let cmdline = self
                    .api
                    .read_cmdline(arg_pid(args)?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "cmdline",
                    Json::s(cmdline),
                )])))
            }
            "refresh" => {
                let dt = opt_f64(args, "dt_secs")?.unwrap_or(1.0) as f32;
                let count = self.api.refresh(dt, confirmed, now).map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("process_count", Json::Num(count as f64))]),
                    None,
                    Some("snapshot refresh; nothing to undo".into()),
                ))
            }
            "kill_process" => {
                let signal = match opt_str(args, "signal")?.unwrap_or("term") {
                    "term" => KillSignal::Term,
                    "kill" => KillSignal::Kill,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("signal must be term|kill, got {other:?}"),
                        })
                    }
                };
                let pid = arg_pid(args)?;
                let msg = self
                    .api
                    .kill_process(pid, arg_str(args, "expected_name")?, signal, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("pid", Json::Num(pid as f64)),
                        ("message", Json::s(msg)),
                    ]),
                    None,
                    Some("a killed process cannot be restored".into()),
                ))
            }
            "suspend_process" => {
                let pid = arg_pid(args)?;
                let name = arg_str(args, "expected_name")?.to_string();
                let msg = self
                    .api
                    .suspend_process(pid, &name, confirmed, now)
                    .map_err(classify)?;
                undoable(
                    Json::obj(vec![
                        ("pid", Json::Num(pid as f64)),
                        ("message", Json::s(msg)),
                    ]),
                    format!(
                        "Resume pid {pid} ({name:?}) (SIGCONT on Unix, NtResumeProcess on Windows)"
                    ),
                    Json::obj(vec![
                        ("op", Json::s("resume_process")),
                        ("pid", Json::Num(pid as f64)),
                        ("expected_name", Json::s(name)),
                    ]),
                )
            }
            "set_priority" => {
                let pid = arg_pid(args)?;
                let name = arg_str(args, "expected_name")?.to_string();
                let nice = arg_i64(args, "nice")?;
                let nice = i32::try_from(nice).map_err(|_| BusError::InvalidInput {
                    reason: format!("nice value {nice} out of range -20..=19"),
                })?;
                let change = self
                    .api
                    .set_priority(pid, &name, nice, confirmed, now)
                    .map_err(classify)?;
                let result = Json::obj(vec![
                    ("pid", Json::Num(pid as f64)),
                    ("nice", Json::Num(change.nice as f64)),
                    (
                        "previous_nice",
                        change
                            .previous_nice
                            .map(|n| Json::Num(n as f64))
                            .unwrap_or(Json::Null),
                    ),
                    ("message", Json::s(&change.message)),
                ]);
                match change.previous_nice {
                    Some(previous) => undoable(
                        result,
                        format!("Restore pid {pid} ({name:?}) nice to {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("set_priority")),
                            ("pid", Json::Num(pid as f64)),
                            ("expected_name", Json::s(name)),
                            ("nice", Json::Num(previous as f64)),
                        ]),
                    ),
                    None => Ok(CallOutcome::mutated(
                        result,
                        None,
                        Some("previous nice value unreadable; no undo token".into()),
                    )),
                }
            }
            "resume_process" => {
                let pid = arg_pid(args)?;
                let name = arg_str(args, "expected_name")?.to_string();
                let msg = self
                    .api
                    .resume_process(pid, &name, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("pid", Json::Num(pid as f64)),
                        ("message", Json::s(msg)),
                    ]),
                    None,
                    None,
                ))
            }
            "step_priority" => {
                let pid = arg_pid(args)?;
                let name = arg_str(args, "expected_name")?.to_string();
                let raise = arg_bool(args, "raise")?;
                let step = self
                    .api
                    .step_priority(pid, &name, raise, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("pid", Json::Num(pid as f64)),
                        ("raise", Json::Bool(raise)),
                        (
                            "previous_nice",
                            step.previous_nice
                                .map(|n| Json::Num(n as f64))
                                .unwrap_or(Json::Null),
                        ),
                        (
                            "new_nice",
                            step.new_nice
                                .map(|n| Json::Num(n as f64))
                                .unwrap_or(Json::Null),
                        ),
                        ("message", Json::s(&step.message)),
                    ]),
                    None,
                    None,
                ))
            }
            "process_inspector" => {
                let s = self
                    .api
                    .process_inspector(arg_pid(args)?, now)
                    .map_err(classify)?;
                let opt_str_json =
                    |v: &Option<String>| v.as_ref().map(Json::s).unwrap_or(Json::Null);
                let opt_num_json =
                    |v: &Option<u64>| v.map(|n| Json::Num(n as f64)).unwrap_or(Json::Null);
                let strs = |v: &[&'static str]| Json::Arr(v.iter().map(|x| Json::s(*x)).collect());
                Ok(CallOutcome::read(Json::obj(vec![
                    ("pid", Json::Num(s.pid as f64)),
                    ("available", Json::Bool(s.available)),
                    ("summary", Json::s(&s.summary)),
                    ("notes", Json::Arr(s.notes.iter().map(Json::s).collect())),
                    // Path-bearing fields are empty unless the
                    // host enabled cmdline reads (facade-enforced).
                    ("exe", opt_str_json(&s.exe)),
                    ("cwd", opt_str_json(&s.cwd)),
                    ("wait_channel", opt_str_json(&s.wait_channel)),
                    ("cgroup", opt_str_json(&s.cgroup)),
                    (
                        "affinity",
                        s.affinity
                            .as_ref()
                            .map(|cpus| {
                                Json::Arr(cpus.iter().map(|c| Json::Num(*c as f64)).collect())
                            })
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "voluntary_ctx_switches",
                        opt_num_json(&s.voluntary_ctx_switches),
                    ),
                    (
                        "nonvoluntary_ctx_switches",
                        opt_num_json(&s.nonvoluntary_ctx_switches),
                    ),
                    ("peak_rss_kb", opt_num_json(&s.peak_rss_kb)),
                    ("pss_kb", opt_num_json(&s.pss_kb)),
                    ("uss_kb", opt_num_json(&s.uss_kb)),
                    ("shared_kb", opt_num_json(&s.shared_kb)),
                    ("swap_kb", opt_num_json(&s.swap_kb)),
                    ("blocked_signals", strs(&s.blocked_signals)),
                    ("ignored_signals", strs(&s.ignored_signals)),
                    ("caught_signals", strs(&s.caught_signals)),
                    ("pending_signals", strs(&s.pending_signals)),
                    (
                        "threads",
                        Json::Arr(
                            s.threads
                                .iter()
                                .map(|(tid, name, state, cpu)| {
                                    Json::obj(vec![
                                        ("tid", Json::Num(*tid as f64)),
                                        ("name", Json::s(name)),
                                        ("state", Json::s(state.to_string())),
                                        ("cpu_time_secs", Json::Num(*cpu)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("thread_total", Json::Num(s.thread_total as f64)),
                    ("threads_truncated", Json::Bool(s.threads_truncated)),
                    (
                        "fd_kinds",
                        Json::Arr(
                            s.fd_kinds
                                .iter()
                                .map(|(kind, count)| {
                                    Json::obj(vec![
                                        ("kind", Json::s(*kind)),
                                        ("count", Json::Num(*count as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "fds",
                        Json::Arr(
                            s.fds
                                .iter()
                                .map(|(fd, kind, target)| {
                                    Json::obj(vec![
                                        ("fd", Json::Num(*fd as f64)),
                                        ("kind", Json::s(*kind)),
                                        ("target", Json::s(target)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("fd_total", Json::Num(s.fd_total as f64)),
                    ("fds_truncated", Json::Bool(s.fds_truncated)),
                    (
                        "limits",
                        Json::Arr(
                            s.limits
                                .iter()
                                .map(|(name, soft, hard, units)| {
                                    Json::obj(vec![
                                        ("name", Json::s(name)),
                                        ("soft", Json::s(soft)),
                                        ("hard", Json::s(hard)),
                                        ("units", Json::s(units)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "set_efficiency_mode" => {
                let pid = arg_pid(args)?;
                let name = arg_str(args, "expected_name")?.to_string();
                let enable = arg_bool(args, "enable")?;
                let change = self
                    .api
                    .set_efficiency_mode(pid, &name, enable, confirmed, now)
                    .map_err(classify)?;
                let result = Json::obj(vec![
                    ("pid", Json::Num(pid as f64)),
                    ("enabled", Json::Bool(change.enabled)),
                    (
                        "previous_nice",
                        change
                            .previous_nice
                            .map(|n| Json::Num(n as f64))
                            .unwrap_or(Json::Null),
                    ),
                    ("message", Json::s(&change.message)),
                ]);
                match change.previous_nice {
                    Some(previous) => undoable(
                        result,
                        format!("Restore pid {pid} ({name:?}) nice to {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("set_priority")),
                            ("pid", Json::Num(pid as f64)),
                            ("expected_name", Json::s(name)),
                            ("nice", Json::Num(previous as f64)),
                        ]),
                    ),
                    None => undoable(
                        result,
                        format!(
                            "Turn efficiency mode {} for pid {pid} ({name:?})",
                            if enable { "off" } else { "on" }
                        ),
                        Json::obj(vec![
                            ("op", Json::s("set_efficiency_mode")),
                            ("pid", Json::Num(pid as f64)),
                            ("expected_name", Json::s(name)),
                            ("enable", Json::Bool(!enable)),
                        ]),
                    ),
                }
            }
            "set_affinity" => {
                let pid = arg_pid(args)?;
                let name = arg_str(args, "expected_name")?.to_string();
                let cpus: Vec<u32> = match args.get("cpus") {
                    Some(Json::Arr(items)) => items
                        .iter()
                        .map(|i| {
                            i.as_u64()
                                .map(|n| n as u32)
                                .ok_or_else(|| BusError::InvalidInput {
                                    reason: "cpus must be an array of integers".into(),
                                })
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    _ => {
                        return Err(BusError::InvalidInput {
                            reason: "missing array argument \"cpus\"".into(),
                        })
                    }
                };
                let change = self
                    .api
                    .set_affinity(pid, &name, &cpus, confirmed, now)
                    .map_err(classify)?;
                let result = Json::obj(vec![
                    ("pid", Json::Num(pid as f64)),
                    (
                        "cpus",
                        Json::Arr(change.cpus.iter().map(|c| Json::Num(*c as f64)).collect()),
                    ),
                    (
                        "previous_cpus",
                        change
                            .previous_cpus
                            .as_ref()
                            .map(|cpus| {
                                Json::Arr(cpus.iter().map(|c| Json::Num(*c as f64)).collect())
                            })
                            .unwrap_or(Json::Null),
                    ),
                    ("message", Json::s(&change.message)),
                ]);
                match change.previous_cpus {
                    Some(previous) => undoable(
                        result,
                        format!("Restore pid {pid} ({name:?}) affinity to CPUs {previous:?}"),
                        Json::obj(vec![
                            ("op", Json::s("set_affinity")),
                            ("pid", Json::Num(pid as f64)),
                            ("expected_name", Json::s(name)),
                            (
                                "cpus",
                                Json::Arr(previous.iter().map(|c| Json::Num(*c as f64)).collect()),
                            ),
                        ]),
                    ),
                    None => Ok(CallOutcome::mutated(
                        result,
                        None,
                        Some("previous affinity unreadable; no undo token".into()),
                    )),
                }
            }
            other => Err(BusError::UnknownAction {
                id: format!("task_manager.{other}"),
            }),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("resume_process") => {
                let pid = arg_u64(&token.payload, "pid")? as u32;
                let name = arg_str(&token.payload, "expected_name")?;
                let msg = self
                    .api
                    .resume_process(pid, name, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![
                    ("pid", Json::Num(pid as f64)),
                    ("message", Json::s(msg)),
                ]))
            }
            Some("set_priority") => {
                let pid = arg_u64(&token.payload, "pid")? as u32;
                let name = arg_str(&token.payload, "expected_name")?;
                let nice = arg_i64(&token.payload, "nice")? as i32;
                let change = self
                    .api
                    .set_priority(pid, name, nice, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![
                    ("pid", Json::Num(pid as f64)),
                    ("nice", Json::Num(change.nice as f64)),
                    ("message", Json::s(&change.message)),
                ]))
            }
            Some("set_efficiency_mode") => {
                let pid = arg_u64(&token.payload, "pid")? as u32;
                let name = arg_str(&token.payload, "expected_name")?;
                let enable = opt_bool_opt(&token.payload, "enable")?.unwrap_or(false);
                let change = self
                    .api
                    .set_efficiency_mode(pid, name, enable, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![
                    ("pid", Json::Num(pid as f64)),
                    ("enabled", Json::Bool(change.enabled)),
                    ("message", Json::s(&change.message)),
                ]))
            }
            Some("set_affinity") => {
                let pid = arg_u64(&token.payload, "pid")? as u32;
                let name = arg_str(&token.payload, "expected_name")?;
                let cpus: Vec<u32> = match opt_arr(&token.payload, "cpus")? {
                    Some(items) => items
                        .iter()
                        .map(|i| {
                            i.as_u64()
                                .map(|n| n as u32)
                                .ok_or_else(|| BusError::InvalidInput {
                                    reason: "cpus must be an array of integers".into(),
                                })
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    None => Vec::new(),
                };
                let change = self
                    .api
                    .set_affinity(pid, name, &cpus, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![
                    ("pid", Json::Num(pid as f64)),
                    (
                        "cpus",
                        Json::Arr(change.cpus.iter().map(|c| Json::Num(*c as f64)).collect()),
                    ),
                    ("message", Json::s(&change.message)),
                ]))
            }
            _ => Err(no_undo("task_manager")),
        }
    }
}

// ------------------------------------------------------------ text editor

pub struct TextEditorApp {
    api: crabby_text_editor::AgentApi,
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
    /// Previous file contents captured before save/save-as,
    /// keyed for undo tokens. Bounded; large files get no token.
    undo_files: Vec<(u64, PathBuf, Option<Vec<u8>>)>,
    next_undo_key: u64,
}

impl TextEditorApp {
    pub fn new(caps: &SuiteCapabilities) -> TextEditorApp {
        TextEditorApp {
            api: crabby_text_editor::AgentApi::new(
                crabby_text_editor::Editor::new(),
                crabby_text_editor::AgentPermissions {
                    can_read: true,
                    can_read_body: caps.editor_read_body,
                    can_control: true,
                    can_save: caps.editor_save,
                    require_confirmation: true,
                },
            ),
            read_roots: caps.read_roots.clone(),
            write_roots: caps.write_roots.clone(),
            undo_files: Vec::new(),
            next_undo_key: 1,
        }
    }

    fn stash_file(&mut self, path: PathBuf, previous: Option<Vec<u8>>) -> u64 {
        let key = self.next_undo_key;
        self.next_undo_key += 1;
        self.undo_files.push((key, path, previous));
        if self.undo_files.len() > 16 {
            self.undo_files.remove(0);
        }
        key
    }

    fn tab_state(&self, tab: usize) -> Option<(usize, bool, Option<String>)> {
        self.api.list_tabs().ok().and_then(|tabs| {
            tabs.iter()
                .find(|t| t.index == tab)
                .map(|t| (t.char_count, t.dirty, t.path.clone()))
        })
    }
}

impl SemanticApp for TextEditorApp {
    fn app_id(&self) -> &'static str {
        "text_editor"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let actions = self
            .api
            .actions()
            .iter()
            .map(|a| (a.name, a.description, a.requires_confirmation))
            .collect();
        descriptors("text_editor", actions, &|name| match name {
            "health" => Some(read(schema(&[]))),
            "list_tabs" => Some(read(schema(&[]))),
            "read_document" => Some(sensitive_read(schema(&[("tab", "integer", true)]))),
            "read_lines" => Some(sensitive_read(schema(&[
                ("tab", "integer", true),
                ("start", "integer", true),
                ("count", "integer", true),
            ]))),
            "search" => Some(sensitive_read(schema(&[
                ("tab", "integer", false),
                ("query", "string", true),
                ("case_sensitive", "boolean", false),
                ("whole_word", "boolean", false),
            ]))),
            "new_tab" => Some(control(schema(&[]))),
            "activate_tab" | "undo" | "redo" => Some(control(schema(&[("tab", "integer", true)]))),
            "insert_text" => Some(control(schema(&[
                ("tab", "integer", true),
                ("offset", "integer", false),
                ("text", "string", true),
            ]))),
            "replace_all" => Some(control(schema(&[
                ("tab", "integer", true),
                ("query", "string", true),
                ("replacement", "string", true),
                ("case_sensitive", "boolean", false),
                ("whole_word", "boolean", false),
            ]))),
            "close_tab" => Some(destructive(schema(&[
                ("tab", "integer", true),
                ("discard_dirty", "boolean", false),
            ]))),
            "open_path" => Some(destructive(schema(&[("path", "string", true)]))),
            "save" => Some(destructive(schema(&[("tab", "integer", true)]))),
            "save_as" => Some(destructive(schema(&[
                ("tab", "integer", true),
                ("path", "string", true),
            ]))),
            "format_document" => Some(control(schema(&[("tab", "integer", true)]))),
            "replace_all_regex" => Some(control(schema(&[
                ("tab", "integer", true),
                ("pattern", "string", true),
                ("replacement", "string", true),
                ("case_sensitive", "boolean", false),
            ]))),
            "sort_lines" => Some(control(schema(&[
                ("tab", "integer", true),
                ("descending", "boolean", false),
            ]))),
            "trim_trailing_whitespace" => Some(control(schema(&[("tab", "integer", true)]))),
            "document_stats" => Some(sensitive_read(schema(&[("tab", "integer", true)]))),
            // Leap-4: diff/spell are body reads (sensitive);
            // fuzzy ranks titles only (sensitive like list_tabs
            // titles); sort-by-mode mutates in memory.
            "diff_tabs" => Some(sensitive_read(schema(&[
                ("old_tab", "integer", true),
                ("new_tab", "integer", true),
            ]))),
            "spell_check_tab" => Some(sensitive_read(schema(&[
                ("tab", "integer", true),
                ("extra_words", "array", false),
            ]))),
            "fuzzy_rank_tabs" => Some(sensitive_read(schema(&[("query", "string", true)]))),
            "sort_lines_mode" => Some(control(schema(&[
                ("tab", "integer", true),
                ("mode", "string", true),
                ("descending", "boolean", false),
                ("unique", "boolean", false),
            ]))),
            // Leap-5/6 body reads: sensitive, facade body
            // grant gates every call.
            "unicode_audit_tab" | "conflict_report_tab" | "large_file_report_tab" => {
                Some(sensitive_read(schema(&[("tab", "integer", true)])))
            }
            "patch_check_tab" => Some(sensitive_read(schema(&[
                ("tab", "integer", true),
                ("patch_text", "string", true),
                ("file_index", "integer", false),
            ]))),
            "column_extract_tab" => Some(sensitive_read(schema(&[
                ("tab", "integer", true),
                ("start_line", "integer", true),
                ("start_col", "integer", true),
                ("end_line", "integer", true),
                ("end_col", "integer", true),
            ]))),
            "breadcrumbs_tab" => Some(sensitive_read(schema(&[
                ("tab", "integer", true),
                ("line", "integer", true),
            ]))),
            "guides_tab" => Some(sensitive_read(schema(&[
                ("tab", "integer", true),
                ("start_line", "integer", true),
                ("count", "integer", true),
                ("mode", "string", false),
            ]))),
            "rename_file" => Some(destructive(schema(&[
                ("tab", "integer", true),
                ("new_name", "string", true),
            ]))),
            _ => None,
        })
    }
    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        Ok(match action {
            "insert_text" => format!(
                "Insert {} byte(s) into tab {} (in memory, undoable)",
                arg_str(args, "text")?.len(),
                arg_usize(args, "tab")?
            ),
            "replace_all" => format!(
                "Replace all matches in tab {} (in memory, undoable); host must review query/replacement",
                arg_usize(args, "tab")?
            ),
            "open_path" => format!(
                "Open {} into a new editor tab",
                basename(arg_str(args, "path")?)
            ),
            "save" => format!("Save tab {} to its own path", arg_usize(args, "tab")?),
            "save_as" => format!(
                "Save tab {} as {} (never overwrites another file)",
                arg_usize(args, "tab")?,
                basename(arg_str(args, "path")?)
            ),
            "format_document" => format!(
                "Format whitespace in editor tab {} (in memory, undoable)",
                arg_usize(args, "tab")?
            ),
            "replace_all_regex" => format!(
                "Regex replace-all in tab {} (in memory, undoable); host must review pattern/replacement",
                arg_usize(args, "tab")?
            ),
            "sort_lines" => format!(
                "Sort all lines in editor tab {} {} (in memory, undoable)",
                arg_usize(args, "tab")?,
                if opt_bool(args, "descending", false)? {
                    "descending"
                } else {
                    "ascending"
                }
            ),
            "trim_trailing_whitespace" => format!(
                "Trim trailing whitespace in editor tab {} (in memory, undoable)",
                arg_usize(args, "tab")?
            ),
            "rename_file" => format!(
                "Rename editor tab {}'s file to {:?} (same directory, never overwrites)",
                arg_usize(args, "tab")?,
                arg_str(args, "new_name")?
            ),
            "close_tab" => format!(
                "Close editor tab {} (discard_dirty={})",
                arg_usize(args, "tab")?,
                opt_bool(args, "discard_dirty", false)?
            ),
            "health" => "Read editor health (counts/flags only)".into(),
            other => format!("text_editor.{other}"),
        })
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        match action {
            "health" => {
                let h = self.api.health().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("tabs_total", Json::Num(h.tabs_total as f64)),
                    ("tabs_dirty", Json::Num(h.tabs_dirty as f64)),
                    ("tabs_file_backed", Json::Num(h.tabs_file_backed as f64)),
                    ("tabs_untitled", Json::Num(h.tabs_untitled as f64)),
                    ("can_read", Json::Bool(h.can_read)),
                    ("can_read_body", Json::Bool(h.can_read_body)),
                    ("can_control", Json::Bool(h.can_control)),
                    ("can_save", Json::Bool(h.can_save)),
                    ("require_confirmation", Json::Bool(h.require_confirmation)),
                    ("read_roots", Json::Num(self.read_roots.len() as f64)),
                    ("write_roots", Json::Num(self.write_roots.len() as f64)),
                    ("audit_entries", Json::Num(h.audit_entries as f64)),
                    ("audit_dropped", Json::Num(h.audit_dropped as f64)),
                    (
                        "max_tabs",
                        Json::Num(crabby_text_editor::agent::MAX_TABS as f64),
                    ),
                    (
                        "max_document_bytes",
                        Json::Num(crabby_text_editor::agent::MAX_DOCUMENT_BYTES as f64),
                    ),
                    (
                        "max_open_bytes",
                        Json::Num(crabby_text_editor::agent::MAX_OPEN_BYTES as f64),
                    ),
                ])))
            }
            "list_tabs" => {
                let tabs: Vec<Json> = self
                    .api
                    .list_tabs()
                    .map_err(classify)?
                    .iter()
                    .map(|t| {
                        Json::obj(vec![
                            ("index", Json::Num(t.index as f64)),
                            ("active", Json::Bool(t.active)),
                            ("title", Json::s(&t.title)),
                            ("path", t.path.as_ref().map(Json::s).unwrap_or(Json::Null)),
                            ("language", Json::s(t.language)),
                            ("dirty", Json::Bool(t.dirty)),
                            ("line_count", Json::Num(t.line_count as f64)),
                            ("word_count", Json::Num(t.word_count as f64)),
                            ("char_count", Json::Num(t.char_count as f64)),
                            ("caret_line", Json::Num(t.caret_line as f64)),
                            ("caret_col", Json::Num(t.caret_col as f64)),
                            ("has_selection", Json::Bool(t.has_selection)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "tabs",
                    Json::Arr(tabs),
                )])))
            }
            "read_document" => {
                let text = self
                    .api
                    .read_document(arg_usize(args, "tab")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![("text", Json::s(text))])))
            }
            "read_lines" => {
                let lines = self
                    .api
                    .read_lines(
                        arg_usize(args, "tab")?,
                        arg_usize(args, "start")?,
                        arg_usize(args, "count")?,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "lines",
                    Json::Arr(lines.iter().map(Json::s).collect()),
                )])))
            }
            "search" => {
                let matches = self
                    .api
                    .search(
                        opt_usize(args, "tab")?,
                        arg_str(args, "query")?,
                        opt_bool(args, "case_sensitive", false)?,
                        opt_bool(args, "whole_word", false)?,
                        now,
                    )
                    .map_err(classify)?;
                let matches: Vec<Json> = matches
                    .iter()
                    .map(|m| {
                        Json::obj(vec![
                            ("tab", Json::Num(m.tab as f64)),
                            ("line", Json::Num(m.line as f64)),
                            ("col", Json::Num(m.col as f64)),
                            ("line_text", Json::s(&m.line_text)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "matches",
                    Json::Arr(matches),
                )])))
            }
            "new_tab" => {
                let index = self.api.new_tab(confirmed, now).map_err(classify)?;
                undoable(
                    Json::obj(vec![("index", Json::Num(index as f64))]),
                    format!("Close editor tab {index}"),
                    Json::obj(vec![
                        ("op", Json::s("close_tab")),
                        ("tab", Json::Num(index as f64)),
                    ]),
                )
            }
            "activate_tab" => {
                let tab = arg_usize(args, "tab")?;
                let previous = self
                    .api
                    .list_tabs()
                    .ok()
                    .and_then(|tabs| tabs.iter().find(|t| t.active).map(|t| t.index));
                self.api
                    .activate_tab(tab, confirmed, now)
                    .map_err(classify)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("tab", Json::Num(tab as f64))]),
                        format!("Activate editor tab {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("activate_tab")),
                            ("tab", Json::Num(previous as f64)),
                        ]),
                    ),
                    None => Ok(CallOutcome::mutated(
                        Json::obj(vec![("tab", Json::Num(tab as f64))]),
                        None,
                        Some("no previously active tab to restore".into()),
                    )),
                }
            }
            "insert_text" => {
                let tab = arg_usize(args, "tab")?;
                self.api
                    .insert_text(
                        tab,
                        opt_usize(args, "offset")?,
                        arg_str(args, "text")?,
                        confirmed,
                        now,
                    )
                    .map_err(classify)?;
                let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                undoable(
                    Json::obj(vec![("tab", Json::Num(tab as f64))]),
                    format!("Undo insert in editor tab {tab}"),
                    Json::obj(vec![
                        ("op", Json::s("editor_undo")),
                        ("tab", Json::Num(tab as f64)),
                        (
                            "expected_chars",
                            expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "replace_all" => {
                let tab = arg_usize(args, "tab")?;
                let (count, changed) = self
                    .api
                    .replace_all(
                        tab,
                        arg_str(args, "query")?,
                        arg_str(args, "replacement")?,
                        opt_bool(args, "case_sensitive", false)?,
                        opt_bool(args, "whole_word", false)?,
                        confirmed,
                        now,
                    )
                    .map_err(classify)?;
                if !changed {
                    // No match, or identical replacement: no
                    // undo step was made, so no undo token —
                    // issuing one would undo a prior edit.
                    return Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("replaced", Json::Num(count as f64)),
                        ]),
                        None,
                        Some("no text change; nothing to undo".into()),
                    ));
                }
                let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                undoable(
                    Json::obj(vec![
                        ("tab", Json::Num(tab as f64)),
                        ("replaced", Json::Num(count as f64)),
                    ]),
                    format!("Undo replace-all in editor tab {tab}"),
                    Json::obj(vec![
                        ("op", Json::s("editor_undo")),
                        ("tab", Json::Num(tab as f64)),
                        (
                            "expected_chars",
                            expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "undo" | "redo" => {
                let tab = arg_usize(args, "tab")?;
                let done = if action == "undo" {
                    self.api.undo(tab, confirmed, now)
                } else {
                    self.api.redo(tab, confirmed, now)
                }
                .map_err(classify)?;
                if done {
                    let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                    undoable(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("done", Json::Bool(true)),
                        ]),
                        format!(
                            "{} editor tab {tab}",
                            if action == "undo" { "Redo" } else { "Undo" }
                        ),
                        Json::obj(vec![
                            (
                                "op",
                                Json::s(if action == "undo" {
                                    "editor_redo"
                                } else {
                                    "editor_undo"
                                }),
                            ),
                            ("tab", Json::Num(tab as f64)),
                            (
                                "expected_chars",
                                expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                            ),
                        ]),
                    )
                } else {
                    Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("done", Json::Bool(false)),
                        ]),
                        None,
                        Some("nothing to undo/redo".into()),
                    ))
                }
            }
            "close_tab" => {
                let tab = arg_usize(args, "tab")?;
                let before = self.tab_state(tab);
                self.api
                    .close_tab(tab, opt_bool(args, "discard_dirty", false)?, confirmed, now)
                    .map_err(classify)?;
                match before {
                    Some((_, false, Some(path))) => undoable(
                        Json::obj(vec![("closed", Json::Num(tab as f64))]),
                        format!("Reopen {}", basename(&path)),
                        Json::obj(vec![("op", Json::s("open_path")), ("path", Json::s(path))]),
                    ),
                    Some((_, true, _)) => Ok(CallOutcome::mutated(
                        Json::obj(vec![("closed", Json::Num(tab as f64))]),
                        None,
                        Some("discarded dirty changes cannot be recovered".into()),
                    )),
                    _ => Ok(CallOutcome::mutated(
                        Json::obj(vec![("closed", Json::Num(tab as f64))]),
                        None,
                        Some("untitled tab; nothing to reopen".into()),
                    )),
                }
            }
            "open_path" => {
                let path = confine_existing(
                    Path::new(arg_str(args, "path")?),
                    &self.read_roots,
                    "editor open",
                )?;
                let index = self
                    .api
                    .open_path(&path, confirmed, now)
                    .map_err(classify)?;
                undoable(
                    Json::obj(vec![("index", Json::Num(index as f64))]),
                    format!("Close editor tab {index}"),
                    Json::obj(vec![
                        ("op", Json::s("close_tab")),
                        ("tab", Json::Num(index as f64)),
                    ]),
                )
            }
            "save" => {
                let tab = arg_usize(args, "tab")?;
                let previous_path = self
                    .tab_state(tab)
                    .and_then(|(_, _, path)| path)
                    .map(PathBuf::from);
                // In-place save writes the tab's own path, so
                // it is confined to the host write roots like
                // save_as/rename: a tab opened from a read-only
                // root cannot be overwritten through the bus.
                // If the file was deleted since opening, save
                // recreates it: fall back to confining the
                // parent directory (still root-checked) rather
                // than failing NotFound on the missing file.
                // Only NotFound falls back — an existing file
                // outside the roots (incl. a symlink pointing
                // out) stays PermissionDenied, and a dangling
                // symlink is refused by the facade's atomic
                // write, so the fallback cannot escape a root.
                if let Some(path) = &previous_path {
                    match confine_existing(path, &self.write_roots, "editor save") {
                        Ok(_) => {}
                        Err(BusError::NotFound { .. }) => {
                            confine_parent(path, &self.write_roots, "editor save")?;
                        }
                        Err(e) => return Err(e),
                    }
                }
                let previous = previous_path.as_deref().and_then(snapshot_capped);
                let path = self.api.save(tab, confirmed, now).map_err(classify)?;
                match previous {
                    Some(bytes) => {
                        let key = self.stash_file(path.clone(), Some(bytes));
                        undoable(
                            Json::obj(vec![("path", Json::s(path.to_string_lossy()))]),
                            format!(
                                "Restore previous contents of {}",
                                basename(&path.to_string_lossy())
                            ),
                            Json::obj(vec![
                                ("op", Json::s("restore_file")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    None => Ok(CallOutcome::mutated(
                        Json::obj(vec![("path", Json::s(path.to_string_lossy()))]),
                        None,
                        Some("previous contents not captured (new or over 4 MiB); no undo".into()),
                    )),
                }
            }
            "save_as" => {
                let tab = arg_usize(args, "tab")?;
                let path = confine_parent(
                    Path::new(arg_str(args, "path")?),
                    &self.write_roots,
                    "editor save-as",
                )?;
                let existed = path.exists();
                let previous = if existed {
                    snapshot_capped(&path).map(Some)
                } else {
                    Some(None)
                };
                let saved = self
                    .api
                    .save_as(tab, &path, confirmed, now)
                    .map_err(classify)?;
                match previous {
                    Some(previous) => {
                        let key = self.stash_file(saved.clone(), previous);
                        undoable(
                            Json::obj(vec![("path", Json::s(saved.to_string_lossy()))]),
                            format!(
                                "Restore {} to its state before save-as (tab path stays)",
                                basename(&saved.to_string_lossy())
                            ),
                            Json::obj(vec![
                                ("op", Json::s("restore_file")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    None => Ok(CallOutcome::mutated(
                        Json::obj(vec![("path", Json::s(saved.to_string_lossy()))]),
                        None,
                        Some("previous contents over 4 MiB; no undo".into()),
                    )),
                }
            }
            "format_document" => {
                let tab = arg_usize(args, "tab")?;
                let changed = self
                    .api
                    .format_document(tab, confirmed, now)
                    .map_err(classify)?;
                if !changed {
                    return Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("changed", Json::Bool(false)),
                        ]),
                        None,
                        Some("already formatted; nothing to undo".into()),
                    ));
                }
                let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                undoable(
                    Json::obj(vec![
                        ("tab", Json::Num(tab as f64)),
                        ("changed", Json::Bool(true)),
                    ]),
                    format!("Undo formatting in editor tab {tab}"),
                    Json::obj(vec![
                        ("op", Json::s("editor_undo")),
                        ("tab", Json::Num(tab as f64)),
                        (
                            "expected_chars",
                            expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "replace_all_regex" => {
                let tab = arg_usize(args, "tab")?;
                let (count, changed) = self
                    .api
                    .replace_all_regex(
                        tab,
                        arg_str(args, "pattern")?,
                        arg_str(args, "replacement")?,
                        opt_bool(args, "case_sensitive", false)?,
                        confirmed,
                        now,
                    )
                    .map_err(classify)?;
                if !changed {
                    return Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("replaced", Json::Num(count as f64)),
                        ]),
                        None,
                        Some("no text change; nothing to undo".into()),
                    ));
                }
                let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                undoable(
                    Json::obj(vec![
                        ("tab", Json::Num(tab as f64)),
                        ("replaced", Json::Num(count as f64)),
                    ]),
                    format!("Undo regex replace-all in editor tab {tab}"),
                    Json::obj(vec![
                        ("op", Json::s("editor_undo")),
                        ("tab", Json::Num(tab as f64)),
                        (
                            "expected_chars",
                            expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "sort_lines" => {
                let tab = arg_usize(args, "tab")?;
                let changed = self
                    .api
                    .sort_lines(tab, opt_bool(args, "descending", false)?, confirmed, now)
                    .map_err(classify)?;
                if !changed {
                    return Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("changed", Json::Bool(false)),
                        ]),
                        None,
                        Some("already sorted; nothing to undo".into()),
                    ));
                }
                let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                undoable(
                    Json::obj(vec![
                        ("tab", Json::Num(tab as f64)),
                        ("changed", Json::Bool(true)),
                    ]),
                    format!("Undo line sort in editor tab {tab}"),
                    Json::obj(vec![
                        ("op", Json::s("editor_undo")),
                        ("tab", Json::Num(tab as f64)),
                        (
                            "expected_chars",
                            expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "trim_trailing_whitespace" => {
                let tab = arg_usize(args, "tab")?;
                let changed = self
                    .api
                    .trim_trailing_whitespace(tab, confirmed, now)
                    .map_err(classify)?;
                if changed == 0 {
                    return Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("lines_changed", Json::Num(0.0)),
                        ]),
                        None,
                        Some("no trailing whitespace; nothing to undo".into()),
                    ));
                }
                let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                undoable(
                    Json::obj(vec![
                        ("tab", Json::Num(tab as f64)),
                        ("lines_changed", Json::Num(changed as f64)),
                    ]),
                    format!("Undo trailing-whitespace trim in editor tab {tab}"),
                    Json::obj(vec![
                        ("op", Json::s("editor_undo")),
                        ("tab", Json::Num(tab as f64)),
                        (
                            "expected_chars",
                            expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "document_stats" => {
                let (lines, words, indent) = self
                    .api
                    .document_stats(arg_usize(args, "tab")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("lines", Json::Num(lines as f64)),
                    ("words", Json::Num(words as f64)),
                    ("indent", Json::s(indent)),
                ])))
            }
            "diff_tabs" => {
                let (stats, unified, truncated) = self
                    .api
                    .diff_tabs(
                        arg_usize(args, "old_tab")?,
                        arg_usize(args, "new_tab")?,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("equal", Json::Num(stats.equal as f64)),
                    ("deleted", Json::Num(stats.deleted as f64)),
                    ("inserted", Json::Num(stats.inserted as f64)),
                    ("identical", Json::Bool(stats.is_identical())),
                    ("unified", Json::s(unified)),
                    ("truncated", Json::Bool(truncated)),
                ])))
            }
            "spell_check_tab" => {
                let extra_words: Vec<String> = match args.get("extra_words") {
                    None => Vec::new(),
                    Some(Json::Arr(items)) => items
                        .iter()
                        .map(|i| {
                            i.as_str()
                                .map(str::to_string)
                                .ok_or_else(|| BusError::InvalidInput {
                                    reason: "extra_words must be an array of strings".into(),
                                })
                        })
                        .collect::<Result<_, _>>()?,
                    Some(_) => {
                        return Err(BusError::InvalidInput {
                            reason: "extra_words must be an array of strings".into(),
                        })
                    }
                };
                let report = self
                    .api
                    .spell_check_tab(arg_usize(args, "tab")?, &extra_words, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("words_checked", Json::Num(report.words_checked as f64)),
                    ("truncated", Json::Bool(report.truncated)),
                    (
                        "misspellings",
                        Json::Arr(
                            report
                                .misspellings
                                .iter()
                                .map(|m| {
                                    Json::obj(vec![
                                        ("word", Json::s(&m.word)),
                                        ("offset", Json::Num(m.offset as f64)),
                                        ("line", Json::Num(m.line as f64)),
                                        ("col", Json::Num(m.col as f64)),
                                        (
                                            "suggestions",
                                            Json::Arr(m.suggestions.iter().map(Json::s).collect()),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "fuzzy_rank_tabs" => {
                let ranked = self
                    .api
                    .fuzzy_rank_tabs(arg_str(args, "query")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "tabs",
                    Json::Arr(
                        ranked
                            .iter()
                            .map(|(index, title, score)| {
                                Json::obj(vec![
                                    ("index", Json::Num(*index as f64)),
                                    ("title", Json::s(title)),
                                    ("score", Json::Num(*score as f64)),
                                ])
                            })
                            .collect(),
                    ),
                )])))
            }
            "sort_lines_mode" => {
                let tab = arg_usize(args, "tab")?;
                let changed = self
                    .api
                    .sort_lines_mode(
                        tab,
                        arg_str(args, "mode")?,
                        opt_bool(args, "descending", false)?,
                        opt_bool(args, "unique", false)?,
                        confirmed,
                        now,
                    )
                    .map_err(classify)?;
                if !changed {
                    return Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("tab", Json::Num(tab as f64)),
                            ("changed", Json::Bool(false)),
                        ]),
                        None,
                        Some("already sorted; nothing to undo".into()),
                    ));
                }
                let expected = self.tab_state(tab).map(|(chars, _, _)| chars);
                undoable(
                    Json::obj(vec![
                        ("tab", Json::Num(tab as f64)),
                        ("changed", Json::Bool(true)),
                    ]),
                    format!("Undo line sort in editor tab {tab}"),
                    Json::obj(vec![
                        ("op", Json::s("editor_undo")),
                        ("tab", Json::Num(tab as f64)),
                        (
                            "expected_chars",
                            expected.map(|c| Json::Num(c as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "unicode_audit_tab" => {
                let r = self
                    .api
                    .unicode_audit_tab(arg_usize(args, "tab")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("total_findings", Json::Num(r.total_findings as f64)),
                    ("truncated", Json::Bool(r.truncated)),
                    ("high", Json::Num(r.high as f64)),
                    ("medium", Json::Num(r.medium as f64)),
                    ("low", Json::Num(r.low as f64)),
                    ("info", Json::Num(r.info as f64)),
                    (
                        "findings",
                        Json::Arr(
                            r.findings
                                .iter()
                                .map(|f| {
                                    Json::obj(vec![
                                        ("offset", Json::Num(f.offset as f64)),
                                        ("line", Json::Num(f.line as f64)),
                                        ("col", Json::Num(f.col as f64)),
                                        ("codepoint", Json::Num(f.ch as u32 as f64)),
                                        ("kind", Json::s(f.kind.name())),
                                        ("severity", Json::s(f.severity.name())),
                                        ("message", Json::s(f.message)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "conflict_report_tab" => {
                let r = self
                    .api
                    .conflict_report_tab(arg_usize(args, "tab")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("total_conflicts", Json::Num(r.total_conflicts as f64)),
                    ("truncated", Json::Bool(r.truncated)),
                    (
                        "conflicts",
                        Json::Arr(
                            r.conflicts
                                .iter()
                                .map(|c| {
                                    Json::obj(vec![
                                        ("start_line", Json::Num(c.start_line as f64)),
                                        ("end_line", Json::Num(c.end_line as f64)),
                                        (
                                            "style",
                                            Json::s(match c.style {
                                                crabby_text_editor::ConflictStyle::Merge => "merge",
                                                crabby_text_editor::ConflictStyle::Diff3 => "diff3",
                                            }),
                                        ),
                                        ("ours_label", Json::s(&c.ours_label)),
                                        (
                                            "base_label",
                                            c.base_label
                                                .as_ref()
                                                .map(Json::s)
                                                .unwrap_or(Json::Null),
                                        ),
                                        ("theirs_label", Json::s(&c.theirs_label)),
                                        ("ours_lines", Json::Num(c.ours.len() as f64)),
                                        (
                                            "base_lines",
                                            c.base
                                                .as_ref()
                                                .map(|b| Json::Num(b.len() as f64))
                                                .unwrap_or(Json::Null),
                                        ),
                                        ("theirs_lines", Json::Num(c.theirs.len() as f64)),
                                        ("sides_identical", Json::Bool(c.sides_identical())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "malformed",
                        Json::Arr(
                            r.malformed
                                .iter()
                                .map(|m| {
                                    Json::obj(vec![
                                        ("line", Json::Num(m.line as f64)),
                                        ("reason", Json::s(m.reason)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "patch_check_tab" => {
                let patch_text = arg_str(args, "patch_text")?;
                if patch_text.len() > 1_048_576 {
                    return Err(BusError::InvalidInput {
                        reason: "patch_text exceeds 1 MiB".into(),
                    });
                }
                let (hunks, offsets, additions, deletions) = self
                    .api
                    .patch_check_tab(
                        arg_usize(args, "tab")?,
                        patch_text,
                        opt_u64(args, "file_index")?.unwrap_or(0) as usize,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("hunks_applied", Json::Num(hunks as f64)),
                    (
                        "offsets",
                        Json::Arr(offsets.iter().map(|o| Json::Num(*o as f64)).collect()),
                    ),
                    ("additions", Json::Num(additions as f64)),
                    ("deletions", Json::Num(deletions as f64)),
                    ("note", Json::s("dry-run patch check; nothing applied")),
                ])))
            }
            "column_extract_tab" => {
                let text = self
                    .api
                    .column_extract_tab(
                        arg_usize(args, "tab")?,
                        arg_usize(args, "start_line")?,
                        arg_usize(args, "start_col")?,
                        arg_usize(args, "end_line")?,
                        arg_usize(args, "end_col")?,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![("text", Json::s(text))])))
            }
            "breadcrumbs_tab" => {
                let trail = self
                    .api
                    .breadcrumbs_tab(arg_usize(args, "tab")?, arg_usize(args, "line")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "crumbs",
                    Json::Arr(
                        trail
                            .iter()
                            .map(|c| {
                                Json::obj(vec![
                                    ("index", Json::Num(c.index as f64)),
                                    ("name", Json::s(&c.name)),
                                    ("badge", Json::s(c.badge)),
                                    ("line", Json::Num(c.line as f64)),
                                    ("depth", Json::Num(c.depth as f64)),
                                ])
                            })
                            .collect(),
                    ),
                )])))
            }
            "guides_tab" => {
                let (marks, guides, truncated) = self
                    .api
                    .guides_tab(
                        arg_usize(args, "tab")?,
                        arg_usize(args, "start_line")?,
                        arg_usize(args, "count")?,
                        opt_str(args, "mode")?.unwrap_or("all"),
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("truncated", Json::Bool(truncated)),
                    (
                        "marks",
                        Json::Arr(
                            marks
                                .iter()
                                .map(|m| {
                                    Json::obj(vec![
                                        ("line", Json::Num(m.line as f64)),
                                        ("col", Json::Num(m.col as f64)),
                                        ("width", Json::Num(m.width as f64)),
                                        (
                                            "kind",
                                            Json::s(match m.kind {
                                                crabby_text_editor::MarkKind::Space => "space",
                                                crabby_text_editor::MarkKind::Tab => "tab",
                                                crabby_text_editor::MarkKind::UnicodeSpace => {
                                                    "unicode_space"
                                                }
                                                crabby_text_editor::MarkKind::LineEnding => {
                                                    "line_ending"
                                                }
                                            }),
                                        ),
                                        ("trailing", Json::Bool(m.trailing)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "guides",
                        Json::Arr(
                            guides
                                .iter()
                                .map(|g| {
                                    Json::obj(vec![
                                        ("line", Json::Num(g.line as f64)),
                                        (
                                            "columns",
                                            Json::Arr(
                                                g.columns
                                                    .iter()
                                                    .map(|c| Json::Num(*c as f64))
                                                    .collect(),
                                            ),
                                        ),
                                        (
                                            "active",
                                            g.active
                                                .map(|a| Json::Num(a as f64))
                                                .unwrap_or(Json::Null),
                                        ),
                                        ("blank", Json::Bool(g.blank)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])))
            }
            "large_file_report_tab" => {
                let (stats, policy) = self
                    .api
                    .large_file_report_tab(arg_usize(args, "tab")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("bytes", Json::Num(stats.bytes as f64)),
                    ("lines", Json::Num(stats.lines as f64)),
                    ("longest_line", Json::Num(stats.longest_line as f64)),
                    ("mean_line_bytes", Json::Num(stats.mean_line_bytes as f64)),
                    ("saw_nul", Json::Bool(stats.saw_nul)),
                    ("truncated", Json::Bool(stats.truncated)),
                    ("is_large", Json::Bool(policy.is_large)),
                    ("syntax_highlight", Json::Bool(policy.syntax_highlight)),
                    ("word_wrap", Json::Bool(policy.word_wrap)),
                    ("minimap", Json::Bool(policy.minimap)),
                    ("outline", Json::Bool(policy.outline)),
                    ("spell_check", Json::Bool(policy.spell_check)),
                    ("folding", Json::Bool(policy.folding)),
                    ("undo_depth", Json::Num(policy.undo_depth as f64)),
                    (
                        "reasons",
                        Json::Arr(policy.reasons.iter().map(Json::s).collect()),
                    ),
                ])))
            }
            "rename_file" => {
                let tab = arg_usize(args, "tab")?;
                let new_name = arg_str(args, "new_name")?.to_string();
                // Confine the tab's current file to a host write
                // root before the facade renames it (basename-only
                // rename stays in that directory).
                let current = self
                    .tab_state(tab)
                    .and_then(|(_, _, path)| path)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: format!("editor tab {tab} has no file to rename"),
                    })?;
                confine_existing(Path::new(&current), &self.write_roots, "editor rename")?;
                let (old, new) = self
                    .api
                    .rename_file(tab, &new_name, confirmed, now)
                    .map_err(classify)?;
                let old_name = old
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                undoable(
                    Json::obj(vec![("path", Json::s(new.to_string_lossy()))]),
                    format!("Rename {new_name:?} back to {old_name:?}"),
                    Json::obj(vec![
                        ("op", Json::s("rename_file")),
                        ("tab", Json::Num(tab as f64)),
                        ("expected_path", Json::s(new.to_string_lossy())),
                        ("new_name", Json::s(old_name)),
                    ]),
                )
            }
            other => Err(BusError::UnknownAction {
                id: format!("text_editor.{other}"),
            }),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("close_tab") => {
                let tab = arg_usize(&token.payload, "tab")?;
                // Only close while clean: edits since the token
                // was issued must not be discarded by undo.
                if let Some((_, true, _)) = self.tab_state(tab) {
                    return Err(BusError::Failed {
                        reason: format!(
                            "editor tab {tab} has unsaved edits; refusing to close it via undo"
                        ),
                    });
                }
                self.api
                    .close_tab(tab, false, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![("closed", Json::Num(tab as f64))]))
            }
            Some("activate_tab") => {
                let tab = arg_usize(&token.payload, "tab")?;
                self.api.activate_tab(tab, true, now).map_err(classify)?;
                Ok(Json::obj(vec![("tab", Json::Num(tab as f64))]))
            }
            Some("editor_undo") | Some("editor_redo") => {
                let tab = arg_usize(&token.payload, "tab")?;
                if let Some(expected) = opt_f64(&token.payload, "expected_chars")? {
                    let current = self.tab_state(tab).map(|(chars, _, _)| chars);
                    if current != Some(expected as usize) {
                        return Err(BusError::Failed {
                            reason: format!(
                                "editor tab {tab} changed since this token was issued; refusing to undo a different edit"
                            ),
                        });
                    }
                }
                let done = if opt_str(&token.payload, "op")? == Some("editor_undo") {
                    self.api.undo(tab, true, now)
                } else {
                    self.api.redo(tab, true, now)
                }
                .map_err(classify)?;
                Ok(Json::obj(vec![("done", Json::Bool(done))]))
            }
            Some("open_path") => {
                let raw = opt_str(&token.payload, "path")?.unwrap_or("");
                let path = confine_existing(Path::new(raw), &self.read_roots, "editor reopen")?;
                let index = self.api.open_path(&path, true, now).map_err(classify)?;
                Ok(Json::obj(vec![("index", Json::Num(index as f64))]))
            }
            Some("rename_file") => {
                let tab = arg_usize(&token.payload, "tab")?;
                let expected = arg_str(&token.payload, "expected_path")?;
                let current = self.tab_state(tab).and_then(|(_, _, path)| path);
                if current.as_deref() != Some(expected) {
                    return Err(BusError::Failed {
                        reason: format!(
                            "editor tab {tab} no longer points at the renamed file; refusing to rename a different file"
                        ),
                    });
                }
                confine_existing(Path::new(expected), &self.write_roots, "editor rename undo")?;
                let (_, new) = self
                    .api
                    .rename_file(tab, arg_str(&token.payload, "new_name")?, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![("path", Json::s(new.to_string_lossy()))]))
            }
            Some("restore_file") => {
                let key = arg_usize(&token.payload, "key")? as u64;
                let pos = self
                    .undo_files
                    .iter()
                    .position(|(k, _, _)| *k == key)
                    .ok_or_else(|| BusError::Failed {
                        reason: "saved-file snapshot expired (too many later saves)".into(),
                    })?;
                let (_, path, previous) = self.undo_files.remove(pos);
                // The path came from a confined save; re-confine
                // before writing.
                let parent = confine_existing(
                    path.parent().unwrap_or_else(|| Path::new(".")),
                    &self.write_roots,
                    "editor undo restore",
                )?;
                let target = parent.join(path.file_name().ok_or_else(|| BusError::Failed {
                    reason: "snapshot path has no file name".into(),
                })?);
                match previous {
                    Some(bytes) => {
                        std::fs::write(&target, bytes).map_err(|e| BusError::Failed {
                            reason: format!("restore {}: {e}", target.display()),
                        })?
                    }
                    None => {
                        let _ = std::fs::remove_file(&target);
                    }
                }
                Ok(Json::obj(vec![("path", Json::s(target.to_string_lossy()))]))
            }
            _ => Err(no_undo("text_editor")),
        }
    }
}

// ----------------------------------------------------------- image viewer

pub struct ImageViewerApp {
    api: crabby_image_viewer::AgentApi,
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
    /// Gallery path currently open, for undo tokens.
    gallery: Option<PathBuf>,
    /// Shared clipboard history for `copy_to_clipboard`.
    clipboard: Option<SharedClipboardHistory>,
    clipboard_store: Option<PathBuf>,
}

impl ImageViewerApp {
    pub fn new(caps: &SuiteCapabilities) -> ImageViewerApp {
        ImageViewerApp {
            api: crabby_image_viewer::AgentApi::empty(crabby_image_viewer::AgentPermissions {
                can_read: true,
                can_read_exif: caps.viewer_read_exif,
                can_read_location: caps.viewer_read_location,
                can_control: true,
                require_confirmation: true,
            }),
            read_roots: caps.read_roots.clone(),
            write_roots: caps.write_roots.clone(),
            gallery: None,
            clipboard: caps.clipboard.clone(),
            clipboard_store: caps.clipboard_store.clone(),
        }
    }

    fn previous_view(&self) -> Option<crabby_image_viewer::ViewState> {
        self.api.view_state().ok()
    }

    fn view_token(
        &self,
        previous: Option<crabby_image_viewer::ViewState>,
        what: &str,
    ) -> Option<UndoToken> {
        previous.map(|v| UndoToken {
            description: format!("Restore viewer {what}"),
            payload: Json::obj(vec![
                ("op", Json::s("restore_view")),
                ("index", Json::Num(v.index as f64)),
                ("scale", Json::Num(v.scale as f64)),
                ("rotation_degrees", Json::Num(v.rotation_degrees as f64)),
                ("fit_mode", Json::Bool(v.fit_mode)),
                ("slideshow", Json::Bool(v.slideshow)),
            ]),
        })
    }
}

fn view_json(v: &crabby_image_viewer::ViewState) -> Json {
    Json::obj(vec![
        ("index", Json::Num(v.index as f64)),
        ("total", Json::Num(v.total as f64)),
        ("current_name", Json::s(&v.current_name)),
        ("scale", Json::Num(v.scale as f64)),
        ("rotation_degrees", Json::Num(v.rotation_degrees as f64)),
        ("fit_mode", Json::Bool(v.fit_mode)),
        ("slideshow", Json::Bool(v.slideshow)),
    ])
}

impl SemanticApp for ImageViewerApp {
    fn app_id(&self) -> &'static str {
        "image_viewer"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let actions = self
            .api
            .actions()
            .iter()
            .map(|a| (a.name, a.description, a.requires_confirmation))
            .collect();
        let has_clipboard = self.clipboard.is_some();
        descriptors("image_viewer", actions, &|name| match name {
            "list_images" => Some(read(schema(&[("limit", "integer", false)]))),
            "view_state" => Some(read(schema(&[]))),
            "read_exif" => Some(sensitive_read(schema(&[("index", "integer", false)]))),
            "health" => Some(read(schema(&[]))),
            "search_images" => Some(read(schema(&[
                ("query", "string", true),
                ("limit", "integer", false),
            ]))),
            "read_color_profile" => Some(read(schema(&[("index", "integer", false)]))),
            "read_metadata" | "analyze_image" => {
                Some(sensitive_read(schema(&[("index", "integer", false)])))
            }
            "next_image" | "previous_image" | "rotate_view" => Some(control(schema(&[]))),
            "select_image" => Some(control(schema(&[("index", "integer", true)]))),
            "set_scale" => Some(control(schema(&[("scale", "number", true)]))),
            "set_fit_mode" => Some(control(schema(&[("fit", "boolean", true)]))),
            "set_slideshow" => Some(control(schema(&[("on", "boolean", true)]))),
            "open_gallery" => Some(destructive(schema(&[("path", "string", true)]))),
            "rename_image" => Some(destructive(schema(&[
                ("index", "integer", false),
                ("new_name", "string", true),
            ]))),
            "edit_image" => Some(destructive(schema(&[
                ("index", "integer", false),
                ("crop_x", "number", false),
                ("crop_y", "number", false),
                ("crop_w", "number", false),
                ("crop_h", "number", false),
                ("quarter_turns", "integer", false),
                ("flip_h", "boolean", false),
                ("flip_v", "boolean", false),
                ("straighten_deg", "number", false),
                ("exposure_ev", "number", false),
                ("brightness", "number", false),
                ("contrast", "number", false),
                ("highlights", "number", false),
                ("shadows", "number", false),
                ("saturation", "number", false),
                ("temperature", "number", false),
                ("tint", "number", false),
                ("vignette", "number", false),
                ("reset", "boolean", false),
            ]))),
            // Swoop metadata strip: writes a new copy into
            // crabby-export/ (never overwrites, original
            // untouched); host-confirmation like edit_image.
            "strip_metadata_copy" => Some(destructive(schema(&[
                ("index", "integer", false),
                ("strip_icc", "boolean", false),
            ]))),
            // Chunk-2 XMP embed: writes a new tagged copy into
            // crabby-export/ (never overwrites, original
            // untouched, existing XMP replaced in the copy);
            // host-confirmation like strip_metadata_copy.
            "write_metadata_copy" => Some(destructive(schema(&[
                ("index", "integer", false),
                ("title", "string", false),
                ("description", "string", false),
                ("creator", "string", false),
                ("rights", "string", false),
                ("keywords", "array", false),
                ("rating", "integer", false),
                ("label", "string", false),
            ]))),
            // Without a host-wired shared clipboard history the
            // verb is honestly unavailable in this host.
            "copy_to_clipboard" if has_clipboard => {
                Some(destructive(schema(&[("index", "integer", false)])))
            }
            _ => None,
        })
    }
    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        Ok(match action {
            "open_gallery" => format!(
                "Open gallery from {} (scans the filesystem)",
                basename(arg_str(args, "path")?)
            ),
            "read_exif" => "Read EXIF fields (GPS withheld without the location grant)".into(),
            "health" => "Read viewer health (counts/flags only, no names or paths)".into(),
            "search_images" => format!(
                "Search gallery metadata for {:?} (names/extensions/sizes only, no paths)",
                arg_str(args, "query")?
            ),
            "read_color_profile" => format!(
                "Read embedded colour profile of image {}",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into())
            ),
            "read_metadata" => format!(
                "Read XMP metadata of image {} (sensitive, audited; no GPS)",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into())
            ),
            "analyze_image" => format!(
                "Analyse image {} (aggregate palette/sharpness/hashes, never pixels; sensitive, audited)",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into())
            ),
            "rename_image" => format!(
                "Rename image {} to {:?} (same directory, never overwrites)",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into()),
                arg_str(args, "new_name")?
            ),
            "edit_image" => format!(
                "Apply non-destructive edit to image {} (writes only its .crabbyedit sidecar; original untouched, undo restores the previous sidecar)",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into())
            ),
            "strip_metadata_copy" => format!(
                "Write a metadata-stripped copy of image {} into crabby-export/ (EXIF/XMP/IPTC/comments removed{}, original untouched, never overwrites)",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into()),
                if opt_bool(args, "strip_icc", false)? {
                    ", ICC profile too"
                } else {
                    ""
                }
            ),
            "write_metadata_copy" => format!(
                "Write an XMP-tagged copy of image {} into crabby-export/ (fields: {}; original untouched, never overwrites)",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into()),
                [
                    "title",
                    "description",
                    "creator",
                    "rights",
                    "keywords",
                    "rating",
                    "label",
                ]
                .iter()
                .filter(|k| args.get(k).is_some())
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
            ),
            "copy_to_clipboard" => format!(
                "Copy path of image {} to the clipboard history",
                opt_usize(args, "index")?
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "current".into())
            ),
            other => format!("image_viewer.{other}"),
        })
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        match action {
            "list_images" => {
                let images = self
                    .api
                    .list_images(opt_usize(args, "limit")?.unwrap_or(usize::MAX))
                    .map_err(classify)?;
                let images: Vec<Json> = images
                    .iter()
                    .map(|i| {
                        Json::obj(vec![
                            ("index", Json::Num(i.index as f64)),
                            ("current", Json::Bool(i.current)),
                            ("name", Json::s(&i.name)),
                            ("path", Json::s(&i.path)),
                            ("extension", Json::s(&i.extension)),
                            (
                                "size_bytes",
                                i.size_bytes
                                    .map(|n| Json::Num(n as f64))
                                    .unwrap_or(Json::Null),
                            ),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "images",
                    Json::Arr(images),
                )])))
            }
            "view_state" => Ok(CallOutcome::read(view_json(
                &self.api.view_state().map_err(classify)?,
            ))),
            "read_exif" => {
                let report = self
                    .api
                    .read_exif(opt_usize(args, "index")?, now)
                    .map_err(classify)?;
                let fields: Vec<Json> = report
                    .fields
                    .iter()
                    .map(|(label, value)| {
                        Json::obj(vec![("label", Json::s(label)), ("value", Json::s(value))])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![
                    ("name", Json::s(&report.name)),
                    ("format", Json::s(report.format)),
                    (
                        "size_bytes",
                        report
                            .size_bytes
                            .map(|n| Json::Num(n as f64))
                            .unwrap_or(Json::Null),
                    ),
                    ("fields", Json::Arr(fields)),
                    ("location_withheld", Json::Bool(report.location_withheld)),
                ])))
            }
            "health" => {
                let h = self.api.health().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("total", Json::Num(h.total as f64)),
                    ("index", Json::Num(h.index as f64)),
                    ("has_current", Json::Bool(h.has_current)),
                    ("scale", Json::Num(h.scale as f64)),
                    ("rotation_degrees", Json::Num(h.rotation_degrees as f64)),
                    ("fit_mode", Json::Bool(h.fit_mode)),
                    ("slideshow", Json::Bool(h.slideshow)),
                    ("audit_entries", Json::Num(h.audit_entries as f64)),
                    ("can_read", Json::Bool(h.can_read)),
                    ("can_read_exif", Json::Bool(h.can_read_exif)),
                    ("can_read_location", Json::Bool(h.can_read_location)),
                    ("can_control", Json::Bool(h.can_control)),
                    ("require_confirmation", Json::Bool(h.require_confirmation)),
                    ("consistent", Json::Bool(h.consistent)),
                ])))
            }
            "search_images" => {
                let images = self
                    .api
                    .search_images(
                        arg_str(args, "query")?,
                        opt_usize(args, "limit")?.unwrap_or(usize::MAX),
                    )
                    .map_err(classify)?;
                // Names/extensions/sizes only: full paths stay
                // out of search results (list_images is the
                // path-bearing read).
                let images: Vec<Json> = images
                    .iter()
                    .map(|i| {
                        Json::obj(vec![
                            ("index", Json::Num(i.index as f64)),
                            ("name", Json::s(&i.name)),
                            ("extension", Json::s(&i.extension)),
                            (
                                "size_bytes",
                                i.size_bytes
                                    .map(|n| Json::Num(n as f64))
                                    .unwrap_or(Json::Null),
                            ),
                            ("current", Json::Bool(i.current)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "images",
                    Json::Arr(images),
                )])))
            }
            "read_color_profile" => {
                let index = opt_usize(args, "index")?;
                let info = self.api.read_color_profile(index, now).map_err(classify)?;
                let name = self
                    .api
                    .list_images(usize::MAX)
                    .ok()
                    .and_then(|images| {
                        let want = index.unwrap_or_else(|| {
                            images
                                .iter()
                                .find(|i| i.current)
                                .map(|i| i.index)
                                .unwrap_or(0)
                        });
                        images.into_iter().find(|i| i.index == want).map(|i| i.name)
                    })
                    .unwrap_or_default();
                Ok(CallOutcome::read(Json::obj(vec![
                    ("name", Json::s(&name)),
                    ("has_profile", Json::Bool(info.is_some())),
                    (
                        "profile_name",
                        info.as_ref()
                            .map(|i| Json::s(&i.name))
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "source",
                        info.as_ref()
                            .map(|i| Json::s(i.source))
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "conversion",
                        info.as_ref()
                            .map(|i| Json::s(i.conversion.label()))
                            .unwrap_or(Json::Null),
                    ),
                ])))
            }
            "read_metadata" => {
                let report = self
                    .api
                    .read_metadata(opt_usize(args, "index")?, now)
                    .map_err(classify)?;
                let m = &report.metadata;
                let opt = |v: &Option<String>| v.as_ref().map(Json::s).unwrap_or(Json::Null);
                let fields: Vec<Json> = m
                    .fields()
                    .iter()
                    .map(|(label, value)| {
                        Json::obj(vec![("label", Json::s(label)), ("value", Json::s(value))])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![
                    ("name", Json::s(&report.name)),
                    ("format", Json::s(report.format)),
                    ("title", opt(&m.title)),
                    ("description", opt(&m.description)),
                    ("creator", opt(&m.creator)),
                    ("rights", opt(&m.rights)),
                    (
                        "keywords",
                        Json::Arr(m.keywords.iter().map(Json::s).collect()),
                    ),
                    (
                        "rating",
                        m.rating.map(|r| Json::Num(r as f64)).unwrap_or(Json::Null),
                    ),
                    ("label", opt(&m.label)),
                    ("create_date", opt(&m.create_date)),
                    ("fields", Json::Arr(fields)),
                ])))
            }
            "analyze_image" => {
                let report = self
                    .api
                    .analyze_image(opt_usize(args, "index")?, now)
                    .map_err(classify)?;
                let a = &report.analysis;
                let palette: Vec<Json> = a
                    .palette
                    .iter()
                    .map(|c| {
                        Json::obj(vec![
                            ("hex", Json::s(c.hex())),
                            ("r", Json::Num(c.r as f64)),
                            ("g", Json::Num(c.g as f64)),
                            ("b", Json::Num(c.b as f64)),
                            ("share", Json::Num(c.share as f64)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![
                    ("name", Json::s(&report.name)),
                    ("format", Json::s(report.format)),
                    ("width", Json::Num(a.width as f64)),
                    ("height", Json::Num(a.height as f64)),
                    ("megapixels", Json::Num(a.megapixels)),
                    ("aspect_ratio", Json::Num(a.aspect_ratio as f64)),
                    ("orientation", Json::s(a.orientation)),
                    ("mean_luma", Json::Num(a.mean_luma as f64)),
                    (
                        "mean_rgb",
                        Json::Arr(a.mean_rgb.iter().map(|v| Json::Num(*v as f64)).collect()),
                    ),
                    ("clipped_black", Json::Num(a.clipped_black as f64)),
                    ("clipped_white", Json::Num(a.clipped_white as f64)),
                    (
                        "transparent_fraction",
                        Json::Num(a.transparent_fraction as f64),
                    ),
                    ("sharpness", Json::Num(a.sharpness as f64)),
                    ("entropy_bits", Json::Num(a.entropy_bits as f64)),
                    ("palette", Json::Arr(palette)),
                    // 64-bit hashes as hex: f64 cannot hold them exactly.
                    ("dhash", Json::s(format!("{:016x}", a.dhash))),
                    ("ahash", Json::s(format!("{:016x}", a.ahash))),
                ])))
            }
            "next_image" | "previous_image" => {
                let previous = self.previous_view();
                let moved = if action == "next_image" {
                    self.api.next_image(confirmed, now)
                } else {
                    self.api.previous_image(confirmed, now)
                }
                .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("moved", Json::Bool(moved))]),
                    if moved {
                        self.view_token(previous, "position")
                    } else {
                        None
                    },
                    None,
                ))
            }
            "select_image" => {
                let index = arg_usize(args, "index")?;
                let previous = self.previous_view();
                self.api
                    .select_image(index, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("index", Json::Num(index as f64))]),
                    self.view_token(previous, "position"),
                    None,
                ))
            }
            "rotate_view" => {
                let previous = self.previous_view();
                let degrees = self.api.rotate_view(confirmed, now).map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("rotation_degrees", Json::Num(degrees as f64))]),
                    self.view_token(previous, "rotation"),
                    None,
                ))
            }
            "set_scale" => {
                let scale = opt_f64(args, "scale")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing number argument \"scale\"".into(),
                })? as f32;
                let previous = self.previous_view();
                let applied = self
                    .api
                    .set_scale(scale, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("scale", Json::Num(applied as f64))]),
                    self.view_token(previous, "scale"),
                    None,
                ))
            }
            "set_fit_mode" => {
                let fit = opt_bool_opt(args, "fit")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing boolean argument \"fit\"".into(),
                })?;
                let previous = self.previous_view();
                self.api
                    .set_fit_mode(fit, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("fit_mode", Json::Bool(fit))]),
                    self.view_token(previous, "fit mode"),
                    None,
                ))
            }
            "set_slideshow" => {
                let on = opt_bool_opt(args, "on")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing boolean argument \"on\"".into(),
                })?;
                let previous = self.previous_view();
                self.api
                    .set_slideshow(on, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("slideshow", Json::Bool(on))]),
                    self.view_token(previous, "slideshow"),
                    None,
                ))
            }
            "open_gallery" => {
                let path = confine_existing(
                    Path::new(arg_str(args, "path")?),
                    &self.read_roots,
                    "viewer open-gallery",
                )?;
                let previous_gallery = self.gallery.clone();
                let (total, index) = self
                    .api
                    .open_gallery(&path, confirmed, now)
                    .map_err(classify)?;
                self.gallery = Some(path);
                match previous_gallery {
                    Some(previous) => undoable(
                        Json::obj(vec![
                            ("total", Json::Num(total as f64)),
                            ("index", Json::Num(index as f64)),
                        ]),
                        format!("Reopen gallery {}", basename(&previous.to_string_lossy())),
                        Json::obj(vec![
                            ("op", Json::s("open_gallery")),
                            ("path", Json::s(previous.to_string_lossy())),
                        ]),
                    ),
                    None => Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("total", Json::Num(total as f64)),
                            ("index", Json::Num(index as f64)),
                        ]),
                        None,
                        Some("no previous gallery to restore".into()),
                    )),
                }
            }
            "rename_image" => {
                let index = match opt_usize(args, "index")? {
                    Some(index) => index,
                    None => self.api.view_state().map_err(classify)?.index,
                };
                let new_name = arg_str(args, "new_name")?.to_string();
                let current = self
                    .api
                    .list_images(usize::MAX)
                    .map_err(classify)?
                    .into_iter()
                    .find(|i| i.index == index)
                    .map(|i| i.path)
                    .ok_or_else(|| BusError::NotFound {
                        reason: format!("no image with index {index}"),
                    })?;
                confine_existing(Path::new(&current), &self.write_roots, "viewer rename")?;
                let (old, new) = self
                    .api
                    .rename_image(index, &new_name, confirmed, now)
                    .map_err(classify)?;
                let old_name = old
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                undoable(
                    Json::obj(vec![
                        ("index", Json::Num(index as f64)),
                        ("path", Json::s(new.to_string_lossy())),
                    ]),
                    format!("Rename {new_name:?} back to {old_name:?}"),
                    Json::obj(vec![
                        ("op", Json::s("rename_image")),
                        ("index", Json::Num(index as f64)),
                        ("expected_path", Json::s(new.to_string_lossy())),
                        ("new_name", Json::s(old_name)),
                    ]),
                )
            }
            "edit_image" => {
                let index = match opt_usize(args, "index")? {
                    Some(index) => index,
                    None => self.api.view_state().map_err(classify)?.index,
                };
                let current = self
                    .api
                    .list_images(usize::MAX)
                    .map_err(classify)?
                    .into_iter()
                    .find(|i| i.index == index)
                    .map(|i| i.path)
                    .ok_or_else(|| BusError::NotFound {
                        reason: format!("no image with index {index}"),
                    })?;
                confine_existing(Path::new(&current), &self.write_roots, "viewer edit")?;
                // Patch semantics: provided fields replace the
                // current sidecar stack's, absent fields keep it;
                // `reset: true` starts from identity.
                let mut stack = if opt_bool(args, "reset", false)? {
                    crabby_image_viewer::EditStack::default()
                } else {
                    self.api.current_edit(index).map_err(classify)?
                };
                if let Some(v) = opt_f32(args, "crop_x")? {
                    stack.crop.x = v;
                }
                if let Some(v) = opt_f32(args, "crop_y")? {
                    stack.crop.y = v;
                }
                if let Some(v) = opt_f32(args, "crop_w")? {
                    stack.crop.w = v;
                }
                if let Some(v) = opt_f32(args, "crop_h")? {
                    stack.crop.h = v;
                }
                if let Some(v) = opt_u64(args, "quarter_turns")? {
                    stack.quarter_turns = (v % 4) as u8;
                }
                if let Some(v) = opt_bool_opt(args, "flip_h")? {
                    stack.flip_h = v;
                }
                if let Some(v) = opt_bool_opt(args, "flip_v")? {
                    stack.flip_v = v;
                }
                if let Some(v) = opt_f32(args, "straighten_deg")? {
                    stack.straighten_deg = v;
                }
                if let Some(v) = opt_f32(args, "exposure_ev")? {
                    stack.adj.exposure_ev = v;
                }
                if let Some(v) = opt_f32(args, "brightness")? {
                    stack.adj.brightness = v;
                }
                if let Some(v) = opt_f32(args, "contrast")? {
                    stack.adj.contrast = v;
                }
                if let Some(v) = opt_f32(args, "highlights")? {
                    stack.adj.highlights = v;
                }
                if let Some(v) = opt_f32(args, "shadows")? {
                    stack.adj.shadows = v;
                }
                if let Some(v) = opt_f32(args, "saturation")? {
                    stack.adj.saturation = v;
                }
                if let Some(v) = opt_f32(args, "temperature")? {
                    stack.adj.temperature = v;
                }
                if let Some(v) = opt_f32(args, "tint")? {
                    stack.adj.tint = v;
                }
                if let Some(v) = opt_f32(args, "vignette")? {
                    stack.adj.vignette = v;
                }
                let outcome = self
                    .api
                    .edit_image(index, stack, confirmed, now)
                    .map_err(classify)?;
                let applied = outcome.stack;
                undoable(
                    Json::obj(vec![
                        ("index", Json::Num(index as f64)),
                        ("path", Json::s(outcome.path.to_string_lossy())),
                        ("sidecar", Json::s(outcome.sidecar.to_string_lossy())),
                        ("identity", Json::Bool(applied.is_identity())),
                        ("quarter_turns", Json::Num(applied.quarter_turns as f64)),
                        ("flip_h", Json::Bool(applied.flip_h)),
                        ("flip_v", Json::Bool(applied.flip_v)),
                        ("brightness", Json::Num(applied.adj.brightness as f64)),
                        ("contrast", Json::Num(applied.adj.contrast as f64)),
                        ("saturation", Json::Num(applied.adj.saturation as f64)),
                    ]),
                    format!("Restore previous edit sidecar of image {index}"),
                    Json::obj(vec![
                        ("op", Json::s("restore_edit")),
                        ("index", Json::Num(index as f64)),
                        ("expected_path", Json::s(outcome.path.to_string_lossy())),
                        (
                            "expected_sidecar",
                            outcome
                                .applied_sidecar
                                .as_ref()
                                .map(Json::s)
                                .unwrap_or(Json::Null),
                        ),
                        (
                            "previous_sidecar",
                            outcome
                                .previous_sidecar
                                .as_ref()
                                .map(Json::s)
                                .unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "copy_to_clipboard" => {
                let Some(clipboard) = self.clipboard.clone() else {
                    return Err(BusError::Unavailable {
                        id: "image_viewer.copy_to_clipboard".into(),
                        reason: "no shared clipboard history wired by the host".into(),
                    });
                };
                let index = match opt_usize(args, "index")? {
                    Some(index) => index,
                    None => self.api.view_state().map_err(classify)?.index,
                };
                let path = self
                    .api
                    .copy_path_to_clipboard(index, confirmed, now)
                    .map_err(classify)?;
                let outcome = {
                    let mut history = clipboard.lock().map_err(|_| BusError::Failed {
                        reason: "clipboard history lock poisoned".into(),
                    })?;
                    history.add(&path, crabby_clipboard::Source::Agent, now)
                };
                match outcome {
                    crabby_clipboard::AddOutcome::Added(id) => undoable(
                        Json::obj(vec![
                            ("index", Json::Num(index as f64)),
                            ("clipboard_id", Json::Num(id as f64)),
                            ("path", Json::s(&path)),
                        ]),
                        format!("Delete clipboard entry {id}"),
                        Json::obj(vec![
                            ("op", Json::s("delete_clipboard_entry")),
                            ("id", Json::Num(id as f64)),
                            ("expected_text", Json::s(path)),
                        ]),
                    ),
                    crabby_clipboard::AddOutcome::Deduped(id) => Ok(CallOutcome::mutated(
                        Json::obj(vec![
                            ("index", Json::Num(index as f64)),
                            ("clipboard_id", Json::Num(id as f64)),
                            ("path", Json::s(&path)),
                            ("deduped", Json::Bool(true)),
                        ]),
                        None,
                        Some(
                            "path already in clipboard history (moved to front); no undo token"
                                .into(),
                        ),
                    )),
                    crabby_clipboard::AddOutcome::Rejected(reason) => {
                        Err(BusError::Failed { reason })
                    }
                }
            }
            "strip_metadata_copy" => {
                let index = match opt_usize(args, "index")? {
                    Some(index) => index,
                    None => self.api.view_state().map_err(classify)?.index,
                };
                let current = self
                    .api
                    .list_images(usize::MAX)
                    .map_err(classify)?
                    .into_iter()
                    .find(|i| i.index == index)
                    .map(|i| i.path)
                    .ok_or_else(|| BusError::NotFound {
                        reason: format!("no image with index {index}"),
                    })?;
                // The copy lands beside the gallery, so the
                // source must sit in a write root like edit.
                confine_existing(Path::new(&current), &self.write_roots, "viewer strip")?;
                let outcome = self
                    .api
                    .strip_metadata_copy(
                        Some(index),
                        opt_bool(args, "strip_icc", false)?,
                        confirmed,
                        now,
                    )
                    .map_err(classify)?;
                undoable(
                    Json::obj(vec![
                        ("index", Json::Num(index as f64)),
                        ("path", Json::s(outcome.path.to_string_lossy())),
                        ("format", Json::s(outcome.report.format)),
                        (
                            "removed",
                            Json::Arr(outcome.report.removed.iter().map(Json::s).collect()),
                        ),
                        (
                            "bytes_before",
                            Json::Num(outcome.report.bytes_before as f64),
                        ),
                        ("bytes_after", Json::Num(outcome.report.bytes_after as f64)),
                    ]),
                    format!(
                        "Delete stripped copy {}",
                        basename(&outcome.path.to_string_lossy())
                    ),
                    Json::obj(vec![
                        ("op", Json::s("delete_stripped_copy")),
                        ("path", Json::s(outcome.path.to_string_lossy())),
                    ]),
                )
            }
            "write_metadata_copy" => {
                let index = match opt_usize(args, "index")? {
                    Some(index) => index,
                    None => self.api.view_state().map_err(classify)?.index,
                };
                let current = self
                    .api
                    .list_images(usize::MAX)
                    .map_err(classify)?
                    .into_iter()
                    .find(|i| i.index == index)
                    .map(|i| i.path)
                    .ok_or_else(|| BusError::NotFound {
                        reason: format!("no image with index {index}"),
                    })?;
                confine_existing(Path::new(&current), &self.write_roots, "viewer tag")?;
                let keywords = match args.get("keywords") {
                    None => Vec::new(),
                    Some(Json::Arr(rows)) => rows
                        .iter()
                        .map(|row| {
                            row.as_str()
                                .map(str::to_string)
                                .ok_or_else(|| BusError::InvalidInput {
                                    reason: "keywords rows must be strings".into(),
                                })
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    Some(_) => {
                        return Err(BusError::InvalidInput {
                            reason: "keywords must be an array of strings".into(),
                        })
                    }
                };
                let rating = match args.get("rating") {
                    None => None,
                    Some(v) => Some(
                        i8::try_from(v.as_i64().ok_or_else(|| BusError::InvalidInput {
                            reason: "rating must be an integer".into(),
                        })?)
                        .map_err(|_| BusError::InvalidInput {
                            reason: "rating out of range (-1 or 0..=5)".into(),
                        })?,
                    ),
                };
                let metadata = crabby_image_viewer::XmpMetadata {
                    title: opt_str(args, "title")?.map(str::to_string),
                    description: opt_str(args, "description")?.map(str::to_string),
                    creator: opt_str(args, "creator")?.map(str::to_string),
                    rights: opt_str(args, "rights")?.map(str::to_string),
                    keywords,
                    rating,
                    label: opt_str(args, "label")?.map(str::to_string),
                    create_date: None,
                };
                if metadata.is_empty() {
                    return Err(BusError::InvalidInput {
                        reason: "write_metadata_copy needs at least one metadata field".into(),
                    });
                }
                let outcome = self
                    .api
                    .write_metadata_copy(Some(index), &metadata, confirmed, now)
                    .map_err(classify)?;
                undoable(
                    Json::obj(vec![
                        ("index", Json::Num(index as f64)),
                        ("path", Json::s(outcome.path.to_string_lossy())),
                        ("format", Json::s(outcome.report.format)),
                        (
                            "replaced_existing",
                            Json::Bool(outcome.report.replaced_existing),
                        ),
                        (
                            "bytes_before",
                            Json::Num(outcome.report.bytes_before as f64),
                        ),
                        ("bytes_after", Json::Num(outcome.report.bytes_after as f64)),
                    ]),
                    format!(
                        "Delete tagged copy {}",
                        basename(&outcome.path.to_string_lossy())
                    ),
                    Json::obj(vec![
                        ("op", Json::s("delete_tagged_copy")),
                        ("path", Json::s(outcome.path.to_string_lossy())),
                    ]),
                )
            }
            other => Err(BusError::UnknownAction {
                id: format!("image_viewer.{other}"),
            }),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("restore_view") => {
                // Restore in an order that lands exactly: select,
                // rotate until matching, scale, fit, slideshow.
                let index = arg_usize(&token.payload, "index")?;
                let _ = self.api.select_image(index, true, now);
                let want_rotation =
                    opt_f64(&token.payload, "rotation_degrees")?.unwrap_or(0.0) as u16;
                for _ in 0..4 {
                    let current = self.api.view_state().map_err(classify)?.rotation_degrees;
                    if current == want_rotation {
                        break;
                    }
                    self.api.rotate_view(true, now).map_err(classify)?;
                }
                if let Some(scale) = opt_f64(&token.payload, "scale")? {
                    let _ = self.api.set_scale(scale as f32, true, now);
                }
                if let Some(fit) = opt_bool_opt(&token.payload, "fit_mode")? {
                    let _ = self.api.set_fit_mode(fit, true, now);
                }
                if let Some(on) = opt_bool_opt(&token.payload, "slideshow")? {
                    let _ = self.api.set_slideshow(on, true, now);
                }
                Ok(view_json(&self.api.view_state().map_err(classify)?))
            }
            Some("open_gallery") => {
                let raw = opt_str(&token.payload, "path")?.unwrap_or("");
                let path = confine_existing(Path::new(raw), &self.read_roots, "viewer reopen")?;
                let (total, index) = self.api.open_gallery(&path, true, now).map_err(classify)?;
                self.gallery = Some(path);
                Ok(Json::obj(vec![
                    ("total", Json::Num(total as f64)),
                    ("index", Json::Num(index as f64)),
                ]))
            }
            Some("rename_image") => {
                let index = arg_usize(&token.payload, "index")?;
                let expected = arg_str(&token.payload, "expected_path")?;
                let current = self
                    .api
                    .list_images(usize::MAX)
                    .map_err(classify)?
                    .into_iter()
                    .find(|i| i.index == index)
                    .map(|i| i.path);
                if current.as_deref() != Some(expected) {
                    return Err(BusError::Failed {
                        reason: format!(
                            "image {index} no longer points at the renamed file; refusing to rename a different file"
                        ),
                    });
                }
                confine_existing(Path::new(expected), &self.write_roots, "viewer rename undo")?;
                let (_, new) = self
                    .api
                    .rename_image(index, arg_str(&token.payload, "new_name")?, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![
                    ("index", Json::Num(index as f64)),
                    ("path", Json::s(new.to_string_lossy())),
                ]))
            }
            Some("restore_edit") => {
                let index = arg_usize(&token.payload, "index")?;
                let expected_path = arg_str(&token.payload, "expected_path")?;
                let current = self
                    .api
                    .list_images(usize::MAX)
                    .map_err(classify)?
                    .into_iter()
                    .find(|i| i.index == index)
                    .map(|i| i.path);
                if current.as_deref() != Some(expected_path) {
                    return Err(BusError::Failed {
                        reason: format!(
                            "image {index} no longer points at the edited file; refusing to restore a different file's sidecar"
                        ),
                    });
                }
                confine_existing(
                    Path::new(expected_path),
                    &self.write_roots,
                    "viewer edit undo",
                )?;
                self.api
                    .restore_edit(
                        index,
                        opt_str(&token.payload, "expected_sidecar")?,
                        opt_str(&token.payload, "previous_sidecar")?,
                        true,
                        now,
                    )
                    .map_err(classify)?;
                Ok(Json::obj(vec![
                    ("index", Json::Num(index as f64)),
                    ("path", Json::s(expected_path)),
                ]))
            }
            Some("delete_clipboard_entry") => {
                let Some(clipboard) = self.clipboard.clone() else {
                    return Err(BusError::Unavailable {
                        id: "image_viewer.copy_to_clipboard".into(),
                        reason: "no shared clipboard history wired by the host".into(),
                    });
                };
                let id = arg_u64(&token.payload, "id")?;
                let expected = arg_str(&token.payload, "expected_text")?;
                let mut history = clipboard.lock().map_err(|_| BusError::Failed {
                    reason: "clipboard history lock poisoned".into(),
                })?;
                match history.get(id) {
                    Some(entry) if entry.text == expected => {
                        history.delete(id);
                        Ok(Json::obj(vec![("deleted", Json::Num(id as f64))]))
                    }
                    Some(_) => Err(BusError::Failed {
                        reason: format!(
                            "clipboard entry {id} changed since the copy; refusing to delete it"
                        ),
                    }),
                    None => Ok(Json::obj(vec![("deleted", Json::Num(id as f64))])),
                }
            }
            Some(op @ ("delete_stripped_copy" | "delete_tagged_copy")) => {
                let raw = arg_str(&token.payload, "path")?;
                let path =
                    confine_existing(Path::new(raw), &self.write_roots, "viewer strip undo")?;
                // Only the facade's own export shape is
                // deletable: crabby-export/<stem>-clean.<ext>
                // (strip) or <stem>-tagged.<ext> (XMP embed),
                // matching the undo op. A tampered token must
                // not become a delete verb.
                let suffix = if op == "delete_tagged_copy" {
                    "-tagged"
                } else {
                    "-clean"
                };
                let in_export_dir = path
                    .parent()
                    .and_then(|d| d.file_name())
                    .is_some_and(|n| n == "crabby-export");
                let clean_name = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .is_some_and(|stem| stem.ends_with(suffix));
                if !in_export_dir || !clean_name || !path.is_file() {
                    return Err(BusError::Failed {
                        reason: format!(
                            "refusing to delete {}: not a facade export copy in crabby-export/",
                            path.display()
                        ),
                    });
                }
                std::fs::remove_file(&path).map_err(|e| BusError::Failed {
                    reason: format!("delete {}: {e}", path.display()),
                })?;
                Ok(Json::obj(vec![(
                    "deleted",
                    Json::s(path.to_string_lossy()),
                )]))
            }
            _ => Err(no_undo("image_viewer")),
        }
    }
    fn persist(&mut self) -> Result<(), String> {
        // Live hosting: a copied path must survive restart in
        // the same store the clipboard adapter persists.
        match (&self.clipboard, &self.clipboard_store) {
            (Some(clipboard), Some(path)) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create {}: {e}", parent.display()))?;
                    }
                }
                let history = clipboard
                    .lock()
                    .map_err(|_| "clipboard history lock poisoned".to_string())?;
                crabby_clipboard::save_history(&history, path).map(|_| ())
            }
            _ => Ok(()),
        }
    }
}

/// Register the four high-risk adapters.
pub fn register_ttev(registry: &mut crate::bus::Registry, caps: &SuiteCapabilities) {
    registry.register(Box::new(TerminalApp::new(caps)));
    registry.register(Box::new(TaskManagerApp::new(caps)));
    registry.register(Box::new(TextEditorApp::new(caps)));
    registry.register(Box::new(ImageViewerApp::new(caps)));
}

#[cfg(test)]
mod wrong_type_arg_tests {
    use super::*;

    #[test]
    fn task_and_editor_wrong_typed_options_fail_closed() {
        let caps = SuiteCapabilities::default();
        let mut tasks = TaskManagerApp::new(&caps);
        // signal:9 used to plan SIGTERM; raise:"yes" used to
        // raise priority by default.
        for (action, args) in [
            (
                "kill_process",
                Json::obj(vec![
                    ("pid", Json::Num(1.0)),
                    ("expected_name", Json::s("x")),
                    ("signal", Json::Num(9.0)),
                ]),
            ),
            (
                "step_priority",
                Json::obj(vec![
                    ("pid", Json::Num(1.0)),
                    ("expected_name", Json::s("x")),
                    ("raise", Json::s("yes")),
                ]),
            ),
        ] {
            let err = tasks.plan(action, &args).unwrap_err();
            assert_eq!(err.code(), "invalid_input", "{action}");
        }
        let mut editor = TextEditorApp::new(&caps);
        let err = editor
            .call(
                "close_tab",
                &Json::obj(vec![
                    ("tab", Json::Num(0.0)),
                    ("discard_dirty", Json::s("yes")),
                ]),
                true,
                1,
            )
            .err()
            .unwrap();
        assert_eq!(err.code(), "invalid_input");
    }
}
