//! Wasm plugin runtime: loads `.wasm` plugins with TOML manifests,
//! runs their commands in the [`crate::wasm`] sandbox, and exposes a
//! small host ABI under the import module `crabby`.
//!
//! Host ABI (all strings are UTF-8 in the plugin's exported memory;
//! status returns are `0` on success, negative on failure:
//! `-1` permission denied, `-2` invalid argument, `-3` not found /
//! I/O error):
//!
//! - `log(ptr, len)` — append to the plugin log. No capability.
//! - `notify(title_ptr, title_len, body_ptr, body_len) -> i32`
//!   requires `ui.notify`.
//! - `selected_count() -> i32`, `selected_path_len(i) -> i32`,
//!   `selected_path(i, ptr, cap) -> i32` (bytes needed) — the files
//!   the command was invoked on. No capability: the user selected
//!   them for this command.
//! - `current_dir_len() -> i32`, `current_dir(ptr, cap) -> i32`.
//! - `read_dir(ptr, len) -> i32` (entry count) requires `fs.read`;
//!   then `dir_entry_len(i) -> i32`, `dir_entry(i, ptr, cap) -> i32`
//!   (names, folders suffixed with `/`). Paths are scoped: the
//!   canonical target must be the current folder, inside it, or a
//!   selected path / inside a selected folder. Absolute paths
//!   elsewhere (and symlinks escaping the scope) return `-1`.
//! - `set_clipboard(ptr, len) -> i32` requires `clipboard.write`.
//! - `open_path(ptr, len) -> i32` requires `shell.open`, scoped the
//!   same way as `read_dir`; the path must exist and must not be an
//!   executable/script (opening one would run code).
//! - `refresh() -> i32` — ask the app to reload the listing.
//!
//! Capability checks run at call time against the user grant (which
//! is already intersected with the manifest's requested permissions),
//! so a plugin that imports a host function it was not granted gets
//! `-1`, not access. Imports outside `crabby` fail instantiation.
//!
//! Commands are exported as `command_<id>` with `-`/`.` in the id
//! mapped to `_`, signature `() -> ()` or `() -> i32` (nonzero is an
//! error status). An optional `init` export `() -> ()` runs once at
//! load. The plugin must export its memory as `memory` if it uses
//! string arguments.
//!
//! Discovery: `<config>/plugins/<name>/plugin.toml` (+ entry wasm),
//! or flat `<config>/plugins/<name>.toml`.
//!
//! Consent model (deny by default): a plugin is granted **nothing**
//! until the user approves its requested capabilities. Approval (or
//! an explicit denial) is persisted in `grants.toml` in the plugins
//! directory:
//!
//! ```toml
//! [grants]
//! copy-path-plus = ["clipboard.write"]
//! ```
//!
//! [`discover_plugins`] reports plugins with no `grants.toml` entry
//! in [`PluginLoadReport::pending_consent`] and loads them with no
//! capabilities and without running `init`; the app shows a consent
//! prompt listing the requested capabilities, then persists the
//! decision with [`save_plugin_grant`] and applies it via
//! [`WasmPlugin::apply_grant`] (which runs the deferred `init`).
//! A plugin dropped into the folder by another program therefore
//! runs nothing privileged at next startup. An entry with an empty
//! list is a recorded denial and is not re-prompted.

use crate::plugin::{
    Capability, PermissionSet, PluginAction, PluginError, PluginManifest, PluginOutcome,
    PluginRuntime, Result as PluginResult,
};
use crate::wasm::{Caller, FuncType, Import, Instance, Limits, Module, ValType, Value, WasmError};
use foundation::Config;
use std::cell::RefCell;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

pub const HOST_MODULE: &str = "crabby";
const MAX_WASM_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STRING: u32 = 1024 * 1024;
/// Bounds on host-side accumulation per command invocation, so a
/// plugin cannot turn fuel into unbounded host memory (each string
/// argument may be up to `MAX_STRING` bytes).
const MAX_LOG_ENTRIES: usize = 1000;
const MAX_LOG_BYTES: usize = 4096;
const MAX_ACTIONS: usize = 64;
const MAX_ACTION_TEXT_BYTES: usize = 64 * 1024;
const MAX_DIR_ENTRIES: usize = 100_000;

const STATUS_OK: i32 = 0;
const STATUS_DENIED: i32 = -1;
const STATUS_INVALID: i32 = -2;
const STATUS_NOT_FOUND: i32 = -3;

#[derive(Default)]
struct HostState {
    granted: PermissionSet,
    selection: Vec<String>,
    current_dir: String,
    logs: Vec<String>,
    actions: Vec<PluginAction>,
    dir_entries: Vec<String>,
}

impl HostState {
    fn allows(&self, cap: Capability) -> bool {
        self.granted.allows(cap)
    }

    /// Append a log line, truncated to `MAX_LOG_BYTES` (on a char
    /// boundary) and capped at `MAX_LOG_ENTRIES` lines.
    fn push_log(&mut self, msg: String) {
        if self.logs.len() >= MAX_LOG_ENTRIES {
            return;
        }
        let mut msg = crate::accessibility::clean_display_text(&msg, true);
        if msg.len() > MAX_LOG_BYTES {
            // Signal truncation instead of silently cutting.
            let mut end = MAX_LOG_BYTES - '\u{2026}'.len_utf8();
            while !msg.is_char_boundary(end) {
                end -= 1;
            }
            msg.truncate(end);
            msg.push('\u{2026}');
        }
        self.logs.push(msg);
    }

    /// Queue a host effect; `false` when the per-invocation action
    /// budget is exhausted (caller reports `STATUS_INVALID`).
    fn push_action(&mut self, action: PluginAction) -> bool {
        if self.actions.len() >= MAX_ACTIONS {
            return false;
        }
        // Notification text is displayed by the host: strip
        // bidi/format forgery a plugin could use to impersonate
        // system UI. Clipboard/open payloads are data, kept exact.
        let action = match action {
            PluginAction::Notify { title, body } => PluginAction::Notify {
                title: crate::accessibility::clean_display_text(&title, false),
                body: crate::accessibility::clean_display_text(&body, true),
            },
            other => other,
        };
        self.actions.push(action);
        true
    }
}

/// Extensions whose "open with the default handler" means "run this
/// code". `shell.open` consent says "open files with other apps";
/// launching an executable/script the user did not select is a
/// privilege jump, so plugins may not open these at all. (The user
/// opening their own executable in the app is unaffected.)
fn is_executable_path(path: &Path) -> bool {
    const EXEC_EXTS: &[&str] = &[
        "exe",
        "com",
        "bat",
        "cmd",
        "scr",
        "msi",
        "msp",
        "mst",
        "ps1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "wsh",
        "hta",
        "lnk",
        "url",
        "sh",
        "bash",
        "zsh",
        "desktop",
        "app",
        "jar",
        "run",
        "appimage",
        "appx",
        "appxbundle",
        "msix",
        "msixbundle",
        "dmg",
        "pkg",
        "deb",
        "rpm",
        "iso",
        "img",
        "vhd",
        "vhdx",
        "msc",
        "cpl",
        "inf",
        "reg",
        "pif",
        "scf",
        "sct",
        "wsc",
        "chm",
        "gadget",
        "application",
        "xbap",
    ];
    // Windows strips trailing dots/spaces and treats
    // `name.exe:stream` as an alternate data stream of
    // `name.exe`; check the name the OS would actually open.
    // A non-UTF-8 final name (reachable via a symlinked target)
    // cannot be judged by extension: fail closed.
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return path.file_name().is_some();
    };
    let name = name.split(':').next().unwrap_or(name);
    let name = name.trim_end_matches(['.', ' ']);
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    EXEC_EXTS.contains(&ext.to_ascii_lowercase().as_str())
}

/// Resolve a plugin-supplied path inside its allowed scope: the
/// current folder (and below) plus the user's selection (a selected
/// file itself, or below a selected folder). Canonicalization means
/// `..` and symlinks cannot escape. `Err(STATUS_DENIED)` for an
/// existing path outside the scope, `Err(STATUS_NOT_FOUND)` for a
/// path that does not exist.
fn scoped_path(state: &HostState, requested: &str) -> std::result::Result<PathBuf, i32> {
    if requested.is_empty() {
        return Err(STATUS_INVALID);
    }
    // Relative scope roots would resolve against the host
    // process cwd, widening the scope to wherever it was
    // launched from: only absolute roots count.
    let candidate = if Path::new(requested).is_absolute() {
        PathBuf::from(requested)
    } else {
        if !Path::new(&state.current_dir).is_absolute() {
            return Err(STATUS_DENIED);
        }
        PathBuf::from(&state.current_dir).join(requested)
    };
    let mut roots: Vec<PathBuf> = Vec::new();
    if Path::new(&state.current_dir).is_absolute() {
        if let Ok(root) = std::fs::canonicalize(&state.current_dir) {
            roots.push(root);
        }
    }
    for selected in &state.selection {
        if Path::new(selected).is_absolute() {
            if let Ok(root) = std::fs::canonicalize(selected) {
                roots.push(root);
            }
        }
    }
    let canonical = match std::fs::canonicalize(&candidate) {
        Ok(c) => c,
        Err(_) => {
            // Nonexistent path: resolve the longest existing
            // ancestor (handles symlinked temp dirs, e.g. macOS
            // /var -> /private/var) and append the remainder, then
            // deny if that escapes every root (e.g. "/etc" on
            // Windows, where it does not exist), else not-found.
            // Scope probing cannot distinguish outside paths.
            let lexical = normalize_lexical(&candidate);
            let mut ancestor = lexical.as_path();
            let mut suffix: Vec<std::ffi::OsString> = Vec::new();
            let resolved = loop {
                match std::fs::canonicalize(ancestor) {
                    Ok(mut base) => {
                        for part in suffix.iter().rev() {
                            base.push(part);
                        }
                        break base;
                    }
                    Err(_) => match ancestor.parent() {
                        Some(parent) => {
                            if let Some(name) = ancestor.file_name() {
                                suffix.push(name.to_os_string());
                            }
                            ancestor = parent;
                        }
                        None => break lexical.clone(),
                    },
                }
            };
            if roots
                .iter()
                .any(|root| resolved == *root || resolved.starts_with(root))
            {
                return Err(STATUS_NOT_FOUND);
            }
            return Err(STATUS_DENIED);
        }
    };
    if roots
        .iter()
        .any(|root| canonical == *root || canonical.starts_with(root))
    {
        Ok(canonical)
    } else {
        Err(STATUS_DENIED)
    }
}

/// Lexically resolve `.`/`..` without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Result of running one plugin command.
#[derive(Clone, Debug, Default)]
pub struct PluginRun {
    pub outcome: PluginOutcome,
    /// Effects for the app to perform (notify/clipboard/open/refresh),
    /// in call order. Already capability-checked.
    pub actions: Vec<PluginAction>,
    pub logs: Vec<String>,
}

pub struct WasmPlugin {
    runtime: PluginRuntime,
    instance: Instance,
    state: Rc<RefCell<HostState>>,
    source_dir: PathBuf,
    /// `init` has not run yet because consent is still pending; it
    /// runs on the first [`WasmPlugin::apply_grant`].
    init_pending: bool,
}

fn i32s(n: usize) -> FuncType {
    FuncType::new(vec![ValType::I32; n], vec![ValType::I32])
}

fn arg_i32(args: &[Value], i: usize) -> i32 {
    args.get(i).and_then(|v| v.as_i32().ok()).unwrap_or(0)
}

/// Read a (ptr, len) string argument; `None` on bad bounds/UTF-8 or
/// oversize.
fn read_arg(caller: &Caller, args: &[Value], at: usize) -> Option<String> {
    let ptr = arg_i32(args, at) as u32;
    let len = arg_i32(args, at + 1) as u32;
    if len > MAX_STRING {
        return None;
    }
    caller.read_string(ptr, len).ok()
}

/// Write `text` into plugin memory at (ptr, cap); returns bytes
/// needed (which may exceed cap, in which case nothing is written
/// beyond cap and the plugin should retry with a bigger buffer).
fn write_arg(caller: &mut Caller, args: &[Value], at: usize, text: &str) -> i32 {
    let ptr = arg_i32(args, at) as u32;
    let cap = arg_i32(args, at + 1).max(0) as usize;
    let bytes = text.as_bytes();
    let n = bytes.len().min(cap);
    if caller.write(ptr, &bytes[..n]).is_err() {
        return STATUS_INVALID;
    }
    bytes.len() as i32
}

fn host_imports(state: &Rc<RefCell<HostState>>) -> Vec<Import> {
    let mut imports = Vec::new();
    let mut add =
        |name: &str,
         ty: FuncType,
         f: Box<dyn FnMut(&mut Caller, &[Value]) -> crate::wasm::Result<Vec<Value>>>| {
            imports.push(Import {
                module: HOST_MODULE.to_string(),
                name: name.to_string(),
                kind: crate::wasm::ImportKind::Func(ty, f),
            });
        };
    {
        let st = state.clone();
        add(
            "log",
            FuncType::new(vec![ValType::I32, ValType::I32], vec![]),
            Box::new(move |caller, args| {
                if let Some(msg) = read_arg(caller, args, 0) {
                    st.borrow_mut().push_log(msg);
                }
                Ok(vec![])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "notify",
            i32s(4),
            Box::new(move |caller, args| {
                let mut s = st.borrow_mut();
                if !s.allows(Capability::UiNotify) {
                    return Ok(vec![Value::I32(STATUS_DENIED)]);
                }
                let (Some(title), Some(body)) =
                    (read_arg(caller, args, 0), read_arg(caller, args, 2))
                else {
                    return Ok(vec![Value::I32(STATUS_INVALID)]);
                };
                if title.len() + body.len() > MAX_ACTION_TEXT_BYTES
                    || !s.push_action(PluginAction::Notify { title, body })
                {
                    return Ok(vec![Value::I32(STATUS_INVALID)]);
                }
                Ok(vec![Value::I32(STATUS_OK)])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "selected_count",
            FuncType::new(vec![], vec![ValType::I32]),
            Box::new(move |_caller, _args| {
                Ok(vec![Value::I32(st.borrow().selection.len() as i32)])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "selected_path_len",
            i32s(1),
            Box::new(move |_caller, args| {
                let s = st.borrow();
                let idx = arg_i32(args, 0);
                let len = usize::try_from(idx)
                    .ok()
                    .and_then(|i| s.selection.get(i))
                    .map_or(STATUS_INVALID, |p| p.len() as i32);
                Ok(vec![Value::I32(len)])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "selected_path",
            i32s(3),
            Box::new(move |caller, args| {
                let idx = arg_i32(args, 0);
                let text = {
                    let s = st.borrow();
                    usize::try_from(idx)
                        .ok()
                        .and_then(|i| s.selection.get(i).cloned())
                };
                match text {
                    Some(text) => Ok(vec![Value::I32(write_arg(caller, args, 1, &text))]),
                    None => Ok(vec![Value::I32(STATUS_INVALID)]),
                }
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "current_dir_len",
            FuncType::new(vec![], vec![ValType::I32]),
            Box::new(move |_caller, _args| {
                Ok(vec![Value::I32(st.borrow().current_dir.len() as i32)])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "current_dir",
            i32s(2),
            Box::new(move |caller, args| {
                let text = st.borrow().current_dir.clone();
                Ok(vec![Value::I32(write_arg(caller, args, 0, &text))])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "read_dir",
            i32s(2),
            Box::new(move |caller, args| {
                let mut s = st.borrow_mut();
                if !s.allows(Capability::FsRead) {
                    return Ok(vec![Value::I32(STATUS_DENIED)]);
                }
                let Some(path) = read_arg(caller, args, 0) else {
                    return Ok(vec![Value::I32(STATUS_INVALID)]);
                };
                let full = match scoped_path(&s, &path) {
                    Ok(full) => full,
                    Err(status) => return Ok(vec![Value::I32(status)]),
                };
                match std::fs::read_dir(&full) {
                    Ok(entries) => {
                        let mut names: Vec<String> = entries
                            .flatten()
                            .take(MAX_DIR_ENTRIES)
                            .map(|e| {
                                let mut name = e.file_name().to_string_lossy().into_owned();
                                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                                    name.push('/');
                                }
                                name
                            })
                            .collect();
                        names.sort();
                        let count = names.len() as i32;
                        s.dir_entries = names;
                        Ok(vec![Value::I32(count)])
                    }
                    Err(_) => Ok(vec![Value::I32(STATUS_NOT_FOUND)]),
                }
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "dir_entry_len",
            i32s(1),
            Box::new(move |_caller, args| {
                let s = st.borrow();
                let idx = arg_i32(args, 0);
                let len = usize::try_from(idx)
                    .ok()
                    .and_then(|i| s.dir_entries.get(i))
                    .map_or(STATUS_INVALID, |p| p.len() as i32);
                Ok(vec![Value::I32(len)])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "dir_entry",
            i32s(3),
            Box::new(move |caller, args| {
                let idx = arg_i32(args, 0);
                let text = {
                    let s = st.borrow();
                    usize::try_from(idx)
                        .ok()
                        .and_then(|i| s.dir_entries.get(i).cloned())
                };
                match text {
                    Some(text) => Ok(vec![Value::I32(write_arg(caller, args, 1, &text))]),
                    None => Ok(vec![Value::I32(STATUS_INVALID)]),
                }
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "set_clipboard",
            i32s(2),
            Box::new(move |caller, args| {
                let mut s = st.borrow_mut();
                if !s.allows(Capability::ClipboardWrite) {
                    return Ok(vec![Value::I32(STATUS_DENIED)]);
                }
                let Some(text) = read_arg(caller, args, 0) else {
                    return Ok(vec![Value::I32(STATUS_INVALID)]);
                };
                if text.len() > MAX_ACTION_TEXT_BYTES
                    || !s.push_action(PluginAction::SetClipboard { text })
                {
                    return Ok(vec![Value::I32(STATUS_INVALID)]);
                }
                Ok(vec![Value::I32(STATUS_OK)])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "open_path",
            i32s(2),
            Box::new(move |caller, args| {
                let mut s = st.borrow_mut();
                if !s.allows(Capability::ShellOpen) {
                    return Ok(vec![Value::I32(STATUS_DENIED)]);
                }
                let Some(path) = read_arg(caller, args, 0) else {
                    return Ok(vec![Value::I32(STATUS_INVALID)]);
                };
                let scoped = match scoped_path(&s, &path) {
                    Ok(scoped) => scoped,
                    Err(status) => return Ok(vec![Value::I32(status)]),
                };
                if is_executable_path(&scoped) {
                    return Ok(vec![Value::I32(STATUS_DENIED)]);
                }
                if !s.push_action(PluginAction::OpenPath {
                    path: scoped.display().to_string(),
                }) {
                    return Ok(vec![Value::I32(STATUS_INVALID)]);
                }
                Ok(vec![Value::I32(STATUS_OK)])
            }),
        );
    }
    {
        let st = state.clone();
        add(
            "refresh",
            FuncType::new(vec![], vec![ValType::I32]),
            Box::new(move |_caller, _args| {
                let ok = st.borrow_mut().push_action(PluginAction::RefreshListing);
                Ok(vec![Value::I32(if ok {
                    STATUS_OK
                } else {
                    STATUS_INVALID
                })])
            }),
        );
    }
    imports
}

impl WasmPlugin {
    /// Instantiate a plugin from its manifest and wasm bytes. The
    /// grant is intersected with the manifest's requested
    /// permissions. Runs the optional `init` export.
    pub fn load(
        manifest: PluginManifest,
        wasm_bytes: &[u8],
        granted: PermissionSet,
        source_dir: PathBuf,
    ) -> PluginResult<WasmPlugin> {
        Self::load_inner(manifest, wasm_bytes, granted, source_dir, true)
    }

    fn load_inner(
        manifest: PluginManifest,
        wasm_bytes: &[u8],
        granted: PermissionSet,
        source_dir: PathBuf,
        run_init: bool,
    ) -> PluginResult<WasmPlugin> {
        let runtime = PluginRuntime::new(manifest, granted);
        let state = Rc::new(RefCell::new(HostState {
            granted: runtime.granted().clone(),
            ..HostState::default()
        }));
        let module =
            Rc::new(Module::parse(wasm_bytes).map_err(|e| PluginError::Host(e.to_string()))?);
        let mut instance = Instance::instantiate(module, host_imports(&state), Limits::default())
            .map_err(|e| PluginError::Host(e.to_string()))?;
        let has_init = instance.module().exported_func_type("init").is_some();
        if run_init && has_init {
            instance
                .call_export("init", &[])
                .map_err(|e| PluginError::Host(format!("init failed: {e}")))?;
        }
        Ok(WasmPlugin {
            runtime,
            instance,
            state,
            source_dir,
            init_pending: has_init && !run_init,
        })
    }

    /// Apply a user-approved grant (intersected with the manifest's
    /// requests) and run the deferred `init` export, if any. This is
    /// the consent-prompt approval path; call
    /// [`save_plugin_grant`] first so the decision persists.
    pub fn apply_grant(&mut self, granted: PermissionSet) -> PluginResult<()> {
        self.runtime.set_granted(granted);
        self.state.borrow_mut().granted = self.runtime.granted().clone();
        if self.init_pending {
            self.init_pending = false;
            self.instance
                .call_export("init", &[])
                .map_err(|e| PluginError::Host(format!("init failed: {e}")))?;
        }
        Ok(())
    }

    pub fn init_pending(&self) -> bool {
        self.init_pending
    }

    pub fn manifest(&self) -> &PluginManifest {
        self.runtime.manifest()
    }

    pub fn granted(&self) -> &PermissionSet {
        self.runtime.granted()
    }

    pub fn source_dir(&self) -> &Path {
        &self.source_dir
    }

    /// Export name for a command id (`command_<id>`, `-`/`.` -> `_`).
    pub fn command_export(command_id: &str) -> String {
        let sanitized: String = command_id
            .chars()
            .map(|c| if c == '-' || c == '.' { '_' } else { c })
            .collect();
        format!("command_{sanitized}")
    }

    /// Run a command in the sandbox. Capability requirements are
    /// checked before any plugin code runs; host calls re-check the
    /// grant at call time.
    pub fn invoke(
        &mut self,
        command_id: &str,
        selection: Vec<String>,
        current_dir: &str,
    ) -> PluginResult<PluginRun> {
        // Scope roots must be absolute: a relative current dir
        // or selection would resolve against the host cwd.
        if (!current_dir.is_empty() && !Path::new(current_dir).is_absolute())
            || selection.iter().any(|s| !Path::new(s).is_absolute())
        {
            return Err(PluginError::Host(
                "plugin scope paths must be absolute".into(),
            ));
        }
        self.runtime.check_command(command_id, selection.clone())?;
        {
            let mut s = self.state.borrow_mut();
            s.selection = selection;
            s.current_dir = current_dir.to_string();
            s.logs.clear();
            s.actions.clear();
            s.dir_entries.clear();
        }
        let export = Self::command_export(command_id);
        let ty = self
            .instance
            .module()
            .exported_func_type(&export)
            .cloned()
            .ok_or_else(|| {
                PluginError::Host(format!(
                    "plugin {} does not export {export}",
                    self.manifest().id
                ))
            })?;
        if !ty.params.is_empty() || !(ty.results.is_empty() || ty.results == [ValType::I32]) {
            return Err(PluginError::Host(format!(
                "{export} must be () -> () or () -> i32"
            )));
        }
        let result = self.instance.call_export(&export, &[]);
        let (logs, actions) = {
            let mut s = self.state.borrow_mut();
            (std::mem::take(&mut s.logs), std::mem::take(&mut s.actions))
        };
        let values = result.map_err(|e| match e {
            WasmError::Trap(m) => PluginError::Host(format!("plugin trapped: {m}")),
            other => PluginError::Host(other.to_string()),
        })?;
        if let Some(Value::I32(status)) = values.first() {
            if *status != 0 {
                return Err(PluginError::Host(format!(
                    "command {command_id} returned status {status}"
                )));
            }
        }
        let message = actions.iter().find_map(|a| match a {
            PluginAction::Notify { title, body } => Some(if body.is_empty() {
                title.clone()
            } else {
                format!("{title}: {body}")
            }),
            _ => None,
        });
        Ok(PluginRun {
            outcome: PluginOutcome {
                message,
                clipboard_text: None,
            },
            actions,
            logs,
        })
    }
}

/// A discovered plugin whose requested capabilities have no
/// recorded user decision yet. It is loaded with no capabilities
/// (and `init` deferred) until the app prompts and persists a
/// decision via [`save_plugin_grant`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPluginConsent {
    pub id: String,
    pub name: String,
    pub version: String,
    pub requested: PermissionSet,
    pub source_dir: PathBuf,
}

/// Outcome of scanning a plugins directory.
#[derive(Default)]
pub struct PluginLoadReport {
    pub plugins: Vec<WasmPlugin>,
    pub errors: Vec<String>,
    pub pending_consent: Vec<PendingPluginConsent>,
}

/// Persist a consent decision for `plugin_id` in
/// `<dir>/grants.toml`, preserving other plugins' entries. An empty
/// `granted` records an explicit denial (not re-prompted). Note the
/// file is rewritten, so hand-written comments in it are lost.
pub fn save_plugin_grant(
    dir: &Path,
    plugin_id: &str,
    granted: &PermissionSet,
) -> std::io::Result<()> {
    // Same alphabet the manifest parser enforces for plugin ids.
    // This is a public entry point, so re-check here: an unchecked id
    // containing a quote or newline would inject arbitrary entries
    // into grants.toml (granting capabilities to other plugins).
    if !crate::plugin::valid_id(plugin_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid plugin id: {plugin_id:?}"),
        ));
    }
    // A present-but-unreadable/corrupt grants file must not be
    // silently clobbered, losing every recorded decision.
    let mut grants = match load_grants(dir) {
        Some(grants) => grants,
        None if dir.join("grants.toml").exists() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "grants.toml exists but could not be parsed; refusing to overwrite it",
            ));
        }
        None => Default::default(),
    };
    grants.insert(plugin_id.to_string(), granted.clone());
    let mut ids: Vec<&String> = grants.keys().collect();
    ids.sort();
    let mut text = String::from(
        "# CrabbyFiles plugin capability grants (user consent decisions).\n[grants]\n",
    );
    for id in ids {
        let caps: Vec<String> = grants[id]
            .iter()
            .map(|cap| format!("\"{}\"", cap.as_str()))
            .collect();
        // Plugin ids are [a-z0-9._-]; quote the key so dotted ids
        // stay a single key instead of a nested table.
        text.push_str(&format!("\"{id}\" = [{}]\n", caps.join(", ")));
    }
    std::fs::create_dir_all(dir)?;
    // Write via a temp file + rename, never through the destination
    // path itself: a `grants.toml` symlink planted in the plugins
    // directory must not redirect this write onto an arbitrary file
    // (rename replaces the symlink, it does not follow it). The temp
    // name is pid-unique; a stale one from a crashed save is simply
    // overwritten.
    let tmp = dir.join(format!(".grants.toml.tmp-{}", std::process::id()));
    let write_tmp = || -> std::io::Result<()> {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // Consent decisions are the user's security state.
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write_tmp() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, dir.join("grants.toml")) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn load_grants(dir: &Path) -> Option<std::collections::HashMap<String, PermissionSet>> {
    let path = dir.join("grants.toml");
    // A symlinked grants file is never followed (its target is
    // not consent state, and save replaces the link itself):
    // treat as no recorded decisions.
    if std::fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Some(Default::default());
    }
    // Bounded regular-file read: a planted FIFO/device/oversize
    // file must not block or balloon startup.
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    if text.len() > 1024 * 1024 {
        return None;
    }
    let config = Config::parse(&text).ok()?;
    // Shape is exact: unknown top-level keys or a non-table
    // `grants` value is corrupt consent state (None), so a save
    // refuses to clobber it instead of silently dropping it.
    // An absent/empty file is simply no recorded decisions.
    if config.keys().iter().any(|k| *k != "grants") {
        return None;
    }
    let mut grants = std::collections::HashMap::new();
    if let Some(value) = config.get("grants") {
        let table = value.as_table()?;
        for (id, value) in table {
            // Invalid ids are dropped, never re-emitted on the
            // next save (where a crafted key could inject
            // entries for other plugins). A malformed entry
            // (non-array, non-string, unknown capability) is
            // not a recorded decision at all: omit it so consent
            // stays pending instead of running inert/partial.
            if !crate::plugin::valid_id(id) {
                continue;
            }
            let Some(items) = value.as_array() else {
                continue;
            };
            let mut caps = Vec::new();
            let mut well_formed = true;
            for item in items {
                match item.as_str().and_then(Capability::parse) {
                    Some(cap) if !caps.contains(&cap) => caps.push(cap),
                    // Duplicate or unknown capability: not a
                    // recorded decision.
                    _ => {
                        well_formed = false;
                        break;
                    }
                }
            }
            if well_formed {
                grants.insert(id.clone(), PermissionSet::from_caps(caps));
            }
        }
    }
    Some(grants)
}

fn load_one(
    manifest_path: &Path,
    grants: &Option<std::collections::HashMap<String, PermissionSet>>,
) -> PluginResult<(WasmPlugin, Option<PendingPluginConsent>)> {
    let manifest_meta = std::fs::metadata(manifest_path)
        .map_err(|e| PluginError::Host(format!("{}: {e}", manifest_path.display())))?;
    if !manifest_meta.is_file() || manifest_meta.len() > 256 * 1024 {
        return Err(PluginError::Host(format!(
            "{}: manifest is not a bounded regular file",
            manifest_path.display()
        )));
    }
    let text = std::fs::read_to_string(manifest_path)
        .map_err(|e| PluginError::Host(format!("{}: {e}", manifest_path.display())))?;
    if text.len() > 256 * 1024 {
        return Err(PluginError::Host(format!(
            "{}: manifest too large",
            manifest_path.display()
        )));
    }
    let manifest = PluginManifest::parse(&text)?;
    let dir = manifest_path
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let entry = manifest
        .entry
        .clone()
        .unwrap_or_else(|| "plugin.wasm".into());
    let entry_path = Path::new(&entry);
    // The entry must stay inside the plugin directory.
    if entry_path.is_absolute()
        || entry_path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(PluginError::InvalidManifest(format!(
            "entry path escapes plugin directory: {entry}"
        )));
    }
    let wasm_path = dir.join(entry_path);
    // Canonical containment: a symlinked entry (or symlinked
    // subdir) must not load wasm from outside the plugin dir.
    let canonical_dir = std::fs::canonicalize(&dir)
        .map_err(|e| PluginError::Host(format!("{}: {e}", dir.display())))?;
    let canonical_wasm = std::fs::canonicalize(&wasm_path)
        .map_err(|e| PluginError::Host(format!("{}: {e}", wasm_path.display())))?;
    if !canonical_wasm.starts_with(&canonical_dir) {
        return Err(PluginError::InvalidManifest(format!(
            "entry path escapes plugin directory: {entry}"
        )));
    }
    let meta = std::fs::metadata(&canonical_wasm)
        .map_err(|e| PluginError::Host(format!("{}: {e}", wasm_path.display())))?;
    if !meta.is_file() || meta.len() > MAX_WASM_BYTES {
        return Err(PluginError::Host(format!(
            "{}: wasm file too large or not a regular file",
            wasm_path.display()
        )));
    }
    let bytes = std::fs::read(&canonical_wasm)
        .map_err(|e| PluginError::Host(format!("{}: {e}", wasm_path.display())))?;
    if bytes.len() as u64 > MAX_WASM_BYTES {
        return Err(PluginError::Host(format!(
            "{}: wasm file too large",
            wasm_path.display()
        )));
    }
    // Deny by default: only a recorded grants.toml entry grants
    // anything. No entry + requested capabilities = pending consent,
    // loaded inert (no caps, init deferred).
    let recorded = grants
        .as_ref()
        .and_then(|grants| grants.get(&manifest.id).cloned());
    let pending = if recorded.is_none() && !manifest.permissions.is_empty() {
        Some(PendingPluginConsent {
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            requested: manifest.permissions.clone(),
            source_dir: dir.clone(),
        })
    } else {
        None
    };
    let run_init = pending.is_none();
    let granted = recorded.unwrap_or_default();
    let plugin = WasmPlugin::load_inner(manifest, &bytes, granted, dir, run_init)?;
    Ok((plugin, pending))
}

/// Scan a plugins directory: `<dir>/<name>/plugin.toml` subfolders
/// and flat `<dir>/<name>.toml` manifests. Missing directory is an
/// empty report, not an error.
pub fn discover_plugins(dir: &Path) -> PluginLoadReport {
    let mut report = PluginLoadReport::default();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return report;
    };
    let grants = load_grants(dir);
    let mut manifests: Vec<PathBuf> = Vec::new();
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            let manifest = path.join("plugin.toml");
            if manifest.is_file() {
                manifests.push(manifest);
            }
        } else if path.extension().is_some_and(|e| e == "toml")
            && path.file_name().is_some_and(|n| n != "grants.toml")
        {
            manifests.push(path);
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for manifest_path in manifests {
        match load_one(&manifest_path, &grants) {
            Ok((plugin, pending)) => {
                let id = plugin.manifest().id.clone();
                if seen.contains(&id) {
                    report
                        .errors
                        .push(format!("duplicate plugin id skipped: {id}"));
                } else {
                    seen.push(id);
                    report.plugins.push(plugin);
                    if let Some(pending) = pending {
                        report.pending_consent.push(pending);
                    }
                }
            }
            Err(e) => report
                .errors
                .push(format!("{}: {e}", manifest_path.display())),
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm::testkit::*;

    fn const_i32(v: i32) -> Vec<u8> {
        let mut out = vec![0x41];
        out.extend(leb_i(v as i64));
        out
    }

    /// Hand-assembled plugin: imports the host ABI, exports
    /// command_hello / command_peek / command_escape / command_crash.
    fn test_plugin_wasm() -> Vec<u8> {
        // types: 0:(i32,i32)->() 1:(i32,i32,i32,i32)->i32 2:()->i32
        //        3:(i32,i32,i32)->i32 4:(i32,i32)->i32
        let types = section(
            1,
            &vec_of(&[
                func_type(&[I32, I32], &[]),
                func_type(&[I32, I32, I32, I32], &[I32]),
                func_type(&[], &[I32]),
                func_type(&[I32, I32, I32], &[I32]),
                func_type(&[I32, I32], &[I32]),
            ]),
        );
        let import = |name_str: &str, ty: u8| {
            let mut out = name("crabby");
            out.extend(name(name_str));
            out.extend([0, ty]);
            out
        };
        let imports = section(
            2,
            &vec_of(&[
                import("log", 0),            // 0
                import("notify", 1),         // 1
                import("selected_count", 2), // 2
                import("selected_path", 3),  // 3
                import("read_dir", 4),       // 4
                import("set_clipboard", 4),  // 5
            ]),
        );
        let funcs = section(3, &vec_of(&[vec![2], vec![2], vec![2], vec![2]]));
        let mem = section(5, &vec_of(&[vec![0, 1]]));
        let exports = section(
            7,
            &vec_of(&[
                export("memory", 2, 0),
                export("command_hello", 0, 6),
                export("command_peek", 0, 7),
                export("command_escape", 0, 8),
                export("command_crash", 0, 9),
            ]),
        );
        let mut hello = Vec::new();
        hello.extend(const_i32(0));
        hello.extend(const_i32(17));
        hello.extend([0x10, 0]); // log("hello from plugin")
        hello.extend(const_i32(32));
        hello.extend(const_i32(5));
        hello.extend(const_i32(48));
        hello.extend(const_i32(4));
        hello.extend([0x10, 1, 0x1a]); // notify("Title", "Body"); drop
        hello.extend([0x10, 2]); // selected_count
        hello.extend([0x04, 0x40]); // if
        hello.extend(const_i32(0));
        hello.extend(const_i32(200));
        hello.extend(const_i32(100));
        hello.extend([0x10, 3, 0x21, 0]); // len = selected_path(0, 200, 100)
        hello.extend(const_i32(200));
        hello.extend([0x20, 0, 0x10, 5, 0x1a]); // set_clipboard(200, len); drop
        hello.extend([0x0b]); // end if
        hello.extend(const_i32(0));
        hello.push(0x0b);
        let hello = code(&[(1, I32)], &hello);

        // peek: status = read_dir(".", 1); return status if negative
        let mut peek = Vec::new();
        peek.extend(const_i32(64));
        peek.extend(const_i32(1));
        peek.extend([0x10, 4, 0x21, 0]);
        peek.extend([0x20, 0]);
        peek.extend(const_i32(0));
        peek.extend([0x48, 0x04, 0x7f, 0x20, 0, 0x05]);
        peek.extend(const_i32(0));
        peek.extend([0x0b, 0x0b]);
        let peek = code(&[(1, I32)], &peek);

        // escape: set_clipboard("secret") without declaring the
        // command requirement; call-time check must deny it.
        let mut escape = Vec::new();
        escape.extend(const_i32(80));
        escape.extend(const_i32(6));
        escape.extend([0x10, 5, 0x21, 0]);
        escape.extend([0x20, 0]);
        escape.extend(const_i32(0));
        escape.extend([0x48, 0x04, 0x7f, 0x20, 0, 0x05]);
        escape.extend(const_i32(0));
        escape.extend([0x0b, 0x0b]);
        let escape = code(&[(1, I32)], &escape);

        let mut crash = const_i32(1_000_000);
        crash.extend([0x2d, 0, 0, 0x1a]); // i32.load8_u; drop
        crash.extend(const_i32(0));
        crash.push(0x0b);
        let crash = code(&[], &crash);

        let codes = section(10, &vec_of(&[hello, peek, escape, crash]));
        let data = |offset: i32, bytes: &[u8]| {
            let mut out = vec![0];
            out.extend(const_i32(offset));
            out.push(0x0b);
            out.extend(leb_u(bytes.len() as u64));
            out.extend_from_slice(bytes);
            out
        };
        let datas = section(
            11,
            &vec_of(&[
                data(0, b"hello from plugin"),
                data(32, b"Title"),
                data(48, b"Body"),
                data(64, b"."),
                data(80, b"secret"),
            ]),
        );
        module(&[types, imports, funcs, mem, exports, codes, datas])
    }

    const MANIFEST: &str = r#"
[plugin]
id = "test-plugin"
name = "Test Plugin"
version = "0.1.0"
entry = "plugin.wasm"
permissions = ["ui.notify", "clipboard.write", "fs.read"]

[command.hello]
title = "Hello"
requires = ["ui.notify", "clipboard.write"]

[command.peek]
title = "Peek"
requires = ["fs.read"]

[command.escape]
title = "Escape"

[command.crash]
title = "Crash"
"#;

    fn load(granted: PermissionSet) -> WasmPlugin {
        let manifest = PluginManifest::parse(MANIFEST).unwrap();
        WasmPlugin::load(manifest, &test_plugin_wasm(), granted, PathBuf::from(".")).unwrap()
    }

    #[test]
    fn command_runs_with_host_calls() {
        let mut plugin = load(PermissionSet::from_caps([
            Capability::UiNotify,
            Capability::ClipboardWrite,
            Capability::FsRead,
        ]));
        let dir = std::env::temp_dir();
        let run = plugin
            .invoke(
                "hello",
                vec!["/tmp/a.txt".to_string()],
                &dir.display().to_string(),
            )
            .unwrap();
        assert_eq!(run.logs, vec!["hello from plugin".to_string()]);
        assert_eq!(run.outcome.message.as_deref(), Some("Title: Body"));
        assert!(run.actions.contains(&PluginAction::Notify {
            title: "Title".into(),
            body: "Body".into(),
        }));
        // Selected path round-tripped through plugin memory into the
        // clipboard action.
        assert!(run.actions.contains(&PluginAction::SetClipboard {
            text: "/tmp/a.txt".into(),
        }));
        // read_dir granted: peek succeeds.
        plugin
            .invoke("peek", vec![], &dir.display().to_string())
            .unwrap();
    }

    #[test]
    fn sandbox_denies_ungranted_capabilities() {
        // Only notifications granted.
        let mut plugin = load(PermissionSet::from_caps([Capability::UiNotify]));
        // hello requires clipboard.write: blocked before running.
        let err = plugin.invoke("hello", vec![], "/tmp");
        assert!(
            matches!(err, Err(PluginError::PermissionDenied { .. })),
            "{err:?}"
        );
        // peek requires fs.read: blocked before running.
        let err = plugin.invoke("peek", vec![], "/tmp");
        assert!(
            matches!(err, Err(PluginError::PermissionDenied { .. })),
            "{err:?}"
        );
        // escape declares no requirement but calls set_clipboard:
        // the call-time check denies it (status -1 surfaces as error).
        let err = plugin.invoke("escape", vec![], "/tmp");
        assert!(
            matches!(&err, Err(PluginError::Host(m)) if m.contains("status -1")),
            "{err:?}"
        );
        // Out-of-bounds memory access traps, host survives.
        let err = plugin.invoke("crash", vec![], "/tmp");
        assert!(
            matches!(&err, Err(PluginError::Host(m)) if m.contains("trapped")),
            "{err:?}"
        );
    }

    #[test]
    fn unknown_imports_rejected() {
        // Same module but importing env.evil instead of crabby.log.
        let mut bytes = test_plugin_wasm();
        let pos = bytes.windows(6).position(|w| w == b"crabby").unwrap();
        bytes[pos..pos + 6].copy_from_slice(b"env\0\0\0");
        // Fix the name length prefix (6 -> 3) before "env".
        bytes[pos - 1] = 3;
        let manifest = PluginManifest::parse(MANIFEST).unwrap();
        let result = WasmPlugin::load(manifest, &bytes, PermissionSet::new(), PathBuf::from("."));
        assert!(result.is_err());
    }

    #[test]
    fn discovery_with_grants_file() {
        let root = std::env::temp_dir().join(format!("crabby-plugin-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let plugin_dir = root.join("test-plugin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), MANIFEST).unwrap();
        std::fs::write(plugin_dir.join("plugin.wasm"), test_plugin_wasm()).unwrap();
        // A broken plugin alongside: reported, not fatal.
        let broken = root.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("plugin.toml"), "not a manifest").unwrap();

        // No grants file: deny by default, consent pending.
        let report = discover_plugins(&root);
        assert_eq!(report.plugins.len(), 1);
        assert_eq!(report.errors.len(), 1);
        assert!(!report.plugins[0].granted().allows(Capability::FsRead));
        assert_eq!(report.pending_consent.len(), 1);
        assert_eq!(report.pending_consent[0].id, "test-plugin");
        assert!(report.pending_consent[0]
            .requested
            .allows(Capability::FsRead));

        // Grants file restricts to ui.notify only; no longer pending.
        std::fs::write(
            root.join("grants.toml"),
            "[grants]\ntest-plugin = [\"ui.notify\"]\n",
        )
        .unwrap();
        let mut report = discover_plugins(&root);
        assert_eq!(report.plugins.len(), 1);
        assert!(report.pending_consent.is_empty());
        assert!(report.plugins[0].granted().allows(Capability::UiNotify));
        assert!(!report.plugins[0].granted().allows(Capability::FsRead));
        let err = report.plugins[0].invoke("peek", vec![], "/tmp");
        assert!(matches!(err, Err(PluginError::PermissionDenied { .. })));

        // Missing directory: empty, no errors.
        let report = discover_plugins(&root.join("nope"));
        assert!(report.plugins.is_empty() && report.errors.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn consent_decision_persists_and_applies() {
        let root =
            std::env::temp_dir().join(format!("crabby-plugin-consent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let plugin_dir = root.join("test-plugin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), MANIFEST).unwrap();
        std::fs::write(plugin_dir.join("plugin.wasm"), test_plugin_wasm()).unwrap();

        // Pending: peek is denied before consent.
        let mut report = discover_plugins(&root);
        assert_eq!(report.pending_consent.len(), 1);
        assert!(report.plugins[0].invoke("peek", vec![], "/tmp").is_err());

        // Approve exactly what was requested; decision persists.
        let requested = report.pending_consent[0].requested.clone();
        save_plugin_grant(&root, "test-plugin", &requested).unwrap();
        report.plugins[0].apply_grant(requested).unwrap();
        let dir = std::env::temp_dir();
        report.plugins[0]
            .invoke("peek", vec![], &dir.display().to_string())
            .unwrap();

        // Reload: grant honored, nothing pending.
        let report = discover_plugins(&root);
        assert!(report.pending_consent.is_empty());
        assert!(report.plugins[0].granted().allows(Capability::FsRead));

        // Recorded denial: empty grant, not re-prompted.
        save_plugin_grant(&root, "test-plugin", &PermissionSet::new()).unwrap();
        let report = discover_plugins(&root);
        assert!(report.pending_consent.is_empty());
        assert!(report.plugins[0].granted().is_empty());

        // Dotted plugin ids round-trip through grants.toml quoting.
        save_plugin_grant(
            &root,
            "my.plugin",
            &PermissionSet::from_caps([Capability::UiNotify]),
        )
        .unwrap();
        let grants = load_grants(&root).unwrap();
        assert!(grants["my.plugin"].allows(Capability::UiNotify));
        assert!(grants.contains_key("test-plugin"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fs_paths_scoped_to_current_dir_and_selection() {
        let root = std::env::temp_dir().join(format!("crabby-plugin-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let current = root.join("current");
        let sub = current.join("sub");
        let outside = root.join("outside");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"s").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, current.join("escape")).unwrap();

        let state = HostState {
            current_dir: current.display().to_string(),
            ..HostState::default()
        };
        assert!(scoped_path(&state, ".").is_ok());
        assert!(scoped_path(&state, "sub").is_ok());
        assert_eq!(scoped_path(&state, ".."), Err(STATUS_DENIED));
        assert_eq!(
            scoped_path(&state, &outside.display().to_string()),
            Err(STATUS_DENIED)
        );
        assert_eq!(scoped_path(&state, "/etc"), Err(STATUS_DENIED));
        #[cfg(unix)]
        assert_eq!(scoped_path(&state, "escape"), Err(STATUS_DENIED));
        assert_eq!(scoped_path(&state, "nope"), Err(STATUS_NOT_FOUND));

        // A user-selected path outside the current folder is in scope.
        let state = HostState {
            current_dir: current.display().to_string(),
            selection: vec![outside.join("secret.txt").display().to_string()],
            ..HostState::default()
        };
        assert!(scoped_path(&state, &outside.join("secret.txt").display().to_string()).is_ok());
        assert_eq!(
            scoped_path(&state, &outside.display().to_string()),
            Err(STATUS_DENIED)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn host_state_accumulation_is_bounded() {
        let mut state = HostState::default();
        state.push_log("x".repeat(MAX_STRING as usize));
        assert_eq!(state.logs.len(), 1);
        assert!(state.logs[0].len() <= MAX_LOG_BYTES);
        for _ in 0..MAX_ACTIONS {
            assert!(state.push_action(PluginAction::RefreshListing));
        }
        assert!(!state.push_action(PluginAction::RefreshListing));
        assert_eq!(state.actions.len(), MAX_ACTIONS);
    }

    #[test]
    fn executable_paths_are_not_openable_by_plugins() {
        for name in ["setup.exe", "run.SH", "x.desktop", "a.ps1", "b.lnk"] {
            assert!(is_executable_path(Path::new(name)), "{name}");
        }
        for name in ["notes.txt", "photo.png", "archive.tar.gz", "README"] {
            assert!(!is_executable_path(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn save_grant_rejects_injected_id_and_symlink_target() {
        let root = std::env::temp_dir().join(format!("crabby-grant-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // TOML injection through the id is refused, nothing written.
        let evil = "x\" = [\"shell.open\"]\n\"y";
        assert!(save_plugin_grant(&root, evil, &PermissionSet::new()).is_err());
        assert!(!root.join("grants.toml").exists());
        // A planted grants.toml symlink must not redirect the write.
        #[cfg(unix)]
        {
            let victim = root.join("victim.txt");
            std::fs::write(&victim, "keep me").unwrap();
            std::os::unix::fs::symlink(&victim, root.join("grants.toml")).unwrap();
            save_plugin_grant(
                &root,
                "test-plugin",
                &PermissionSet::from_caps([Capability::UiNotify]),
            )
            .unwrap();
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
            assert!(!root
                .join("grants.toml")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink());
            let grants = load_grants(&root).unwrap();
            assert!(grants["test-plugin"].allows(Capability::UiNotify));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proof43_grants_malformed_is_not_consent() {
        let root =
            std::env::temp_dir().join(format!("crabby-proof43-grants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let plugin_dir = root.join("test-plugin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), MANIFEST).unwrap();
        std::fs::write(plugin_dir.join("plugin.wasm"), test_plugin_wasm()).unwrap();
        // Malformed grant values are not a recorded decision:
        // consent stays pending instead of init running inert.
        for grants in [
            "[grants]\ntest-plugin = \"ui.notify\"\n",
            "[grants]\ntest-plugin = [\"ui.notify\", \"bogus.cap\"]\n",
            "[grants]\ntest-plugin = [42]\n",
        ] {
            std::fs::write(root.join("grants.toml"), grants).unwrap();
            let report = discover_plugins(&root);
            assert_eq!(report.pending_consent.len(), 1, "{grants}");
            assert!(report.plugins[0].granted().is_empty());
        }
        // A crafted grants key must not inject entries on re-save.
        std::fs::write(
            root.join("grants.toml"),
            "[grants]\n\"x\\\"\\n\\\"victim\\\" = [\\\"network\\\"]\" = [\"ui.notify\"]\n",
        )
        .unwrap();
        // The stricter config parser now rejects the crafted
        // key whole-file (fail-closed): either the re-save is
        // refused with the file untouched, or it succeeds
        // without the injected entry. Never injection.
        let crafted = std::fs::read_to_string(root.join("grants.toml")).unwrap();
        match save_plugin_grant(&root, "test-plugin", &PermissionSet::new()) {
            Ok(()) => {
                let grants = load_grants(&root).unwrap();
                assert!(!grants.contains_key("victim"), "{grants:?}");
            }
            Err(_) => assert_eq!(
                std::fs::read_to_string(root.join("grants.toml")).unwrap(),
                crafted
            ),
        }
        // Corrupt grants file: saving must not silently clobber
        // every recorded decision.
        std::fs::write(root.join("grants.toml"), "not [valid toml").unwrap();
        assert!(save_plugin_grant(&root, "test-plugin", &PermissionSet::new()).is_err());
        assert_eq!(
            std::fs::read_to_string(root.join("grants.toml")).unwrap(),
            "not [valid toml"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proof43_entry_escape_relative_scope_and_exec_names() {
        let root =
            std::env::temp_dir().join(format!("crabby-proof43-entry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let plugin_dir = root.join("p");
        let outside = root.join("outside");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("evil.wasm"), test_plugin_wasm()).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), MANIFEST).unwrap();
        // Entry symlink escaping the plugin directory is refused.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("evil.wasm"), plugin_dir.join("plugin.wasm"))
                .unwrap();
            let report = discover_plugins(&root);
            assert!(report.plugins.is_empty(), "{:?}", report.errors);
            assert_eq!(report.errors.len(), 1);
        }
        // Relative current_dir / selection never resolve via cwd.
        let state = HostState {
            current_dir: "relative/dir".into(),
            selection: vec!["relative/file.txt".into()],
            ..HostState::default()
        };
        assert_eq!(scoped_path(&state, "file.txt"), Err(STATUS_DENIED));
        // Windows-trailing-dot/space and ADS executable spellings.
        for name in [
            "setup.exe.",
            "setup.exe ",
            "setup.exe::$DATA",
            ".exe",
            "run.bat ",
        ] {
            assert!(is_executable_path(Path::new(name)), "{name}");
        }
        // Plugin notify/log text cannot carry bidi forgery, and
        // truncated logs say so.
        let mut state = HostState::default();
        assert!(state.push_action(PluginAction::Notify {
            title: "Safe\u{202e}evil".into(),
            body: "b\u{200b}ody".into(),
        }));
        assert_eq!(
            state.actions[0],
            PluginAction::Notify {
                title: "Safeevil".into(),
                body: "body".into(),
            }
        );
        state.push_log("x".repeat(MAX_LOG_BYTES + 100));
        assert!(state.logs[0].ends_with('\u{2026}'));
        assert!(state.logs[0].len() <= MAX_LOG_BYTES);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proof167_exec_extensions_and_grants_shape() {
        for name in [
            "setup.msi",
            "patch.msp",
            "policy.mst",
            "app.appx",
            "app.msix",
            "disk.dmg",
            "pkg.pkg",
            "pkg.deb",
            "pkg.rpm",
            "image.iso",
            "image.img",
            "tool.msc",
            "panel.cpl",
            "driver.inf",
            "keys.reg",
            "run.pif",
            "show.scf",
            "script.sct",
            "script.wsc",
            "help.chm",
        ] {
            assert!(is_executable_path(Path::new(name)), "{name}");
        }
        for name in ["notes.txt", "photo.png", "archive.tar.gz"] {
            assert!(!is_executable_path(Path::new(name)), "{name}");
        }
        // A grants file whose shape is not the writer's shape is
        // corrupt consent state: load refuses (None) so a save
        // cannot silently clobber it, and duplicate caps are not
        // a recorded decision.
        let root =
            std::env::temp_dir().join(format!("crabby-proof167-grants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        for grants in ["grants = \"ui.notify\"\n", "[other]\nx = 1\n"] {
            std::fs::write(root.join("grants.toml"), grants).unwrap();
            assert!(load_grants(&root).is_none(), "{grants}");
            assert!(save_plugin_grant(&root, "test-plugin", &PermissionSet::new()).is_err());
            assert_eq!(
                std::fs::read_to_string(root.join("grants.toml")).unwrap(),
                grants
            );
        }
        // Duplicate caps: not a recorded decision (consent stays
        // pending), like other malformed entries.
        std::fs::write(
            root.join("grants.toml"),
            "[grants]\ntest-plugin = [\"ui.notify\", \"ui.notify\"]\n",
        )
        .unwrap();
        assert!(!load_grants(&root).unwrap().contains_key("test-plugin"));
        std::fs::write(
            root.join("grants.toml"),
            "# CrabbyFiles plugin capability grants (user consent decisions).\n[grants]\n\"test-plugin\" = [\"ui.notify\"]\n",
        )
        .unwrap();
        assert!(load_grants(&root).unwrap()["test-plugin"].allows(Capability::UiNotify));
        let _ = std::fs::remove_dir_all(&root);
    }
}
