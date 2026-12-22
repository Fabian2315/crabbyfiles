//! App-install execution engine: the pure-Rust counterpart of
//! what `packaging/windows/crabbyfiles.iss` asks Inno Setup to
//! do, implemented so the install logic itself is testable on
//! any OS instead of only inside an ISCC-compiled `setup.exe`
//! (which has still never been compiled in an observed green
//! run; see docs/INSTALLER_VERIFICATION.md — nothing here
//! changes that, and nothing here claims Windows proof).
//!
//! What actually executes, on every OS, with real files:
//! preflight checks, component selection (full/compact/custom,
//! shell opt-in only, core fixed), staged copy with SHA-256
//! verification, a rollback journal with backups of replaced
//! files, crash recovery from an uncommitted journal, the
//! deselect sweep on upgrade, uninstall-manifest generation,
//! and uninstall that removes exactly what the manifest lists
//! (leaving user-added and user-modified files alone unless
//! forced).
//!
//! What is plan-as-data only, honestly gated: Windows registry
//! entries and `.lnk` shortcuts. They are computed, recorded in
//! the uninstall manifest, and reported as
//! [`Gate::PlannedNotApplied`] — this crate has no registry or
//! Shell-Link writer yet, on Windows or anywhere else, and
//! pretending otherwise would be a fake. On Linux, shortcuts
//! are real: `.desktop` files are written when a shortcuts
//! directory is supplied. Distro disk installation is a
//! different thing entirely and still refuses
//! ([`crate::model::InstallPlan::execute_real`]).
//!
//! The component/file/shortcut catalog is parsed from
//! `packaging/suite-apps.tsv`, the single list the `.iss` is
//! checked against, so this engine cannot drift from Inno.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use foundation::crypto::Sha256;

/// The suite catalog, embedded so the shipped binary carries
/// the same list the packaging checkers validate.
pub const SUITE_CATALOG_TSV: &str = include_str!("../../../packaging/suite-apps.tsv");

pub const APP_NAME: &str = "CrabbyFiles";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Same upgrade identity as the `.iss` AppId.
pub const APP_ID: &str = "{8F3A2C41-6D5E-4B7A-9C1D-2E4F6A8B0C12}";
/// Bookkeeping directory inside the install root.
pub const META_DIR: &str = ".crabby-install";
pub const JOURNAL_FILE: &str = "journal.txt";
pub const MANIFEST_FILE: &str = "uninstall-manifest.txt";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOs {
    Windows,
    Linux,
    MacOs,
}

impl TargetOs {
    pub fn host() -> Self {
        if cfg!(windows) {
            TargetOs::Windows
        } else if cfg!(target_os = "macos") {
            TargetOs::MacOs
        } else {
            TargetOs::Linux
        }
    }
    fn exe_suffix(self) -> &'static str {
        match self {
            TargetOs::Windows => ".exe",
            _ => "",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    CurrentUser,
    AllUsers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallType {
    Full,
    Compact,
    Custom,
}

/// Inno-compatible silent-install switches (plus `/DRYRUN`, a
/// documented extension Inno does not have). Parsing is strict:
/// an unknown switch is an error, never silently ignored, so a
/// mistyped winget command fails loudly instead of installing
/// the wrong thing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SilentOptions {
    pub silent: bool,
    pub very_silent: bool,
    pub suppress_msg_boxes: bool,
    pub no_restart: bool,
    pub dry_run: bool,
    pub install_type: Option<InstallType>,
    pub components: Option<Vec<String>>,
    pub tasks: Vec<String>,
    pub dir: Option<PathBuf>,
    pub scope: Scope,
    pub log: Option<PathBuf>,
    /// `/FORCE` (extension): uninstall deletes user-modified
    /// files too.
    pub force: bool,
}

impl Default for SilentOptions {
    fn default() -> Self {
        SilentOptions {
            silent: false,
            very_silent: false,
            suppress_msg_boxes: false,
            no_restart: false,
            dry_run: false,
            install_type: None,
            components: None,
            tasks: Vec::new(),
            dir: None,
            scope: Scope::CurrentUser,
            log: None,
            force: false,
        }
    }
}

impl SilentOptions {
    /// Strict parsing: a repeated switch, conflicting
    /// scope/silence switches, a value on a boolean switch, or
    /// an empty value are refused instead of silently
    /// last-winning — `/DIR=a /DIR=b` must never quietly
    /// retarget an install or uninstall.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut o = SilentOptions::default();
        let mut seen: Vec<&'static str> = Vec::new();
        for arg in args {
            let body = arg
                .strip_prefix('/')
                .or_else(|| arg.strip_prefix("--"))
                .ok_or_else(|| format!("unexpected argument {arg:?} (switches start with /)"))?;
            let (name, value) = match body.split_once('=') {
                // Exactly one wrapping quote pair is the Inno
                // spelling; trim_matches('"') repaired any
                // number of quotes on either end into a value.
                Some((n, v)) => {
                    let v = if v.contains('"') {
                        v.strip_prefix('"')
                            .and_then(|v| v.strip_suffix('"'))
                            .filter(|inner| !inner.contains('"'))
                            .ok_or_else(|| format!("malformed quoted value in /{n} (see --help)"))?
                    } else {
                        v
                    };
                    (n, Some(v.to_string()))
                }
                None => (body, None),
            };
            // Canonical name for repeat detection (aliases share one).
            let canon: &'static str = match name.to_ascii_uppercase().as_str() {
                "SILENT" => "SILENT",
                "VERYSILENT" => "VERYSILENT",
                "SUPPRESSMSGBOXES" => "SUPPRESSMSGBOXES",
                "NORESTART" => "NORESTART",
                "DRYRUN" | "DRY-RUN" => "DRYRUN",
                "FORCE" => "FORCE",
                "CURRENTUSER" => "CURRENTUSER",
                "ALLUSERS" => "ALLUSERS",
                "TYPE" => "TYPE",
                "COMPONENTS" => "COMPONENTS",
                "TASKS" => "TASKS",
                "DIR" => "DIR",
                "LOG" => "LOG",
                other => return Err(format!("unknown switch /{other} (see --help)")),
            };
            if seen.contains(&canon) {
                return Err(format!("repeated switch /{canon} (see --help)"));
            }
            seen.push(canon);
            let need = |v: &Option<String>| match v {
                Some(v) if !v.is_empty() => Ok(v.clone()),
                _ => Err(format!("/{canon} needs a value, e.g. /{canon}=...")),
            };
            let no_value = |v: &Option<String>| match v {
                None => Ok(()),
                Some(_) => Err(format!("/{canon} takes no value (see --help)")),
            };
            match canon {
                "SILENT" => {
                    no_value(&value)?;
                    if seen.contains(&"VERYSILENT") {
                        return Err("/SILENT and /VERYSILENT conflict (pick one)".into());
                    }
                    o.silent = true;
                }
                "VERYSILENT" => {
                    no_value(&value)?;
                    if seen.contains(&"SILENT") {
                        return Err("/SILENT and /VERYSILENT conflict (pick one)".into());
                    }
                    o.silent = true;
                    o.very_silent = true;
                }
                "SUPPRESSMSGBOXES" => {
                    no_value(&value)?;
                    o.suppress_msg_boxes = true;
                }
                "NORESTART" => {
                    no_value(&value)?;
                    o.no_restart = true;
                }
                "DRYRUN" => {
                    no_value(&value)?;
                    o.dry_run = true;
                }
                "FORCE" => {
                    no_value(&value)?;
                    o.force = true;
                }
                "CURRENTUSER" => {
                    no_value(&value)?;
                    if seen.contains(&"ALLUSERS") {
                        return Err("/CURRENTUSER and /ALLUSERS conflict (pick one)".into());
                    }
                    o.scope = Scope::CurrentUser;
                }
                "ALLUSERS" => {
                    no_value(&value)?;
                    if seen.contains(&"CURRENTUSER") {
                        return Err("/CURRENTUSER and /ALLUSERS conflict (pick one)".into());
                    }
                    o.scope = Scope::AllUsers;
                }
                "TYPE" => {
                    let t = match need(&value)?.to_ascii_lowercase().as_str() {
                        "full" => InstallType::Full,
                        "compact" => InstallType::Compact,
                        "custom" => InstallType::Custom,
                        other => {
                            return Err(format!("unknown /TYPE={other} (full|compact|custom)"))
                        }
                    };
                    if o.components.is_some() && t != InstallType::Custom {
                        return Err("/COMPONENTS needs /TYPE=custom (or no /TYPE)".into());
                    }
                    o.install_type = Some(t);
                }
                "COMPONENTS" => {
                    if matches!(o.install_type, Some(t) if t != InstallType::Custom) {
                        return Err("/COMPONENTS needs /TYPE=custom (or no /TYPE)".into());
                    }
                    let list = split_list(&need(&value)?)
                        .ok_or("/COMPONENTS list is malformed (see --help)")?;
                    if list.is_empty() {
                        return Err("/COMPONENTS needs at least one component".into());
                    }
                    if has_duplicate(&list) {
                        return Err("/COMPONENTS lists a component twice".into());
                    }
                    o.components = Some(list);
                    if o.install_type.is_none() {
                        o.install_type = Some(InstallType::Custom);
                    }
                }
                "TASKS" => {
                    let list = split_list(&need(&value)?)
                        .ok_or("/TASKS list is malformed (see --help)")?;
                    if list.is_empty() {
                        return Err("/TASKS needs at least one task".into());
                    }
                    if has_duplicate(&list) {
                        return Err("/TASKS lists a task twice".into());
                    }
                    o.tasks = list;
                }
                "DIR" => o.dir = Some(PathBuf::from(need(&value)?)),
                "LOG" => o.log = Some(PathBuf::from(need(&value)?)),
                _ => unreachable!("canon checked above"),
            }
        }
        Ok(o)
    }

    /// The canonical silent command line for this selection, as
    /// documented for winget in the `.iss` header.
    pub fn to_switches(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.very_silent {
            v.push("/VERYSILENT".into());
        } else if self.silent {
            v.push("/SILENT".into());
        }
        if self.suppress_msg_boxes {
            v.push("/SUPPRESSMSGBOXES".into());
        }
        if self.no_restart {
            v.push("/NORESTART".into());
        }
        if let Some(t) = self.install_type {
            v.push(format!(
                "/TYPE={}",
                match t {
                    InstallType::Full => "full",
                    InstallType::Compact => "compact",
                    InstallType::Custom => "custom",
                }
            ));
        }
        if let Some(c) = &self.components {
            v.push(format!("/COMPONENTS={}", c.join(",")));
        }
        if !self.tasks.is_empty() {
            v.push(format!("/TASKS={}", self.tasks.join(",")));
        }
        v.push(match self.scope {
            Scope::CurrentUser => "/CURRENTUSER".into(),
            Scope::AllUsers => "/ALLUSERS".into(),
        });
        if let Some(d) = &self.dir {
            v.push(format!("/DIR={}", d.display()));
        }
        v
    }
}

fn has_duplicate(list: &[String]) -> bool {
    // Component/task ids are case-insensitive identities on
    // the Windows side: "core,CORE" is one component twice.
    let mut seen = BTreeSet::new();
    list.iter().any(|x| !seen.insert(x.to_ascii_lowercase()))
}

/// Exact comma list: an empty, padded or quoted item is
/// malformed, never trimmed/filtered into a selection the
/// caller did not spell.
fn split_list(s: &str) -> Option<Vec<String>> {
    let items: Vec<String> = s.split(',').map(str::to_string).collect();
    if items
        .iter()
        .any(|x| x.is_empty() || x.trim() != x || x.contains('"'))
    {
        return None;
    }
    Some(items)
}

// ---------------------------------------------------------------- catalog

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadFile {
    /// Path relative to the payload (source) directory.
    pub source_rel: PathBuf,
    /// Path relative to the install root.
    pub dest_rel: PathBuf,
    pub component: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShortcutLocation {
    StartMenu,
    Desktop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shortcut {
    pub name: String,
    pub target_rel: PathBuf,
    pub comment: String,
    pub component: String,
    pub location: ShortcutLocation,
    /// Only created when this task is selected (e.g.
    /// `desktopicon`); `None` means always.
    pub task: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    pub root: String,
    pub subkey: String,
    pub value_name: String,
    /// May contain `{app}`, expanded to the install root.
    pub value_data: String,
    pub task: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AppManifest {
    pub app_name: String,
    pub version: String,
    pub app_id: String,
    pub files: Vec<PayloadFile>,
    pub shortcuts: Vec<Shortcut>,
    pub registry: Vec<RegistryEntry>,
    /// Every selectable component id, parents included.
    pub components: Vec<String>,
}

impl AppManifest {
    /// Build the manifest from the embedded suite catalog for a
    /// target OS, mirroring the `.iss`: core is fixed and
    /// includes the thumbnail DLL on Windows plus license/docs;
    /// apps/tools are per-app components under their group; the
    /// shell layer is the single opt-in `shell` component;
    /// nodisplay rows get no shortcut.
    pub fn from_catalog(target: TargetOs) -> Result<Self, String> {
        Self::from_catalog_tsv(SUITE_CATALOG_TSV, target)
    }

    pub fn from_catalog_tsv(tsv: &str, target: TargetOs) -> Result<Self, String> {
        let mut files = Vec::new();
        let mut shortcuts = Vec::new();
        let mut components = BTreeSet::new();
        components.insert("core".to_string());
        let mut header: Option<Vec<String>> = None;
        let mut seen_ids = BTreeSet::new();
        let mut seen_displays = BTreeSet::new();
        let mut seen_binaries = BTreeSet::new();
        // Bounded like every other catalog load: the embedded
        // catalog is ~40 rows; an unbounded TSV is not a catalog.
        if tsv.len() > 262_144 {
            return Err("suite catalog exceeds 262144 bytes".into());
        }
        // Exact LF grammar (proof166): lines()+trim_end()
        // repaired CRLF/trailing-whitespace rows other catalog
        // consumers parse differently. The embedded catalog
        // ends with a final LF; a missing one is truncated.
        if !tsv.ends_with('\n') || tsv.contains('\r') {
            return Err("suite catalog is not LF-terminated text".into());
        }
        for line in tsv.split('\n') {
            if line.ends_with([' ', '\t']) || line.ends_with('\u{a0}') {
                return Err(format!("catalog line has trailing whitespace: {line:?}"));
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if header.is_none() {
                // The header must name every column the manifest
                // reads, exactly once: a renamed/duplicated
                // column would silently blank a field per row.
                for required in ["id", "binary", "display", "group", "nodisplay", "comment"] {
                    if cols.iter().filter(|c| **c == required).count() != 1 {
                        return Err(format!(
                            "suite catalog header must contain {required:?} exactly once"
                        ));
                    }
                }
                // No unknown or duplicated columns either: an
                // extra column shifts nothing here (fields are
                // read by name) but means the TSV is not the
                // catalog shape every other consumer parses.
                const KNOWN: [&str; 13] = [
                    "id",
                    "binary",
                    "display",
                    "group",
                    "categories",
                    "comment",
                    "nodisplay",
                    "generic",
                    "mimetype",
                    "keywords",
                    "execargs",
                    "package",
                    "terminal",
                ];
                for col in &cols {
                    if !KNOWN.contains(col) || cols.iter().filter(|c| *c == col).count() != 1 {
                        return Err(format!(
                            "suite catalog header has unknown/duplicate column {col:?}"
                        ));
                    }
                }
                header = Some(cols.iter().map(|c| c.to_string()).collect());
                continue;
            }
            if cols.len() != header.as_ref().map_or(0, |h| h.len()) {
                return Err(format!("catalog row column count != header: {line:?}"));
            }
            let get = |name: &str| -> &str {
                header
                    .as_ref()
                    .and_then(|h| h.iter().position(|c| c == name))
                    .and_then(|i| cols.get(i))
                    .copied()
                    .unwrap_or("")
            };
            let (id, binary, display, group) =
                (get("id"), get("binary"), get("display"), get("group"));
            if id.is_empty() || binary.is_empty() {
                return Err(format!("catalog row missing id/binary: {line:?}"));
            }
            // Id/binary become component names and payload paths
            // under the install root (parity with install.sh and
            // stage-suite.sh): plain slugs only, no duplicates,
            // and the closed nodisplay vocabulary. Display names
            // become shortcut file names, so control/path
            // characters refuse here too.
            let slug = |v: &str| {
                !v.is_empty()
                    && v.len() <= 64
                    && v.bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    && !v.ends_with('-')
                    && !v.contains("--")
                    && v.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            };
            if !slug(id) || !slug(binary) {
                return Err(format!(
                    "catalog row has unsafe id/binary {id:?}/{binary:?}"
                ));
            }
            if !seen_ids.insert(id.to_string()) {
                return Err(format!("catalog has duplicate id {id:?}"));
            }
            if !seen_binaries.insert(binary.to_string()) {
                return Err(format!("catalog has duplicate binary {binary:?}"));
            }
            if !matches!(get("nodisplay"), "true" | "false") {
                return Err(format!(
                    "catalog row {id}: bad nodisplay {:?}",
                    get("nodisplay")
                ));
            }
            // Shortcut file name: no path/control chars, no
            // leading/trailing dot or space, no Windows device
            // names, and unique case-insensitively (two rows
            // sharing a display would fight over one shortcut).
            let stem = display.split('.').next().unwrap_or("");
            if display.is_empty()
                || display.trim() != display
                || display.starts_with('.')
                || display.ends_with('.')
                || display.chars().any(|c| {
                    c.is_control()
                        || crate::model::is_format_char(c)
                        || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                })
                || matches!(
                    stem.to_ascii_uppercase().as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
                || get("comment")
                    .chars()
                    .any(|c| c.is_control() || crate::model::is_format_char(c))
            {
                return Err(format!("catalog row {id}: unsafe display name"));
            }
            if !seen_displays.insert(display.to_ascii_lowercase()) {
                return Err(format!("catalog has duplicate display {display:?}"));
            }
            let component = match group {
                "core" => "core".to_string(),
                "shell" => "shell".to_string(),
                "apps" | "tools" => format!("{group}\\{}", id.replace('-', "_")),
                other => return Err(format!("catalog row {id}: unknown group {other:?}")),
            };
            if group == "apps" || group == "tools" {
                components.insert(group.to_string());
            }
            components.insert(component.clone());
            let exe = format!("{binary}{}", target.exe_suffix());
            files.push(PayloadFile {
                source_rel: PathBuf::from(&exe),
                dest_rel: PathBuf::from(&exe),
                component: component.clone(),
            });
            if get("nodisplay") != "true" {
                shortcuts.push(Shortcut {
                    name: display.to_string(),
                    target_rel: PathBuf::from(&exe),
                    comment: get("comment").to_string(),
                    component,
                    location: ShortcutLocation::StartMenu,
                    task: None,
                });
            }
        }
        if files.is_empty() {
            return Err("suite catalog parsed to zero files".into());
        }
        // Core extras, as in the .iss [Files] core entries.
        if target == TargetOs::Windows {
            files.push(PayloadFile {
                source_rel: PathBuf::from("crabby_shell.dll"),
                dest_rel: PathBuf::from("crabby_shell.dll"),
                component: "core".into(),
            });
        }
        for (src, dst) in [
            ("LICENSE", "LICENSE"),
            ("README.md", "README.md"),
            ("docs/USER_GUIDE.md", "docs/USER_GUIDE.md"),
            ("docs/SHELL_INTEGRATION.md", "docs/SHELL_INTEGRATION.md"),
        ] {
            files.push(PayloadFile {
                source_rel: PathBuf::from(src),
                dest_rel: PathBuf::from(dst),
                component: "core".into(),
            });
        }
        shortcuts.push(Shortcut {
            name: APP_NAME.into(),
            target_rel: PathBuf::from(format!("crabbyfiles{}", target.exe_suffix())),
            comment: "Cross-platform file explorer built entirely in Rust".into(),
            component: "core".into(),
            location: ShortcutLocation::Desktop,
            task: Some("desktopicon".into()),
        });
        let registry = vec![
            RegistryEntry {
                root: "HKCU".into(),
                subkey: "Software\\Classes\\Directory\\shell\\CrabbyFiles".into(),
                value_name: String::new(),
                value_data: "Open with CrabbyFiles".into(),
                task: Some("folderassoc".into()),
            },
            RegistryEntry {
                root: "HKCU".into(),
                subkey: "Software\\Classes\\Directory\\shell\\CrabbyFiles\\command".into(),
                value_name: String::new(),
                value_data: "\"{app}\\crabbyfiles.exe\" \"%1\"".into(),
                task: Some("folderassoc".into()),
            },
        ];
        Ok(AppManifest {
            app_name: APP_NAME.into(),
            version: APP_VERSION.into(),
            app_id: APP_ID.into(),
            files,
            shortcuts,
            registry,
            components: components.into_iter().collect(),
        })
    }

    /// Resolve a selection to the concrete component set.
    /// Core is always in; shell only when explicitly named;
    /// parent groups (`apps`) expand to their children.
    pub fn resolve_components(
        &self,
        install_type: InstallType,
        requested: Option<&[String]>,
    ) -> Result<BTreeSet<String>, String> {
        let mut selected = BTreeSet::new();
        selected.insert("core".to_string());
        let add_group = |sel: &mut BTreeSet<String>, group: &str| {
            for c in &self.components {
                if c == group || c.starts_with(&format!("{group}\\")) {
                    sel.insert(c.clone());
                }
            }
        };
        match requested {
            Some(list) => {
                for raw in list {
                    let name = raw.replace('/', "\\");
                    if !self.components.contains(&name) {
                        return Err(format!(
                            "unknown component {raw:?} (known: {})",
                            self.components.join(", ")
                        ));
                    }
                    if name == "apps" || name == "tools" {
                        add_group(&mut selected, &name);
                    } else {
                        selected.insert(name);
                    }
                }
            }
            None => match install_type {
                InstallType::Full => {
                    add_group(&mut selected, "apps");
                    add_group(&mut selected, "tools");
                }
                InstallType::Compact | InstallType::Custom => {}
            },
        }
        Ok(selected)
    }

    pub fn selected_files(&self, selected: &BTreeSet<String>) -> Vec<PayloadFile> {
        self.files
            .iter()
            .filter(|f| selected.contains(&f.component))
            .cloned()
            .collect()
    }

    pub fn selected_shortcuts(
        &self,
        selected: &BTreeSet<String>,
        tasks: &[String],
    ) -> Vec<Shortcut> {
        self.shortcuts
            .iter()
            .filter(|s| selected.contains(&s.component))
            .filter(|s| s.task.as_ref().is_none_or(|t| tasks.contains(t)))
            .cloned()
            .collect()
    }

    /// Every task name this manifest can honour (shortcut
    /// and registry task gates).
    pub fn known_tasks(&self) -> BTreeSet<String> {
        self.shortcuts
            .iter()
            .filter_map(|s| s.task.clone())
            .chain(self.registry.iter().filter_map(|r| r.task.clone()))
            .collect()
    }

    pub fn selected_registry(&self, tasks: &[String]) -> Vec<RegistryEntry> {
        self.registry
            .iter()
            .filter(|r| r.task.as_ref().is_none_or(|t| tasks.contains(t)))
            .cloned()
            .collect()
    }
}

// ---------------------------------------------------------------- preflight

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightIssue {
    pub severity: Severity,
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct Preflight {
    pub issues: Vec<PreflightIssue>,
    pub payload_bytes: u64,
    pub existing_version: Option<String>,
}

impl Preflight {
    pub fn is_ok(&self) -> bool {
        !self.issues.iter().any(|i| i.severity == Severity::Error)
    }
    fn err(&mut self, m: String) {
        self.issues.push(PreflightIssue {
            severity: Severity::Error,
            message: m,
        });
    }
    fn warn(&mut self, m: String) {
        self.issues.push(PreflightIssue {
            severity: Severity::Warning,
            message: m,
        });
    }
}

/// A relative path is safe to install under a root only if it
/// cannot escape it: no absolute paths, no `..`, no drive or
/// root components. Applied to every manifest and uninstall
/// entry, so a tampered manifest cannot delete outside the
/// install root.
pub fn safe_rel_path(p: &Path) -> bool {
    !p.as_os_str().is_empty() && p.components().all(|c| matches!(c, Component::Normal(_)))
}

pub struct InstallRequest {
    pub source_dir: PathBuf,
    pub dest_dir: PathBuf,
    pub options: SilentOptions,
    pub target: TargetOs,
    /// Where Linux `.desktop` shortcuts go, if anywhere.
    pub shortcuts_dir: Option<PathBuf>,
    /// Free bytes on the destination volume, if the caller can
    /// know them (std has no statvfs; never guessed here).
    pub available_bytes: Option<u64>,
    /// Test hook: fail after staging this many files, to prove
    /// rollback. `None` in production use.
    pub fail_after_files: Option<usize>,
}

impl InstallRequest {
    pub fn new(source_dir: PathBuf, dest_dir: PathBuf, options: SilentOptions) -> Self {
        InstallRequest {
            source_dir,
            dest_dir,
            options,
            target: TargetOs::host(),
            shortcuts_dir: None,
            available_bytes: None,
            fail_after_files: None,
        }
    }
}

/// True when `p` exists (lstat) but is a symlink or not a
/// directory. Destination components we write under must be
/// plain directories: following a planted link would redirect
/// staging/journal/payload writes outside the install root.
fn symlink_or_nondir(p: &Path) -> bool {
    match fs::symlink_metadata(p) {
        Ok(m) => m.file_type().is_symlink() || !m.is_dir(),
        Err(_) => false,
    }
}

/// True when `p` exists (lstat) but is a symlink or not a
/// regular file. A symlinked destination file must never be
/// written through (copy fallback / shortcut write).
fn symlink_or_nonfile(p: &Path) -> bool {
    match fs::symlink_metadata(p) {
        Ok(m) => m.file_type().is_symlink() || !m.is_file(),
        Err(_) => false,
    }
}

/// First existing parent component of `dest/rel` (below `dest`
/// itself, which the user chose and may legitimately be a link)
/// that is a symlink or non-directory, if any.
fn bad_dest_parent(dest: &Path, rel: &Path) -> Option<PathBuf> {
    let mut cur = dest.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(c) = comps.next() {
        if comps.peek().is_none() {
            break; // last component is the file itself
        }
        cur.push(c.as_os_str());
        if symlink_or_nondir(&cur) {
            return Some(cur);
        }
    }
    None
}

/// Open for reading with `O_NOFOLLOW|O_NONBLOCK` (Unix): a
/// symlinked source/backup/shortcut is refused by the open
/// itself, never followed, and a planted fifo refuses instead
/// of blocking. Callers fstat-check regular-file on the handle.
fn open_nofollow_read(path: &Path) -> Result<fs::File, String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(not(target_os = "macos"))]
        const FLAGS: i32 = 0o4000 | 0o400000; // O_NONBLOCK | O_NOFOLLOW
        opts.custom_flags(FLAGS);
    }
    let f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    if !f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .is_file()
    {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(f)
}

/// Mode a copied file lands with: executable bit (any) maps to
/// 0755, everything else 0644. Source modes are never preserved
/// beyond that — a payload (or replaced user file) carrying
/// setuid/setgid/sticky or world-writable bits must not
/// reproduce them inside the install root.
fn masked_mode(src_meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if src_meta.mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        }
    }
    #[cfg(not(unix))]
    {
        let _ = src_meta;
        0o644
    }
}

/// Copy `src` to `dst` without following symlinks on either
/// side and without preserving dangerous mode bits. The source
/// is opened `O_NOFOLLOW` and fstat-checked; the destination is
/// `create_new` (a planted symlink/file at `dst` refuses). An
/// existing plain regular file at `dst` is removed first only
/// when `replace` is set (staging leftovers, rollback restore);
/// a symlinked/non-regular `dst` always refuses.
fn copy_masked(src: &Path, dst: &Path, replace: bool) -> Result<(), String> {
    let mut input = open_nofollow_read(src)?;
    let mode = masked_mode(
        &input
            .metadata()
            .map_err(|e| format!("stat {}: {e}", src.display()))?,
    );
    if symlink_or_nonfile(dst) {
        return Err(format!(
            "destination {} is a symlink or not a regular file; refusing",
            dst.display()
        ));
    }
    if dst.exists() {
        if !replace {
            return Err(format!("destination {} already exists", dst.display()));
        }
        fs::remove_file(dst).map_err(|e| format!("remove {}: {e}", dst.display()))?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut out = opts
        .open(dst)
        .map_err(|e| format!("create {}: {e}", dst.display()))?;
    // Exact masked mode regardless of umask (create mode is
    // umask-filtered; 0755 under umask 027 would land 0750).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        out.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {e}", dst.display()))?;
    }
    std::io::copy(&mut input, &mut out)
        .and_then(|_| out.sync_all())
        .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))
}

/// Atomic text replace inside a directory the caller has
/// already symlink-checked: temp file `create_new` (planted
/// symlink at the temp name refuses), sync, rename over the
/// target (rename replaces a symlink itself, never follows
/// it), sync the directory. Used for journal, uninstall
/// manifest and `.desktop` shortcuts, whose previous plain
/// `fs::write`/`File::create` followed planted symlinks.
fn write_atomic_text(path: &Path, text: &str) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Unique temp per attempt: never delete (or fail on) a
    // pre-existing file at a predictable temp name.
    let mut attempt = 0u32;
    let tmp = loop {
        let cand = dir.join(format!(".{name}.tmp-{}-{attempt}", std::process::id()));
        match fs::symlink_metadata(&cand) {
            Err(_) => break cand,
            Ok(_) if attempt < 100 => attempt += 1,
            Ok(_) => return Err(format!("no free temp name beside {}", path.display())),
        }
    };
    let write = |tmp: &Path| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let mut f = opts
            .open(tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o644))
                .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        }
        f.write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))
    };
    if let Err(e) = write(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace {}: {e}", path.display()));
    }
    #[cfg(unix)]
    {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Quote a path for a `.desktop` `Exec=` value (Desktop Entry
/// spec): a path containing spaces or reserved characters is
/// double-quoted with `"`, `` ` ``, `$` and `\` backslash-
/// escaped, so `/home/a b/app` executes that file instead of
/// `/home/a` with argument `b/app`. Control characters
/// (including newline, which would inject extra desktop-entry
/// lines) cannot be represented and refuse.
fn desktop_exec_value(path: &Path) -> Result<String, String> {
    let s = path.display().to_string();
    if s.chars().any(|c| c.is_control()) {
        return Err(format!(
            "install path {s:?} contains control characters; cannot write a safe .desktop entry"
        ));
    }
    const RESERVED: &[char] = &[
        ' ', '"', '\'', '\\', '>', '<', '~', '|', '&', ';', '$', '*', '?', '#', '(', ')', '`',
    ];
    if !s.chars().any(|c| RESERVED.contains(&c)) {
        return Ok(s);
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// The `.desktop` file name for a shortcut, validated as one
/// plain component: a catalog name containing `/`, `\\`, `..`
/// or control characters must not escape the shortcuts dir.
fn desktop_file_name(shortcut_name: &str) -> Result<String, String> {
    let stem = shortcut_name.replace(' ', "-");
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || stem
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(format!(
            "shortcut name {shortcut_name:?} cannot form a safe .desktop file name"
        ));
    }
    Ok(format!("{stem}.desktop"))
}

/// True when `p` is `root` itself or lexically under it with
/// only plain components below the root (so `root/../victim`,
/// which string-prefix-matches `root`, is not contained).
fn contained_in(root: &Path, p: &Path) -> bool {
    match p.strip_prefix(root) {
        Ok(rest) => rest.components().all(|c| matches!(c, Component::Normal(_))),
        Err(_) => false,
    }
}

pub fn preflight(manifest: &AppManifest, req: &InstallRequest, files: &[PayloadFile]) -> Preflight {
    let mut pf = Preflight::default();
    // An unknown task (typo'd /TASKS=desktopion) must refuse,
    // not install successfully without the requested task.
    let known_tasks = manifest.known_tasks();
    for task in &req.options.tasks {
        if !known_tasks.contains(task) {
            pf.err(format!(
                "unknown task {task:?} (known: {})",
                known_tasks.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    if has_duplicate(&req.options.tasks) {
        pf.err("task list contains a duplicate".into());
    }
    if !req.source_dir.is_dir() {
        pf.err(format!(
            "payload directory {} does not exist",
            req.source_dir.display()
        ));
    }
    // Installing into (or over) the payload would corrupt the
    // source mid-copy; refuse both directions.
    if let (Ok(src), Ok(dst_parent)) = (
        req.source_dir.canonicalize(),
        req.dest_dir
            .parent()
            .map(|p| p.canonicalize())
            .unwrap_or_else(|| Ok(PathBuf::from("."))),
    ) {
        let dst = dst_parent.join(req.dest_dir.file_name().unwrap_or_default());
        if dst.starts_with(&src) || src.starts_with(&dst) {
            pf.err(format!(
                "install directory {} overlaps payload directory {}",
                req.dest_dir.display(),
                req.source_dir.display()
            ));
        }
    }
    if req.dest_dir.is_file() {
        pf.err(format!(
            "install directory {} is an existing file",
            req.dest_dir.display()
        ));
    }
    // Destination-side symlink guards: the meta/staging/backup
    // dirs, payload parents and existing payload targets, and
    // Linux shortcut destinations must be plain dirs/files.
    // Following a planted link would write (or, on cleanup,
    // delete) outside the install root.
    let meta = req.dest_dir.join(META_DIR);
    for dir in [&meta, &meta.join("staging"), &meta.join("backup")] {
        if symlink_or_nondir(dir) {
            pf.err(format!(
                "install bookkeeping directory {} is a symlink or not a directory; refusing",
                dir.display()
            ));
        }
    }
    for f in files {
        if !safe_rel_path(&f.dest_rel) {
            continue; // reported in the payload loop below
        }
        if let Some(bad) = bad_dest_parent(&req.dest_dir, &f.dest_rel) {
            pf.err(format!(
                "destination directory {} is a symlink or not a directory; refusing",
                bad.display()
            ));
        }
        let target = req.dest_dir.join(&f.dest_rel);
        if symlink_or_nonfile(&target) {
            pf.err(format!(
                "destination file {} is a symlink or not a regular file; refusing",
                target.display()
            ));
        }
    }
    if req.target == TargetOs::Linux {
        if let Some(dir) = &req.shortcuts_dir {
            if symlink_or_nondir(dir) {
                pf.err(format!(
                    "shortcuts directory {} is a symlink or not a directory; refusing",
                    dir.display()
                ));
            }
            let install_type = req.options.install_type.unwrap_or(InstallType::Full);
            if let Ok(selected) =
                manifest.resolve_components(install_type, req.options.components.as_deref())
            {
                for s in manifest.selected_shortcuts(&selected, &req.options.tasks) {
                    let file = match desktop_file_name(&s.name) {
                        Ok(name) => dir.join(name),
                        Err(e) => {
                            pf.err(e);
                            continue;
                        }
                    };
                    if symlink_or_nonfile(&file) {
                        pf.err(format!(
                            "shortcut file {} is a symlink or not a regular file; refusing",
                            file.display()
                        ));
                    }
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    for f in files {
        if !safe_rel_path(&f.dest_rel) || !safe_rel_path(&f.source_rel) {
            pf.err(format!(
                "unsafe payload path {:?} -> {:?}",
                f.source_rel, f.dest_rel
            ));
            continue;
        }
        if !seen.insert(f.dest_rel.clone()) {
            pf.err(format!("duplicate destination {:?}", f.dest_rel));
        }
        if f.dest_rel
            .components()
            .next()
            .is_some_and(|c| c.as_os_str() == META_DIR)
        {
            pf.err(format!(
                "payload destination {:?} is inside the install bookkeeping directory",
                f.dest_rel
            ));
            continue;
        }
        // Source side: a symlinked payload file (or symlinked
        // parent below the payload root) would install the
        // link target's contents — e.g. a planted link to a
        // system file — under the payload's name. Refuse; the
        // payload root itself is the caller's choice and may
        // be a link.
        if let Some(bad) = bad_dest_parent(&req.source_dir, &f.source_rel) {
            pf.err(format!(
                "payload directory {} is a symlink or not a directory; refusing",
                bad.display()
            ));
            continue;
        }
        let src = req.source_dir.join(&f.source_rel);
        match fs::symlink_metadata(&src) {
            Ok(m) if m.file_type().is_symlink() => {
                pf.err(format!(
                    "payload file {} is a symlink; refusing to install its target",
                    src.display()
                ));
            }
            Ok(m) if m.is_file() => {
                if m.len() == 0 {
                    pf.err(format!("payload file {} is empty", src.display()));
                }
                pf.payload_bytes = pf.payload_bytes.saturating_add(m.len());
            }
            Ok(_) => pf.err(format!("payload {} is not a regular file", src.display())),
            Err(_) => pf.err(format!("payload file {} is missing", src.display())),
        }
    }
    if let Some(avail) = req.available_bytes {
        // Staging holds a second copy until commit.
        let needed = pf.payload_bytes.saturating_mul(2);
        if avail < needed {
            pf.err(format!(
                "not enough free space: need about {needed} bytes (payload + staging), have {avail}"
            ));
        }
    }
    if req.options.scope == Scope::AllUsers && req.target == TargetOs::Windows {
        pf.warn(
            "all-users scope: registry/shortcut plan targets HKCU in this engine; \
             a real all-users install needs the Inno path or an elevated writer (not built)"
                .into(),
        );
    }
    // An existing but unreadable/corrupt manifest refuses the
    // install: overwriting bookkeeping we cannot parse would
    // orphan the previous install's files and sweep nothing.
    match read_uninstall_manifest(&req.dest_dir) {
        Err(e) if fs::symlink_metadata(req.dest_dir.join(META_DIR).join(MANIFEST_FILE)).is_ok() => {
            pf.err(e);
        }
        Ok(old) => {
            pf.existing_version = Some(old.version.clone());
            if old.app_id != manifest.app_id {
                pf.err(format!(
                    "{} contains a different app ({}); refusing to overwrite",
                    req.dest_dir.display(),
                    old.app_name
                ));
            } else if version_lt(&manifest.version, &old.version) {
                pf.warn(format!(
                    "downgrade: {} {} is installed, installing {}",
                    old.app_name, old.version, manifest.version
                ));
            }
        }
        Err(_) => {}
    }
    pf
}

fn version_lt(a: &str, b: &str) -> bool {
    let parse = |s: &str| {
        s.split('.')
            // Overflow saturates high: a huge component must
            // not parse as 0 and hide a downgrade.
            .map(|p| {
                if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                    p.parse::<u64>().unwrap_or(u64::MAX)
                } else {
                    0
                }
            })
            .collect::<Vec<_>>()
    };
    parse(a) < parse(b)
}

// ---------------------------------------------------------------- execution

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Applied,
    /// Computed and recorded, deliberately not written; the
    /// reason says why. Never reported as applied.
    PlannedNotApplied,
}

#[derive(Clone, Debug)]
pub struct PlannedAction {
    pub description: String,
    pub gate: Gate,
}

#[derive(Clone, Debug, Default)]
pub struct InstallReport {
    pub dry_run: bool,
    pub installed_files: Vec<PathBuf>,
    pub swept_files: Vec<PathBuf>,
    pub payload_bytes: u64,
    pub actions: Vec<PlannedAction>,
    pub warnings: Vec<String>,
    pub manifest_path: Option<PathBuf>,
    /// Shortcut files actually written (Linux `.desktop`), so
    /// uninstall can remove exactly those.
    pub shortcut_files: Vec<PathBuf>,
}

impl InstallReport {
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![format!(
            "{} {} file(s), {} payload bytes",
            if self.dry_run {
                "would install"
            } else {
                "installed"
            },
            self.installed_files.len(),
            self.payload_bytes
        )];
        for f in &self.swept_files {
            v.push(format!("swept deselected file {}", f.display()));
        }
        for a in &self.actions {
            v.push(format!(
                "[{}] {}",
                match a.gate {
                    Gate::Applied => "applied",
                    Gate::PlannedNotApplied => "planned, not applied",
                },
                a.description
            ));
        }
        for w in &self.warnings {
            v.push(format!("warning: {w}"));
        }
        v
    }
}

#[derive(Clone, Debug)]
enum JournalEntry {
    CreatedDir(PathBuf),
    InstalledFile {
        rel: PathBuf,
        backup: Option<PathBuf>,
    },
    SweptFile {
        rel: PathBuf,
        backup: PathBuf,
    },
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

/// Strict inverse of [`esc`]: only the escapes `esc` emits
/// (`\\`, `\t`, `\n`) decode. Anything else (`\q`, `\r`,
/// trailing backslash) is a journal/manifest this engine did
/// not write; rewriting it would make rollback/uninstall act
/// on a path the record never named, so callers refuse whole.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = open_nofollow_read(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn planned_actions(
    manifest: &AppManifest,
    req: &InstallRequest,
    selected: &BTreeSet<String>,
) -> Vec<PlannedAction> {
    let mut actions = Vec::new();
    for s in manifest.selected_shortcuts(selected, &req.options.tasks) {
        let (desc, gate) = match req.target {
            TargetOs::Windows => (
                format!(
                    "shortcut {:?} -> {} (.lnk writer not built; recorded in manifest only)",
                    s.name,
                    s.target_rel.display()
                ),
                Gate::PlannedNotApplied,
            ),
            TargetOs::Linux if req.shortcuts_dir.is_some() && !req.options.dry_run => (
                format!("desktop entry {:?} -> {}", s.name, s.target_rel.display()),
                Gate::Applied,
            ),
            TargetOs::Linux => (
                format!(
                    "desktop entry {:?} -> {} ({})",
                    s.name,
                    s.target_rel.display(),
                    if req.options.dry_run {
                        "dry run"
                    } else {
                        "no shortcuts directory supplied"
                    }
                ),
                Gate::PlannedNotApplied,
            ),
            TargetOs::MacOs => (
                format!(
                    "shortcut {:?} -> {} (no macOS shortcut writer; recorded only)",
                    s.name,
                    s.target_rel.display()
                ),
                Gate::PlannedNotApplied,
            ),
        };
        actions.push(PlannedAction {
            description: desc,
            gate,
        });
    }
    for r in manifest.selected_registry(&req.options.tasks) {
        let data = r
            .value_data
            .replace("{app}", &req.dest_dir.display().to_string());
        actions.push(PlannedAction {
            description: format!(
                "registry {}\\{} {:?} = {:?} (no registry writer in this engine; \
                 Inno [Registry] remains the Windows path)",
                r.root, r.subkey, r.value_name, data
            ),
            gate: Gate::PlannedNotApplied,
        });
    }
    actions
}

/// Dry-run or execute an install. Dry-run runs preflight and
/// returns the full plan touching nothing on disk. Execute
/// stages every file inside the install root, verifies
/// SHA-256 against the payload, then moves files into place
/// under a journal; any failure rolls back to the exact prior
/// state (replaced files restored from backup, created files
/// and directories removed).
pub fn install(manifest: &AppManifest, req: &InstallRequest) -> Result<InstallReport, String> {
    let install_type = req.options.install_type.unwrap_or(InstallType::Full);
    let selected = manifest.resolve_components(install_type, req.options.components.as_deref())?;
    let files = manifest.selected_files(&selected);
    let pf = preflight(manifest, req, &files);
    if !pf.is_ok() {
        let msgs: Vec<String> = pf
            .issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .map(|i| i.message.clone())
            .collect();
        return Err(format!("preflight failed: {}", msgs.join("; ")));
    }
    let mut report = InstallReport {
        dry_run: req.options.dry_run,
        payload_bytes: pf.payload_bytes,
        actions: planned_actions(manifest, req, &selected),
        warnings: pf
            .issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
            .map(|i| i.message.clone())
            .collect(),
        ..Default::default()
    };
    // Deselect sweep set: previously installed, not selected now.
    let old = read_uninstall_manifest(&req.dest_dir).ok();
    let new_dests: BTreeSet<PathBuf> = files.iter().map(|f| f.dest_rel.clone()).collect();
    let sweep: Vec<PathBuf> = old
        .as_ref()
        .map(|o| {
            o.files
                .iter()
                .map(|f| f.rel.clone())
                .filter(|r| !new_dests.contains(r) && safe_rel_path(r))
                .collect()
        })
        .unwrap_or_default();
    if req.options.dry_run {
        report.installed_files = files.iter().map(|f| f.dest_rel.clone()).collect();
        report.swept_files = sweep;
        return Ok(report);
    }

    // A previous uncommitted journal means a crashed install:
    // roll it back before starting, never stack on top of it.
    recover(&req.dest_dir)?;

    let meta = req.dest_dir.join(META_DIR);
    let staging = meta.join("staging");
    let backups = meta.join("backup");
    let mut journal: Vec<JournalEntry> = Vec::new();
    let result = execute_inner(
        manifest,
        req,
        &files,
        &sweep,
        &selected,
        &staging,
        &backups,
        &mut journal,
        &mut report,
    );
    match result {
        Ok(()) => {
            if !symlink_or_nondir(&staging) {
                let _ = fs::remove_dir_all(&staging);
            }
            report.manifest_path = Some(meta.join(MANIFEST_FILE));
            Ok(report)
        }
        Err(e) => {
            let rollback = rollback(&req.dest_dir, &journal);
            if !symlink_or_nondir(&staging) {
                let _ = fs::remove_dir_all(&staging);
            }
            match rollback {
                Ok(()) => Err(format!("install failed and was rolled back: {e}")),
                Err(r) => Err(format!(
                    "install failed ({e}) and rollback also failed ({r}); \
                     journal kept at {} for recovery",
                    meta.join(JOURNAL_FILE).display()
                )),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_inner(
    manifest: &AppManifest,
    req: &InstallRequest,
    files: &[PayloadFile],
    sweep: &[PathBuf],
    selected: &BTreeSet<String>,
    staging: &Path,
    backups: &Path,
    journal: &mut Vec<JournalEntry>,
    report: &mut InstallReport,
) -> Result<(), String> {
    let dest = &req.dest_dir;
    // Create install root + meta dirs, journaling each new dir
    // (relative to dest's parent chain is not ours to remove;
    // only dirs at/under dest are journaled, plus dest itself).
    let mut to_create: Vec<PathBuf> = Vec::new();
    let mut cur = dest.clone();
    while !cur.exists() {
        to_create.push(cur.clone());
        if !cur.pop() {
            break;
        }
    }
    for dir in to_create.iter().rev() {
        fs::create_dir(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        // Only dest itself and below are journaled: a journal
        // must never name a path outside the install root
        // (read_journal refuses such journals whole), so
        // created ancestors above dest are left in place on
        // rollback rather than recorded for removal.
        if contained_in(dest, dir) {
            journal.push(JournalEntry::CreatedDir(dir.clone()));
        }
    }
    for dir in [
        dest.join(META_DIR),
        staging.to_path_buf(),
        backups.to_path_buf(),
    ] {
        if !dir.exists() {
            fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            journal.push(JournalEntry::CreatedDir(dir));
        }
    }
    write_journal(dest, journal, false)?;

    // Stage + verify everything before touching the live tree.
    let mut hashes: Vec<(PathBuf, String, u64)> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        if req.fail_after_files == Some(i) {
            return Err(format!("injected failure after {i} file(s)"));
        }
        let src = req.source_dir.join(&f.source_rel);
        let staged = staging.join(&f.dest_rel);
        if let Some(bad) = bad_dest_parent(staging, &f.dest_rel) {
            return Err(format!(
                "staging directory {} is a symlink or not a directory; refusing",
                bad.display()
            ));
        }
        if let Some(parent) = staged.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        if let Some(bad) = bad_dest_parent(staging, &f.dest_rel) {
            return Err(format!(
                "staging directory {} is a symlink or not a directory; refusing",
                bad.display()
            ));
        }
        copy_masked(&src, &staged, true)
            .map_err(|e| format!("stage {} -> {}: {e}", src.display(), staged.display()))?;
        let src_hash = sha256_file(&src)?;
        let staged_hash = sha256_file(&staged)?;
        if src_hash != staged_hash {
            return Err(format!(
                "staged copy of {} failed SHA-256 verification",
                f.dest_rel.display()
            ));
        }
        let size = fs::metadata(&staged).map(|m| m.len()).unwrap_or(0);
        hashes.push((f.dest_rel.clone(), staged_hash, size));
    }

    // Commit: back up replaced files, move staged into place.
    let mut backup_n = 0usize;
    let mut next_backup = |backups: &Path| {
        let p = backups.join(format!("{backup_n}.bak"));
        backup_n += 1;
        p
    };
    for f in files {
        if let Some(bad) = bad_dest_parent(dest, &f.dest_rel) {
            return Err(format!(
                "destination directory {} is a symlink or not a directory; refusing",
                bad.display()
            ));
        }
        let target = dest.join(&f.dest_rel);
        if let Some(parent) = target.parent() {
            if !parent.exists() {
                // Journal each created ancestor under dest.
                let mut missing = Vec::new();
                let mut c = parent.to_path_buf();
                while !c.exists() && c.starts_with(dest) {
                    missing.push(c.clone());
                    if !c.pop() {
                        break;
                    }
                }
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
                for d in missing.into_iter().rev() {
                    journal.push(JournalEntry::CreatedDir(d));
                }
            }
        }
        let backup = if target.exists() {
            let b = next_backup(backups);
            copy_masked(&target, &b, true)
                .map_err(|e| format!("back up {}: {e}", target.display()))?;
            Some(b)
        } else {
            None
        };
        // Record before the move so a crash mid-move recovers.
        journal.push(JournalEntry::InstalledFile {
            rel: f.dest_rel.clone(),
            backup,
        });
        write_journal(dest, journal, false)?;
        let staged = staging.join(&f.dest_rel);
        // rename within the same tree; fall back to copy+remove.
        if fs::rename(&staged, &target).is_err() {
            copy_masked(&staged, &target, true)
                .map_err(|e| format!("install {}: {e}", target.display()))?;
            let _ = fs::remove_file(&staged);
        }
        report.installed_files.push(f.dest_rel.clone());
    }
    // Deselect sweep, journaled with backups like everything else.
    for rel in sweep {
        let target = dest.join(rel);
        // Never sweep through a symlinked parent or a symlinked
        // file: that would delete outside the install root.
        if bad_dest_parent(dest, rel).is_some() || symlink_or_nonfile(&target) {
            continue;
        }
        if target.is_file() {
            let b = next_backup(backups);
            copy_masked(&target, &b, true)
                .map_err(|e| format!("back up swept {}: {e}", target.display()))?;
            journal.push(JournalEntry::SweptFile {
                rel: rel.clone(),
                backup: b,
            });
            write_journal(dest, journal, false)?;
            fs::remove_file(&target).map_err(|e| format!("sweep {}: {e}", target.display()))?;
            report.swept_files.push(rel.clone());
        }
    }

    // Linux shortcuts are real files; write them now.
    if req.target == TargetOs::Linux {
        if let Some(dir) = &req.shortcuts_dir {
            fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            if symlink_or_nondir(dir) {
                return Err(format!(
                    "shortcuts directory {} is a symlink or not a directory; refusing",
                    dir.display()
                ));
            }
            for s in manifest.selected_shortcuts(selected, &req.options.tasks) {
                let file = dir.join(desktop_file_name(&s.name)?);
                if symlink_or_nonfile(&file) {
                    return Err(format!(
                        "shortcut file {} is a symlink or not a regular file; refusing",
                        file.display()
                    ));
                }
                if s.name.chars().any(|c| c.is_control())
                    || s.comment.chars().any(|c| c.is_control())
                {
                    return Err(format!(
                        "shortcut {:?} name/comment contains control characters; refusing",
                        s.name
                    ));
                }
                let exec = dest.join(&s.target_rel);
                let text = format!(
                    "[Desktop Entry]\nType=Application\nName={}\nComment={}\nExec={}\nPath={}\nTerminal=false\n",
                    s.name,
                    s.comment,
                    desktop_exec_value(&exec)?,
                    // Path= is a plain string value (spaces are
                    // fine unquoted); control characters were
                    // refused by desktop_exec_value on the same
                    // dest prefix.
                    dest.display()
                );
                write_atomic_text(&file, &text)
                    .map_err(|e| format!("write {}: {e}", file.display()))?;
                report.shortcut_files.push(file);
            }
        }
    }

    // Uninstall manifest, then mark the journal committed.
    let manifest_text =
        render_uninstall_manifest(manifest, req, selected, &hashes, &report.shortcut_files);
    let manifest_path = dest.join(META_DIR).join(MANIFEST_FILE);
    write_atomic_text(&manifest_path, &manifest_text)
        .map_err(|e| format!("write {}: {e}", manifest_path.display()))?;
    write_journal(dest, journal, true)?;
    Ok(())
}

fn write_journal(dest: &Path, journal: &[JournalEntry], committed: bool) -> Result<(), String> {
    let path = dest.join(META_DIR).join(JOURNAL_FILE);
    let mut text = String::from("# crabby install journal v1\n");
    for e in journal {
        match e {
            JournalEntry::CreatedDir(p) => {
                text.push_str(&format!("mkdir\t{}\n", esc(&p.display().to_string())))
            }
            JournalEntry::InstalledFile { rel, backup } => text.push_str(&format!(
                "file\t{}\t{}\n",
                esc(&rel.display().to_string()),
                backup
                    .as_ref()
                    .map(|b| esc(&b.display().to_string()))
                    .unwrap_or_else(|| "-".into())
            )),
            JournalEntry::SweptFile { rel, backup } => text.push_str(&format!(
                "swept\t{}\t{}\n",
                esc(&rel.display().to_string()),
                esc(&backup.display().to_string())
            )),
        }
    }
    if committed {
        text.push_str("commit\n");
    }
    write_atomic_text(&path, &text).map_err(|e| format!("write journal {}: {e}", path.display()))
}

/// Parse and validate a journal. A journal is only ever
/// trusted as a whole: every entry must name paths this engine
/// itself writes — `mkdir` at/under the install root, file/
/// swept rels that are safe relative paths outside the
/// bookkeeping dir, backups of the exact
/// `<root>/.crabby-install/backup/<n>.bak` shape — and the
/// header/commit structure must be exact. Anything else (a
/// planted journal naming a victim tree for rollback to delete
/// or copy over) refuses the whole journal: recovery does not
/// run, and install does not stack on top of it. `Ok(None)`
/// means no journal exists.
fn read_journal(dest: &Path) -> Result<Option<(Vec<JournalEntry>, bool)>, String> {
    let meta = dest.join(META_DIR);
    if symlink_or_nondir(&meta) {
        return Err(format!(
            "install bookkeeping directory {} is a symlink or not a directory; refusing",
            meta.display()
        ));
    }
    let path = meta.join(JOURNAL_FILE);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat journal {}: {e}", path.display())),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            return Err(format!(
                "journal {} is a symlink or not a regular file; refusing",
                path.display()
            ));
        }
        Ok(_) => {}
    }
    let text = crate::read_bounded_text(&path)
        .map_err(|e| format!("read journal {}: {e}", path.display()))?;
    let refuse = |why: &str| -> String {
        format!(
            "install journal {} refused ({why}); not rolling back a journal this engine did not write",
            path.display()
        )
    };
    let backup_dir = meta.join("backup");
    let valid_backup = |b: &Path| -> bool {
        b.parent() == Some(backup_dir.as_path())
            && b.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.strip_suffix(".bak").is_some_and(|stem| {
                    // Canonical <n> only: the engine writes
                    // 0.bak, 1.bak, ...; 001.bak is foreign.
                    !stem.is_empty()
                        && stem.bytes().all(|c| c.is_ascii_digit())
                        && (stem == "0" || !stem.starts_with('0'))
                })
            })
    };
    let valid_rel = |rel: &Path| -> bool {
        safe_rel_path(rel)
            && rel
                .components()
                .next()
                .is_some_and(|c| c.as_os_str() != META_DIR)
    };
    let mut lines = text.lines();
    if lines.next() != Some("# crabby install journal v1") {
        return Err(refuse("missing v1 header"));
    }
    let mut entries = Vec::new();
    let mut committed = false;
    // No path or backup may repeat: rollback restoring one
    // backup over two files (or deleting one twice) is not
    // a journal this engine writes.
    let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_rels: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_backups: BTreeSet<PathBuf> = BTreeSet::new();
    for line in lines {
        if committed {
            return Err(refuse("entries after commit marker"));
        }
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["mkdir", p] => {
                let p = PathBuf::from(
                    unesc(p).ok_or_else(|| refuse("non-canonical escape in mkdir path"))?,
                );
                if !contained_in(dest, &p) {
                    return Err(refuse("mkdir outside install root"));
                }
                if !seen_dirs.insert(p.clone()) {
                    return Err(refuse("duplicate mkdir entry"));
                }
                entries.push(JournalEntry::CreatedDir(p));
            }
            ["file", rel, backup] => {
                let rel = PathBuf::from(
                    unesc(rel).ok_or_else(|| refuse("non-canonical escape in file path"))?,
                );
                if !valid_rel(&rel) {
                    return Err(refuse("unsafe file path"));
                }
                if !seen_rels.insert(rel.clone()) {
                    return Err(refuse("duplicate file entry"));
                }
                let backup = if *backup == "-" {
                    None
                } else {
                    let b = PathBuf::from(
                        unesc(backup)
                            .ok_or_else(|| refuse("non-canonical escape in backup path"))?,
                    );
                    if !valid_backup(&b) {
                        return Err(refuse("backup outside bookkeeping backup dir"));
                    }
                    if !seen_backups.insert(b.clone()) {
                        return Err(refuse("backup reused for two files"));
                    }
                    Some(b)
                };
                entries.push(JournalEntry::InstalledFile { rel, backup });
            }
            ["swept", rel, backup] => {
                let rel = PathBuf::from(
                    unesc(rel).ok_or_else(|| refuse("non-canonical escape in file path"))?,
                );
                let backup = PathBuf::from(
                    unesc(backup).ok_or_else(|| refuse("non-canonical escape in backup path"))?,
                );
                if !valid_rel(&rel) {
                    return Err(refuse("unsafe swept path"));
                }
                if !seen_rels.insert(rel.clone()) {
                    return Err(refuse("duplicate swept entry"));
                }
                if !valid_backup(&backup) {
                    return Err(refuse("backup outside bookkeeping backup dir"));
                }
                if !seen_backups.insert(backup.clone()) {
                    return Err(refuse("backup reused for two files"));
                }
                entries.push(JournalEntry::SweptFile { rel, backup });
            }
            ["commit"] => committed = true,
            _ => return Err(refuse("malformed or unknown line")),
        }
    }
    Ok(Some((entries, committed)))
}

fn rollback(dest: &Path, journal: &[JournalEntry]) -> Result<(), String> {
    let mut errors = Vec::new();
    for entry in journal.iter().rev() {
        match entry {
            JournalEntry::InstalledFile { rel, backup } => {
                if !safe_rel_path(rel) || bad_dest_parent(dest, rel).is_some() {
                    errors.push(format!("refusing unsafe journal path {rel:?}"));
                    continue;
                }
                let target = dest.join(rel);
                match backup {
                    Some(b) => {
                        if let Some(parent) = target.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if bad_dest_parent(dest, rel).is_some() {
                            errors.push(format!(
                                "refusing restore through symlinked parent of {}",
                                target.display()
                            ));
                        } else if let Err(e) = copy_masked(b, &target, true) {
                            errors.push(format!("restore {}: {e}", target.display()));
                        }
                    }
                    None => {
                        if symlink_or_nonfile(&target) {
                            errors.push(format!(
                                "refusing to remove symlinked/non-regular {}",
                                target.display()
                            ));
                        } else if target.exists() {
                            if let Err(e) = fs::remove_file(&target) {
                                errors.push(format!("remove {}: {e}", target.display()));
                            }
                        }
                    }
                }
            }
            JournalEntry::SweptFile { rel, backup } => {
                if !safe_rel_path(rel) || bad_dest_parent(dest, rel).is_some() {
                    errors.push(format!("refusing unsafe journal path {rel:?}"));
                    continue;
                }
                let target = dest.join(rel);
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if bad_dest_parent(dest, rel).is_some() {
                    errors.push(format!(
                        "refusing restore through symlinked parent of {}",
                        target.display()
                    ));
                } else if let Err(e) = copy_masked(backup, &target, true) {
                    errors.push(format!("restore swept {}: {e}", target.display()));
                }
            }
            JournalEntry::CreatedDir(p) => {
                // Only remove directories we created, and only
                // when empty (remove_dir fails otherwise). The
                // meta dir goes last via reverse order; clear
                // its bookkeeping files first.
                if !contained_in(dest, p) || symlink_or_nondir(p) {
                    // Never clear/remove through a planted link
                    // or a path outside the install root, even
                    // if an in-memory journal somehow named one.
                    continue;
                }
                if p == &dest.join(META_DIR) {
                    for sub in ["staging", "backup"] {
                        let sub = p.join(sub);
                        if !symlink_or_nondir(&sub) {
                            let _ = fs::remove_dir_all(&sub);
                        }
                    }
                    let _ = fs::remove_file(p.join(JOURNAL_FILE));
                    let _ = fs::remove_file(p.join(MANIFEST_FILE));
                }
                let _ = fs::remove_dir(p);
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Crash recovery: if an install journal exists without a
/// commit marker, roll it back. Returns true if a rollback ran.
pub fn recover(dest: &Path) -> Result<bool, String> {
    match read_journal(dest)? {
        Some((entries, false)) => {
            rollback(dest, &entries)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

// ---------------------------------------------------------------- uninstall

#[derive(Clone, Debug)]
pub struct InstalledFile {
    pub rel: PathBuf,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct UninstallManifest {
    pub app_name: String,
    pub version: String,
    pub app_id: String,
    pub components: Vec<String>,
    pub files: Vec<InstalledFile>,
    /// Shortcut/registry reversal plan lines, as recorded.
    pub planned_reversals: Vec<String>,
    /// Shortcut files actually written at install time.
    pub shortcut_files: Vec<PathBuf>,
    /// Directory those shortcut files were written into, as
    /// recorded at install time. Uninstall only removes
    /// shortcut files directly under this directory (older
    /// manifests without the record fall back to shape +
    /// content checks in `uninstall`).
    pub shortcut_dir: Option<PathBuf>,
}

fn render_uninstall_manifest(
    manifest: &AppManifest,
    req: &InstallRequest,
    selected: &BTreeSet<String>,
    hashes: &[(PathBuf, String, u64)],
    shortcut_files: &[PathBuf],
) -> String {
    let mut t = String::from("# crabby uninstall manifest v1\n");
    t.push_str(&format!("app\t{}\n", esc(&manifest.app_name)));
    t.push_str(&format!("version\t{}\n", esc(&manifest.version)));
    t.push_str(&format!("app-id\t{}\n", esc(&manifest.app_id)));
    t.push_str(&format!(
        "components\t{}\n",
        esc(&selected.iter().cloned().collect::<Vec<_>>().join(","))
    ));
    for (rel, hash, size) in hashes {
        t.push_str(&format!(
            "file\t{}\t{}\t{}\n",
            esc(&rel.display().to_string()),
            hash,
            size
        ));
    }
    if !shortcut_files.is_empty() {
        if let Some(dir) = &req.shortcuts_dir {
            t.push_str(&format!(
                "shortcut-dir\t{}\n",
                esc(&dir.display().to_string())
            ));
        }
    }
    for f in shortcut_files {
        t.push_str(&format!(
            "shortcut-file\t{}\n",
            esc(&f.display().to_string())
        ));
    }
    for a in planned_actions(manifest, req, selected) {
        t.push_str(&format!("planned\t{}\n", esc(&a.description)));
    }
    t
}

pub fn read_uninstall_manifest(dest: &Path) -> Result<UninstallManifest, String> {
    // A symlinked meta dir would let uninstall read (and later
    // remove_dir_all) a tree outside the install root.
    if symlink_or_nondir(&dest.join(META_DIR)) {
        return Err(format!(
            "install bookkeeping directory {} is a symlink or not a directory; refusing",
            dest.join(META_DIR).display()
        ));
    }
    let path = dest.join(META_DIR).join(MANIFEST_FILE);
    if symlink_or_nonfile(&path) {
        return Err(format!(
            "uninstall manifest {} is a symlink or not a regular file; refusing",
            path.display()
        ));
    }
    let text = crate::read_bounded_text(&path)
        .map_err(|e| format!("no uninstall manifest at {}: {e}", path.display()))?;
    // A manifest is trusted as a whole or not at all: a planted
    // entry naming a path outside the install root (file rel
    // traversal, shortcut-file outside the recorded shortcuts
    // dir or not a `.desktop` name, malformed hash/size) refuses
    // the whole manifest instead of being acted on piecemeal.
    let corrupt = |why: &str| -> String {
        format!(
            "uninstall manifest at {} is corrupt ({why}); refusing",
            path.display()
        )
    };
    let mut m = UninstallManifest {
        app_name: String::new(),
        version: String::new(),
        app_id: String::new(),
        components: Vec::new(),
        files: Vec::new(),
        planned_reversals: Vec::new(),
        shortcut_files: Vec::new(),
        shortcut_dir: None,
    };
    let mut lines = text.lines();
    if lines.next() != Some("# crabby uninstall manifest v1") {
        return Err(corrupt("missing v1 header"));
    }
    // Scalar lines are exactly-once: last-wins duplicates
    // would let a planted second app-id/version shadow the
    // first. The engine writes each exactly once.
    let mut seen_scalars: BTreeSet<&'static str> = BTreeSet::new();
    let mut seen_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_shortcuts: BTreeSet<PathBuf> = BTreeSet::new();
    for line in lines {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["app", v] => {
                if !seen_scalars.insert("app") {
                    return Err(corrupt("duplicate app line"));
                }
                m.app_name = unesc(v).ok_or_else(|| corrupt("non-canonical escape in app name"))?
            }
            ["version", v] => {
                if !seen_scalars.insert("version") {
                    return Err(corrupt("duplicate version line"));
                }
                m.version = unesc(v).ok_or_else(|| corrupt("non-canonical escape in version"))?
            }
            ["app-id", v] => {
                if !seen_scalars.insert("app-id") {
                    return Err(corrupt("duplicate app-id line"));
                }
                m.app_id = unesc(v).ok_or_else(|| corrupt("non-canonical escape in app-id"))?
            }
            ["components", v] => {
                if !seen_scalars.insert("components") {
                    return Err(corrupt("duplicate components line"));
                }
                m.components = split_list(
                    &unesc(v).ok_or_else(|| corrupt("non-canonical escape in components"))?,
                )
                .ok_or_else(|| corrupt("malformed components list"))?;
                if has_duplicate(&m.components) {
                    return Err(corrupt("duplicate component"));
                }
            }
            ["file", rel, hash, size] => {
                let rel = PathBuf::from(
                    unesc(rel).ok_or_else(|| corrupt("non-canonical escape in file path"))?,
                );
                if !safe_rel_path(&rel)
                    || rel
                        .components()
                        .next()
                        .is_some_and(|c| c.as_os_str() == META_DIR)
                {
                    return Err(corrupt("unsafe file path"));
                }
                // Lowercase hex only, as written: uppercase
                // would never match the computed hash and
                // read as user-modified forever.
                if hash.len() != 64
                    || !hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(corrupt("malformed file hash"));
                }
                // Canonical decimal only (no +123, no 00123).
                if size.is_empty()
                    || !size.bytes().all(|b| b.is_ascii_digit())
                    || (size.len() > 1 && size.starts_with('0'))
                {
                    return Err(corrupt("malformed file size"));
                }
                let size: u64 = size.parse().map_err(|_| corrupt("malformed file size"))?;
                if !seen_files.insert(rel.clone()) {
                    return Err(corrupt("duplicate file entry"));
                }
                m.files.push(InstalledFile {
                    rel,
                    sha256: hash.to_string(),
                    size,
                });
            }
            ["planned", v] => m
                .planned_reversals
                .push(unesc(v).ok_or_else(|| corrupt("non-canonical escape in planned reversal"))?),
            ["shortcut-dir", v] => {
                if m.shortcut_dir.is_some() {
                    return Err(corrupt("duplicate shortcut-dir"));
                }
                let dir = PathBuf::from(
                    unesc(v).ok_or_else(|| corrupt("non-canonical escape in shortcut-dir"))?,
                );
                if !dir.is_absolute()
                    || dir
                        .components()
                        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
                {
                    return Err(corrupt("shortcut-dir is not a plain absolute path"));
                }
                m.shortcut_dir = Some(dir);
            }
            ["shortcut-file", v] => {
                let f = PathBuf::from(
                    unesc(v).ok_or_else(|| corrupt("non-canonical escape in shortcut-file"))?,
                );
                let name_ok = f.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.strip_suffix(".desktop").is_some_and(|stem| {
                        !stem.is_empty() && !stem.chars().any(|c| c.is_control())
                    })
                });
                if !f.is_absolute()
                    || !name_ok
                    || f.components()
                        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
                {
                    return Err(corrupt(
                        "shortcut-file is not a plain absolute .desktop path",
                    ));
                }
                if !seen_shortcuts.insert(f.clone()) {
                    return Err(corrupt("duplicate shortcut-file entry"));
                }
                m.shortcut_files.push(f);
            }
            _ => return Err(corrupt("malformed or unknown line")),
        }
    }
    if m.app_name.is_empty() {
        return Err(corrupt("missing app name"));
    }
    // A header + app line alone is not an install record:
    // version/app-id/components and at least one file are
    // required before uninstall acts on the manifest.
    if m.version.is_empty() || m.app_id.is_empty() || m.components.is_empty() {
        return Err(corrupt("missing version/app-id/components"));
    }
    if m.files.is_empty() {
        return Err(corrupt("manifest lists no files"));
    }
    if let Some(dir) = &m.shortcut_dir {
        if m.shortcut_files
            .iter()
            .any(|f| f.parent() != Some(dir.as_path()))
        {
            return Err(corrupt(
                "shortcut-file outside the recorded shortcuts directory",
            ));
        }
    }
    Ok(m)
}

#[derive(Clone, Debug, Default)]
pub struct UninstallReport {
    pub removed: Vec<PathBuf>,
    pub missing: Vec<PathBuf>,
    /// Left in place: user-modified (hash differs) or unsafe.
    pub kept: Vec<(PathBuf, String)>,
    pub planned_reversals: Vec<String>,
    pub root_removed: bool,
}

/// Remove exactly what the uninstall manifest lists. Files the
/// user modified since install are kept unless `force`; files
/// the user added are never touched; the install root is
/// removed only if it ends up empty. Shortcut/registry entries
/// were plan-only at install time, so their reversal is
/// reported as a plan, not performed.
pub fn uninstall(dest: &Path, force: bool, dry_run: bool) -> Result<UninstallReport, String> {
    let manifest = read_uninstall_manifest(dest)?;
    let mut report = UninstallReport {
        planned_reversals: manifest.planned_reversals.clone(),
        ..Default::default()
    };
    let mut dirs = BTreeSet::new();
    for f in &manifest.files {
        if !safe_rel_path(&f.rel) {
            report
                .kept
                .push((f.rel.clone(), "unsafe path in manifest".into()));
            continue;
        }
        let target = dest.join(&f.rel);
        if bad_dest_parent(dest, &f.rel).is_some() || symlink_or_nonfile(&target) {
            // Removing through a symlinked parent (or of a
            // symlinked target whose hash was read through the
            // link) could delete a file outside the install root.
            report.kept.push((
                f.rel.clone(),
                "symlinked destination component; left in place".into(),
            ));
            continue;
        }
        if !target.exists() {
            report.missing.push(f.rel.clone());
            continue;
        }
        if !force {
            match sha256_file(&target) {
                Ok(h) if h == f.sha256 => {}
                Ok(_) => {
                    report
                        .kept
                        .push((f.rel.clone(), "modified since install".into()));
                    continue;
                }
                Err(e) => {
                    report.kept.push((f.rel.clone(), e));
                    continue;
                }
            }
        }
        if !dry_run {
            fs::remove_file(&target).map_err(|e| format!("remove {}: {e}", target.display()))?;
        }
        report.removed.push(f.rel.clone());
        let mut parent = f.rel.parent().map(|p| p.to_path_buf());
        while let Some(p) = parent {
            if p.as_os_str().is_empty() {
                break;
            }
            parent = p.parent().map(|x| x.to_path_buf());
            dirs.insert(p);
        }
    }
    // Shortcut files live outside the install root, so they get
    // the strictest containment: recorded-dir parent (checked at
    // parse), plain `.desktop` name (parse), not a symlink, and
    // content that actually references this install root — a
    // planted manifest naming someone else's desktop entry
    // deletes nothing.
    let dest_refs: Vec<String> = {
        let mut v = vec![dest.display().to_string()];
        if let Ok(canon) = dest.canonicalize() {
            let c = canon.display().to_string();
            if !v.contains(&c) {
                v.push(c);
            }
        }
        v
    };
    for f in &manifest.shortcut_files {
        if symlink_or_nonfile(f) {
            report.kept.push((
                f.clone(),
                "shortcut file is a symlink or not a regular file; left in place".into(),
            ));
            continue;
        }
        if !f.exists() {
            continue;
        }
        let references_dest = open_nofollow_read(f)
            .and_then(|file| {
                let mut buf = Vec::new();
                file.take(64 * 1024)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("read {}: {e}", f.display()))?;
                Ok(String::from_utf8_lossy(&buf).into_owned())
            })
            .map(|text| dest_refs.iter().any(|d| text.contains(d.as_str())))
            .unwrap_or(false);
        if !references_dest {
            report.kept.push((
                f.clone(),
                "shortcut file does not reference this install root; left in place".into(),
            ));
            continue;
        }
        if !dry_run {
            let _ = fs::remove_file(f);
        }
    }
    if !dry_run {
        // Deepest first; remove_dir only succeeds when empty,
        // so user files keep their directories.
        let mut sorted: Vec<PathBuf> = dirs.into_iter().collect();
        sorted.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for d in sorted {
            let dir = dest.join(&d);
            if !symlink_or_nondir(&dir) {
                let _ = fs::remove_dir(dir);
            }
        }
        if !symlink_or_nondir(&dest.join(META_DIR)) {
            let _ = fs::remove_dir_all(dest.join(META_DIR));
        }
        report.root_removed = fs::remove_dir(dest).is_ok();
    }
    Ok(report)
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-app-install-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Small synthetic manifest: core + one app + shell.
    fn test_manifest() -> AppManifest {
        let file = |rel: &str, comp: &str| PayloadFile {
            source_rel: PathBuf::from(rel),
            dest_rel: PathBuf::from(rel),
            component: comp.into(),
        };
        AppManifest {
            app_name: APP_NAME.into(),
            version: "1.2.3".into(),
            app_id: APP_ID.into(),
            files: vec![
                file("crabbyfiles", "core"),
                file("docs/guide.md", "core"),
                file("crabby-terminal", "apps\\terminal"),
                file("crabby-shell", "shell"),
            ],
            shortcuts: vec![Shortcut {
                name: "Crabby Terminal".into(),
                target_rel: PathBuf::from("crabby-terminal"),
                comment: "Tabbed terminal".into(),
                component: "apps\\terminal".into(),
                location: ShortcutLocation::StartMenu,
                task: None,
            }],
            registry: vec![RegistryEntry {
                root: "HKCU".into(),
                subkey: "Software\\Classes\\Directory\\shell\\CrabbyFiles".into(),
                value_name: String::new(),
                value_data: "Open with CrabbyFiles".into(),
                task: Some("folderassoc".into()),
            }],
            components: vec![
                "apps".into(),
                "apps\\terminal".into(),
                "core".into(),
                "shell".into(),
            ],
        }
    }

    fn make_payload(dir: &Path) {
        for (rel, body) in [
            ("crabbyfiles", "core-v1"),
            ("docs/guide.md", "guide"),
            ("crabby-terminal", "term"),
            ("crabby-shell", "shell"),
        ] {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
    }

    fn request(src: &Path, dst: &Path, switches: &[&str]) -> InstallRequest {
        let args: Vec<String> = switches.iter().map(|s| s.to_string()).collect();
        let mut req = InstallRequest::new(
            src.to_path_buf(),
            dst.to_path_buf(),
            SilentOptions::parse(&args).unwrap(),
        );
        req.target = TargetOs::Linux;
        req
    }

    #[test]
    fn silent_switches_parse_and_round_trip() {
        let o = SilentOptions::parse(&[
            "/VERYSILENT".into(),
            "/SUPPRESSMSGBOXES".into(),
            "/NORESTART".into(),
            "/TYPE=compact".into(),
            "/TASKS=desktopicon,folderassoc".into(),
            "/CURRENTUSER".into(),
        ])
        .unwrap();
        assert!(o.silent && o.very_silent && o.suppress_msg_boxes && o.no_restart);
        assert_eq!(o.install_type, Some(InstallType::Compact));
        assert_eq!(o.tasks, vec!["desktopicon", "folderassoc"]);
        let round = SilentOptions::parse(&o.to_switches()).unwrap();
        assert_eq!(round.install_type, o.install_type);
        assert_eq!(round.tasks, o.tasks);
        assert!(SilentOptions::parse(&["/BOGUS".into()]).is_err());
        assert!(SilentOptions::parse(&["/TYPE=huge".into()]).is_err());
        assert!(SilentOptions::parse(&["plain".into()]).is_err());
        let c = SilentOptions::parse(&["/COMPONENTS=core,apps\\terminal".into()]).unwrap();
        assert_eq!(c.install_type, Some(InstallType::Custom));
        // /TYPE=custom + /COMPONENTS (the round-trip shape) stays valid.
        assert!(SilentOptions::parse(&["/TYPE=custom".into(), "/COMPONENTS=core".into(),]).is_ok());
    }

    #[test]
    fn silent_switches_repeats_and_conflicts_refused() {
        for args in [
            vec!["/DIR=/a", "/DIR=/b"],
            vec!["/TYPE=full", "/TYPE=compact"],
            vec!["/COMPONENTS=core", "/COMPONENTS=shell"],
            vec!["/TASKS=desktopicon", "/TASKS=folderassoc"],
            vec!["/LOG=/a.log", "/LOG=/b.log"],
            vec!["/VERYSILENT", "/VERYSILENT"],
            vec!["/DRYRUN", "/DRY-RUN"],
            vec!["/CURRENTUSER", "/ALLUSERS"],
            vec!["/ALLUSERS", "/CURRENTUSER"],
            vec!["/SILENT", "/VERYSILENT"],
            vec!["/VERYSILENT", "/SILENT"],
            vec!["/FORCE=yes"],
            vec!["/DIR="],
            vec!["/DIR=\"\""],
            vec!["/LOG="],
            vec!["/COMPONENTS="],
            vec!["/TASKS=,"],
            vec!["/TYPE=full", "/COMPONENTS=core"],
            vec!["/COMPONENTS=core", "/TYPE=full"],
        ] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            assert!(SilentOptions::parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn hostile_catalog_rows_refuse() {
        let header = "id\tbinary\tdisplay\tgroup\tnodisplay\tcomment\n";
        let row = |id: &str, binary: &str, group: &str| {
            format!("{header}{id}\t{binary}\tX\t{group}\tfalse\tc\n")
        };
        for tsv in [
            row("evil", "../../evil", "apps"),
            row("../evil", "crabby-evil", "apps"),
            row("ok", "crabby-ok", "root"),
            format!(
                "{header}dup\tcrabby-a\tX\tapps\tfalse\tc\ndup\tcrabby-b\tY\tapps\tfalse\tc\n"
            ),
            format!(
                "{header}a\tcrabby-x\tX\tapps\tfalse\tc\nb\tcrabby-x\tY\tapps\tfalse\tc\n"
            ),
            // Renamed header column blanks a field silently.
            "id\tbinary\tdisplay\tgroup\tnodisplay\tnote\nok\tcrabby-ok\tX\tapps\tfalse\tc\n"
                .to_string(),
            // Bad nodisplay vocabulary.
            format!("{header}ok\tcrabby-ok\tX\tapps\tyes\tc\n"),
            // Duplicate display: two shortcuts, one file name.
            format!("{header}a\tcrabby-a\tSame\tapps\tfalse\tc\nb\tcrabby-b\tSame\tapps\tfalse\tc\n"),
            // Unknown/duplicate header columns launder fields.
            "id\tbinary\tdisplay\tgroup\tnodisplay\tcomment\tcomment\nok\tcrabby-ok\tX\tapps\tfalse\tc\tc\n"
                .to_string(),
            "id\tbinary\tdisplay\tgroup\tnodisplay\tcomment\textra\nok\tcrabby-ok\tX\tapps\tfalse\tc\tc\n"
                .to_string(),
            // Short row: trailing fields silently blank.
            format!("{header}ok\tcrabby-ok\tX\tapps\tfalse\n"),
            // Reserved/trailing-dot display is not a shortcut name.
            format!("{header}ok\tcrabby-ok\tCON\tapps\tfalse\tc\n"),
            format!("{header}ok\tcrabby-ok\tName.\tapps\tfalse\tc\n"),
        ] {
            assert!(
                AppManifest::from_catalog_tsv(&tsv, TargetOs::Linux).is_err(),
                "{tsv:?}"
            );
        }
        assert!(
            AppManifest::from_catalog_tsv(&row("ok", "crabby-ok", "apps"), TargetOs::Linux).is_ok()
        );
    }

    #[test]
    fn catalog_manifest_mirrors_iss_shape() {
        let win = AppManifest::from_catalog(TargetOs::Windows).unwrap();
        let full = win.resolve_components(InstallType::Full, None).unwrap();
        assert!(full.contains("core") && full.contains("apps\\terminal"));
        assert!(!full.contains("shell"), "shell is opt-in only");
        let files = win.selected_files(&full);
        assert!(files
            .iter()
            .any(|f| f.dest_rel == Path::new("crabbyfiles.exe")));
        assert!(files
            .iter()
            .any(|f| f.dest_rel == Path::new("crabby_shell.dll")));
        assert!(!files
            .iter()
            .any(|f| f.dest_rel == Path::new("crabby-shell.exe")));
        let compact = win.resolve_components(InstallType::Compact, None).unwrap();
        assert_eq!(compact.len(), 1);
        let custom = win
            .resolve_components(
                InstallType::Custom,
                Some(&["apps".to_string(), "shell".to_string()]),
            )
            .unwrap();
        assert!(custom.contains("apps\\terminal") && custom.contains("shell"));
        assert!(!custom.contains("tools\\store"));
        assert!(win
            .resolve_components(InstallType::Custom, Some(&["nope".to_string()]))
            .is_err());
        // Registry plan is HKCU-only and task-gated.
        assert!(win.selected_registry(&[]).is_empty());
        let reg = win.selected_registry(&["folderassoc".to_string()]);
        assert_eq!(reg.len(), 2);
        assert!(reg.iter().all(|r| r.root == "HKCU"));
    }

    #[test]
    fn dry_run_touches_nothing() {
        let base = temp_dir("dry");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        let report = install(
            &test_manifest(),
            &request(
                &src,
                &dst,
                &["/VERYSILENT", "/DRYRUN", "/TASKS=folderassoc"],
            ),
        )
        .unwrap();
        assert!(report.dry_run);
        assert_eq!(report.installed_files.len(), 3, "full minus shell");
        assert!(!dst.exists(), "dry run must not create the install root");
        assert!(report
            .actions
            .iter()
            .all(|a| a.gate == Gate::PlannedNotApplied));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn execute_installs_manifest_and_uninstalls_cleanly() {
        let base = temp_dir("exec");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        let shortcuts = base.join("applications");
        let mut req = request(&src, &dst, &["/VERYSILENT"]);
        req.shortcuts_dir = Some(shortcuts.clone());
        let report = install(&test_manifest(), &req).unwrap();
        assert_eq!(report.installed_files.len(), 3);
        assert_eq!(
            fs::read_to_string(dst.join("crabbyfiles")).unwrap(),
            "core-v1"
        );
        assert!(!dst.join("crabby-shell").exists());
        let desktop = shortcuts.join("Crabby-Terminal.desktop");
        assert!(fs::read_to_string(&desktop)
            .unwrap()
            .contains("[Desktop Entry]"));
        let m = read_uninstall_manifest(&dst).unwrap();
        assert_eq!(m.version, "1.2.3");
        assert_eq!(m.files.len(), 3);
        assert!(m.files.iter().all(|f| f.sha256.len() == 64));
        // User-added file survives uninstall; root stays.
        fs::write(dst.join("mine.txt"), "keep").unwrap();
        let un = uninstall(&dst, false, false).unwrap();
        assert_eq!(un.removed.len(), 3);
        assert!(!un.root_removed);
        assert_eq!(fs::read_to_string(dst.join("mine.txt")).unwrap(), "keep");
        assert!(!dst.join(META_DIR).exists());
        assert!(
            !desktop.exists(),
            "uninstall removes written .desktop files"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn upgrade_sweeps_deselected_and_rollback_restores() {
        let base = temp_dir("upgrade");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        assert!(dst.join("crabby-terminal").exists());
        // Compact upgrade: terminal is deselected and swept.
        let report = install(
            &test_manifest(),
            &request(&src, &dst, &["/VERYSILENT", "/TYPE=compact"]),
        )
        .unwrap();
        assert_eq!(report.swept_files, vec![PathBuf::from("crabby-terminal")]);
        assert!(!dst.join("crabby-terminal").exists());
        // Failing reinstall rolls back to the compact state.
        fs::write(src.join("crabbyfiles"), "core-v2").unwrap();
        let mut req = request(&src, &dst, &["/VERYSILENT"]);
        req.fail_after_files = Some(1);
        let err = install(&test_manifest(), &req).unwrap_err();
        assert!(err.contains("rolled back"), "{err}");
        assert_eq!(
            fs::read_to_string(dst.join("crabbyfiles")).unwrap(),
            "core-v1"
        );
        assert!(!dst.join("crabby-terminal").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn failed_fresh_install_leaves_no_trace() {
        let base = temp_dir("failfresh");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        let mut req = request(&src, &dst, &["/VERYSILENT"]);
        req.fail_after_files = Some(2);
        assert!(install(&test_manifest(), &req).is_err());
        assert!(!dst.exists(), "rollback removes the created root");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn crash_recovery_rolls_back_uncommitted_journal() {
        let base = temp_dir("crash");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        // Simulate a crash mid-upgrade: journal without commit,
        // one file already replaced, backup holding the old one.
        let meta = dst.join(META_DIR);
        fs::create_dir_all(meta.join("backup")).unwrap();
        fs::copy(dst.join("crabbyfiles"), meta.join("backup/0.bak")).unwrap();
        fs::write(dst.join("crabbyfiles"), "half-written").unwrap();
        fs::write(
            meta.join(JOURNAL_FILE),
            format!(
                "# crabby install journal v1\nfile\tcrabbyfiles\t{}\n",
                esc(&meta.join("backup/0.bak").display().to_string())
            ),
        )
        .unwrap();
        assert!(recover(&dst).unwrap());
        assert_eq!(
            fs::read_to_string(dst.join("crabbyfiles")).unwrap(),
            "core-v1"
        );
        // Committed journal: recovery is a no-op.
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        assert!(!recover(&dst).unwrap());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn uninstall_keeps_modified_files_unless_forced() {
        let base = temp_dir("modified");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        fs::write(dst.join("crabbyfiles"), "user patched").unwrap();
        let un = uninstall(&dst, false, false).unwrap();
        assert_eq!(un.kept.len(), 1);
        assert!(dst.join("crabbyfiles").exists());
        // Manifest is gone after uninstall, so force needs a
        // fresh install first (documented behavior).
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        fs::write(dst.join("crabbyfiles"), "user patched").unwrap();
        let un = uninstall(&dst, true, false).unwrap();
        assert!(un.kept.is_empty() && un.root_removed);
        assert!(!dst.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn preflight_refuses_missing_payload_overlap_and_traversal() {
        let base = temp_dir("preflight");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        fs::remove_file(src.join("crabby-terminal")).unwrap();
        let err = install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap_err();
        assert!(
            err.contains("preflight") && err.contains("missing"),
            "{err}"
        );
        assert!(!dst.exists());
        // Dest inside source is refused.
        make_payload(&src);
        let inside = src.join("app");
        assert!(install(&test_manifest(), &request(&src, &inside, &["/VERYSILENT"])).is_err());
        // Traversal in a manifest dest is refused.
        let mut evil = test_manifest();
        evil.files[0].dest_rel = PathBuf::from("../escape");
        assert!(install(&evil, &request(&src, &dst, &["/VERYSILENT"])).is_err());
        assert!(!base.join("escape").exists());
        // Not enough space (injected figure) is refused.
        let mut req = request(&src, &dst, &["/VERYSILENT"]);
        req.available_bytes = Some(1);
        assert!(install(&test_manifest(), &req).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_plan_is_gated_not_applied() {
        let base = temp_dir("winplan");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        let mut req = request(
            &src,
            &dst,
            &["/VERYSILENT", "/DRYRUN", "/TASKS=folderassoc"],
        );
        req.target = TargetOs::Windows;
        let report = install(&test_manifest(), &req).unwrap();
        assert!(report
            .actions
            .iter()
            .any(|a| a.description.contains("registry HKCU")));
        assert!(report
            .actions
            .iter()
            .any(|a| a.description.contains(".lnk")));
        assert!(report
            .actions
            .iter()
            .all(|a| a.gate == Gate::PlannedNotApplied));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_destination_components_are_refused() {
        use std::os::unix::fs::symlink;
        let base = temp_dir("symlink-dest");
        let (src, dst, victim) = (base.join("payload"), base.join("app"), base.join("victim"));
        make_payload(&src);
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep.txt"), "keep").unwrap();

        // Symlinked meta dir: staging/journal/manifest must not
        // be written (or cleaned) through the link.
        fs::create_dir_all(&dst).unwrap();
        symlink(&victim, dst.join(META_DIR)).unwrap();
        assert!(install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).is_err());
        assert_eq!(fs::read_to_string(victim.join("keep.txt")).unwrap(), "keep");
        assert!(!victim.join("staging").exists());
        fs::remove_file(dst.join(META_DIR)).unwrap();

        // Symlinked payload parent under dest (docs/ -> victim):
        // the guide must not land in the victim tree.
        symlink(&victim, dst.join("docs")).unwrap();
        assert!(install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).is_err());
        assert!(!victim.join("guide.md").exists());
        fs::remove_file(dst.join("docs")).unwrap();

        // Symlinked shortcut file: fs::write must not follow it.
        let shortcuts = base.join("shortcuts");
        fs::create_dir_all(&shortcuts).unwrap();
        symlink(
            victim.join("keep.txt"),
            shortcuts.join("Crabby-Terminal.desktop"),
        )
        .unwrap();
        let mut req = request(&src, &dst, &["/VERYSILENT"]);
        req.shortcuts_dir = Some(shortcuts);
        assert!(install(&test_manifest(), &req).is_err());
        assert_eq!(fs::read_to_string(victim.join("keep.txt")).unwrap(), "keep");

        // Clean install, then uninstall must refuse a symlinked
        // meta dir instead of removing through it.
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        let meta = dst.join(META_DIR);
        fs::rename(&meta, base.join("meta-real")).unwrap();
        symlink(&victim, &meta).unwrap();
        assert!(uninstall(&dst, true, false).is_err());
        assert_eq!(fs::read_to_string(victim.join("keep.txt")).unwrap(), "keep");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn planted_journal_and_manifest_paths_refuse_whole() {
        use std::os::unix::fs::symlink;
        let base = temp_dir("planted");
        let (src, dst, victim) = (base.join("payload"), base.join("app"), base.join("victim"));
        make_payload(&src);
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep.txt"), "keep").unwrap();
        fs::write(
            victim.join("evil.desktop"),
            "[Desktop Entry]\nExec=/bin/true\n",
        )
        .unwrap();
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        let meta = dst.join(META_DIR);
        // Each planted journal must refuse whole: recover errors,
        // nothing in the victim tree is deleted or copied over,
        // and the installed file is not rolled back piecemeal.
        for journal in [
            format!(
                "# crabby install journal v1\nmkdir\t{}\n",
                esc(&victim.join(META_DIR).display().to_string())
            ),
            format!(
                "# crabby install journal v1\nmkdir\t{}\n",
                esc(&dst.join("../victim").display().to_string())
            ),
            format!(
                "# crabby install journal v1\nfile\tcrabbyfiles\t{}\n",
                esc(&victim.join("keep.txt").display().to_string())
            ),
            "# crabby install journal v1\nfile\t../victim/keep.txt\t-\n".to_string(),
            format!(
                "# crabby install journal v1\nswept\tcrabbyfiles\t{}\n",
                esc(&meta
                    .join("backup/../../victim/keep.txt")
                    .display()
                    .to_string())
            ),
            "# crabby install journal v1\ncommit\nfile\tcrabbyfiles\t-\n".to_string(),
            "file\tcrabbyfiles\t-\n".to_string(),
            "# crabby install journal v1\nbogus\tx\n".to_string(),
        ] {
            fs::write(meta.join(JOURNAL_FILE), &journal).unwrap();
            assert!(recover(&dst).is_err(), "journal must refuse: {journal:?}");
            assert_eq!(fs::read_to_string(victim.join("keep.txt")).unwrap(), "keep");
            assert_eq!(
                fs::read_to_string(dst.join("crabbyfiles")).unwrap(),
                "core-v1"
            );
        }
        // Symlinked journal file refuses instead of being read.
        fs::remove_file(meta.join(JOURNAL_FILE)).unwrap();
        symlink(victim.join("keep.txt"), meta.join(JOURNAL_FILE)).unwrap();
        assert!(recover(&dst).is_err());
        fs::remove_file(meta.join(JOURNAL_FILE)).unwrap();

        // Planted uninstall manifest: shortcut-file outside the
        // recorded dir / not referencing dest, and traversal
        // file entries, refuse or keep — never delete victim.
        let good = fs::read_to_string(meta.join(MANIFEST_FILE)).unwrap();
        let planted = format!(
            "{good}shortcut-dir\t{}\nshortcut-file\t{}\n",
            esc(&base.join("applications").display().to_string()),
            esc(&victim.join("evil.desktop").display().to_string())
        );
        fs::write(meta.join(MANIFEST_FILE), planted).unwrap();
        assert!(uninstall(&dst, true, false).is_err());
        assert!(victim.join("evil.desktop").exists());
        // No recorded dir, shape-valid .desktop that does not
        // reference this install root: kept, not deleted.
        let planted = format!(
            "{good}shortcut-file\t{}\n",
            esc(&victim.join("evil.desktop").display().to_string())
        );
        fs::write(meta.join(MANIFEST_FILE), planted).unwrap();
        let un = uninstall(&dst, true, false).unwrap();
        assert!(victim.join("evil.desktop").exists());
        assert!(
            un.kept
                .iter()
                .any(|(p, _)| p == &victim.join("evil.desktop")),
            "{:?}",
            un.kept
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn source_symlinks_refused_and_modes_masked() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base = temp_dir("srcmode");
        let (src, dst, victim) = (base.join("payload"), base.join("app"), base.join("victim"));
        make_payload(&src);
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("secret"), "secret").unwrap();
        // Symlinked payload file: target contents must not install.
        fs::remove_file(src.join("crabby-terminal")).unwrap();
        symlink(victim.join("secret"), src.join("crabby-terminal")).unwrap();
        assert!(install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).is_err());
        assert!(!dst.join("crabby-terminal").exists());
        // Symlinked payload parent.
        fs::remove_file(src.join("crabby-terminal")).unwrap();
        fs::write(src.join("crabby-terminal"), "term").unwrap();
        fs::remove_dir_all(src.join("docs")).unwrap();
        symlink(&victim, src.join("docs")).unwrap();
        assert!(install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).is_err());
        fs::remove_file(src.join("docs")).unwrap();
        fs::create_dir_all(src.join("docs")).unwrap();
        fs::write(src.join("docs/guide.md"), "guide").unwrap();
        // Setuid + world-writable executable and world-writable
        // data file land masked: 0755 / 0644, no setuid.
        fs::set_permissions(src.join("crabbyfiles"), fs::Permissions::from_mode(0o4777)).unwrap();
        fs::set_permissions(src.join("docs/guide.md"), fs::Permissions::from_mode(0o666)).unwrap();
        install(&test_manifest(), &request(&src, &dst, &["/VERYSILENT"])).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dst.join("crabbyfiles")), 0o755);
        assert_eq!(mode(&dst.join("docs/guide.md")), 0o644);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn desktop_exec_quoting_and_name_validation() {
        assert_eq!(
            desktop_exec_value(Path::new("/opt/crabby/crabby-terminal")).unwrap(),
            "/opt/crabby/crabby-terminal"
        );
        assert_eq!(
            desktop_exec_value(Path::new("/home/a b/crabby-terminal")).unwrap(),
            "\"/home/a b/crabby-terminal\""
        );
        assert_eq!(
            desktop_exec_value(Path::new("/home/a\"b$c/crabby")).unwrap(),
            "\"/home/a\\\"b\\$c/crabby\""
        );
        assert!(desktop_exec_value(Path::new("/home/a\nb/crabby")).is_err());
        assert_eq!(
            desktop_file_name("Crabby Terminal").unwrap(),
            "Crabby-Terminal.desktop"
        );
        for bad in ["../evil", "a/b", "a\\b", "..", "", "a\nb"] {
            assert!(desktop_file_name(bad).is_err(), "{bad:?}");
        }
        // End to end: dest with a space produces a quoted Exec.
        let base = temp_dir("space dest");
        let (src, dst) = (base.join("payload"), base.join("my app"));
        make_payload(&src);
        let shortcuts = base.join("applications");
        let mut req = request(&src, &dst, &["/VERYSILENT"]);
        req.shortcuts_dir = Some(shortcuts.clone());
        install(&test_manifest(), &req).unwrap();
        let text = fs::read_to_string(shortcuts.join("Crabby-Terminal.desktop")).unwrap();
        assert!(
            text.contains(&format!(
                "Exec=\"{}\"",
                dst.join("crabby-terminal")
                    .display()
                    .to_string()
                    .replace('\\', "\\\\")
            )),
            "{text}"
        );
        // And uninstall still removes it (content references dest).
        uninstall(&dst, false, false).unwrap();
        assert!(!shortcuts.join("Crabby-Terminal.desktop").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unknown_and_duplicate_tasks_and_components_refuse() {
        // Duplicate list entries refuse at parse time.
        for args in [
            vec!["/COMPONENTS=core,core"],
            vec!["/TASKS=folderassoc,folderassoc"],
        ] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            assert!(SilentOptions::parse(&args).is_err(), "{args:?}");
        }
        // A typo'd task refuses the install instead of
        // succeeding without the requested task.
        let base = temp_dir("badtask");
        let (src, dst) = (base.join("payload"), base.join("app"));
        make_payload(&src);
        let err = install(
            &test_manifest(),
            &request(&src, &dst, &["/VERYSILENT", "/TASKS=folderasoc"]),
        )
        .unwrap_err();
        assert!(err.contains("unknown task"), "{err}");
        assert!(!dst.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn planted_minimal_or_duplicate_manifest_and_journal_refuse() {
        let base = temp_dir("planted");
        let dst = base.join("app");
        let meta = dst.join(META_DIR);
        fs::create_dir_all(&meta).unwrap();
        let hash = "a".repeat(64);
        let good = format!(
            "# crabby uninstall manifest v1\napp\tCrabbyFiles\nversion\t1.2.3\napp-id\t{APP_ID}\ncomponents\tcore\nfile\tcrabbyfiles\t{hash}\t7\n"
        );
        fs::write(meta.join(MANIFEST_FILE), &good).unwrap();
        assert!(read_uninstall_manifest(&dst).is_ok());
        for bad in [
            // Header + app only: not an install record.
            "# crabby uninstall manifest v1\napp\tCrabbyFiles\n".to_string(),
            // Duplicate scalar shadowing.
            format!("{good}app-id\t{{OTHER}}\n"),
            // Duplicate file entry.
            format!("{good}file\tcrabbyfiles\t{hash}\t7\n"),
            // Uppercase hash / non-canonical size.
            good.replace(&hash, &"A".repeat(64)),
            good.replace("\t7\n", "\t+7\n"),
            good.replace("\t7\n", "\t007\n"),
        ] {
            fs::write(meta.join(MANIFEST_FILE), &bad).unwrap();
            assert!(read_uninstall_manifest(&dst).is_err(), "{bad}");
            assert!(uninstall(&dst, false, true).is_err(), "{bad}");
        }
        // Journal: duplicate rel, reused backup, and
        // non-canonical backup stem all refuse whole.
        let backup = meta.join("backup").join("0.bak");
        let journal = |body: String| {
            fs::write(meta.join(JOURNAL_FILE), body).unwrap();
            read_journal(&dst)
        };
        let ok = format!(
            "# crabby install journal v1\nfile\ta.txt\t{}\n",
            backup.display().to_string().replace('\\', "\\\\")
        );
        assert!(journal(ok.clone()).is_ok());
        assert!(journal(format!("{ok}file\ta.txt\t-\n")).is_err());
        assert!(journal(format!(
            "{ok}file\tb.txt\t{}\n",
            backup.display().to_string().replace('\\', "\\\\")
        ))
        .is_err());
        assert!(journal(format!(
            "# crabby install journal v1\nfile\ta.txt\t{}\n",
            meta.join("backup")
                .join("001.bak")
                .display()
                .to_string()
                .replace('\\', "\\\\")
        ))
        .is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn proof32_noncanonical_escapes_refuse_journal_and_manifest() {
        let base = temp_dir("proof32esc");
        let dst = base.join("app");
        let meta = dst.join(META_DIR);
        fs::create_dir_all(&meta).unwrap();
        // \q was silently rewritten to q: rollback/uninstall
        // would act on a path the journal never named.
        for journal in [
            "# crabby install journal v1\nfile\tbad\\qname.txt\t-\n",
            "# crabby install journal v1\nfile\ttrail\\\t-\n",
            "# crabby install journal v1\nmkdir\tbad\\rdir\n",
        ] {
            fs::write(meta.join(JOURNAL_FILE), journal).unwrap();
            assert!(read_journal(&dst).is_err(), "{journal:?}");
        }
        let hash = "a".repeat(64);
        let manifest = format!(
            "# crabby uninstall manifest v1\napp\tCrabby\\qFiles\nversion\t1\napp-id\t{APP_ID}\ncomponents\tcore\nfile\tcrabbyfiles\t{hash}\t7\n"
        );
        fs::write(meta.join(MANIFEST_FILE), manifest).unwrap();
        assert!(read_uninstall_manifest(&dst).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_silent_options_no_quote_or_list_repair() {
        // trim_matches('"') stripped any number of quotes from
        // either end, and split_list trimmed/filtered items:
        // spellings Inno Setup never emits were repaired into a
        // retargeted install instead of refused.
        for args in [
            vec!["/DIR=\"\"\"C:\\App\"\"\""],
            vec!["/DIR=C:\\App\""],
            vec!["/DIR=\"C:\\App"],
            vec!["/COMPONENTS=core,,shell"],
            vec!["/COMPONENTS=core,"],
            vec!["/COMPONENTS= core , shell"],
            vec!["/TASKS=\"desktopicon\",folderassoc"],
            vec!["/TASKS=desktopicon,DESKTOPICON"],
            vec!["/COMPONENTS=core,CORE"],
        ] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            assert!(SilentOptions::parse(&args).is_err(), "{args:?}");
        }
        // One exact quote pair (the Inno spelling) still parses.
        let o = SilentOptions::parse(&["/DIR=\"C:\\My App\"".into()]).unwrap();
        assert_eq!(o.dir.as_deref(), Some(std::path::Path::new("C:\\My App")));
    }

    #[test]
    fn proof144_catalog_display_comment_format_chars_refuse() {
        // Display/comment become shortcut name/text: bidi and
        // zero-width format chars spoof the shortcut identity
        // and were accepted (only control chars refused). A
        // trailing/double hyphen is not a catalog slug either.
        let header = "id\tbinary\tdisplay\tgroup\tnodisplay\tcomment\n";
        for tsv in [
            format!("{header}ok\tcrabby-ok\tEvil\u{202e}gpj\tapps\tfalse\tc\n"),
            format!("{header}ok\tcrabby-ok\tX\tapps\tfalse\tsee\u{200b}me\n"),
            format!("{header}ok-\tcrabby-ok\tX\tapps\tfalse\tc\n"),
            format!("{header}ok\tcrabby--ok\tX\tapps\tfalse\tc\n"),
        ] {
            assert!(
                AppManifest::from_catalog_tsv(&tsv, TargetOs::Linux).is_err(),
                "{tsv:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof166_tests {
    use super::*;

    #[test]
    fn proof166_catalog_tsv_exact_lf_grammar() {
        // The embedded catalog is LF TSV with no trailing
        // whitespace; lines()+trim_end() repaired CRLF and
        // trailing-space/NBSP rows other catalog consumers
        // parse differently, and whitespace-only lines were
        // silently skipped.
        let header = "id\tbinary\tdisplay\tgroup\tnodisplay\tcomment\n";
        let good = format!("{header}ok\tcrabby-ok\tX\tapps\tfalse\tc\n");
        assert!(AppManifest::from_catalog_tsv(&good, TargetOs::Linux).is_ok());
        for bad in [
            good.replace('\n', "\r\n"),
            format!("{header}ok\tcrabby-ok\tX\tapps\tfalse\tc \n"),
            format!("{header}ok\tcrabby-ok\tX\tapps\tfalse\tc\u{a0}\n"),
            format!("{header}   \nok\tcrabby-ok\tX\tapps\tfalse\tc\n"),
            format!("{header}ok\tcrabby-ok\tX\tapps\tfalse\tc"),
        ] {
            assert!(
                AppManifest::from_catalog_tsv(&bad, TargetOs::Linux).is_err(),
                "{bad:?}"
            );
        }
    }
}
