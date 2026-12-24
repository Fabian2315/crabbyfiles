//! Plugin API types: manifests, capability permissions, command
//! registration, and sandboxed action dispatch.
//!
//! A plugin ships a TOML manifest (parsed with foundation's [`Config`]):
//!
//! ```toml
//! [plugin]
//! id = "copy-path-plus"
//! name = "Copy Path Plus"
//! version = "1.2.0"
//! author = "Example"
//! description = "Extra copy commands"
//! entry = "plugin.wasm"
//! permissions = ["clipboard.write", "ui.notify"]
//!
//! [command.copy-as-markdown]
//! title = "Copy as Markdown Link"
//! shortcut = "ctrl+shift+m"
//! requires = ["clipboard.write"]
//! ```
//!
//! Plugins never touch the host directly. They declare capabilities up
//! front, the user grants a subset, and every action goes through
//! [`PluginRuntime::invoke`], which checks the command's required
//! capabilities against the grant before dispatching to the host.

use foundation::Config;
use std::collections::{BTreeSet, HashMap};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginError {
    InvalidManifest(String),
    DuplicatePlugin(String),
    DuplicateCommand(String),
    UnknownPlugin(String),
    UnknownCommand(String),
    PermissionDenied {
        plugin: String,
        missing: Vec<Capability>,
    },
    Host(String),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PluginError::InvalidManifest(m) => write!(f, "invalid plugin manifest: {m}"),
            PluginError::DuplicatePlugin(id) => write!(f, "plugin already registered: {id}"),
            PluginError::DuplicateCommand(id) => write!(f, "command already registered: {id}"),
            PluginError::UnknownPlugin(id) => write!(f, "unknown plugin: {id}"),
            PluginError::UnknownCommand(id) => write!(f, "unknown command: {id}"),
            PluginError::PermissionDenied { plugin, missing } => {
                let names: Vec<&str> = missing.iter().map(|c| c.as_str()).collect();
                write!(f, "plugin {plugin} lacks permission: {}", names.join(", "))
            }
            PluginError::Host(m) => write!(f, "plugin host error: {m}"),
        }
    }
}
impl std::error::Error for PluginError {}

pub type Result<T> = std::result::Result<T, PluginError>;

/// A capability a plugin may request. The user grants a subset at
/// install/enable time; dispatch enforces the grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    FsRead,
    FsWrite,
    ClipboardRead,
    ClipboardWrite,
    Network,
    UiNotify,
    UiDialog,
    ShellOpen,
    Settings,
}

impl Capability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Capability::FsRead => "fs.read",
            Capability::FsWrite => "fs.write",
            Capability::ClipboardRead => "clipboard.read",
            Capability::ClipboardWrite => "clipboard.write",
            Capability::Network => "network",
            Capability::UiNotify => "ui.notify",
            Capability::UiDialog => "ui.dialog",
            Capability::ShellOpen => "shell.open",
            Capability::Settings => "settings",
        }
    }

    pub fn parse(s: &str) -> Option<Capability> {
        Some(match s {
            "fs.read" => Capability::FsRead,
            "fs.write" => Capability::FsWrite,
            "clipboard.read" => Capability::ClipboardRead,
            "clipboard.write" => Capability::ClipboardWrite,
            "network" => Capability::Network,
            "ui.notify" => Capability::UiNotify,
            "ui.dialog" => Capability::UiDialog,
            "shell.open" => Capability::ShellOpen,
            "settings" => Capability::Settings,
            _ => return None,
        })
    }

    pub fn all() -> &'static [Capability] {
        &[
            Capability::FsRead,
            Capability::FsWrite,
            Capability::ClipboardRead,
            Capability::ClipboardWrite,
            Capability::Network,
            Capability::UiNotify,
            Capability::UiDialog,
            Capability::ShellOpen,
            Capability::Settings,
        ]
    }

    /// Human-readable explanation shown in the permission prompt.
    pub fn describe(&self) -> &'static str {
        match self {
            Capability::FsRead => "Read files and folders",
            Capability::FsWrite => "Create, modify and delete files",
            Capability::ClipboardRead => "Read the clipboard",
            Capability::ClipboardWrite => "Write to the clipboard",
            Capability::Network => "Access the network",
            Capability::UiNotify => "Show notifications",
            Capability::UiDialog => "Show dialogs",
            Capability::ShellOpen => "Open files with other apps",
            Capability::Settings => "Read and write its own settings",
        }
    }
}

/// A set of granted (or requested) capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PermissionSet {
    caps: BTreeSet<Capability>,
}

impl PermissionSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_caps(caps: impl IntoIterator<Item = Capability>) -> Self {
        PermissionSet {
            caps: caps.into_iter().collect(),
        }
    }

    pub fn grant(&mut self, cap: Capability) {
        self.caps.insert(cap);
    }

    pub fn revoke(&mut self, cap: Capability) {
        self.caps.remove(&cap);
    }

    pub fn allows(&self, cap: Capability) -> bool {
        self.caps.contains(&cap)
    }

    pub fn allows_all(&self, required: &[Capability]) -> bool {
        required.iter().all(|c| self.allows(*c))
    }

    /// Capabilities in `required` that are not granted.
    pub fn missing(&self, required: &[Capability]) -> Vec<Capability> {
        required
            .iter()
            .copied()
            .filter(|c| !self.allows(*c))
            .collect()
    }

    /// Intersection with another set (e.g. requested ∩ granted).
    pub fn intersect(&self, other: &PermissionSet) -> PermissionSet {
        PermissionSet {
            caps: self.caps.intersection(&other.caps).copied().collect(),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = Capability> + '_ {
        self.caps.iter().copied()
    }

    pub fn len(&self) -> usize {
        self.caps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty()
    }
}

/// One command a plugin contributes (menu item / palette entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginCommand {
    pub id: String,
    pub title: String,
    pub shortcut: Option<String>,
    /// Capabilities this command needs; must be a subset of the
    /// manifest's requested permissions.
    pub requires: Vec<Capability>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: Option<String>,
    pub description: Option<String>,
    pub entry: Option<String>,
    pub permissions: PermissionSet,
    pub commands: Vec<PluginCommand>,
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.' || c == '_'
        })
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id.chars().last().is_some_and(|c| c.is_ascii_alphanumeric())
        && !id.contains("..")
}

fn valid_version(v: &str) -> bool {
    // Canonical MAJOR.MINOR.PATCH with optional -prerelease:
    // no leading zeros, bounded components, prerelease is
    // dot-separated [0-9A-Za-z-] identifiers (numeric ones
    // without leading zeros). Build metadata is not accepted.
    let (core, prerelease) = match v.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (v, None),
    };
    let canonical_num = |p: &str| {
        !p.is_empty()
            && p.len() <= 9
            && p.bytes().all(|b| b.is_ascii_digit())
            && (p.len() == 1 || !p.starts_with('0'))
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || !parts.iter().all(|p| canonical_num(p)) {
        return false;
    }
    match prerelease {
        None => true,
        Some(pre) => {
            !pre.is_empty()
                && pre.len() <= 64
                && pre.split('.').all(|part| {
                    !part.is_empty()
                        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && (!part.bytes().all(|b| b.is_ascii_digit()) || canonical_num(part))
                })
        }
    }
}

/// Display text shown in the consent prompt / menus: bounded,
/// non-blank, and free of format/bidi/control forgery.
fn valid_display_text(s: &str, max_len: usize, multiline: bool) -> bool {
    // Exact text only: padding is not trimmed into the consent
    // prompt, where it could shift/forge the displayed identity.
    s.trim() == s
        && !s.is_empty()
        && s.len() <= max_len
        && s.chars().all(|c| {
            !crate::accessibility::is_format_char(c)
                && (!c.is_control() || (multiline && (c == '\n' || c == '\t')))
        })
}

fn valid_shortcut(s: &str) -> bool {
    // Token grammar: `ctrl+shift+m`. Duplicate tokens and a
    // modifier-only chord are not a shortcut the host can bind,
    // and a bare `-`/`_` token is punctuation, not a key.
    const MODIFIERS: &[&str] = &[
        "ctrl", "control", "shift", "alt", "meta", "cmd", "command", "super", "win", "option",
    ];
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let tokens: Vec<String> = s.split('+').map(|t| t.to_ascii_lowercase()).collect();
    tokens.iter().all(|t| {
        !t.is_empty()
            && t.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && t.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    }) && tokens
        .iter()
        .enumerate()
        .all(|(i, t)| !tokens[..i].contains(t))
        && tokens.iter().any(|t| !MODIFIERS.contains(&t.as_str()))
}

/// Entry wasm: a plain relative `.wasm` path inside the plugin
/// directory, spelled the same on every OS (no backslash or
/// drive/absolute forms that only escape on Windows).
fn valid_entry(entry: &str) -> bool {
    !entry.is_empty()
        && entry.len() <= 256
        && entry.ends_with(".wasm")
        && !entry.contains('\\')
        && !entry.contains(':')
        && !entry
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::accessibility::is_format_char(c))
        && entry.split('/').all(|part| {
            // No hidden segments, no trailing-dot segments
            // (Windows strips them, aliasing another path), and
            // no DOS device stems (`con.wasm` is not a file on
            // Windows).
            let stem = part.split('.').next().unwrap_or_default();
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !matches!(
                    stem.to_ascii_uppercase().as_str(),
                    "CON" | "PRN" | "AUX" | "NUL"
                )
                && !(stem.len() == 4
                    && (stem.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("COM"))
                        || stem.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("LPT")))
                    && stem.as_bytes()[3].is_ascii_digit()
                    && stem.as_bytes()[3] != b'0')
        })
        // The final segment needs a real stem before `.wasm`.
        && entry
            .rsplit('/')
            .next()
            .is_some_and(|last| last.len() > ".wasm".len())
        && !entry
            .split('/')
            .next()
            .is_some_and(|first| first.len() == 2 && first.ends_with(':'))
}

fn parse_capability_items(
    items: Option<&[foundation::config::Value]>,
    path: &str,
) -> Result<Vec<Capability>> {
    let mut caps = Vec::new();
    if let Some(items) = items {
        for item in items {
            let Some(name) = item.as_str() else {
                return Err(PluginError::InvalidManifest(format!(
                    "{path} must be an array of strings"
                )));
            };
            let cap = Capability::parse(name).ok_or_else(|| {
                PluginError::InvalidManifest(format!("unknown capability: {name}"))
            })?;
            if caps.contains(&cap) {
                return Err(PluginError::InvalidManifest(format!(
                    "duplicate capability in {path}: {name}"
                )));
            }
            caps.push(cap);
        }
    }
    Ok(caps)
}

fn parse_capability_list(config: &Config, path: &str) -> Result<Vec<Capability>> {
    // Present but not an array is an error, never silently
    // "no capabilities required".
    match config.get(path) {
        None => Ok(Vec::new()),
        Some(value) => match value.as_array() {
            Some(items) => parse_capability_items(Some(items), path),
            None => Err(PluginError::InvalidManifest(format!(
                "{path} must be an array of strings"
            ))),
        },
    }
}

impl PluginManifest {
    pub fn parse(text: &str) -> Result<PluginManifest> {
        let config =
            Config::parse(text).map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
        // Unknown keys/sections are refused, never ignored: a
        // typo'd `permission=`/`require=` would otherwise parse
        // as a manifest with different consent than spelled.
        for key in config.keys() {
            if !matches!(key, "plugin" | "command") {
                return Err(PluginError::InvalidManifest(format!(
                    "unknown manifest section: {key}"
                )));
            }
        }
        if let Some(plugin) = config.get("plugin") {
            let Some(table) = plugin.as_table() else {
                return Err(PluginError::InvalidManifest(
                    "plugin must be a table".into(),
                ));
            };
            for key in table.keys() {
                if !matches!(
                    key.as_str(),
                    "id" | "name" | "version" | "author" | "description" | "entry" | "permissions"
                ) {
                    return Err(PluginError::InvalidManifest(format!(
                        "unknown plugin field: {key}"
                    )));
                }
            }
        }
        let required = |path: &str| -> Result<String> {
            config
                .get_string(path)
                .map(str::to_string)
                .ok_or_else(|| PluginError::InvalidManifest(format!("missing {path}")))
        };
        let id = required("plugin.id")?;
        if !valid_id(&id) {
            return Err(PluginError::InvalidManifest(format!(
                "invalid plugin id: {id}"
            )));
        }
        let version = required("plugin.version")?;
        if !valid_version(&version) {
            return Err(PluginError::InvalidManifest(format!(
                "invalid version: {version}"
            )));
        }
        let permissions =
            PermissionSet::from_caps(parse_capability_list(&config, "plugin.permissions")?);
        let name = required("plugin.name")?;
        if !valid_display_text(&name, 128, false) {
            return Err(PluginError::InvalidManifest("invalid plugin name".into()));
        }
        // Optional fields, when present, must be strings: a
        // wrong-typed value is not silently dropped.
        let optional = |path: &str| -> Result<Option<String>> {
            match config.get(path) {
                None => Ok(None),
                Some(value) => value.as_str().map(|s| Some(s.to_string())).ok_or_else(|| {
                    PluginError::InvalidManifest(format!("{path} must be a string"))
                }),
            }
        };
        let author = optional("plugin.author")?;
        if author
            .as_deref()
            .is_some_and(|s| !valid_display_text(s, 128, false))
        {
            return Err(PluginError::InvalidManifest("invalid plugin author".into()));
        }
        let description = optional("plugin.description")?;
        if description
            .as_deref()
            .is_some_and(|s| !valid_display_text(s, 1024, true))
        {
            return Err(PluginError::InvalidManifest(
                "invalid plugin description".into(),
            ));
        }
        let entry = optional("plugin.entry")?;
        if entry.as_deref().is_some_and(|s| !valid_entry(s)) {
            return Err(PluginError::InvalidManifest(format!(
                "invalid plugin entry: {}",
                entry.as_deref().unwrap_or_default()
            )));
        }

        let mut commands = Vec::new();
        let mut export_names: Vec<String> = Vec::new();
        if let Some(command_value) = config.get("command") {
            let Some(table) = command_value.as_table() else {
                return Err(PluginError::InvalidManifest(
                    "command must be a table".into(),
                ));
            };
            // BTreeMap: commands come out sorted by id, deterministically.
            for (command_id, value) in table {
                if !valid_id(command_id) {
                    return Err(PluginError::InvalidManifest(format!(
                        "invalid command id: {command_id}"
                    )));
                }
                let Some(fields) = value.as_table() else {
                    return Err(PluginError::InvalidManifest(format!(
                        "command.{command_id} must be a table"
                    )));
                };
                for key in fields.keys() {
                    if !matches!(key.as_str(), "title" | "shortcut" | "requires") {
                        return Err(PluginError::InvalidManifest(format!(
                            "command.{command_id} unknown field: {key}"
                        )));
                    }
                }
                let title = fields
                    .get("title")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        PluginError::InvalidManifest(format!("command.{command_id} missing title"))
                    })?
                    .to_string();
                if !valid_display_text(&title, 128, false) {
                    return Err(PluginError::InvalidManifest(format!(
                        "command.{command_id} invalid title"
                    )));
                }
                let shortcut = match fields.get("shortcut") {
                    None => None,
                    Some(value) => Some(
                        value
                            .as_str()
                            .filter(|s| valid_shortcut(s))
                            .ok_or_else(|| {
                                PluginError::InvalidManifest(format!(
                                    "command.{command_id} invalid shortcut"
                                ))
                            })?
                            .to_string(),
                    ),
                };
                // Read requires from the command's own table: a
                // dotted command id would miss (or cross-read)
                // through a dotted config path.
                let requires = match fields.get("requires") {
                    None => Vec::new(),
                    Some(value) => match value.as_array() {
                        Some(items) => parse_capability_items(
                            Some(items),
                            &format!("command.{command_id}.requires"),
                        )?,
                        None => {
                            return Err(PluginError::InvalidManifest(format!(
                                "command.{command_id}.requires must be an array of strings"
                            )))
                        }
                    },
                };
                // Command ids that map to the same wasm export
                // (`a-b` / `a_b` / `a.b`) would dispatch
                // ambiguously under different requirements.
                let export_name: String = command_id
                    .chars()
                    .map(|c| if c == '-' || c == '.' { '_' } else { c })
                    .collect();
                if export_names.contains(&export_name) {
                    return Err(PluginError::InvalidManifest(format!(
                        "command.{command_id} collides on wasm export command_{export_name}"
                    )));
                }
                export_names.push(export_name);
                for cap in &requires {
                    if !permissions.allows(*cap) {
                        return Err(PluginError::InvalidManifest(format!(
                            "command.{command_id} requires {} but the plugin does not request it",
                            cap.as_str()
                        )));
                    }
                }
                commands.push(PluginCommand {
                    id: command_id.clone(),
                    title,
                    shortcut,
                    requires,
                });
            }
        }

        Ok(PluginManifest {
            id,
            name,
            version,
            author,
            description,
            entry,
            permissions,
            commands,
        })
    }

    pub fn command(&self, command_id: &str) -> Option<&PluginCommand> {
        // Duplicate ids (only possible hand-built; the parser
        // refuses them) are ambiguous dispatch, not first-wins.
        let mut found = self.commands.iter().filter(|c| c.id == command_id);
        match (found.next(), found.next()) {
            (Some(cmd), None) => Some(cmd),
            _ => None,
        }
    }

    /// Whole-manifest validation, shared by the parser's
    /// invariants and registry admission of hand-built manifests.
    fn validate(&self) -> Result<()> {
        let bad = |what: &str| {
            Err(PluginError::InvalidManifest(format!(
                "invalid plugin manifest: {what}"
            )))
        };
        if !valid_id(&self.id) {
            return bad("plugin id");
        }
        if !valid_version(&self.version) {
            return bad("version");
        }
        if !valid_display_text(&self.name, 128, false) {
            return bad("plugin name");
        }
        if self
            .author
            .as_deref()
            .is_some_and(|s| !valid_display_text(s, 128, false))
        {
            return bad("plugin author");
        }
        if self
            .description
            .as_deref()
            .is_some_and(|s| !valid_display_text(s, 1024, true))
        {
            return bad("plugin description");
        }
        if self.entry.as_deref().is_some_and(|s| !valid_entry(s)) {
            return bad("plugin entry");
        }
        let mut ids: Vec<&str> = Vec::new();
        let mut exports: Vec<String> = Vec::new();
        for cmd in &self.commands {
            if !valid_id(&cmd.id) || ids.contains(&cmd.id.as_str()) {
                return bad("command id");
            }
            ids.push(&cmd.id);
            let export: String = cmd
                .id
                .chars()
                .map(|c| if c == '-' || c == '.' { '_' } else { c })
                .collect();
            if exports.contains(&export) {
                return bad("command export collision");
            }
            exports.push(export);
            if !valid_display_text(&cmd.title, 128, false) {
                return bad("command title");
            }
            if cmd.shortcut.as_deref().is_some_and(|s| !valid_shortcut(s)) {
                return bad("command shortcut");
            }
            let mut seen: Vec<Capability> = Vec::new();
            for cap in &cmd.requires {
                if seen.contains(cap) || !self.permissions.allows(*cap) {
                    return bad("command requires");
                }
                seen.push(*cap);
            }
        }
        Ok(())
    }
}

/// Registry of installed plugins and their commands. Command ids are
/// namespaced as `plugin-id/command-id` so plugins cannot collide.
#[derive(Default)]
pub struct CommandRegistry {
    plugins: HashMap<String, PluginManifest>,
}

impl CommandRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, manifest: PluginManifest) -> Result<()> {
        // Public fields must not bypass the parser: a slash id
        // breaks namespaced lookup and duplicate commands would
        // dispatch ambiguously.
        manifest.validate()?;
        if self.plugins.contains_key(&manifest.id) {
            return Err(PluginError::DuplicatePlugin(manifest.id.clone()));
        }
        self.plugins.insert(manifest.id.clone(), manifest);
        Ok(())
    }

    pub fn unregister(&mut self, plugin_id: &str) -> Result<PluginManifest> {
        self.plugins
            .remove(plugin_id)
            .ok_or_else(|| PluginError::UnknownPlugin(plugin_id.to_string()))
    }

    pub fn plugin(&self, plugin_id: &str) -> Option<&PluginManifest> {
        self.plugins.get(plugin_id)
    }

    pub fn plugin_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.plugins.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// All commands as `(namespaced_id, plugin_id, command)`, sorted.
    pub fn commands(&self) -> Vec<(String, &str, &PluginCommand)> {
        let mut out = Vec::new();
        for id in self.plugin_ids() {
            let manifest = &self.plugins[&id];
            for command in &manifest.commands {
                out.push((
                    format!("{}/{}", manifest.id, command.id),
                    manifest.id.as_str(),
                    command,
                ));
            }
        }
        out
    }

    pub fn find_command(&self, namespaced_id: &str) -> Option<(&PluginManifest, &PluginCommand)> {
        let (plugin_id, command_id) = namespaced_id.split_once('/')?;
        let manifest = self.plugins.get(plugin_id)?;
        Some((manifest, manifest.command(command_id)?))
    }
}

/// What a plugin asks the host to do. The host performs the effect;
/// the plugin only ever sees the outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginAction {
    Notify { title: String, body: String },
    SetClipboard { text: String },
    ReadClipboard,
    OpenPath { path: String },
    RefreshListing,
    Custom { name: String, payload: String },
}

impl PluginAction {
    /// Capability the host must check before performing this action.
    pub fn required_capability(&self) -> Option<Capability> {
        match self {
            PluginAction::Notify { .. } => Some(Capability::UiNotify),
            PluginAction::SetClipboard { .. } => Some(Capability::ClipboardWrite),
            PluginAction::ReadClipboard => Some(Capability::ClipboardRead),
            PluginAction::OpenPath { .. } => Some(Capability::ShellOpen),
            PluginAction::RefreshListing | PluginAction::Custom { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginOutcome {
    pub message: Option<String>,
    pub clipboard_text: Option<String>,
}

/// Context handed to the host for one dispatch.
#[derive(Clone, Debug)]
pub struct ActionContext {
    pub plugin_id: String,
    pub command_id: String,
    /// Selected paths the command was invoked on.
    pub selection: Vec<String>,
    pub granted: PermissionSet,
}

impl ActionContext {
    pub fn require(&self, cap: Capability) -> Result<()> {
        if self.granted.allows(cap) {
            Ok(())
        } else {
            Err(PluginError::PermissionDenied {
                plugin: self.plugin_id.clone(),
                missing: vec![cap],
            })
        }
    }
}

/// The host side of the sandbox: the app implements this to perform
/// plugin actions. Implementations should re-check
/// `action.required_capability()` via `ctx.require(...)`.
pub trait PluginHost {
    fn dispatch(&mut self, ctx: &ActionContext, action: PluginAction) -> Result<PluginOutcome>;
}

/// A loaded plugin with its user-granted permissions. This is the
/// sandbox boundary: nothing runs unless the grant covers it.
pub struct PluginRuntime {
    manifest: PluginManifest,
    granted: PermissionSet,
}

impl PluginRuntime {
    /// `granted` is intersected with what the manifest requested, so a
    /// plugin can never receive a capability it did not declare.
    pub fn new(manifest: PluginManifest, granted: PermissionSet) -> Self {
        let granted = granted.intersect(&manifest.permissions);
        PluginRuntime { manifest, granted }
    }

    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    pub fn granted(&self) -> &PermissionSet {
        &self.granted
    }

    pub fn set_granted(&mut self, granted: PermissionSet) {
        self.granted = granted.intersect(&self.manifest.permissions);
    }

    /// Verify a command exists and the grant covers its requirements,
    /// returning the dispatch context. Runtimes that execute plugin
    /// code themselves (Wasm) call this before running anything.
    pub fn check_command(&self, command_id: &str, selection: Vec<String>) -> Result<ActionContext> {
        let command = self
            .manifest
            .command(command_id)
            .ok_or_else(|| PluginError::UnknownCommand(command_id.to_string()))?;
        let missing = self.granted.missing(&command.requires);
        if !missing.is_empty() {
            return Err(PluginError::PermissionDenied {
                plugin: self.manifest.id.clone(),
                missing,
            });
        }
        Ok(ActionContext {
            plugin_id: self.manifest.id.clone(),
            command_id: command_id.to_string(),
            selection,
            granted: self.granted.clone(),
        })
    }

    /// Invoke a command: verify it exists and the grant covers its
    /// requirements, then dispatch the resulting action to the host.
    /// `make_action` stands in for executing the plugin's entry point;
    /// a real runtime (Wasm/native) plugs in there.
    pub fn invoke(
        &self,
        command_id: &str,
        selection: Vec<String>,
        host: &mut dyn PluginHost,
        make_action: impl FnOnce(&ActionContext) -> Result<PluginAction>,
    ) -> Result<PluginOutcome> {
        let command = self
            .manifest
            .command(command_id)
            .ok_or_else(|| PluginError::UnknownCommand(command_id.to_string()))?;
        let missing = self.granted.missing(&command.requires);
        if !missing.is_empty() {
            return Err(PluginError::PermissionDenied {
                plugin: self.manifest.id.clone(),
                missing,
            });
        }
        let ctx = ActionContext {
            plugin_id: self.manifest.id.clone(),
            command_id: command_id.to_string(),
            selection,
            granted: self.granted.clone(),
        };
        let action = make_action(&ctx)?;
        if let Some(cap) = action.required_capability() {
            ctx.require(cap)?;
        }
        host.dispatch(&ctx, action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = r#"
[plugin]
id = "copy-path-plus"
name = "Copy Path Plus"
version = "1.2.0"
author = "Example"
permissions = ["clipboard.write", "ui.notify"]

[command.copy-as-markdown]
title = "Copy as Markdown Link"
shortcut = "ctrl+shift+m"
requires = ["clipboard.write"]

[command.hello]
title = "Say Hello"
requires = ["ui.notify"]
"#;

    #[test]
    fn manifest_parse() {
        let m = PluginManifest::parse(MANIFEST).unwrap();
        assert_eq!(m.id, "copy-path-plus");
        assert_eq!(m.version, "1.2.0");
        assert!(m.permissions.allows(Capability::ClipboardWrite));
        assert_eq!(m.commands.len(), 2);
        let cmd = m.command("copy-as-markdown").unwrap();
        assert_eq!(cmd.shortcut.as_deref(), Some("ctrl+shift+m"));
        assert_eq!(cmd.requires, vec![Capability::ClipboardWrite]);
    }

    #[test]
    fn manifest_rejects_bad_input() {
        // Missing name.
        assert!(PluginManifest::parse("[plugin]\nid=\"x\"\nversion=\"1.0.0\"\n").is_err());
        // Bad id / version.
        assert!(
            PluginManifest::parse("[plugin]\nid=\"Bad Id!\"\nname=\"X\"\nversion=\"1.0.0\"\n")
                .is_err()
        );
        assert!(
            PluginManifest::parse("[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0\"\n").is_err()
        );
        // Unknown capability.
        assert!(PluginManifest::parse(
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\npermissions=[\"root\"]\n"
        )
        .is_err());
        // Command requires a capability the plugin never requested.
        assert!(PluginManifest::parse(
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\n[command.c]\ntitle=\"C\"\nrequires=[\"network\"]\n"
        )
        .is_err());
    }

    #[test]
    fn capability_round_trip() {
        for cap in Capability::all() {
            assert_eq!(Capability::parse(cap.as_str()), Some(*cap));
            assert!(!cap.describe().is_empty());
        }
        assert_eq!(Capability::parse("everything"), None);
    }

    #[test]
    fn registry_namespaces_commands() {
        let mut reg = CommandRegistry::new();
        reg.register(PluginManifest::parse(MANIFEST).unwrap())
            .unwrap();
        assert!(matches!(
            reg.register(PluginManifest::parse(MANIFEST).unwrap()),
            Err(PluginError::DuplicatePlugin(_))
        ));
        let ids: Vec<String> = reg.commands().into_iter().map(|(id, _, _)| id).collect();
        assert_eq!(
            ids,
            vec!["copy-path-plus/copy-as-markdown", "copy-path-plus/hello"]
        );
        let (manifest, command) = reg.find_command("copy-path-plus/hello").unwrap();
        assert_eq!(manifest.id, "copy-path-plus");
        assert_eq!(command.title, "Say Hello");
        assert!(reg.find_command("copy-path-plus/nope").is_none());
        reg.unregister("copy-path-plus").unwrap();
        assert!(reg.commands().is_empty());
    }

    struct RecordingHost {
        actions: Vec<PluginAction>,
    }
    impl PluginHost for RecordingHost {
        fn dispatch(
            &mut self,
            _ctx: &ActionContext,
            action: PluginAction,
        ) -> Result<PluginOutcome> {
            self.actions.push(action);
            Ok(PluginOutcome {
                message: Some("done".into()),
                clipboard_text: None,
            })
        }
    }

    #[test]
    fn dispatch_enforces_grant() {
        let manifest = PluginManifest::parse(MANIFEST).unwrap();
        // User granted only notifications, not clipboard.
        let runtime = PluginRuntime::new(
            manifest,
            PermissionSet::from_caps([Capability::UiNotify, Capability::Network]),
        );
        // Network was never requested, so it is stripped from the grant.
        assert!(!runtime.granted().allows(Capability::Network));

        let mut host = RecordingHost { actions: vec![] };
        let denied = runtime.invoke("copy-as-markdown", vec![], &mut host, |_| {
            Ok(PluginAction::SetClipboard { text: "x".into() })
        });
        assert!(matches!(denied, Err(PluginError::PermissionDenied { .. })));
        assert!(host.actions.is_empty());

        let ok = runtime
            .invoke("hello", vec!["/tmp/a.txt".into()], &mut host, |ctx| {
                assert_eq!(ctx.selection, vec!["/tmp/a.txt".to_string()]);
                Ok(PluginAction::Notify {
                    title: "Hi".into(),
                    body: "there".into(),
                })
            })
            .unwrap();
        assert_eq!(ok.message.as_deref(), Some("done"));
        assert_eq!(host.actions.len(), 1);

        assert!(matches!(
            runtime.invoke("nope", vec![], &mut host, |_| Ok(
                PluginAction::RefreshListing
            )),
            Err(PluginError::UnknownCommand(_))
        ));
    }

    #[test]
    fn action_capability_check_catches_escalation() {
        // Command itself needs nothing, but the action it produces does.
        let manifest = PluginManifest::parse(
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"0.1.0\"\npermissions=[\"clipboard.read\"]\n[command.c]\ntitle=\"C\"\n",
        )
        .unwrap();
        let runtime = PluginRuntime::new(manifest, PermissionSet::new());
        let mut host = RecordingHost { actions: vec![] };
        let result = runtime.invoke("c", vec![], &mut host, |_| Ok(PluginAction::ReadClipboard));
        assert!(matches!(result, Err(PluginError::PermissionDenied { .. })));
        assert!(host.actions.is_empty());
    }

    #[test]
    fn proof43_manifest_strict_types_and_display_text() {
        let base = "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\n";
        // A non-array capability list must not silently become
        // "no requirements" (false-ready command dispatch).
        assert!(PluginManifest::parse(&format!(
            "{base}permissions=[\"fs.read\"]\n[command.c]\ntitle=\"C\"\nrequires=\"fs.read\"\n"
        ))
        .is_err());
        assert!(PluginManifest::parse(&format!("{base}permissions=\"fs.read\"\n")).is_err());
        // Wrong-typed optional fields / command table are errors,
        // not silently dropped.
        assert!(PluginManifest::parse(&format!("{base}entry=42\n")).is_err());
        assert!(PluginManifest::parse(&format!("{base}author=true\n")).is_err());
        assert!(PluginManifest::parse(&format!("command=\"c\"\n{base}")).is_err());
        assert!(
            PluginManifest::parse(&format!("{base}[command.c]\ntitle=\"C\"\nshortcut=42\n"))
                .is_err()
        );
        // Display forgery in the consent prompt / command title.
        assert!(PluginManifest::parse(
            "[plugin]\nid=\"x\"\nname=\"Safe\u{202e}evil\"\nversion=\"1.0.0\"\n"
        )
        .is_err());
        assert!(
            PluginManifest::parse(&format!("{base}[command.c]\ntitle=\"C\u{200b}opy\"\n")).is_err()
        );
        assert!(
            PluginManifest::parse("[plugin]\nid=\"x\"\nname=\"   \"\nversion=\"1.0.0\"\n").is_err()
        );
        // Entry must be a plain in-directory .wasm path.
        for entry in [
            "../evil.wasm",
            "..\\\\evil.wasm",
            "/abs/evil.wasm",
            "",
            ".",
            "plugin.txt",
        ] {
            assert!(
                PluginManifest::parse(&format!("{base}entry=\"{entry}\"\n")).is_err(),
                "entry {entry:?}"
            );
        }
    }

    #[test]
    fn proof43_manifest_version_dotted_command_and_export_collision() {
        for version in [
            "01.0.0",
            "1.0.0-",
            "1.0.0-alpha..1",
            "1.0.0-alpha_1",
            "99999999999.0.0",
        ] {
            assert!(
                PluginManifest::parse(&format!(
                    "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"{version}\"\n"
                ))
                .is_err(),
                "version {version}"
            );
        }
        assert!(PluginManifest::parse(
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0-alpha.1\"\n"
        )
        .is_ok());
        // A dotted command id's requires must be read from its own
        // table, not via a dotted config path that misses it.
        let m = PluginManifest::parse(
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\npermissions=[\"fs.read\"]\n\
             [command.\"a.b\"]\ntitle=\"AB\"\nrequires=[\"fs.read\"]\n",
        )
        .unwrap();
        assert_eq!(m.command("a.b").unwrap().requires, vec![Capability::FsRead]);
        // a-b and a_b map to the same wasm export: ambiguous dispatch.
        assert!(PluginManifest::parse(
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\n\
             [command.a-b]\ntitle=\"A\"\n[command.a_b]\ntitle=\"B\"\n"
        )
        .is_err());
    }

    #[test]
    fn proof167_manifest_unknown_fields_and_exact_text() {
        let base = "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\n";
        // Unknown keys/sections are not silently ignored: a typo'd
        // `permission=`/`require=` must not parse as a manifest
        // with different consent than the author spelled.
        for text in [
            format!("{base}permission=[\"fs.read\"]\n"),
            format!("{base}[extra]\nfoo=1\n"),
            format!("{base}[command.c]\ntitle=\"C\"\nrequire=[\"fs.read\"]\n"),
            format!("{base}permissions=[\"fs.read\",\"fs.read\"]\n"),
            "[plugin]\nid=\"x\"\nname=\" X \"\nversion=\"1.0.0\"\n".to_string(),
            format!("{base}[command.c]\ntitle=\"C\"\nshortcut=\"ctrl+ctrl+m\"\n"),
            format!("{base}[command.c]\ntitle=\"C\"\nshortcut=\"ctrl+shift\"\n"),
            format!("{base}[command.c]\ntitle=\"C\"\nshortcut=\"ctrl+-\"\n"),
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\nentry=\".wasm\"\n".to_string(),
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\nentry=\"con.wasm\"\n".to_string(),
            "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\nentry=\"dir./plugin.wasm\"\n"
                .to_string(),
        ] {
            assert!(PluginManifest::parse(&text).is_err(), "{text}");
        }
        assert!(PluginManifest::parse(MANIFEST).is_ok());
    }

    #[test]
    fn proof167_registry_validates_hand_built_manifest() {
        // Public fields must not bypass the parser: slash ids break
        // namespaced lookup, duplicate command ids dispatch
        // first-wins under different requirements.
        let cmd = |id: &str, requires: Vec<Capability>| PluginCommand {
            id: id.into(),
            title: "C".into(),
            shortcut: None,
            requires,
        };
        let manifest = |id: &str, commands: Vec<PluginCommand>| PluginManifest {
            id: id.into(),
            name: "X".into(),
            version: "1.0.0".into(),
            author: None,
            description: None,
            entry: None,
            permissions: PermissionSet::from_caps([Capability::FsRead]),
            commands,
        };
        let mut reg = CommandRegistry::new();
        assert!(reg
            .register(manifest("a/b", vec![cmd("c", vec![])]))
            .is_err());
        assert!(reg
            .register(manifest(
                "x",
                vec![cmd("c", vec![]), cmd("c", vec![Capability::FsRead])],
            ))
            .is_err());
        assert!(reg
            .register(manifest("x", vec![cmd("c", vec![Capability::Network])]))
            .is_err());
        let dup = manifest(
            "x",
            vec![cmd("c", vec![]), cmd("c", vec![Capability::FsRead])],
        );
        assert!(dup.command("c").is_none(), "ambiguous command is not ready");
        assert!(reg.register(manifest("x", vec![cmd("c", vec![])])).is_ok());
    }

    #[test]
    fn proof167b_manifest_unknown_keys_poison() {
        let base = "[plugin]\nid=\"x\"\nname=\"X\"\nversion=\"1.0.0\"\n";
        for doc in [
            format!("{base}permission=[\"fs.read\"]\n"),
            format!("{base}permissions=[\"fs.read\"]\n[command.c]\ntitle=\"C\"\nrequire=[\"fs.read\"]\n"),
            format!("{base}[permisions]\nfs=true\n"),
            format!("{base}entryy=\"x.wasm\"\n"),
            format!("{base}[command.c]\ntitle=\"C\"\nshortcuts=\"ctrl+c\"\n"),
            format!("extra=1\n{base}"),
        ] {
            assert!(PluginManifest::parse(&doc).is_err(), "{doc:?}");
        }
        assert!(PluginManifest::parse(MANIFEST).is_ok());
    }
}
