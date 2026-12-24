//! Address-bar path input service (Explorer "type a path" surface).
//!
//! Everything a user can type or paste into the address bar is
//! resolved here, in one place, instead of the UI doing
//! `PathBuf::from(text.trim())`:
//!
//! - surrounding quotes (pasted `"C:\My Files"` / `'/home/me/My Files'`)
//! - `~` and `~/...` home expansion (`~user` is an honest error:
//!   there is no password-database lookup in the engine)
//! - environment variables, both Windows `%VAR%` and POSIX
//!   `$VAR` / `${VAR}` spellings, with a caller-chosen policy for
//!   unknown names (leave literal, so a real folder named
//!   `$drafts` still opens, or fail loudly)
//! - `file://` URLs (percent-decoded, `localhost` accepted, a
//!   remote authority becomes a UNC path on Windows flavor and
//!   is refused on POSIX flavor rather than silently mangled)
//! - relative paths resolved against the current folder, with
//!   lexical `.` / `..` normalization that never climbs above
//!   the root (POSIX `/`, a drive root, or a UNC share root)
//! - Windows forms on any host, because the same text is parsed
//!   for display, breadcrumbs, and migration: drive-absolute
//!   `C:\...`, drive-relative `C:foo`, rooted `\foo`, UNC
//!   `\\server\share\...`, verbatim `\\?\C:\...` /
//!   `\\?\UNC\server\share\...`; device paths `\\.\...` are
//!   refused, never handed to the filesystem layer
//! - validation issues reported alongside a successful resolve
//!   (Windows reserved names, invalid characters, trailing
//!   dots/spaces, alternate-data-stream colons, wildcards,
//!   over-long components/paths) so the UI can warn without
//!   blocking navigation to a folder that genuinely exists
//! - breadcrumb segmentation, parent chain, `relative_to`,
//!   `is_within`, tilde contraction, `file://` URL rendering,
//!   and shell quoting for "copy path" surfaces
//! - directory completion (the service behind an address-bar
//!   dropdown): prefix filtering with per-flavor case rules,
//!   hidden-file rules, folders first, natural sort, common-
//!   prefix extension, bounded candidate lists
//! - an existence probe that finds the nearest existing
//!   ancestor of a mistyped path and suggests near-miss names
//!   (prefix or small edit distance) for "did you mean ...?"
//! - an address history with frecency-ranked prefix
//!   suggestions and a stable text serialization
//!
//! The flavor is explicit ([`PathFlavor`]) so Windows text can
//! be parsed and tested on Linux and vice versa; the host
//! flavor is the default. Resolution is purely lexical: it
//! never touches the filesystem except in [`probe_resolved`]
//! and [`complete_path_input`], and it never follows symlinks,
//! so `..` after a symlinked folder means the lexical parent,
//! matching what Explorer shows in the address bar.
//!
//! Honest limits: `~user` is not resolved, 8.3 short names are
//! not expanded, environment expansion is single-pass (a value
//! containing `%OTHER%` is not re-expanded), and completion
//! reads one directory level only. There is no completion
//! dropdown rendering yet: Tab extends/cycles in the field
//! itself with a status-line count, and virtual folders
//! (archives, network places) complete only through
//! [`complete_from_names`] callers, not the typed-path entry
//! point. Address history records navigations, not typed
//! text, and is a local sidecar only (no sync, no telemetry).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

/// Cap on typed input length accepted for resolution.
pub const MAX_PATH_INPUT_CHARS: usize = 32_767;
/// Classic Windows `MAX_PATH` (a warning threshold, not a cap).
pub const WINDOWS_MAX_PATH_CHARS: usize = 260;
/// Maximum characters in one path component on both families.
pub const MAX_COMPONENT_CHARS: usize = 255;
/// Default cap on completion candidates returned.
pub const DEFAULT_MAX_COMPLETIONS: usize = 200;
/// Default cap on remembered address-history entries.
pub const DEFAULT_HISTORY_CAP: usize = 200;
/// Cap on "did you mean" suggestions from a probe.
pub const MAX_SUGGESTIONS: usize = 8;

/// Which path grammar to parse/render.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathFlavor {
    Posix,
    Windows,
}

impl PathFlavor {
    pub fn host() -> Self {
        if cfg!(windows) {
            PathFlavor::Windows
        } else {
            PathFlavor::Posix
        }
    }

    pub fn separator(self) -> char {
        match self {
            PathFlavor::Posix => '/',
            PathFlavor::Windows => '\\',
        }
    }

    pub fn is_separator(self, c: char) -> bool {
        match self {
            // Backslash is an ordinary filename character on POSIX.
            PathFlavor::Posix => c == '/',
            PathFlavor::Windows => c == '\\' || c == '/',
        }
    }

    /// Windows volumes (and default macOS volumes) fold case;
    /// POSIX does not. Used for prefix/relative comparisons.
    pub fn case_insensitive(self) -> bool {
        matches!(self, PathFlavor::Windows)
    }

    fn fold(self, s: &str) -> String {
        if self.case_insensitive() {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    }
}

/// The root a resolved path hangs from, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootKind {
    /// Relative path (no base was supplied to anchor it).
    None,
    /// POSIX `/`.
    Posix,
    /// `C:\` (letter stored uppercase).
    Drive(char),
    /// `\foo`: rooted on whatever drive the base was on, but no
    /// base was supplied, so the drive is unknown.
    CurrentDrive,
    /// `\\server\share\`.
    Unc { server: String, share: String },
    /// `\\?\C:\`.
    VerbatimDrive(char),
    /// `\\?\UNC\server\share\`.
    VerbatimUnc { server: String, share: String },
}

impl RootKind {
    pub fn is_absolute(&self) -> bool {
        !matches!(self, RootKind::None)
    }

    /// The textual root prefix, ending with a separator when the
    /// grammar requires one (`/`, `C:\`, `\\server\share\`).
    pub fn prefix(&self, flavor: PathFlavor) -> String {
        let sep = flavor.separator();
        match self {
            RootKind::None => String::new(),
            RootKind::Posix => "/".to_string(),
            RootKind::Drive(d) => format!("{d}:{sep}"),
            RootKind::CurrentDrive => sep.to_string(),
            RootKind::Unc { server, share } => format!("\\\\{server}\\{share}\\"),
            RootKind::VerbatimDrive(d) => format!("\\\\?\\{d}:\\"),
            RootKind::VerbatimUnc { server, share } => {
                format!("\\\\?\\UNC\\{server}\\{share}\\")
            }
        }
    }

    /// Breadcrumb label for the root crumb.
    pub fn label(&self) -> String {
        match self {
            RootKind::None => String::new(),
            RootKind::Posix => "/".to_string(),
            RootKind::Drive(d) | RootKind::VerbatimDrive(d) => format!("{d}:"),
            RootKind::CurrentDrive => "\\".to_string(),
            RootKind::Unc { server, share } => format!("\\\\{server}\\{share}"),
            RootKind::VerbatimUnc { server, share } => format!("\\\\{server}\\{share}"),
        }
    }

    fn same_root(&self, other: &RootKind, flavor: PathFlavor) -> bool {
        match (self, other) {
            (RootKind::Posix, RootKind::Posix) => true,
            (RootKind::Drive(a), RootKind::Drive(b))
            | (RootKind::VerbatimDrive(a), RootKind::VerbatimDrive(b))
            | (RootKind::Drive(a), RootKind::VerbatimDrive(b))
            | (RootKind::VerbatimDrive(a), RootKind::Drive(b)) => a == b,
            (
                RootKind::Unc {
                    server: s1,
                    share: h1,
                },
                RootKind::Unc {
                    server: s2,
                    share: h2,
                },
            )
            | (
                RootKind::VerbatimUnc {
                    server: s1,
                    share: h1,
                },
                RootKind::VerbatimUnc {
                    server: s2,
                    share: h2,
                },
            )
            | (
                RootKind::Unc {
                    server: s1,
                    share: h1,
                },
                RootKind::VerbatimUnc {
                    server: s2,
                    share: h2,
                },
            )
            | (
                RootKind::VerbatimUnc {
                    server: s1,
                    share: h1,
                },
                RootKind::Unc {
                    server: s2,
                    share: h2,
                },
            ) => flavor.fold(s1) == flavor.fold(s2) && flavor.fold(h1) == flavor.fold(h2),
            (RootKind::None, RootKind::None) => true,
            _ => false,
        }
    }
}

/// How the typed input was anchored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    Absolute,
    Relative,
    Home,
    FileUrl,
    DriveRelative,
    Rooted,
    Unc,
}

/// What to do with an environment reference that has no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownEnvPolicy {
    /// Keep the literal text (`$drafts` may be a real folder).
    LeaveLiteral,
    /// Fail resolution naming the variable.
    Error,
}

/// Caller-supplied resolution context. Construct with
/// [`ResolveOptions::new`] for host defaults (home + process
/// environment), or [`ResolveOptions::bare`] for hermetic tests.
#[derive(Clone, Debug)]
pub struct ResolveOptions {
    pub flavor: PathFlavor,
    /// Current folder that relative input resolves against.
    pub base: Option<String>,
    /// Home directory text for `~` expansion / contraction.
    pub home: Option<String>,
    /// Explicit environment values (checked before the process
    /// environment).
    pub env: BTreeMap<String, String>,
    pub use_process_env: bool,
    pub expand_env: bool,
    pub expand_tilde: bool,
    pub unknown_env: UnknownEnvPolicy,
}

impl ResolveOptions {
    /// Host defaults: host flavor, home from the engine, process
    /// environment consulted, unknown variables left literal.
    pub fn new(base: Option<String>) -> Self {
        ResolveOptions {
            flavor: PathFlavor::host(),
            base,
            home: crate::entry::home_dir().map(|p| p.to_string_lossy().into_owned()),
            env: BTreeMap::new(),
            use_process_env: true,
            expand_env: true,
            expand_tilde: true,
            unknown_env: UnknownEnvPolicy::LeaveLiteral,
        }
    }

    /// No home, no process environment: only what the caller set.
    pub fn bare(flavor: PathFlavor) -> Self {
        ResolveOptions {
            flavor,
            base: None,
            home: None,
            env: BTreeMap::new(),
            use_process_env: false,
            expand_env: true,
            expand_tilde: true,
            unknown_env: UnknownEnvPolicy::LeaveLiteral,
        }
    }

    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base = Some(base.into());
        self
    }

    pub fn with_home(mut self, home: impl Into<String>) -> Self {
        self.home = Some(home.into());
        self
    }

    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(name.into(), value.into());
        self
    }

    fn lookup_env(&self, name: &str) -> Option<String> {
        if let Some(v) = self.env.get(name) {
            return Some(v.clone());
        }
        // Windows environment names fold case.
        if self.flavor.case_insensitive() {
            for (k, v) in &self.env {
                if k.eq_ignore_ascii_case(name) {
                    return Some(v.clone());
                }
            }
        }
        if self.use_process_env {
            if let Ok(v) = std::env::var(name) {
                return Some(v);
            }
        }
        None
    }
}

/// Why resolution refused the input outright.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathInputError {
    Empty,
    TooLong {
        chars: usize,
    },
    ControlCharacter,
    UnknownEnvVar(String),
    /// `~user`: no password-database lookup in the engine.
    UnknownHomeUser(String),
    NoHome,
    /// `\\.\...` device namespace: never a folder to open.
    DevicePath,
    InvalidFileUrl(String),
    /// `D:foo` typed while the current folder is on `C:`; the
    /// per-drive current directory is not tracked, so guessing
    /// would open the wrong place.
    DriveRelativeOtherDrive {
        typed: char,
        base: char,
    },
}

impl std::fmt::Display for PathInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathInputError::Empty => write!(f, "empty path"),
            PathInputError::TooLong { chars } => {
                write!(f, "path input too long ({chars} characters)")
            }
            PathInputError::ControlCharacter => {
                write!(f, "path contains a control character")
            }
            PathInputError::UnknownEnvVar(name) => {
                write!(f, "unknown environment variable: {name}")
            }
            PathInputError::UnknownHomeUser(user) => {
                write!(f, "cannot resolve home of user: {user}")
            }
            PathInputError::NoHome => write!(f, "no home directory known"),
            PathInputError::DevicePath => {
                write!(f, "device paths cannot be opened as folders")
            }
            PathInputError::InvalidFileUrl(why) => write!(f, "invalid file URL: {why}"),
            PathInputError::DriveRelativeOtherDrive { typed, base } => write!(
                f,
                "drive-relative path on {typed}: while current folder is on {base}:"
            ),
        }
    }
}

impl std::error::Error for PathInputError {}

/// A non-fatal problem with a resolved path: the folder may
/// still exist (or may be exactly what the user meant), so the
/// UI warns instead of blocking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathIssueKind {
    /// `CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`.
    WindowsReservedName,
    /// One of `< > : " | ? *` inside a component.
    WindowsInvalidChar,
    /// Component ends with a dot or space (Windows strips them).
    TrailingDotOrSpace,
    /// `file.txt:stream` alternate data stream syntax.
    AlternateDataStream,
    /// `*` or `?`: the user may have meant a search pattern.
    Wildcard,
    ComponentTooLong,
    /// Longer than classic Windows `MAX_PATH`.
    LongPath,
    /// Component starts or ends with a space.
    SurroundingSpaces,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathIssue {
    pub kind: PathIssueKind,
    /// The offending component, when the issue is per-component.
    pub component: Option<String>,
    pub message: String,
}

/// One breadcrumb segment: label plus the cumulative path a
/// click on it navigates to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breadcrumb {
    pub label: String,
    pub path: String,
}

/// A successfully resolved address-bar input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPath {
    /// Normalized text: flavor separators, no `.`/`..`, no
    /// trailing separator except at a root.
    pub text: String,
    pub flavor: PathFlavor,
    pub root: RootKind,
    pub components: Vec<String>,
    pub kind: InputKind,
    pub had_trailing_separator: bool,
    /// Names of environment variables that were expanded.
    pub expanded_env: Vec<String>,
    pub issues: Vec<PathIssue>,
}

impl ResolvedPath {
    pub fn is_absolute(&self) -> bool {
        self.root.is_absolute()
    }

    pub fn is_root(&self) -> bool {
        self.root.is_absolute() && self.components.is_empty()
    }

    pub fn depth(&self) -> usize {
        self.components.len()
    }

    pub fn file_name(&self) -> Option<&str> {
        self.components.last().map(|s| s.as_str())
    }

    pub fn extension(&self) -> Option<&str> {
        let name = self.file_name()?;
        let (stem, ext) = name.rsplit_once('.')?;
        if stem.is_empty() || ext.is_empty() {
            None
        } else {
            Some(ext)
        }
    }

    /// Lexical parent text, `None` at a root or for a bare
    /// relative name.
    pub fn parent_text(&self) -> Option<String> {
        if self.components.is_empty() {
            return None;
        }
        if self.components.len() == 1 && !self.root.is_absolute() {
            return None;
        }
        Some(render(
            self.flavor,
            &self.root,
            &self.components[..self.components.len() - 1],
        ))
    }

    /// Ancestor chain from the root (or first component) down to
    /// this path, for breadcrumb rendering.
    pub fn breadcrumbs(&self) -> Vec<Breadcrumb> {
        let mut out = Vec::new();
        if self.root.is_absolute() {
            out.push(Breadcrumb {
                label: self.root.label(),
                path: render(self.flavor, &self.root, &[]),
            });
        }
        for i in 0..self.components.len() {
            out.push(Breadcrumb {
                label: self.components[i].clone(),
                path: render(self.flavor, &self.root, &self.components[..=i]),
            });
        }
        out
    }

    /// Append one component (validated as a single name).
    pub fn join(&self, component: &str) -> Result<ResolvedPath, PathInputError> {
        if component.is_empty()
            || component.chars().any(|c| self.flavor.is_separator(c))
            || component.chars().any(|c| c.is_control())
        {
            return Err(PathInputError::ControlCharacter);
        }
        let mut components = self.components.clone();
        if component == ".." {
            if components.last().map(|s| s.as_str()) == Some("..") || !self.is_absolute() {
                if components.last().map(|s| s.as_str()) != Some("..") && !components.is_empty() {
                    components.pop();
                } else {
                    components.push(component.to_string());
                }
            } else {
                components.pop();
            }
        } else if component != "." {
            components.push(component.to_string());
        }
        Ok(ResolvedPath {
            text: render(self.flavor, &self.root, &components),
            flavor: self.flavor,
            root: self.root.clone(),
            components,
            kind: self.kind,
            had_trailing_separator: false,
            expanded_env: Vec::new(),
            issues: Vec::new(),
        })
    }

    pub fn to_path_buf(&self) -> PathBuf {
        PathBuf::from(&self.text)
    }

    /// The same path rendered with the other family's separators
    /// (drive/UNC roots keep their Windows shape).
    pub fn with_separators(&self, flavor: PathFlavor) -> String {
        if flavor == self.flavor {
            return self.text.clone();
        }
        render(flavor, &self.root, &self.components)
    }

    /// `file://` URL form, percent-encoding everything outside
    /// the unreserved set plus `/` and the drive colon.
    pub fn file_url(&self) -> String {
        let mut out = String::from("file://");
        match &self.root {
            RootKind::Unc { server, .. } | RootKind::VerbatimUnc { server, .. } => {
                out.push_str(server);
            }
            _ => {}
        }
        let path = match &self.root {
            RootKind::Drive(d) | RootKind::VerbatimDrive(d) => {
                let mut p = format!("/{d}:");
                for c in &self.components {
                    p.push('/');
                    p.push_str(c);
                }
                p
            }
            RootKind::Unc { share, .. } | RootKind::VerbatimUnc { share, .. } => {
                let mut p = format!("/{share}");
                for c in &self.components {
                    p.push('/');
                    p.push_str(c);
                }
                p
            }
            _ => {
                let mut p = String::new();
                if self.is_absolute() {
                    p.push('/');
                }
                p.push_str(&self.components.join("/"));
                if p.is_empty() {
                    p.push('.');
                }
                p
            }
        };
        for ch in path.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | '~' | '/' | ':') {
                out.push(ch);
            } else {
                let mut buf = [0u8; 4];
                for b in ch.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
        }
        out
    }

    /// Quoted form safe to paste into a shell of this flavor.
    pub fn shell_quote(&self) -> String {
        match self.flavor {
            PathFlavor::Posix => {
                if !self.text.is_empty()
                    && self.text.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(c, '/' | '.' | '_' | '-' | '~' | ':' | '+' | '@' | '%')
                    })
                {
                    self.text.clone()
                } else {
                    format!("'{}'", self.text.replace('\'', "'\\''"))
                }
            }
            PathFlavor::Windows => {
                if !self.text.contains(|c: char| c.is_whitespace() || c == '"') {
                    self.text.clone()
                } else {
                    format!("\"{}\"", self.text.replace('"', "\\\""))
                }
            }
        }
    }

    /// `~/...` form when the path is the home folder or inside
    /// it; otherwise the plain text.
    pub fn tilde_contracted(&self, home: &str) -> String {
        let home_resolved = match resolve_path_input(home, &ResolveOptions::bare(self.flavor)) {
            Ok(r) => r,
            Err(_) => return self.text.clone(),
        };
        if !self.root.same_root(&home_resolved.root, self.flavor) {
            return self.text.clone();
        }
        let fold =
            |v: &[String]| -> Vec<String> { v.iter().map(|c| self.flavor.fold(c)).collect() };
        let mine = fold(&self.components);
        let theirs = fold(&home_resolved.components);
        if mine.len() < theirs.len() || mine[..theirs.len()] != theirs[..] {
            return self.text.clone();
        }
        let rest = &self.components[theirs.len()..];
        if rest.is_empty() {
            "~".to_string()
        } else {
            format!(
                "~{}{}",
                self.flavor.separator(),
                rest.join(&self.flavor.separator().to_string())
            )
        }
    }

    /// True when this path is `base` or lexically inside it.
    pub fn is_within(&self, base: &ResolvedPath) -> bool {
        if !self.root.same_root(&base.root, self.flavor) {
            return false;
        }
        if self.components.len() < base.components.len() {
            return false;
        }
        self.components[..base.components.len()]
            .iter()
            .zip(&base.components)
            .all(|(a, b)| self.flavor.fold(a) == self.flavor.fold(b))
    }

    /// Path relative to `base` (`..` steps included), or `None`
    /// when the roots differ.
    pub fn relative_to(&self, base: &ResolvedPath) -> Option<String> {
        if !self.root.same_root(&base.root, self.flavor) {
            return None;
        }
        let mut common = 0;
        while common < self.components.len()
            && common < base.components.len()
            && self.flavor.fold(&self.components[common])
                == self.flavor.fold(&base.components[common])
        {
            common += 1;
        }
        let mut parts: Vec<String> = Vec::new();
        for _ in common..base.components.len() {
            parts.push("..".to_string());
        }
        parts.extend(self.components[common..].iter().cloned());
        if parts.is_empty() {
            Some(".".to_string())
        } else {
            Some(parts.join(&self.flavor.separator().to_string()))
        }
    }

    /// Windows-portability issues regardless of flavor (for
    /// "this folder would break on Windows" warnings on POSIX).
    pub fn portability_issues(&self) -> Vec<PathIssue> {
        validate_components(PathFlavor::Windows, &self.components, &self.text)
    }
}

fn render(flavor: PathFlavor, root: &RootKind, components: &[String]) -> String {
    let sep = flavor.separator().to_string();
    let prefix = root.prefix(flavor);
    if components.is_empty() {
        if prefix.is_empty() {
            ".".to_string()
        } else {
            prefix
        }
    } else if prefix.is_empty() {
        components.join(&sep)
    } else {
        format!("{prefix}{}", components.join(&sep))
    }
}

fn is_windows_reserved(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem[3..].chars().all(|c| ('1'..='9').contains(&c)))
}

fn validate_components(flavor: PathFlavor, components: &[String], text: &str) -> Vec<PathIssue> {
    let mut issues = Vec::new();
    let mut push = |kind: PathIssueKind, component: Option<&str>, message: String| {
        issues.push(PathIssue {
            kind,
            component: component.map(|s| s.to_string()),
            message,
        });
    };
    for component in components {
        if component == ".." || component == "." {
            continue;
        }
        if component.chars().count() > MAX_COMPONENT_CHARS {
            push(
                PathIssueKind::ComponentTooLong,
                Some(component),
                format!("component longer than {MAX_COMPONENT_CHARS} characters"),
            );
        }
        if component.starts_with(' ') || component.ends_with(' ') {
            push(
                PathIssueKind::SurroundingSpaces,
                Some(component),
                "component starts or ends with a space".to_string(),
            );
        }
        if component.contains('*') || component.contains('?') {
            push(
                PathIssueKind::Wildcard,
                Some(component),
                "contains a wildcard character".to_string(),
            );
        }
        if flavor == PathFlavor::Windows {
            if is_windows_reserved(component) {
                push(
                    PathIssueKind::WindowsReservedName,
                    Some(component),
                    "reserved Windows device name".to_string(),
                );
            }
            if component.contains(':') {
                push(
                    PathIssueKind::AlternateDataStream,
                    Some(component),
                    "colon denotes an alternate data stream".to_string(),
                );
            }
            if component
                .chars()
                .any(|c| matches!(c, '<' | '>' | '"' | '|' | '*'))
            {
                push(
                    PathIssueKind::WindowsInvalidChar,
                    Some(component),
                    "contains a character Windows forbids in names".to_string(),
                );
            }
            if component.ends_with('.') || component.ends_with(' ') {
                push(
                    PathIssueKind::TrailingDotOrSpace,
                    Some(component),
                    "Windows strips trailing dots and spaces".to_string(),
                );
            }
        }
    }
    if flavor == PathFlavor::Windows && text.chars().count() > WINDOWS_MAX_PATH_CHARS {
        push(
            PathIssueKind::LongPath,
            None,
            format!("longer than classic Windows MAX_PATH ({WINDOWS_MAX_PATH_CHARS})"),
        );
    }
    issues
}

fn percent_decode(s: &str) -> Result<String, PathInputError> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathInputError::InvalidFileUrl(
                    "truncated percent escape".to_string(),
                ));
            }
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            let hi = hex(bytes[i + 1])
                .ok_or_else(|| PathInputError::InvalidFileUrl("bad percent escape".to_string()))?;
            let lo = hex(bytes[i + 2])
                .ok_or_else(|| PathInputError::InvalidFileUrl("bad percent escape".to_string()))?;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        PathInputError::InvalidFileUrl("percent-decoded path is not UTF-8".to_string())
    })
}

/// Expand `%VAR%`, `$VAR`, `${VAR}` in one pass. `$$` and `%%`
/// are literal escapes; a lone `$`/`%` stays literal.
fn expand_env(
    input: &str,
    options: &ResolveOptions,
    expanded: &mut Vec<String>,
) -> Result<String, PathInputError> {
    if !options.expand_env {
        return Ok(input.to_string());
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    while i < chars.len() {
        let c = chars[i];
        if c == '%' && i + 1 < chars.len() {
            if chars[i + 1] == '%' {
                out.push('%');
                i += 2;
                continue;
            }
            let mut j = i + 1;
            while j < chars.len() && name_char(chars[j]) {
                j += 1;
            }
            if j > i + 1 && j < chars.len() && chars[j] == '%' {
                let name: String = chars[i + 1..j].iter().collect();
                match options.lookup_env(&name) {
                    Some(value) => {
                        expanded.push(name);
                        out.push_str(&value);
                    }
                    None => match options.unknown_env {
                        UnknownEnvPolicy::Error => return Err(PathInputError::UnknownEnvVar(name)),
                        UnknownEnvPolicy::LeaveLiteral => {
                            out.extend(&chars[i..=j]);
                        }
                    },
                }
                i = j + 1;
                continue;
            }
        }
        if c == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '$' {
                out.push('$');
                i += 2;
                continue;
            }
            if chars[i + 1] == '{' {
                let mut j = i + 2;
                while j < chars.len() && name_char(chars[j]) {
                    j += 1;
                }
                if j > i + 2 && j < chars.len() && chars[j] == '}' {
                    let name: String = chars[i + 2..j].iter().collect();
                    match options.lookup_env(&name) {
                        Some(value) => {
                            expanded.push(name);
                            out.push_str(&value);
                        }
                        None => match options.unknown_env {
                            UnknownEnvPolicy::Error => {
                                return Err(PathInputError::UnknownEnvVar(name))
                            }
                            UnknownEnvPolicy::LeaveLiteral => {
                                out.extend(&chars[i..=j]);
                            }
                        },
                    }
                    i = j + 1;
                    continue;
                }
            } else if name_char(chars[i + 1]) && !chars[i + 1].is_ascii_digit() {
                let mut j = i + 1;
                while j < chars.len() && name_char(chars[j]) {
                    j += 1;
                }
                let name: String = chars[i + 1..j].iter().collect();
                match options.lookup_env(&name) {
                    Some(value) => {
                        expanded.push(name);
                        out.push_str(&value);
                    }
                    None => match options.unknown_env {
                        UnknownEnvPolicy::Error => return Err(PathInputError::UnknownEnvVar(name)),
                        UnknownEnvPolicy::LeaveLiteral => {
                            out.extend(&chars[i..j]);
                        }
                    },
                }
                i = j;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    Ok(out)
}

/// Split `rest` into raw components on flavor separators.
fn split_components(flavor: PathFlavor, rest: &str) -> Vec<String> {
    rest.split(|c| flavor.is_separator(c))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// Lexically normalize raw components onto `seed` (the base
/// components for relative input, empty for absolute). `..`
/// never climbs above an absolute root; for unanchored relative
/// paths leading `..` steps are preserved.
fn normalize(seed: Vec<String>, raw: Vec<String>, absolute: bool) -> Vec<String> {
    let mut out = seed;
    for component in raw {
        match component.as_str() {
            "." => {}
            ".." => {
                if out.last().map(|s| s.as_str()) == Some("..") {
                    out.push(component);
                } else if !out.is_empty() {
                    out.pop();
                } else if !absolute {
                    out.push(component);
                }
                // Absolute: clamp at the root.
            }
            _ => out.push(component),
        }
    }
    out
}

struct Parsed {
    root: RootKind,
    /// Components before normalization (excluding root parts).
    raw: Vec<String>,
    kind: InputKind,
    /// True when `raw` must be seeded with the base components.
    relative_to_base: bool,
}

/// Parse the root grammar of an already-expanded string.
fn parse_root(
    flavor: PathFlavor,
    text: &str,
    base: Option<&ResolvedPath>,
) -> Result<Parsed, PathInputError> {
    match flavor {
        PathFlavor::Posix => {
            if text.starts_with('/') {
                Ok(Parsed {
                    root: RootKind::Posix,
                    raw: split_components(flavor, text),
                    kind: InputKind::Absolute,
                    relative_to_base: false,
                })
            } else {
                Ok(Parsed {
                    root: RootKind::None,
                    raw: split_components(flavor, text),
                    kind: InputKind::Relative,
                    relative_to_base: true,
                })
            }
        }
        PathFlavor::Windows => parse_windows_root(text, base),
    }
}

fn parse_windows_root(text: &str, base: Option<&ResolvedPath>) -> Result<Parsed, PathInputError> {
    let flavor = PathFlavor::Windows;
    let bytes = text.as_bytes();
    let starts_sep = |s: &str| s.starts_with('\\') || s.starts_with('/');
    // \\?\... verbatim, \\.\... device, \\server\share UNC.
    let mut leading = text.chars();
    let two_seps =
        matches!(leading.next(), Some('\\' | '/')) && matches!(leading.next(), Some('\\' | '/'));
    if two_seps {
        let rest = &text[2..];
        if let Some(after) = rest.strip_prefix("?\\").or_else(|| rest.strip_prefix("?/")) {
            if let Some(unc) = after
                .strip_prefix("UNC\\")
                .or_else(|| after.strip_prefix("UNC/"))
                .or_else(|| after.strip_prefix("unc\\"))
                .or_else(|| after.strip_prefix("unc/"))
            {
                let parts = split_components(flavor, unc);
                if parts.len() < 2 {
                    return Err(PathInputError::InvalidFileUrl(
                        "verbatim UNC needs server and share".to_string(),
                    ));
                }
                return Ok(Parsed {
                    root: RootKind::VerbatimUnc {
                        server: parts[0].clone(),
                        share: parts[1].clone(),
                    },
                    raw: parts[2..].to_vec(),
                    kind: InputKind::Unc,
                    relative_to_base: false,
                });
            }
            let ab = after.as_bytes();
            if ab.len() >= 2 && ab[0].is_ascii_alphabetic() && ab[1] == b':' {
                return Ok(Parsed {
                    root: RootKind::VerbatimDrive((ab[0] as char).to_ascii_uppercase()),
                    raw: split_components(flavor, &after[2..]),
                    kind: InputKind::Absolute,
                    relative_to_base: false,
                });
            }
            return Err(PathInputError::DevicePath);
        }
        if rest.starts_with(".\\") || rest.starts_with("./") {
            return Err(PathInputError::DevicePath);
        }
        let parts = split_components(flavor, rest);
        if parts.len() < 2 {
            // `\\server` alone names a host, not a folder; treat
            // the server as a share-less UNC root component so
            // the probe can report it missing honestly.
            return Ok(Parsed {
                root: RootKind::Unc {
                    server: parts.first().cloned().unwrap_or_default(),
                    share: String::new(),
                },
                raw: Vec::new(),
                kind: InputKind::Unc,
                relative_to_base: false,
            });
        }
        return Ok(Parsed {
            root: RootKind::Unc {
                server: parts[0].clone(),
                share: parts[1].clone(),
            },
            raw: parts[2..].to_vec(),
            kind: InputKind::Unc,
            relative_to_base: false,
        });
    }
    // Drive forms.
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = &text[2..];
        if starts_sep(rest) {
            return Ok(Parsed {
                root: RootKind::Drive(drive),
                raw: split_components(flavor, rest),
                kind: InputKind::Absolute,
                relative_to_base: false,
            });
        }
        // Drive-relative: only meaningful on the base's drive.
        if let Some(base) = base {
            match &base.root {
                RootKind::Drive(d) | RootKind::VerbatimDrive(d) if *d == drive => {
                    return Ok(Parsed {
                        root: base.root.clone(),
                        raw: split_components(flavor, rest),
                        kind: InputKind::DriveRelative,
                        relative_to_base: true,
                    });
                }
                RootKind::Drive(d) | RootKind::VerbatimDrive(d) => {
                    return Err(PathInputError::DriveRelativeOtherDrive {
                        typed: drive,
                        base: *d,
                    });
                }
                _ => {}
            }
        }
        return Ok(Parsed {
            root: RootKind::Drive(drive),
            raw: split_components(flavor, rest),
            kind: InputKind::DriveRelative,
            relative_to_base: false,
        });
    }
    if starts_sep(text) {
        // Rooted on the current drive/share.
        let root = match base.map(|b| &b.root) {
            Some(RootKind::Drive(d)) => RootKind::Drive(*d),
            Some(RootKind::VerbatimDrive(d)) => RootKind::VerbatimDrive(*d),
            Some(RootKind::Unc { server, share }) => RootKind::Unc {
                server: server.clone(),
                share: share.clone(),
            },
            Some(RootKind::VerbatimUnc { server, share }) => RootKind::VerbatimUnc {
                server: server.clone(),
                share: share.clone(),
            },
            _ => RootKind::CurrentDrive,
        };
        return Ok(Parsed {
            root,
            raw: split_components(flavor, text),
            kind: InputKind::Rooted,
            relative_to_base: false,
        });
    }
    Ok(Parsed {
        root: RootKind::None,
        raw: split_components(flavor, text),
        kind: InputKind::Relative,
        relative_to_base: true,
    })
}

/// Resolve the base text once (no env/tilde expansion: the base
/// is the current folder, already a real path).
fn resolve_base(options: &ResolveOptions) -> Option<ResolvedPath> {
    let base = options.base.as_ref()?;
    let parsed = parse_root(options.flavor, base.trim(), None).ok()?;
    let components = normalize(Vec::new(), parsed.raw, parsed.root.is_absolute());
    Some(ResolvedPath {
        text: render(options.flavor, &parsed.root, &components),
        flavor: options.flavor,
        root: parsed.root,
        components,
        kind: parsed.kind,
        had_trailing_separator: false,
        expanded_env: Vec::new(),
        issues: Vec::new(),
    })
}

/// Resolve typed address-bar input into a normalized path.
///
/// See the module docs for the full grammar. Resolution is
/// lexical and does not check existence; pair with
/// [`probe_resolved`] for that.
pub fn resolve_path_input(
    input: &str,
    options: &ResolveOptions,
) -> Result<ResolvedPath, PathInputError> {
    let flavor = options.flavor;
    let mut text = input.trim().to_string();
    // Pasted paths often arrive quoted.
    if text.len() >= 2 {
        let first = text.chars().next().unwrap();
        let last = text.chars().last().unwrap();
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            text = text[first.len_utf8()..text.len() - last.len_utf8()]
                .trim()
                .to_string();
        }
    }
    if text.is_empty() {
        return Err(PathInputError::Empty);
    }
    if text.chars().count() > MAX_PATH_INPUT_CHARS {
        return Err(PathInputError::TooLong {
            chars: text.chars().count(),
        });
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(PathInputError::ControlCharacter);
    }
    let had_trailing_separator = text
        .chars()
        .last()
        .map(|c| flavor.is_separator(c))
        .unwrap_or(false)
        && text.chars().count() > 1;

    let base = resolve_base(options);
    let mut expanded_env = Vec::new();
    let mut kind_override: Option<InputKind> = None;

    // file:// URLs first: percent-decoding must happen before
    // any separator logic, and env/tilde do not apply inside.
    if text
        .get(..7)
        .map(|p| p.eq_ignore_ascii_case("file://"))
        .unwrap_or(false)
    {
        let rest = &text[7..];
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let decoded = percent_decode(path_part)?;
        if decoded.chars().any(|c| c.is_control()) {
            return Err(PathInputError::ControlCharacter);
        }
        let local = authority.is_empty() || authority.eq_ignore_ascii_case("localhost");
        text = if local {
            match flavor {
                PathFlavor::Posix => decoded,
                PathFlavor::Windows => {
                    // /C:/... -> C:\...
                    let d = decoded.as_bytes();
                    if d.len() >= 3 && d[0] == b'/' && d[1].is_ascii_alphabetic() && d[2] == b':' {
                        decoded[1..].replace('/', "\\")
                    } else {
                        decoded.replace('/', "\\")
                    }
                }
            }
        } else {
            match flavor {
                PathFlavor::Windows => {
                    format!("\\\\{}{}", authority, decoded.replace('/', "\\"))
                }
                PathFlavor::Posix => {
                    return Err(PathInputError::InvalidFileUrl(format!(
                        "remote authority {authority} has no local path"
                    )));
                }
            }
        };
        kind_override = Some(InputKind::FileUrl);
    } else {
        // Tilde before env so `~/$USER` works and `$HOME/~`
        // stays literal inside the value.
        if options.expand_tilde && text.starts_with('~') {
            let after = &text[1..];
            if after.is_empty() || after.starts_with(|c| flavor.is_separator(c)) {
                let home = options.home.clone().ok_or(PathInputError::NoHome)?;
                text = format!("{home}{after}");
                kind_override = Some(InputKind::Home);
            } else {
                let user: String = after
                    .chars()
                    .take_while(|c| !flavor.is_separator(*c))
                    .collect();
                return Err(PathInputError::UnknownHomeUser(user));
            }
        }
        text = expand_env(&text, options, &mut expanded_env)?;
        if text.trim().is_empty() {
            return Err(PathInputError::Empty);
        }
    }

    let parsed = parse_root(flavor, &text, base.as_ref())?;
    let (root, seed) = if parsed.relative_to_base {
        match &base {
            Some(base) => (base.root.clone(), base.components.clone()),
            None => (parsed.root.clone(), Vec::new()),
        }
    } else {
        (parsed.root.clone(), Vec::new())
    };
    let absolute = root.is_absolute();
    let components = normalize(seed, parsed.raw, absolute);
    let rendered = render(flavor, &root, &components);
    let issues = validate_components(flavor, &components, &rendered);
    Ok(ResolvedPath {
        text: rendered,
        flavor,
        root,
        components,
        kind: kind_override.unwrap_or(parsed.kind),
        had_trailing_separator,
        expanded_env,
        issues,
    })
}

/// Compare complete names in natural order (`file2` < `file10`).
///
/// ASCII digit runs compare by numeric value at any length. Equal values
/// prefer fewer leading zeros at that run. Other characters compare by their
/// Unicode lowercase sequences, then by their original scalar values at that
/// position. Extensions are part of the name. Only identical strings compare
/// equal.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let (mut i, mut j) = (0, 0);
    while i < a_chars.len() && j < b_chars.len() {
        let (ca, cb) = (a_chars[i], b_chars[j]);
        if ca.is_ascii_digit() && cb.is_ascii_digit() {
            let start_a = i;
            while i < a_chars.len() && a_chars[i].is_ascii_digit() {
                i += 1;
            }
            let start_b = j;
            while j < b_chars.len() && b_chars[j].is_ascii_digit() {
                j += 1;
            }
            let num_a: String = a_chars[start_a..i].iter().collect();
            let num_b: String = b_chars[start_b..j].iter().collect();
            let trimmed_a = num_a.trim_start_matches('0');
            let trimmed_b = num_b.trim_start_matches('0');
            let ord = trimmed_a
                .len()
                .cmp(&trimmed_b.len())
                .then_with(|| trimmed_a.cmp(trimmed_b))
                // Equal value: fewer leading zeros first.
                .then_with(|| num_a.len().cmp(&num_b.len()));
            if ord != Ordering::Equal {
                return ord;
            }
        } else {
            let ord = ca
                .to_lowercase()
                .cmp(cb.to_lowercase())
                .then_with(|| ca.cmp(&cb));
            if ord != Ordering::Equal {
                return ord;
            }
            i += 1;
            j += 1;
        }
    }
    (a_chars.len() - i).cmp(&(b_chars.len() - j))
}

/// Bounded Levenshtein distance: `None` when it exceeds `cap`.
pub fn levenshtein_capped(a: &str, b: &str, cap: usize) -> Option<usize> {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > cap {
        return None;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur: Vec<usize> = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            row_min = row_min.min(cur[j]);
        }
        if row_min > cap {
            return None;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    let distance = prev[b.len()];
    if distance <= cap {
        Some(distance)
    } else {
        None
    }
}

/// Options for [`complete_path_input`] / [`complete_from_names`].
#[derive(Clone, Debug)]
pub struct CompletionOptions {
    /// `None` = flavor default (Windows folds, POSIX does not).
    pub case_sensitive: Option<bool>,
    pub dirs_only: bool,
    /// Offer dotfiles even when the prefix does not start with
    /// a dot (POSIX hidden rule).
    pub include_hidden: bool,
    pub max_candidates: usize,
}

impl Default for CompletionOptions {
    fn default() -> Self {
        CompletionOptions {
            case_sensitive: None,
            dirs_only: false,
            include_hidden: false,
            max_candidates: DEFAULT_MAX_COMPLETIONS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionCandidate {
    pub name: String,
    /// Full path text the candidate completes to.
    pub path: String,
    pub is_dir: bool,
    pub is_hidden: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionResult {
    /// Directory whose entries were completed from.
    pub dir_text: String,
    /// The directory part exactly as typed (may be `~/`, a
    /// relative prefix, or empty), so candidate replacements
    /// preserve the user's own spelling.
    pub typed_dir_part: String,
    pub flavor: PathFlavor,
    /// The partial component the user typed.
    pub prefix: String,
    pub candidates: Vec<CompletionCandidate>,
    /// Longest common prefix of all candidate names (at least
    /// the typed prefix, in candidate casing).
    pub common_prefix: String,
    /// Full replacement text for the address field when the
    /// common prefix extends the input or a single candidate
    /// remains (with a trailing separator for a lone folder).
    pub replacement: Option<String>,
    pub truncated: bool,
}

/// Pure completion core over a name list, so virtual folders
/// (archives, network places) complete the same way real ones
/// do. `names` is `(name, is_dir)`.
pub fn complete_from_names(
    flavor: PathFlavor,
    dir_text: &str,
    typed_dir_part: &str,
    prefix: &str,
    names: &[(String, bool)],
    options: &CompletionOptions,
) -> CompletionResult {
    let case_sensitive = options.case_sensitive.unwrap_or(!flavor.case_insensitive());
    let fold = |s: &str| {
        if case_sensitive {
            s.to_string()
        } else {
            s.to_lowercase()
        }
    };
    let folded_prefix = fold(prefix);
    let mut matched: Vec<CompletionCandidate> = Vec::new();
    for (name, is_dir) in names {
        if options.dirs_only && !is_dir {
            continue;
        }
        let is_hidden = name.starts_with('.') && name.len() > 1;
        if is_hidden && !options.include_hidden && !prefix.starts_with('.') {
            continue;
        }
        if !fold(name).starts_with(&folded_prefix) {
            continue;
        }
        let sep = flavor.separator();
        let path = if dir_text.ends_with(sep) {
            format!("{dir_text}{name}")
        } else {
            format!("{dir_text}{sep}{name}")
        };
        matched.push(CompletionCandidate {
            name: name.clone(),
            path,
            is_dir: *is_dir,
            is_hidden,
        });
    }
    matched.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| natural_cmp(&a.name, &b.name))
    });
    let truncated = matched.len() > options.max_candidates;

    // Common prefix across all matches (before truncation, so a
    // capped list never claims a longer common prefix than the
    // full match set has), in the first candidate's casing,
    // compared under the case rule.
    let common_prefix = if matched.is_empty() {
        prefix.to_string()
    } else {
        let first: Vec<char> = matched[0].name.chars().collect();
        let mut len = first.len();
        for candidate in &matched[1..] {
            let other: Vec<char> = candidate.name.chars().collect();
            let mut n = 0;
            while n < len
                && n < other.len()
                && fold(&first[n].to_string()) == fold(&other[n].to_string())
            {
                n += 1;
            }
            len = n;
        }
        first[..len].iter().collect()
    };
    matched.truncate(options.max_candidates);

    let replacement = if matched.len() == 1 {
        let only = &matched[0];
        let mut text = format!("{typed_dir_part}{}", only.name);
        if only.is_dir {
            text.push(flavor.separator());
        }
        Some(text)
    } else if common_prefix.chars().count() > prefix.chars().count() {
        Some(format!("{typed_dir_part}{common_prefix}"))
    } else {
        None
    };

    CompletionResult {
        dir_text: dir_text.to_string(),
        typed_dir_part: typed_dir_part.to_string(),
        flavor,
        prefix: prefix.to_string(),
        candidates: matched,
        common_prefix,
        replacement,
        truncated,
    }
}

impl CompletionResult {
    /// Full address-field text for every candidate, in
    /// candidate order: typed directory part preserved, a
    /// trailing separator appended for folders so the next
    /// Tab completes inside them. This is the list a Tab /
    /// Shift+Tab cycle walks.
    pub fn replacements(&self) -> Vec<String> {
        self.candidates
            .iter()
            .map(|c| {
                let mut text = format!("{}{}", self.typed_dir_part, c.name);
                if c.is_dir {
                    text.push(self.flavor.separator());
                }
                text
            })
            .collect()
    }
}

/// Complete typed address input against the real filesystem:
/// the part up to the last separator names the directory
/// (tilde/env/relative rules apply), the rest is the prefix.
pub fn complete_path_input(
    input: &str,
    resolve_options: &ResolveOptions,
    completion_options: &CompletionOptions,
) -> Result<CompletionResult, PathInputError> {
    let flavor = resolve_options.flavor;
    let text = input.trim_start();
    let (typed_dir_part, prefix) = match text.rfind(|c| flavor.is_separator(c)) {
        Some(idx) => {
            let cut = idx + text[idx..].chars().next().unwrap().len_utf8();
            (&text[..cut], &text[cut..])
        }
        None => ("", text),
    };
    let dir_resolved = if typed_dir_part.is_empty() {
        match &resolve_options.base {
            Some(base) => resolve_path_input(base, &ResolveOptions::bare(flavor))?,
            None => resolve_path_input(".", resolve_options)?,
        }
    } else {
        resolve_path_input(typed_dir_part, resolve_options)?
    };
    let mut names: Vec<(String, bool)> = Vec::new();
    if let Ok(entries) = fs::read_dir(dir_resolved.to_path_buf()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = entry
                .file_type()
                .map(|t| {
                    if t.is_symlink() {
                        fs::metadata(entry.path())
                            .map(|m| m.is_dir())
                            .unwrap_or(false)
                    } else {
                        t.is_dir()
                    }
                })
                .unwrap_or(false);
            names.push((name, is_dir));
        }
    }
    Ok(complete_from_names(
        flavor,
        &dir_resolved.text,
        typed_dir_part,
        prefix,
        &names,
        completion_options,
    ))
}

/// What a resolved path actually is on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    Directory,
    File,
    Other,
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingProbe {
    pub kind: TargetKind,
    /// Deepest ancestor that exists (the path itself when it
    /// exists).
    pub existing_ancestor: String,
    /// Components below the existing ancestor.
    pub missing: Vec<String>,
    /// Near-miss full paths for the first missing component.
    pub suggestions: Vec<String>,
}

/// Probe existence and, for a mistyped path, find where it
/// stops existing plus "did you mean" candidates there.
pub fn probe_resolved(resolved: &ResolvedPath) -> ExistingProbe {
    let path = resolved.to_path_buf();
    let kind = match fs::metadata(&path) {
        Ok(m) if m.is_dir() => TargetKind::Directory,
        Ok(m) if m.is_file() => TargetKind::File,
        Ok(_) => TargetKind::Other,
        Err(_) => TargetKind::Missing,
    };
    if kind != TargetKind::Missing {
        return ExistingProbe {
            kind,
            existing_ancestor: resolved.text.clone(),
            missing: Vec::new(),
            suggestions: Vec::new(),
        };
    }
    // Walk up lexically until an ancestor exists.
    let mut ancestor = resolved.clone();
    let mut missing: Vec<String> = Vec::new();
    loop {
        if fs::metadata(ancestor.to_path_buf()).is_ok() {
            break;
        }
        match ancestor.components.last().cloned() {
            Some(last) if last != ".." => {
                missing.push(last);
                ancestor.components.pop();
                ancestor.text = render(ancestor.flavor, &ancestor.root, &ancestor.components);
            }
            _ => break,
        }
        if ancestor.components.is_empty() && !ancestor.is_absolute() {
            break;
        }
    }
    missing.reverse();
    let mut suggestions = Vec::new();
    if let Some(first_missing) = missing.first() {
        if let Ok(entries) = fs::read_dir(ancestor.to_path_buf()) {
            let folded = first_missing.to_lowercase();
            let mut scored: Vec<(usize, String, bool)> = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                let lower = name.to_lowercase();
                let score = if lower.starts_with(&folded) || folded.starts_with(&lower) {
                    Some(0)
                } else {
                    levenshtein_capped(&lower, &folded, 2)
                };
                if let Some(score) = score {
                    scored.push((score, name, is_dir));
                }
            }
            scored.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| natural_cmp(&a.1, &b.1))
            });
            for (_, name, _) in scored.into_iter().take(MAX_SUGGESTIONS) {
                if let Ok(joined) = ancestor.join(&name) {
                    // Re-attach the rest of the typed tail so the
                    // suggestion is a complete replacement path.
                    let mut text = joined.text;
                    for tail in &missing[1..] {
                        text.push(resolved.flavor.separator());
                        text.push_str(tail);
                    }
                    suggestions.push(text);
                }
            }
        }
    }
    ExistingProbe {
        kind,
        existing_ancestor: ancestor.text,
        missing,
        suggestions,
    }
}

/// One remembered address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub path: String,
    pub visits: u32,
    /// Monotonic sequence of the most recent visit.
    pub last_seq: u64,
}

/// Address-bar history with frecency-ranked suggestions.
#[derive(Clone, Debug)]
pub struct AddressHistory {
    entries: Vec<HistoryEntry>,
    cap: usize,
    seq: u64,
}

impl Default for AddressHistory {
    fn default() -> Self {
        Self::new(DEFAULT_HISTORY_CAP)
    }
}

impl AddressHistory {
    pub fn new(cap: usize) -> Self {
        AddressHistory {
            entries: Vec::new(),
            cap: cap.max(1),
            seq: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a navigation. Re-visiting bumps the count and
    /// recency instead of duplicating the entry.
    pub fn push(&mut self, path: impl Into<String>) {
        let path = path.into();
        if path.trim().is_empty() {
            return;
        }
        self.seq += 1;
        if let Some(entry) = self.entries.iter_mut().find(|e| e.path == path) {
            entry.visits = entry.visits.saturating_add(1);
            entry.last_seq = self.seq;
        } else {
            self.entries.push(HistoryEntry {
                path,
                visits: 1,
                last_seq: self.seq,
            });
        }
        if self.entries.len() > self.cap {
            // Evict the lowest frecency, oldest first on ties.
            let mut worst = 0;
            for i in 1..self.entries.len() {
                if self.score(&self.entries[i]) < self.score(&self.entries[worst]) {
                    worst = i;
                }
            }
            self.entries.remove(worst);
        }
    }

    fn score(&self, entry: &HistoryEntry) -> u64 {
        // Visits weighted by recency: each step of age halves
        // the recency bonus, capped so old favorites survive.
        let age = self.seq.saturating_sub(entry.last_seq);
        let recency = 1024u64 >> age.min(10);
        entry.visits as u64 * 64 + recency
    }

    pub fn remove(&mut self, path: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.path != path);
        self.entries.len() != before
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Entries most-recent-first.
    pub fn recent(&self, limit: usize) -> Vec<&HistoryEntry> {
        let mut sorted: Vec<&HistoryEntry> = self.entries.iter().collect();
        sorted.sort_by_key(|e| std::cmp::Reverse(e.last_seq));
        sorted.truncate(limit);
        sorted
    }

    /// Prefix suggestions for partially typed input, best
    /// frecency first. Matching folds case on Windows flavor;
    /// a `~` prefix also matches the expanded home form stored
    /// in history when `home` is supplied.
    pub fn suggestions(
        &self,
        flavor: PathFlavor,
        prefix: &str,
        home: Option<&str>,
        limit: usize,
    ) -> Vec<String> {
        let expanded_prefix = if let (Some(home), Some(rest)) = (home, prefix.strip_prefix('~')) {
            format!("{home}{rest}")
        } else {
            prefix.to_string()
        };
        let folded = flavor.fold(&expanded_prefix);
        let mut matched: Vec<&HistoryEntry> = self
            .entries
            .iter()
            .filter(|e| flavor.fold(&e.path).starts_with(&folded))
            .collect();
        matched.sort_by(|a, b| {
            self.score(b)
                .cmp(&self.score(a))
                .then_with(|| natural_cmp(&a.path, &b.path))
        });
        matched
            .into_iter()
            .take(limit)
            .map(|e| e.path.clone())
            .collect()
    }

    /// Stable text form: one `visits<TAB>last_seq<TAB>path` line
    /// per entry, path escaped for tabs/newlines/backslashes.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            let escaped = entry
                .path
                .replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
                .replace('\r', "\\r");
            out.push_str(&format!(
                "{}\t{}\t{}\n",
                entry.visits, entry.last_seq, escaped
            ));
        }
        out
    }

    /// Parse [`AddressHistory::serialize`] output. Malformed
    /// lines are skipped, never fatal.
    pub fn parse(text: &str, cap: usize) -> AddressHistory {
        let mut history = AddressHistory::new(cap);
        for line in text.lines() {
            let mut parts = line.splitn(3, '\t');
            let (Some(visits), Some(seq), Some(path)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Ok(visits), Ok(seq)) = (visits.parse::<u32>(), seq.parse::<u64>()) else {
                continue;
            };
            let mut unescaped = String::with_capacity(path.len());
            let mut chars = path.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('t') => unescaped.push('\t'),
                        Some('n') => unescaped.push('\n'),
                        Some('r') => unescaped.push('\r'),
                        Some('\\') => unescaped.push('\\'),
                        Some(other) => {
                            unescaped.push('\\');
                            unescaped.push(other);
                        }
                        None => unescaped.push('\\'),
                    }
                } else {
                    unescaped.push(c);
                }
            }
            if unescaped.is_empty() {
                continue;
            }
            history.seq = history.seq.max(seq);
            history.entries.push(HistoryEntry {
                path: unescaped,
                visits,
                last_seq: seq,
            });
        }
        while history.entries.len() > history.cap {
            history.entries.remove(0);
        }
        history
    }
}

impl AddressHistory {
    /// Load from `path` (missing/unreadable file = empty
    /// history, never fatal: a corrupt sidecar must not block
    /// the Explorer from opening).
    pub fn load_from(path: &std::path::Path, cap: usize) -> AddressHistory {
        match fs::read_to_string(path) {
            Ok(text) => AddressHistory::parse(&text, cap),
            Err(_) => AddressHistory::new(cap),
        }
    }

    /// Persist via write-to-temp + rename in the same
    /// directory, so a crash mid-save cannot truncate the
    /// previous history. Creates parent directories.
    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, self.serialize())?;
        fs::rename(&tmp, path)
    }
}

/// Tab-completion cycle state for the address field: the
/// first Tab extends to the common prefix (or a lone
/// candidate); further Tabs walk every candidate and finally
/// back to the originally typed text, Shift+Tab walks in
/// reverse. Pure state, no filesystem access, so the UI only
/// applies the returned text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionCycle {
    original: String,
    options: Vec<String>,
    /// Index into `options`; `options.len()` means the
    /// original typed text is showing.
    index: usize,
}

impl CompletionCycle {
    /// `options` are full replacement texts (see
    /// [`CompletionResult::replacements`] or history
    /// suggestions). Duplicates and the original itself are
    /// dropped so every stop changes the field.
    pub fn new(original: impl Into<String>, options: Vec<String>) -> CompletionCycle {
        let original = original.into();
        let mut deduped: Vec<String> = Vec::new();
        for option in options {
            if option != original && !deduped.contains(&option) {
                deduped.push(option);
            }
        }
        CompletionCycle {
            original,
            options: deduped,
            index: usize::MAX,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.options.is_empty()
    }

    pub fn len(&self) -> usize {
        self.options.len()
    }

    /// Text currently showing, if the cycle has started.
    pub fn current(&self) -> Option<&str> {
        if self.index == usize::MAX {
            None
        } else if self.index >= self.options.len() {
            Some(&self.original)
        } else {
            Some(&self.options[self.index])
        }
    }

    /// Advance (Tab). Returns the text to show, or `None`
    /// when there are no options at all.
    pub fn next(&mut self) -> Option<&str> {
        if self.options.is_empty() {
            return None;
        }
        self.index = if self.index == usize::MAX {
            0
        } else {
            (self.index + 1) % (self.options.len() + 1)
        };
        self.current()
    }

    /// Step back (Shift+Tab), wrapping through the original.
    pub fn prev(&mut self) -> Option<&str> {
        if self.options.is_empty() {
            return None;
        }
        let stops = self.options.len() + 1;
        self.index = if self.index == usize::MAX {
            self.options.len() - 1
        } else {
            (self.index + stops - 1) % stops
        };
        self.current()
    }

    /// 1-based position for a status line ("3 of 7"), where
    /// the original text counts as the final stop.
    pub fn position(&self) -> Option<(usize, usize)> {
        if self.index == usize::MAX || self.options.is_empty() {
            None
        } else {
            Some((self.index + 1, self.options.len() + 1))
        }
    }
}

/// Human-readable one-block summary for status/diagnostic
/// surfaces (no emoji, plain text like the other services).
pub fn format_resolved_path(resolved: &ResolvedPath) -> String {
    let mut out = format!("{}\n", resolved.text);
    out.push_str(&format!(
        "kind: {:?}, depth: {}, absolute: {}\n",
        resolved.kind,
        resolved.depth(),
        resolved.is_absolute()
    ));
    if !resolved.expanded_env.is_empty() {
        out.push_str(&format!("expanded: {}\n", resolved.expanded_env.join(", ")));
    }
    for issue in &resolved.issues {
        out.push_str(&format!("warning: {}\n", issue.message));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn posix() -> ResolveOptions {
        ResolveOptions::bare(PathFlavor::Posix)
    }

    fn windows() -> ResolveOptions {
        ResolveOptions::bare(PathFlavor::Windows)
    }

    fn resolve(input: &str, options: &ResolveOptions) -> ResolvedPath {
        resolve_path_input(input, options).expect("resolve")
    }

    #[test]
    fn posix_absolute_and_normalization() {
        let r = resolve("/home/me/../me/./docs//a.txt", &posix());
        assert_eq!(r.text, "/home/me/docs/a.txt");
        assert_eq!(r.kind, InputKind::Absolute);
        assert_eq!(r.file_name(), Some("a.txt"));
        assert_eq!(r.extension(), Some("txt"));
        assert_eq!(r.parent_text().as_deref(), Some("/home/me/docs"));
    }

    #[test]
    fn dotdot_clamps_at_root() {
        assert_eq!(resolve("/../../etc", &posix()).text, "/etc");
        assert_eq!(resolve(r"C:\..\..\Windows", &windows()).text, r"C:\Windows");
        assert_eq!(
            resolve(r"\\server\share\..\..\x", &windows()).text,
            r"\\server\share\x"
        );
    }

    #[test]
    fn relative_against_base_and_unanchored() {
        let opts = posix().with_base("/home/me");
        assert_eq!(resolve("docs/a", &opts).text, "/home/me/docs/a");
        assert_eq!(resolve("../other", &opts).text, "/home/other");
        assert_eq!(resolve(".", &opts).text, "/home/me");
        let bare = resolve("../a/./b", &posix());
        assert_eq!(bare.text, "../a/b");
        assert!(!bare.is_absolute());
        assert_eq!(bare.parent_text().as_deref(), Some("../a"));
    }

    #[test]
    fn quotes_and_whitespace() {
        assert_eq!(
            resolve("  \"/home/me/My Files\"  ", &posix()).text,
            "/home/me/My Files"
        );
        assert_eq!(resolve("'/tmp/a b'", &posix()).text, "/tmp/a b");
        assert_eq!(
            resolve(r#""C:\My Files\x""#, &windows()).text,
            r"C:\My Files\x"
        );
    }

    #[test]
    fn tilde_expansion_and_user_error() {
        let opts = posix().with_home("/home/me");
        let r = resolve("~/docs", &opts);
        assert_eq!(r.text, "/home/me/docs");
        assert_eq!(r.kind, InputKind::Home);
        assert_eq!(resolve("~", &opts).text, "/home/me");
        assert_eq!(
            resolve_path_input("~root/docs", &opts),
            Err(PathInputError::UnknownHomeUser("root".to_string()))
        );
        assert_eq!(
            resolve_path_input("~/x", &posix()),
            Err(PathInputError::NoHome)
        );
        // Tilde mid-path is a literal name.
        assert_eq!(resolve("/tmp/~backup", &opts).text, "/tmp/~backup");
    }

    #[test]
    fn env_expansion_both_spellings() {
        let opts = windows()
            .with_env("USERPROFILE", r"C:\Users\Me")
            .with_env("HOME", "/home/me");
        let r = resolve(r"%USERPROFILE%\Documents", &opts);
        assert_eq!(r.text, r"C:\Users\Me\Documents");
        assert_eq!(r.expanded_env, vec!["USERPROFILE".to_string()]);
        // Windows names fold case.
        assert_eq!(resolve(r"%userprofile%\x", &opts).text, r"C:\Users\Me\x");
        let popts = posix().with_env("HOME", "/home/me").with_env("USER", "me");
        assert_eq!(resolve("$HOME/docs", &popts).text, "/home/me/docs");
        assert_eq!(
            resolve("${HOME}/$USER-files", &popts).text,
            "/home/me/me-files"
        );
    }

    #[test]
    fn unknown_env_policies_and_escapes() {
        let opts = posix();
        assert_eq!(resolve("/tmp/$drafts", &opts).text, "/tmp/$drafts");
        let strict = ResolveOptions {
            unknown_env: UnknownEnvPolicy::Error,
            ..posix()
        };
        assert_eq!(
            resolve_path_input("/tmp/$drafts", &strict),
            Err(PathInputError::UnknownEnvVar("drafts".to_string()))
        );
        assert_eq!(resolve("/tmp/$$HOME", &opts).text, "/tmp/$HOME");
        assert_eq!(resolve("/tmp/100%%", &opts).text, "/tmp/100%");
        // A digit after $ is not a variable.
        assert_eq!(resolve("/tmp/$1", &opts).text, "/tmp/$1");
    }

    #[test]
    fn file_url_posix() {
        let r = resolve("file:///home/me/My%20Files/a%23b.txt", &posix());
        assert_eq!(r.text, "/home/me/My Files/a#b.txt");
        assert_eq!(r.kind, InputKind::FileUrl);
        assert_eq!(resolve("file://localhost/tmp/x", &posix()).text, "/tmp/x");
        assert!(matches!(
            resolve_path_input("file://otherhost/tmp/x", &posix()),
            Err(PathInputError::InvalidFileUrl(_))
        ));
        assert!(matches!(
            resolve_path_input("file:///tmp/%zz", &posix()),
            Err(PathInputError::InvalidFileUrl(_))
        ));
    }

    #[test]
    fn file_url_windows_and_unc() {
        assert_eq!(
            resolve("file:///C:/Users/Me/My%20Files", &windows()).text,
            r"C:\Users\Me\My Files"
        );
        assert_eq!(
            resolve("file://server/share/dir", &windows()).text,
            r"\\server\share\dir"
        );
    }

    #[test]
    fn windows_drive_forms() {
        assert_eq!(resolve(r"c:\Users", &windows()).text, r"C:\Users");
        assert_eq!(resolve("c:/Users/Me", &windows()).text, r"C:\Users\Me");
        let root = resolve(r"C:\", &windows());
        assert!(root.is_root());
        assert_eq!(root.parent_text(), None);
        // Drive-relative on the base drive.
        let opts = windows().with_base(r"C:\Users\Me");
        let r = resolve(r"C:Documents", &opts);
        assert_eq!(r.text, r"C:\Users\Me\Documents");
        assert_eq!(r.kind, InputKind::DriveRelative);
        // Drive-relative on another drive is refused, not guessed.
        assert_eq!(
            resolve_path_input(r"D:Documents", &opts),
            Err(PathInputError::DriveRelativeOtherDrive {
                typed: 'D',
                base: 'C'
            })
        );
        // Rooted on the current drive.
        assert_eq!(
            resolve(r"\Windows\System32", &opts).text,
            r"C:\Windows\System32"
        );
        assert_eq!(
            resolve(r"\Windows", &windows()).root,
            RootKind::CurrentDrive
        );
    }

    #[test]
    fn windows_unc_and_verbatim_and_device() {
        let r = resolve(r"\\server\share\dir\file.txt", &windows());
        assert_eq!(r.text, r"\\server\share\dir\file.txt");
        assert_eq!(r.kind, InputKind::Unc);
        assert_eq!(r.parent_text().as_deref(), Some(r"\\server\share\dir"));
        assert_eq!(
            resolve(r"\\?\C:\Very\Long", &windows()).text,
            r"\\?\C:\Very\Long"
        );
        assert_eq!(
            resolve(r"\\?\UNC\server\share\dir", &windows()).text,
            r"\\?\UNC\server\share\dir"
        );
        assert_eq!(
            resolve_path_input(r"\\.\PhysicalDrive0", &windows()),
            Err(PathInputError::DevicePath)
        );
    }

    #[test]
    fn posix_backslash_is_a_name_character() {
        let r = resolve(r"/tmp/a\b", &posix());
        assert_eq!(r.components, vec!["tmp".to_string(), r"a\b".to_string()]);
    }

    #[test]
    fn empty_and_control_input_refused() {
        assert_eq!(
            resolve_path_input("   ", &posix()),
            Err(PathInputError::Empty)
        );
        assert_eq!(
            resolve_path_input("\"\"", &posix()),
            Err(PathInputError::Empty)
        );
        assert_eq!(
            resolve_path_input("/tmp/a\u{0}b", &posix()),
            Err(PathInputError::ControlCharacter)
        );
    }

    #[test]
    fn validation_issues_reported_not_fatal() {
        let r = resolve(r"C:\CON\file.txt:stream\name.\*.txt", &windows());
        let kinds: Vec<PathIssueKind> = r.issues.iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&PathIssueKind::WindowsReservedName));
        assert!(kinds.contains(&PathIssueKind::AlternateDataStream));
        assert!(kinds.contains(&PathIssueKind::TrailingDotOrSpace));
        assert!(kinds.contains(&PathIssueKind::Wildcard));
        // POSIX flavor: reserved names are fine locally, but the
        // portability check still flags them.
        let p = resolve("/tmp/CON", &posix());
        assert!(p.issues.is_empty());
        assert!(p
            .portability_issues()
            .iter()
            .any(|i| i.kind == PathIssueKind::WindowsReservedName));
    }

    #[test]
    fn breadcrumbs_and_parent_chain() {
        let r = resolve("/home/me/docs", &posix());
        let crumbs = r.breadcrumbs();
        let labels: Vec<&str> = crumbs.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, vec!["/", "home", "me", "docs"]);
        assert_eq!(crumbs[2].path, "/home/me");
        let w = resolve(r"\\server\share\dir", &windows());
        let crumbs = w.breadcrumbs();
        assert_eq!(crumbs[0].label, r"\\server\share");
        assert_eq!(crumbs[0].path, r"\\server\share\");
        assert_eq!(crumbs[1].path, r"\\server\share\dir");
    }

    #[test]
    fn relative_to_and_is_within() {
        let base = resolve("/home/me", &posix());
        let inside = resolve("/home/me/docs/a.txt", &posix());
        assert!(inside.is_within(&base));
        assert_eq!(inside.relative_to(&base).as_deref(), Some("docs/a.txt"));
        let outside = resolve("/home/other/x", &posix());
        assert!(!outside.is_within(&base));
        assert_eq!(outside.relative_to(&base).as_deref(), Some("../other/x"));
        let win_base = resolve(r"C:\Users\Me", &windows());
        let win_inside = resolve(r"c:\users\me\docs", &windows());
        assert!(win_inside.is_within(&win_base));
        let other_drive = resolve(r"D:\x", &windows());
        assert_eq!(other_drive.relative_to(&win_base), None);
    }

    #[test]
    fn display_forms() {
        let r = resolve("/home/me/My Files/a#b.txt", &posix());
        assert_eq!(r.file_url(), "file:///home/me/My%20Files/a%23b.txt");
        assert_eq!(r.shell_quote(), "'/home/me/My Files/a#b.txt'");
        assert_eq!(
            resolve("/home/me/docs", &posix()).shell_quote(),
            "/home/me/docs"
        );
        assert_eq!(
            resolve("/home/me/it's", &posix()).shell_quote(),
            "'/home/me/it'\\''s'"
        );
        let w = resolve(r"C:\My Files\x", &windows());
        assert_eq!(w.file_url(), "file:///C:/My%20Files/x");
        assert_eq!(w.shell_quote(), "\"C:\\My Files\\x\"");
        assert_eq!(w.with_separators(PathFlavor::Posix), "C:/My Files/x");
        assert_eq!(r.tilde_contracted("/home/me"), "~/My Files/a#b.txt");
        assert_eq!(
            resolve("/etc/hosts", &posix()).tilde_contracted("/home/me"),
            "/etc/hosts"
        );
        assert_eq!(
            resolve("/home/me", &posix()).tilde_contracted("/home/me"),
            "~"
        );
        // A sibling sharing a name prefix is not inside home.
        assert_eq!(
            resolve("/home/melissa/x", &posix()).tilde_contracted("/home/me"),
            "/home/melissa/x"
        );
    }

    #[test]
    fn trailing_separator_flag() {
        assert!(resolve("/home/me/", &posix()).had_trailing_separator);
        assert!(!resolve("/home/me", &posix()).had_trailing_separator);
        assert_eq!(resolve("/home/me/", &posix()).text, "/home/me");
    }

    #[test]
    fn natural_sort_orders_numbers() {
        let mut names = vec!["file10", "file2", "File1", "file02", "a"];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(names, vec!["a", "File1", "file2", "file02", "file10"]);
    }

    fn natural_sort_corpus() -> Vec<String> {
        let padded_two = format!("a{}2", "0".repeat(256));
        let padded_above_u64 = format!("report{}18446744073709551616.csv", "0".repeat(256));
        let nines_prefix = "9".repeat(4095);
        let long_number_ending_in_eight = format!("report{nines_prefix}8.csv");
        let long_number_ending_in_nine = format!("report{nines_prefix}9.csv");
        let longer_number = format!("report1{}.csv", "0".repeat(4096));
        let long_stem = "memo-".repeat(1024);
        let long_name_two = format!("{long_stem}2.txt");
        let long_name_ten = format!("{long_stem}10.txt");

        // Expected completion order, written out by comparing values and text by hand.
        // Equal numeric values prefer fewer zeroes at that run. Equal lowercased
        // characters compare by original scalar at that position, before the suffix.
        [
            "",
            " file2",
            "#file2",
            ".2fa",
            ".10fa",
            ".env",
            ".env2",
            ".env10",
            ".gitignore",
            "0",
            "00",
            "000",
            "1",
            "001",
            "2",
            "2 fast.txt",
            "02-start.txt",
            "9",
            "10",
            "10fast.txt",
            "12-fast.txt",
            "Archive2.tar",
            "a",
            "a0",
            "a00",
            "a000",
            "a1",
            "a01",
            "a001",
            "a2",
            &padded_two,
            "a3",
            "a10",
            "archive2",
            "archive2.gz",
            "archive2.TXT",
            "archive2.tar",
            "archive2.tar.gz",
            "archive2.txt",
            "archive2.txt2",
            "archive2.txt10",
            "archive10.txt",
            // Decomposed e + combining acute begins with plain e.
            "cafe2.txt",
            "cafe\u{301}2.txt",
            "café2.txt",
            "café10.txt",
            "chapter2-part2.txt",
            "chapter2-part02.txt",
            "chapter2-part10.txt",
            "chapter02-part1.txt",
            "chapter10-part1.txt",
            "File2",
            "File10",
            "file",
            "file 2.txt",
            "file-2.txt",
            "file.2.txt",
            "file2",
            "file2",
            "file02",
            "file10",
            "file_2.txt",
            "file٢",
            "file２",
            // U+0130 lowercases to i + combining dot in a single character mapping.
            "i2.txt",
            "i\u{307}2.txt",
            "İ2.txt",
            &long_name_two,
            &long_name_ten,
            "report2.csv",
            "report18446744073709551614.csv",
            "report18446744073709551615.csv",
            "report18446744073709551616.csv",
            &padded_above_u64,
            "report18446744073709551617.csv",
            "report99999999999999999999.csv",
            "report100000000000000000000.csv",
            &long_number_ending_in_eight,
            &long_number_ending_in_nine,
            &longer_number,
            "Éclair10.txt",
            "éclair2.txt",
            "файл2.txt",
            "файл10.txt",
            "写真2.png",
            "写真10.png",
            "📁2.txt",
            "📁10.txt",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn natural_sort_corpus_is_reflexive_and_antisymmetric() {
        let expected = natural_sort_corpus();
        for (i, a) in expected.iter().enumerate() {
            assert_eq!(natural_cmp(a, a), Ordering::Equal, "reflexivity for {a:?}");
            for (j, b) in expected.iter().enumerate() {
                let ab = natural_cmp(a, b);
                assert_eq!(ab, natural_cmp(b, a).reverse(), "pair ({a:?}, {b:?})");
                let expected_order = if a == b { Ordering::Equal } else { i.cmp(&j) };
                assert_eq!(ab, expected_order, "expected order of ({a:?}, {b:?})");
            }
        }
    }

    #[test]
    fn natural_sort_corpus_is_transitive() {
        let corpus = natural_sort_corpus();
        // Cache actual comparisons so the exhaustive triple checks scan each string pair once.
        let comparisons: Vec<Vec<_>> = corpus
            .iter()
            .map(|a| corpus.iter().map(|b| natural_cmp(a, b)).collect())
            .collect();

        for (i, a) in corpus.iter().enumerate() {
            for (j, b) in corpus.iter().enumerate() {
                let ab = comparisons[i][j];
                for (k, c) in corpus.iter().enumerate() {
                    let bc = comparisons[j][k];
                    let ac = comparisons[i][k];
                    match (ab, bc) {
                        (Ordering::Equal, _) => {
                            assert_eq!(ac, bc, "equal first pair in ({a:?}, {b:?}, {c:?})");
                        }
                        (_, Ordering::Equal) => {
                            assert_eq!(ac, ab, "equal last pair in ({a:?}, {b:?}, {c:?})");
                        }
                        (Ordering::Less, Ordering::Less) => {
                            assert_eq!(
                                ac,
                                Ordering::Less,
                                "transitivity for ({a:?}, {b:?}, {c:?})"
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    #[test]
    fn natural_sort_corpus_has_the_same_order_after_shuffling() {
        let expected = natural_sort_corpus();
        for seed in 1..=8_u32 {
            let mut names = expected.clone();
            let mut state = seed;
            // Fisher-Yates with xorshift32 and a fixed nonzero seed per permutation.
            for i in (1..names.len()).rev() {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                names.swap(i, state as usize % (i + 1));
            }
            names.sort_by(|a, b| natural_cmp(a, b));
            assert_eq!(names, expected, "shuffle seed {seed}");
        }
    }

    #[test]
    fn completion_from_names() {
        let names = vec![
            ("Documents".to_string(), true),
            ("Downloads".to_string(), true),
            ("dog.txt".to_string(), false),
            (".dotfile".to_string(), false),
            ("Pictures".to_string(), true),
        ];
        let opts = CompletionOptions::default();
        let r = complete_from_names(
            PathFlavor::Posix,
            "/home/me",
            "/home/me/",
            "Do",
            &names,
            &opts,
        );
        let got: Vec<&str> = r.candidates.iter().map(|c| c.name.as_str()).collect();
        // POSIX is case-sensitive: dog.txt does not match "Do".
        assert_eq!(got, vec!["Documents", "Downloads"]);
        assert_eq!(r.common_prefix, "Do");
        assert_eq!(r.replacement, None);
        // Common-prefix extension.
        let r = complete_from_names(
            PathFlavor::Posix,
            "/home/me",
            "/home/me/",
            "Doc",
            &names,
            &opts,
        );
        assert_eq!(r.candidates.len(), 1);
        assert_eq!(r.replacement.as_deref(), Some("/home/me/Documents/"));
        // Hidden only with a dot prefix.
        let r = complete_from_names(PathFlavor::Posix, "/home/me", "~/", "", &names, &opts);
        assert!(r.candidates.iter().all(|c| !c.is_hidden));
        let r = complete_from_names(PathFlavor::Posix, "/home/me", "~/", ".d", &names, &opts);
        assert_eq!(r.candidates.len(), 1);
        assert_eq!(r.replacement.as_deref(), Some("~/.dotfile"));
        // Windows folds case and dirs_only filters.
        let dirs = CompletionOptions {
            dirs_only: true,
            ..Default::default()
        };
        let r = complete_from_names(
            PathFlavor::Windows,
            r"C:\Users\Me",
            r"C:\Users\Me\",
            "do",
            &names,
            &dirs,
        );
        assert_eq!(r.candidates.len(), 2);
        assert_eq!(r.candidates[0].path, r"C:\Users\Me\Documents");
    }

    #[test]
    fn completion_truncates_and_reports() {
        let names: Vec<(String, bool)> = (0..50).map(|i| (format!("item{i:02}"), false)).collect();
        let opts = CompletionOptions {
            max_candidates: 10,
            ..Default::default()
        };
        let r = complete_from_names(PathFlavor::Posix, "/tmp", "/tmp/", "item", &names, &opts);
        assert_eq!(r.candidates.len(), 10);
        assert!(r.truncated);
        assert_eq!(r.common_prefix, "item");
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-path-input-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn completion_and_probe_against_real_fs() {
        let root = temp_dir("fs");
        fs::create_dir(root.join("Documents")).unwrap();
        fs::create_dir(root.join("Downloads")).unwrap();
        fs::write(root.join("notes.txt"), b"x").unwrap();
        let opts =
            ResolveOptions::bare(PathFlavor::host()).with_base(root.to_string_lossy().into_owned());
        let sep = PathFlavor::host().separator();
        let r = complete_path_input(&format!("Doc"), &opts, &CompletionOptions::default()).unwrap();
        assert_eq!(r.candidates.len(), 1);
        assert_eq!(
            r.replacement.as_deref(),
            Some(format!("Documents{sep}").as_str())
        );

        let good = resolve("Documents", &opts);
        let probe = probe_resolved(&good);
        assert_eq!(probe.kind, TargetKind::Directory);
        assert!(probe.missing.is_empty());

        let file = resolve("notes.txt", &opts);
        assert_eq!(probe_resolved(&file).kind, TargetKind::File);

        // Mistyped: nearest ancestor + near-miss suggestion.
        let typo = resolve("Documets/inner", &opts);
        let probe = probe_resolved(&typo);
        assert_eq!(probe.kind, TargetKind::Missing);
        assert_eq!(probe.existing_ancestor, root.to_string_lossy());
        assert_eq!(
            probe.missing,
            vec!["Documets".to_string(), "inner".to_string()]
        );
        assert!(
            probe
                .suggestions
                .iter()
                .any(|s| s.ends_with(&format!("Documents{sep}inner"))),
            "suggestions: {:?}",
            probe.suggestions
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn levenshtein_bounded() {
        assert_eq!(levenshtein_capped("documents", "documets", 2), Some(1));
        assert_eq!(levenshtein_capped("abc", "xyz", 2), None);
        assert_eq!(levenshtein_capped("", "ab", 2), Some(2));
        assert_eq!(levenshtein_capped("same", "same", 0), Some(0));
    }

    #[test]
    fn history_frecency_and_serialization() {
        let mut history = AddressHistory::new(10);
        history.push("/home/me/docs");
        history.push("/home/me/downloads");
        history.push("/home/me/docs");
        history.push("/home/me/docs");
        history.push("/etc");
        assert_eq!(history.len(), 3);
        let suggestions = history.suggestions(PathFlavor::Posix, "/home/me/d", None, 10);
        assert_eq!(suggestions[0], "/home/me/docs");
        assert_eq!(suggestions.len(), 2);
        // Tilde prefix matches stored expanded paths.
        let suggestions = history.suggestions(PathFlavor::Posix, "~/d", Some("/home/me"), 10);
        assert_eq!(suggestions.len(), 2);
        let text = history.serialize();
        let restored = AddressHistory::parse(&text, 10);
        assert_eq!(restored.len(), 3);
        assert_eq!(
            restored.suggestions(PathFlavor::Posix, "/home/me/d", None, 10),
            suggestions
        );
        // Escaping survives tabs/backslashes in names.
        let mut weird = AddressHistory::new(10);
        weird.push("/tmp/a\tb\\c");
        let restored = AddressHistory::parse(&weird.serialize(), 10);
        assert_eq!(restored.recent(1)[0].path, "/tmp/a\tb\\c");
        // Cap evicts.
        let mut capped = AddressHistory::new(2);
        capped.push("/a");
        capped.push("/b");
        capped.push("/a");
        capped.push("/c");
        assert_eq!(capped.len(), 2);
        assert!(capped.remove("/c"));
        assert!(!capped.remove("/nope"));
    }

    #[test]
    fn join_component() {
        let base = resolve("/home/me", &posix());
        assert_eq!(base.join("docs").unwrap().text, "/home/me/docs");
        assert_eq!(base.join("..").unwrap().text, "/home");
        assert_eq!(base.join(".").unwrap().text, "/home/me");
        assert!(base.join("a/b").is_err());
        assert!(base.join("").is_err());
        let root = resolve("/", &posix());
        assert_eq!(root.join("..").unwrap().text, "/");
    }

    #[test]
    fn multibyte_input_never_panics_on_slicing() {
        assert_eq!(
            resolve("/tmp/éééé/dossier", &posix()).text,
            "/tmp/éééé/dossier"
        );
        assert_eq!(resolve("ééééééé", &windows()).text, "ééééééé");
        assert_eq!(
            resolve("file:///tmp/%C3%A9t%C3%A9", &posix()).text,
            "/tmp/été"
        );
    }

    #[test]
    fn format_report_mentions_warnings() {
        let r = resolve(r"C:\CON", &windows());
        let text = format_resolved_path(&r);
        assert!(text.contains(r"C:\CON"));
        assert!(text.contains("warning:"));
    }

    #[test]
    fn completion_cycle_walks_candidates_and_original() {
        let names = vec![
            ("Documents".to_string(), true),
            ("Downloads".to_string(), true),
            ("do.txt".to_string(), false),
        ];
        let r = complete_from_names(
            PathFlavor::Posix,
            "/home/me",
            "~/",
            "Do",
            &names,
            &CompletionOptions::default(),
        );
        assert_eq!(r.typed_dir_part, "~/");
        assert_eq!(r.replacements(), vec!["~/Documents/", "~/Downloads/"]);
        let mut cycle = CompletionCycle::new("~/Do", r.replacements());
        assert_eq!(cycle.len(), 2);
        assert_eq!(cycle.current(), None);
        assert_eq!(cycle.next(), Some("~/Documents/"));
        assert_eq!(cycle.position(), Some((1, 3)));
        assert_eq!(cycle.next(), Some("~/Downloads/"));
        assert_eq!(cycle.next(), Some("~/Do"));
        assert_eq!(cycle.position(), Some((3, 3)));
        assert_eq!(cycle.next(), Some("~/Documents/"));
        assert_eq!(cycle.prev(), Some("~/Do"));
        assert_eq!(cycle.prev(), Some("~/Downloads/"));
        // Duplicates / original-only options collapse to empty.
        let mut empty = CompletionCycle::new("/a", vec!["/a".into(), "/a".into()]);
        assert!(empty.is_empty());
        assert_eq!(empty.next(), None);
        assert_eq!(empty.prev(), None);
        // Shift+Tab first lands on the last candidate.
        let mut reverse = CompletionCycle::new("x", vec!["xa".into(), "xb".into(), "xa".into()]);
        assert_eq!(reverse.len(), 2);
        assert_eq!(reverse.prev(), Some("xb"));
    }

    #[test]
    fn history_save_load_round_trip_on_disk() {
        let root = temp_dir("history");
        let path = root.join("nested").join("address-history.txt");
        // Missing file loads empty, never errors.
        assert!(AddressHistory::load_from(&path, 10).is_empty());
        let mut history = AddressHistory::new(10);
        history.push("/home/me/docs");
        history.push("/home/me/docs");
        history.push("/tmp/with space");
        history.save_to(&path).unwrap();
        let restored = AddressHistory::load_from(&path, 10);
        assert_eq!(restored.len(), 2);
        assert_eq!(restored.recent(1)[0].path, "/tmp/with space");
        assert_eq!(
            restored.suggestions(PathFlavor::Posix, "/home/me/d", None, 5),
            vec!["/home/me/docs".to_string()]
        );
        // No temp file left behind after the rename.
        assert!(!path.with_extension("tmp").exists());
        // Corrupt content is skipped line by line.
        fs::write(&path, "garbage\n2\t3\t/kept\n").unwrap();
        let restored = AddressHistory::load_from(&path, 10);
        assert_eq!(restored.len(), 1);
        assert_eq!(restored.recent(1)[0].path, "/kept");
        let _ = fs::remove_dir_all(&root);
    }
}
