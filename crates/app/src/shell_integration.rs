//! Command-line entry points used by shell integration, plus
//! applying launch paths to the app.
//!
//! The desktop shell invokes us as:
//! - `crabbyfiles <folder>` — folder double-click / Open With
//! - `crabbyfiles --select <file>` — "Show in CrabbyFiles"
//!   context menus (opens the parent, selects the file)
//! - `crabbyfiles --new-window` — launcher desktop action
//! - several paths at once — one tab per folder
//!
//! Registration can also be managed headlessly:
//! `--register-shell` (context menus + default file manager),
//! `--set-default`, `--unregister-shell`, `--shell-status`.
//! See `docs/SHELL_INTEGRATION.md`.
//!
//! Launches are single-instance: a second launch forwards its
//! [`Launch`] to the running instance (folders open as new
//! tabs, window focused) and exits, instead of spawning a
//! second full process. `--new-window` and
//! `CRABBY_ALLOW_MULTIPLE=1` force a separate instance; see
//! [`single_instance_bypass`]. The OS mechanism (named
//! mutex/pipe on Windows, flock + Unix socket elsewhere) lives
//! in `platform::single_instance`.

use crate::*;
use platform::shell::{self, ShellOptions};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Launch {
    pub paths: Vec<PathBuf>,
    pub select: Option<PathBuf>,
    pub new_window: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cli {
    Run(Launch),
    /// Print `text` to stdout and exit with `code`.
    Exit {
        code: i32,
        text: String,
    },
}

pub(crate) fn usage() -> String {
    i18n::t("cli.usage")
}

fn status_text(status: &shell::ShellStatus) -> String {
    let yn = |b: bool| i18n::t(if b { "cli.yes" } else { "cli.no" });
    let mut text = i18n::tf(
        "cli.status",
        &[
            ("default", &yn(status.default_file_manager)),
            ("menus", &yn(status.context_menus)),
            ("handlers", &yn(status.thumbnail_preview_handlers)),
            ("detail", &status.detail),
        ],
    );
    // Honest extension matrix (core): outbound registration vs
    // third-party native handlers we never load.
    text.push_str(&crabby_core::format_shell_extension_matrix(
        crabby_core::ShellOs::current(),
    ));
    #[cfg(target_os = "macos")]
    text.push_str(
        &crabby_core::shell_extensions::format_finder_sync_readiness(
            &crabby_core::shell_extensions::FinderSyncReadiness::current(),
        ),
    );
    text
}

fn apply_cli(options: ShellOptions) -> Cli {
    match shell::apply(options) {
        Ok(status) => Cli::Exit {
            code: 0,
            text: status_text(&status),
        },
        Err(err) => Cli::Exit {
            code: 1,
            text: i18n::tf("cli.registration_failed", &[("error", &err.to_string())]),
        },
    }
}

/// Parse argv (without the program name). Pure except for the
/// registration commands, which act immediately.
pub(crate) fn parse_cli<I: Iterator<Item = String>>(args: I) -> Cli {
    let mut launch = Launch::default();
    let mut args = args.peekable();
    let mut only_paths = false;
    while let Some(arg) = args.next() {
        if only_paths {
            launch.paths.push(PathBuf::from(arg));
            continue;
        }
        match arg.as_str() {
            "--" => only_paths = true,
            "--help" | "-h" => {
                return Cli::Exit {
                    code: 0,
                    text: usage(),
                }
            }
            "--version" | "-V" => {
                return Cli::Exit {
                    code: 0,
                    text: format!("crabbyfiles {}\n", env!("CARGO_PKG_VERSION")),
                }
            }
            "--new-window" => launch.new_window = true,
            "--select" => match args.next() {
                Some(path) => launch.select = Some(PathBuf::from(path)),
                None => {
                    return Cli::Exit {
                        code: 2,
                        text: i18n::t("cli.select_needs_path"),
                    }
                }
            },
            "--register-shell" => {
                return apply_cli(ShellOptions {
                    default_file_manager: true,
                    context_menus: true,
                    thumbnail_preview_handlers: cfg!(windows),
                })
            }
            "--set-default" => {
                let current = shell::current_status();
                return apply_cli(ShellOptions {
                    default_file_manager: true,
                    context_menus: current.context_menus,
                    thumbnail_preview_handlers: current.thumbnail_preview_handlers,
                });
            }
            "--unregister-shell" => return apply_cli(ShellOptions::default()),
            "--shell-status" => {
                return Cli::Exit {
                    code: 0,
                    text: status_text(&shell::current_status()),
                }
            }
            other if other.starts_with("--select=") => {
                launch.select = Some(PathBuf::from(&other["--select=".len()..]));
            }
            other if other.starts_with('-') && other.len() > 1 => {
                return Cli::Exit {
                    code: 2,
                    text: i18n::tf(
                        "cli.unknown_option",
                        &[("option", &other), ("usage", &usage())],
                    ),
                }
            }
            path => launch.paths.push(PathBuf::from(path)),
        }
    }
    Cli::Run(launch)
}

/// Handle argv at startup. Returns the launch request, or exits
/// the process for `--help` / registration commands.
pub(crate) fn handle_cli() -> Launch {
    match parse_cli(std::env::args().skip(1)) {
        Cli::Run(launch) => launch,
        Cli::Exit { code, text } => {
            print!("{text}");
            std::process::exit(code);
        }
    }
}

// ---- single instance -----------------------------------------------------

/// Scope of the single-instance guard: derived from the
/// settings file path, so an installed copy, each portable
/// copy (settings beside the exe), and each
/// `CRABBY_SETTINGS_FILE` profile get their own instance,
/// while repeat launches of the same install coalesce.
/// FNV-1a is plenty here — this is a name, not a secret.
pub(crate) fn instance_key(settings_path: &Path) -> String {
    let mut text = settings_path.to_string_lossy().into_owned();
    if cfg!(windows) {
        // Windows paths are case-insensitive; the same install
        // reached via differently-cased paths must still match.
        text = text.to_ascii_lowercase().replace('/', "\\");
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// `CRABBY_*` variables that configure the process/profile
/// rather than requesting a one-off action. Their presence
/// does not bypass the single-instance guard; any other
/// `CRABBY_*` variable is a debug/screenshot hook
/// (`CRABBY_SETTINGS`, `CRABBY_MENU`, ...) whose whole point
/// is a fresh deterministic window, so it does.
const CONFIG_ENV: &[&str] = &[
    "CRABBY_PORTABLE",
    "CRABBY_BACKEND",
    "CRABBY_ALLOW_MULTIPLE",
    "CRABBY_UPDATE_APPLIED",
    "CRABBY_A11Y_DISABLE",
    "CRABBY_SYSTEM_THEME",
    "CRABBY_REDUCE_MOTION",
    "CRABBY_SETTINGS_FILE",
    "CRABBY_NEARBY_IDENTITY",
    "CRABBY_TRUST_FILE",
    "CRABBY_LIBRARY_FILE",
    "CRABBY_UPDATE_STAGE_DIR",
    "CRABBY_CRASH_DIR",
    "CRABBY_SESSION_FILE",
    "CRABBY_PLUGINS_DIR",
    "CRABBY_INDEX_FILE",
    "CRABBY_JOURNAL_FILE",
];

fn env_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Why this launch should skip the single-instance guard and
/// run as its own instance, if it should. `--help`/`--version`
/// and the registration commands never reach here (they exit
/// in [`handle_cli`]).
pub(crate) fn single_instance_bypass(
    launch: &Launch,
    env: &[(String, String)],
) -> Option<&'static str> {
    if launch.new_window {
        return Some("--new-window");
    }
    for (key, value) in env {
        if key == "CRABBY_ALLOW_MULTIPLE" && env_truthy(value) {
            return Some("CRABBY_ALLOW_MULTIPLE");
        }
        if key == "EXPLORER_START_DIR"
            || (key.starts_with("CRABBY_") && !CONFIG_ENV.contains(&key.as_str()))
        {
            return Some("debug hook");
        }
    }
    None
}

/// Serialize a launch request for forwarding to the running
/// instance. Relative paths are made absolute against the
/// *secondary's* cwd first — the primary's cwd is unrelated.
/// Records are length-prefixed so paths containing tabs or
/// newlines survive.
pub(crate) fn encode_launch(launch: &Launch, cwd: &Path) -> String {
    fn absolutize(path: &Path, cwd: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        }
    }
    let mut out = String::from("crabbyfiles-launch/1\n");
    for path in &launch.paths {
        let path = absolutize(path, cwd);
        let text = path.to_string_lossy();
        out.push_str(&format!("path {}\n{text}\n", text.len()));
    }
    if let Some(select) = &launch.select {
        let select = absolutize(select, cwd);
        let text = select.to_string_lossy();
        out.push_str(&format!("select {}\n{text}\n", text.len()));
    }
    out
}

/// Parse a forwarded launch request. `None` on anything
/// malformed (wrong version, truncated/unknown record); the
/// caller still focuses the window in that case.
pub(crate) fn decode_launch(payload: &str) -> Option<Launch> {
    let mut rest = payload.strip_prefix("crabbyfiles-launch/1\n")?;
    let mut launch = Launch::default();
    while !rest.is_empty() {
        let (header, after) = rest.split_once('\n')?;
        let (kind, len) = header.split_once(' ')?;
        let len: usize = len.parse().ok()?;
        // `get` (not indexing): a crafted length could split a
        // UTF-8 boundary and must not panic the primary.
        let value = after.get(..len)?;
        if !after.get(len..)?.starts_with('\n') {
            return None;
        }
        match kind {
            "path" => launch.paths.push(PathBuf::from(value)),
            "select" => launch.select = Some(PathBuf::from(value)),
            _ => return None,
        }
        if launch.paths.len() > 256 {
            return None;
        }
        rest = &after[len + 1..];
    }
    Some(launch)
}

impl App {
    /// Open the folders/files the shell asked for. First folder
    /// reuses the initial tab; further folders get their own tabs.
    pub(crate) fn open_launch(&mut self, launch: &Launch) {
        self.open_launch_inner(launch, true);
    }

    /// Open a launch forwarded from a second process: every
    /// folder gets a new tab (the current tab is left alone),
    /// matching "open in new tab" expectations for a relaunch.
    pub(crate) fn open_launch_as_tabs(&mut self, launch: &Launch) {
        self.open_launch_inner(launch, false);
    }

    fn open_launch_inner(&mut self, launch: &Launch, reuse_first: bool) {
        let mut first = reuse_first;
        let mut missing: Vec<String> = Vec::new();
        let mut targets: Vec<(PathBuf, Option<PathBuf>)> =
            launch.paths.iter().map(|p| (p.clone(), None)).collect();
        if let Some(select) = &launch.select {
            targets.push((select.clone(), Some(select.clone())));
        }
        for (path, select) in targets {
            // Relative paths are relative to the shell's cwd.
            let path = if path.is_absolute() {
                path
            } else {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(path)
            };
            let select = select.map(|s| {
                if s.is_absolute() {
                    s
                } else {
                    std::env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .join(s)
                }
            });
            if path.is_dir() && select.is_none() {
                if first {
                    self.navigate(path);
                } else {
                    let id = self.tabs.open(&i18n::t("main.tab"));
                    self.states.insert(id, TabState::new(path));
                    self.reload();
                    self.sync_address();
                }
                first = false;
            } else if path.exists() || select.is_some() {
                // File (or --select target): parent folder + selection.
                let file = select.unwrap_or_else(|| path.clone());
                let parent = if path.is_dir() {
                    path.clone()
                } else {
                    path.parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| PathBuf::from("/"))
                };
                if first {
                    self.navigate(parent);
                } else {
                    let id = self.tabs.open(&i18n::t("main.tab"));
                    self.states.insert(id, TabState::new(parent));
                    self.reload();
                    self.sync_address();
                }
                first = false;
                if file != self.tab_ref().current {
                    // Hidden files must be visible to be selected.
                    if file
                        .file_name()
                        .map(|n| n.to_string_lossy().starts_with('.'))
                        .unwrap_or(false)
                        && !self.show_hidden
                    {
                        self.set_show_hidden(true);
                    }
                    self.tab().selected = HashSet::from([file]);
                    self.refilter();
                }
            } else {
                missing.push(path.display().to_string());
            }
        }
        if !missing.is_empty() {
            self.tab().status = i18n::tf("cli.not_found", &[("paths", &missing.join(", "))]);
        }
    }

    /// Windows: sidebar places from known folders (honors
    /// redirection/OneDrive) instead of guessing under the
    /// profile. No-op elsewhere. Not runtime-tested yet.
    pub(crate) fn refresh_places_from_known_folders(&mut self) {
        #[cfg(any(windows, target_os = "macos"))]
        {
            use platform::shell::KnownFolder;
            let mut places = Vec::new();
            for (label, folder, icon) in [
                ("Home", KnownFolder::Profile, "home"),
                ("Desktop", KnownFolder::Desktop, "desktop"),
                ("Documents", KnownFolder::Documents, "documents"),
                ("Downloads", KnownFolder::Downloads, "downloads"),
                ("Pictures", KnownFolder::Pictures, "pictures"),
                ("Music", KnownFolder::Music, "music"),
                ("Videos", KnownFolder::Videos, "videos"),
            ] {
                if let Some(path) = shell::known_folder(folder) {
                    if path.is_dir() {
                        places.push(Place {
                            label: label.into(),
                            path,
                            icon,
                        });
                    }
                }
            }
            if !places.is_empty() {
                // Keep the drive entry places() added.
                let drives: Vec<Place> = self
                    .places
                    .iter()
                    .filter(|p| p.icon == "drive")
                    .cloned()
                    .collect();
                places.extend(drives);
                self.places = places;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        parse_cli(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn cli_paths_and_select() {
        assert_eq!(
            parse(&["/home/a", "/home/b"]),
            Cli::Run(Launch {
                paths: vec![PathBuf::from("/home/a"), PathBuf::from("/home/b")],
                select: None,
                new_window: false,
            })
        );
        assert_eq!(
            parse(&["--select", "/home/a/file.txt"]),
            Cli::Run(Launch {
                paths: vec![],
                select: Some(PathBuf::from("/home/a/file.txt")),
                new_window: false,
            })
        );
        assert_eq!(
            parse(&["--select=/x/y", "--new-window", "--", "--weird-name"]),
            Cli::Run(Launch {
                paths: vec![PathBuf::from("--weird-name")],
                select: Some(PathBuf::from("/x/y")),
                new_window: true,
            })
        );
        assert_eq!(parse(&[]), Cli::Run(Launch::default()));
    }

    #[test]
    fn cli_help_version_and_errors() {
        match parse(&["--help"]) {
            Cli::Exit { code: 0, text } => assert!(text.contains("--register-shell")),
            other => panic!("expected help exit, got {other:?}"),
        }
        match parse(&["--version"]) {
            Cli::Exit { code: 0, text } => assert!(text.starts_with("crabbyfiles ")),
            other => panic!("expected version exit, got {other:?}"),
        }
        match parse(&["--frobnicate"]) {
            Cli::Exit { code: 2, .. } => {}
            other => panic!("expected error exit, got {other:?}"),
        }
        match parse(&["--select"]) {
            Cli::Exit { code: 2, .. } => {}
            other => panic!("expected error exit, got {other:?}"),
        }
    }

    #[test]
    fn launch_payload_roundtrip() {
        let cwd = Path::new("/home/user");
        // Empty launch (icon relaunch): header only, decodes to
        // a no-op launch the caller turns into focus-only.
        assert_eq!(
            decode_launch(&encode_launch(&Launch::default(), cwd)),
            Some(Launch::default())
        );
        let launch = Launch {
            paths: vec![
                PathBuf::from("/abs/folder"),
                PathBuf::from("relative/folder"),
                // Tabs/newlines/unicode in names must survive.
                PathBuf::from("/abs/we\tird\nname-ü"),
            ],
            select: Some(PathBuf::from("file.txt")),
            new_window: false,
        };
        let decoded = decode_launch(&encode_launch(&launch, cwd)).unwrap();
        assert_eq!(
            decoded.paths,
            vec![
                PathBuf::from("/abs/folder"),
                // Relative paths resolve against the sender's cwd.
                PathBuf::from("/home/user/relative/folder"),
                PathBuf::from("/abs/we\tird\nname-ü"),
            ]
        );
        assert_eq!(decoded.select, Some(PathBuf::from("/home/user/file.txt")));
        assert!(!decoded.new_window);
    }

    #[test]
    fn launch_payload_rejects_garbage() {
        for bad in [
            "",
            "hello\n",
            "crabbyfiles-launch/2\n",
            "crabbyfiles-launch/1\npath 5\nabc\n", // truncated value
            "crabbyfiles-launch/1\nbogus 3\nabc\n",
            "crabbyfiles-launch/1\npath x\nabc\n",
            "crabbyfiles-launch/1\npath 3\nabc", // missing terminator
            // Length splitting a UTF-8 boundary must not panic.
            "crabbyfiles-launch/1\npath 1\nü\n",
        ] {
            assert_eq!(decode_launch(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn instance_key_scopes_by_settings_path() {
        let a = instance_key(Path::new("/home/user/.config/crabbyfiles/settings.toml"));
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        // Stable for the same install, different for a portable
        // copy / other profile.
        assert_eq!(
            a,
            instance_key(Path::new("/home/user/.config/crabbyfiles/settings.toml"))
        );
        assert_ne!(
            a,
            instance_key(Path::new("/media/usb/crabbyfiles-data/settings.toml"))
        );
    }

    #[test]
    fn single_instance_bypass_rules() {
        let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let plain = Launch::default();
        assert_eq!(single_instance_bypass(&plain, &env(&[])), None);
        // Config/profile variables do not bypass.
        assert_eq!(
            single_instance_bypass(
                &plain,
                &env(&[
                    ("CRABBY_PORTABLE", "1"),
                    ("CRABBY_BACKEND", "wayland"),
                    ("CRABBY_SETTINGS_FILE", "/tmp/other/settings.toml"),
                    ("CRABBY_UPDATE_APPLIED", "1"),
                ])
            ),
            None
        );
        // Explicit opt-outs.
        let new_window = Launch {
            new_window: true,
            ..Launch::default()
        };
        assert_eq!(
            single_instance_bypass(&new_window, &env(&[])),
            Some("--new-window")
        );
        assert_eq!(
            single_instance_bypass(&plain, &env(&[("CRABBY_ALLOW_MULTIPLE", "1")])),
            Some("CRABBY_ALLOW_MULTIPLE")
        );
        assert_eq!(
            single_instance_bypass(&plain, &env(&[("CRABBY_ALLOW_MULTIPLE", "0")])),
            None
        );
        // Debug/screenshot hooks get a fresh window.
        assert_eq!(
            single_instance_bypass(&plain, &env(&[("CRABBY_SETTINGS", "1")])),
            Some("debug hook")
        );
        assert_eq!(
            single_instance_bypass(&plain, &env(&[("EXPLORER_START_DIR", "/tmp")])),
            Some("debug hook")
        );
    }
}
