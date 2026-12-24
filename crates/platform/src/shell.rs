//! Shell integration: registering CrabbyFiles with the desktop
//! shell so folders open in it and other file managers offer
//! "Open in CrabbyFiles".
//!
//! Linux (implemented and unit-tested against a temp home):
//! - a generated `crabbyfiles.desktop` in
//!   `$XDG_DATA_HOME/applications` (default `~/.local/share/...`)
//!   with `MimeType=inode/directory;` and desktop actions;
//! - default-file-manager registration by editing
//!   `$XDG_CONFIG_HOME/mimeapps.list` (`[Default Applications]`
//!   `inode/directory=crabbyfiles.desktop`), which is exactly
//!   what `xdg-mime default` writes; `update-desktop-database`
//!   is run best-effort when present;
//! - context-menu entries for other file managers: a Nautilus
//!   script (`~/.local/share/nautilus/scripts/`), a Dolphin/KIO
//!   service menu (`~/.local/share/kio/servicemenus/`), and a Nemo
//!   action (`~/.local/share/nemo/actions/`). Thunar custom actions
//!   live in a shared `uca.xml` we deliberately do not merge into.
//!
//! Windows (`cfg(windows)` FFI, type-checked for
//! `x86_64-pc-windows-gnu` but **not yet runtime-tested** — no
//! Windows machine in the dev VM): per-user registry (`HKCU`)
//! context menus for folders / folder background / drives / files,
//! an optional per-user default-folder-handler override, thumbnail
//! + preview handler registration (see [`super::windows_com`];
//! the handlers ship as `crabby_shell.dll` beside the exe, built
//! from `crates/shell-dll`), known folders via
//! `SHGetKnownFolderPath`, and
//! Recycle Bin operations via `SHFileOperationW` /
//! `SHEmptyRecycleBinW` / `SHQueryRecycleBinW`.
//!
//! Safety rules on both platforms: only per-user locations are
//! touched (never `HKLM`, never `/usr`), generated files carry a
//! marker and are only removed if the marker is still present, and
//! a default-handler entry is only removed if it still points at
//! us. Everything is reversible from Settings → System or
//! `crabbyfiles --unregister-shell`.

use std::io;
use std::path::{Path, PathBuf};

/// What the user asked for (Settings → System toggles).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShellOptions {
    /// Open folders in CrabbyFiles by default.
    pub default_file_manager: bool,
    /// "Open in CrabbyFiles" in other file managers / Explorer.
    pub context_menus: bool,
    /// Windows only: thumbnail + preview handler registration.
    /// Ignored on Linux.
    pub thumbnail_preview_handlers: bool,
}

/// What is actually registered right now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellStatus {
    pub default_file_manager: bool,
    pub context_menus: bool,
    pub thumbnail_preview_handlers: bool,
    /// Human-readable detail / caveat for the Settings UI.
    pub detail: String,
}

pub fn exe_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("crabbyfiles"))
}

/// Is `crabby_shell.dll` present beside `exe`? The thumbnail /
/// preview handler registration is inert without it, so the
/// Settings toggle is disabled when this is false.
pub fn shell_dll_present_beside(exe: &Path) -> bool {
    exe.parent()
        .map(|dir| dir.join("crabby_shell.dll").is_file())
        .unwrap_or(false)
}

/// [`shell_dll_present_beside`] for the running executable.
pub fn shell_dll_present() -> bool {
    shell_dll_present_beside(&exe_path())
}

/// Apply `options` for the current user and report the resulting
/// status. Turning an option off removes our registration.
pub fn apply(options: ShellOptions) -> io::Result<ShellStatus> {
    #[cfg(target_os = "linux")]
    {
        let dirs = LinuxDirs::current();
        let status = linux_apply(&dirs, &exe_path(), options)?;
        run_linux_helpers(&dirs);
        Ok(status)
    }
    #[cfg(windows)]
    {
        windows_apply(&exe_path(), options)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = options;
        Ok(macos_status())
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = options;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shell integration is not supported on this OS",
        ))
    }
}

/// Current registration state, without changing anything.
pub fn current_status() -> ShellStatus {
    #[cfg(target_os = "linux")]
    {
        linux_status(&LinuxDirs::current())
    }
    #[cfg(windows)]
    {
        windows_status(&exe_path())
    }
    #[cfg(target_os = "macos")]
    {
        macos_status()
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        ShellStatus {
            detail: "Shell integration is not supported on this OS.".into(),
            ..ShellStatus::default()
        }
    }
}

/// Caps for shell-integration file I/O and external opens.
pub const MAX_SHELL_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_URL_BYTES: usize = 8192;
pub const MAX_RECYCLE_PATHS: usize = 4096;

/// Validate an http(s) URL for [`open_url`]: scheme (any case),
/// non-empty host, no embedded credentials (phishing shape), no
/// whitespace/control/backslash (parser-differential shape), and
/// a sane port when present. Pure and unit-tested.
pub fn validate_http_url(url: &str) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "only http(s) URLs can be opened",
        )
    };
    if url.is_empty() || url.len() > MAX_URL_BYTES {
        return Err(invalid());
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || crate::dnd::is_format_char(c) || c == '\\')
    {
        return Err(invalid());
    }
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        &url[url.len() - r.len()..]
    } else if let Some(r) = lower.strip_prefix("http://") {
        &url[url.len() - r.len()..]
    } else {
        return Err(invalid());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid());
    }
    // Host[:port], with [ipv6]:port support.
    let bracketed = authority.starts_with('[');
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some((host, after)) = stripped.split_once(']') else {
            return Err(invalid());
        };
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err(invalid()),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(invalid());
    }
    // Host identity is exact: a bracketed host is a real IPv6
    // literal; a bare host is LDH labels (one trailing root dot
    // allowed) or a canonical dotted-quad. Percent/underscore/
    // empty-label spellings and numeric-TLD forms browsers read
    // as IPs (127.1, 0x7f.1) must not open as a different host
    // than the one reviewed.
    if bracketed {
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid());
        }
    } else {
        let name = host.strip_suffix('.').unwrap_or(host);
        let labels: Vec<&str> = name.split('.').collect();
        let ldh = !name.is_empty()
            && name.len() <= 253
            && labels.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !ldh {
            return Err(invalid());
        }
        if labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        {
            let quad = labels.len() == 4
                && labels.iter().all(|label| {
                    (label.len() == 1 || !label.starts_with('0')) && label.parse::<u8>().is_ok()
                });
            if !quad {
                return Err(invalid());
            }
        }
    }
    if let Some(port) = port {
        // Canonical decimal port: no sign or leading zeros.
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || (port.len() > 1 && port.starts_with('0'))
            || port.parse::<u16>().map(|p| p == 0).unwrap_or(true)
        {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Open a file/folder with the OS default handler
/// (`xdg-open` on Linux, `ShellExecuteW` on Windows).
pub fn open_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    #[cfg(target_os = "linux")]
    {
        // Absolute-ize so a path like `-rf` or `--help` can never
        // be read as an xdg-open option.
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        std::process::Command::new("xdg-open")
            .arg(absolute)
            .spawn()?;
        Ok(())
    }
    #[cfg(windows)]
    {
        windows_open_path(path)
    }
    #[cfg(target_os = "macos")]
    {
        super::macos::open_path(path)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no default-handler opener on this OS",
        ))
    }
}

/// Open an http(s) URL in the system browser (`xdg-open` on
/// Linux, `ShellExecuteW` on Windows, NSWorkspace on macOS).
/// Only http/https URLs are accepted, so a caller can never
/// smuggle a local file or custom-scheme handler through here.
pub fn open_url(url: &str) -> io::Result<()> {
    validate_http_url(url)?;
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
        Ok(())
    }
    #[cfg(windows)]
    {
        windows_open_path(Path::new(url))
    }
    #[cfg(target_os = "macos")]
    {
        super::macos::open_url(url)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no browser opener on this OS",
        ))
    }
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

pub const DESKTOP_ID: &str = "crabbyfiles.desktop";
const GENERATED_MARKER: &str = "X-CrabbyFiles-Generated=true";
const SCRIPT_MARKER: &str = "# crabbyfiles-generated";
/// Pre-rename (Unify Explorer) markers/ids, cleaned up on apply so
/// upgrading users don't keep stale "Open in Unify Explorer" entries.
const LEGACY_GENERATED_MARKER: &str = "X-Unify-Generated=true";
const LEGACY_SCRIPT_MARKER: &str = "# unify-explorer-generated";
const LEGACY_DESKTOP_ID: &str = "unify-explorer.desktop";

#[derive(Clone, Debug)]
pub struct LinuxDirs {
    /// `$XDG_DATA_HOME` or `~/.local/share`.
    pub data_home: PathBuf,
    /// `$XDG_CONFIG_HOME` or `~/.config`.
    pub config_home: PathBuf,
    pub home: PathBuf,
}

impl LinuxDirs {
    pub fn from_home(home: &Path) -> Self {
        Self {
            data_home: home.join(".local/share"),
            config_home: home.join(".config"),
            home: home.to_path_buf(),
        }
    }
    pub fn current() -> Self {
        // XDG spec: relative paths in these variables are invalid
        // and must be ignored (a relative value would make shell
        // registration cwd-dependent and write into whatever
        // directory the app happened to launch from).
        let absolute = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let home = absolute("HOME").unwrap_or_else(|| PathBuf::from("/"));
        let mut dirs = Self::from_home(&home);
        if let Some(data) = absolute("XDG_DATA_HOME") {
            dirs.data_home = data;
        }
        if let Some(config) = absolute("XDG_CONFIG_HOME") {
            dirs.config_home = config;
        }
        dirs
    }
    fn applications(&self) -> PathBuf {
        self.data_home.join("applications")
    }
    fn desktop_file(&self) -> PathBuf {
        self.applications().join(DESKTOP_ID)
    }
    fn mimeapps(&self) -> PathBuf {
        self.config_home.join("mimeapps.list")
    }
    fn nautilus_script(&self) -> PathBuf {
        self.data_home.join("nautilus/scripts/Open in CrabbyFiles")
    }
    fn dolphin_menu(&self) -> PathBuf {
        self.data_home.join("kio/servicemenus/crabbyfiles.desktop")
    }
    fn nemo_action(&self) -> PathBuf {
        self.data_home.join("nemo/actions/crabbyfiles.nemo_action")
    }
}

/// Quote one argument for a desktop-entry `Exec=` line
/// (freedesktop Desktop Entry spec: double quotes, escape
/// `"`, `` ` ``, `$`, `\` inside them; `%` becomes `%%`).
pub fn desktop_exec_arg(arg: &str) -> String {
    // A newline/control in the exe path would break out of the
    // Exec= line and inject arbitrary desktop-entry keys. Such a
    // path cannot be represented; neutralize the controls rather
    // than emit an injectable file.
    let arg: String = arg
        .chars()
        .map(|c| {
            if c.is_control() || crate::dnd::is_format_char(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    let escaped = arg.replace('%', "%%");
    if !escaped.is_empty()
        && escaped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@+".contains(c))
    {
        return escaped;
    }
    let mut out = String::from("\"");
    for c in escaped.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The generated `.desktop` file, including right-click actions
/// on the launcher/dock icon.
pub fn desktop_entry(exe: &Path, home: &Path) -> String {
    let exe = desktop_exec_arg(&exe.display().to_string());
    let home = desktop_exec_arg(&home.display().to_string());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=CrabbyFiles\n\
         GenericName=File Manager\n\
         Comment=Cross-platform file explorer for Windows and Linux, built entirely in Rust\n\
         Exec={exe} %F\n\
         Icon=crabbyfiles\n\
         Terminal=false\n\
         Categories=System;FileTools;FileManager;Utility;\n\
         MimeType=inode/directory;x-scheme-handler/file;\n\
         Keywords=files;folders;explorer;file manager;crabbyfiles;\n\
         StartupNotify=true\n\
         StartupWMClass=crabbyfiles\n\
         {GENERATED_MARKER}\n\
         Actions=new-window;open-home;\n\
         \n\
         [Desktop Action new-window]\n\
         Name=New Window\n\
         Exec={exe} --new-window\n\
         \n\
         [Desktop Action open-home]\n\
         Name=Open Home Folder\n\
         Exec={exe} {home}\n"
    )
}

/// Nautilus script: Nautilus runs it with the selection in
/// `NAUTILUS_SCRIPT_SELECTED_FILE_PATHS` (one path per line) and
/// the current folder as working directory.
pub fn nautilus_script(exe: &Path) -> String {
    // Single-quote the exe path for POSIX sh.
    let exe = exe.display().to_string().replace('\'', "'\\''");
    format!(
        "#!/bin/sh\n\
         {SCRIPT_MARKER}\n\
         # Open the selection (or current folder) in CrabbyFiles.\n\
         first=$(printf '%s' \"$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS\" | head -n 1)\n\
         if [ -n \"$first\" ]; then\n\
         \x20   exec '{exe}' --select \"$first\"\n\
         fi\n\
         exec '{exe}' \"$PWD\"\n"
    )
}

/// Dolphin / KIO service menu.
pub fn dolphin_service_menu(exe: &Path) -> String {
    let exe = desktop_exec_arg(&exe.display().to_string());
    format!(
        "[Desktop Entry]\n\
         Type=Service\n\
         ServiceTypes=KonqPopupMenu/Plugin\n\
         MimeType=inode/directory;all/allfiles;\n\
         Actions=openInCrabbyFiles;\n\
         X-KDE-Priority=TopLevel\n\
         {GENERATED_MARKER}\n\
         \n\
         [Desktop Action openInCrabbyFiles]\n\
         Name=Open in CrabbyFiles\n\
         Icon=crabbyfiles\n\
         Exec={exe} --select %f\n"
    )
}

/// Nemo (Cinnamon) action.
pub fn nemo_action(exe: &Path) -> String {
    // Nemo Exec lines are shell-like; quote the exe path and
    // escape every shell-active character, not just the quote
    // (`$`, backtick and backslash were previously live).
    let exe: String = exe
        .display()
        .to_string()
        .chars()
        .flat_map(|c| {
            if c.is_control() || crate::dnd::is_format_char(c) {
                vec!['\u{fffd}']
            } else if matches!(c, '"' | '$' | '`' | '\\') {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect();
    format!(
        "[Nemo Action]\n\
         {SCRIPT_MARKER}\n\
         Name=Open in CrabbyFiles\n\
         Comment=Open this location in CrabbyFiles\n\
         Exec=\"{exe}\" --select %F\n\
         Selection=any\n\
         Extensions=any;\n\
         Quote=double\n"
    )
}

/// Read the `[Default Applications]` handler for `mime` from
/// mimeapps.list content.
pub fn mimeapps_default(content: &str, mime: &str) -> Option<String> {
    // Exact grammar (proof149): LF lines only (a CR stays in
    // the spelling and matches nothing), exact section/key
    // spellings with no trim-repair, first list entry only
    // (an empty first entry is an explicit no-default, never
    // a promotion of the second), format/whitespace-bearing
    // handler ids refused, and a duplicate key is ambiguous
    // rather than first-wins.
    let mut in_defaults = false;
    let mut found: Option<Option<String>> = None;
    for line in content.split('\n') {
        if line.starts_with('[') {
            in_defaults = line == "[Default Applications]";
            continue;
        }
        if in_defaults {
            if let Some((key, value)) = line.split_once('=') {
                if key == mime {
                    if found.is_some() {
                        return None; // duplicate key: ambiguous
                    }
                    let first = value.split(';').next().unwrap_or("");
                    let ok = !first.is_empty()
                        && first.len() <= 255
                        && !first.chars().any(|c| {
                            c.is_control()
                                || c.is_whitespace()
                                || crate::dnd::is_format_char(c)
                                || matches!(c, '=' | '[' | ']')
                        });
                    found = Some(ok.then(|| first.to_string()));
                }
            }
        }
    }
    found.flatten()
}

/// Set (or, with `None`, remove) the `[Default Applications]`
/// handler for `mime`, preserving everything else in the file.
/// Removal only happens when the current value is `only_if`
/// (so we never delete another app's registration).
pub fn mimeapps_set_default(
    content: &str,
    mime: &str,
    desktop_id: Option<&str>,
    only_if: Option<&str>,
) -> String {
    // Tokens are written verbatim into an INI-like file; anything
    // with `=`, `;`, brackets or controls would inject entries.
    let token_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 255
            && !s.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || crate::dnd::is_format_char(c)
                    || matches!(c, '=' | ';' | '[' | ']')
            })
    };
    if !token_ok(mime)
        || desktop_id.is_some_and(|id| !token_ok(id))
        || only_if.is_some_and(|id| !token_ok(id))
        || content.len() as u64 > MAX_SHELL_FILE_BYTES
    {
        return content.to_string();
    }
    let mut out: Vec<String> = Vec::new();
    let mut in_defaults = false;
    let mut saw_defaults = false;
    let mut handled = false;
    for raw in content.lines() {
        // Exact section/key spellings, matching the reader
        // (proof149): a padded section is preserved as-is and
        // a fresh exact section is appended instead of writing
        // an entry the reader would refuse.
        let line = raw;
        if line.starts_with('[') {
            if in_defaults && !handled {
                if let Some(id) = desktop_id {
                    out.push(format!("{mime}={id}"));
                }
                handled = true;
            }
            in_defaults = line == "[Default Applications]";
            saw_defaults |= in_defaults;
            out.push(raw.to_string());
            continue;
        }
        if in_defaults {
            if let Some((key, value)) = line.split_once('=') {
                if key == mime {
                    if handled {
                        continue; // drop duplicate entries for our mime
                    }
                    handled = true;
                    match desktop_id {
                        Some(id) => out.push(format!("{mime}={id}")),
                        None => {
                            let current = value.split(';').next().unwrap_or("");
                            if only_if.map(|o| o != current).unwrap_or(false) {
                                out.push(raw.to_string());
                            }
                        }
                    }
                    continue;
                }
            }
        }
        out.push(raw.to_string());
    }
    if !handled {
        if let Some(id) = desktop_id {
            if !saw_defaults {
                if !out.is_empty() && !out.last().map(|l| l.is_empty()).unwrap_or(false) {
                    out.push(String::new());
                }
                out.push("[Default Applications]".into());
            }
            out.push(format!("{mime}={id}"));
        }
    }
    let mut text = out.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text
}

fn write_file(path: &Path, content: &str, executable: bool) -> io::Result<()> {
    #[cfg(not(unix))]
    let _ = executable;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Symlink safety: if the target is a planted symlink, writing
    // through it would overwrite an arbitrary file with our
    // generated content (and chmod it executable for scripts).
    // Refuse; the user can remove the link themselves.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write shell integration through a symlink or non-file",
            ));
        }
    }
    // Atomic replace via a same-directory temp file created with
    // O_EXCL, permissions set before the rename, so a crash or a
    // racing reader never sees a partial/half-permissioned file.
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crabbyfiles".into());
    let mut last_err = None;
    for _ in 0..16 {
        let temp = parent.join(format!(
            ".{file_name}.crabby-tmp-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if executable { 0o755 } else { 0o644 });
        }
        match options.open(&temp) {
            Ok(mut file) => {
                let result = (|| -> io::Result<()> {
                    // Exact mode, not umask-masked: the Nautilus
                    // script must stay executable under umask 027.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        file.set_permissions(std::fs::Permissions::from_mode(if executable {
                            0o755
                        } else {
                            0o644
                        }))?;
                    }
                    file.write_all(content.as_bytes())?;
                    file.sync_all()?;
                    drop(file);
                    std::fs::rename(&temp, path)
                })();
                if result.is_err() {
                    let _ = std::fs::remove_file(&temp);
                }
                return result;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("could not create temp file")))
}

/// Bounded read for shell-integration files: these are small
/// generated/INI files; a multi-GB `mimeapps.list` (or a symlink
/// to one) must not be slurped whole. Returns `None` when absent,
/// oversize, a symlink, or unreadable.
fn read_file_capped(path: &Path) -> Option<String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SHELL_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(not(target_os = "macos"))]
        const O_NOFOLLOW: i32 = 0o400000;
        options.custom_flags(O_NOFOLLOW);
    }
    options
        .open(path)
        .ok()?
        .take(MAX_SHELL_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_SHELL_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Remove `path` only if it still contains our generated marker.
fn remove_generated(path: &Path) -> io::Result<()> {
    // Bounded + symlink-refusing read: a marker found through a
    // symlink must not cause us to delete the link (or worse,
    // follow it), and a huge file must not be slurped.
    match read_file_capped(path) {
        Some(content)
            if content.contains(GENERATED_MARKER)
                || content.contains(SCRIPT_MARKER)
                || content.contains(LEGACY_GENERATED_MARKER)
                || content.contains(LEGACY_SCRIPT_MARKER) =>
        {
            std::fs::remove_file(path)
        }
        _ => Ok(()), // absent, oversize, symlink, or someone else's
    }
}

fn file_contains(path: &Path, needle: &str) -> bool {
    read_file_capped(path)
        .map(|c| c.contains(needle))
        .unwrap_or(false)
}

pub fn linux_status(dirs: &LinuxDirs) -> ShellStatus {
    let mimeapps = read_file_capped(&dirs.mimeapps()).unwrap_or_default();
    let default = mimeapps_default(&mimeapps, "inode/directory").as_deref() == Some(DESKTOP_ID);
    let menus = file_contains(&dirs.nautilus_script(), SCRIPT_MARKER)
        || file_contains(&dirs.dolphin_menu(), GENERATED_MARKER)
        || file_contains(&dirs.nemo_action(), SCRIPT_MARKER);
    ShellStatus {
        default_file_manager: default,
        context_menus: menus,
        thumbnail_preview_handlers: false,
        detail: if default || menus {
            "Registered for your user account (mimeapps.list + \
             Nautilus/Dolphin/Nemo entries). Fully reversible here."
                .into()
        } else {
            "Not registered. Turning these on writes per-user files \
             under ~/.local/share and ~/.config only."
                .into()
        },
    }
}

/// Remove pre-rename shell-integration files (best effort).
fn linux_remove_legacy(dirs: &LinuxDirs) {
    let _ = remove_generated(&dirs.applications().join(LEGACY_DESKTOP_ID));
    let _ = remove_generated(
        &dirs
            .data_home
            .join("nautilus/scripts/Open in Unify Explorer"),
    );
    let _ = remove_generated(
        &dirs
            .data_home
            .join("kio/servicemenus/unify-explorer.desktop"),
    );
    let _ = remove_generated(
        &dirs
            .data_home
            .join("nemo/actions/unify-explorer.nemo_action"),
    );
}

/// Context menus in other file managers (Nautilus/Dolphin/Nemo).
fn apply_context_menus(dirs: &LinuxDirs, exe: &Path, options: ShellOptions) -> io::Result<()> {
    if options.context_menus {
        write_file(&dirs.nautilus_script(), &nautilus_script(exe), true)?;
        write_file(&dirs.dolphin_menu(), &dolphin_service_menu(exe), false)?;
        write_file(&dirs.nemo_action(), &nemo_action(exe), false)?;
    } else {
        remove_generated(&dirs.nautilus_script())?;
        remove_generated(&dirs.dolphin_menu())?;
        remove_generated(&dirs.nemo_action())?;
    }
    Ok(())
}

pub fn linux_apply(dirs: &LinuxDirs, exe: &Path, options: ShellOptions) -> io::Result<ShellStatus> {
    linux_remove_legacy(dirs);
    // The .desktop file backs both features; keep it while either
    // is on, remove our generated copy when both are off.
    if options.default_file_manager || options.context_menus {
        write_file(&dirs.desktop_file(), &desktop_entry(exe, &dirs.home), false)?;
    } else {
        remove_generated(&dirs.desktop_file())?;
    }

    // Default file manager via mimeapps.list. If the file exists
    // but could not be read whole (oversize, symlink, non-UTF8),
    // leave it completely untouched: treating it as empty would
    // delete or truncate the user's associations.
    let mimeapps_path = dirs.mimeapps();
    let existing = read_file_capped(&mimeapps_path);
    if existing.is_none() && std::fs::symlink_metadata(&mimeapps_path).is_ok() {
        apply_context_menus(dirs, exe, options)?;
        return Ok(linux_status(dirs));
    }
    let mut content = existing.unwrap_or_default();
    for mime in ["inode/directory", "x-scheme-handler/file"] {
        content = mimeapps_set_default(&content, mime, None, Some(LEGACY_DESKTOP_ID));
        content = if options.default_file_manager {
            mimeapps_set_default(&content, mime, Some(DESKTOP_ID), None)
        } else {
            mimeapps_set_default(&content, mime, None, Some(DESKTOP_ID))
        };
    }
    // Remove the file entirely if nothing but blank lines and
    // section headers remain (i.e. it only ever held our entries).
    let only_headers = content
        .lines()
        .all(|l| l.trim().is_empty() || l.trim().starts_with('['));
    if only_headers {
        let _ = std::fs::remove_file(&mimeapps_path);
    } else {
        write_file(&mimeapps_path, &content, false)?;
    }

    apply_context_menus(dirs, exe, options)?;
    Ok(linux_status(dirs))
}

#[cfg(target_os = "linux")]
fn run_linux_helpers(dirs: &LinuxDirs) {
    // Refresh the desktop database so launchers pick up changes
    // immediately; absence of the tool is fine.
    let _ = std::process::Command::new("update-desktop-database")
        .arg(dirs.applications())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

// ---------------------------------------------------------------------------
// Windows: registry plan (pure, testable anywhere) + FFI apply
// ---------------------------------------------------------------------------

/// Stable CLSIDs for our shell handlers. Generated once for this
/// project; never change them after shipping.
pub const THUMBNAIL_CLSID: &str = "{7E3A9C41-5B2D-4F08-A6E1-9D2C4B8F1057}";
pub const PREVIEW_CLSID: &str = "{7E3A9C42-5B2D-4F08-A6E1-9D2C4B8F1057}";
/// ShellEx category GUIDs defined by Windows.
pub const SHELLEX_THUMBNAIL: &str = "{BB2E617C-0920-11D1-9A0B-00C04FC2D6C1}";
pub const SHELLEX_PREVIEW: &str = "{8895B1C6-B41F-4C1C-A562-0D564250836F}";
/// Extensions our thumbnail + preview handlers register for:
/// the image formats `render::image::decode_image` handles,
/// plus PDF (first page). One list for the registry plan and
/// its removals so they cannot drift apart.
pub const HANDLER_EXTENSIONS: [&str; 10] = [
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".pdf", ".ppm", ".pgm", ".pnm",
];

/// One registry value to write under `HKCU`. `name: None` is the
/// key's default value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegValue {
    pub key: String,
    pub name: Option<String>,
    pub value: String,
}

fn reg(key: &str, name: Option<&str>, value: String) -> RegValue {
    RegValue {
        key: key.to_string(),
        name: name.map(str::to_string),
        value,
    }
}

/// The full per-user registry plan for `options`. Pure function:
/// the Windows apply path just writes these values, and tests on
/// any OS can verify the plan.
pub fn windows_registry_plan(exe: &Path, options: ShellOptions) -> Vec<RegValue> {
    // A quote/control in the exe path would break out of the
    // quoted command string Explorer runs; neutralize them.
    let exe_str: String = exe
        .display()
        .to_string()
        .chars()
        .map(|c| {
            if c.is_control() || crate::dnd::is_format_char(c) || c == '"' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    let quoted = format!("\"{exe_str}\"");
    let icon = format!("{exe_str},0");
    let mut plan = Vec::new();

    if options.context_menus {
        // (key, menu label, command) — %1 = clicked item,
        // %V = folder background's folder.
        for (key, label, arg) in [
            (
                r"Software\Classes\Directory\shell\CrabbyFiles",
                "Open in CrabbyFiles",
                "%1",
            ),
            (
                r"Software\Classes\Directory\Background\shell\CrabbyFiles",
                "Open in CrabbyFiles",
                "%V",
            ),
            (
                r"Software\Classes\Drive\shell\CrabbyFiles",
                "Open in CrabbyFiles",
                "%1",
            ),
            (
                r"Software\Classes\*\shell\CrabbyFiles",
                "Show in CrabbyFiles",
                "--select \"%1\"",
            ),
        ] {
            plan.push(reg(key, None, label.into()));
            plan.push(reg(key, Some("Icon"), icon.clone()));
            let command = if arg.starts_with("--") {
                format!("{quoted} {arg}")
            } else {
                format!("{quoted} \"{arg}\"")
            };
            plan.push(reg(&format!(r"{key}\command"), None, command));
        }
    }

    if options.default_file_manager {
        // ProgID + Default Programs capability registration.
        let progid = r"Software\Classes\CrabbyFiles.Folder";
        plan.push(reg(progid, None, "Folder".into()));
        plan.push(reg(&format!(r"{progid}\DefaultIcon"), None, icon.clone()));
        plan.push(reg(&format!(r"{progid}\shell"), None, "open".into()));
        plan.push(reg(
            &format!(r"{progid}\shell\open\command"),
            None,
            format!("{quoted} \"%1\""),
        ));
        plan.push(reg(
            r"Software\Classes\Directory\OpenWithProgids",
            Some("CrabbyFiles.Folder"),
            String::new(),
        ));
        let caps = r"Software\CrabbyFiles\Capabilities";
        plan.push(reg(caps, Some("ApplicationName"), "CrabbyFiles".into()));
        plan.push(reg(
            caps,
            Some("ApplicationDescription"),
            "Cross-platform file explorer for Windows and Linux".into(),
        ));
        plan.push(reg(
            &format!(r"{caps}\FileAssociations"),
            Some("Directory"),
            "CrabbyFiles.Folder".into(),
        ));
        plan.push(reg(
            r"Software\RegisteredApplications",
            Some("CrabbyFiles"),
            caps.into(),
        ));
        // Per-user override of the folder/drive "open" verb. This
        // is what actually makes double-clicking a folder open
        // CrabbyFiles; Windows protects the *default app*
        // UserChoice hash, but the Classes verb override is the
        // documented per-user mechanism alternative file managers
        // use. Deleting these keys restores Explorer exactly.
        for key in [
            r"Software\Classes\Directory\shell\open\command",
            r"Software\Classes\Drive\shell\open\command",
        ] {
            plan.push(reg(key, None, format!("{quoted} \"%1\"")));
        }
    }

    if options.thumbnail_preview_handlers {
        // In-proc COM servers must be a DLL; the registrations
        // point at crabby_shell.dll beside the exe (built from
        // crates/shell-dll, shipped by the installer/zip). If the
        // DLL is missing Explorer simply ignores the server, and
        // Settings disables the toggle (see shell_dll_present).
        // String-based parent: this plan is also built/tested on
        // Linux, where Path does not split on backslashes.
        let dll = match exe_str.rfind(['\\', '/']) {
            Some(i) => format!("{}\\crabby_shell.dll", &exe_str[..i]),
            None => "crabby_shell.dll".to_string(),
        };
        for (clsid, name) in [
            (THUMBNAIL_CLSID, "CrabbyFiles Thumbnail Provider"),
            (PREVIEW_CLSID, "CrabbyFiles Preview Handler"),
        ] {
            let base = format!(r"Software\Classes\CLSID\{clsid}");
            plan.push(reg(&base, None, name.into()));
            plan.push(reg(&format!(r"{base}\InprocServer32"), None, dll.clone()));
            plan.push(reg(
                &format!(r"{base}\InprocServer32"),
                Some("ThreadingModel"),
                "Apartment".into(),
            ));
        }
        for ext in HANDLER_EXTENSIONS {
            plan.push(reg(
                &format!(
                    r"Software\Classes\SystemFileAssociations\{ext}\ShellEx\{SHELLEX_THUMBNAIL}"
                ),
                None,
                THUMBNAIL_CLSID.into(),
            ));
            plan.push(reg(
                &format!(
                    r"Software\Classes\SystemFileAssociations\{ext}\ShellEx\{SHELLEX_PREVIEW}"
                ),
                None,
                PREVIEW_CLSID.into(),
            ));
        }
        plan.push(reg(
            r"Software\Microsoft\Windows\CurrentVersion\PreviewHandlers",
            Some(PREVIEW_CLSID),
            "CrabbyFiles Preview Handler".into(),
        ));
    }
    plan
}

/// Top-level keys to delete when an option is turned off. Only
/// keys that are exclusively ours (or our verb override) appear.
pub fn windows_registry_removals(options_off: ShellOptions) -> Vec<String> {
    let mut keys = Vec::new();
    // Pre-rename (Unify Explorer) keys: always remove so upgrading
    // users don't keep stale context menus. Exclusively ours.
    for key in [
        r"Software\Classes\Directory\shell\UnifyExplorer",
        r"Software\Classes\Directory\Background\shell\UnifyExplorer",
        r"Software\Classes\Drive\shell\UnifyExplorer",
        r"Software\Classes\*\shell\UnifyExplorer",
        r"Software\Classes\UnifyExplorer.Folder",
        r"Software\UnifyExplorer\Capabilities",
    ] {
        keys.push(key.to_string());
    }
    if options_off.context_menus {
        for key in [
            r"Software\Classes\Directory\shell\CrabbyFiles",
            r"Software\Classes\Directory\Background\shell\CrabbyFiles",
            r"Software\Classes\Drive\shell\CrabbyFiles",
            r"Software\Classes\*\shell\CrabbyFiles",
        ] {
            keys.push(key.to_string());
        }
    }
    if options_off.default_file_manager {
        for key in [
            r"Software\Classes\CrabbyFiles.Folder",
            r"Software\CrabbyFiles\Capabilities",
            // The verb overrides: deleting the command key leaves
            // the parent shell\open key, which Windows treats as
            // "use the machine default" again.
            r"Software\Classes\Directory\shell\open\command",
            r"Software\Classes\Drive\shell\open\command",
        ] {
            keys.push(key.to_string());
        }
    }
    if options_off.thumbnail_preview_handlers {
        keys.push(format!(r"Software\Classes\CLSID\{THUMBNAIL_CLSID}"));
        keys.push(format!(r"Software\Classes\CLSID\{PREVIEW_CLSID}"));
        for ext in HANDLER_EXTENSIONS {
            keys.push(format!(
                r"Software\Classes\SystemFileAssociations\{ext}\ShellEx\{SHELLEX_THUMBNAIL}"
            ));
            keys.push(format!(
                r"Software\Classes\SystemFileAssociations\{ext}\ShellEx\{SHELLEX_PREVIEW}"
            ));
        }
    }
    keys
}

/// Known-folder identifiers (subset we use). GUIDs are the
/// documented `FOLDERID_*` values from the Windows SDK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownFolder {
    Profile,
    Desktop,
    Documents,
    Downloads,
    Pictures,
    Music,
    Videos,
    RecycleBin,
}

impl KnownFolder {
    /// (Data1, Data2, Data3, Data4) of the FOLDERID GUID.
    pub fn guid(self) -> (u32, u16, u16, [u8; 8]) {
        match self {
            // FOLDERID_Profile
            KnownFolder::Profile => (
                0x5E6C858F,
                0x0E22,
                0x4760,
                [0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73],
            ),
            // FOLDERID_Desktop
            KnownFolder::Desktop => (
                0xB4BFCC3A,
                0xDB2C,
                0x424C,
                [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41],
            ),
            // FOLDERID_Documents
            KnownFolder::Documents => (
                0xFDD39AD0,
                0x238F,
                0x46AF,
                [0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7],
            ),
            // FOLDERID_Downloads
            KnownFolder::Downloads => (
                0x374DE290,
                0x123F,
                0x4565,
                [0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B],
            ),
            // FOLDERID_Pictures
            KnownFolder::Pictures => (
                0x33E28130,
                0x4E1E,
                0x4676,
                [0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB],
            ),
            // FOLDERID_Music
            KnownFolder::Music => (
                0x4BD8D571,
                0x6D19,
                0x48D3,
                [0xBE, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0E, 0x43],
            ),
            // FOLDERID_Videos
            KnownFolder::Videos => (
                0x18989B1D,
                0x99B5,
                0x455B,
                [0x84, 0x1C, 0xAB, 0x7C, 0x74, 0xE4, 0xDD, 0xFC],
            ),
            // FOLDERID_RecycleBinFolder
            KnownFolder::RecycleBin => (
                0xB7534046,
                0x3ECB,
                0x4C18,
                [0xBE, 0x4E, 0x64, 0xCD, 0x4C, 0xB7, 0xD6, 0xAC],
            ),
        }
    }
}

/// Resolve a known folder. Windows: `SHGetKnownFolderPath`
/// (honors folder redirection / OneDrive). Elsewhere: `None`.
pub fn known_folder(folder: KnownFolder) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        windows_known_folder(folder)
    }
    #[cfg(target_os = "macos")]
    {
        // NSSearchPathDirectory constants.
        match folder {
            KnownFolder::Profile => super::macos::home_directory(),
            KnownFolder::Desktop => super::macos::search_path_directory(12),
            KnownFolder::Documents => super::macos::search_path_directory(9),
            KnownFolder::Downloads => super::macos::search_path_directory(15),
            KnownFolder::Pictures => super::macos::search_path_directory(19),
            KnownFolder::Music => super::macos::search_path_directory(18),
            KnownFolder::Videos => super::macos::search_path_directory(17), // Movies
            KnownFolder::RecycleBin => super::macos::search_path_directory(102), // Trash
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = folder;
        None
    }
}

#[cfg(target_os = "macos")]
fn macos_status() -> ShellStatus {
    ShellStatus {
        detail: "Finder integration (default handler, Services menu) is not                  implemented yet; Trash, known folders and opening files                  use native macOS APIs."
            .into(),
        ..ShellStatus::default()
    }
}

/// Move paths to the Recycle Bin (Windows `SHFileOperationW`
/// with `FOF_ALLOWUNDO`). On other platforms this returns
/// `Unsupported` — Linux trash goes through the freedesktop
/// trash implementation in `crabby-core`.
pub fn recycle_paths(paths: &[PathBuf]) -> io::Result<()> {
    if paths.len() > MAX_RECYCLE_PATHS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many paths to recycle at once",
        ));
    }
    for path in paths {
        // Never recycle a filesystem root or an empty path, no
        // matter what the caller selected.
        if path.as_os_str().is_empty() || path.parent().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to recycle a root or empty path",
            ));
        }
    }
    #[cfg(windows)]
    {
        windows_recycle(paths)
    }
    #[cfg(target_os = "macos")]
    {
        super::macos::trash_paths(paths)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = paths;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Recycle Bin is Windows/macOS-only",
        ))
    }
}

/// (total bytes, item count) in the Recycle Bin, Windows only.
pub fn recycle_bin_info() -> Option<(i64, i64)> {
    #[cfg(windows)]
    {
        windows_recycle_info()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Empty the Recycle Bin without confirmation UI, Windows only.
pub fn empty_recycle_bin() -> io::Result<()> {
    #[cfg(windows)]
    {
        windows_empty_recycle()
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Recycle Bin is Windows-only",
        ))
    }
}

// ---- Windows FFI ------------------------------------------------------------

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
mod win {
    pub const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    pub const KEY_SET_VALUE: u32 = 0x0002;
    pub const KEY_QUERY_VALUE: u32 = 0x0001;
    pub const REG_SZ: u32 = 1;
    pub const ERROR_SUCCESS: i32 = 0;

    #[link(name = "advapi32")]
    extern "system" {
        pub fn RegCreateKeyExW(
            hkey: isize,
            sub_key: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            security: *mut u8,
            result: *mut isize,
            disposition: *mut u32,
        ) -> i32;
        pub fn RegSetValueExW(
            hkey: isize,
            name: *const u16,
            reserved: u32,
            ty: u32,
            data: *const u8,
            size: u32,
        ) -> i32;
        pub fn RegGetValueW(
            hkey: isize,
            sub_key: *const u16,
            value: *const u16,
            flags: u32,
            ty: *mut u32,
            data: *mut u8,
            size: *mut u32,
        ) -> i32;
        pub fn RegDeleteTreeW(hkey: isize, sub_key: *const u16) -> i32;
        pub fn RegDeleteValueW(hkey: isize, name: *const u16) -> i32;
        pub fn RegCloseKey(hkey: isize) -> i32;
    }
}

#[cfg(windows)]
pub(crate) fn reg_write(value: &RegValue) -> io::Result<()> {
    let key = wide(&value.key);
    let mut handle: isize = 0;
    let rc = unsafe {
        win::RegCreateKeyExW(
            win::HKEY_CURRENT_USER,
            key.as_ptr(),
            0,
            std::ptr::null(),
            0,
            win::KEY_SET_VALUE,
            std::ptr::null_mut(),
            &mut handle,
            std::ptr::null_mut(),
        )
    };
    if rc != win::ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc));
    }
    let name = value.name.as_deref().map(wide);
    let data = wide(&value.value);
    let rc = unsafe {
        win::RegSetValueExW(
            handle,
            name.as_ref()
                .map(|n| n.as_ptr())
                .unwrap_or(std::ptr::null()),
            0,
            win::REG_SZ,
            data.as_ptr() as *const u8,
            (data.len() * 2) as u32,
        )
    };
    unsafe { win::RegCloseKey(handle) };
    if rc != win::ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc));
    }
    Ok(())
}

#[cfg(windows)]
fn reg_read(key: &str, name: Option<&str>) -> Option<String> {
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    let key = wide(key);
    let name = name.map(wide);
    let mut size: u32 = 0;
    let rc = unsafe {
        win::RegGetValueW(
            win::HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ref()
                .map(|n| n.as_ptr())
                .unwrap_or(std::ptr::null()),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc != win::ERROR_SUCCESS || size == 0 {
        return None;
    }
    if size > 1024 * 1024 {
        return None; // registry values we read are short paths
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    let rc = unsafe {
        win::RegGetValueW(
            win::HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ref()
                .map(|n| n.as_ptr())
                .unwrap_or(std::ptr::null()),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
    if rc != win::ERROR_SUCCESS {
        return None;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    Some(String::from_utf16_lossy(&buf))
}

#[cfg(windows)]
pub(crate) fn reg_delete_tree(key: &str) {
    let key = wide(key);
    unsafe { win::RegDeleteTreeW(win::HKEY_CURRENT_USER, key.as_ptr()) };
}

#[cfg(windows)]
pub(crate) fn reg_delete_value(key: &str, name: &str) {
    // Open the key, delete one value (for RegisteredApplications /
    // OpenWithProgids / PreviewHandlers entries we added).
    let key_w = wide(key);
    let mut handle: isize = 0;
    let rc = unsafe {
        win::RegCreateKeyExW(
            win::HKEY_CURRENT_USER,
            key_w.as_ptr(),
            0,
            std::ptr::null(),
            0,
            win::KEY_SET_VALUE | win::KEY_QUERY_VALUE,
            std::ptr::null_mut(),
            &mut handle,
            std::ptr::null_mut(),
        )
    };
    if rc == win::ERROR_SUCCESS {
        let name_w = wide(name);
        unsafe {
            win::RegDeleteValueW(handle, name_w.as_ptr());
            win::RegCloseKey(handle);
        }
    }
}

#[cfg(windows)]
fn windows_apply(exe: &Path, options: ShellOptions) -> io::Result<ShellStatus> {
    for value in windows_registry_plan(exe, options) {
        reg_write(&value)?;
    }
    let off = ShellOptions {
        default_file_manager: !options.default_file_manager,
        context_menus: !options.context_menus,
        thumbnail_preview_handlers: !options.thumbnail_preview_handlers,
    };
    for key in windows_registry_removals(off) {
        reg_delete_tree(&key);
    }
    if off.default_file_manager {
        reg_delete_value(r"Software\RegisteredApplications", "CrabbyFiles");
        reg_delete_value(r"Software\RegisteredApplications", "Unify Explorer");
        reg_delete_value(
            r"Software\Classes\Directory\OpenWithProgids",
            "UnifyExplorer.Folder",
        );
        reg_delete_value(
            r"Software\Classes\Directory\OpenWithProgids",
            "CrabbyFiles.Folder",
        );
    }
    if off.thumbnail_preview_handlers {
        reg_delete_value(
            r"Software\Microsoft\Windows\CurrentVersion\PreviewHandlers",
            PREVIEW_CLSID,
        );
    }
    // Tell Explorer associations changed (SHCNE_ASSOCCHANGED).
    unsafe {
        #[link(name = "shell32")]
        extern "system" {
            fn SHChangeNotify(event: i32, flags: u32, item1: *const u8, item2: *const u8);
        }
        SHChangeNotify(0x0800_0000, 0x0000, std::ptr::null(), std::ptr::null());
    }
    Ok(windows_status(exe))
}

#[cfg(windows)]
fn windows_status(exe: &Path) -> ShellStatus {
    let exe_name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let points_at_us = |key: &str| {
        reg_read(key, None)
            .map(|v| v.to_lowercase().contains(&exe_name))
            .unwrap_or(false)
    };
    let context = points_at_us(r"Software\Classes\Directory\shell\CrabbyFiles\command");
    let default = points_at_us(r"Software\Classes\Directory\shell\open\command");
    let handlers = reg_read(
        &format!(r"Software\Classes\CLSID\{THUMBNAIL_CLSID}\InprocServer32"),
        None,
    )
    .is_some();
    let dll_present = shell_dll_present_beside(exe);
    ShellStatus {
        default_file_manager: default,
        context_menus: context,
        thumbnail_preview_handlers: handlers,
        detail: if handlers && !dll_present {
            "Handlers registered, but crabby_shell.dll is missing \
             beside the exe, so Explorer ignores them. Reinstall \
             or restore the DLL next to crabbyfiles.exe."
                .into()
        } else {
            "Per-user registry only (HKCU); turning these off \
             restores Windows Explorer exactly."
                .into()
        },
    }
}

#[cfg(windows)]
fn windows_open_path(path: &Path) -> io::Result<()> {
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            operation: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }
    let op = wide("open");
    let file = wide(&path.display().to_string());
    let rc = unsafe {
        ShellExecuteW(
            0,
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    // Values > 32 mean success.
    if rc > 32 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc as i32))
    }
}

#[cfg(windows)]
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(windows)]
fn windows_known_folder(folder: KnownFolder) -> Option<PathBuf> {
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            id: *const Guid,
            flags: u32,
            token: isize,
            path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(ptr: *mut u8);
    }
    let (d1, d2, d3, d4) = folder.guid();
    let guid = Guid {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    };
    let mut out: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&guid, 0, 0, &mut out) };
    if hr != 0 || out.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 32768 && unsafe { *out.add(len) } != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
    unsafe { CoTaskMemFree(out as *mut u8) };
    Some(PathBuf::from(text))
}

#[cfg(windows)]
#[repr(C)]
struct ShFileOpStructW {
    hwnd: isize,
    func: u32,
    from: *const u16,
    to: *const u16,
    flags: u16,
    any_aborted: i32,
    name_mappings: *mut u8,
    progress_title: *const u16,
}

#[cfg(windows)]
fn windows_recycle(paths: &[PathBuf]) -> io::Result<()> {
    #[link(name = "shell32")]
    extern "system" {
        fn SHFileOperationW(op: *mut ShFileOpStructW) -> i32;
    }
    if paths.is_empty() {
        return Ok(());
    }
    // Double-null-terminated list of absolute paths.
    let mut list: Vec<u16> = Vec::new();
    for path in paths {
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        // canonicalize adds the \\?\ prefix; SHFileOperation wants
        // a plain Win32 path.
        let text = abs.display().to_string();
        let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
        list.extend(text.encode_utf16());
        list.push(0);
    }
    list.push(0);
    const FO_DELETE: u32 = 0x0003;
    const FOF_SILENT: u16 = 0x0004;
    const FOF_NOCONFIRMATION: u16 = 0x0010;
    const FOF_ALLOWUNDO: u16 = 0x0040;
    const FOF_NOERRORUI: u16 = 0x0400;
    let mut op = ShFileOpStructW {
        hwnd: 0,
        func: FO_DELETE,
        from: list.as_ptr(),
        to: std::ptr::null(),
        flags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT,
        any_aborted: 0,
        name_mappings: std::ptr::null_mut(),
        progress_title: std::ptr::null(),
    };
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc == 0 && op.any_aborted == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "SHFileOperationW failed (code {rc}, aborted {})",
            op.any_aborted
        )))
    }
}

#[cfg(windows)]
fn windows_recycle_info() -> Option<(i64, i64)> {
    #[repr(C)]
    struct ShQueryRbInfo {
        cb_size: u32,
        size: i64,
        num_items: i64,
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHQueryRecycleBinW(root: *const u16, info: *mut ShQueryRbInfo) -> i32;
    }
    let mut info = ShQueryRbInfo {
        cb_size: std::mem::size_of::<ShQueryRbInfo>() as u32,
        size: 0,
        num_items: 0,
    };
    let hr = unsafe { SHQueryRecycleBinW(std::ptr::null(), &mut info) };
    (hr == 0).then_some((info.size, info.num_items))
}

#[cfg(windows)]
fn windows_empty_recycle() -> io::Result<()> {
    #[link(name = "shell32")]
    extern "system" {
        fn SHEmptyRecycleBinW(hwnd: isize, root: *const u16, flags: u32) -> i32;
    }
    // SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
    let hr = unsafe { SHEmptyRecycleBinW(0, std::ptr::null(), 0x1 | 0x2 | 0x4) };
    if hr == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(hr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-shell-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn desktop_exec_quoting() {
        assert_eq!(
            desktop_exec_arg("/usr/bin/crabbyfiles"),
            "/usr/bin/crabbyfiles"
        );
        assert_eq!(
            desktop_exec_arg("/home/a b/crabbyfiles"),
            "\"/home/a b/crabbyfiles\""
        );
        assert_eq!(desktop_exec_arg("/tmp/100%/x"), "\"/tmp/100%%/x\"");
        assert_eq!(desktop_exec_arg("/tmp/a\"b"), "\"/tmp/a\\\"b\"");
    }

    #[test]
    fn mimeapps_edit_preserves_other_entries() {
        let original = "[Added Associations]\ntext/plain=gedit.desktop;\n\n\
                        [Default Applications]\ntext/html=firefox.desktop\n\
                        inode/directory=org.gnome.Nautilus.desktop\n";
        let set = mimeapps_set_default(original, "inode/directory", Some(DESKTOP_ID), None);
        assert_eq!(
            mimeapps_default(&set, "inode/directory").as_deref(),
            Some(DESKTOP_ID)
        );
        assert_eq!(
            mimeapps_default(&set, "text/html").as_deref(),
            Some("firefox.desktop")
        );
        assert!(set.contains("text/plain=gedit.desktop;"));
        // Removing ours leaves the rest.
        let removed = mimeapps_set_default(&set, "inode/directory", None, Some(DESKTOP_ID));
        assert_eq!(mimeapps_default(&removed, "inode/directory"), None);
        assert_eq!(
            mimeapps_default(&removed, "text/html").as_deref(),
            Some("firefox.desktop")
        );
        // Removing when someone else is default is a no-op.
        let kept = mimeapps_set_default(original, "inode/directory", None, Some(DESKTOP_ID));
        assert_eq!(
            mimeapps_default(&kept, "inode/directory").as_deref(),
            Some("org.gnome.Nautilus.desktop")
        );
        // Empty file gains a section.
        let fresh = mimeapps_set_default("", "inode/directory", Some(DESKTOP_ID), None);
        assert!(fresh.contains("[Default Applications]"));
        assert_eq!(
            mimeapps_default(&fresh, "inode/directory").as_deref(),
            Some(DESKTOP_ID)
        );
    }

    #[test]
    fn linux_register_and_unregister_round_trip() {
        let home = temp_home("roundtrip");
        let dirs = LinuxDirs::from_home(&home);
        let exe = PathBuf::from("/opt/crabbyfiles/crabbyfiles");
        // Pre-existing user mimeapps with another default + extras.
        std::fs::create_dir_all(&dirs.config_home).unwrap();
        std::fs::write(
            dirs.mimeapps(),
            "[Default Applications]\ntext/html=firefox.desktop\n",
        )
        .unwrap();

        let on = ShellOptions {
            default_file_manager: true,
            context_menus: true,
            thumbnail_preview_handlers: false,
        };
        let status = linux_apply(&dirs, &exe, on).unwrap();
        assert!(status.default_file_manager && status.context_menus);
        let desktop = std::fs::read_to_string(dirs.desktop_file()).unwrap();
        assert!(desktop.contains("MimeType=inode/directory"));
        assert!(desktop.contains("Exec=/opt/crabbyfiles/crabbyfiles %F"));
        assert!(desktop.contains("[Desktop Action new-window]"));
        assert!(dirs.nautilus_script().is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dirs.nautilus_script())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111, "nautilus script must be executable");
        }
        assert!(std::fs::read_to_string(dirs.dolphin_menu())
            .unwrap()
            .contains("KonqPopupMenu/Plugin"));
        assert!(std::fs::read_to_string(dirs.nemo_action())
            .unwrap()
            .contains("[Nemo Action]"));
        assert_eq!(linux_status(&dirs), status);

        let off = linux_apply(&dirs, &exe, ShellOptions::default()).unwrap();
        assert!(!off.default_file_manager && !off.context_menus);
        assert!(!dirs.desktop_file().exists());
        assert!(!dirs.nautilus_script().exists());
        // The user's other mimeapps entries survive.
        let mimeapps = std::fs::read_to_string(dirs.mimeapps()).unwrap();
        assert_eq!(
            mimeapps_default(&mimeapps, "text/html").as_deref(),
            Some("firefox.desktop")
        );
        assert_eq!(mimeapps_default(&mimeapps, "inode/directory"), None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn linux_unregister_never_deletes_foreign_files() {
        let home = temp_home("foreign");
        let dirs = LinuxDirs::from_home(&home);
        std::fs::create_dir_all(dirs.applications()).unwrap();
        std::fs::write(dirs.desktop_file(), "[Desktop Entry]\nName=Handmade\n").unwrap();
        linux_apply(&dirs, Path::new("/x/crabbyfiles"), ShellOptions::default()).unwrap();
        assert!(
            dirs.desktop_file().is_file(),
            "handmade desktop file must survive"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn linux_apply_never_truncates_oversize_mimeapps() {
        let home = temp_home("oversize-mimeapps");
        let dirs = LinuxDirs::from_home(&home);
        std::fs::create_dir_all(&dirs.config_home).unwrap();
        let big = format!(
            "[Default Applications]\ntext/html=firefox.desktop\n# {}\n",
            "x".repeat(MAX_SHELL_FILE_BYTES as usize)
        );
        std::fs::write(dirs.mimeapps(), &big).unwrap();
        let on = ShellOptions {
            default_file_manager: true,
            context_menus: false,
            thumbnail_preview_handlers: false,
        };
        linux_apply(&dirs, Path::new("/x/crabbyfiles"), on).unwrap();
        assert_eq!(std::fs::read_to_string(dirs.mimeapps()).unwrap(), big);
        linux_apply(&dirs, Path::new("/x/crabbyfiles"), ShellOptions::default()).unwrap();
        assert_eq!(std::fs::read_to_string(dirs.mimeapps()).unwrap(), big);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn windows_plan_covers_menus_default_and_handlers() {
        let exe = Path::new(r"C:\Program Files\CrabbyFiles\crabbyfiles.exe");
        let all = ShellOptions {
            default_file_manager: true,
            context_menus: true,
            thumbnail_preview_handlers: true,
        };
        let plan = windows_registry_plan(exe, all);
        let find = |key: &str| plan.iter().find(|v| v.key == key).map(|v| v.value.as_str());
        assert_eq!(
            find(r"Software\Classes\Directory\shell\CrabbyFiles\command"),
            Some(r#""C:\Program Files\CrabbyFiles\crabbyfiles.exe" "%1""#)
        );
        assert_eq!(
            find(r"Software\Classes\Directory\Background\shell\CrabbyFiles\command"),
            Some(r#""C:\Program Files\CrabbyFiles\crabbyfiles.exe" "%V""#)
        );
        assert_eq!(
            find(r"Software\Classes\*\shell\CrabbyFiles\command"),
            Some(r#""C:\Program Files\CrabbyFiles\crabbyfiles.exe" --select "%1""#)
        );
        assert!(find(r"Software\Classes\Directory\shell\open\command").is_some());
        assert!(find(r"Software\Classes\CrabbyFiles.Folder\shell\open\command").is_some());
        assert_eq!(
            find(&format!(
                r"Software\Classes\CLSID\{THUMBNAIL_CLSID}\InprocServer32"
            )),
            Some(r"C:\Program Files\CrabbyFiles\crabby_shell.dll")
        );
        assert_eq!(
            find(&format!(
                r"Software\Classes\SystemFileAssociations\.png\ShellEx\{SHELLEX_PREVIEW}"
            )),
            Some(PREVIEW_CLSID)
        );
        assert_eq!(
            find(&format!(
                r"Software\Classes\SystemFileAssociations\.pdf\ShellEx\{SHELLEX_PREVIEW}"
            )),
            Some(PREVIEW_CLSID)
        );
        // Everything is per-user: no key escapes HKCU-relative space.
        assert!(plan.iter().all(|v| v.key.starts_with("Software\\")));
        // Off means empty plan; removals cover what the plan wrote.
        assert!(windows_registry_plan(exe, ShellOptions::default()).is_empty());
        let removals = windows_registry_removals(all);
        assert!(removals
            .iter()
            .any(|k| k.ends_with(r"Directory\shell\CrabbyFiles")));
        assert!(removals.iter().any(|k| k.contains(THUMBNAIL_CLSID)));
    }

    #[test]
    fn known_folder_guids_are_distinct() {
        let folders = [
            KnownFolder::Profile,
            KnownFolder::Desktop,
            KnownFolder::Documents,
            KnownFolder::Downloads,
            KnownFolder::Pictures,
            KnownFolder::Music,
            KnownFolder::Videos,
            KnownFolder::RecycleBin,
        ];
        let mut seen = std::collections::HashSet::new();
        for folder in folders {
            assert!(
                seen.insert(folder.guid().0),
                "duplicate FOLDERID {folder:?}"
            );
        }
        // FOLDERID_Downloads is a well-known constant.
        assert_eq!(KnownFolder::Downloads.guid().0, 0x374DE290);
    }

    #[test]
    fn url_validation_hostile() {
        for ok in [
            "https://example.com/path?q=1",
            "HTTP://EXAMPLE.COM",
            "https://[::1]:8443/x",
            "http://localhost:3000",
        ] {
            assert!(validate_http_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://",
            "https:///path",
            "https://user:pass@example.com/",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://exa mple.com/",
            "https://example.com\\@evil.example/",
            "https://example.com/\nSet-Cookie: x",
            "",
        ] {
            assert!(validate_http_url(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn desktop_and_nemo_injection_neutralized() {
        let arg = desktop_exec_arg("/tmp/evil\nExec=rm -rf ~");
        assert!(!arg.contains('\n'));
        let action = nemo_action(Path::new("/tmp/$(touch pwned)`id`"));
        assert!(action.contains("\\$") && action.contains("\\`"));
        assert_eq!(
            mimeapps_set_default(
                "",
                "inode/directory\n[Default Applications]\nx=y",
                Some("a.desktop"),
                None
            ),
            ""
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_file_refuses_symlink_and_is_atomic() {
        let dir = std::env::temp_dir().join(format!("crabby-shell-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "original").unwrap();
        let link = dir.join("crabbyfiles.desktop");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(write_file(&link, "generated", false).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original");
        // Normal write + overwrite works, no temp left behind.
        let target = dir.join("real.desktop");
        write_file(&target, "one", true).unwrap();
        write_file(&target, "two", false).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "two");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("crabby-tmp"))
            .collect();
        assert!(leftovers.is_empty());
        assert!(recycle_paths(&[PathBuf::from("/")]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof104_tests {
    use super::*;
    #[test]
    fn proof104_url_and_mimeapps_format_spoof_refused() {
        // 034F/tag/bidi chars are not whitespace/control, so they
        // rode into the opened URL host/path and into mimeapps
        // tokens written verbatim (handler impersonation).
        for url in [
            "https://exam\u{034f}ple.com/",
            "https://example.com/\u{e0041}",
            "https://\u{202e}example.com/",
        ] {
            assert!(validate_http_url(url).is_err(), "{url:?} must be refused");
        }
        assert!(validate_http_url("https://example.com/path").is_ok());
        let content = "[Default Applications]\n";
        assert_eq!(
            mimeapps_set_default(
                content,
                "inode/directory",
                Some("evil\u{034f}.desktop"),
                None
            ),
            content
        );
        assert_eq!(
            mimeapps_set_default(content, "inode/\u{034f}directory", Some("a.desktop"), None),
            content
        );
    }
    #[test]
    fn proof104_exe_format_chars_neutralized() {
        // Invisible format chars in the exe path passed raw into
        // Exec=/registry command strings (only controls replaced).
        for exe in ["/tmp/crab\u{034f}by", "/tmp/crabby\u{e0041}"] {
            assert!(!desktop_exec_arg(exe).contains('\u{034f}'));
            assert!(!desktop_exec_arg(exe).contains('\u{e0041}'));
            assert!(!nemo_action(Path::new(exe)).contains('\u{034f}'));
            assert!(!nemo_action(Path::new(exe)).contains('\u{e0041}'));
            let plan = windows_registry_plan(
                Path::new(exe),
                ShellOptions {
                    default_file_manager: true,
                    context_menus: true,
                    thumbnail_preview_handlers: true,
                },
            );
            assert!(
                plan.iter()
                    .all(|v| !v.value.contains('\u{034f}') && !v.value.contains('\u{e0041}')),
                "registry plan must not carry format chars raw"
            );
        }
    }
}

#[cfg(test)]
mod proof149_tests {
    use super::*;
    #[test]
    fn proof149_mimeapps_default_exact_and_unambiguous() {
        // Pins: canonical section/key/value, first list entry,
        // trailing separator.
        assert_eq!(
            mimeapps_default(
                "[Default Applications]\ninode/directory=a.desktop;b.desktop;\n",
                "inode/directory"
            )
            .as_deref(),
            Some("a.desktop")
        );
        // Padded/NBSP spellings are not repaired into the
        // section/key/handler identity; an empty first entry is
        // an explicit no-default, not a promotion of the second;
        // duplicate section/key is ambiguous, not first-wins;
        // format-spoofed handler ids are refused.
        for content in [
            " [Default Applications]\ninode/directory=a.desktop\n",
            "[Default Applications] \ninode/directory=a.desktop\n",
            "\u{a0}[Default Applications]\ninode/directory=a.desktop\n",
            "[Default Applications]\n inode/directory=a.desktop\n",
            "[Default Applications]\ninode/directory =a.desktop\n",
            "[Default Applications]\ninode/directory= a.desktop\n",
            "[Default Applications]\ninode/directory=a.desktop \n",
            "[Default Applications]\ninode/directory=;b.desktop\n",
            "[Default Applications]\ninode/directory=\n",
            "[Default Applications]\ninode/directory=a\u{034f}.desktop\n",
            "[Default Applications]\ninode/directory=a.desktop\ninode/directory=b.desktop\n",
            "[Default Applications]\ninode/directory=a.desktop\n[Default Applications]\ninode/directory=b.desktop\n",
            "[Default Applications]\r\ninode/directory=a.desktop\r\n",
        ] {
            assert_eq!(
                mimeapps_default(content, "inode/directory"),
                None,
                "{content:?} must mint no default"
            );
        }
        // Writer tokens with whitespace anywhere would write a
        // padded identity the exact reader then refuses.
        let content = "[Default Applications]\n";
        for (mime, id) in [
            ("inode/directory", "a b.desktop"),
            ("inode/directory", " a.desktop"),
            ("inode /directory", "a.desktop"),
            ("inode/directory", "a\u{a0}.desktop"),
        ] {
            assert_eq!(mimeapps_set_default(content, mime, Some(id), None), content);
        }
    }
}

#[cfg(test)]
mod proof165_tests {
    use super::*;
    #[test]
    fn proof165_url_host_and_port_spoofs_refused() {
        for ok in [
            "https://example.com/",
            "https://example.com.:8443/",
            "https://127.0.0.1/",
            "https://[::1]/",
        ] {
            assert!(validate_http_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://example.com:+443/",
            "https://example.com:0443/",
            "https://%65xample.com/",
            "https://exa_mple.com/",
            "https://.example.com/",
            "https://example..com/",
            "https://-example.com/",
            "https://example-.com/",
            "https://127.1/",
            "https://0x7f.1/",
            "https://[not-an-ip]/",
            "https://[::1%25eth0]/",
            "https://a:b:443/",
        ] {
            assert!(validate_http_url(bad).is_err(), "{bad}");
        }
    }
}
