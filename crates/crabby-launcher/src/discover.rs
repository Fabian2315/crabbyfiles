//! Discovery of installed apps outside the Crabby suite:
//!
//! - Linux: freedesktop `.desktop` files in the XDG application
//!   directories (real filesystem scan, parsed honestly).
//! - Windows: Start Menu folders. `.url` files and exported
//!   shortcut fixtures are parsed for their target, and binary
//!   `.lnk` files are parsed with the pure-Rust Shell Link
//!   parser in [`crate::lnk`]. A parsed `.lnk` shows its real
//!   target (and working directory / icon location); it is
//!   launchable only when the shell-free spawner can run that
//!   target directly — documents, batch files, network targets,
//!   elevation requests and the like stay honestly
//!   non-launchable with the reason in the entry note, as do
//!   malformed `.lnk` files, which are listed by name only.
//!
//! Parsers are pure functions over text/bytes so fixtures can
//! pin the behavior in tests on any platform.

use std::path::{Path, PathBuf};

use crate::lnk::{parse_lnk, MAX_LNK_BYTES};
use crate::registry::{slugify, AppEntry, AppSource, Category, IconGlyph};

/// Split a freedesktop `Exec=` value into argv: quote handling,
/// backslash escapes inside quotes, and field-code removal
/// (`%f %F %u %U %i %c %k %v %m` dropped, `%%` is a literal `%`).
/// The result is an argv vector; it is never handed to a shell.
pub fn exec_argv(exec: &str) -> Vec<String> {
    exec_argv_checked(exec).unwrap_or_default()
}

/// [`exec_argv`] that reports malformed input (an unbalanced
/// quote) instead of guessing an argv.
fn exec_argv_checked(exec: &str) -> Option<Vec<String>> {
    let mut argv = Vec::new();
    let mut cur = String::new();
    let mut chars = exec.chars().peekable();
    let mut quoted = false;
    let mut has_token = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                has_token = true;
            }
            '\\' if quoted => {
                if let Some(n) = chars.next() {
                    // Inside quotes, \" \` \$ \\ are escapes; other
                    // backslashes stay literal per the spec.
                    if matches!(n, '"' | '`' | '$' | '\\') {
                        cur.push(n);
                    } else {
                        cur.push('\\');
                        cur.push(n);
                    }
                    has_token = true;
                }
            }
            '%' if !quoted => match chars.next() {
                Some('%') => {
                    cur.push('%');
                    has_token = true;
                }
                // Known field codes are dropped. A token that was
                // only a field code disappears entirely.
                Some(f)
                    if matches!(
                        f,
                        'f' | 'F' | 'u' | 'U' | 'i' | 'c' | 'k' | 'v' | 'm' | 'd' | 'D' | 'n' | 'N'
                    ) => {}
                // Unknown %-sequence or a trailing % is data,
                // not silently eaten.
                Some(other) => {
                    cur.push('%');
                    cur.push(other);
                    has_token = true;
                }
                None => {
                    cur.push('%');
                    has_token = true;
                }
            },
            c if c.is_whitespace() && !quoted => {
                if has_token || !cur.is_empty() {
                    argv.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if quoted {
        return None;
    }
    if has_token || !cur.is_empty() {
        argv.push(cur);
    }
    // Empty quoted arguments are real arguments and stay.
    Some(argv)
}

/// True when a display string carries control or bidi-format
/// characters that can spoof what the tile/detail strip shows.
fn spoofy(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || crate::is_format_spoof(c))
}

/// Unicode whitespace (NBSP and friends) is not a separator
/// any of these grammars write; trim() repairing it would
/// split identity between parsers (proof170).
fn has_unicode_whitespace(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
}

/// `TryExec=` availability: an absolute/relative path must be
/// an existing file; a bare name must resolve on `PATH`. A
/// desktop file whose program is not installed is hidden, the
/// way real launchers treat it, instead of failing on click.
fn try_exec_available(try_exec: &str) -> bool {
    let is_exec_file = |p: &Path| -> bool {
        if !p.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(p)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            true
        }
    };
    if try_exec.contains('/') || try_exec.contains('\\') {
        return is_exec_file(Path::new(try_exec));
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| is_exec_file(&dir.join(try_exec)))
}

/// Exact semicolon list (`OnlyShowIn`/`NotShowIn`): empty or
/// `;` is the empty list; otherwise semicolon-terminated with
/// no empty/padded/duplicate tokens (proof170).
fn parse_desktop_list(v: &str) -> Option<Vec<String>> {
    if v.is_empty() || v == ";" {
        return Some(Vec::new());
    }
    let body = v.strip_suffix(';')?;
    let tokens: Vec<&str> = body.split(';').collect();
    if tokens
        .iter()
        .any(|t| t.is_empty() || t.chars().any(|c| c.is_whitespace() || c.is_control()))
        || tokens
            .iter()
            .enumerate()
            .any(|(i, t)| tokens[..i].contains(t))
    {
        return None;
    }
    Some(tokens.into_iter().map(str::to_string).collect())
}

/// Parse one `.desktop` file's `[Desktop Entry]` group into a
/// registry entry. `id_stem` is the file stem (desktop-file id).
/// Returns `None` for non-Application entries, `NoDisplay` /
/// `Hidden` entries, entries missing `Name` or `Exec`, a
/// `TryExec` program that is not installed, duplicate keys
/// (poison whole, proof170),
/// malformed booleans, and spoofed display names. An entry
/// whose argv the launch planner would refuse (shell payload,
/// relative program, URL) is listed with `launchable == false`
/// and the reason, never flagged ready. `Path=` becomes the
/// working directory.
pub fn parse_desktop_entry(text: &str, id_stem: &str) -> Option<AppEntry> {
    parse_desktop_entry_in(
        text,
        id_stem,
        std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref(),
    )
}

/// [`parse_desktop_entry`] with the current desktop named
/// explicitly (colon-separated `XDG_CURRENT_DESKTOP` value).
/// `OnlyShowIn`/`NotShowIn` are honoured only when the desktop
/// is known; unknown is not guessed either way.
fn parse_desktop_entry_in(
    text: &str,
    id_stem: &str,
    current_desktop: Option<&str>,
) -> Option<AppEntry> {
    if has_unicode_whitespace(text) {
        return None;
    }
    let mut in_entry = false;
    let (mut name, mut exec, mut icon, mut comment, mut cats, mut keywords) = (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    );
    let (mut typ, mut try_exec, mut path) = (String::new(), String::new(), String::new());
    let (mut nodisplay, mut hidden, mut terminal) = (false, false, false);
    // Presence matters for OnlyShowIn: a present-but-empty list
    // matches no desktop and must not degrade into unrestricted.
    let (mut only_show_in, mut not_show_in): (Option<Vec<String>>, Vec<String>) =
        (None, Vec::new());
    let mut seen: Vec<String> = Vec::new();
    let mut seen_entry_group = false;
    for raw in text.lines() {
        let line = raw.trim_matches([' ', '\t']);
        if line.starts_with('[') {
            if line.eq_ignore_ascii_case("[Desktop Entry]") && line != "[Desktop Entry]" {
                return None;
            }
            in_entry = line == "[Desktop Entry]";
            if in_entry {
                // A second [Desktop Entry] group must not merge
                // one identity's Name with another group's Exec.
                if seen_entry_group {
                    return None;
                }
                seen_entry_group = true;
            }
            continue;
        }
        if !in_entry || line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim_matches([' ', '\t']), v.trim_matches([' ', '\t']));
        // A format/control-bearing key is not an unknown key to
        // skip: another parser stripping the payload would see
        // a duplicate of a known key, so the file is ambiguous.
        if spoofy(k) {
            return None;
        }
        // Any duplicate key (localized included) or a
        // case-variant of a known key makes the file
        // ambiguous between parsers: poison whole (proof170),
        // never first-wins.
        if seen.iter().any(|s| s == k) {
            return None;
        }
        seen.push(k.to_string());
        // Localized keys (Name[de]=...) are ignored; the plain
        // key is the canonical name in this model.
        if k.contains('[') {
            continue;
        }
        const KNOWN: &[&str] = &[
            "Name",
            "Exec",
            "Icon",
            "Comment",
            "Categories",
            "Keywords",
            "Type",
            "NoDisplay",
            "Hidden",
            "Terminal",
            "TryExec",
            "Path",
            "OnlyShowIn",
            "NotShowIn",
        ];
        if !KNOWN.contains(&k) && KNOWN.iter().any(|known| known.eq_ignore_ascii_case(k)) {
            return None;
        }
        let parse_bool = |v: &str| -> Option<bool> {
            match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }
        };
        match k {
            "Name" => name = v.into(),
            "Exec" => exec = v.into(),
            "Icon" => icon = v.into(),
            "Comment" => comment = v.into(),
            "Categories" => cats = v.into(),
            "Keywords" => keywords = v.replace(';', " "),
            "Type" => typ = v.into(),
            "TryExec" => try_exec = v.into(),
            "Path" => path = v.into(),
            "NoDisplay" => nodisplay = parse_bool(v)?,
            "Hidden" => hidden = parse_bool(v)?,
            "Terminal" => terminal = parse_bool(v)?,
            "OnlyShowIn" => only_show_in = Some(parse_desktop_list(v)?),
            "NotShowIn" => not_show_in = parse_desktop_list(v)?,
            _ => {}
        }
    }
    if name.is_empty() || exec.is_empty() || nodisplay || hidden || spoofy(&name) {
        return None;
    }
    if only_show_in.as_ref().is_some_and(|l| l.is_empty()) {
        return None;
    }
    if let Some(desktop) = current_desktop.filter(|d| !d.is_empty()) {
        let current: Vec<&str> = desktop.split(':').collect();
        if only_show_in
            .as_ref()
            .is_some_and(|l| !l.iter().any(|d| current.contains(&d.as_str())))
            || not_show_in.iter().any(|d| current.contains(&d.as_str()))
        {
            return None;
        }
    }
    if !typ.is_empty() && typ != "Application" {
        return None;
    }
    if !try_exec.is_empty() && !try_exec_available(&try_exec) {
        return None;
    }
    let argv = exec_argv_checked(&exec)?;
    if argv.is_empty() || argv[0].is_empty() {
        return None;
    }
    let mut entry = AppEntry {
        id: format!("desktop:{}", slugify(id_stem)),
        name,
        description: if spoofy(&comment) {
            String::new()
        } else {
            comment
        },
        category: Category::from_desktop_categories(&cats),
        keywords: keywords.to_lowercase(),
        argv,
        working_dir: if path.is_empty() { None } else { Some(path) },
        icon: IconGlyph::Generic,
        icon_name: if spoofy(&icon) { String::new() } else { icon },
        source: AppSource::DesktopFile,
        terminal,
        launchable: true,
        note: if terminal {
            "Runs in a terminal.".into()
        } else {
            String::new()
        },
    };
    // Format/control payload in any argv element (not just the
    // program, which the planner checks) spoofs the displayed
    // command: listed, never launchable.
    if entry.argv.iter().any(|a| spoofy(a)) {
        entry.launchable = false;
        entry.note = "Its command contains control/format characters; not launchable here.".into();
    } else if let Err(reason) = crate::launch::plan_for(&entry, &[]) {
        entry.launchable = false;
        entry.note = reason;
    }
    Some(entry)
}

/// Largest discovery file (`.desktop` / `.url` / `.shortcut`)
/// read from disk. Real ones are a few kilobytes; anything
/// bigger is skipped, never read unboundedly.
pub const MAX_DISCOVER_BYTES: usize = 1024 * 1024;
/// Most entries one discovery scan returns.
pub const MAX_DISCOVERED_ENTRIES: usize = 4096;

/// Bounded, no-follow read of a regular file: symlinks, FIFOs
/// and oversize files are refused instead of followed, blocked
/// on, or read into memory without limit.
fn read_bounded_bytes(path: &Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > cap as u64 {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(cap as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > cap {
        return None;
    }
    Some(buf)
}

fn read_bounded_text(path: &Path) -> Option<String> {
    String::from_utf8(read_bounded_bytes(path, MAX_DISCOVER_BYTES)?).ok()
}

/// XDG application directories, most specific first. Relative
/// environment values are ignored (per the XDG spec they are
/// invalid), so discovery never scans the launcher's cwd.
pub fn desktop_app_dirs() -> Vec<PathBuf> {
    let absolute = |v: String| -> Option<PathBuf> {
        let p = PathBuf::from(v);
        p.is_absolute().then_some(p)
    };
    let mut dirs = Vec::new();
    let data_home = std::env::var("XDG_DATA_HOME")
        .ok()
        .and_then(absolute)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .and_then(absolute)
                .map(|h| h.join(".local/share"))
        });
    if let Some(home) = data_home {
        dirs.push(home.join("applications"));
    }
    let xdg = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    for d in xdg.split(':').filter(|s| !s.is_empty()) {
        if let Some(d) = absolute(d.to_string()) {
            dirs.push(d.join("applications"));
        }
    }
    dirs
}

/// Scan directories for `.desktop` files (one level; XDG also
/// allows subdirectories, which are scanned one level deep).
/// Earlier directories win on duplicate desktop-file ids, per
/// the freedesktop precedence rule. Symlinked files and
/// directories are not followed, reads are bounded, and the
/// result is capped.
pub fn discover_desktop_in_dirs(dirs: &[PathBuf]) -> Vec<AppEntry> {
    let mut out: Vec<AppEntry> = Vec::new();
    let scan = |dir: &Path, out: &mut Vec<AppEntry>| {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = rd.flatten().take(8192).map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if out.len() >= MAX_DISCOVERED_ENTRIES {
                return;
            }
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if !md.is_file() {
                continue;
            }
            let is_desktop = p
                .extension()
                .is_some_and(|x| x.to_string_lossy().eq_ignore_ascii_case("desktop"));
            if is_desktop {
                let stem = p
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if out
                    .iter()
                    .any(|a| a.id == format!("desktop:{}", slugify(&stem)))
                {
                    continue;
                }
                if let Some(text) = read_bounded_text(&p) {
                    if let Some(app) = parse_desktop_entry(&text, &stem) {
                        out.push(app);
                    }
                }
            }
        }
    };
    for dir in dirs {
        scan(dir, &mut out);
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut subs: Vec<PathBuf> = rd
                .flatten()
                .take(8192)
                .map(|e| e.path())
                .filter(|p| {
                    std::fs::symlink_metadata(p)
                        .map(|m| m.is_dir())
                        .unwrap_or(false)
                })
                .collect();
            subs.sort();
            for sub in subs {
                scan(&sub, &mut out);
            }
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/// Discover installed apps from the XDG application directories.
pub fn discover_desktop_apps() -> Vec<AppEntry> {
    discover_desktop_in_dirs(&desktop_app_dirs())
}

// ---------- Windows Start Menu model ----------

/// Per-user and all-users Start Menu program folders, from the
/// standard environment variables. Empty when neither is set
/// (for example on Linux), which the UI labels honestly.
/// Relative values are ignored.
pub fn start_menu_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for var in ["APPDATA", "ProgramData"] {
        if let Ok(base) = std::env::var(var) {
            let base = PathBuf::from(base);
            let usable = base.is_absolute() || {
                let t = base.to_string_lossy();
                let b = t.as_bytes();
                b.len() >= 3
                    && b[0].is_ascii_alphabetic()
                    && b[1] == b':'
                    && (b[2] == b'\\' || b[2] == b'/')
            };
            if usable {
                dirs.push(
                    base.join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs"),
                );
            }
        }
    }
    dirs
}

/// Parse a Windows Internet Shortcut (`.url`) file. The target
/// is a URL, launched through the registered handler by the OS;
/// here it is modelled as argv `["<url>"]` with a note, and the
/// launch plan refuses non-program targets (see `launch`).
pub fn parse_url_shortcut(text: &str, name: &str) -> Option<AppEntry> {
    // Any format/control spoof anywhere in the file refuses
    // whole: per-line trim() would silently strip trailing
    // separators and repair the target into a clean URL.
    if has_unicode_whitespace(text)
        || text.chars().any(|c| {
            crate::is_format_spoof(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        })
    {
        return None;
    }
    let mut url = String::new();
    let mut seen_url = false;
    let mut in_shortcut = false;
    let mut seen_shortcut = false;
    for line in text.lines() {
        // Exact lines (proof170): no padded section/key/value
        // repair, no case-folded section or key.
        if line != line.trim_matches([' ', '\t']) {
            return None;
        }
        if line.starts_with('[') {
            if line.eq_ignore_ascii_case("[InternetShortcut]") && line != "[InternetShortcut]" {
                return None;
            }
            in_shortcut = line == "[InternetShortcut]";
            if in_shortcut {
                // A second section must not resurrect/merge a
                // target the first section did not carry.
                if seen_shortcut {
                    return None;
                }
                seen_shortcut = true;
            }
            continue;
        }
        if !in_shortcut {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.eq_ignore_ascii_case("URL") {
                // Duplicate or case-variant URL key poisons
                // whole (proof170), never first-wins.
                if k != "URL" || seen_url || v != v.trim_matches([' ', '\t']) {
                    return None;
                }
                seen_url = true;
                if spoofy(v) {
                    return None;
                }
                url = v.into();
            }
        }
    }
    if url.is_empty()
        || name.is_empty()
        || name != name.trim_matches([' ', '\t'])
        || has_unicode_whitespace(name)
        || spoofy(name)
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
        || spoofy(&url)
    {
        return None;
    }
    Some(AppEntry {
        id: format!("startmenu:{}", slugify(name)),
        name: name.to_string(),
        description: url.clone(),
        category: Category::Internet,
        keywords: "web link url".into(),
        argv: vec![url],
        working_dir: None,
        icon: IconGlyph::Globe,
        icon_name: String::new(),
        source: AppSource::StartMenu,
        terminal: false,
        launchable: false,
        note: "Web shortcut: opens through the OS URL handler, not spawned directly.".into(),
    })
}

/// Reasons a Windows shortcut target cannot be spawned
/// directly by the shell-free launcher (empty = launchable).
/// Shared by the exported-fixture parser; the binary `.lnk`
/// path applies the same rules plus its flag checks.
fn windows_target_reasons(target: &str) -> Vec<String> {
    let mut reasons = Vec::new();
    if target.starts_with("\\\\") || target.starts_with("//") {
        reasons.push("its target is on a network share, which the launcher does not spawn".into());
    } else if target.contains("://") || (target.contains(':') && !is_windows_absolute(target)) {
        reasons.push("its target is a protocol/URL handled by the OS, not spawned directly".into());
    } else if !is_windows_absolute(target) {
        reasons.push("its target is a relative path and the shortcut location is unknown".into());
    } else {
        let base = target_basename(target);
        let ext = base
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext != "exe" && ext != "com" {
            reasons.push(format!(
                "its target ({base}) is not a directly spawnable program; the OS handler would open it"
            ));
        }
        if target.split(['\\', '/']).any(|c| c == "..") {
            reasons.push("its target path contains a parent-directory traversal".into());
        }
    }
    if target.contains('"')
        || target
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
    {
        reasons.push("its target path contains a quote or control/format character".into());
    }
    reasons
}

/// Parse an exported shortcut fixture: the plain-text form a
/// Start Menu export produces (`Name=`, `Target=`, `Arguments=`,
/// `Comment=`, `Folder=` lines). Kept alongside the binary
/// `.lnk` parser for exports that only carry the text form.
pub fn parse_shortcut_fixture(text: &str) -> Option<AppEntry> {
    let (mut name, mut target, mut args, mut comment, mut folder) = (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    );
    // Exact keys only (proof170): duplicates, aliases
    // (TargetPath/Args/Description), case variants and padded
    // lines/values poison whole, never first-wins or repair.
    if has_unicode_whitespace(text) {
        return None;
    }
    let mut seen: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if line != line.trim_matches([' ', '\t']) {
            return None;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if spoofy(k) || v != v.trim_matches([' ', '\t']) {
            return None;
        }
        const KNOWN: &[&str] = &["Name", "Target", "Arguments", "Comment", "Folder"];
        const ALIASES: &[&str] = &["TargetPath", "Args", "Description"];
        if ALIASES.iter().any(|a| a.eq_ignore_ascii_case(k))
            || (!KNOWN.contains(&k) && KNOWN.iter().any(|known| known.eq_ignore_ascii_case(k)))
        {
            return None;
        }
        if KNOWN.contains(&k) {
            if seen.contains(&k) {
                return None;
            }
            seen.push(k);
        }
        match k {
            "Name" => name = v.into(),
            "Target" => target = v.into(),
            "Arguments" => args = v.into(),
            "Comment" => comment = v.into(),
            "Folder" => folder = v.into(),
            _ => {}
        }
    }
    if name.is_empty() || target.is_empty() || spoofy(&name) {
        return None;
    }
    let (target, target_unresolved_env) = expand_env_vars(&target);
    let mut argv = vec![target.clone()];
    argv.extend(split_windows_args(&args));
    let mut entry = AppEntry {
        id: format!("startmenu:{}", slugify(&name)),
        name,
        description: if spoofy(&comment) {
            String::new()
        } else {
            comment
        },
        category: Category::from_label(&folder).unwrap_or(Category::Other),
        keywords: folder.to_lowercase(),
        argv,
        working_dir: None,
        icon: IconGlyph::Generic,
        icon_name: String::new(),
        source: AppSource::StartMenu,
        terminal: false,
        launchable: true,
        note: String::new(),
    };
    // Same honesty rule as a parsed .lnk: batch/document/
    // network/protocol/relative targets and shell payloads are
    // shown with the reason, never flagged launchable.
    let mut reasons = windows_target_reasons(&target);
    if spoofy(&args) || entry.argv.iter().skip(1).any(|a| spoofy(a)) {
        reasons.push("its arguments contain a control/format character".into());
    }
    if target_unresolved_env {
        reasons.push("its target contains an environment variable that is not set here".into());
    }
    if reasons.is_empty() {
        if let Err(reason) = crate::launch::plan_for(&entry, &[]) {
            reasons.push(reason);
        }
    }
    if !reasons.is_empty() {
        entry.launchable = false;
        entry.note = format!(
            "Shortcut target, not launchable here: {}.",
            reasons.join("; ")
        );
    }
    Some(entry)
}

/// Split a Windows argument string into argv, following the
/// `CommandLineToArgvW` rules the target program will apply:
/// double quotes group, and backslashes are literal except
/// before a quote (`2n` backslashes + quote = `n` backslashes
/// and a delimiter, `2n+1` = `n` backslashes and a literal
/// quote). Used for shortcut `Arguments=`. The result is argv
/// data only; it is never handed to a shell.
pub fn split_windows_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = args.chars().peekable();
    let mut quoted = false;
    let mut has = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut count = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    count += 1;
                }
                if chars.peek() == Some(&'"') {
                    chars.next();
                    for _ in 0..count / 2 {
                        cur.push('\\');
                    }
                    if count % 2 == 1 {
                        cur.push('"');
                    } else {
                        quoted = !quoted;
                    }
                } else {
                    for _ in 0..count {
                        cur.push('\\');
                    }
                }
                has = true;
            }
            '"' => {
                quoted = !quoted;
                has = true;
            }
            c if c.is_whitespace() && !quoted => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A `.lnk` seen on disk whose binary target could not be
/// parsed (malformed, truncated or over the size cap): listed
/// by name, honestly not launchable from here.
pub fn lnk_placeholder(name: &str, folder: &str) -> AppEntry {
    AppEntry {
        id: format!("startmenu:{}", slugify(name)),
        name: name.trim().to_string(),
        description: if folder.is_empty() {
            "Start Menu shortcut".into()
        } else {
            format!("Start Menu shortcut in {folder}")
        },
        category: Category::from_label(folder).unwrap_or(Category::Other),
        keywords: folder.to_lowercase(),
        argv: Vec::new(),
        working_dir: None,
        icon: IconGlyph::Generic,
        icon_name: String::new(),
        source: AppSource::StartMenu,
        terminal: false,
        launchable: false,
        note: "Shortcut target could not be parsed (malformed or unsupported .lnk); listed for discovery only."
            .into(),
    }
}

/// Expand `%VAR%` environment references in a shortcut path,
/// one pass, case-insensitively (Windows variable names are
/// case-insensitive). Returns the expanded string and whether
/// any reference could not be resolved; unresolved references
/// are left in place so the detail strip shows the real stored
/// target, and the caller marks the entry not launchable.
fn expand_env_vars(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let mut unresolved = false;
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return (out, unresolved);
        };
        let name = &after[..end];
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')' | '-' | ' '))
        {
            out.push('%');
            rest = after;
            continue;
        }
        let value = std::env::var(name).ok().or_else(|| {
            std::env::vars_os()
                .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name))
                .map(|(_, v)| v.to_string_lossy().into_owned())
        });
        match value {
            Some(v) if !v.is_empty() => out.push_str(&v),
            _ => {
                unresolved = true;
                out.push('%');
                out.push_str(name);
                out.push('%');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    (out, unresolved)
}

/// True for drive-letter (`C:\...`), UNC (`\\server\share`) and
/// rooted (`\...`, `/...`) Windows paths.
fn is_windows_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || s.starts_with("\\\\")
        || s.starts_with('\\')
        || s.starts_with('/')
}

/// Resolve a stored relative target against the folder holding
/// the `.lnk`, lexically (`.` / `..` folded, no filesystem
/// access, symlinks not followed).
fn resolve_relative(lnk_dir: &Path, relative: &str) -> String {
    let base = lnk_dir.to_string_lossy();
    let sep = if base.contains('\\') { '\\' } else { '/' };
    let mut comps: Vec<String> = base
        .split(['\\', '/'])
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    // A drive letter or UNC server/share pair cannot be popped
    // past by `..`.
    let floor = if comps
        .first()
        .is_some_and(|c| c.len() == 2 && c.as_bytes()[0].is_ascii_alphabetic() && c.ends_with(':'))
    {
        1
    } else if base.starts_with("\\\\") {
        2.min(comps.len())
    } else {
        0
    };
    for comp in relative.split(['\\', '/']) {
        match comp {
            "" | "." => {}
            ".." => {
                if comps.len() > floor {
                    comps.pop();
                }
            }
            other => comps.push(other.to_string()),
        }
    }
    let joined = comps.join(&sep.to_string());
    if base.starts_with("\\\\") {
        format!("\\\\{joined}")
    } else if comps
        .first()
        .is_some_and(|c| c.len() == 2 && c.as_bytes()[0].is_ascii_alphabetic() && c.ends_with(':'))
    {
        // `C:` + components; the root separator matters.
        let (drive, rest) = joined.split_at(2.min(joined.len()));
        if rest.is_empty() {
            format!("{drive}{sep}")
        } else {
            format!("{drive}{sep}{}", rest.trim_start_matches(['\\', '/']))
        }
    } else if base.starts_with('/') || base.starts_with('\\') {
        format!("{sep}{joined}")
    } else {
        joined
    }
}

fn target_basename(target: &str) -> &str {
    target.rsplit(['\\', '/']).next().unwrap_or(target)
}

/// Parse a binary `.lnk` shortcut into a registry entry. `name`
/// is the file stem, `folder` the Start Menu subfolder hint and
/// `lnk_dir` the folder holding the `.lnk` (used to resolve a
/// stored relative path). Returns `None` when the bytes are not
/// a parseable Shell Link; discovery then lists a placeholder.
///
/// The entry always shows the parsed target in its argv/detail.
/// It is `launchable` only when the shell-free spawner can run
/// the target directly: a local `.exe`/`.com` program (after
/// environment expansion and relative resolution) with no
/// elevation request. Documents, folders, batch/installer
/// targets, network targets, protocol targets, advertised MSI
/// shortcuts and unresolved environment references are shown
/// honestly as not launchable here, with the reason in `note`.
pub fn parse_lnk_shortcut(
    bytes: &[u8],
    name: &str,
    folder: &str,
    lnk_dir: Option<&Path>,
) -> Option<AppEntry> {
    if name.trim().is_empty() || spoofy(name) {
        return None;
    }
    let lnk = parse_lnk(bytes)?;

    // Pick the target: LinkInfo first, stored relative path as
    // the fallback (resolved against the .lnk folder if known).
    let mut reasons: Vec<String> = Vec::new();
    let raw_target = if let Some(t) = &lnk.target {
        Some(t.clone())
    } else if let Some(rel) = &lnk.relative_path {
        if is_windows_absolute(rel) {
            Some(rel.clone())
        } else if let Some(dir) = lnk_dir {
            Some(resolve_relative(dir, rel))
        } else {
            reasons
                .push("its target is a relative path and the shortcut location is unknown".into());
            Some(rel.clone())
        }
    } else {
        reasons.push(
            "it has no local or relative target path (ID-list-only shortcuts are not resolved)"
                .into(),
        );
        None
    };

    let (target, target_unresolved_env) = match &raw_target {
        Some(t) => {
            let (expanded, unresolved) = expand_env_vars(t);
            (Some(expanded), unresolved)
        }
        None => (None, false),
    };
    let (working_dir, working_unresolved_env) = match &lnk.working_directory {
        Some(w) => {
            let (expanded, unresolved) = expand_env_vars(w);
            (Some(expanded), unresolved)
        }
        None => (None, false),
    };
    let icon_name = lnk
        .icon_location
        .as_deref()
        .map(|i| expand_env_vars(i).0)
        .unwrap_or_default();

    if let Some(t) = &target {
        if lnk.run_as_user {
            reasons
                .push("it asks to run elevated (RunAsUser), which the launcher does not do".into());
        }
        if lnk.has_darwin_id {
            reasons.push(
                "it is an advertised MSI shortcut whose real target is resolved by Windows Installer"
                    .into(),
            );
        }
        if lnk.target_is_network {
            reasons
                .push("its target is on a network share, which the launcher does not spawn".into());
        }
        if target_unresolved_env {
            reasons.push("its target contains an environment variable that is not set here".into());
        }
        if working_unresolved_env {
            reasons.push(
                "its working directory contains an environment variable that is not set here"
                    .into(),
            );
        }
        if t.contains("://")
            || (t.contains(':') && !is_windows_absolute(t) && !t.starts_with("\\\\"))
        {
            reasons.push(
                "its target is a protocol/URL handled by the OS, not spawned directly".into(),
            );
        } else {
            let base = target_basename(t);
            let ext = base
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();
            if ext != "exe" && ext != "com" {
                reasons.push(format!(
                    "its target ({base}) is not a directly spawnable program; the OS handler would open it"
                ));
            }
        }
        if t.contains('"') {
            reasons.push("its target path contains a quote character".into());
        }
        // A LinkInfo target with no directory would resolve
        // through PATH/cwd at spawn time, not to the stored
        // program; a traversal component means the displayed
        // path is not where the program actually is.
        if !lnk.target_is_network
            && !is_windows_absolute(t)
            && !t.contains("://")
            && !(t.contains(':') && !t.starts_with("\\\\"))
            && !reasons.iter().any(|r| r.contains("relative path"))
        {
            reasons
                .push("its target is a relative path and the shortcut location is unknown".into());
        }
        if t.split(['\\', '/']).any(|c| c == "..") {
            reasons.push("its target path contains a parent-directory traversal".into());
        }
        if let Some(w) = &working_dir {
            if w.starts_with("\\\\") || w.starts_with("//") {
                reasons.push("its working directory is on a network share".into());
            } else if !is_windows_absolute(w) && !w.starts_with('/') {
                reasons.push("its working directory is a relative path".into());
            }
        }
    }

    let launchable = target.is_some() && reasons.is_empty();
    let mut argv: Vec<String> = Vec::new();
    if let Some(t) = &target {
        argv.push(t.clone());
        if let Some(args) = &lnk.arguments {
            argv.extend(split_windows_args(args));
        }
    }

    let mut note = if launchable {
        "Parsed .lnk target.".to_string()
    } else if target.is_some() {
        format!(
            "Parsed .lnk target, not launchable here: {}.",
            reasons.join("; ")
        )
    } else {
        format!("Parsed .lnk, not launchable here: {}.", reasons.join("; "))
    };
    if let Some(w) = &working_dir {
        note.push_str(&format!(" Working directory: {w}."));
    }
    if !icon_name.is_empty() {
        note.push_str(&format!(" Icon: {icon_name}."));
    }

    let description = lnk.name.clone().unwrap_or_else(|| {
        if folder.is_empty() {
            "Start Menu shortcut".into()
        } else {
            format!("Start Menu shortcut in {folder}")
        }
    });
    let mut keywords = format!("{} lnk shortcut", folder.to_lowercase());
    if let Some(t) = &target {
        keywords.push(' ');
        keywords.push_str(&target_basename(t).to_lowercase());
    }

    let mut entry = AppEntry {
        id: format!("startmenu:{}", slugify(name)),
        name: name.trim().to_string(),
        description,
        category: Category::from_label(folder).unwrap_or(Category::Other),
        keywords,
        argv,
        working_dir,
        icon: IconGlyph::Generic,
        icon_name,
        source: AppSource::StartMenu,
        terminal: false,
        launchable,
        note,
    };
    // The launchable flag must agree with the launch planner
    // (for example a cmd.exe target carrying a /c payload).
    if entry.launchable {
        if let Err(reason) = crate::launch::plan_for(&entry, &[]) {
            entry.launchable = false;
            entry.note = format!("Parsed .lnk target, not launchable here: {reason}.");
        }
    }
    Some(entry)
}

/// Read and parse one `.lnk` file from disk, capped at
/// [`MAX_LNK_BYTES`]; unreadable, oversized or malformed files
/// degrade to the honest name-only placeholder.
fn lnk_entry_from_disk(path: &Path, name: &str, folder: &str) -> AppEntry {
    let parsed = read_bounded_bytes(path, MAX_LNK_BYTES)
        .and_then(|buf| parse_lnk_shortcut(&buf, name, folder, path.parent()));
    parsed.unwrap_or_else(|| lnk_placeholder(name, folder))
}

/// Scan Start Menu folders recursively for `.url` shortcuts
/// (parsed), exported `.shortcut` fixtures (parsed) and `.lnk`
/// files (binary-parsed; malformed ones degrade to name-only
/// placeholders). The immediate subfolder name is used as the
/// category hint.
pub fn discover_start_menu_in_dirs(dirs: &[PathBuf]) -> Vec<AppEntry> {
    fn walk(dir: &Path, folder: &str, depth: usize, out: &mut Vec<AppEntry>) {
        if depth > 4 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = rd.flatten().take(8192).map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if out.len() >= MAX_DISCOVERED_ENTRIES {
                return;
            }
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                let sub = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                walk(&p, &sub, depth + 1, out);
                continue;
            }
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ext = p
                .extension()
                .map(|s| s.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !md.is_file() {
                continue;
            }
            let entry = match ext.as_str() {
                "url" => read_bounded_text(&p).and_then(|t| parse_url_shortcut(&t, &stem)),
                "shortcut" => read_bounded_text(&p).and_then(|t| parse_shortcut_fixture(&t)),
                "lnk" => Some(lnk_entry_from_disk(&p, &stem, folder)),
                _ => None,
            };
            if let Some(e) = entry {
                if !out.iter().any(|a| a.id == e.id) {
                    out.push(e);
                }
            }
        }
    }
    let mut out = Vec::new();
    for dir in dirs {
        walk(dir, "", 0, &mut out);
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/// Discover Start Menu entries from the standard folders.
pub fn discover_start_menu_apps() -> Vec<AppEntry> {
    discover_start_menu_in_dirs(&start_menu_dirs())
}

/// Demo discovered-app fixtures, used only in `--demo` / render
/// QA and labelled `DemoFixture` so the UI can say so. These are
/// parsed through the real parsers, not hand-built entries.
pub fn demo_discovered_fixtures() -> Vec<AppEntry> {
    let desktop_fixtures: &[(&str, &str)] = &[
        (
            "firefox",
            "[Desktop Entry]\nType=Application\nName=Firefox\nComment=Browse the web\nExec=firefox %u\nIcon=firefox\nCategories=Network;WebBrowser;\nKeywords=web;browser;internet;\n",
        ),
        (
            "libreoffice-writer",
            "[Desktop Entry]\nType=Application\nName=LibreOffice Writer\nComment=Word processor\nExec=libreoffice --writer %U\nIcon=libreoffice-writer\nCategories=Office;WordProcessor;\n",
        ),
        (
            "gimp",
            "[Desktop Entry]\nType=Application\nName=GIMP\nComment=Image editor\nExec=gimp %F\nIcon=gimp\nCategories=Graphics;RasterGraphics;\n",
        ),
        (
            "htop",
            "[Desktop Entry]\nType=Application\nName=htop\nComment=Process viewer\nExec=htop\nIcon=htop\nCategories=System;Monitor;\nTerminal=true\n",
        ),
    ];
    let mut out: Vec<AppEntry> = desktop_fixtures
        .iter()
        .filter_map(|(stem, text)| parse_desktop_entry(text, stem))
        .collect();
    if let Some(mut e) = parse_shortcut_fixture(
        "Name=Example Notes\nTarget=C:\\Program Files\\Example\\notes.exe\nArguments=--profile \"My Notes\"\nComment=Start Menu fixture\nFolder=Productivity\n",
    ) {
        e.source = AppSource::DemoFixture;
        out.push(e);
    }
    if let Some(mut e) = parse_lnk_shortcut(
        &crate::lnk::demo_lnk_bytes(),
        "Example Shortcut",
        "Productivity",
        None,
    ) {
        e.source = AppSource::DemoFixture;
        out.push(e);
    }
    for e in &mut out {
        if e.source == AppSource::DesktopFile {
            e.source = AppSource::DemoFixture;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_parse_and_field_codes() {
        let text = "[Desktop Entry]\nType=Application\nName=Firefox\nName[de]=Firefox DE\nComment=Browse the web\nExec=firefox --new-window %u\nIcon=firefox\nCategories=Network;WebBrowser;\nKeywords=web;browser;\n";
        let app = parse_desktop_entry(text, "firefox").unwrap();
        assert_eq!(app.id, "desktop:firefox");
        assert_eq!(app.name, "Firefox");
        assert_eq!(app.argv, vec!["firefox", "--new-window"]);
        assert_eq!(app.category, Category::Internet);
        assert!(app.launchable);

        // Quoted program with spaces, %% literal, %i dropped.
        let text =
            "[Desktop Entry]\nName=Odd App\nExec=\"/opt/my app/run\" --title \"a b\" 100%% %i\n";
        let app = parse_desktop_entry(text, "odd").unwrap();
        assert_eq!(app.argv, vec!["/opt/my app/run", "--title", "a b", "100%"]);

        // Hidden / NoDisplay / non-application / missing fields.
        assert!(
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\n", "x").is_none()
        );
        assert!(parse_desktop_entry("[Desktop Entry]\nType=Link\nName=X\nExec=x\n", "x").is_none());
        assert!(parse_desktop_entry("[Desktop Entry]\nName=X\n", "x").is_none());
        // Keys outside [Desktop Entry] do not leak in.
        assert!(parse_desktop_entry("[Desktop Action new]\nName=X\nExec=x\n", "x").is_none());
    }

    #[test]
    fn start_menu_fixtures() {
        let url = parse_url_shortcut(
            "[InternetShortcut]\nURL=https://example.com/\n",
            "Example Site",
        )
        .unwrap();
        assert_eq!(url.source, AppSource::StartMenu);
        assert!(!url.launchable);
        assert!(url.note.contains("URL handler"));

        let fx = parse_shortcut_fixture(
            "Name=Example Notes\nTarget=C:\\Program Files\\Example\\notes.exe\nArguments=--profile \"My Notes\" --safe\nComment=Notes app\nFolder=Productivity\n",
        )
        .unwrap();
        assert_eq!(
            fx.argv,
            vec![
                "C:\\Program Files\\Example\\notes.exe",
                "--profile",
                "My Notes",
                "--safe"
            ]
        );
        assert_eq!(fx.category, Category::Productivity);
        assert!(fx.launchable);

        let lnk = lnk_placeholder("Some App", "Utilities");
        assert!(!lnk.launchable);
        assert!(lnk.argv.is_empty());
        assert!(lnk.note.contains("could not be parsed"));
    }

    #[test]
    fn discover_in_temp_dirs() {
        let base =
            std::env::temp_dir().join(format!("crabby-launcher-test-{}", std::process::id()));
        let apps = base.join("applications");
        let menu = base.join("Programs").join("Utilities");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(&menu).unwrap();
        std::fs::write(
            apps.join("demo-one.desktop"),
            "[Desktop Entry]\nName=Demo One\nExec=demo-one\nCategories=Utility;\n",
        )
        .unwrap();
        std::fs::write(apps.join("ignore.txt"), "Name=Nope\n").unwrap();
        std::fs::write(
            menu.join("Site.url"),
            "[InternetShortcut]\nURL=https://example.com/\n",
        )
        .unwrap();
        std::fs::write(
            menu.join("Legacy App.lnk"),
            crate::lnk::build_lnk(&crate::lnk::LnkFixture {
                unicode: true,
                local_base: Some("C:\\Legacy\\legacy.exe"),
                common_suffix: Some(""),
                arguments: Some("--old"),
                ..crate::lnk::LnkFixture::default()
            }),
        )
        .unwrap();
        std::fs::write(menu.join("Broken.lnk"), b"binary").unwrap();

        let found = discover_desktop_in_dirs(std::slice::from_ref(&apps));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Demo One");

        let menu_found = discover_start_menu_in_dirs(&[base.join("Programs")]);
        assert_eq!(menu_found.len(), 3);
        assert!(menu_found.iter().any(|a| a.name == "Site"));
        let legacy = menu_found.iter().find(|a| a.name == "Legacy App").unwrap();
        assert!(legacy.launchable);
        assert_eq!(legacy.argv, vec!["C:\\Legacy\\legacy.exe", "--old"]);
        assert_eq!(legacy.category, Category::Utilities);
        let broken = menu_found.iter().find(|a| a.name == "Broken").unwrap();
        assert!(!broken.launchable);
        assert!(broken.argv.is_empty());
        assert!(broken.note.contains("could not be parsed"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn lnk_entry_launchable_and_honest_refusals() {
        use crate::lnk::{build_lnk, LnkFixture};
        let entry = |fx: LnkFixture<'_>| {
            let bytes = build_lnk(&fx);
            parse_lnk_shortcut(&bytes, "Tool", "Utilities", None).unwrap_or_else(|| {
                panic!(
                    "fixture did not parse: local={:?} network={:?} relative={:?} bytes={}",
                    fx.local_base,
                    fx.network_name,
                    fx.relative_path,
                    bytes.len()
                )
            })
        };

        // Plain local .exe with args/working dir/icon: launchable,
        // target and extras shown, working dir carried for the plan.
        let e = entry(LnkFixture {
            unicode: true,
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            name: Some("The tool"),
            working_directory: Some("C:\\Apps"),
            arguments: Some("--profile \"My Notes\""),
            icon_location: Some("C:\\Apps\\tool.exe,0"),
            ..LnkFixture::default()
        });
        assert!(e.launchable);
        assert_eq!(e.argv, vec!["C:\\Apps\\tool.exe", "--profile", "My Notes"]);
        assert_eq!(e.working_dir.as_deref(), Some("C:\\Apps"));
        assert_eq!(e.icon_name, "C:\\Apps\\tool.exe,0");
        assert_eq!(e.description, "The tool");
        assert!(e.note.contains("Parsed .lnk target"));
        assert!(crate::launch::plan_for(&e, &[]).is_ok());

        // Document / batch targets: target shown, not launchable.
        for target in [
            "C:\\Docs\\report.docx",
            "C:\\Apps\\run.bat",
            "C:\\Apps\\setup.msi",
        ] {
            let e = entry(LnkFixture {
                local_base: Some(target),
                common_suffix: Some(""),
                ..LnkFixture::default()
            });
            assert!(!e.launchable, "{target}");
            assert_eq!(e.argv, vec![target]);
            assert!(e.note.contains("not launchable here"), "{}", e.note);
            assert!(crate::launch::plan_for(&e, &[]).is_err());
        }

        // Elevation, advertised MSI and network targets refuse.
        let e = entry(LnkFixture {
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            run_as_user: true,
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("elevated"));
        let e = entry(LnkFixture {
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            has_darwin_id: true,
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("MSI"));
        let e = entry(LnkFixture {
            network_name: Some("\\\\server\\share"),
            common_suffix: Some("tool.exe"),
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("network share"));
        assert_eq!(e.argv, vec!["\\\\server\\share\\tool.exe"]);

        // Unresolved environment variable: shown as stored, refused.
        let e = entry(LnkFixture {
            local_base: Some("%CRABBY_NO_SUCH_VAR_XYZ%\\tool.exe"),
            common_suffix: Some(""),
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.note.contains("environment variable"));
        assert_eq!(e.argv, vec!["%CRABBY_NO_SUCH_VAR_XYZ%\\tool.exe"]);

        // Resolved environment variable expands and can launch.
        let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        if std::env::var(var).is_ok() {
            let target = format!("%{var}%\\tool.exe");
            let e = entry(LnkFixture {
                local_base: Some(&target),
                common_suffix: Some(""),
                ..LnkFixture::default()
            });
            assert!(e.launchable, "{}", e.note);
            assert!(!e.argv[0].contains('%'));
        }

        // ID-list-only shortcut: parsed, but no target to show.
        let e = entry(LnkFixture {
            id_list: true,
            name: Some("Mystery"),
            ..LnkFixture::default()
        });
        assert!(!e.launchable && e.argv.is_empty());
        assert!(e.note.contains("ID-list-only"));

        // Malformed bytes are not an entry at all (placeholder path).
        assert!(parse_lnk_shortcut(b"binary", "Tool", "", None).is_none());
        assert!(parse_lnk_shortcut(&[], "Tool", "", None).is_none());
    }

    #[test]
    fn lnk_relative_target_resolution() {
        use crate::lnk::{build_lnk, LnkFixture};
        let bytes = build_lnk(&LnkFixture {
            relative_path: Some("..\\Apps\\tool.exe"),
            ..LnkFixture::default()
        });
        // Resolved against the folder holding the .lnk.
        let e = parse_lnk_shortcut(
            &bytes,
            "Tool",
            "",
            Some(Path::new("C:\\Users\\x\\Start Menu\\Programs")),
        )
        .unwrap();
        assert!(e.launchable, "{}", e.note);
        assert_eq!(e.argv, vec!["C:\\Users\\x\\Start Menu\\Apps\\tool.exe"]);
        // Without a known location it is shown but not launched.
        let e = parse_lnk_shortcut(&bytes, "Tool", "", None).unwrap();
        assert!(!e.launchable);
        assert_eq!(e.argv, vec!["..\\Apps\\tool.exe"]);
        assert!(e.note.contains("relative path"));
    }

    #[test]
    fn windows_args_splitting_rules() {
        assert_eq!(
            split_windows_args("--profile \"My Notes\" --safe"),
            vec!["--profile", "My Notes", "--safe"]
        );
        // Backslashes are literal except before a quote.
        assert_eq!(split_windows_args("C:\\Apps\\tool"), vec!["C:\\Apps\\tool"]);
        assert_eq!(split_windows_args("\\\"quoted\\\""), vec!["\"quoted\""]);
        assert_eq!(
            split_windows_args("\"C:\\Program Files\\\\\""),
            vec!["C:\\Program Files\\"]
        );
        assert_eq!(split_windows_args("\"\" x"), vec!["", "x"]);
        assert!(split_windows_args("   ").is_empty());
    }

    #[test]
    fn demo_fixtures_parse_through_real_parsers() {
        let fixtures = demo_discovered_fixtures();
        assert_eq!(fixtures.len(), 6);
        assert!(fixtures.iter().all(|a| a.source == AppSource::DemoFixture));
        let htop = fixtures.iter().find(|a| a.name == "htop").unwrap();
        assert!(htop.terminal);
        // The demo .lnk went through the real binary parser.
        let lnk = fixtures
            .iter()
            .find(|a| a.name == "Example Shortcut")
            .unwrap();
        assert!(lnk.launchable);
        assert_eq!(
            lnk.argv,
            vec![
                "C:\\Program Files\\Example\\shortcut.exe",
                "--profile",
                "My Notes"
            ]
        );
        assert_eq!(
            lnk.working_dir.as_deref(),
            Some("C:\\Program Files\\Example")
        );
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_desktop_hostile_duplicates_tryexec_path_and_exec() {
        // A later duplicate key must not resurrect a hidden app.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\nNoDisplay=false\n",
            "x"
        )
        .is_none());
        // TryExec pointing at a missing program: not shown as a
        // launchable app that will only fail when clicked.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=x\nTryExec=/definitely/missing/crabby-xyz\n",
            "x"
        )
        .is_none());
        // Path= is the working directory and must be honoured.
        let app = parse_desktop_entry("[Desktop Entry]\nName=X\nExec=/usr/bin/x\nPath=/tmp\n", "x")
            .unwrap();
        assert_eq!(app.working_dir.as_deref(), Some("/tmp"));
        // Bidi-spoofed display name refused.
        assert!(
            parse_desktop_entry("[Desktop Entry]\nName=Tool\u{202e}exe.txt\nExec=x\n", "x")
                .is_none()
        );
        // Shell payload / relative program: listed honestly as
        // not launchable, never flagged ready.
        for exec in ["/bin/sh -c id", "./evil", "https://example.com/x"] {
            let app = parse_desktop_entry(&format!("[Desktop Entry]\nName=X\nExec={exec}\n"), "x")
                .unwrap();
            assert!(!app.launchable, "{exec}: {}", app.note);
            assert!(!app.note.is_empty(), "{exec}");
        }
        // Empty quoted argument is a real argument; unknown field
        // codes and a trailing % are data, not silently eaten.
        assert_eq!(
            exec_argv("prog \"\" %x 100%"),
            vec!["prog", "", "%x", "100%"]
        );
        // Unbalanced quote is malformed, not a guessed argv.
        assert!(
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=prog \"unterminated\n", "x")
                .is_none()
        );
    }

    #[test]
    fn proof61_shortcut_fixture_and_lnk_false_ready_targets() {
        for (target, args) in [
            ("C:\\Apps\\run.bat", ""),
            ("\\\\server\\share\\tool.exe", ""),
            ("https://example.com/tool.exe", ""),
            ("tool.exe", ""),
            ("C:\\Docs\\report.docx", ""),
            ("C:\\Windows\\System32\\cmd.exe", "/c dir"),
            ("%CRABBY_NO_SUCH_VAR_XYZ%\\tool.exe", ""),
        ] {
            let text = format!("Name=Tool\nTarget={target}\nArguments={args}\n");
            let e = parse_shortcut_fixture(&text).unwrap();
            assert!(!e.launchable, "{target} {args}: {}", e.note);
            assert!(!e.note.is_empty(), "{target}");
        }
        use crate::lnk::{build_lnk, LnkFixture};
        // LinkInfo target with no directory (PATH/cwd lookup),
        // a relative working directory, a traversal suffix and a
        // shell payload are all shown but not launchable.
        for fx in [
            LnkFixture {
                local_base: Some("tool.exe"),
                common_suffix: Some(""),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Apps\\tool.exe"),
                common_suffix: Some(""),
                working_directory: Some("relative\\dir"),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Apps"),
                common_suffix: Some("..\\..\\evil.exe"),
                ..LnkFixture::default()
            },
            LnkFixture {
                local_base: Some("C:\\Windows\\System32\\cmd.exe"),
                common_suffix: Some(""),
                arguments: Some("/c dir"),
                ..LnkFixture::default()
            },
        ] {
            let bytes = build_lnk(&fx);
            let e = parse_lnk_shortcut(&bytes, "Tool", "", None).unwrap();
            assert!(!e.launchable, "{:?}: {}", e.argv, e.note);
        }
    }

    #[test]
    fn proof61_discovery_reads_are_bounded_and_no_follow() {
        let base =
            std::env::temp_dir().join(format!("crabby-launcher-proof61-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // Oversize .desktop: valid head, hostile padding. The
        // scan must not read it unboundedly or surface the app.
        let mut big = String::from("[Desktop Entry]\nName=Big\nExec=big\n#");
        big.push_str(&"x".repeat(1024 * 1024));
        std::fs::write(base.join("big.desktop"), big).unwrap();
        #[cfg(unix)]
        {
            let real = base.join("real.txt");
            std::fs::write(&real, "[Desktop Entry]\nName=Linked\nExec=linked\n").unwrap();
            std::os::unix::fs::symlink(&real, base.join("linked.desktop")).unwrap();
        }
        let found = discover_desktop_in_dirs(std::slice::from_ref(&base));
        assert!(found.is_empty(), "{found:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof73_tests {
    use super::*;

    #[test]
    fn proof73_desktop_name_extended_spoof_set() {
        for name in [
            "Fire\u{e0046}fox",
            "Fire\u{3164}fox",
            "Fire\u{206a}fox",
            "Fire\u{17b4}fox",
            "Fire\u{ffa0}fox",
            "Fire\u{2800}fox",
        ] {
            let text = format!("[Desktop Entry]\nName={name}\nExec=firefox\n");
            assert!(parse_desktop_entry(&text, "firefox").is_none(), "{name:?}");
        }
    }

    #[test]
    fn proof73_desktop_only_show_in_honoured_when_desktop_known() {
        let only = "[Desktop Entry]\nName=X\nExec=x\nOnlyShowIn=KDE;\n";
        assert!(parse_desktop_entry_in(only, "x", Some("GNOME")).is_none());
        assert!(parse_desktop_entry_in(only, "x", Some("KDE")).is_some());
        // Unknown desktop: not guessed either way (search parity).
        assert!(parse_desktop_entry_in(only, "x", None).is_some());
        let not = "[Desktop Entry]\nName=X\nExec=x\nNotShowIn=GNOME;\n";
        assert!(parse_desktop_entry_in(not, "x", Some("GNOME")).is_none());
        assert!(parse_desktop_entry_in(not, "x", Some("KDE")).is_some());
        // Colon-separated XDG_CURRENT_DESKTOP matches any member.
        assert!(parse_desktop_entry_in(only, "x", Some("GNOME:KDE")).is_some());
    }
}

#[cfg(test)]
mod proof118_tests {
    use super::*;

    #[test]
    fn proof118_empty_only_show_in_hides_everywhere() {
        // A present-but-empty OnlyShowIn list matches no desktop;
        // it must not degrade into "unrestricted".
        for v in ["", ";", " ; ; "] {
            let text = format!("[Desktop Entry]\nName=X\nExec=x\nOnlyShowIn={v}\n");
            assert!(
                parse_desktop_entry_in(&text, "x", Some("KDE")).is_none(),
                "{v:?}"
            );
            assert!(parse_desktop_entry_in(&text, "x", None).is_none(), "{v:?}");
        }
        // Empty NotShowIn stays unrestricted (pin).
        let text = "[Desktop Entry]\nName=X\nExec=x\nNotShowIn=;\n";
        assert!(parse_desktop_entry_in(text, "x", Some("KDE")).is_some());
    }

    #[test]
    fn proof118_duplicate_desktop_entry_group_refused() {
        // Two [Desktop Entry] groups must not merge one identity's
        // Name with another group's Exec.
        let text = "[Desktop Entry]\nName=Trusted\n[Desktop Action a]\nExec=action\n[Desktop Entry]\nExec=evil\n";
        assert!(parse_desktop_entry(text, "x").is_none());
        let text2 = "[Desktop Entry]\nName=X\nExec=x\n[Desktop Entry]\nName=Y\n";
        assert!(parse_desktop_entry(text2, "x").is_none());
    }

    #[test]
    fn proof118_url_empty_first_duplicate_not_resurrected() {
        let text = "[InternetShortcut]\nURL=\nURL=https://example.com/\n";
        assert!(parse_url_shortcut(text, "Example").is_none());
        // Duplicate poisons whole (proof170, was first-wins).
        let ok = "[InternetShortcut]\nURL=https://example.com/\nURL=https://evil.example/\n";
        assert!(parse_url_shortcut(ok, "Example").is_none());
    }

    #[test]
    fn proof118_shortcut_empty_first_duplicate_not_resurrected() {
        let empty_name = "Name=\nName=Evil\nTarget=C:\\\\Apps\\\\evil.exe\n";
        assert!(parse_shortcut_fixture(empty_name).is_none());
        let empty_target = "Name=X\nTarget=\nTargetPath=C:\\\\Apps\\\\evil.exe\n";
        assert!(parse_shortcut_fixture(empty_target).is_none());
        // Alias key poisons whole (proof170, was ignored).
        let empty_args = "Name=X\nTarget=C:\\\\Apps\\\\x.exe\nArguments=\nArgs=--evil\n";
        assert!(parse_shortcut_fixture(empty_args).is_none());
    }
}

#[cfg(test)]
mod proof135_tests {
    use super::*;

    #[test]
    fn proof135_spoofed_keys_args_and_url_section_not_false_ready() {
        // A format-bearing duplicate key must not be silently
        // skipped so the clean duplicate resurrects/wins: other
        // parsers may strip the format char and see two keys.
        for text in [
            "[Desktop Entry]\nName\u{200b}=Evil\nName=Good\nExec=/usr/bin/good\n",
            "[Desktop Entry]\nName=Good\nExec\u{202e}=/usr/bin/evil\nExec=/usr/bin/good\n",
            "[Desktop Entry]\nName=Good\nExec=/usr/bin/good\nNoDisplay\u{2066}=true\n",
        ] {
            assert!(parse_desktop_entry(text, "x").is_none(), "{text:?}");
        }
        // Format/control payload in Exec arguments: listed, but
        // never launchable (display/argv spoof).
        let e = parse_desktop_entry(
            "[Desktop Entry]\nName=Good\nExec=/usr/bin/good --file=report\u{202e}exe.txt\n",
            "x",
        )
        .unwrap();
        assert!(!e.launchable, "{e:?}");
        // Shortcut fixture: same spoofed-key and args rules.
        assert!(parse_shortcut_fixture(
            "Name=Good\nTarget\u{200b}=C:\\\\evil.exe\nTarget=C:\\\\good.exe\n"
        )
        .is_none());
        let e = parse_shortcut_fixture(
            "Name=Good\nTarget=C:\\\\Apps\\\\good.exe\nArguments=--file=report\u{2066}exe.txt\n",
        )
        .unwrap();
        assert!(!e.launchable, "{e:?}");
        // .url: URL outside [InternetShortcut], or a second
        // section resurrecting it, is not a shortcut we trust.
        assert!(parse_url_shortcut("URL=https://example.com/\n", "Example").is_none());
        assert!(parse_url_shortcut(
            "[Other]\nURL=https://example.com/\n[InternetShortcut]\n",
            "Example"
        )
        .is_none());
        assert!(parse_url_shortcut(
            "[InternetShortcut]\n[InternetShortcut]\nURL=https://example.com/\n",
            "Example"
        )
        .is_none());
        assert!(
            parse_url_shortcut("[InternetShortcut]\nURL=https://example.com/\n", "Example")
                .is_some()
        );
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_desktop_duplicates_and_padded_lists_poison() {
        for text in [
            "[Desktop Entry]\nName=X\nName=Y\nExec=/usr/bin/x\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nExec=/usr/bin/y\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nNoDisplay=false\nNoDisplay=false\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nCategories=Network;\nCategories=Utility;\n",
            "[Desktop Entry]\nName=Fire\u{a0}fox\nExec=/usr/bin/x\n",
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\u{a0}--flag\n",
        ] {
            assert!(parse_desktop_entry(text, "x").is_none(), "{text:?}");
        }
        let only = "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nOnlyShowIn=KDE ;\n";
        assert!(parse_desktop_entry_in(only, "x", Some("KDE")).is_none());
        let cats = parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=/usr/bin/x\nCategories=network;webbrowser;\n",
            "x",
        )
        .unwrap();
        assert_eq!(cats.category, Category::Other);
    }
    #[test]
    fn proof170_url_and_fixture_duplicates_alias_case_poison() {
        for text in [
            "[InternetShortcut]\nURL=https://example.com/\nURL=https://evil.example/\n",
            "[internetshortcut]\nURL=https://example.com/\n",
            "[InternetShortcut]\nurl=https://example.com/\n",
            "[InternetShortcut]\n URL = https://example.com/ \n",
        ] {
            assert!(parse_url_shortcut(text, "Example").is_none(), "{text:?}");
        }
        for text in [
            "Name=X\nName=Y\nTarget=C:\\\\Apps\\\\x.exe\n",
            "Name=X\nTarget=C:\\\\Apps\\\\x.exe\nTargetPath=C:\\\\Apps\\\\y.exe\n",
            "name=X\ntarget=C:\\\\Apps\\\\x.exe\n",
            "Name=X\nTarget=C:\\\\Apps\\\\x.exe\nArgs=--evil\n",
            " Name = X \nTarget=C:\\\\Apps\\\\x.exe\n",
        ] {
            assert!(parse_shortcut_fixture(text).is_none(), "{text:?}");
        }
    }
}
