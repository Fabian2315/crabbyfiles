//! Canonical default store locations for the Search overlay's
//! two file-backed providers: saved searches and clipboard
//! history.
//!
//! Until this module, both were opt-in only
//! (`--saved-searches PATH` / `--clipboard-store PATH`): a
//! plain `crabby-search` launch showed neither, and Ctrl+S
//! had nowhere to persist. The canonical locations mirror
//! the shared notifications store
//! (`$XDG_DATA_HOME/crabby/notifications.crabby`) and the
//! calendar app's per-OS bases:
//!
//! - Linux/other: `$XDG_DATA_HOME/crabby/<file>`, else
//!   `~/.local/share/crabby/<file>`
//! - macOS: `~/Library/Application Support/Crabby/<file>`
//! - Windows: `%APPDATA%\Crabby\<file>`
//!
//! Resolution order, highest first: explicit CLI path,
//! `--no-saved-searches` / `--no-clipboard-store` opt-out
//! (beats everything), the env override
//! (`CRABBY_SEARCH_SAVED_SEARCHES` / the Clipboard app's
//! existing `CRABBY_CLIPBOARD_STORE`, so both apps can be
//! pointed at one store), then the canonical default.
//!
//! Honesty rules, matching
//! `crabby_notifications::default_store_path`: bases must be
//! clean absolute directory spellings (relative, root-only,
//! `.`/`..` components, doubled/trailing separators, UNC,
//! control/format/Unicode-whitespace characters are refused,
//! never repaired); a refused base falls through to the next
//! candidate; there is deliberately no cwd fallback, so
//! `None` means "not wired" and callers label it as such
//! instead of writing into the working directory. An
//! explicit path or env override is honoured as given (the
//! user named it), including relative spellings.
//!
//! The Clipboard app does not yet default to the canonical
//! clipboard path (its lane owns that change); until it
//! does, the clipboard provider is live-but-empty unless
//! `CRABBY_CLIPBOARD_STORE` / `--clipboard-store` points
//! Search at the store the Clipboard app is writing, and a
//! store appearing at the canonical path goes live without
//! a restart (stamp-refresh, see `providers`).

use std::path::PathBuf;

/// Env override for the saved-searches store path.
pub const SAVED_SEARCHES_ENV: &str = "CRABBY_SEARCH_SAVED_SEARCHES";
/// Env override for the clipboard store path; the same name
/// the Crabby Clipboard app already honours, so one setting
/// points both apps at one store.
pub const CLIPBOARD_STORE_ENV: &str = "CRABBY_CLIPBOARD_STORE";

const SAVED_SEARCHES_FILE: &str = "saved-searches.crabby";
const CLIPBOARD_FILE: &str = "clipboard-history.crabby";

/// Characters that disguise a path spelling: control chars,
/// Unicode whitespace other than a plain space, and format
/// (Cf) characters such as bidi overrides / zero-width marks.
fn disguising(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}

/// A base must be a clean absolute directory spelling for
/// `os`; anything else names a different (or disguised)
/// directory than the one shown, so it is refused.
fn clean_absolute_base(text: &str, os: &str) -> bool {
    if text.chars().any(disguising) {
        return false;
    }
    if os == "windows" {
        // Drive-absolute `X:\...` only: drive-relative
        // (`C:foo`), rooted-relative (`\foo`) and UNC
        // (`\\server\share`, a network location) are refused.
        let b = text.as_bytes();
        if b.len() < 4
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || b[2] != b'\\'
            || text.ends_with('\\')
            || text.contains("\\\\")
            || text.contains('/')
        {
            return false;
        }
        return !text[3..]
            .split('\\')
            .any(|c| c.is_empty() || c == "." || c == "..");
    }
    if text.len() <= 1
        || !text.starts_with('/')
        || text.starts_with("//")
        || text.ends_with('/')
        || text.contains("//")
        || text.contains('\\')
    {
        return false;
    }
    !text[1..]
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
}

fn clean_base(path: Option<PathBuf>, os: &str) -> Option<PathBuf> {
    path.filter(|p| p.to_str().is_some_and(|t| clean_absolute_base(t, os)))
}

/// Canonical per-user Crabby data directory for `os`, or
/// `None` when no clean absolute base is known.
fn canonical_dir(
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    match os {
        // Textual join: the pure core is exercised cross-OS
        // in tests, where PathBuf would use the host separator.
        "windows" => clean_base(appdata, os)
            .map(|a| PathBuf::from(format!("{}\\Crabby", a.to_string_lossy()))),
        "macos" => clean_base(home, os)
            .map(|h| h.join("Library").join("Application Support").join("Crabby")),
        _ => clean_base(xdg_data_home, os)
            .map(|x| x.join("crabby"))
            .or_else(|| clean_base(home, os).map(|h| h.join(".local/share/crabby"))),
    }
}

fn default_from(
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
    file: &str,
) -> Option<PathBuf> {
    if let Some(p) = env_override.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    canonical_dir(appdata, xdg_data_home, home, os).map(|d| {
        if os == "windows" {
            PathBuf::from(format!("{}\\{file}", d.to_string_lossy()))
        } else {
            d.join(file)
        }
    })
}

fn resolve_from(
    explicit: Option<PathBuf>,
    opt_out: bool,
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
    file: &str,
) -> Option<PathBuf> {
    if opt_out {
        return None;
    }
    if let Some(p) = explicit.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    default_from(env_override, appdata, xdg_data_home, home, os, file)
}

/// Pure core of [`default_saved_searches_path`].
pub fn default_saved_searches_path_from(
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    default_from(
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        SAVED_SEARCHES_FILE,
    )
}

/// Pure core of [`default_clipboard_store_path`].
pub fn default_clipboard_store_path_from(
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    default_from(
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        CLIPBOARD_FILE,
    )
}

/// Pure core of [`resolve_saved_searches_path`].
#[allow(clippy::too_many_arguments)]
pub fn resolve_saved_searches_path_from(
    explicit: Option<PathBuf>,
    opt_out: bool,
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    resolve_from(
        explicit,
        opt_out,
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        SAVED_SEARCHES_FILE,
    )
}

/// Pure core of [`resolve_clipboard_store_path`].
#[allow(clippy::too_many_arguments)]
pub fn resolve_clipboard_store_path_from(
    explicit: Option<PathBuf>,
    opt_out: bool,
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    resolve_from(
        explicit,
        opt_out,
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        CLIPBOARD_FILE,
    )
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

/// Default saved-searches store: `$CRABBY_SEARCH_SAVED_SEARCHES`,
/// else the canonical per-OS location. `None` = no usable
/// per-user base; callers stay honestly not wired.
pub fn default_saved_searches_path() -> Option<PathBuf> {
    default_saved_searches_path_from(
        env_path(SAVED_SEARCHES_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

/// Default clipboard store: `$CRABBY_CLIPBOARD_STORE` (the
/// Clipboard app's own override), else the canonical per-OS
/// location. `None` = no usable per-user base.
pub fn default_clipboard_store_path() -> Option<PathBuf> {
    default_clipboard_store_path_from(
        env_path(CLIPBOARD_STORE_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

/// Resolve the saved-searches store for a launch: explicit
/// `--saved-searches` wins, `--no-saved-searches` disables,
/// otherwise the default above.
pub fn resolve_saved_searches_path(explicit: Option<PathBuf>, opt_out: bool) -> Option<PathBuf> {
    resolve_saved_searches_path_from(
        explicit,
        opt_out,
        env_path(SAVED_SEARCHES_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

/// Resolve the clipboard store for a launch: explicit
/// `--clipboard-store` wins, `--no-clipboard-store`
/// disables, otherwise the default above.
pub fn resolve_clipboard_store_path(explicit: Option<PathBuf>, opt_out: bool) -> Option<PathBuf> {
    resolve_clipboard_store_path_from(
        explicit,
        opt_out,
        env_path(CLIPBOARD_STORE_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn p(s: &str) -> Option<PathBuf> {
        Some(PathBuf::from(s))
    }

    #[test]
    fn chief1211_linux_canonical_defaults() {
        assert_eq!(
            default_saved_searches_path_from(None, None, p("/home/u/.local/share"), None, "linux"),
            p("/home/u/.local/share/crabby/saved-searches.crabby")
        );
        assert_eq!(
            default_clipboard_store_path_from(None, None, None, p("/home/u"), "linux"),
            p("/home/u/.local/share/crabby/clipboard-history.crabby")
        );
    }

    #[test]
    fn chief1211_macos_windows_canonical_defaults() {
        assert_eq!(
            default_saved_searches_path_from(None, None, None, p("/Users/u"), "macos"),
            p("/Users/u/Library/Application Support/Crabby/saved-searches.crabby")
        );
        assert_eq!(
            default_clipboard_store_path_from(
                None,
                p(r"C:\Users\u\AppData\Roaming"),
                None,
                None,
                "windows"
            ),
            p(r"C:\Users\u\AppData\Roaming\Crabby\clipboard-history.crabby")
        );
    }

    #[test]
    fn chief1211_env_and_explicit_win_opt_out_and_no_base() {
        // Env override honoured as given; empty env is unset.
        assert_eq!(
            default_saved_searches_path_from(
                p("rel/store.crabby"),
                None,
                None,
                p("/home/u"),
                "linux"
            ),
            p("rel/store.crabby")
        );
        assert_eq!(
            default_saved_searches_path_from(p(""), None, None, None, "linux"),
            None
        );
        // Explicit flag beats env; opt-out beats both.
        assert_eq!(
            resolve_saved_searches_path_from(
                p("/tmp/explicit.crabby"),
                false,
                p("/tmp/env.crabby"),
                None,
                None,
                p("/home/u"),
                "linux"
            ),
            p("/tmp/explicit.crabby")
        );
        assert_eq!(
            resolve_clipboard_store_path_from(
                p("/tmp/explicit.crabby"),
                true,
                p("/tmp/env.crabby"),
                None,
                None,
                p("/home/u"),
                "linux"
            ),
            None
        );
        // No usable base: honest None, never a cwd fallback.
        assert_eq!(
            resolve_saved_searches_path_from(None, false, None, None, None, None, "linux"),
            None
        );
    }

    #[test]
    fn chief1211_hostile_bases_refused_not_repaired() {
        for bad in [
            "relative/share",
            "/home/u/../etc",
            "/home/u/./share",
            "/home/u//share",
            "/home/u/share/",
            "/",
            "/home/u/sha\u{202e}re",
            "/home/u/sha\u{7}re",
            "/home/u/sha\u{a0}re",
        ] {
            assert_eq!(
                default_saved_searches_path_from(None, None, p(bad), None, "linux"),
                None,
                "base {bad:?} must be refused"
            );
        }
        // A refused XDG base falls through to a clean HOME.
        assert_eq!(
            default_saved_searches_path_from(None, None, p("relative"), p("/home/u"), "linux"),
            p("/home/u/.local/share/crabby/saved-searches.crabby")
        );
        // Windows: relative, drive-relative and UNC bases refused.
        for bad in [
            r"Users\u\AppData",
            r"C:Users\u",
            r"\\server\share",
            r"C:\Users\..\etc",
        ] {
            assert_eq!(
                default_clipboard_store_path_from(None, p(bad), None, None, "windows"),
                None,
                "base {bad:?} must be refused"
            );
        }
    }
}
