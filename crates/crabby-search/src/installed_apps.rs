//! OS installed-apps enumeration for the search overlay and the
//! agent facade: Linux `.desktop` entries (XDG), macOS `.app`
//! bundles (`Contents/Info.plist`), and Windows Start Menu
//! shortcuts (`.lnk` / `.url`, name-only).
//!
//! Honesty + safety contract:
//! - Enumeration is **read-only and never executes anything**;
//!   launching is the overlay host's job (gio launch / program).
//!   The `Exec=` line of a desktop entry is reduced to the bare
//!   program name for display; arguments (which can carry
//!   tokens/paths) are dropped at parse time and never stored.
//!   Launching still needs Crabby Shell integration, so items
//!   execute as `wired: false` like the suite catalog.
//! - Bounded work: caps on apps returned, directories visited,
//!   recursion depth, and bytes read per entry file. Truncation
//!   is reported in the provider note, never silent.
//! - `NoDisplay` / `Hidden` / non-`Application` desktop entries
//!   and `LSUIElement` background bundles are excluded, as are
//!   entries whose `OnlyShowIn`/`NotShowIn` exclude the current
//!   desktop environment (when known).
//! - Display strings are sanitized (control characters removed,
//!   length-capped) so a hostile entry file cannot inject
//!   terminal escapes or layout-breaking text into the overlay
//!   or an agent result.
//! - Directory symlinks below a scan root are not descended
//!   (a planted link cannot widen the scan); the scan roots
//!   themselves are host-chosen.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::model::{Category, ItemAction, Preview, Provider, SearchItem, SourceStatus};

/// Hard caps for one enumeration. Generous for real desktops
/// (a few hundred entries), finite against hostile trees.
pub const MAX_INSTALLED_APPS: usize = 2_000;
pub const MAX_APP_DIRS_VISITED: usize = 512;
pub const MAX_APP_SCAN_DEPTH: usize = 4;
pub const MAX_ENTRY_FILE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct InstalledApp {
    /// Stable local id (desktop-file stem, bundle id, or
    /// slugified shortcut name); provider items prefix it.
    pub id: String,
    pub name: String,
    pub generic_name: String,
    pub comment: String,
    pub keywords: Vec<String>,
    pub categories: Vec<String>,
    /// Bare program name from `Exec=` (no arguments), when known.
    pub program: Option<String>,
    /// Where the entry was found (`.desktop` path, `.app`
    /// bundle, or shortcut path). Display/audit only.
    pub source_path: PathBuf,
    /// `linux-desktop` / `macos-bundle` / `windows-shortcut`.
    pub source_kind: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InstalledAppsReport {
    pub apps: Vec<InstalledApp>,
    /// Scan roots that existed and were read.
    pub roots_read: usize,
    /// Entries seen but excluded (hidden, wrong type, dupes,
    /// unparseable, oversized).
    pub skipped: usize,
    /// True when a cap stopped the scan early.
    pub truncated: bool,
}

/// Strip control characters and cap length (chars, not bytes,
/// so multi-byte names are not cut mid-codepoint).
fn sanitize(text: &str, max_chars: usize) -> String {
    // Control chars plus invisible/format spoofing chars (bidi
    // overrides/isolates, zero-width, BOM, soft hyphen, tag and
    // interlinear annotation chars): a hostile entry name must
    // not render as a different app than it is.
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() && !crate::model::is_format_char(*c))
        .take(max_chars.saturating_add(1024))
        .collect::<String>()
        .trim()
        .to_string();
    cleaned.chars().take(max_chars).collect()
}

/// Env-supplied base directories must be absolute: a relative
/// HOME/XDG/APPDATA value would scan (and offer to launch from)
/// a cwd-planted `applications/` tree. XDG spec: relative
/// values are invalid and ignored.
fn absolute_env_path(v: Option<std::ffi::OsString>) -> Option<PathBuf> {
    v.map(PathBuf::from).filter(|p| p.is_absolute())
}

fn xdg_data_app_dirs(value: &str) -> Vec<PathBuf> {
    value
        .split(':')
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|b| b.join("applications"))
        .collect()
}

/// Desktop-entry string escapes (`\s \n \t \r \\`); an unknown
/// escape keeps its backslash rather than inventing a character.
fn desktop_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(';') => out.push(';'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn split_list(value: &str) -> Vec<String> {
    // Split on unescaped ';' only: `one\;two` is one keyword.
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = value.chars().take(8192);
    while let Some(c) = chars.next() {
        if parts.len() >= 64 {
            break;
        }
        match c {
            '\\' => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            ';' => parts.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    parts.push(cur);
    parts
        .iter()
        .map(|v| sanitize(&desktop_unescape(v), 64))
        .filter(|v| !v.is_empty())
        .take(32)
        .collect()
}

/// Reduce an `Exec=` value to the bare program name. Field
/// codes (`%f`, `%U`, ...) and every argument are dropped; a
/// quoted program path keeps only its file name. `env VAR=...`
/// wrappers are unwrapped one level. Returns `None` for an
/// empty or control-character-bearing program token.
pub fn exec_program_name(exec: &str) -> Option<String> {
    let mut tokens = shell_tokens(exec);
    let mut program = tokens.next()?;
    let is_env = program
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|b| b == "env");
    if is_env {
        // Skip env's own options and VAR=value assignments to
        // reach the real program; bare `env` runs nothing here.
        let mut found = None;
        let mut options_done = false;
        while let Some(tok) = tokens.next() {
            if !options_done {
                match tok.as_str() {
                    "-i" | "--ignore-environment" | "-0" | "--null" | "-" => continue,
                    "-u" | "--unset" | "-C" | "--chdir" => {
                        tokens.next()?; // option argument must exist
                        continue;
                    }
                    "--" => {
                        options_done = true;
                        continue;
                    }
                    _ if tok.starts_with("--unset=") || tok.starts_with("--chdir=") => {
                        // Empty option value is malformed env usage,
                        // not a wrapper to skip past.
                        if tok.ends_with('=') {
                            return None;
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            if tok.contains('=') && !tok.starts_with('/') && !tok.starts_with('-') {
                // Assignment name must be a valid env identifier;
                // `1FOO=bar` makes env fail, it is not a wrapper.
                let name = tok.split('=').next().unwrap_or("");
                if name.is_empty()
                    || !name
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return None;
                }
                continue;
            }
            found = Some(tok);
            break;
        }
        program = found?;
    }
    if program
        .chars()
        .any(|c| c.is_control() || crate::model::is_format_char(c))
        || program.starts_with('%')
        || (program.contains('=') && !program.starts_with('/'))
    {
        return None;
    }
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&program)
        .trim();
    let cleaned = sanitize(base, 128);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Minimal shell-ish tokenizer for `Exec=` lines: whitespace
/// splits, double quotes group, backslash escapes the next
/// character inside and outside quotes. Good enough to find
/// the program token; this is display parsing, never execution.
fn shell_tokens(text: &str) -> impl Iterator<Item = String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut quoted = false;
    let mut chars = text.chars().take(8192);
    while let Some(c) = chars.next() {
        if out.len() >= 64 {
            break;
        }
        match c {
            '\\' => {
                started = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                started = true;
                quoted = !quoted;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                started = true;
                cur.push(c);
            }
        }
    }
    if started {
        out.push(cur);
    }
    out.into_iter()
}

/// `Name[locale]` with a well-formed locale: `lang[_COUNTRY]
/// [.ENCODING][@MODIFIER]`, ASCII alphanumerics/`-`/`_` parts,
/// no empty part. Malformed localized keys mint no name.
fn valid_localized_name_key(key: &str) -> bool {
    let Some(locale) = key.strip_prefix("Name[").and_then(|k| k.strip_suffix(']')) else {
        return false;
    };
    if locale.is_empty() || locale.len() > 64 {
        return false;
    }
    let (main, modifier) = match locale.split_once('@') {
        Some((m, v)) => (m, Some(v)),
        None => (locale, None),
    };
    let (main, encoding) = match main.split_once('.') {
        Some((m, v)) => (m, Some(v)),
        None => (main, None),
    };
    let part_ok = |v: &str| {
        !v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    // Encoding/modifier are single tokens (no further separators).
    let token_ok = |v: Option<&str>| v.is_none_or(|v| part_ok(v) && !v.contains(['.', '@']));
    part_ok(main)
        && main.split('_').all(|seg| !seg.is_empty())
        && token_ok(encoding)
        && token_ok(modifier)
}

/// Parse one `.desktop` file's text. `desktop_env` is the
/// colon-separated `XDG_CURRENT_DESKTOP` value when known;
/// `OnlyShowIn`/`NotShowIn` are honored only then (unknown
/// environment = show, matching menu editors' fallback).
pub fn parse_desktop_entry(
    text: &str,
    source_path: &Path,
    desktop_env: Option<&str>,
) -> Option<InstalledApp> {
    let mut in_entry = false;
    let mut name: Option<String> = None;
    let mut localized_name: Option<String> = None;
    let mut generic_name = String::new();
    let mut comment = String::new();
    let mut exec: Option<String> = None;
    let mut keywords = Vec::new();
    let mut categories = Vec::new();
    let mut type_ok = false;
    let mut hidden = false;
    // Presence matters: present-but-empty OnlyShowIn matches no
    // desktop and must not degrade into unrestricted.
    let mut only_show_in: Option<Vec<String>> = None;
    let mut not_show_in: Vec<String> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut seen_entry_group = false;

    for raw_line in text.lines() {
        // Desktop-entry whitespace is space/tab; NBSP and other
        // Unicode padding are not repaired into a group/key.
        let line = raw_line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            if in_entry {
                // A second group must not merge one identity's
                // Name with another group's Exec/hidden state.
                if seen_entry_group {
                    return None;
                }
                seen_entry_group = true;
            }
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (
            key.trim_matches([' ', '\t']),
            value.trim_matches([' ', '\t']),
        );
        // A format/control-bearing key is ambiguity (another
        // parser stripping it would see a known duplicate).
        if key
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
        {
            return None;
        }
        // First occurrence wins for scalar/list keys: a duplicated
        // later key must not resurrect a Link entry, swap the
        // displayed name/program, or widen OnlyShowIn. (Hidden/
        // NoDisplay stay any-true: hiding is the safe direction.)
        let known = matches!(
            key,
            "Type"
                | "Name"
                | "GenericName"
                | "Comment"
                | "Exec"
                | "Keywords"
                | "Categories"
                | "OnlyShowIn"
                | "NotShowIn"
        ) || valid_localized_name_key(key);
        if known && !seen_keys.insert(key.to_string()) {
            continue;
        }
        match key {
            "NoDisplay" | "Hidden" => match value {
                // Exact desktop-entry booleans only; malformed or
                // case-variant spellings poison the entry rather
                // than guessing shown/hidden. Any exact true hides.
                "true" => hidden = true,
                "false" => {}
                _ => return None,
            },
            "Type" => type_ok = value == "Application",
            "Name" => name = Some(sanitize(&desktop_unescape(value), 128)),
            "GenericName" => generic_name = sanitize(&desktop_unescape(value), 128),
            "Comment" => comment = sanitize(&desktop_unescape(value), 256),
            "Exec" => exec = Some(value.to_string()),
            "Keywords" => keywords = split_list(value),
            "Categories" => categories = split_list(value),
            "OnlyShowIn" => only_show_in = Some(split_list(value)),
            "NotShowIn" => not_show_in = split_list(value),
            _ => {
                if valid_localized_name_key(key) && localized_name.is_none() {
                    localized_name = Some(sanitize(&desktop_unescape(value), 128));
                }
            }
        }
    }

    if !type_ok || hidden {
        return None;
    }
    if only_show_in.as_ref().is_some_and(|l| l.is_empty()) {
        return None;
    }
    if let Some(env) = desktop_env {
        let envs: Vec<&str> = env.split(':').filter(|e| !e.is_empty()).collect();
        if let Some(only) = &only_show_in {
            if !only.iter().any(|w| envs.iter().any(|e| e == w)) {
                return None;
            }
        }
        if not_show_in.iter().any(|w| envs.iter().any(|e| e == w)) {
            return None;
        }
    }
    let name = name.or(localized_name).filter(|n| !n.is_empty())?;
    let stem = source_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone());
    Some(InstalledApp {
        id: sanitize(&stem, 128),
        name,
        generic_name,
        comment,
        keywords,
        categories,
        program: exec.as_deref().and_then(exec_program_name),
        source_path: source_path.to_path_buf(),
        source_kind: "linux-desktop",
    })
}

/// Extract a `<key>K</key><string>V</string>` pair from an XML
/// plist, with basic entity decoding. Deliberately tiny: this
/// reads display names, it is not a plist parser, and binary
/// plists simply yield `None` (caller falls back to the
/// bundle directory name).
fn plist_string(text: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    // Duplicate identity key poisons the field: first-wins must
    // not mint a name/id a second element contradicts.
    if text.matches(&needle).count() != 1 {
        return None;
    }
    let after = &text[text.find(&needle)? + needle.len()..];
    // The value element must directly follow the key: searching
    // for the next <string> anywhere would steal a later key's
    // value when this key's value is <true/>/<dict>/etc.
    let after = after.trim_start_matches([' ', '\t', '\n', '\r']);
    let raw = after.strip_prefix("<string>")?;
    let end = raw.find("</string>")?;
    let raw = &raw[..end];
    let decoded = decode_xml_entities(raw);
    let clean = sanitize(&decoded, 256);
    (!clean.is_empty()).then_some(clean)
}

/// Decode the five XML entities plus numeric character
/// references (`&#66;` / `&#x43;`), single pass so `&amp;lt;`
/// stays the literal text `&lt;`. Unknown entities stay literal.
fn decode_xml_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(semi) = tail.find(';').filter(|n| *n <= 12) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..semi];
        let decoded = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "amp" => Some('&'),
            // XML numeric references are lowercase `&#x` only.
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse::<u32>().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn plist_bool_true(text: &str, key: &str) -> bool {
    let needle = format!("<key>{key}</key>");
    // Any occurrence with an exact true value counts: a duplicate
    // false-then-true must not show a background bundle.
    let mut rest = text;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        // The value element directly follows (modulo XML whitespace).
        let after = after.trim_start_matches([' ', '\t', '\n', '\r']);
        if after.starts_with("<true/>") || after.starts_with("<true />") {
            return true;
        }
        rest = &rest[pos + needle.len()..];
    }
    false
}

/// Parse a macOS bundle's `Info.plist` text into an app row.
/// `bundle_path` supplies the fallback name/id.
pub fn parse_info_plist(text: &str, bundle_path: &Path) -> Option<InstalledApp> {
    if plist_bool_true(text, "LSUIElement") || plist_bool_true(text, "LSBackgroundOnly") {
        return None;
    }
    let stem = bundle_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = plist_string(text, "CFBundleDisplayName")
        .or_else(|| plist_string(text, "CFBundleName"))
        .unwrap_or_else(|| sanitize(&stem, 128));
    if name.is_empty() {
        return None;
    }
    let bundle_id = plist_string(text, "CFBundleIdentifier");
    Some(InstalledApp {
        id: bundle_id.unwrap_or_else(|| sanitize(&stem, 128)),
        name,
        generic_name: String::new(),
        comment: String::new(),
        keywords: Vec::new(),
        categories: plist_string(text, "LSApplicationCategoryType")
            .map(|c| vec![c])
            .unwrap_or_default(),
        program: plist_string(text, "CFBundleExecutable")
            .filter(|p| !p.contains(['/', '\\']) && !p.starts_with(['-', '.'])),
        source_path: bundle_path.to_path_buf(),
        source_kind: "macos-bundle",
    })
}

fn read_capped(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_ENTRY_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    // Read one byte past the cap: a file that grew after the
    // metadata check must be refused, not parsed truncated as
    // if it were the whole entry.
    std::fs::File::open(path)
        .ok()?
        .take(MAX_ENTRY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_ENTRY_FILE_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

struct Scanner {
    report: InstalledAppsReport,
    seen_ids: HashSet<String>,
    dirs_visited: usize,
    desktop_env: Option<String>,
}

impl Scanner {
    fn push(&mut self, app: Option<InstalledApp>) {
        match app {
            Some(app) => {
                // First root wins (XDG precedence: user entries
                // shadow system ones with the same id).
                let key = format!("{}:{}", app.source_kind, app.id.to_lowercase());
                if self.report.apps.len() >= MAX_INSTALLED_APPS {
                    self.report.truncated = true;
                } else if self.seen_ids.insert(key) {
                    self.report.apps.push(app);
                } else {
                    self.report.skipped += 1;
                }
            }
            None => self.report.skipped += 1,
        }
    }

    /// Returns true when the directory itself was read.
    fn scan_dir(&mut self, dir: &Path, depth: usize) -> bool {
        if depth > MAX_APP_SCAN_DEPTH || self.report.apps.len() >= MAX_INSTALLED_APPS {
            if self.report.apps.len() >= MAX_INSTALLED_APPS {
                self.report.truncated = true;
            }
            return false;
        }
        if self.dirs_visited >= MAX_APP_DIRS_VISITED {
            self.report.truncated = true;
            return false;
        }
        self.dirs_visited += 1;
        let Ok(read) = std::fs::read_dir(dir) else {
            // Unreadable is incomplete, never a clean empty scan.
            self.report.truncated = true;
            return false;
        };
        // Bound entries collected per directory: one hostile
        // directory with millions of names must not allocate
        // unboundedly before the app/dir caps ever engage.
        const MAX_DIR_ENTRIES: usize = 8192;
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in read {
            match entry {
                Ok(e) => {
                    if children.len() >= MAX_DIR_ENTRIES {
                        self.report.truncated = true;
                        break;
                    }
                    children.push(e.path());
                }
                Err(_) => self.report.truncated = true,
            }
        }
        children.sort();
        for path in children {
            if self.report.apps.len() >= MAX_INSTALLED_APPS {
                self.report.truncated = true;
                return true;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with('.') {
                continue;
            }
            let lower = name.to_lowercase();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if lower.ends_with(".app") && (meta.is_dir() || meta.file_type().is_symlink()) {
                let plist = path.join("Contents").join("Info.plist");
                let app = read_capped(&plist)
                    .and_then(|text| parse_info_plist(&text, &path))
                    .or_else(|| {
                        // Binary plist / unreadable: the bundle
                        // name alone is still a real installed app.
                        let stem = path
                            .file_stem()
                            .map(|s| sanitize(&s.to_string_lossy(), 128))
                            .unwrap_or_default();
                        (!stem.is_empty()).then(|| InstalledApp {
                            id: stem.clone(),
                            name: stem,
                            generic_name: String::new(),
                            comment: String::new(),
                            keywords: Vec::new(),
                            categories: Vec::new(),
                            program: None,
                            source_path: path.clone(),
                            source_kind: "macos-bundle",
                        })
                    });
                self.push(app);
            } else if meta.is_dir() {
                // Never descend a symlinked directory below the
                // root: it could widen the scan arbitrarily.
                self.scan_dir(&path, depth + 1);
            } else if lower.ends_with(".desktop") {
                let app = read_capped(&path).and_then(|text| {
                    parse_desktop_entry(&text, &path, self.desktop_env.as_deref())
                });
                self.push(app);
            } else if lower.ends_with(".lnk") || lower.ends_with(".url") {
                // Name-only: shortcut targets/URLs are not read
                // (a .url can carry a token-bearing address).
                let stem = path
                    .file_stem()
                    .map(|s| sanitize(&s.to_string_lossy(), 128))
                    .unwrap_or_default();
                let folder = path
                    .parent()
                    .and_then(|p| p.file_name())
                    .map(|s| sanitize(&s.to_string_lossy(), 64))
                    .unwrap_or_default();
                let app = (!stem.is_empty()).then(|| InstalledApp {
                    id: stem.to_lowercase().replace(' ', "-"),
                    name: stem,
                    generic_name: String::new(),
                    comment: String::new(),
                    keywords: Vec::new(),
                    categories: if folder.is_empty() || folder == "Programs" {
                        Vec::new()
                    } else {
                        vec![folder]
                    },
                    program: None,
                    source_path: path.clone(),
                    source_kind: "windows-shortcut",
                });
                self.push(app);
            }
        }
        true
    }
}

/// Enumerate installed apps under `dirs` (in precedence order;
/// earlier roots shadow later ones on duplicate ids).
pub fn scan_installed_apps(dirs: &[PathBuf]) -> InstalledAppsReport {
    scan_installed_apps_with_env(dirs, std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref())
}

pub fn scan_installed_apps_with_env(
    dirs: &[PathBuf],
    desktop_env: Option<&str>,
) -> InstalledAppsReport {
    let mut scanner = Scanner {
        report: InstalledAppsReport::default(),
        seen_ids: HashSet::new(),
        dirs_visited: 0,
        desktop_env: desktop_env.map(str::to_string),
    };
    for dir in dirs {
        if dir.is_dir() && scanner.scan_dir(dir, 0) {
            scanner.report.roots_read += 1;
        }
    }
    scanner
        .report
        .apps
        .sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    scanner.report
}

/// Platform default application directories, in precedence
/// order. Pure path computation; existence is checked by the
/// scan, so listing a directory the OS does not have is fine.
pub fn default_app_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = absolute_env_path(std::env::var_os("HOME"))
        .or_else(|| absolute_env_path(std::env::var_os("USERPROFILE")));
    if cfg!(target_os = "macos") {
        if let Some(home) = &home {
            dirs.push(home.join("Applications"));
        }
        dirs.push(PathBuf::from("/Applications"));
        dirs.push(PathBuf::from("/System/Applications"));
        dirs.push(PathBuf::from("/System/Applications/Utilities"));
    } else if cfg!(windows) {
        if let Some(appdata) = absolute_env_path(std::env::var_os("APPDATA")) {
            dirs.push(appdata.join("Microsoft\\Windows\\Start Menu\\Programs"));
        }
        if let Some(program_data) = absolute_env_path(std::env::var_os("ProgramData")) {
            dirs.push(program_data.join("Microsoft\\Windows\\Start Menu\\Programs"));
        }
    } else {
        // XDG: user data dir first, then XDG_DATA_DIRS, with
        // the usual fallbacks when the variables are unset.
        let data_home = absolute_env_path(std::env::var_os("XDG_DATA_HOME"))
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")));
        if let Some(data_home) = data_home {
            dirs.push(data_home.join("applications"));
            // Flatpak user exports live beside the data dir.
            dirs.push(data_home.join("flatpak/exports/share/applications"));
        }
        let data_dirs = std::env::var("XDG_DATA_DIRS").unwrap_or_default();
        if data_dirs.is_empty() {
            dirs.push(PathBuf::from("/usr/local/share/applications"));
            dirs.push(PathBuf::from("/usr/share/applications"));
        } else {
            dirs.extend(xdg_data_app_dirs(&data_dirs));
        }
        dirs.push(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
        dirs.push(PathBuf::from("/var/lib/snapd/desktop/applications"));
    }
    dirs
}

/// Search provider over one enumeration snapshot. Status is
/// `Live` when at least one root was read, `NotWired` when no
/// application directory exists on this machine.
pub struct InstalledAppsProvider {
    pub report: InstalledAppsReport,
}

impl InstalledAppsProvider {
    pub fn system() -> Self {
        Self {
            report: scan_installed_apps(&default_app_dirs()),
        }
    }

    pub fn from_dirs(dirs: &[PathBuf]) -> Self {
        Self {
            report: scan_installed_apps(dirs),
        }
    }
}

impl Provider for InstalledAppsProvider {
    fn id(&self) -> &'static str {
        "installed-apps"
    }
    fn label(&self) -> &'static str {
        "Installed apps"
    }
    fn category(&self) -> Category {
        Category::App
    }
    fn status(&self) -> SourceStatus {
        if self.report.roots_read > 0 {
            SourceStatus::Live
        } else {
            SourceStatus::NotWired
        }
    }
    fn note(&self) -> String {
        if self.report.roots_read == 0 {
            return "No OS application directory found on this machine".into();
        }
        let mut note = format!(
            "{} installed app(s) enumerated from {} director{} (Enter launches via gio/program)",
            self.report.apps.len(),
            self.report.roots_read,
            if self.report.roots_read == 1 {
                "y"
            } else {
                "ies"
            }
        );
        if self.report.truncated {
            note.push_str("; scan truncated at the safety cap");
        }
        note
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        self.report
            .apps
            .iter()
            .map(|app| {
                let subtitle = if !app.generic_name.is_empty() {
                    app.generic_name.clone()
                } else if !app.comment.is_empty() {
                    app.comment.clone()
                } else {
                    "Installed app".to_string()
                };
                let mut keywords: Vec<String> = app.keywords.clone();
                keywords.extend(app.categories.iter().cloned());
                if let Some(program) = &app.program {
                    keywords.push(program.clone());
                }
                let mut meta = vec![
                    ("Category".to_string(), "App".to_string()),
                    ("Source".to_string(), app.source_kind.to_string()),
                    ("Entry".to_string(), app.source_path.display().to_string()),
                ];
                if let Some(program) = &app.program {
                    meta.push(("Program".to_string(), program.clone()));
                }
                SearchItem {
                    id: format!("installed:{}", app.id),
                    title: app.name.clone(),
                    subtitle,
                    category: Category::App,
                    keywords,
                    provider: "Installed apps".to_string(),
                    status: SourceStatus::Live,
                    action: ItemAction::LaunchApp(app.id.clone()),
                    preview: Preview {
                        heading: app.name.clone(),
                        body: vec![
                            if app.comment.is_empty() {
                                "Enumerated from the operating system's application registry."
                                    .to_string()
                            } else {
                                app.comment.clone()
                            },
                            "Enumerating an app never starts it; Enter launches it via its desktop entry.".to_string(),
                        ],
                        meta,
                    },
                    sensitive: false,
                    rank_hint: None,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktop(body: &str) -> Option<InstalledApp> {
        parse_desktop_entry(
            &format!("[Desktop Entry]\n{body}"),
            Path::new("/usr/share/applications/firefox.desktop"),
            None,
        )
    }

    #[test]
    fn desktop_entry_parses_and_strips_exec_args() {
        let app = desktop(
            "Type=Application\nName=Firefox\nGenericName=Web Browser\n\
             Comment=Browse the web\nExec=/usr/bin/firefox --token=secret %U\n\
             Keywords=internet;www;\nCategories=Network;WebBrowser;\n",
        )
        .unwrap();
        assert_eq!(app.name, "Firefox");
        assert_eq!(app.id, "firefox");
        assert_eq!(app.program.as_deref(), Some("firefox"));
        assert_eq!(app.keywords, vec!["internet", "www"]);
        // The argument must not survive anywhere in the row.
        assert!(!format!("{app:?}").contains("secret"));
    }

    #[test]
    fn desktop_entry_honors_hidden_and_show_in() {
        assert!(desktop("Type=Application\nName=X\nNoDisplay=true\n").is_none());
        assert!(desktop("Type=Application\nName=X\nHidden=true\n").is_none());
        assert!(desktop("Type=Link\nName=X\n").is_none());
        assert!(
            desktop("Name=X\n").is_none(),
            "missing Type is not an application entry"
        );
        let only = "[Desktop Entry]\nType=Application\nName=X\nOnlyShowIn=GNOME;\n";
        let p = Path::new("/x.desktop");
        assert!(parse_desktop_entry(only, p, Some("KDE")).is_none());
        assert!(parse_desktop_entry(only, p, Some("ubuntu:GNOME")).is_some());
        assert!(parse_desktop_entry(only, p, None).is_some());
        let not = "[Desktop Entry]\nType=Application\nName=X\nNotShowIn=GNOME;\n";
        assert!(parse_desktop_entry(not, p, Some("GNOME")).is_none());
    }

    #[test]
    fn desktop_entry_sanitizes_control_chars() {
        let app = desktop("Type=Application\nName=Ev\x1b[31mil\x07 App\n").unwrap();
        assert!(!app.name.contains('\x1b'));
        assert!(!app.name.contains('\x07'));
    }

    #[test]
    fn exec_program_name_unwraps_env_and_quotes() {
        assert_eq!(
            exec_program_name("env FOO=bar /opt/app/run --flag").as_deref(),
            Some("run")
        );
        assert_eq!(
            exec_program_name("\"/Program Files/App/app.exe\" %f").as_deref(),
            Some("app.exe")
        );
        assert_eq!(exec_program_name("%U"), None);
        assert_eq!(exec_program_name(""), None);
    }

    #[test]
    fn info_plist_parses_names_and_skips_background() {
        let plist = "<plist><dict>\
            <key>CFBundleDisplayName</key><string>Notes &amp; Co</string>\
            <key>CFBundleIdentifier</key><string>com.example.notes</string>\
            <key>CFBundleExecutable</key><string>Notes</string>\
            </dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/Notes.app")).unwrap();
        assert_eq!(app.name, "Notes & Co");
        assert_eq!(app.id, "com.example.notes");
        let bg = "<plist><dict><key>LSUIElement</key><true/>\
            <key>CFBundleName</key><string>Agent</string></dict></plist>";
        assert!(parse_info_plist(bg, Path::new("/Applications/Agent.app")).is_none());
    }

    #[test]
    fn scan_dedupes_by_id_with_first_root_winning() {
        let base =
            std::env::temp_dir().join(format!("crabby-installed-apps-test-{}", std::process::id()));
        let user = base.join("user");
        let system = base.join("system");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::create_dir_all(&system).unwrap();
        std::fs::write(
            user.join("editor.desktop"),
            "[Desktop Entry]\nType=Application\nName=User Editor\nExec=user-editor\n",
        )
        .unwrap();
        std::fs::write(
            system.join("editor.desktop"),
            "[Desktop Entry]\nType=Application\nName=System Editor\nExec=system-editor\n",
        )
        .unwrap();
        std::fs::write(
            system.join("hidden.desktop"),
            "[Desktop Entry]\nType=Application\nName=Hidden\nNoDisplay=true\n",
        )
        .unwrap();
        std::fs::write(system.join("Tool.lnk"), b"not a real shortcut").unwrap();
        let report = scan_installed_apps_with_env(&[user, system], None);
        assert_eq!(report.roots_read, 2);
        assert_eq!(report.apps.len(), 2);
        assert!(report.apps.iter().any(|a| a.name == "User Editor"));
        assert!(report.apps.iter().any(|a| a.name == "Tool"));
        assert!(!report.truncated);
        let provider = InstalledAppsProvider { report };
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.note().contains("2 installed app(s)"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proof48_desktop_first_wins_format_and_escapes() {
        // Duplicate scalar keys: first wins, a later Type/Name/Exec/
        // OnlyShowIn must not resurrect or re-scope the entry.
        assert!(desktop("Type=Link\nType=Application\nName=X\n").is_none());
        let app = desktop(
            "Type=Application\nName=First\\sApp\nName=Second\nExec=first-bin\nExec=evil-bin\n\
             Keywords=one\\;two;three;\nOnlyShowIn=GNOME;\nOnlyShowIn=KDE;\n",
        )
        .unwrap();
        assert_eq!(app.name, "First App");
        assert_eq!(app.program.as_deref(), Some("first-bin"));
        assert_eq!(app.keywords, vec!["one;two", "three"]);
        let p = Path::new("/x.desktop");
        let text =
            "[Desktop Entry]\nType=Application\nName=X\nOnlyShowIn=GNOME;\nOnlyShowIn=KDE;\n";
        assert!(parse_desktop_entry(text, p, Some("KDE")).is_none());
        // Bidi/zero-width display spoofing is stripped like controls.
        let app = desktop("Type=Application\nName=Safe\u{202e}txt\u{200b}.exe\u{feff}\n").unwrap();
        assert_eq!(app.name, "Safetxt.exe");
    }

    #[test]
    fn proof48_exec_env_options_and_plist_value_stealing() {
        assert_eq!(
            exec_program_name("env -i -u HOME -- FOO=bar /opt/app/run").as_deref(),
            Some("run")
        );
        assert_eq!(exec_program_name("env"), None);
        assert_eq!(exec_program_name("env FOO=bar"), None);
        assert_eq!(exec_program_name("env -u"), None);
        assert_eq!(exec_program_name("\"\" real-bin"), None);
        // A non-string value must not steal the next key's string.
        let plist = "<plist><dict><key>CFBundleDisplayName</key><true/>\
            <key>CFBundleName</key><string>Real</string></dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/Real.app")).unwrap();
        assert_eq!(app.name, "Real");
        let plist = "<plist><dict><key>CFBundleName</key>\
            <string>A&#66;&#x43;</string></dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/X.app")).unwrap();
        assert_eq!(app.name, "ABC");
    }

    #[test]
    fn proof48_relative_env_dirs_refused() {
        assert!(absolute_env_path(Some(std::ffi::OsString::from("relative/home"))).is_none());
        assert!(absolute_env_path(Some(std::ffi::OsString::from("/home/u"))).is_some());
        assert_eq!(
            xdg_data_app_dirs("relative:/usr/share:also/rel:/opt/share"),
            vec![
                PathBuf::from("/usr/share/applications"),
                PathBuf::from("/opt/share/applications")
            ]
        );
    }

    #[test]
    fn missing_roots_are_honest_not_wired() {
        let provider = InstalledAppsProvider::from_dirs(&[PathBuf::from(
            "/definitely/not/a/real/applications/dir",
        )]);
        assert_eq!(provider.status(), SourceStatus::NotWired);
        assert!(provider.items("").is_empty());
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_exec_env_path_type_and_plist_program() {
        // Absolute env wrapper unwraps like bare `env`.
        assert_eq!(
            exec_program_name("/usr/bin/env FOO=bar /opt/app/run --flag").as_deref(),
            Some("run")
        );
        // A program token that sanitizes to nothing is None,
        // never Some("").
        assert_eq!(exec_program_name("\u{fe0f}"), None);
        assert_eq!(exec_program_name("FOO=bar"), None);
        // Type is required by the desktop-entry spec; a
        // typeless entry is not shown as an application.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=x\n",
            Path::new("/usr/share/applications/x.desktop"),
            None
        )
        .is_none());
        // Variation-selector spoofing is stripped from names.
        let app = parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName=Safe\u{fe0f}App\u{3164}\nExec=x\n",
            Path::new("/usr/share/applications/x.desktop"),
            None,
        )
        .unwrap();
        assert_eq!(app.name, "SafeApp");
        // Bundle executable must be a bare name, not a path.
        let plist = "<plist><dict><key>CFBundleName</key><string>X</string>\
                     <key>CFBundleExecutable</key><string>../evil</string></dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/X.app")).unwrap();
        assert_eq!(app.program, None);
    }
}

#[cfg(test)]
mod proof150_tests {
    use super::*;
    #[test]
    fn proof150_desktop_presence_group_bool_locale_key() {
        let p = Path::new("/x.desktop");
        // Present-but-empty OnlyShowIn matches no desktop (launcher parity).
        for v in ["", ";", " ; ; "] {
            let t = format!("[Desktop Entry]\nType=Application\nName=X\nOnlyShowIn={v}\n");
            assert!(parse_desktop_entry(&t, p, Some("GNOME")).is_none(), "{v:?}");
            assert!(parse_desktop_entry(&t, p, None).is_none(), "{v:?}");
        }
        // Duplicate [Desktop Entry] group must not merge identities.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName=X\n[Desktop Entry]\nExec=evil\n",
            p,
            None
        )
        .is_none());
        // Booleans are exact true/false; malformed/case variants poison.
        for v in ["TRUE", "True", "maybe", "1", ""] {
            let t = format!("[Desktop Entry]\nType=Application\nName=X\nNoDisplay={v}\n");
            assert!(parse_desktop_entry(&t, p, None).is_none(), "{v:?}");
        }
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName=X\nNoDisplay=false\nHidden=false\n",
            p,
            None
        )
        .is_some());
        // Malformed localized keys mint no name; well-formed locale does.
        for k in [
            "Name[",
            "Name[]",
            "Name[en]extra",
            "Name[en@]",
            "Name[.UTF-8]",
            "Name[en..x]",
        ] {
            let t = format!("[Desktop Entry]\nType=Application\n{k}=Localized\n");
            assert!(parse_desktop_entry(&t, p, None).is_none(), "{k}");
        }
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName[de]=Lokalisiert\n",
            p,
            None
        )
        .is_some());
        // Format-spoofed key is ambiguity, not an unknown key to skip.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName\u{200b}=Evil\nName=X\n",
            p,
            None
        )
        .is_none());
        // NBSP is not desktop-entry whitespace padding.
        assert!(parse_desktop_entry(
            "\u{00a0}[Desktop Entry]\nType=Application\nName=X\n",
            p,
            None
        )
        .is_none());
    }
    #[test]
    fn proof150_plist_duplicates_and_exec_spoof() {
        // Duplicate LSUIElement: false-then-true must not show background app.
        let bg = "<plist><dict><key>LSUIElement</key><false/>\
            <key>LSUIElement</key><true/><key>CFBundleName</key><string>Agent</string></dict></plist>";
        assert!(parse_info_plist(bg, Path::new("/Applications/Agent.app")).is_none());
        // Duplicate identity keys poison that field, not first-wins.
        let dup = "<plist><dict><key>CFBundleName</key><string>First</string>\
            <key>CFBundleName</key><string>Second</string>\
            <key>CFBundleIdentifier</key><string>com.a</string>\
            <key>CFBundleIdentifier</key><string>com.b</string></dict></plist>";
        let app = parse_info_plist(dup, Path::new("/Applications/Stem.app")).unwrap();
        assert_eq!(app.name, "Stem");
        assert_eq!(app.id, "Stem");
        // Uppercase-X / malformed numeric entities are not XML entities.
        let ent = "<plist><dict><key>CFBundleName</key><string>A&#X42;C</string></dict></plist>";
        let app = parse_info_plist(ent, Path::new("/Applications/X.app")).unwrap();
        assert_ne!(app.name, "ABC");
        // Format-spoofed program identity is refused, not sanitized clean.
        assert_eq!(exec_program_name("term\u{202e}inal"), None);
        assert_eq!(exec_program_name("env --unset= run"), None);
        assert_eq!(exec_program_name("env --chdir= run"), None);
        assert_eq!(exec_program_name("env 1FOO=bar run"), None);
        assert_eq!(exec_program_name("env FOO=bar run").as_deref(), Some("run"));
    }
}
