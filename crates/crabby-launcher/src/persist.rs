//! Launcher preferences: Start-menu style, pinned order and
//! usage history, in a strict line-oriented store with guarded
//! atomic save (bounded no-follow load; unpredictable
//! create-new 0600 temp, fsync, rename, directory fsync;
//! symlinked parents refused), following the login/lock +
//! notifications/widgets patterns. App ids are validated
//! (bounded, no whitespace/control/comma) on both load and
//! serialize so an id can never inject extra store records.
//!
//! Format (one record per line, `#` comments allowed):
//! ```text
//! crabby-launcher 1
//! style windows|linux|crabby
//! pin <app-id>
//! usage <app-id> <launches> <last-launched-unix>
//! group\t<escaped name>\t<app-id,app-id,...>   (pin groups)
//! ```
//! Unknown lines are ignored on load (forward compatibility);
//! a bad header is an error.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::registry::{Registry, Usage};
use crate::start::StartLayout;

pub const MAX_STORE_BYTES: usize = 1024 * 1024;
pub const MAX_PINS: usize = 512;
pub const MAX_USAGE_ROWS: usize = 2048;
pub const MAX_ID_CHARS: usize = 256;
const MAX_STORE_LINES: usize = 8192;

/// An app id that is safe to write as one whitespace-delimited
/// field (and inside a comma-joined pin-group line): bounded,
/// no whitespace, control, comma, or bidi-override characters.
pub fn clean_app_id(id: &str) -> Option<String> {
    let ok = !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && !id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ',' || crate::is_format_spoof(c));
    ok.then(|| id.to_string())
}

/// Canonical decimal as `serialize` writes it: no sign on
/// unsigned, no `+`, no leading zeros, no `-0`.
fn canon_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn canon_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

fn cleaned_layout(layout: &StartLayout) -> StartLayout {
    let mut out = StartLayout::new();
    let mut seen_ids: Vec<String> = Vec::new();
    for group in &layout.groups {
        if out.groups.len() >= crate::start::MAX_PIN_GROUPS {
            break;
        }
        let name = group.name.trim_matches(' ');
        if name.is_empty()
            || name.chars().count() > crate::start::MAX_GROUP_NAME_CHARS
            || name.chars().any(|c| {
                c.is_control() || (c.is_whitespace() && c != ' ') || crate::is_format_spoof(c)
            })
            || out.groups.iter().any(|g| g.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let mut app_ids = Vec::new();
        for id in &group.app_ids {
            if seen_ids.len() >= MAX_PINS {
                break;
            }
            if let Some(id) = clean_app_id(id) {
                if !seen_ids.contains(&id) {
                    seen_ids.push(id.clone());
                    app_ids.push(id);
                }
            }
        }
        out.groups.push(crate::start::PinGroup {
            name: name.to_string(),
            app_ids,
        });
    }
    out
}

/// Customizable Start-menu presentation. The default follows
/// the host OS convention (Windows style on Windows, Linux
/// style elsewhere); the Crabby crab style is always available
/// as an explicit choice. The Start button glyph follows the
/// style: four panes, app grid, or the crab mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartStyle {
    Windows,
    Linux,
    Crabby,
}

impl StartStyle {
    pub const ALL: [StartStyle; 3] = [StartStyle::Windows, StartStyle::Linux, StartStyle::Crabby];

    pub fn label(self) -> &'static str {
        match self {
            StartStyle::Windows => "Windows",
            StartStyle::Linux => "Linux",
            StartStyle::Crabby => "Crabby",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            StartStyle::Windows => "windows",
            StartStyle::Linux => "linux",
            StartStyle::Crabby => "crabby",
        }
    }

    pub fn from_slug(s: &str) -> Option<StartStyle> {
        match s {
            "windows" => Some(StartStyle::Windows),
            "linux" => Some(StartStyle::Linux),
            "crabby" => Some(StartStyle::Crabby),
            _ => None,
        }
    }

    /// Host-convention default: Windows style on Windows, Linux
    /// style on Linux and other Unix. Crabby is opt-in.
    pub fn host_default() -> StartStyle {
        if cfg!(target_os = "windows") {
            StartStyle::Windows
        } else {
            StartStyle::Linux
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            StartStyle::Windows => "Pinned tiles with Recommended and All apps",
            StartStyle::Linux => "Category sidebar with an app grid",
            StartStyle::Crabby => "Crab header with pinned, frequent and all apps",
        }
    }
}

/// Persisted launcher state.
#[derive(Clone, Debug, PartialEq)]
pub struct LauncherPrefs {
    pub style: StartStyle,
    pub pinned: Vec<String>,
    pub usage: Vec<(String, Usage)>,
    /// Start pin groups (folders); pruned against `pinned`
    /// on apply so stale groups cannot resurrect unpinned apps.
    pub layout: StartLayout,
}

impl Default for LauncherPrefs {
    fn default() -> Self {
        Self {
            style: StartStyle::host_default(),
            pinned: Vec::new(),
            usage: Vec::new(),
            layout: StartLayout::new(),
        }
    }
}

impl LauncherPrefs {
    /// Snapshot prefs from a live registry (no pin groups;
    /// callers holding a layout must use
    /// [`LauncherPrefs::from_registry_with_layout`] or the
    /// loaded groups would be erased on the next save).
    pub fn from_registry(style: StartStyle, reg: &Registry) -> Self {
        Self::from_registry_with_layout(style, reg, StartLayout::new())
    }

    /// Snapshot prefs including the pin-group layout, so a
    /// loaded layout round-trips through save unchanged.
    pub fn from_registry_with_layout(
        style: StartStyle,
        reg: &Registry,
        layout: StartLayout,
    ) -> Self {
        Self {
            style,
            pinned: reg.pinned.clone(),
            usage: reg.usage.iter().map(|(id, u)| (id.clone(), *u)).collect(),
            layout,
        }
    }

    /// Apply to a registry. Pinned/usage ids that no longer
    /// resolve are kept in the prefs file but skipped here, so
    /// reinstalling an app restores its pin.
    pub fn apply_to(&self, reg: &mut Registry) {
        // The saved set replaces the registry's, including when
        // it is empty: a profile with every app unpinned must
        // not resurrect the default pins on load. Duplicate
        // rows collapse, unresolved ids are skipped (they stay
        // in the prefs value for a future reinstall).
        let mut pinned: Vec<String> = Vec::new();
        for id in &self.pinned {
            if pinned.len() >= MAX_PINS {
                break;
            }
            if reg.get(id).is_some() && !pinned.contains(id) {
                pinned.push(id.clone());
            }
        }
        reg.pinned = pinned;
        reg.usage.clear();
        for (id, u) in &self.usage {
            if reg.get(id).is_some() {
                reg.usage.insert(id.clone(), *u);
            }
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-launcher 1\n");
        out.push_str(&format!("style {}\n", self.style.slug()));
        let mut written_pins: Vec<String> = Vec::new();
        for id in &self.pinned {
            if written_pins.len() >= MAX_PINS {
                break;
            }
            if let Some(id) = clean_app_id(id) {
                if !written_pins.contains(&id) {
                    out.push_str(&format!("pin {id}\n"));
                    written_pins.push(id);
                }
            }
        }
        let mut written_usage: Vec<String> = Vec::new();
        for (id, u) in &self.usage {
            if written_usage.len() >= MAX_USAGE_ROWS {
                break;
            }
            if let Some(id) = clean_app_id(id) {
                if !written_usage.contains(&id) {
                    out.push_str(&format!(
                        "usage {id} {} {}\n",
                        u.launches, u.last_launched_unix
                    ));
                    written_usage.push(id);
                }
            }
        }
        out.push_str(&cleaned_layout(&self.layout).serialize_lines());
        out
    }

    pub fn deserialize(text: &str) -> Result<LauncherPrefs, String> {
        if text.len() > MAX_STORE_BYTES {
            return Err(format!(
                "launcher store too large ({} bytes, limit {MAX_STORE_BYTES})",
                text.len()
            ));
        }
        let mut prefs = LauncherPrefs::default();
        let mut saw_header = false;
        let mut saw_style = false;
        let mut line_count = 0usize;
        // split('\n'), not lines(): lines() silently strips a
        // trailing CR, repairing CRLF into the writer grammar
        // (proof155).
        for raw in text.split('\n') {
            line_count += 1;
            if line_count > MAX_STORE_LINES {
                return Err(format!(
                    "launcher store too many lines (limit {MAX_STORE_LINES})"
                ));
            }
            // Exact writer grammar: blank lines and `#` comments
            // at column 0 only; records are single-ASCII-space
            // fields with no indent/padding. Unicode/tab/doubled
            // separators are a second spelling, never repaired
            // into a record (proof137).
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            if !saw_header {
                if raw != "crabby-launcher 1" {
                    return Err("not a crabby-launcher store (header must come first)".into());
                }
                saw_header = true;
                continue;
            }
            if raw.starts_with("group\t") {
                if let Some(mut group) = StartLayout::parse_line(raw) {
                    let existing: Vec<String> = prefs
                        .layout
                        .groups
                        .iter()
                        .flat_map(|g| g.app_ids.clone())
                        .collect();
                    let mut kept: Vec<String> = Vec::new();
                    for id in &group.app_ids {
                        if existing.len() + kept.len() >= MAX_PINS {
                            break;
                        }
                        if let Some(id) = clean_app_id(id) {
                            if !existing.contains(&id) && !kept.contains(&id) {
                                kept.push(id);
                            }
                        }
                    }
                    group.app_ids = kept;
                    if prefs.layout.groups.len() < crate::start::MAX_PIN_GROUPS
                        && !prefs
                            .layout
                            .groups
                            .iter()
                            .any(|g| g.name.eq_ignore_ascii_case(&group.name))
                    {
                        prefs.layout.groups.push(group);
                    }
                }
                continue;
            }
            let parts: Vec<&str> = raw.split(' ').collect();
            if parts.iter().any(|f| f.is_empty()) {
                continue; // doubled/leading/trailing space
            }
            match parts[0] {
                "crabby-launcher" => {
                    return Err("duplicate launcher store header".into());
                }
                // Known records: exact field count, canonical
                // numbers; anything else is ignored, never
                // partially applied.
                "style" if parts.len() == 2 => {
                    // First style record wins; a spliced second
                    // style must not silently override it.
                    if !saw_style {
                        saw_style = true;
                        // Exact slug only in the store: CLI
                        // aliases/case (win/LINUX/crab) are a
                        // second spelling the writer never
                        // emits (proof155).
                        prefs.style = match parts[1] {
                            "windows" => StartStyle::Windows,
                            "linux" => StartStyle::Linux,
                            "crabby" => StartStyle::Crabby,
                            _ => prefs.style,
                        };
                    }
                }
                "pin" if parts.len() == 2 => {
                    if let Some(id) = clean_app_id(parts[1]) {
                        if prefs.pinned.len() < MAX_PINS && !prefs.pinned.iter().any(|p| p == &id) {
                            prefs.pinned.push(id);
                        }
                    }
                }
                "usage" if parts.len() == 4 => {
                    if let (Some(id), Some(launches), Some(last)) = (
                        clean_app_id(parts[1]),
                        canon_u32(parts[2]),
                        canon_i64(parts[3]),
                    ) {
                        if let Some(row) = prefs.usage.iter_mut().find(|(u, _)| u == &id) {
                            row.1 = Usage {
                                launches,
                                last_launched_unix: last,
                            };
                        } else if prefs.usage.len() < MAX_USAGE_ROWS {
                            prefs.usage.push((
                                id,
                                Usage {
                                    launches,
                                    last_launched_unix: last,
                                },
                            ));
                        }
                    }
                }
                // Unknown record: ignore for forward compatibility.
                _ => {}
            }
        }
        if !saw_header {
            return Err("not a crabby-launcher store (missing header)".into());
        }
        Ok(prefs)
    }
}

/// Where prefs live when no `--store`/env is given:
/// `$XDG_CONFIG_HOME/crabby/launcher.txt` or
/// `~/.config/crabby/launcher.txt` on Linux, Application
/// Support on macOS, `%APPDATA%\Crabby\` on Windows. Absolute
/// bases only; `None` when no usable base is known.
pub fn default_store_path() -> Option<PathBuf> {
    default_store_path_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::consts::OS,
    )
}

/// Pure core of [`default_store_path`] (widgets pattern).
pub fn default_store_path_from(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    let usable = |p: &PathBuf| {
        let text = p.to_string_lossy();
        if text.is_empty() {
            return false;
        }
        if os == "windows" {
            // Local drive paths only: a UNC base would put the
            // prefs store on a network share.
            let b = text.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
        } else {
            text.starts_with('/') && !text.starts_with("//")
        }
    };
    let dir = match os {
        "windows" => appdata.filter(|p| usable(p))?.join("Crabby"),
        "macos" => home
            .filter(|p| usable(p))?
            .join("Library/Application Support/Crabby"),
        _ => match xdg_config_home.filter(|p| usable(p)) {
            Some(x) => x.join("crabby"),
            None => home.filter(|p| usable(p))?.join(".config/crabby"),
        },
    };
    Some(dir.join("launcher.txt"))
}

/// Bounded, guarded read: no-follow/non-blocking open,
/// regular files only, cap checked from metadata before
/// allocating and again via `take(cap + 1)`.
fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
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
    let file = options
        .open(path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_STORE_BYTES as u64 {
        return Err(format!(
            "launcher store too large ({} bytes, limit {MAX_STORE_BYTES})",
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_STORE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if buf.len() > MAX_STORE_BYTES {
        return Err(format!(
            "launcher store too large (over {MAX_STORE_BYTES} bytes)"
        ));
    }
    Ok(buf)
}

fn check_parent_components(parent: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        let Ok(md) = std::fs::symlink_metadata(&cur) else {
            continue;
        };
        if md.file_type().is_symlink() {
            let exempt = matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                && std::fs::read_link(&cur)
                    .map(|t| {
                        matches!(
                            t.to_str(),
                            Some("private/tmp" | "private/var" | "private/etc")
                        )
                    })
                    .unwrap_or(false);
            if exempt {
                continue;
            }
            return Err(format!(
                "store directory component is a symlink: {}",
                cur.display()
            ));
        }
        if !md.is_dir() {
            return Err(format!(
                "store directory component is not a directory: {}",
                cur.display()
            ));
        }
    }
    Ok(())
}

/// Load prefs from `path`. A missing file is an error the caller
/// treats as "fresh profile".
pub fn load_prefs(path: &Path) -> Result<LauncherPrefs, String> {
    let bytes = read_bounded(path)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    LauncherPrefs::deserialize(&text)
}

/// Save prefs atomically: unpredictable create-new temp (0600
/// on Unix), fsync, rename, directory fsync. A pre-planted
/// symlink at a predictable temp name is never followed.
pub fn save_prefs(prefs: &LauncherPrefs, path: &Path) -> Result<(), String> {
    let text = prefs.serialize();
    if text.len() > MAX_STORE_BYTES {
        return Err(format!(
            "serialized store exceeds {MAX_STORE_BYTES} byte cap; not writing {}",
            path.display()
        ));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        check_parent_components(parent)?;
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        check_parent_components(parent)?;
    }
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "launcher".into());
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut last_err = String::new();
    for attempt in 0..16u32 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{stem}.tmp-{}-{nonce}-{seq}-{attempt}", std::process::id());
        let tmp = parent
            .map(|p| p.join(&tmp_name))
            .unwrap_or_else(|| PathBuf::from(&tmp_name));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let write = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("could not write {}: {e}", tmp.display()));
                }
                std::fs::rename(&tmp, path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    format!("could not save {}: {e}", path.display())
                })?;
                #[cfg(unix)]
                if let Some(dir) = parent {
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => return Err(format!("could not write {}: {e}", tmp.display())),
        }
    }
    Err(format!("could not create temp store file: {last_err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_roundtrip_and_apply() {
        let mut reg = Registry::with_suite();
        reg.record_launch("suite:clock", 1_797_372_330);
        reg.record_launch("suite:clock", 1_797_372_400);
        let prefs = LauncherPrefs::from_registry(StartStyle::Crabby, &reg);
        let text = prefs.serialize();
        let back = LauncherPrefs::deserialize(&text).unwrap();
        assert_eq!(back, prefs);

        let mut reg2 = Registry::with_suite();
        reg2.pinned.clear();
        back.apply_to(&mut reg2);
        assert_eq!(reg2.pinned, reg.pinned);
        assert_eq!(reg2.usage["suite:clock"].launches, 2);

        // Bad header / version refused; unknown lines ignored.
        assert!(LauncherPrefs::deserialize("style linux\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher 99\n").is_err());
        let ok = LauncherPrefs::deserialize(
            "crabby-launcher 1\nfuture-record x y\nstyle crabby\npin suite:files\npin suite:files\n",
        )
        .unwrap();
        assert_eq!(ok.style, StartStyle::Crabby);
        assert_eq!(ok.pinned, vec!["suite:files"]);
    }

    #[test]
    fn start_style_slugs() {
        for style in StartStyle::ALL {
            assert_eq!(StartStyle::from_slug(style.slug()), Some(style));
        }
        assert_eq!(StartStyle::from_slug("crab"), None); // proof170: exact slug only
        assert_eq!(StartStyle::from_slug("nope"), None);
        // Host default is a convention style, never Crabby.
        assert_ne!(StartStyle::host_default(), StartStyle::Crabby);
    }

    #[test]
    fn layout_roundtrips_through_prefs_and_save_snapshot() {
        let mut reg = Registry::with_suite();
        let mut layout = StartLayout::new();
        let work = layout.create_group("Work").unwrap();
        layout.move_app("suite:files", Some(work)).unwrap();
        let prefs =
            LauncherPrefs::from_registry_with_layout(StartStyle::Linux, &reg, layout.clone());
        let back = LauncherPrefs::deserialize(&prefs.serialize()).unwrap();
        assert_eq!(back.layout, layout, "loaded layout must not be erased");
        // Re-snapshotting with the loaded layout keeps it.
        back.apply_to(&mut reg);
        let again = LauncherPrefs::from_registry_with_layout(back.style, &reg, back.layout.clone());
        assert_eq!(
            LauncherPrefs::deserialize(&again.serialize())
                .unwrap()
                .layout,
            layout
        );
    }

    #[test]
    fn hostile_ids_capped_and_cannot_inject() {
        let mut text = String::from("crabby-launcher 1\n");
        for i in 0..MAX_PINS + 10 {
            text.push_str(&format!("pin app:{i}\n"));
        }
        for i in 0..MAX_USAGE_ROWS + 10 {
            text.push_str(&format!("usage app:{i} 1 100\n"));
        }
        text.push_str(&format!("pin {}\n", "x".repeat(MAX_ID_CHARS + 1)));
        text.push_str("usage app:0 9 200\n"); // duplicate: last wins
        let prefs = LauncherPrefs::deserialize(&text).unwrap();
        assert_eq!(prefs.pinned.len(), MAX_PINS);
        assert_eq!(prefs.usage.len(), MAX_USAGE_ROWS);
        assert_eq!(prefs.usage[0].1.launches, 9);
        // Serialize-side injection: newline/space/comma ids dropped.
        let mut prefs = LauncherPrefs::default();
        prefs.pinned = vec![
            "ok:app".into(),
            "evil\npin hacked".into(),
            "has space".into(),
            "has,comma".into(),
            "ctl\u{1b}[31m".into(),
            "bidi\u{202e}app".into(),
        ];
        prefs.usage = vec![("evil\nusage x 1 1".into(), Usage::default())];
        let text = prefs.serialize();
        assert_eq!(text.matches("\npin ").count(), 1, "{text}");
        assert!(!text.contains("hacked"), "{text}");
        assert_eq!(
            LauncherPrefs::deserialize(&text).unwrap().pinned,
            vec!["ok:app"]
        );
        assert!(LauncherPrefs::deserialize(&"x".repeat(MAX_STORE_BYTES + 1)).is_err());
    }

    #[test]
    fn proof41_header_exact_fields_canonical_and_format_ids() {
        // Records before the header, a duplicate header, and a
        // header with trailing fields are not a store we wrote.
        assert!(LauncherPrefs::deserialize("pin a\ncrabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("group\tG\ta\ncrabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher 1\ncrabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher 1 junk\n").is_err());
        let prefs = LauncherPrefs::deserialize(
            "crabby-launcher 1\nstyle windows junk\npin good extra\npin ok\n\
             usage a +9 100\nusage b 009 100\nusage c 9 -0\nusage d 9 0100\n\
             usage e 9 100 extra\npin a\u{200b}b\npin a\u{2060}b\npin a\u{00ad}b\n",
        )
        .unwrap();
        assert_eq!(prefs.style, StartStyle::host_default());
        assert_eq!(prefs.pinned, vec!["ok"]);
        assert!(prefs.usage.is_empty(), "{:?}", prefs.usage);
        // Silent truncation past the line cap is false-complete.
        let mut big = String::from("crabby-launcher 1\n");
        for _ in 0..MAX_STORE_LINES {
            big.push_str("# filler\n");
        }
        assert!(LauncherPrefs::deserialize(&big).is_err());
    }

    #[test]
    fn default_store_path_absolute_only() {
        assert_eq!(
            default_store_path_from(Some(PathBuf::from("/xdg")), None, None, "linux"),
            Some(PathBuf::from("/xdg/crabby/launcher.txt"))
        );
        assert_eq!(
            default_store_path_from(
                Some(PathBuf::from("rel")),
                Some(PathBuf::from("rel")),
                None,
                "linux"
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn guarded_load_save_symlinks_fifo_oversize_mode() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-launcher-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        let victim = base.join("real/victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let path = base.join("real/launcher.txt");
        // Old predictable temp name planted as symlink.
        std::os::unix::fs::symlink(&victim, base.join("real/launcher.tmp")).unwrap();
        save_prefs(&LauncherPrefs::default(), &path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let link = base.join("link.txt");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load_prefs(&link).is_err(), "symlinked store not read");
        std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
        assert!(save_prefs(&LauncherPrefs::default(), &base.join("linkdir/new.txt")).is_err());
        assert!(!base.join("real/new.txt").exists());
        let fifo = base.join("fifo.txt");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            assert!(load_prefs(&fifo).is_err());
        }
        let big = base.join("big.txt");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_STORE_BYTES as u64 + 1).unwrap();
        drop(f);
        assert!(load_prefs(&big).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_apply_empty_pins_clears_and_dedupes() {
        // A saved profile with every app unpinned must not
        // resurrect the default pinned set on load.
        let mut reg = Registry::with_suite();
        assert!(!reg.pinned.is_empty());
        let prefs = LauncherPrefs {
            pinned: Vec::new(),
            ..LauncherPrefs::default()
        };
        prefs.apply_to(&mut reg);
        assert!(reg.pinned.is_empty(), "{:?}", reg.pinned);
        // Duplicate pins in a hand-edited prefs value collapse.
        let prefs = LauncherPrefs {
            pinned: vec![
                "suite:files".into(),
                "suite:files".into(),
                "suite:clock".into(),
            ],
            ..LauncherPrefs::default()
        };
        prefs.apply_to(&mut reg);
        assert_eq!(reg.pinned, vec!["suite:files", "suite:clock"]);
        // A network (UNC) config base is not a local store.
        assert_eq!(
            default_store_path_from(
                None,
                None,
                Some(PathBuf::from("\\\\server\\share\\roaming")),
                "windows"
            ),
            None
        );
        assert_eq!(
            default_store_path_from(
                None,
                None,
                Some(PathBuf::from("//server/share/roaming")),
                "windows"
            ),
            None
        );
    }
}

#[cfg(test)]
mod proof137_tests {
    use super::*;
    #[test]
    fn proof137_store_exact_ascii_grammar_and_dup_style() {
        // Writer emits single ASCII spaces, no indent. Unicode/
        // tab/doubled separators are a second spelling, not a
        // record this store wrote.
        assert!(LauncherPrefs::deserialize("\u{a0}crabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher\u{a0}1\n").is_err());
        assert!(LauncherPrefs::deserialize(" crabby-launcher 1\n").is_err());
        let prefs = LauncherPrefs::deserialize(
            "crabby-launcher 1\nstyle linux\nstyle windows\npin\tsuite:files\npin\u{a0}suite:clock\npin  suite:mail\n pin suite:notes\nusage suite:files  3 100\nusage suite:clock\t3\t100\npin suite:browser\n",
        )
        .unwrap();
        assert_eq!(prefs.style, StartStyle::Linux, "first style wins");
        assert_eq!(prefs.pinned, vec!["suite:browser"]);
        assert!(prefs.usage.is_empty(), "{:?}", prefs.usage);
    }
}

#[cfg(test)]
mod proof155_tests {
    use super::*;
    #[test]
    fn proof155_store_crlf_and_style_alias_not_repaired() {
        // Writer emits LF lines and the exact style slug; CRLF
        // (lines() silently strips CR) and CLI aliases/case are
        // second spellings, never repaired into records.
        assert!(LauncherPrefs::deserialize("crabby-launcher 1\r\nstyle linux\n").is_err());
        let prefs = LauncherPrefs::deserialize(
            "crabby-launcher 1\nstyle linux\r\npin suite:files\r\npin suite:clock\n",
        )
        .unwrap();
        assert_eq!(prefs.style, StartStyle::host_default());
        assert_eq!(prefs.pinned, vec!["suite:clock"]);
        for alias in ["win", "LINUX", "crab", "Windows"] {
            let prefs =
                LauncherPrefs::deserialize(&format!("crabby-launcher 1\nstyle {alias}\n")).unwrap();
            assert_eq!(prefs.style, StartStyle::host_default(), "{alias}");
        }
        let prefs = LauncherPrefs::deserialize("crabby-launcher 1\nstyle crabby\n").unwrap();
        assert_eq!(prefs.style, StartStyle::Crabby);
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_start_style_slug_exact() {
        for bad in ["win", "crab", "WINDOWS", " windows", "linux "] {
            assert_eq!(StartStyle::from_slug(bad), None, "{bad:?}");
        }
        for s in StartStyle::ALL {
            assert_eq!(StartStyle::from_slug(s.slug()), Some(s));
        }
    }
}
