//! Greeter remembered choices: last user, last session,
//! locale, keyboard and accessibility settings, persisted
//! across greeter restarts.
//!
//! A real greeter remembers who signed in last and with which
//! session/language; this preview rebuilt defaults every run.
//! This module stores exactly those non-credential choices.
//!
//! SECURITY: nothing here is a credential, a credential hint,
//! or derived from one. Usernames/session ids/locale codes
//! only, validated against the discovered lists on apply so a
//! stale or forged file cannot select a nonexistent user or
//! session (it falls back to defaults and says so).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Prefs files are tiny; anything larger is corrupt or forged
/// and parses as defaults instead of being read unbounded.
pub const MAX_PREFS_BYTES: u64 = 64 * 1024;
const MAX_VALUE_CHARS: usize = 128;

/// Where greeter prefs live by default:
/// `$XDG_CONFIG_HOME/crabby/login-prefs.txt` or
/// `~/.config/crabby/login-prefs.txt` on Linux, Application Support
/// on macOS, `%APPDATA%\Crabby\` on Windows. Absolute bases
/// only; `None` when no usable base is known (prefs then stay
/// session-only rather than landing in the cwd).
pub fn default_path() -> Option<PathBuf> {
    default_path_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::consts::OS,
    )
}

/// Pure core of [`default_path`] (widgets pattern).
pub fn default_path_from(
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
        if text
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
        {
            return false;
        }
        if os == "windows" {
            // Drive-absolute only: a UNC base would put greeter
            // prefs on a network share another host controls.
            let b = text.as_bytes();
            b.len() > 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
                && !text[3..]
                    .split(['\\', '/'])
                    .any(|part| part.is_empty() || part == "." || part == "..")
        } else {
            // Clean absolute only: root, `//`, trailing slash
            // and `.`/`..` detours are not a home/config base.
            text.len() > 1
                && text.starts_with('/')
                && text
                    .split('/')
                    .skip(1)
                    .all(|part| !part.is_empty() && part != "." && part != "..")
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
    Some(dir.join("login-prefs.txt"))
}

fn read_bounded(path: &Path) -> Option<String> {
    // No-follow, non-blocking open: a symlinked prefs file is
    // not read through (save replaces it by rename, so load
    // must not trust a target save would never write), and a
    // fifo at the prefs path refuses instead of blocking on
    // open. Defaults cover every refusal.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK raw values (no libc dep):
        // Linux/Android vs macOS/BSD, as in crabby-calendar.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A group/world-writable or foreign-owned prefs file
        // can preselect the user/session/locale/keyboard in
        // the greeter; treat it as absent and load safe
        // defaults, mirroring lock prefs. Save writes 0600
        // owner-only, so anything looser was not written by us.
        extern "C" {
            fn getuid() -> u32;
        }
        // SAFETY: getuid takes no arguments and cannot fail.
        let euid = unsafe { getuid() };
        if meta.mode() & 0o022 != 0 || meta.uid() != euid {
            return None;
        }
    }
    // Read cap+1 bytes so oversize is proven, not truncated
    // into a parseable prefix: anything larger than the cap
    // is corrupt or forged and loads as defaults whole.
    let mut buf = Vec::new();
    file.take(MAX_PREFS_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_PREFS_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Every existing component of `parent` must be a plain
/// directory: `create_dir_all` plus temp+rename below a
/// symlinked component would land the prefs inside the link
/// target, not where the spelled path says. macOS's own
/// /tmp, /var and /etc links to their canonical /private
/// targets are exempt so state under a runner temp dir keeps
/// working.
fn check_parent_components(parent: &Path) -> std::io::Result<()> {
    let mut cur = std::path::PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        let Ok(md) = std::fs::symlink_metadata(&cur) else {
            continue; // not created yet; create_dir_all makes it
        };
        if md.file_type().is_symlink() {
            if is_macos_canonical_link(&cur) {
                continue;
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("prefs directory component is a symlink: {}", cur.display()),
            ));
        }
        if !md.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "prefs directory component is not a directory: {}",
                    cur.display()
                ),
            ));
        }
    }
    Ok(())
}

fn is_macos_canonical_link(path: &Path) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/tmp"), Some("private/tmp"))
            | (Some("/var"), Some("private/var"))
            | (Some("/etc"), Some("private/etc"))
    )
}

/// Write via a fresh, exclusively-created temp file with an
/// unpredictable name in the same directory, then rename and
/// fsync the directory. A pre-planted symlink at any
/// predictable temp path is never followed, truncated, or
/// removed; the temp is 0600 on Unix.
pub(crate) fn save_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        check_parent_components(parent)?;
        std::fs::create_dir_all(parent)?;
        // Re-check after creation: a component swapped for a
        // symlink between the preflight and mkdir must not
        // redirect the temp+rename either.
        check_parent_components(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "prefs".into());
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut last_err = None;
    for attempt in 0..16u32 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{file_name}.tmp-{}-{nonce}-{seq}-{attempt}",
            std::process::id()
        );
        let tmp = parent
            .map(|p| p.join(&tmp_name))
            .unwrap_or_else(|| PathBuf::from(&tmp_name));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(mut file) => {
                let write_result = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if let Err(e) = write_result {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if let Err(e) = std::fs::rename(&tmp, path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                #[cfg(unix)]
                if let Some(dir) = parent {
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp prefs file exists")
    }))
}

/// A remembered value is only kept when it is a plausible
/// identifier: non-empty, bounded, no control or invisible
/// format characters (bidi overrides, zero-width, word joiner
/// and friends are name-spoofing kit, not identifier text).
fn clean_value(raw: &str) -> Option<String> {
    let value = unesc(raw)?;
    // Same spoof set as the credential/identity surfaces:
    // a narrower local list remembered invisibles (braille
    // blank, Khmer inherent, Hangul filler, NBSP) as identity.
    // Proof20 gap: musical format controls U+1D17B..=U+1D182
    // are not yet in the shared set.
    let hostile = |c: char| {
        c.is_control()
            || crabby_auth::is_format_spoof(c)
            || matches!(c, '\u{1d17b}'..='\u{1d182}' | '\u{e0080}'..='\u{e00ff}')
    };
    // Identifiers are exact: padded or path-shaped values
    // are not remembered choices the writer emits (proof19).
    if value.is_empty()
        || value.trim() != value
        || value.chars().count() > MAX_VALUE_CHARS
        || value.chars().any(hostile)
        || value
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        None
    } else {
        Some(value)
    }
}

use crate::model::{
    AccessibilitySettings, DesktopSession, LocalePicker, LoginUser, KEYBOARDS, LOCALES,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GreeterPrefs {
    pub last_user: Option<String>,
    pub last_session: Option<String>,
    pub locale_code: Option<String>,
    pub keyboard_code: Option<String>,
    pub accessibility: AccessibilitySettings,
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
}
/// Strict inverse of [`esc`]: only `%25`/`%09`/`%0A` decode.
/// `%2F`, lowercase `%0a`, `%zz`, or a stray `%` is not a
/// value this writer produced; preserving/decoding it would
/// remember a user/session identity nobody signed in with.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match (chars.next(), chars.next()) {
                (Some('2'), Some('5')) => out.push('%'),
                (Some('0'), Some('9')) => out.push('\t'),
                (Some('0'), Some('A')) => out.push('\n'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}
fn flag(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

impl GreeterPrefs {
    pub fn serialize(&self) -> String {
        let a = &self.accessibility;
        let mut out = String::from("crabby-greeter\t1\n");
        // Fields are public, so a directly-assigned oversize or
        // control-laden value must not produce an oversize or
        // line-injecting file: only values that would survive
        // `deserialize` are written at all.
        // Locale/keyboard are only written when the picker can
        // select them, matching what `deserialize` accepts.
        let locale = self
            .locale_code
            .clone()
            .filter(|c| LOCALES.iter().any(|l| l.code == c));
        let keyboard = self
            .keyboard_code
            .clone()
            .filter(|c| KEYBOARDS.iter().any(|k| k.code == c));
        for (key, value) in [
            ("user", &self.last_user),
            ("session", &self.last_session),
            ("locale", &locale),
            ("keyboard", &keyboard),
        ] {
            if let Some(v) = value.as_deref().and_then(|v| clean_value(&esc(v))) {
                out.push_str(&format!("{key}\t{}\n", esc(&v)));
            }
        }
        out.push_str(&format!(
            "a11y\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            flag(a.large_text),
            flag(a.high_contrast),
            flag(a.reduce_motion),
            flag(a.announcements),
            flag(a.screen_reader),
            flag(a.on_screen_keyboard),
            flag(a.magnifier)
        ));
        out
    }

    /// Exact writer grammar: header, the optional
    /// user/session/locale/keyboard rows in writer order (each
    /// at most once), then the a11y row, every row
    /// LF-terminated and nothing after. Locale/keyboard must
    /// be codes the picker can actually select. Any deviation
    /// — partial, CRLF, duplicated, reordered, padded or
    /// junk-tailed — loads defaults whole, so a forged file
    /// cannot preselect a user/session piecemeal.
    pub fn deserialize(text: &str) -> GreeterPrefs {
        let prefs = GreeterPrefs::default();
        if text.len() as u64 > MAX_PREFS_BYTES || !text.ends_with('\n') || text.contains('\r') {
            return prefs;
        }
        let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
        if lines.len() < 2 || lines.len() > 6 || lines[0] != "crabby-greeter\t1" {
            return prefs;
        }
        let mut prefs = GreeterPrefs::default();
        // Optional rows in writer order; `next` is the earliest
        // optional key still allowed, so duplicates and
        // reorderings refuse whole.
        let keys = ["user", "session", "locale", "keyboard"];
        let mut next = 0usize;
        for line in &lines[1..lines.len() - 1] {
            let Some((key, raw)) = line.split_once('\t') else {
                return GreeterPrefs::default();
            };
            if raw.contains('\t') {
                return GreeterPrefs::default();
            }
            let Some(pos) = keys.iter().position(|k| *k == key) else {
                return GreeterPrefs::default();
            };
            if pos < next {
                return GreeterPrefs::default();
            }
            next = pos + 1;
            let Some(value) = clean_value(raw).filter(|v| esc(v) == raw) else {
                return GreeterPrefs::default();
            };
            match key {
                "user" => prefs.last_user = Some(value),
                "session" => prefs.last_session = Some(value),
                "locale" if LOCALES.iter().any(|l| l.code == value) => {
                    prefs.locale_code = Some(value)
                }
                "keyboard" if KEYBOARDS.iter().any(|k| k.code == value) => {
                    prefs.keyboard_code = Some(value)
                }
                _ => return GreeterPrefs::default(),
            }
        }
        let a11y: Vec<&str> = lines[lines.len() - 1].split('\t').collect();
        if a11y.len() != 8
            || a11y[0] != "a11y"
            || a11y[1..].iter().any(|f| !matches!(*f, "0" | "1"))
        {
            return GreeterPrefs::default();
        }
        let b = |i: usize| a11y[i] == "1";
        prefs.accessibility = AccessibilitySettings {
            large_text: b(1),
            high_contrast: b(2),
            reduce_motion: b(3),
            announcements: b(4),
            screen_reader: b(5),
            on_screen_keyboard: b(6),
            magnifier: b(7),
        };
        prefs
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        save_atomic(path, &self.serialize())
    }

    pub fn load_from(path: &Path) -> GreeterPrefs {
        // Same parent discipline as save: a symlinked parent
        // component means the file read is not where the
        // spelled path says, so defaults win.
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if check_parent_components(parent).is_err() {
                return GreeterPrefs::default();
            }
        }
        read_bounded(path)
            .map(|t| GreeterPrefs::deserialize(&t))
            .unwrap_or_default()
    }

    /// Index of the remembered user in the discovered list,
    /// or 0. A remembered user who no longer exists never
    /// selects anyone else silently: index 0 is the documented
    /// fallback and `remembered_user_missing` reports it.
    pub fn user_index(&self, users: &[LoginUser]) -> usize {
        match &self.last_user {
            Some(name) => users.iter().position(|u| &u.username == name).unwrap_or(0),
            None => 0,
        }
    }
    pub fn remembered_user_missing(&self, users: &[LoginUser]) -> bool {
        match &self.last_user {
            Some(name) => !users.iter().any(|u| &u.username == name),
            None => false,
        }
    }
    pub fn session_index(&self, sessions: &[DesktopSession]) -> usize {
        match &self.last_session {
            Some(id) => sessions.iter().position(|s| &s.id == id).unwrap_or(0),
            None => 0,
        }
    }
    pub fn remembered_session_missing(&self, sessions: &[DesktopSession]) -> bool {
        match &self.last_session {
            Some(id) => !sessions.iter().any(|s| &s.id == id),
            None => false,
        }
    }

    /// Locale/keyboard picker from remembered codes, falling
    /// back per-field to defaults for unknown codes.
    pub fn locale_picker(&self) -> LocalePicker {
        let mut picker = LocalePicker::default();
        if let Some(code) = &self.locale_code {
            if let Some(i) = LOCALES.iter().position(|l| l.code == code) {
                picker.locale = i;
            }
        }
        if let Some(code) = &self.keyboard_code {
            if let Some(i) = KEYBOARDS.iter().position(|k| k.code == code) {
                picker.keyboard = i;
            }
        }
        picker
    }

    /// Record a successful sign-in choice (called by the
    /// session backend after real authentication; the preview
    /// never calls this on its own).
    pub fn record_sign_in(&mut self, user: &str, session: &str, picker: LocalePicker) {
        // Atomic: validate both identifiers before mutating
        // anything, so a bogus user cannot leave the old
        // user paired with a new session/locale.
        let (Some(user), Some(session)) = (clean_value(&esc(user)), clean_value(&esc(session)))
        else {
            return;
        };
        self.last_user = Some(user);
        self.last_session = Some(session);
        self.locale_code = Some(picker.locale().code.to_string());
        self.keyboard_code = Some(picker.keyboard().code.to_string());
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_record_sign_in_is_atomic_and_clean_value_spoof() {
        let mut prefs = GreeterPrefs {
            last_user: Some("alice".into()),
            last_session: Some("old".into()),
            ..GreeterPrefs::default()
        };
        let before = prefs.clone();
        prefs.record_sign_in("bad\u{202e}", "new-session", LocalePicker::default());
        assert_eq!(prefs, before);
        assert_eq!(
            GreeterPrefs::deserialize("crabby-greeter\t1\nuser\talice\u{206a}\n").last_user,
            None
        );
    }
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn prefs_round_trip_and_apply() {
        let users = sample_users();
        let sessions = sample_sessions();
        let mut prefs = GreeterPrefs::default();
        let mut picker = LocalePicker::default();
        picker.cycle_locale(true);
        picker.cycle_keyboard(true);
        prefs.record_sign_in(&users[0].username, &sessions[0].id, picker);
        prefs.accessibility.large_text = true;
        let back = GreeterPrefs::deserialize(&prefs.serialize());
        assert_eq!(back, prefs);
        assert_eq!(back.user_index(&users), 0);
        assert!(!back.remembered_user_missing(&users));
        assert_eq!(back.locale_picker(), picker);
    }

    #[test]
    fn stale_or_forged_prefs_fall_back_visibly() {
        let users = sample_users();
        let sessions = sample_sessions();
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\tghost\nsession\tno-such\nlocale\tde_DE.UTF-8\nkeyboard\tde\na11y\t0\t0\t0\t1\t0\t0\t0\n",
        );
        assert_eq!(prefs.user_index(&users), 0);
        assert!(prefs.remembered_user_missing(&users));
        assert!(prefs.remembered_session_missing(&sessions));
        assert_eq!(prefs.locale_picker().locale().code, "de_DE.UTF-8");
        // Unknown locale/keyboard codes are not writer grammar:
        // defaults whole, nothing preselected (proof154).
        assert_eq!(
            GreeterPrefs::deserialize(
                "crabby-greeter\t1\nuser\tghost\nlocale\txx_YY\na11y\t0\t0\t0\t1\t0\t0\t0\n"
            ),
            GreeterPrefs::default()
        );
        assert_eq!(GreeterPrefs::deserialize("junk"), GreeterPrefs::default());
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn forged_prefs_first_wins_and_values_are_bounded() {
        // Duplicated keys apply nothing: exact writer grammar
        // or defaults whole (proof154).
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\troshan\nuser\tghost\nsession\tbad%0Aname\nlocale\tde_DE.UTF-8\n",
        );
        assert_eq!(prefs, GreeterPrefs::default());
        let long = format!("crabby-greeter\t1\nuser\t{}\n", "x".repeat(500));
        assert_eq!(GreeterPrefs::deserialize(&long).last_user, None);
        // Garbage a11y flags keep defaults whole (announcements on).
        let prefs =
            GreeterPrefs::deserialize("crabby-greeter\t1\na11y\t1\t1\t1\tgarbage\t1\t1\t1\n");
        assert_eq!(prefs.accessibility, AccessibilitySettings::default());
        // Oversized input parses as defaults.
        let huge = format!("crabby-greeter\t1\nuser\troshan\n{}", "x".repeat(70_000));
        assert_eq!(GreeterPrefs::deserialize(&huge), GreeterPrefs::default());
    }

    #[cfg(unix)]
    #[test]
    fn save_never_follows_planted_temp_symlink() {
        let base = std::env::temp_dir().join(format!("crabby-login-prefs-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let path = base.join("prefs.txt");
        // Plant symlinks at both the old predictable temp name
        // and the new pid-suffixed one.
        let _ = std::os::unix::fs::symlink(&victim, base.join("prefs.tmp"));
        let planted = base.join(format!(".prefs.txt.tmp{}", std::process::id()));
        let _ = std::os::unix::fs::symlink(&victim, &planted);
        let prefs = GreeterPrefs::default();
        // Unpredictable create-new temp: planted predictable
        // names are neither followed nor removed, save succeeds.
        prefs.save_to(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(planted.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(GreeterPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_symlinked_parent_and_load_never_follows() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-prefs-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "untouched").unwrap();
        // Save through a symlinked parent component refuses and
        // creates nothing in the link target.
        let state = base.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::os::unix::fs::symlink(&victim, state.join("crabby")).unwrap();
        let prefs = GreeterPrefs::default();
        assert!(prefs
            .save_to(&state.join("crabby").join("prefs.txt"))
            .is_err());
        assert!(!victim.join("prefs.txt").exists());
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "untouched"
        );
        // A symlinked prefs file is not read through on load:
        // valid prefs at the target still load as defaults.
        let target = victim.join("real-prefs.txt");
        let mut marked = GreeterPrefs::default();
        marked.last_user = Some("victim-user".into());
        marked.save_to(&target).unwrap();
        assert_eq!(GreeterPrefs::load_from(&target), marked);
        let link = base.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(GreeterPrefs::load_from(&link), GreeterPrefs::default());
        // A fifo at the prefs path refuses instead of blocking.
        let fifo = base.join("fifo-prefs.txt");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert_eq!(GreeterPrefs::load_from(&fifo), GreeterPrefs::default());
        }
        // An oversized prefs file loads as defaults whole,
        // never truncated into a parseable prefix; padding to
        // exactly the cap is not writer grammar either.
        let big = base.join("big-prefs.txt");
        let mut text = marked.serialize();
        text.push_str(&"#".repeat(MAX_PREFS_BYTES as usize + 1 - text.len()));
        std::fs::write(&big, &text).unwrap();
        assert_eq!(GreeterPrefs::load_from(&big), GreeterPrefs::default());
        text.truncate(MAX_PREFS_BYTES as usize);
        std::fs::write(&big, &text).unwrap();
        // Owner-only like save writes (0600): a group-writable
        // prefs file loads as defaults, so pin the fixture mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(GreeterPrefs::load_from(&big), GreeterPrefs::default());
        // Plain parent still saves and loads.
        let plain = base.join("plain").join("prefs.txt");
        prefs.save_to(&plain).unwrap();
        assert_eq!(GreeterPrefs::load_from(&plain), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn duplicate_invalid_first_value_still_wins_and_format_chars_rejected() {
        // First value wins per key even when it is invalid: a
        // later appended line must not become the remembered
        // user just because the first line was oversize/garbled.
        let long = "x".repeat(500);
        let prefs = GreeterPrefs::deserialize(&format!(
            "crabby-greeter\t1\nuser\t{long}\nuser\tghost\nlocale\tbad%0A\nlocale\tde_DE.UTF-8\n"
        ));
        assert_eq!(prefs.last_user, None);
        assert_eq!(prefs.locale_code, None);
        // Bidi/zero-width format characters are not plausible
        // identifiers and are rejected whole.
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\tro\u{202e}shan\nsession\tcrabby\u{200b}shell\n",
        );
        assert_eq!(prefs.last_user, None);
        assert_eq!(prefs.last_session, None);
    }

    #[test]
    fn serialize_never_writes_oversize_or_control_values() {
        // Fields are public: a directly-assigned hostile value
        // must not produce an oversize or line-injecting file.
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("x".repeat(100_000));
        prefs.last_session = Some("a\ruser\tghost".into());
        prefs.locale_code = Some("de_DE.UTF-8".into());
        let text = prefs.serialize();
        assert!(text.len() < 1024, "serialize bounded: {}", text.len());
        let back = GreeterPrefs::deserialize(&text);
        assert_eq!(back.last_user, None);
        assert_eq!(back.last_session, None);
        assert_eq!(back.locale_code.as_deref(), Some("de_DE.UTF-8"));
    }

    #[test]
    fn default_path_absolute_bases_only() {
        assert_eq!(
            default_path_from(Some(PathBuf::from("/xdg")), None, None, "linux"),
            Some(PathBuf::from("/xdg/crabby/login-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/login-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("relative")),
                None,
                "linux"
            ),
            None
        );
        assert_eq!(default_path_from(None, None, None, "linux"), None);
    }

    #[cfg(unix)]
    #[test]
    fn proof5_writable_prefs_file_loads_as_defaults() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-login-prefs-proof5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        let prefs = GreeterPrefs {
            last_user: Some("mallory".into()),
            ..Default::default()
        };
        prefs.save_to(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(GreeterPrefs::load_from(&path), GreeterPrefs::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof32_noncanonical_percent_escapes_rejected() {
        for raw in ["bad%2Fname", "bad%0aname", "bad%zzname", "trail%", "bad%2"] {
            let prefs = GreeterPrefs::deserialize(&format!("crabby-greeter\t1\nuser\t{raw}\n"));
            assert_eq!(prefs.last_user, None, "{raw}");
        }
        // Canonical %25 still decodes in a writer-shaped file.
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\t100%25sure\na11y\t0\t0\t0\t1\t0\t0\t0\n",
        );
        assert_eq!(prefs.last_user.as_deref(), Some("100%sure"));
    }
}

#[cfg(test)]
mod proof37_tests {
    use super::*;
    #[test]
    fn proof37_format_chars_and_edge_space_refused() {
        for bad in [
            "ro\u{206a}shan",
            "ro\u{034f}shan",
            "ro\u{061c}shan",
            " roshan",
            "roshan ",
        ] {
            let prefs = GreeterPrefs::deserialize(&format!("crabby-greeter\t1\nuser\t{bad}\n"));
            assert_eq!(prefs.last_user, None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_format_set_path_shape_and_group_writable() {
        for bad in [
            "ro\u{2800}shan",
            "ro\u{17b4}shan",
            "ro\u{ffa0}shan",
            "ro\u{a0}shan",
            "ro\u{115f}shan",
        ] {
            let prefs = GreeterPrefs::deserialize(&format!("crabby-greeter\t1\nuser\t{bad}\n"));
            assert_eq!(prefs.last_user, None, "{bad:?}");
        }
        for bad in [
            "/",
            "//etc",
            "/tmp/../etc",
            "/home/\u{202e}evil",
            "/home/u/",
        ] {
            assert_eq!(
                default_path_from(
                    Some(PathBuf::from(bad)),
                    Some(PathBuf::from("/home/u")),
                    None,
                    "linux"
                ),
                Some(PathBuf::from("/home/u/.config/crabby/login-prefs.txt")),
                "{bad:?}"
            );
        }
        assert_eq!(
            default_path_from(
                None,
                None,
                Some(PathBuf::from(r"\\server\share")),
                "windows"
            ),
            None
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir()
                .join(format!("crabby-login-prefs-proof70-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("prefs.txt");
            let prefs = GreeterPrefs {
                last_user: Some("mallory".into()),
                ..Default::default()
            };
            prefs.save_to(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
            assert_eq!(GreeterPrefs::load_from(&path), GreeterPrefs::default());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn load_refuses_group_writable_and_symlinked_parent() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-login-proof4-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let mut marked = GreeterPrefs::default();
        marked.last_user = Some("victim-user".into());
        // Group-writable prefs preselecting a user load as
        // defaults, mirroring lock prefs.
        let path = base.join("prefs.txt");
        marked.save_to(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(GreeterPrefs::load_from(&path), GreeterPrefs::default());
        // Prefs beneath a symlinked parent component too.
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        marked.save_to(&real.join("prefs.txt")).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            GreeterPrefs::load_from(&link.join("prefs.txt")),
            GreeterPrefs::default()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_greeter_prefs_junk_prefix_cannot_crowd_out() {
        let mut text = String::from("crabby-greeter\t1\n");
        for i in 0..500 {
            text.push_str(&format!("junk{i}\tx\n"));
        }
        text.push_str("user\talice\n");
        // Exact writer grammar: a junk prefix cannot crowd out
        // or preselect the remembered user; the file refuses
        // whole to defaults.
        assert_eq!(GreeterPrefs::deserialize(&text), GreeterPrefs::default());
        // The writer-shaped file still remembers alice.
        let good = "crabby-greeter\t1\nuser\talice\na11y\t0\t0\t0\t0\t0\t0\t0\n";
        assert_eq!(
            GreeterPrefs::deserialize(good).last_user.as_deref(),
            Some("alice")
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_conflicting_duplicate_prefs_reset_key_to_default() {
        // Adapted to main's exact writer grammar (proof154),
        // which supersedes proof15 per-key reset: conflicting
        // (or identical) duplicates make the file
        // non-canonical, so defaults load whole and neither
        // an appended nor a prepended forged row can pick
        // the remembered user/session/locale/a11y state.
        for text in [
            "crabby-greeter\t1\nuser\talice\nuser\tbob\nsession\tplasma\nsession\tgnome\nlocale\tde_DE.UTF-8\nlocale\tfr_FR.UTF-8\na11y\t1\t0\t0\t0\t0\t0\t0\na11y\t0\t1\t0\t0\t0\t0\t0\n",
            "crabby-greeter\t1\nuser\talice\nuser\talice\n",
        ] {
            assert_eq!(
                GreeterPrefs::deserialize(text),
                GreeterPrefs::default(),
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof154_tests {
    use super::*;

    fn remembered() -> String {
        "crabby-greeter\t1\nuser\troshan\nsession\tcrabby-shell\nlocale\tde_DE.UTF-8\nkeyboard\tde\na11y\t1\t0\t0\t1\t0\t0\t0\n".into()
    }

    #[test]
    fn proof154_greeter_prefs_exact_writer_grammar() {
        let prefs = GreeterPrefs::deserialize(&remembered());
        assert_eq!(prefs.last_user.as_deref(), Some("roshan"));
        assert_eq!(prefs.locale_code.as_deref(), Some("de_DE.UTF-8"));
        // Header + a11y alone is the writer's empty form.
        let empty = GreeterPrefs::deserialize("crabby-greeter\t1\na11y\t0\t0\t0\t1\t0\t0\t0\n");
        assert_eq!(empty.last_user, None);
        assert!(empty.accessibility.announcements);
        let good = remembered();
        for bad in [
            good.replace('\n', "\r\n"),
            good.trim_end_matches('\n').to_string(),
            format!("{good}user\tghost\n"),
            format!("{good}junk\n"),
            good.replace("user\troshan\n", "user\troshan\nuser\tghost\n"),
            good.replace(
                "user\troshan\nsession\tcrabby-shell\n",
                "session\tcrabby-shell\nuser\troshan\n",
            ),
            good.replace("a11y\t1\t0\t0\t1\t0\t0\t0\n", ""),
            good.replace("locale\tde_DE.UTF-8", "locale\txx_YY.UTF-8"),
            good.replace("keyboard\tde", "keyboard\tzz"),
            good.replace("user\troshan", "user\t roshan"),
            "crabby-greeter\t1\nuser\troshan\n".into(),
        ] {
            assert_eq!(
                GreeterPrefs::deserialize(&bad),
                GreeterPrefs::default(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_remembered_values_padded_or_traversal_are_dropped() {
        // Remembered identifiers are exact: a padded user, a
        // path-shaped session id and a padded locale are not
        // values the writer emits and must not be kept. Main's
        // exact writer grammar refuses the file whole (no a11y
        // row either), so even the clean keyboard row drops:
        // stricter than proof19's per-field drop.
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\t alice \nsession\t../evil\nlocale\t de_DE.UTF-8\nkeyboard\tus\n",
        );
        assert_eq!(prefs.last_user, None);
        assert_eq!(prefs.last_session, None);
        assert_eq!(prefs.locale_code, None);
        assert_eq!(prefs.keyboard_code, None);
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_remembered_invisible_suffix_dropped() {
        for bad in [
            "alice\u{e0100}",
            "alice\u{2800}",
            "alice\u{3164}",
            "alice\u{1d173}",
            "alice\u{fffc}",
        ] {
            let text = format!("crabby-greeter\t1\nuser\t{bad}\n");
            assert_eq!(
                GreeterPrefs::deserialize(&text).last_user,
                None,
                "{bad:?} kept"
            );
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_prefs_spoof_ranges_not_remembered() {
        let prefs = GreeterPrefs::deserialize("crabby-greeter\t1\nuser\talice\u{fff0}\n");
        assert_eq!(prefs.last_user, None, "spoof-bearing user remembered");
    }
}
