//! Lock preferences persistence + idle tracking with
//! inhibitors and warn-before-lock.
//!
//! The auto-lock policy existed as a model but nothing
//! persisted it, nothing tracked idle time toward it, and
//! there was no inhibitor concept (fullscreen video, a
//! presentation, an active call, a pending agent approval
//! the person is reading) or warning countdown. This module
//! adds all three, clock-injected and pure.
//!
//! SECURITY: preferences only (policy, privacy level,
//! accessibility). No credential material, no lockout state
//! (lockout must not be resettable by editing a prefs file;
//! it lives with the auth backend). Inhibitors can only
//! delay idle locking, never manual/system/suspend locking,
//! and every inhibitor carries an expiry so a stuck holder
//! cannot disable auto-lock forever.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Prefs files are tiny; anything larger is corrupt or forged.
pub const MAX_PREFS_BYTES: u64 = 64 * 1024;

/// Where lock prefs live by default:
/// `$XDG_CONFIG_HOME/crabby/lock-prefs.txt` or
/// `~/.config/crabby/lock-prefs.txt` on Linux, Application Support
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
        if os == "windows" {
            let b = text.as_bytes();
            (b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/'))
                || text.starts_with("\\\\")
        } else {
            text.starts_with('/')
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
    Some(dir.join("lock-prefs.txt"))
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
        // can preselect the user/session or weaken lock policy
        // (idle never + privacy show-all); treat it as absent
        // and load safe defaults. Save writes 0600 owner-only,
        // so anything looser was not written by us.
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
fn save_atomic(path: &Path, text: &str) -> std::io::Result<()> {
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

/// Strict flag parse: only `0`/`1` count. Garbage keeps the
/// current (safe default) value instead of silently turning a
/// lock protection off.
fn parse_flag(raw: &str) -> Option<bool> {
    match raw {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

use crate::model::{
    should_lock, AccessibilitySettings, AutoLockPolicy, LockTrigger, NotificationPrivacy,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockPrefs {
    pub policy: AutoLockPolicy,
    pub accessibility: AccessibilitySettings,
}

fn flag(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

fn privacy_tag(p: NotificationPrivacy) -> &'static str {
    match p {
        NotificationPrivacy::ShowAll => "show-all",
        NotificationPrivacy::HideBody => "hide-body",
        NotificationPrivacy::HideAll => "hide-all",
    }
}

fn parse_privacy(s: &str) -> Option<NotificationPrivacy> {
    match s {
        "show-all" => Some(NotificationPrivacy::ShowAll),
        "hide-body" => Some(NotificationPrivacy::HideBody),
        "hide-all" => Some(NotificationPrivacy::HideAll),
        _ => None,
    }
}

impl LockPrefs {
    pub fn serialize(&self) -> String {
        // Write the sanitized policy, never raw public-field
        // values: an idle of u32::MAX or a grace of i64::MAX
        // assigned directly must not land in the file for a
        // later reader to reinterpret.
        let policy = self.policy.sanitized();
        let p = &policy;
        let a = &self.accessibility;
        format!(
            "crabby-lock\t1\n\
             idle\t{}\n\
             suspend\t{}\n\
             lid\t{}\n\
             grace\t{}\n\
             privacy\t{}\n\
             media\t{}\n\
             switching\t{}\n\
             a11y\t{}\t{}\t{}\t{}\t{}\n",
            p.idle_minutes
                .map(|m| m.to_string())
                .unwrap_or_else(|| "never".into()),
            flag(p.lock_on_suspend),
            flag(p.lock_on_lid_close),
            p.grace_secs,
            privacy_tag(p.privacy),
            flag(p.show_media_controls),
            flag(p.allow_user_switching),
            flag(a.large_text),
            flag(a.high_contrast),
            flag(a.reduce_motion),
            flag(a.announcements),
            flag(a.focus_credential_first)
        )
    }

    /// Tolerant parse, fail-safe: a hand-edited or corrupt file
    /// cannot weaken locking. A 0-minute idle clamps up, a huge
    /// grace clamps down, and — critically — an unparseable
    /// idle/flag value keeps the safe default instead of
    /// becoming "never auto-lock" / "do not lock on suspend".
    /// Unknown privacy keeps HideBody. First value wins per key.
    pub fn deserialize(text: &str) -> LockPrefs {
        let mut prefs = LockPrefs::default();
        if text.len() as u64 > MAX_PREFS_BYTES {
            return prefs;
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-lock\t1") => {}
            _ => return prefs,
        }
        // First *valid* value wins per key, scanning the
        // whole byte-bounded file: a malformed first key or
        // a junk-line prefix must not block a later stricter
        // valid value (shorter idle, hide-all privacy).
        let mut seen: Vec<&str> = Vec::new();
        // Conflicting duplicates fall back to safe defaults
        // for that key (proof14: weaker-first won). Track the
        // first valid raw value per key.
        let mut first_raw: Vec<(&str, String)> = Vec::new();
        let mut conflicted: Vec<&str> = Vec::new();
        // Canonical decimal only (what serialize writes):
        // signed/leading-zero spellings must not weaken policy.
        let canonical_u32 = |v: &str| -> Option<u32> {
            if v.is_empty()
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse().ok()
        };
        let canonical_i64 = |v: &str| -> Option<i64> {
            let digits = v.strip_prefix('-').unwrap_or(v);
            if digits.is_empty()
                || !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
                || v == "-0"
            {
                return None;
            }
            v.parse().ok()
        };
        for line in lines {
            let parts: Vec<&str> = line.split('\t').collect();
            let Some(key) = parts.first().copied() else {
                continue;
            };
            if seen.contains(&key) {
                let raw = parts[1..].join("\t");
                // Only a *valid* differing duplicate is
                // conflicting evidence (proof15): a malformed
                // duplicate is garbage, not a second value,
                // and must not reset a strict first value to
                // the weaker default.
                let valid_duplicate = match key {
                    "idle" => {
                        parts.len() == 2
                            && (parts[1] == "never" || canonical_u32(parts[1]).is_some())
                    }
                    "suspend" | "lid" | "media" | "switching" => {
                        parts.len() == 2 && parse_flag(parts[1]).is_some()
                    }
                    "grace" => parts.len() == 2 && canonical_i64(parts[1]).is_some(),
                    "privacy" => parts.len() == 2 && parse_privacy(parts[1]).is_some(),
                    "a11y" => {
                        parts.len() == 6 && parts[1..].iter().all(|v| parse_flag(v).is_some())
                    }
                    _ => false,
                };
                if valid_duplicate && first_raw.iter().any(|(k, v)| *k == key && *v != raw) {
                    conflicted.push(key);
                    // Conflicting evidence resolves to the
                    // stricter value (proof24), never to a
                    // default weaker than the strictest row:
                    // an appended duplicate must not re-enable
                    // media/switching, downgrade privacy, or
                    // lengthen idle/grace.
                    match key {
                        "idle" => {
                            let dup = if parts[1] == "never" {
                                None
                            } else {
                                canonical_u32(parts[1]).map(|m| m.clamp(1, 480))
                            };
                            let rank = |v: Option<u32>| v.map(u64::from).unwrap_or(u64::MAX);
                            if rank(dup) < rank(prefs.policy.idle_minutes) {
                                prefs.policy.idle_minutes = dup;
                            }
                        }
                        "suspend" => {
                            prefs.policy.lock_on_suspend |= parse_flag(parts[1]).unwrap_or(true)
                        }
                        "lid" => {
                            prefs.policy.lock_on_lid_close |= parse_flag(parts[1]).unwrap_or(true)
                        }
                        "grace" => {
                            if let Some(g) = canonical_i64(parts[1]) {
                                prefs.policy.grace_secs =
                                    prefs.policy.grace_secs.min(g.clamp(0, 300));
                            }
                        }
                        "privacy" => {
                            let rank = |p: NotificationPrivacy| match p {
                                NotificationPrivacy::ShowAll => 0,
                                NotificationPrivacy::HideBody => 1,
                                NotificationPrivacy::HideAll => 2,
                            };
                            if let Some(dup) = parse_privacy(parts[1]) {
                                if rank(dup) > rank(prefs.policy.privacy) {
                                    prefs.policy.privacy = dup;
                                }
                            }
                        }
                        "media" => {
                            prefs.policy.show_media_controls &=
                                parse_flag(parts[1]).unwrap_or(false)
                        }
                        "switching" => {
                            prefs.policy.allow_user_switching &=
                                parse_flag(parts[1]).unwrap_or(false)
                        }
                        "a11y" => prefs.accessibility = LockPrefs::default().accessibility,
                        _ => {}
                    }
                }
                continue;
            }
            match key {
                "idle" if parts.len() == 2 => {
                    if parts[1] == "never" {
                        prefs.policy.idle_minutes = None;
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    } else if let Some(m) = canonical_u32(parts[1]) {
                        prefs.policy.idle_minutes = Some(m.clamp(1, 480));
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                    // Unparseable: keep the default timeout.
                }
                "suspend" if parts.len() == 2 => {
                    if let Some(v) = parse_flag(parts[1]) {
                        prefs.policy.lock_on_suspend = v;
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                }
                "lid" if parts.len() == 2 => {
                    if let Some(v) = parse_flag(parts[1]) {
                        prefs.policy.lock_on_lid_close = v;
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                }
                "grace" if parts.len() == 2 => {
                    if let Some(g) = canonical_i64(parts[1]) {
                        prefs.policy.grace_secs = g.clamp(0, 300);
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                }
                "privacy" if parts.len() == 2 => {
                    if let Some(p) = parse_privacy(parts[1]) {
                        prefs.policy.privacy = p;
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                }
                "media" if parts.len() == 2 => {
                    if let Some(v) = parse_flag(parts[1]) {
                        prefs.policy.show_media_controls = v;
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                }
                "switching" if parts.len() == 2 => {
                    if let Some(v) = parse_flag(parts[1]) {
                        prefs.policy.allow_user_switching = v;
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                }
                "a11y" if parts.len() == 6 => {
                    if parts[1..].iter().all(|p| parse_flag(p).is_some()) {
                        let b = |i: usize| parts[i] == "1";
                        prefs.accessibility = AccessibilitySettings {
                            large_text: b(1),
                            high_contrast: b(2),
                            reduce_motion: b(3),
                            announcements: b(4),
                            focus_credential_first: b(5),
                        };
                        seen.push(key);
                        first_raw.push((key, parts[1..].join("\t")));
                    }
                }
                _ => continue,
            }
        }
        prefs
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        save_atomic(path, &self.serialize())
    }

    pub fn load_from(path: &Path) -> LockPrefs {
        // Same parent discipline as save: a symlinked parent
        // component means the file read is not where the
        // spelled path says, so defaults win.
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if check_parent_components(parent).is_err() {
                return LockPrefs::default();
            }
        }
        read_bounded(path)
            .map(|t| LockPrefs::deserialize(&t))
            .unwrap_or_default()
    }
}

// ---------- idle tracking + inhibitors ----------

/// Why idle locking is currently inhibited. Holders must
/// renew; expiry is mandatory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockInhibitor {
    pub holder: String,
    pub reason: String,
    pub expires_at: i64,
}

pub const MAX_INHIBITOR_SECS: i64 = 4 * 3600;
pub const WARN_BEFORE_LOCK_SECS: i64 = 30;
/// Distinct inhibitor holders are capped so a buggy or hostile
/// caller cannot grow the tracker without bound.
pub const MAX_INHIBITORS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleDecision {
    /// Not idle long enough (or auto-lock off / inhibited).
    KeepUnlocked,
    /// Locking in this many seconds; show the warning.
    Warn { in_secs: i64 },
    /// Lock now.
    LockNow,
}

/// Tracks last input, wake time and inhibitors; decides idle
/// locking with a warning window. Manual/system/suspend/lid
/// triggers bypass inhibitors entirely (see `should_lock`).
#[derive(Clone, Debug)]
pub struct IdleTracker {
    last_input_at: i64,
    woke_at: i64,
    inhibitors: Vec<LockInhibitor>,
    /// Latest inhibitor expiry seen, so idle time is credited
    /// from when inhibition actually ended even if `decide`
    /// was not called while the inhibitor was live.
    inhibited_until: i64,
}

/// Holder identity is exact: a name is accepted only when it
/// is already a clean label of at most 64 chars. Truncating
/// or sanitising an overlong/format-laden name into shape
/// would let two distinct holders collide into one identity
/// (renewing or releasing each other's inhibitor).
fn clean_holder(holder: &str) -> Option<String> {
    if holder.is_empty() || crate::shell::sanitize_display_text(holder, 64) != holder {
        None
    } else {
        Some(holder.to_string())
    }
}

impl IdleTracker {
    pub fn new(now: i64) -> Self {
        IdleTracker {
            last_input_at: now,
            woke_at: now,
            inhibitors: Vec::new(),
            inhibited_until: now,
        }
    }

    pub fn note_input(&mut self, now: i64) {
        // Monotonic: a backwards clock step must not make the
        // session look freshly active forever, nor idle.
        self.last_input_at = self.last_input_at.max(now);
    }
    pub fn note_wake(&mut self, now: i64) {
        self.woke_at = self.woke_at.max(now);
        self.last_input_at = self.last_input_at.max(now);
    }
    pub fn idle_secs(&self, now: i64) -> i64 {
        now.saturating_sub(self.last_input_at).max(0)
    }

    /// Take/renew an inhibitor. Duration clamps to
    /// MAX_INHIBITOR_SECS so no holder disables auto-lock
    /// indefinitely; same holder renews in place. Returns
    /// false when refused (non-positive duration,
    /// empty/overlong/unclean holder, or the distinct-holder
    /// cap is reached).
    pub fn inhibit(&mut self, holder: &str, reason: &str, now: i64, secs: i64) -> bool {
        // A non-positive duration grants nothing and renews
        // nothing; clamping it up to a second would delay
        // locking the caller never asked to delay.
        if secs <= 0 {
            return false;
        }
        let Some(holder) = clean_holder(holder) else {
            return false;
        };
        let reason = crate::shell::sanitize_display_text(reason, 128);
        let expires_at = now.saturating_add(secs.min(MAX_INHIBITOR_SECS));
        if let Some(existing) = self.inhibitors.iter_mut().find(|i| i.holder == holder) {
            let old_expiry = existing.expires_at;
            existing.reason = reason;
            existing.expires_at = expires_at;
            if expires_at < old_expiry && self.inhibited_until == old_expiry {
                // Shortened renewal: idle credit must not extend
                // to the old, longer expiry.
                self.inhibited_until = self
                    .inhibitors
                    .iter()
                    .map(|i| i.expires_at)
                    .max()
                    .unwrap_or(self.last_input_at)
                    .max(self.last_input_at);
            }
        } else {
            // Prune expired holders before enforcing the cap.
            self.inhibitors.retain(|i| i.expires_at > now);
            if self.inhibitors.len() >= MAX_INHIBITORS {
                return false;
            }
            self.inhibitors.push(LockInhibitor {
                holder,
                reason,
                expires_at,
            });
        }
        self.inhibited_until = self.inhibited_until.max(expires_at);
        true
    }

    pub fn release(&mut self, holder: &str) -> bool {
        let Some(holder) = clean_holder(holder) else {
            return false;
        };
        let before = self.inhibitors.len();
        self.inhibitors.retain(|i| i.holder != holder);
        let released = self.inhibitors.len() != before;
        if released {
            if self.inhibitors.is_empty() {
                // No idle credit beyond the release: without a
                // timestamp, credit stops at the last known input.
                self.inhibited_until = self.last_input_at;
            } else {
                // Credit extends only to the remaining holders'
                // latest expiry, not the released holder's.
                self.inhibited_until = self
                    .inhibitors
                    .iter()
                    .map(|i| i.expires_at)
                    .max()
                    .unwrap_or(self.last_input_at)
                    .max(self.last_input_at);
            }
        }
        // Releasing a holder that was not present changes
        // nothing — in particular it must not erase expiry
        // credit and cause an instant lock.
        released
    }

    /// Release with a timestamp: idle time counts from `now`,
    /// so a film ending early does not cause an instant lock
    /// and does not grant credit past the release either.
    pub fn release_at(&mut self, holder: &str, now: i64) -> bool {
        let released = self.release(holder);
        // Credit the release time when no LIVE inhibitor
        // remains: expired-but-unpruned holders must not make
        // idle count from their old expiry and lock instantly.
        if released && self.inhibitors.iter().all(|i| i.expires_at <= now) {
            self.inhibitors.retain(|i| i.expires_at > now);
            self.last_input_at = self.last_input_at.max(now);
            self.inhibited_until = self.last_input_at;
        }
        released
    }

    /// Live inhibitors at `now` (expired ones pruned).
    pub fn active_inhibitors(&mut self, now: i64) -> &[LockInhibitor] {
        self.inhibitors.retain(|i| i.expires_at > now);
        &self.inhibitors
    }

    pub fn decide(&mut self, policy: &AutoLockPolicy, now: i64) -> IdleDecision {
        // A directly-constructed policy bypasses prefs
        // deserialisation: sanitise here so u32::MAX minutes
        // is not "never lock" and 0 is not "lock instantly".
        let policy = &policy.sanitized();
        let Some(mins) = policy.idle_minutes else {
            return IdleDecision::KeepUnlocked;
        };
        // Future-poisoned timestamps (forward clock step then
        // correction, or a forged note_input/inhibit time) must
        // not keep the session unlocked until wall time catches
        // up — with i64::MAX, forever. Beyond a small skew the
        // idle state is unknowable; fail secure and lock.
        const MAX_CLOCK_SKEW_SECS: i64 = 300;
        if self.last_input_at.saturating_sub(now) > MAX_CLOCK_SKEW_SECS
            || self.woke_at.saturating_sub(now) > MAX_CLOCK_SKEW_SECS
        {
            return IdleDecision::LockNow;
        }
        // An inhibitor expiring further out than the maximum
        // grant (+ skew) was taken under a future clock or
        // forged; it cannot legitimately still be live.
        self.inhibitors.retain(|i| {
            i.expires_at.saturating_sub(now) <= MAX_INHIBITOR_SECS + MAX_CLOCK_SKEW_SECS
        });
        if self.inhibited_until.saturating_sub(now) > MAX_INHIBITOR_SECS + MAX_CLOCK_SKEW_SECS {
            self.inhibited_until = self.last_input_at;
        }
        if !self.active_inhibitors(now).is_empty() {
            // Inhibited time does not count as idle: pushing
            // last_input forward prevents an instant lock the
            // moment a film ends.
            self.last_input_at = self.last_input_at.max(now);
            return IdleDecision::KeepUnlocked;
        }
        // Inhibition ended since the last decision: idle counts
        // from its expiry, not from before it started.
        if self.inhibited_until > self.last_input_at && self.inhibited_until <= now {
            self.last_input_at = self.inhibited_until;
        }
        let idle = self.idle_secs(now);
        let limit = i64::from(mins) * 60;
        let since_wake = now.saturating_sub(self.woke_at);
        if should_lock(policy, LockTrigger::IdleTimeout, idle, since_wake) {
            return IdleDecision::LockNow;
        }
        // Effective lock time is max(idle limit, grace end):
        // warn 30s before that, so a long grace cannot skip
        // the warning entirely.
        let grace = policy.grace_secs.clamp(0, 300);
        let lock_in = (limit - idle).max(grace - since_wake);
        if lock_in <= WARN_BEFORE_LOCK_SECS {
            IdleDecision::Warn {
                in_secs: lock_in.max(0),
            }
        } else {
            IdleDecision::KeepUnlocked
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_prefs_first_valid_wins_and_junk_prefix() {
        let prefs = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\tgarbage\nidle\t1\nprivacy\tgarbage\nprivacy\thide-all\n",
        );
        assert_eq!(prefs.policy.idle_minutes, Some(1));
        assert_eq!(prefs.policy.privacy, NotificationPrivacy::HideAll);
        let mut text = String::from("crabby-lock\t1\n");
        for i in 0..200 {
            text.push_str(&format!("junk{i}\tx\n"));
        }
        text.push_str("idle\t2\n");
        assert_eq!(LockPrefs::deserialize(&text).policy.idle_minutes, Some(2));
    }

    #[test]
    fn proof8_grace_window_still_warns_before_lock() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 300,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(0);
        assert_eq!(
            tracker.decide(&policy, 270),
            IdleDecision::Warn { in_secs: 30 }
        );
        assert_eq!(
            tracker.decide(&policy, 271),
            IdleDecision::Warn { in_secs: 29 }
        );
        assert_eq!(tracker.decide(&policy, 301), IdleDecision::LockNow);
    }
    use super::*;

    #[test]
    fn lock_prefs_round_trip_and_clamp() {
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = None;
        prefs.policy.privacy = NotificationPrivacy::HideAll;
        prefs.accessibility.large_text = true;
        assert_eq!(LockPrefs::deserialize(&prefs.serialize()), prefs);
        let forged =
            LockPrefs::deserialize("crabby-lock\t1\nidle\t0\ngrace\t99999\nprivacy\tbogus\n");
        assert_eq!(forged.policy.idle_minutes, Some(1));
        assert_eq!(forged.policy.grace_secs, 300);
        assert_eq!(forged.policy.privacy, NotificationPrivacy::HideBody);
        assert_eq!(LockPrefs::deserialize("junk"), LockPrefs::default());
    }

    #[test]
    fn idle_warn_then_lock() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(5),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(1_000);
        assert_eq!(tracker.decide(&policy, 1_100), IdleDecision::KeepUnlocked);
        assert_eq!(
            tracker.decide(&policy, 1_000 + 285),
            IdleDecision::Warn { in_secs: 15 }
        );
        assert_eq!(tracker.decide(&policy, 1_000 + 300), IdleDecision::LockNow);
        tracker.note_input(1_300);
        assert_eq!(tracker.decide(&policy, 1_310), IdleDecision::KeepUnlocked);
        let never = AutoLockPolicy {
            idle_minutes: None,
            ..policy
        };
        assert_eq!(tracker.decide(&never, 999_999), IdleDecision::KeepUnlocked);
    }

    #[test]
    fn inhibitors_delay_idle_but_expire_and_never_block_manual() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(0);
        tracker.inhibit("video-player", "fullscreen video", 0, 3600);
        assert_eq!(tracker.decide(&policy, 120), IdleDecision::KeepUnlocked);
        // Manual lock ignores inhibitors entirely.
        assert!(should_lock(&policy, LockTrigger::Manual, 0, 0));
        assert!(should_lock(&policy, LockTrigger::Suspend, 0, 0));
        // Inhibitor expiry: idle counts from last inhibited tick.
        assert_eq!(tracker.active_inhibitors(3601).len(), 0);
        tracker.inhibit("stuck", "forever", 0, i64::MAX / 2);
        assert!(tracker.active_inhibitors(MAX_INHIBITOR_SECS + 1).is_empty());
        assert!(tracker.release("stuck") == false);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn corrupt_prefs_never_weaken_locking() {
        // Regression: unparseable idle used to become None
        // ("never auto-lock") and garbage flags turned lock
        // protections off.
        let prefs = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\tgarbage\nsuspend\tgarbage\nlid\tyes\ngrace\tgarbage\n",
        );
        assert_eq!(prefs.policy.idle_minutes, Some(5), "default kept");
        assert!(prefs.policy.lock_on_suspend);
        assert!(prefs.policy.lock_on_lid_close);
        assert_eq!(prefs.policy.grace_secs, 0);
        // Explicit values still apply; conflicting duplicates
        // resolve to the stricter value (proof24).
        let prefs = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\tnever\nidle\t1\nsuspend\t0\nsuspend\t1\n",
        );
        assert_eq!(prefs.policy.idle_minutes, Some(1));
        assert!(prefs.policy.lock_on_suspend);
        // Garbage a11y keeps defaults whole.
        let prefs = LockPrefs::deserialize("crabby-lock\t1\na11y\t1\t1\t1\tgarbage\t1\n");
        assert_eq!(prefs.accessibility, AccessibilitySettings::default());
        let huge = format!("crabby-lock\t1\nidle\tnever\n{}", "x".repeat(70_000));
        assert_eq!(LockPrefs::deserialize(&huge), LockPrefs::default());
    }

    #[test]
    fn inhibitor_cap_monotonic_clock_and_expiry_credit() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        // Cap on distinct holders; renewal still works.
        let mut tracker = IdleTracker::new(0);
        for i in 0..MAX_INHIBITORS {
            assert!(tracker.inhibit(&format!("holder-{i}"), "r", 0, 60));
        }
        assert!(!tracker.inhibit("one-too-many", "r", 0, 60));
        assert!(tracker.inhibit("holder-0", "renewed", 0, 60));
        assert!(!tracker.inhibit("", "r", 0, 60));
        assert!(!tracker.inhibit("\u{202e}", "r", 0, 60));
        // Expiry overflow saturates instead of panicking.
        let mut tracker = IdleTracker::new(i64::MAX - 10);
        assert!(tracker.inhibit("late", "r", i64::MAX - 10, MAX_INHIBITOR_SECS));
        // Idle counts from inhibitor expiry even when decide was
        // never called while it was live: film 0..120, idle
        // limit 60s, decision at 150 => 30s idle => warn;
        // at 180 => lock.
        let mut tracker = IdleTracker::new(0);
        assert!(tracker.inhibit("video", "film", 0, 120));
        assert_eq!(
            tracker.decide(&policy, 150),
            IdleDecision::Warn { in_secs: 30 }
        );
        assert_eq!(tracker.decide(&policy, 180), IdleDecision::LockNow);
        // Backwards clock does not rewind idle tracking.
        let mut tracker = IdleTracker::new(1_000);
        tracker.note_input(500);
        assert_eq!(tracker.idle_secs(1_000), 0);
        assert_eq!(tracker.idle_secs(1_060), 60);
        // release_at credits idle from the release moment.
        let mut tracker = IdleTracker::new(0);
        assert!(tracker.inhibit("video", "film", 0, 3600));
        assert!(tracker.release_at("video", 100));
        assert_eq!(
            tracker.decide(&policy, 130),
            IdleDecision::Warn { in_secs: 30 }
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_never_follows_planted_temp_symlink() {
        let base = std::env::temp_dir().join(format!("crabby-lock-prefs-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let path = base.join("prefs.txt");
        let planted = base.join(format!(".prefs.txt.tmp{}", std::process::id()));
        let _ = std::os::unix::fs::symlink(&victim, &planted);
        let prefs = LockPrefs::default();
        prefs.save_to(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(planted.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(LockPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_symlinked_parent_and_load_never_follows() {
        let base =
            std::env::temp_dir().join(format!("crabby-lock-prefs-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "untouched").unwrap();
        // Save through a symlinked parent component refuses and
        // creates nothing in the link target.
        let state = base.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::os::unix::fs::symlink(&victim, state.join("crabby")).unwrap();
        let prefs = LockPrefs::default();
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
        let mut marked = LockPrefs::default();
        marked.policy.idle_minutes = None;
        marked.save_to(&target).unwrap();
        assert_eq!(LockPrefs::load_from(&target), marked);
        let link = base.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(LockPrefs::load_from(&link), LockPrefs::default());
        // A fifo at the prefs path refuses instead of blocking.
        let fifo = base.join("fifo-prefs.txt");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert_eq!(LockPrefs::load_from(&fifo), LockPrefs::default());
        }
        // An oversized prefs file loads as defaults whole,
        // never truncated into a parseable prefix; exactly at
        // the cap still loads.
        let big = base.join("big-prefs.txt");
        let mut text = marked.serialize();
        text.push_str(&"#".repeat(MAX_PREFS_BYTES as usize + 1 - text.len()));
        std::fs::write(&big, &text).unwrap();
        // Owner-only like save writes: a group-writable file
        // would load as defaults for that reason alone.
        std::fs::set_permissions(&big, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        assert_eq!(LockPrefs::load_from(&big), LockPrefs::default());
        text.truncate(MAX_PREFS_BYTES as usize);
        std::fs::write(&big, &text).unwrap();
        assert_eq!(LockPrefs::load_from(&big), marked);
        // Plain parent still saves and loads.
        let plain = base.join("plain").join("prefs.txt");
        prefs.save_to(&plain).unwrap();
        assert_eq!(LockPrefs::load_from(&plain), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn inhibitor_zero_duration_and_holder_identity_are_strict() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        // A zero/negative duration grants nothing and does not
        // renew an existing inhibitor.
        let mut tracker = IdleTracker::new(0);
        assert!(!tracker.inhibit("video", "film", 0, 0));
        assert!(!tracker.inhibit("video", "film", 0, -3600));
        assert!(tracker.active_inhibitors(0).is_empty());
        assert!(tracker.inhibit("video", "film", 0, 60));
        assert!(!tracker.inhibit("video", "film", 50, 0), "no renewal");
        assert!(tracker.active_inhibitors(61).is_empty());
        // Holder identity is exact: overlong or format-laden
        // names are refused instead of truncating/sanitising
        // into a collision with another holder.
        let mut tracker = IdleTracker::new(0);
        let long_a = format!("{}-a", "h".repeat(64));
        let long_b = format!("{}-b", "h".repeat(64));
        assert!(!tracker.inhibit(&long_a, "r", 0, 60));
        assert!(!tracker.inhibit(&long_b, "r", 0, 60));
        assert!(!tracker.inhibit("vid\u{202e}eo", "r", 0, 60));
        assert!(tracker.inhibit("video", "film", 0, 3600));
        assert!(!tracker.release(&format!("{}x", "video".repeat(20))));
        assert_eq!(tracker.decide(&policy, 120), IdleDecision::KeepUnlocked);
    }

    #[test]
    fn serialize_writes_sanitized_policy() {
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = Some(u32::MAX);
        prefs.policy.grace_secs = i64::MAX;
        let text = prefs.serialize();
        assert!(text.contains("idle\t480\n"), "{text}");
        assert!(text.contains("grace\t300\n"), "{text}");
        let back = LockPrefs::deserialize(&text);
        assert_eq!(back.policy.idle_minutes, Some(480));
        assert_eq!(back.policy.grace_secs, 300);
        prefs.policy.idle_minutes = Some(0);
        prefs.policy.grace_secs = -5;
        let text = prefs.serialize();
        assert!(text.contains("idle\t1\n"), "{text}");
        assert!(text.contains("grace\t0\n"), "{text}");
        let back = LockPrefs::deserialize(&text);
        assert_eq!(back.policy.idle_minutes, Some(1));
        assert_eq!(back.policy.grace_secs, 0);
    }

    #[test]
    fn default_path_absolute_bases_only() {
        assert_eq!(
            default_path_from(Some(PathBuf::from("/xdg")), None, None, "linux"),
            Some(PathBuf::from("/xdg/crabby/lock-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/lock-prefs.txt"))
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
    fn proof5_writable_lock_prefs_load_as_safe_defaults() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-prefs-proof5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.privacy = NotificationPrivacy::ShowAll;
        prefs.policy.idle_minutes = None;
        prefs.save_to(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let loaded = LockPrefs::load_from(&path);
        assert_eq!(loaded.policy.privacy, NotificationPrivacy::HideBody);
        assert_eq!(loaded.policy.idle_minutes, Some(5));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    use crate::model::NotificationPrivacy;

    #[test]
    fn group_writable_prefs_load_as_defaults() {
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-prefs-proof2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock-prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = None;
        prefs.policy.privacy = NotificationPrivacy::ShowAll;
        prefs.save_to(&path).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
            assert_eq!(
                LockPrefs::load_from(&path),
                LockPrefs::default(),
                "group-writable prefs must not weaken lock policy"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_release_and_shortened_renewal_keep_credit_honest() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(0);
        tracker.inhibit("video", "film", 0, 600);
        // Releasing a non-holder erases nothing: after expiry
        // at 600, idle counts from 600, so at 630 only the
        // 30 s warning remains (erased credit would lock).
        assert!(!tracker.release("stale-holder"));
        assert_eq!(
            tracker.decide(&policy, 630),
            IdleDecision::Warn { in_secs: 30 }
        );
        // Shortened renewal: credit ends at the new expiry.
        let mut tracker = IdleTracker::new(0);
        tracker.inhibit("video", "film", 0, 3600);
        tracker.inhibit("video", "film", 0, 60);
        assert_eq!(
            tracker.decide(&policy, 119),
            IdleDecision::Warn { in_secs: 1 }
        );
        assert_eq!(tracker.decide(&policy, 120), IdleDecision::LockNow);
    }

    #[test]
    fn decide_sanitises_direct_policy() {
        let mut tracker = IdleTracker::new(0);
        let instant = AutoLockPolicy {
            idle_minutes: Some(0),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        assert_eq!(tracker.decide(&instant, 0), IdleDecision::KeepUnlocked);
        let never = AutoLockPolicy {
            idle_minutes: Some(u32::MAX),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        assert_eq!(tracker.decide(&never, 481 * 60), IdleDecision::LockNow);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn policy() -> AutoLockPolicy {
        AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        }
    }
    #[test]
    fn proof7_future_timestamp_does_not_poison_idle_lock() {
        let mut t = IdleTracker::new(1_000);
        t.note_input(1_000_000); // forward clock step / forged input time
                                 // Clock corrected back: must fail secure, not stay
                                 // unlocked until wall time catches up to 1_000_000.
        assert_eq!(t.decide(&policy(), 2_000), IdleDecision::LockNow);
        let mut t2 = IdleTracker::new(1_000);
        t2.note_input(i64::MAX);
        assert_eq!(t2.decide(&policy(), 2_000), IdleDecision::LockNow);
    }
    #[test]
    fn proof7_release_at_credits_when_rest_expired() {
        let mut t = IdleTracker::new(0);
        assert!(t.inhibit("a", "film", 0, 60));
        assert!(t.inhibit("b", "film", 0, 3600));
        // At t=1000, a has expired; releasing b ends inhibition
        // now, so idle counts from 1000, not from a's expiry (60).
        assert!(t.release_at("b", 1_000));
        assert_ne!(t.decide(&policy(), 1_000), IdleDecision::LockNow);
        assert_eq!(t.decide(&policy(), 1_060), IdleDecision::LockNow);
    }
    #[test]
    fn proof7_future_inhibitor_does_not_block_lock_forever() {
        let mut t = IdleTracker::new(1_000);
        assert!(t.inhibit("film", "film", 1_000_000, 3600));
        assert_eq!(t.decide(&policy(), 2_000), IdleDecision::LockNow);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_lock_prefs_canonical_numbers_only() {
        // Signed / leading-zero spellings are not what serialize
        // writes; they must not weaken idle/grace.
        let p = LockPrefs::deserialize("crabby-lock\t1\nidle\t+480\ngrace\t+300\n");
        assert_eq!(p.policy.idle_minutes, Some(5));
        assert_eq!(p.policy.grace_secs, 0);
        let p = LockPrefs::deserialize("crabby-lock\t1\nidle\t0480\ngrace\t0300\n");
        assert_eq!(p.policy.idle_minutes, Some(5));
        assert_eq!(p.policy.grace_secs, 0);
        let p = LockPrefs::deserialize("crabby-lock\t1\nidle\t30\ngrace\t10\n");
        assert_eq!(p.policy.idle_minutes, Some(30));
        assert_eq!(p.policy.grace_secs, 10);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_conflicting_duplicate_prefs_fall_back_to_safe_defaults() {
        let prefs = LockPrefs::deserialize("crabby-lock\t1\nidle\tnever\nidle\t1\nprivacy\tshow-all\nprivacy\thide-all\nsuspend\t0\nsuspend\t1\n");
        let d = LockPrefs::default();
        // Proof24: stricter of the conflicting rows wins,
        // which is stricter than the old safe default.
        assert_eq!(prefs.policy.idle_minutes, Some(1), "weaker idle won");
        assert_eq!(
            prefs.policy.privacy,
            NotificationPrivacy::HideAll,
            "weaker privacy won"
        );
        assert_eq!(
            prefs.policy.lock_on_suspend, d.policy.lock_on_suspend,
            "weaker suspend won"
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_malformed_duplicate_keeps_strict_first_value() {
        // A garbage duplicate is not conflicting evidence
        // (cf. proof14 valid conflicts): it must not reset a
        // strict first value to the weaker default.
        let prefs = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\t1\nidle\tgarbage\nprivacy\thide-all\nprivacy\tgarbage\nmedia\t0\nmedia\tgarbage\nswitching\t0\nswitching\tgarbage\n",
        );
        assert_eq!(prefs.policy.idle_minutes, Some(1), "idle weakened");
        assert_eq!(
            prefs.policy.privacy,
            NotificationPrivacy::HideAll,
            "privacy weakened"
        );
        assert!(!prefs.policy.show_media_controls, "media weakened");
        assert!(!prefs.policy.allow_user_switching, "switching weakened");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_conflicting_duplicate_never_weakens_strict_first() {
        let text = "crabby-lock\t1\nmedia\t0\nmedia\t1\nswitching\t0\nswitching\t1\n\
                    privacy\thide-all\nprivacy\tshow-all\nidle\t1\nidle\tnever\n\
                    suspend\t1\nsuspend\t0\ngrace\t0\ngrace\t60\n";
        let prefs = LockPrefs::deserialize(text);
        assert!(
            !prefs.policy.show_media_controls,
            "media re-enabled by duplicate"
        );
        assert!(
            !prefs.policy.allow_user_switching,
            "switching re-enabled by duplicate"
        );
        assert_eq!(
            prefs.policy.privacy,
            crate::model::NotificationPrivacy::HideAll
        );
        assert_eq!(
            prefs.policy.idle_minutes,
            Some(1),
            "idle weakened by duplicate"
        );
        assert!(
            prefs.policy.lock_on_suspend,
            "suspend lock weakened by duplicate"
        );
        assert_eq!(prefs.policy.grace_secs, 0, "grace widened by duplicate");
        // Stricter duplicate also wins over a weaker first value.
        let text = "crabby-lock\t1\nmedia\t1\nmedia\t0\nidle\tnever\nidle\t2\n";
        let prefs = LockPrefs::deserialize(text);
        assert!(!prefs.policy.show_media_controls);
        assert_eq!(prefs.policy.idle_minutes, Some(2));
    }
}
