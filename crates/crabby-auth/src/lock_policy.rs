//! Enforcement side of the shell lock policy file
//! (`lock-policy.txt`, written by crabby-shell's LockSurface
//! through Settings / confirmed CLI / tighten-only agent verbs).
//!
//! crabby-lock and crabby-login read the same file through
//! here so the policy the user set is the policy the lock and
//! greeter surfaces actually apply: idle timeout, lock on
//! sleep, sign-in after sleep, notification preview redaction,
//! media/widget visibility, configured methods and lockout
//! backoff. Fail-closed throughout:
//! - A missing file yields the restrictive defaults (15 min
//!   idle, lock on sleep, sign-in always, previews hidden).
//! - A file without the exact `crabby-lock-policy\t1` header
//!   is ignored whole (defaults), never partially trusted.
//! - Corrupt fields fall back per-field to the restrictive
//!   default; explicit user choices (including idle off) are
//!   honoured because only the user/CLI could write them —
//!   agent writes are tighten-only at the shell surface.
//! - No credential material is read, stored or verified here,
//!   and nothing in this module can unlock or sign anyone in:
//!   it only decides when to lock and what may be shown.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::{LockoutPolicy, NotificationPrivacy};

pub const MAX_IDLE_TIMEOUT_SECS: i64 = 24 * 3600;
pub const MAX_LOCKOUT_SECS: i64 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequireSignIn {
    Always,
    IfAway,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewMode {
    HideAll,
    ShowSenderOnly,
    ShowAll,
}

impl PreviewMode {
    /// Map onto the lock screen's notification privacy. Note
    /// the shell policy is stricter than the preview default:
    /// HideAll hides even the sender.
    pub fn notification_privacy(self) -> NotificationPrivacy {
        match self {
            PreviewMode::HideAll => NotificationPrivacy::HideAll,
            // Sender-only still hides title/body on the card.
            PreviewMode::ShowSenderOnly => NotificationPrivacy::HideBody,
            PreviewMode::ShowAll => NotificationPrivacy::ShowAll,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EnforcedLockPolicy {
    /// 0 = user explicitly disabled idle auto-lock.
    pub idle_timeout_secs: i64,
    pub lock_on_sleep: bool,
    pub require_sign_in_after_sleep: RequireSignIn,
    pub dynamic_lock: bool,
    pub max_attempts: u32,
    pub base_lockout_secs: i64,
    /// Configured method tokens (password/pin/biometric/
    /// security-key/picture-password), never credentials.
    pub configured_methods: BTreeSet<String>,
    pub preview_mode: PreviewMode,
    pub media_controls_on_lock: bool,
    pub widgets_on_lock: bool,
    /// True when a well-formed policy file was actually read.
    pub from_file: bool,
}

impl Default for EnforcedLockPolicy {
    fn default() -> Self {
        EnforcedLockPolicy {
            idle_timeout_secs: 900,
            lock_on_sleep: true,
            require_sign_in_after_sleep: RequireSignIn::Always,
            dynamic_lock: false,
            max_attempts: 5,
            base_lockout_secs: 30,
            configured_methods: ["password".to_string()].into_iter().collect(),
            preview_mode: PreviewMode::HideAll,
            media_controls_on_lock: true,
            widgets_on_lock: false,
            from_file: false,
        }
    }
}

/// Canonical unsigned decimal as the shell writer emits:
/// digits only, no sign, no leading zeros except `0` itself.
/// `-1`/`+0`/`00` are not writer output; clamping `-1` to 0
/// would turn a corrupt idle row into idle-lock disabled.
fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical signed decimal (dynamic-lock RSSI): optional `-`
/// on a non-zero magnitude, no `+`, no leading zeros.
fn parse_canonical_i64(s: &str) -> Option<i64> {
    let mag = s.strip_prefix('-').unwrap_or(s);
    let v = parse_canonical_u64(mag)?;
    if s.starts_with('-') {
        if v == 0 {
            return None;
        }
        i64::try_from(v).ok().map(|v| -v)
    } else {
        i64::try_from(v).ok()
    }
}

fn parse_flag(s: &str) -> Option<bool> {
    match s {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

impl EnforcedLockPolicy {
    pub fn from_text(text: &str) -> EnforcedLockPolicy {
        // Writer shape is LF lines, no blanks, known keys only:
        // CRLF/blank/unknown-row files are foreign, and honouring
        // a weakened row from one is exactly the forgery shape.
        if text.contains('\r')
            || !text.ends_with('\n')
            || !(2..=257).contains(&text.lines().count())
            || text.lines().skip(1).any(|l| l.is_empty())
        {
            return EnforcedLockPolicy::default();
        }
        let mut lines = text.lines();
        // Header must match exactly; anything else is not a
        // policy file we trust (fail closed to defaults).
        if lines.next() != Some("crabby-lock-policy\t1") {
            return EnforcedLockPolicy::default();
        }
        let mut p = EnforcedLockPolicy {
            from_file: true,
            ..EnforcedLockPolicy::default()
        };
        // The writer emits each key once. A differing duplicate
        // is a splice of two policies: neither first-wins nor
        // last-wins may honour a weakened row (idle-off,
        // previews shown) from it, so defaults whole.
        // Identical duplicates carry no ambiguity.
        let mut seen: Vec<(&str, Vec<&str>)> = Vec::new();
        for line in lines.take(256) {
            let parts: Vec<&str> = line.split('\t').collect();
            let Some(key) = parts.first().copied() else {
                continue;
            };
            if !matches!(
                key,
                "idle"
                    | "lock_on_sleep"
                    | "require"
                    | "dynamic"
                    | "attempts"
                    | "methods"
                    | "preview"
                    | "media"
                    | "widgets"
            ) {
                return EnforcedLockPolicy::default();
            }
            // Exact writer arity per key: a row with missing or
            // extra fields is foreign shape, defaults whole.
            let arity_ok = match key {
                "dynamic" => parts.len() == 4,
                "attempts" => parts.len() == 3,
                _ => parts.len() == 2,
            };
            if !arity_ok {
                return EnforcedLockPolicy::default();
            }
            if let Some((_, prior)) = seen.iter().find(|(k, _)| *k == key) {
                if *prior != parts {
                    return EnforcedLockPolicy::default();
                }
                continue;
            }
            seen.push((key, parts.clone()));
            match parts.as_slice() {
                ["idle", v] => {
                    // Out-of-range is not writer output: keep the
                    // restrictive default rather than clamping a
                    // forged huge idle down to a still-weak 24h.
                    if let Some(n) =
                        parse_canonical_u64(v).filter(|n| *n <= MAX_IDLE_TIMEOUT_SECS as u64)
                    {
                        p.idle_timeout_secs = n as i64;
                    }
                }
                ["lock_on_sleep", v] => {
                    if let Some(on) = parse_flag(v) {
                        p.lock_on_sleep = on;
                    }
                }
                ["require", v] => {
                    p.require_sign_in_after_sleep = match *v {
                        "always" => RequireSignIn::Always,
                        "if-away" => RequireSignIn::IfAway,
                        "never" => RequireSignIn::Never,
                        _ => RequireSignIn::Always,
                    };
                }
                ["dynamic", on, rssi, grace] => {
                    // The whole row must be writer-shaped; a
                    // garbage RSSI/grace is not a dynamic-lock
                    // policy anyone configured.
                    if let (Some(on), Some(rssi), Some(grace)) = (
                        parse_flag(on),
                        parse_canonical_i64(rssi).filter(|n| (-120..=-30).contains(n)),
                        parse_canonical_u64(grace).filter(|n| *n <= 3600),
                    ) {
                        let _ = (rssi, grace);
                        p.dynamic_lock = on;
                    }
                }
                ["attempts", max, base] => {
                    // Whole row in writer range or defaults whole:
                    // clamping attempts 21+ down to 20 (or base
                    // 3601 to 3600) honours a forged weakening
                    // the writer never emitted.
                    if let (Some(max), Some(base)) = (
                        parse_canonical_u64(max).filter(|n| (1..=20).contains(n)),
                        parse_canonical_u64(base)
                            .filter(|n| (1..=MAX_LOCKOUT_SECS as u64).contains(n)),
                    ) {
                        p.max_attempts = max as u32;
                        p.base_lockout_secs = base as i64;
                    }
                }
                ["methods", v] => {
                    // Exact token list: empty elements, unknown
                    // tokens, or duplicates are not writer
                    // output; keep the default method set whole
                    // rather than honouring a subset.
                    if v.is_empty() {
                        // Writer empty set: no method configured.
                        // Defaulting to password would invent one.
                        p.configured_methods = BTreeSet::new();
                        continue;
                    }
                    let tokens: Vec<&str> = v.split(',').collect();
                    let set: BTreeSet<String> = tokens.iter().map(|m| m.to_string()).collect();
                    if !tokens.is_empty()
                        && set.len() == tokens.len()
                        && tokens.iter().all(|m| {
                            matches!(
                                *m,
                                "password"
                                    | "pin"
                                    | "biometric"
                                    | "security-key"
                                    | "picture-password"
                            )
                        })
                    {
                        p.configured_methods = set;
                    }
                }
                ["preview", v] => {
                    p.preview_mode = match *v {
                        "hide" => PreviewMode::HideAll,
                        "sender" => PreviewMode::ShowSenderOnly,
                        "show" => PreviewMode::ShowAll,
                        _ => PreviewMode::HideAll,
                    };
                }
                ["media", v] => {
                    if let Some(on) = parse_flag(v) {
                        p.media_controls_on_lock = on;
                    }
                }
                ["widgets", v] => {
                    if let Some(on) = parse_flag(v) {
                        p.widgets_on_lock = on;
                    }
                }
                _ => {}
            }
        }
        p
    }

    pub fn load_from(path: &std::path::Path) -> EnforcedLockPolicy {
        // Guarded bounded read (family-gate pattern): no-follow,
        // non-blocking open so a symlinked policy or a fifo at
        // the policy path refuses instead of redirecting or
        // blocking the greeter; regular files only; group/world-
        // writable is forgeable by others, so defaults win;
        // cap+1 bytes so oversize is proven, never truncated
        // into a parseable prefix or slurped unbounded.
        use std::io::Read;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o400000 | 0o4000;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let flags = 0x0100 | 0x0004;
            options.custom_flags(flags);
        }
        let Ok(file) = options.open(path) else {
            return EnforcedLockPolicy::default();
        };
        let Ok(meta) = file.metadata() else {
            return EnforcedLockPolicy::default();
        };
        if !meta.is_file() {
            return EnforcedLockPolicy::default();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o022 != 0 {
                return EnforcedLockPolicy::default();
            }
        }
        let mut buf = Vec::new();
        if file.take(64 * 1024 + 1).read_to_end(&mut buf).is_err() || buf.len() > 64 * 1024 {
            return EnforcedLockPolicy::default();
        }
        String::from_utf8(buf)
            .map(|t| EnforcedLockPolicy::from_text(&t))
            .unwrap_or_default()
    }

    /// Idle auto-lock decision (seconds since last input).
    pub fn should_lock_idle(&self, idle_secs: i64) -> bool {
        self.idle_timeout_secs > 0 && idle_secs >= self.idle_timeout_secs
    }

    /// Wake-from-sleep decision: must the session be (or stay)
    /// locked, requiring sign-in per policy?
    pub fn must_lock_on_wake(&self, away_secs: i64) -> bool {
        self.lock_on_sleep
            && match self.require_sign_in_after_sleep {
                RequireSignIn::Always => true,
                RequireSignIn::IfAway => {
                    self.idle_timeout_secs > 0 && away_secs >= self.idle_timeout_secs
                }
                RequireSignIn::Never => false,
            }
    }

    /// Is this method token configured? Unknown/unconfigured
    /// methods are refused before any authenticator is asked.
    pub fn method_allowed(&self, method: &str) -> bool {
        self.configured_methods.contains(method)
    }

    /// Lockout backoff for the lock/login controllers: the
    /// policy's max attempts become the free allowance minus
    /// one (the attempt that reaches the cap locks out), base
    /// delay and cap from the same file. Never weaker than a
    /// 1s delay once the cap is hit.
    pub fn lockout_policy(&self) -> LockoutPolicy {
        LockoutPolicy {
            free_attempts: self.max_attempts.saturating_sub(1),
            base_secs: self.base_lockout_secs.clamp(1, MAX_LOCKOUT_SECS),
            max_secs: MAX_LOCKOUT_SECS,
        }
    }

    /// What a notification may show: (title, body) redacted
    /// per preview mode.
    pub fn redact(&self, sender: &str, title: &str, body: &str) -> (String, String) {
        match self.preview_mode {
            PreviewMode::HideAll => ("Notification".into(), String::new()),
            PreviewMode::ShowSenderOnly => {
                // Sender is readout text: escapes/invisibles must
                // not reach the lock surface through redaction.
                let clean: String = sender
                    .chars()
                    .filter(|c| !c.is_control() && !crate::is_format_spoof(*c))
                    .take(80)
                    .collect();
                let clean = clean.trim().to_string();
                (
                    if clean.is_empty() {
                        "Notification".into()
                    } else {
                        clean
                    },
                    String::new(),
                )
            }
            PreviewMode::ShowAll => {
                // Opt-in content is still readout text: escapes
                // and invisibles must not reach the lock surface,
                // and length is capped like the sender path.
                let clean = |s: &str, cap: usize| {
                    s.chars()
                        .filter(|c| !c.is_control() && !crate::is_format_spoof(*c))
                        .take(cap)
                        .collect::<String>()
                        .trim()
                        .to_string()
                };
                let title = clean(title, 80);
                (
                    if title.is_empty() {
                        "Notification".into()
                    } else {
                        title
                    },
                    clean(body, 280),
                )
            }
        }
    }

    /// One-line honest summary for status lines.
    pub fn summary(&self) -> String {
        format!(
            "lock policy {}: idle {}, lock on sleep {}, previews {}, media {}, widgets {}",
            if self.from_file {
                "from Settings"
            } else {
                "defaults (no policy file)"
            },
            if self.idle_timeout_secs <= 0 {
                "off".to_string()
            } else {
                format!("{}s", self.idle_timeout_secs)
            },
            if self.lock_on_sleep { "on" } else { "off" },
            match self.preview_mode {
                PreviewMode::HideAll => "hidden",
                PreviewMode::ShowSenderOnly => "sender only",
                PreviewMode::ShowAll => "shown",
            },
            if self.media_controls_on_lock {
                "shown"
            } else {
                "hidden"
            },
            if self.widgets_on_lock {
                "shown"
            } else {
                "hidden"
            },
        )
    }
}

/// Where crabby-lock/login find the shell's policy file:
/// `CRABBY_LOCK_POLICY_FILE`, else
/// `$CRABBY_SHELL_DATA_DIR/lock-policy.txt`, else the shell
/// data dir under XDG/HOME (mirrors crabby-shell::data_dir).
pub fn lock_policy_path() -> PathBuf {
    lock_policy_path_from(
        std::env::var("CRABBY_LOCK_POLICY_FILE").ok().as_deref(),
        std::env::var("CRABBY_SHELL_DATA_DIR").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        std::env::var("XDG_DATA_HOME").ok().as_deref(),
    )
}

/// Pure core of [`lock_policy_path`]. Absolute bases only: a
/// relative env/XDG/HOME value would resolve the enforced
/// policy into the greeter's cwd, where a planted file could
/// weaken locking; with no absolute base the path is under
/// `/nonexistent`, so defaults apply (lock live.rs pattern).
pub fn lock_policy_path_from(
    env_file: Option<&str>,
    shell_data_dir: Option<&str>,
    home: Option<&str>,
    xdg_data: Option<&str>,
) -> PathBuf {
    // Absolute is not enough: `..`/`.` detours and control or
    // format characters in a base path are not writer/home shape.
    fn clean_abs(p: &str) -> bool {
        p.len() > 1
            && std::path::Path::new(p).is_absolute()
            && !p
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
            && p.split('/')
                .skip(1)
                .all(|part| !part.is_empty() && part != "." && part != "..")
    }
    if let Some(p) = env_file.filter(|p| clean_abs(p)) {
        return PathBuf::from(p);
    }
    if let Some(dir) = shell_data_dir.filter(|p| clean_abs(p)) {
        return PathBuf::from(dir).join("lock-policy.txt");
    }
    let data = xdg_data
        .filter(|s| clean_abs(s))
        .map(PathBuf::from)
        .or_else(|| {
            home.filter(|h| clean_abs(h))
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from("/nonexistent/.local/share"));
    data.join("crabby-shell").join("lock-policy.txt")
}

pub fn load_enforced() -> EnforcedLockPolicy {
    EnforcedLockPolicy::load_from(&lock_policy_path())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "crabby-lock-policy\t1\nidle\t300\nlock_on_sleep\t1\nrequire\tif-away\ndynamic\t1\t-80\t30\nattempts\t3\t10\nmethods\tpassword,pin\npreview\tsender\nmedia\t0\nwidgets\t1\n";

    #[test]
    fn parses_shell_policy_and_enforces() {
        let p = EnforcedLockPolicy::from_text(SAMPLE);
        assert!(p.from_file);
        assert!(p.should_lock_idle(300));
        assert!(!p.should_lock_idle(299));
        assert!(p.must_lock_on_wake(600));
        assert!(!p.must_lock_on_wake(60));
        assert!(p.method_allowed("pin"));
        assert!(!p.method_allowed("biometric"));
        assert_eq!(
            p.redact("Mail", "Secret", "body"),
            ("Mail".into(), String::new())
        );
        assert!(!p.media_controls_on_lock && p.widgets_on_lock);
        let lockout = p.lockout_policy();
        assert_eq!(lockout.free_attempts, 2);
        assert_eq!(lockout.delay_after(3), 10);
        assert_eq!(lockout.delay_after(4), 20);
    }

    #[test]
    fn missing_or_forged_file_fails_closed() {
        for text in [
            "",
            "idle\t0\npreview\tshow\n",
            "crabby-lock-policy\t2\nidle\t0\n",
        ] {
            let p = EnforcedLockPolicy::from_text(text);
            assert!(!p.from_file);
            assert_eq!(p.idle_timeout_secs, 900);
            assert!(p.lock_on_sleep);
            assert_eq!(p.preview_mode, PreviewMode::HideAll);
            assert!(p.must_lock_on_wake(0));
        }
        // Corrupt fields keep restrictive defaults per-field.
        let p = EnforcedLockPolicy::from_text(
            "crabby-lock-policy\t1\nidle\tbanana\npreview\tbanana\nattempts\t0\t0\nmethods\tbogus\n",
        );
        assert_eq!(p.idle_timeout_secs, 900);
        assert_eq!(p.preview_mode, PreviewMode::HideAll);
        assert_eq!(p.max_attempts, 5); // proof140: 0 is not writer output, no clamp
        assert!(p.method_allowed("password"));
    }

    #[test]
    fn proof37_appended_rows_cannot_weaken_policy() {
        // Differing duplicate keys poison the file whole
        // (proof173): an appended forged row cannot disable
        // idle/sleep locking or show previews, and neither
        // can the strict rows it was spliced onto be honoured.
        let p = EnforcedLockPolicy::from_text(
            "crabby-lock-policy\t1\nidle\t300\nlock_on_sleep\t1\nrequire\talways\npreview\thide\nmethods\tpassword\nidle\t0\nlock_on_sleep\t0\nrequire\tnever\npreview\tshow\nmethods\tpin\n",
        );
        assert!(!p.from_file);
        assert_eq!(p.idle_timeout_secs, 900);
        assert!(p.lock_on_sleep);
        assert_eq!(p.require_sign_in_after_sleep, RequireSignIn::Always);
        assert_eq!(p.preview_mode, PreviewMode::HideAll);
        assert!(p.method_allowed("password") && !p.method_allowed("pin"));
        // Non-canonical numerics keep restrictive defaults:
        // -1 must not clamp to idle-off, +0/00 are not writer output.
        for bad in ["-1", "+0", "00", " 0"] {
            let p = EnforcedLockPolicy::from_text(&format!("crabby-lock-policy\t1\nidle\t{bad}\n"));
            assert_eq!(p.idle_timeout_secs, 900, "idle {bad:?}");
        }
        let p = EnforcedLockPolicy::from_text(
            "crabby-lock-policy\t1\nattempts\t-1\t-5\nlock_on_sleep\tbanana\nmedia\tbanana\ndynamic\t1\tbanana\t30\nmethods\tpassword,,pin\n",
        );
        assert_eq!((p.max_attempts, p.base_lockout_secs), (5, 30));
        assert!(p.lock_on_sleep && p.media_controls_on_lock);
        assert!(!p.dynamic_lock, "garbage rssi row is not dynamic lock");
        assert!(p.method_allowed("password") && !p.method_allowed("pin"));
        // Relative env/XDG/HOME never resolve into the cwd.
        let path = lock_policy_path_from(
            Some("relative/policy.txt"),
            Some("relative-data"),
            Some("relative-home"),
            Some("relative-xdg"),
        );
        assert!(path.is_absolute(), "{path:?}");
        assert!(!path.starts_with("relative"));
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_policy_shape_and_redact_and_paths() {
        // CRLF / blank / unknown rows are not writer output: defaults whole,
        // never a weakened idle/preview honoured from a foreign file.
        for text in [
            "crabby-lock-policy\t1\r\nidle\t0\r\npreview\tshow\r\n",
            "crabby-lock-policy\t1\n\nidle\t0\n",
            "crabby-lock-policy\t1\nbogus\t1\nidle\t0\n",
        ] {
            let p = EnforcedLockPolicy::from_text(text);
            assert!(!p.from_file, "{text:?}");
            assert_eq!(p.idle_timeout_secs, 900);
            assert_eq!(p.preview_mode, PreviewMode::HideAll);
        }
        // Writer empty method set means no method, not default password.
        let p = EnforcedLockPolicy::from_text("crabby-lock-policy\t1\nmethods\t\n");
        assert!(p.configured_methods.is_empty());
        assert!(!p.method_allowed("password"));
        // Sender-only redaction must not leak escapes/invisibles.
        let mut p = EnforcedLockPolicy::default();
        p.preview_mode = PreviewMode::ShowSenderOnly;
        assert_eq!(
            p.redact("Mail\u{1b}[31m\u{202e}\u{2800}", "t", "b").0,
            "Mail[31m"
        );
        assert_eq!(p.redact("\u{202e}\u{2800}", "t", "b").0, "Notification");
        // Absolute-but-traversing/format paths never resolve as policy.
        let path = lock_policy_path_from(
            Some("/tmp/../etc/policy.txt"),
            None,
            Some("/home/\u{202e}evil"),
            None,
        );
        assert!(!path.to_string_lossy().contains(".."), "{path:?}");
        assert!(!path.to_string_lossy().contains('\u{202e}'), "{path:?}");
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_showall_redact_and_writer_shape_and_summary() {
        let mut p = EnforcedLockPolicy::default();
        p.preview_mode = PreviewMode::ShowAll;
        let (title, body) = p.redact(
            "Mail",
            "Hi\u{1b}[31m\u{202e}\u{2800}",
            "Body\u{2061}\u{17b4}\u{ffa0} text",
        );
        assert_eq!(title, "Hi[31m");
        assert_eq!(body, "Body text");
        let (title, body) = p.redact("M", &"t".repeat(500), &"b".repeat(1000));
        assert!(title.chars().count() <= 80 && body.chars().count() <= 280);
        for text in [
            "crabby-lock-policy\t1\nidle\t0\npreview\tshow",
            "crabby-lock-policy\t1\nidle\t0\textra\npreview\tshow\n",
            "crabby-lock-policy\t1\nattempts\t3\npreview\tshow\n",
        ] {
            let p = EnforcedLockPolicy::from_text(text);
            assert!(!p.from_file, "{text:?}");
            assert_eq!(p.idle_timeout_secs, 900);
            assert_eq!(p.preview_mode, PreviewMode::HideAll);
        }
        let mut p = EnforcedLockPolicy::default();
        p.idle_timeout_secs = -5;
        assert!(p.summary().contains("idle off"), "{}", p.summary());
    }
    #[test]
    fn proof140_out_of_range_rows_keep_restrictive_defaults_not_clamps() {
        let p = EnforcedLockPolicy::from_text(
            "crabby-lock-policy\t1\nidle\t86401\nattempts\t21\t3601\n",
        );
        assert_eq!(p.idle_timeout_secs, 900);
        assert_eq!(p.max_attempts, 5);
        assert_eq!(p.base_lockout_secs, 30);
        let p = EnforcedLockPolicy::from_text("crabby-lock-policy\t1\nattempts\t0\t0\n");
        assert_eq!((p.max_attempts, p.base_lockout_secs), (5, 30));
        // In-range writer values still honoured, boundaries included.
        let p = EnforcedLockPolicy::from_text(
            "crabby-lock-policy\t1\nidle\t86400\nattempts\t20\t3600\n",
        );
        assert_eq!(
            (p.idle_timeout_secs, p.max_attempts, p.base_lockout_secs),
            (86400, 20, 3600)
        );
    }
}

#[cfg(test)]
mod proof173_tests {
    use super::*;
    #[test]
    fn proof173_differing_duplicates_and_header_only_poison_whole() {
        // Differing duplicate rows are a splice of two policies:
        // neither first-wins nor last-wins may honour a weakened
        // row from it; defaults whole.
        for text in [
            "crabby-lock-policy\t1\nidle\t300\nidle\t0\npreview\tshow\n",
            "crabby-lock-policy\t1\npreview\thide\npreview\tshow\nidle\t0\n",
            "crabby-lock-policy\t1\nrequire\talways\nrequire\tnever\n",
            "crabby-lock-policy\t1\nmethods\tpassword\nmethods\tpin\n",
            "crabby-lock-policy\t1\nattempts\t3\t10\nattempts\t20\t1\n",
        ] {
            let p = EnforcedLockPolicy::from_text(text);
            assert!(!p.from_file, "{text:?}");
            assert_eq!(p.idle_timeout_secs, 900, "{text:?}");
            assert_eq!(p.preview_mode, PreviewMode::HideAll, "{text:?}");
            assert_eq!(p.require_sign_in_after_sleep, RequireSignIn::Always);
            assert!(p.method_allowed("password") && !p.method_allowed("pin"));
        }
        // Identical duplicates carry no splice ambiguity.
        let p = EnforcedLockPolicy::from_text(
            "crabby-lock-policy\t1\nidle\t300\nidle\t300\npreview\thide\n",
        );
        assert!(p.from_file);
        assert_eq!(p.idle_timeout_secs, 300);
        // Header alone is not a policy the writer emitted.
        let p = EnforcedLockPolicy::from_text("crabby-lock-policy\t1\n");
        assert!(!p.from_file);
        assert_eq!(p.idle_timeout_secs, 900);
    }
    #[test]
    fn proof173_showall_redact_empty_title_falls_back() {
        let mut p = EnforcedLockPolicy::default();
        p.preview_mode = PreviewMode::ShowAll;
        assert_eq!(
            p.redact("Mail", "\u{202e}\u{2800}", "body"),
            ("Notification".into(), "body".into())
        );
        assert_eq!(p.redact("Mail", "  ", "body").0, "Notification");
        assert_eq!(p.redact("Mail", "Hi", "body").0, "Hi");
    }
}
