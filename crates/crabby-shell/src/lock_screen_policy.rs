//! Lock screen / sign-in Leap-5 policy model, fail-closed.
//!
//! `docs/LOCK_SCREEN.md` and `docs/LOGIN_LOCK_INTEGRATION.md`
//! specify the compositor lock and authenticator wiring; account
//! settings carry sign-in option stubs. What was missing is the
//! pure policy layer between them: when the shell must lock
//! (idle, sleep, dynamic-lock proximity), how failed attempts
//! back off, which methods may unlock, and what the lock screen
//! may show. This module is that layer.
//!
//! Fail-closed rules, no exceptions:
//! - Only an explicit `AuthOutcome::Success` from a method that
//!   is both configured and currently available unlocks.
//! - Error, timeout, unavailable backend, unknown method, and
//!   attempts during lockout all keep the session locked and
//!   (except during lockout) count toward the next lockout.
//! - No credential material is ever stored here: no PIN, no
//!   password, no hash. Policy and audit only; verification
//!   belongs to the platform authenticator (PAM / Windows Hello /
//!   logind), which this model never impersonates.
//! - Lock-screen notification previews default to hidden.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const MAX_AUDIT: usize = 256;
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;
pub const DEFAULT_BASE_LOCKOUT_SECS: i64 = 30;
pub const MAX_LOCKOUT_SECS: i64 = 3600;
pub const MAX_IDLE_TIMEOUT_SECS: i64 = 24 * 3600;

// ---------------------------------------------------------------- methods

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthMethod {
    Password,
    Pin,
    Biometric,
    SecurityKey,
    PicturePassword,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Password => "password",
            AuthMethod::Pin => "pin",
            AuthMethod::Biometric => "biometric",
            AuthMethod::SecurityKey => "security-key",
            AuthMethod::PicturePassword => "picture-password",
        }
    }
    pub fn parse(s: &str) -> Option<AuthMethod> {
        match s.trim() {
            "password" => Some(AuthMethod::Password),
            "pin" => Some(AuthMethod::Pin),
            "biometric" => Some(AuthMethod::Biometric),
            "security-key" => Some(AuthMethod::SecurityKey),
            "picture-password" => Some(AuthMethod::PicturePassword),
            _ => None,
        }
    }
    /// Methods that must never be the *only* way in: hardware can
    /// vanish, so a knowledge factor stays required as fallback.
    pub fn needs_fallback(self) -> bool {
        matches!(self, AuthMethod::Biometric | AuthMethod::SecurityKey)
    }
}

/// What the platform authenticator reported. Anything that is not
/// `Success` is a failure; there is no "probably fine" outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    Success,
    WrongCredential,
    Cancelled,
    Timeout,
    BackendError,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    Unlocked,
    Locked,
    /// Locked and refusing all attempts until the timestamp.
    Lockout {
        until_unix: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptVerdict {
    Unlocked,
    /// Still locked; attempts remaining before lockout.
    Refused {
        attempts_left: u32,
    },
    /// This failure triggered (or extended) a lockout.
    LockedOut {
        until_unix: i64,
    },
    /// Attempt made during an active lockout: refused without
    /// consulting the authenticator result at all.
    RefusedDuringLockout {
        until_unix: i64,
    },
    /// Method not configured/available: refused, counts as failure.
    MethodNotAllowed {
        attempts_left: u32,
    },
}

// ---------------------------------------------------------------- policy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequireSignIn {
    Always,
    /// Only if away longer than the idle timeout.
    IfAway,
    Never,
}
impl RequireSignIn {
    pub fn as_str(self) -> &'static str {
        match self {
            RequireSignIn::Always => "always",
            RequireSignIn::IfAway => "if-away",
            RequireSignIn::Never => "never",
        }
    }
    pub fn parse(s: &str) -> Option<RequireSignIn> {
        match s.trim() {
            "always" => Some(RequireSignIn::Always),
            "if-away" => Some(RequireSignIn::IfAway),
            "never" => Some(RequireSignIn::Never),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewMode {
    HideAll,
    ShowSenderOnly,
    ShowAll,
}
impl PreviewMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PreviewMode::HideAll => "hide",
            PreviewMode::ShowSenderOnly => "sender",
            PreviewMode::ShowAll => "show",
        }
    }
    pub fn parse(s: &str) -> Option<PreviewMode> {
        match s.trim() {
            "hide" => Some(PreviewMode::HideAll),
            "sender" => Some(PreviewMode::ShowSenderOnly),
            "show" => Some(PreviewMode::ShowAll),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LockPolicy {
    /// 0 = never auto-lock on idle (allowed, but `warnings` flags it).
    pub idle_timeout_secs: i64,
    pub lock_on_sleep: bool,
    pub require_sign_in_after_sleep: RequireSignIn,
    /// Dynamic lock: lock when the paired device's signal drops
    /// below `dynamic_lock_rssi_dbm` for `dynamic_lock_grace_secs`.
    pub dynamic_lock: bool,
    pub dynamic_lock_rssi_dbm: i32,
    pub dynamic_lock_grace_secs: i64,
    pub max_attempts: u32,
    pub base_lockout_secs: i64,
    pub configured_methods: BTreeSet<AuthMethod>,
    pub preview_mode: PreviewMode,
    pub media_controls_on_lock: bool,
    pub widgets_on_lock: bool,
}

impl Default for LockPolicy {
    fn default() -> Self {
        LockPolicy {
            idle_timeout_secs: 900,
            lock_on_sleep: true,
            require_sign_in_after_sleep: RequireSignIn::Always,
            dynamic_lock: false,
            dynamic_lock_rssi_dbm: -80,
            dynamic_lock_grace_secs: 30,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            base_lockout_secs: DEFAULT_BASE_LOCKOUT_SECS,
            configured_methods: [AuthMethod::Password].into_iter().collect(),
            preview_mode: PreviewMode::HideAll,
            media_controls_on_lock: true,
            widgets_on_lock: false,
        }
    }
}

/// The only boolean spellings `to_text` emits.
fn parse_flag(v: &str) -> Option<bool> {
    match v {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

impl LockPolicy {
    /// Human warnings for risky-but-allowed combinations. These
    /// never silently "fix" the user's choice; Settings shows them.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        // `<= 0`, not just `== 0`: a forged/hand-edited
        // negative timeout also disables auto-lock
        // (`tick_idle` requires `> 0`) and must warn too.
        if self.idle_timeout_secs <= 0 {
            w.push("Auto-lock is off: the session stays unlocked until you lock it".into());
        }
        if !self.lock_on_sleep {
            w.push("Waking from sleep will not lock the session".into());
        }
        if self.require_sign_in_after_sleep == RequireSignIn::Never {
            w.push("No sign-in is required after sleep".into());
        }
        if self.configured_methods.is_empty() {
            w.push("No sign-in method is configured; unlock will be impossible".into());
        }
        if self.configured_methods.iter().all(|m| m.needs_fallback()) {
            w.push("Only hardware sign-in is configured; add a password or PIN fallback".into());
        }
        if self.preview_mode == PreviewMode::ShowAll {
            w.push("Notification contents are visible on the lock screen".into());
        }
        // Out-of-from_text-range forged values warn instead of
        // reporting clean (proof23).
        if self.idle_timeout_secs > MAX_IDLE_TIMEOUT_SECS {
            w.push("Auto-lock timeout is beyond the supported range".into());
        }
        if !(1..=20).contains(&self.max_attempts) {
            w.push("Maximum sign-in attempts is outside the supported range".into());
        }
        if !(1..=MAX_LOCKOUT_SECS).contains(&self.base_lockout_secs) {
            w.push("Lockout duration is outside the supported range".into());
        }
        if self.dynamic_lock
            && (!(-120..=-30).contains(&self.dynamic_lock_rssi_dbm)
                || !(0..=3600).contains(&self.dynamic_lock_grace_secs))
        {
            w.push("Dynamic lock proximity settings are outside the supported range".into());
        }
        w
    }

    /// Lockout duration for the n-th consecutive lockout (1-based):
    /// exponential backoff, capped.
    pub fn lockout_secs(&self, lockout_number: u32) -> i64 {
        let shift = lockout_number.saturating_sub(1).min(20);
        self.base_lockout_secs
            .saturating_mul(1i64 << shift)
            .min(MAX_LOCKOUT_SECS)
            .max(1)
    }

    pub fn to_text(&self) -> String {
        // Canonical export (proof25): forged numerics clamp
        // to the ranges from_text accepts, so a reload never
        // silently substitutes defaults for the policy.
        // Empty set encodes as explicit `none` (proof25):
        // an empty methods line stays corrupt-and-default.
        let methods: Vec<&str> = if self.configured_methods.is_empty() {
            vec!["none"]
        } else {
            self.configured_methods.iter().map(|m| m.as_str()).collect()
        };
        format!(
            "crabby-lock-policy\t1\nidle\t{}\nlock_on_sleep\t{}\nrequire\t{}\n\
             dynamic\t{}\t{}\t{}\nattempts\t{}\t{}\nmethods\t{}\npreview\t{}\n\
             media\t{}\nwidgets\t{}\n",
            self.idle_timeout_secs.clamp(0, MAX_IDLE_TIMEOUT_SECS),
            self.lock_on_sleep as u8,
            self.require_sign_in_after_sleep.as_str(),
            self.dynamic_lock as u8,
            self.dynamic_lock_rssi_dbm.clamp(-120, -30),
            self.dynamic_lock_grace_secs.clamp(0, 3600),
            self.max_attempts.clamp(1, 20),
            self.base_lockout_secs.clamp(1, MAX_LOCKOUT_SECS),
            methods.join(","),
            self.preview_mode.as_str(),
            self.media_controls_on_lock as u8,
            self.widgets_on_lock as u8,
        )
    }

    /// Corrupt or missing fields fall back to the safe default for
    /// that field, never to a permissive value: a hand-edited file
    /// cannot disable lockout or enable previews by accident.
    pub fn from_text(text: &str) -> LockPolicy {
        // The header is mandatory: headerless text is not a
        // lock policy, and safe defaults stand whole rather
        // than applying stray permissive lines.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-lock-policy\t1") {
            return LockPolicy::default();
        }
        // Canonical decimal only (the writer's spelling):
        // signed/leading-zero/padded numbers refuse the field
        // instead of being clamped or repaired into policy.
        fn canonical(v: &str) -> Option<i64> {
            let digits = v.strip_prefix('-').unwrap_or(v);
            if digits.is_empty()
                || !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
                || v == "-0"
            {
                return None;
            }
            v.parse().ok()
        }
        let mut p = LockPolicy::default();
        // First VALID occurrence of each key stands: a later
        // duplicate line must not weaken an earlier strict
        // one (`idle 60` then `idle 0`), but a malformed first
        // line must not block a later stricter valid one
        // (`idle garbage` then `idle 60`) either.
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for line in lines.take(256) {
            let parts: Vec<&str> = line.split('\t').collect();
            if let Some(key) = parts.first() {
                if matches!(
                    *key,
                    "idle"
                        | "lock_on_sleep"
                        | "require"
                        | "dynamic"
                        | "attempts"
                        | "methods"
                        | "preview"
                        | "media"
                        | "widgets"
                ) && seen.contains(key)
                {
                    continue;
                }
            }
            let applied = match parts.as_slice() {
                ["idle", v] => match canonical(v) {
                    Some(n) if (0..=MAX_IDLE_TIMEOUT_SECS).contains(&n) => {
                        p.idle_timeout_secs = n;
                        true
                    }
                    _ => false,
                },
                ["lock_on_sleep", v] => match parse_flag(v) {
                    Some(b) => {
                        p.lock_on_sleep = b;
                        true
                    }
                    None => false,
                },
                ["require", v] => match RequireSignIn::parse(v).filter(|r| r.as_str() == *v) {
                    Some(r) => {
                        p.require_sign_in_after_sleep = r;
                        true
                    }
                    None => false,
                },
                // All-or-nothing: a partial dynamic line must
                // not enable dynamic lock with guessed fields
                // or block a later complete line.
                ["dynamic", on, rssi, grace] => {
                    match (parse_flag(on), canonical(rssi), canonical(grace)) {
                        (Some(b), Some(r), Some(g))
                            if (-120..=-30).contains(&r) && (0..=3600).contains(&g) =>
                        {
                            p.dynamic_lock = b;
                            p.dynamic_lock_rssi_dbm = r as i32;
                            p.dynamic_lock_grace_secs = g;
                            true
                        }
                        _ => false,
                    }
                }
                ["attempts", max, base] => match (canonical(max), canonical(base)) {
                    (Some(m), Some(b))
                        if (1..=20).contains(&m) && (1..=MAX_LOCKOUT_SECS).contains(&b) =>
                    {
                        p.max_attempts = m as u32;
                        p.base_lockout_secs = b;
                        true
                    }
                    _ => false,
                },
                ["methods", v] => {
                    // Every named method must be exact and
                    // distinct; junk is not filtered into a
                    // policy the file did not declare.
                    let mut set = BTreeSet::new();
                    // Explicit `none` means no method
                    // configured (proof25); empty stays
                    // corrupt and falls back to default.
                    let ok = *v == "none"
                        || v.split(',').all(|part| {
                            AuthMethod::parse(part)
                                .filter(|m| m.as_str() == part)
                                .is_some_and(|m| set.insert(m))
                        });
                    if ok {
                        p.configured_methods = set;
                        true
                    } else {
                        false
                    }
                }
                ["preview", v] => match PreviewMode::parse(v).filter(|m| m.as_str() == *v) {
                    Some(m) => {
                        p.preview_mode = m;
                        true
                    }
                    None => false,
                },
                ["media", v] => match parse_flag(v) {
                    Some(b) => {
                        p.media_controls_on_lock = b;
                        true
                    }
                    None => false,
                },
                ["widgets", v] => match parse_flag(v) {
                    Some(b) => {
                        p.widgets_on_lock = b;
                        true
                    }
                    None => false,
                },
                _ => false,
            };
            if applied {
                if let Some(key) = parts.first() {
                    seen.insert(key);
                }
            }
        }
        p
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        // Atomic replace, 0600 on Unix (shared surface store
        // writer): a crash mid-write never leaves a torn
        // policy crabby-lock/login would half-trust.
        crate::shell_surfaces::write_atomic(path, &self.to_text())
    }
    pub fn load_from(path: &Path) -> LockPolicy {
        LockPolicy::from_text(&crate::core::read_text_bounded(path, 64 * 1024))
    }
}

pub fn lock_policy_path(data_dir: &Path) -> PathBuf {
    data_dir.join("lock-policy.txt")
}

// ---------------------------------------------------------------- session

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReason {
    Manual,
    IdleTimeout,
    Sleep,
    DynamicLock,
    Startup,
    /// Backend/compositor error: fail closed and lock.
    BackendError,
}
impl LockReason {
    pub fn as_str(self) -> &'static str {
        match self {
            LockReason::Manual => "manual",
            LockReason::IdleTimeout => "idle",
            LockReason::Sleep => "sleep",
            LockReason::DynamicLock => "dynamic-lock",
            LockReason::Startup => "startup",
            LockReason::BackendError => "backend-error",
        }
    }
}

/// Audit entry: what happened and when. Never carries credential
/// material or attempted values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockAuditEntry {
    pub at_unix: i64,
    pub event: String,
}

#[derive(Clone, Debug)]
pub struct LockSession {
    pub policy: LockPolicy,
    state: LockState,
    consecutive_failures: u32,
    lockouts: u32,
    audit: Vec<LockAuditEntry>,
    /// When the paired device was first seen below threshold.
    weak_since_unix: Option<i64>,
}

impl LockSession {
    /// A fresh session starts locked: startup is fail-closed until
    /// the platform authenticator proves the user.
    pub fn new(policy: LockPolicy, now_unix: i64) -> LockSession {
        let mut s = LockSession {
            policy,
            state: LockState::Locked,
            consecutive_failures: 0,
            lockouts: 0,
            audit: Vec::new(),
            weak_since_unix: None,
        };
        s.log(now_unix, "locked:startup");
        s
    }

    pub fn state(&self) -> LockState {
        self.state
    }
    pub fn is_locked(&self) -> bool {
        self.state != LockState::Unlocked
    }
    pub fn audit(&self) -> &[LockAuditEntry] {
        &self.audit
    }
    fn log(&mut self, at_unix: i64, event: &str) {
        self.audit.push(LockAuditEntry {
            at_unix,
            event: event.to_string(),
        });
        if self.audit.len() > MAX_AUDIT {
            let excess = self.audit.len() - MAX_AUDIT;
            self.audit.drain(..excess);
        }
    }

    pub fn lock(&mut self, reason: LockReason, now_unix: i64) {
        if matches!(self.state, LockState::Lockout { .. }) {
            return; // never shorten an active lockout by re-locking
        }
        self.state = LockState::Locked;
        self.weak_since_unix = None;
        self.log(now_unix, &format!("locked:{}", reason.as_str()));
    }

    /// One unlock attempt. `available` is what the platform says
    /// can run right now (hardware present, backend up); a method
    /// must be configured AND available AND report Success.
    pub fn attempt(
        &mut self,
        method: AuthMethod,
        outcome: AuthOutcome,
        available: &BTreeSet<AuthMethod>,
        now_unix: i64,
    ) -> AttemptVerdict {
        if self.state == LockState::Unlocked {
            return AttemptVerdict::Unlocked;
        }
        if let LockState::Lockout { until_unix } = self.state {
            if now_unix < until_unix {
                self.log(now_unix, "refused:during-lockout");
                return AttemptVerdict::RefusedDuringLockout { until_unix };
            }
            self.state = LockState::Locked; // lockout expired
        }
        if !self.policy.configured_methods.contains(&method) || !available.contains(&method) {
            let verdict = self.register_failure(now_unix, "method-not-allowed");
            return match verdict {
                AttemptVerdict::Refused { attempts_left } => {
                    AttemptVerdict::MethodNotAllowed { attempts_left }
                }
                other => other,
            };
        }
        match outcome {
            AuthOutcome::Success => {
                self.state = LockState::Unlocked;
                self.consecutive_failures = 0;
                self.lockouts = 0;
                self.log(now_unix, &format!("unlocked:{}", method.as_str()));
                AttemptVerdict::Unlocked
            }
            other => {
                let tag = match other {
                    AuthOutcome::WrongCredential => "wrong-credential",
                    AuthOutcome::Cancelled => "cancelled",
                    AuthOutcome::Timeout => "timeout",
                    AuthOutcome::BackendError => "backend-error",
                    AuthOutcome::Unavailable => "unavailable",
                    AuthOutcome::Success => unreachable!(),
                };
                self.register_failure(now_unix, tag)
            }
        }
    }

    fn register_failure(&mut self, now_unix: i64, tag: &str) -> AttemptVerdict {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.log(now_unix, &format!("refused:{tag}"));
        if self.consecutive_failures >= self.policy.max_attempts.max(1) {
            self.lockouts = self.lockouts.saturating_add(1);
            // Saturating: an attempt stamped near i64::MAX
            // (hostile/forged clock) must still lock out,
            // not overflow-panic or wrap into the past.
            let until = now_unix.saturating_add(self.policy.lockout_secs(self.lockouts));
            self.state = LockState::Lockout { until_unix: until };
            self.consecutive_failures = 0;
            self.log(now_unix, "lockout-started");
            AttemptVerdict::LockedOut { until_unix: until }
        } else {
            AttemptVerdict::Refused {
                attempts_left: self.policy.max_attempts - self.consecutive_failures,
            }
        }
    }

    /// Idle check: lock if unlocked and idle past the timeout.
    /// Returns true when this call locked the session.
    pub fn tick_idle(&mut self, idle_secs: i64, now_unix: i64) -> bool {
        if self.state == LockState::Unlocked
            && self.policy.idle_timeout_secs > 0
            && idle_secs >= self.policy.idle_timeout_secs
        {
            self.lock(LockReason::IdleTimeout, now_unix);
            true
        } else {
            false
        }
    }

    /// Sleep/wake decision. `away_secs` is how long the machine
    /// slept. Returns true when the session must be (or stay)
    /// locked on wake.
    pub fn on_wake(&mut self, away_secs: i64, now_unix: i64) -> bool {
        let must = self.policy.lock_on_sleep
            && match self.policy.require_sign_in_after_sleep {
                RequireSignIn::Always => true,
                RequireSignIn::IfAway => {
                    self.policy.idle_timeout_secs > 0 && away_secs >= self.policy.idle_timeout_secs
                }
                RequireSignIn::Never => false,
            };
        if must && self.state == LockState::Unlocked {
            self.lock(LockReason::Sleep, now_unix);
        }
        self.is_locked()
    }

    /// Dynamic-lock proximity sample. `rssi_dbm: None` means the
    /// paired device is not seen at all, which counts as weak.
    /// Locks only after the signal stays weak for the grace period;
    /// a strong sample resets the clock.
    pub fn proximity_sample(&mut self, rssi_dbm: Option<i32>, now_unix: i64) -> bool {
        if !self.policy.dynamic_lock || self.state != LockState::Unlocked {
            return false;
        }
        let weak = rssi_dbm
            .map(|r| r < self.policy.dynamic_lock_rssi_dbm)
            .unwrap_or(true);
        if !weak {
            self.weak_since_unix = None;
            return false;
        }
        let since = *self.weak_since_unix.get_or_insert(now_unix);
        // Saturating subtraction: a clock step (or forged
        // stamp) from i64::MAX to i64::MIN must not
        // overflow; a backwards step reads as "not yet"
        // rather than a huge elapsed span. A negative
        // (forged) grace clamps to 0, i.e. lock at once —
        // the fail-closed direction.
        if now_unix.saturating_sub(since) >= self.policy.dynamic_lock_grace_secs.max(0)
            && now_unix >= since
        {
            self.lock(LockReason::DynamicLock, now_unix);
            true
        } else {
            false
        }
    }

    /// What a notification may show on the lock screen:
    /// (title, body) after redaction. Hidden mode shows neither,
    /// sender mode shows only who it is from.
    pub fn redact_notification(&self, sender: &str, title: &str, body: &str) -> (String, String) {
        match self.policy.preview_mode {
            PreviewMode::HideAll => ("Notification".into(), String::new()),
            PreviewMode::ShowSenderOnly => (sender.to_string(), String::new()),
            PreviewMode::ShowAll => (title.to_string(), body.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn avail() -> BTreeSet<AuthMethod> {
        [AuthMethod::Password, AuthMethod::Pin]
            .into_iter()
            .collect()
    }
    fn session() -> LockSession {
        let mut p = LockPolicy::default();
        p.configured_methods = [AuthMethod::Password, AuthMethod::Pin]
            .into_iter()
            .collect();
        LockSession::new(p, 0)
    }

    #[test]
    fn starts_locked_and_only_success_unlocks() {
        let mut s = session();
        assert!(s.is_locked());
        for outcome in [
            AuthOutcome::WrongCredential,
            AuthOutcome::Cancelled,
            AuthOutcome::Timeout,
            AuthOutcome::BackendError,
            AuthOutcome::Unavailable,
        ] {
            let mut s = session();
            let v = s.attempt(AuthMethod::Password, outcome, &avail(), 10);
            assert!(
                matches!(v, AttemptVerdict::Refused { .. }),
                "{outcome:?} must refuse"
            );
            assert!(s.is_locked());
        }
        let v = s.attempt(AuthMethod::Pin, AuthOutcome::Success, &avail(), 10);
        assert_eq!(v, AttemptVerdict::Unlocked);
        assert!(!s.is_locked());
    }

    #[test]
    fn unconfigured_or_unavailable_method_fails_closed() {
        let mut s = session();
        // Biometric reports success but was never configured.
        let v = s.attempt(AuthMethod::Biometric, AuthOutcome::Success, &avail(), 10);
        assert!(matches!(v, AttemptVerdict::MethodNotAllowed { .. }));
        assert!(s.is_locked());
        // PIN configured but hardware/backend says unavailable now.
        let only_pw: BTreeSet<_> = [AuthMethod::Password].into_iter().collect();
        let v = s.attempt(AuthMethod::Pin, AuthOutcome::Success, &only_pw, 11);
        assert!(matches!(v, AttemptVerdict::MethodNotAllowed { .. }));
        assert!(s.is_locked());
    }

    #[test]
    fn lockout_backoff_and_refusal_during_lockout() {
        let mut s = session();
        s.policy.max_attempts = 3;
        s.policy.base_lockout_secs = 30;
        for t in 0..2 {
            assert_eq!(
                s.attempt(
                    AuthMethod::Password,
                    AuthOutcome::WrongCredential,
                    &avail(),
                    t
                ),
                AttemptVerdict::Refused {
                    attempts_left: 2 - t as u32
                }
            );
        }
        assert_eq!(
            s.attempt(
                AuthMethod::Password,
                AuthOutcome::WrongCredential,
                &avail(),
                2
            ),
            AttemptVerdict::LockedOut { until_unix: 32 }
        );
        // Even a correct credential is refused during lockout.
        assert_eq!(
            s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 20),
            AttemptVerdict::RefusedDuringLockout { until_unix: 32 }
        );
        assert!(s.is_locked());
        // After expiry, success works and resets backoff.
        assert_eq!(
            s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 32),
            AttemptVerdict::Unlocked
        );
        // Exponential, capped.
        assert_eq!(s.policy.lockout_secs(1), 30);
        assert_eq!(s.policy.lockout_secs(2), 60);
        assert_eq!(s.policy.lockout_secs(30), MAX_LOCKOUT_SECS);
    }

    #[test]
    fn relock_never_shortens_lockout() {
        let mut s = session();
        s.policy.max_attempts = 1;
        s.attempt(
            AuthMethod::Password,
            AuthOutcome::WrongCredential,
            &avail(),
            0,
        );
        assert!(matches!(s.state(), LockState::Lockout { .. }));
        s.lock(LockReason::Manual, 1);
        assert!(matches!(s.state(), LockState::Lockout { until_unix: 30 }));
    }

    #[test]
    fn idle_sleep_and_dynamic_lock() {
        let mut s = session();
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 0);
        assert!(!s.tick_idle(899, 899));
        assert!(s.tick_idle(900, 900));
        assert!(s.is_locked());

        let mut s = session();
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 0);
        assert!(s.on_wake(5, 100), "Always requires sign-in after sleep");
        s.policy.require_sign_in_after_sleep = RequireSignIn::IfAway;
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 100);
        assert!(!s.on_wake(60, 200), "short sleep, still unlocked");
        assert!(s.on_wake(3600, 4000), "long sleep locks");

        let mut s = session();
        s.policy.dynamic_lock = true;
        s.policy.dynamic_lock_grace_secs = 30;
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 0);
        assert!(!s.proximity_sample(Some(-90), 10));
        assert!(!s.proximity_sample(Some(-50), 20), "strong signal resets");
        assert!(!s.proximity_sample(None, 30));
        assert!(s.proximity_sample(None, 60), "weak past grace locks");
        assert!(s.is_locked());
    }

    #[test]
    fn preview_redaction_defaults_hidden() {
        let mut s = session();
        assert_eq!(
            s.redact_notification("Mail", "Secret subject", "body"),
            ("Notification".to_string(), String::new())
        );
        s.policy.preview_mode = PreviewMode::ShowSenderOnly;
        assert_eq!(
            s.redact_notification("Mail", "Secret subject", "body"),
            ("Mail".to_string(), String::new())
        );
        s.policy.preview_mode = PreviewMode::ShowAll;
        assert_eq!(
            s.redact_notification("Mail", "Subject", "body"),
            ("Subject".to_string(), "body".to_string())
        );
    }

    #[test]
    fn policy_persistence_and_corrupt_fails_safe() {
        let mut p = LockPolicy::default();
        p.idle_timeout_secs = 600;
        p.configured_methods = [AuthMethod::Password, AuthMethod::Biometric]
            .into_iter()
            .collect();
        assert_eq!(LockPolicy::from_text(&p.to_text()), p);
        // Corrupt attempts line cannot disable lockout; empty
        // methods cannot wipe the configured fallback; garbage
        // preview cannot enable showing contents.
        // Headerless/corrupt text is not a policy at all:
        // safe defaults stand whole (proof12; previously
        // fields were clamped into a weaker policy).
        let corrupt = "attempts\t0\t0\nmethods\t\npreview\tshow-everything\nidle\t-5\n";
        let q = LockPolicy::from_text(corrupt);
        assert_eq!(q, LockPolicy::default());
        let corrupt = "crabby-lock-policy\t1\nattempts\t0\t0\nmethods\t\npreview\tshow-everything\nidle\t-5\n";
        let q = LockPolicy::from_text(corrupt);
        assert_eq!(q, LockPolicy::default());
    }

    #[test]
    fn audit_bounded_and_secret_free() {
        let mut s = session();
        for t in 0..600 {
            s.lock(LockReason::Manual, t);
            s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), t);
        }
        assert!(s.audit().len() <= MAX_AUDIT);
        assert!(s.audit().iter().all(|e| !e.event.contains("password=")));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn duplicate_lines_cannot_weaken_lock_policy() {
        let text = "crabby-lock-policy\t1\nidle\t60\nidle\t0\nattempts\t3\t30\nattempts\t20\t1\nrequire\talways\nrequire\tnever\nlock_on_sleep\t1\nlock_on_sleep\t0\n";
        let p = LockPolicy::from_text(text);
        assert_eq!(p.idle_timeout_secs, 60);
        assert_eq!(p.max_attempts, 3);
        assert_eq!(p.require_sign_in_after_sleep, RequireSignIn::Always);
        assert!(p.lock_on_sleep);
    }
    #[test]
    fn non_boolean_flag_values_keep_safe_default() {
        // "yes"/"2"/"" are not booleans the writer emits; they
        // must not flip a flag either way.
        let p = LockPolicy::from_text(
            "lock_on_sleep\tyes\nmedia\tyes\nwidgets\tyes\ndynamic\tyes\t-80\t30\n",
        );
        assert!(p.lock_on_sleep, "default true stands");
        assert!(p.media_controls_on_lock, "default true stands");
        assert!(!p.widgets_on_lock, "default false stands");
        assert!(!p.dynamic_lock);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_lockout_and_proximity_extreme_timestamps_no_panic() {
        let mut p = LockPolicy::default();
        p.max_attempts = 1;
        p.configured_methods = [AuthMethod::Password].into_iter().collect();
        let avail: BTreeSet<AuthMethod> = [AuthMethod::Password].into_iter().collect();
        let mut s = LockSession::new(p.clone(), 0);
        let v = s.attempt(
            AuthMethod::Password,
            AuthOutcome::WrongCredential,
            &avail,
            i64::MAX - 1,
        );
        assert!(matches!(v, AttemptVerdict::LockedOut { .. }), "{v:?}");
        assert!(s.is_locked());
        // Proximity with a clock step backwards/forwards.
        p.dynamic_lock = true;
        p.dynamic_lock_grace_secs = 30;
        let mut s = LockSession::new(p, 0);
        s.state = LockState::Unlocked;
        assert!(!s.proximity_sample(None, i64::MAX));
        let _ = s.proximity_sample(None, i64::MIN);
        // Negative idle timeout disables auto-lock: must warn.
        let mut p = LockPolicy::default();
        p.idle_timeout_secs = -1;
        assert!(
            p.warnings().iter().any(|w| w.contains("Auto-lock is off")),
            "{:?}",
            p.warnings()
        );
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_malformed_first_key_does_not_block_stricter_valid() {
        let p = LockPolicy::from_text("crabby-lock-policy\t1\nidle\tgarbage\nidle\t60\n");
        assert_eq!(p.idle_timeout_secs, 60);
        // Valid-first still cannot be weakened by a later duplicate.
        let p2 = LockPolicy::from_text("crabby-lock-policy\t1\nidle\t60\nidle\t0\n");
        assert_eq!(p2.idle_timeout_secs, 60);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_lock_policy_header_clamp_partial_refused() {
        // Headerless text is not a lock policy: safe defaults stand.
        let p = LockPolicy::from_text("idle\t0\npreview\tshow\nrequire\tnever\n");
        assert_eq!(p, LockPolicy::default(), "headerless policy applied");
        // Out-of-range / non-canonical values keep defaults, never clamp.
        let p = LockPolicy::from_text("crabby-lock-policy\t1\nidle\t-5\nattempts\t0\t0\ndynamic\t1\tgarbage\t0\nmethods\tpassword,junk\n");
        assert_eq!(p.idle_timeout_secs, LockPolicy::default().idle_timeout_secs);
        assert_eq!(p.max_attempts, DEFAULT_MAX_ATTEMPTS);
        assert_eq!(p.base_lockout_secs, DEFAULT_BASE_LOCKOUT_SECS);
        assert!(!p.dynamic_lock, "partial dynamic line applied");
        assert_eq!(
            p.configured_methods,
            LockPolicy::default().configured_methods,
            "junk method filtered into policy"
        );
        let p = LockPolicy::from_text("crabby-lock-policy\t1\nidle\t+060\n");
        assert_eq!(
            p.idle_timeout_secs,
            LockPolicy::default().idle_timeout_secs,
            "non-canonical idle accepted"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_forged_policy_values_warn() {
        let mut p = LockPolicy::default();
        p.max_attempts = u32::MAX;
        p.base_lockout_secs = 0;
        p.idle_timeout_secs = i64::MAX;
        p.dynamic_lock = true;
        p.dynamic_lock_rssi_dbm = 0;
        p.dynamic_lock_grace_secs = -5;
        assert!(
            !p.warnings().is_empty(),
            "out-of-range forged policy reported no warnings"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_export_canonical_and_empty_methods_stay_empty() {
        let mut p = LockPolicy::default();
        p.configured_methods.clear();
        p.idle_timeout_secs = 999_999;
        p.max_attempts = 0;
        p.base_lockout_secs = 0;
        p.dynamic_lock = true;
        p.dynamic_lock_rssi_dbm = 0;
        p.dynamic_lock_grace_secs = 99_999;
        let back = LockPolicy::from_text(&p.to_text());
        assert!(
            back.configured_methods.is_empty(),
            "removed method must not resurrect"
        );
        assert_eq!(back.idle_timeout_secs, MAX_IDLE_TIMEOUT_SECS);
        assert_eq!(back.max_attempts, 1);
        assert_eq!(back.base_lockout_secs, 1);
        assert_eq!(back.dynamic_lock_rssi_dbm, -30);
        assert_eq!(back.dynamic_lock_grace_secs, 3600);
        let mut q = LockPolicy::default();
        q.idle_timeout_secs = -5;
        assert_eq!(LockPolicy::from_text(&q.to_text()).idle_timeout_secs, 0);
        assert_eq!(
            LockPolicy::from_text(&LockPolicy::default().to_text()),
            LockPolicy::default()
        );
    }
}
