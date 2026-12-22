//! Crabby Lock core: lock-screen model (clock/date, notification
//! preview with privacy filtering, media session, battery/network
//! status, user switching, masked PIN/password entry with
//! lockout/backoff, auto-lock policy, accessibility settings) and
//! a read-only semantic agent API.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`) is
//! a lock-screen preview window on the shared Crabby UI engine.
//!
//! SECURITY: this crate does not lock any real session. By
//! default it does not handle, store or verify real credentials:
//! the entry model tracks only typed length, the default
//! authenticator is an unavailable-backend stub that fails
//! closed, and the demo authenticator verifies nothing and is
//! labelled as such everywhere it appears. The one exception is
//! the binary's explicit `--auth=unix-chkpwd` opt-in, which keeps
//! typed characters in a wiped-on-clear secure buffer and verifies
//! the current user via `/usr/sbin/unix_chkpwd`. Live mode reads
//! real feeds (passwd users, sysfs battery, /proc network, Crabby
//! Shell notification history, MPRIS media); sample data appears
//! only in demo/render and is labelled. A logind lock *request*
//! action is available; the OS owns the real lock surface. See
//! `docs/LOCK_SCREEN.md` for the Wayland ext-session-lock, X11,
//! Windows and macOS paths and the remaining gaps.

pub mod agent;
pub mod live;
pub mod model;
pub mod persist;
pub mod shell;
pub use crabby_auth::time;
pub use crabby_suite_ui::png;

pub use agent::{ActionInfo, AgentApi, AgentPermissions, AuditEntry, LockSnapshot};
pub use live::{
    chkpwd_verdict, discover_users as discover_live_users, extract_mpris, mpris_control,
    mpris_control_allowed, mpris_refresh, mpris_set_volume, network_status, notifications_path,
    parse_default_route, parse_notifications, parse_notifications_at, parse_passwd_users,
    parse_wireless, read_battery, read_battery_from, read_network, read_notifications,
    request_system_lock, signal_bars, Connection, UnixChkpwdAuthenticator, UNIX_CHKPWD_PATH,
};
pub use model::{
    caps_lock_hint, format_media_time, notification_is_sensitive, preview_notification,
    relative_age, shake_offset_ms, should_lock, AccessibilitySettings, AuthOutcome, Authenticator,
    AutoLockPolicy, BatteryState, BatteryStatus, CredentialEntry, CredentialKind,
    DemoAuthenticator, EntryFeedback, LockController, LockNotification, LockPhase, LockTrigger,
    LockoutPolicy, LockoutState, MediaSession, NetworkKind, NetworkStatus, NotificationPreview,
    NotificationPrivacy, PlaybackState, SecureAuthenticator, SecureEntry, SubmitResult,
    UnavailableAuthenticator, UserAccount,
};
pub use persist::{
    default_path, default_path_from, IdleDecision, IdleTracker, LockInhibitor, LockPrefs,
    MAX_INHIBITORS, MAX_INHIBITOR_SECS, WARN_BEFORE_LOCK_SECS,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use shell::{
    accessibility_tree, diagnose, initial_focus, is_clean_label, is_healthy, next_focus,
    sanitize_display_text, AccessNode, AccessRole, Diagnostic, DiagnosticSeverity, MAX_LABEL_CHARS,
};
pub use time::{
    civil_from_unix, discover_offset_min, format_countdown, format_date_long, format_time, Civil,
    OffsetSource,
};

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
