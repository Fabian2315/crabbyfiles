//! Crabby Login core: greeter model (real `/etc/passwd` user
//! readout with display-manager filtering, XDG desktop-session
//! discovery, masked password/PIN entry with lockout/backoff,
//! power-menu plan+confirm, language/keyboard picker model,
//! accessibility settings) and a read-only semantic agent API.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`) is
//! a greeter preview window on the shared Crabby UI engine.
//!
//! SECURITY: by default this is a preview that does not log you
//! in: entry is length-only (characters discarded at the input
//! boundary), no session is started, power actions are planned
//! only, and the default authenticator fails closed while the
//! demo stub verifies nothing and is labelled everywhere. The
//! binary's explicit `--greetd` mode (requires `GREETD_SOCK`)
//! is the real greeter path: typed answers live in a wiped
//! secure buffer, are relayed to greetd/PAM, and on success the
//! selected session's `Exec` argv is handed to greetd
//! `start_session`; power actions then go to logind after
//! confirmation. Live (non-demo) accessibility toggles launch
//! allowlisted tools and keyboard changes apply via
//! `setxkbmap`. Winlogon/loginwindow paths remain future work —
//! see `docs/LOGIN_SCREEN.md`.

pub mod agent;
pub mod discover;
pub mod live;
pub mod model;
pub mod persist;
pub mod shell;
pub use crabby_auth::time;
pub use crabby_suite_ui::png;

pub use agent::{ActionInfo, AgentApi, AgentPermissions, AuditEntry, LoginSnapshot};
pub use discover::{
    discover_sessions, discover_sessions_in, discover_users, parse_desktop_session, parse_passwd,
    session_dirs,
};
pub use live::{
    a11y_command, apply_keyboard, build_session_env, logind_power, parse_exec_argv,
    parse_xkb_query, resolve_program, xkb_args, A11yLauncher, A11yTool, GreetdSession, GreetdStep,
    GreetdStream,
};
pub use model::{
    caps_lock_hint, sample_sessions, sample_users, shake_offset_ms, AccessibilitySettings,
    AuthOutcome, CredentialEntry, CredentialKind, DemoAuthenticator, DesktopSession, EntryFeedback,
    GreeterController, GreeterPhase, KeyboardLayout, LocaleOption, LocalePicker, LockoutPolicy,
    LockoutState, LoginAuthenticator, LoginUser, PowerAction, PowerMenu, PowerPhase, SecureEntry,
    SessionKind, SubmitResult, UnavailableAuthenticator, KEYBOARDS, LOCALES,
    POWER_CONFIRM_TIMEOUT_SECS,
};
pub use persist::{default_path, default_path_from, GreeterPrefs};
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
