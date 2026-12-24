//! Crabby Notifications core: notification model with grouping,
//! urgency, actions, expiry, snooze, history, per-app
//! permissions and focus / do-not-disturb modes with named
//! weekday schedules and next-transition computation
//! (`schedule`); a semantic
//! agent API (deny-by-default, confirmation-gated, audited);
//! a real freedesktop D-Bus notification server (`dbus_server`,
//! opt-in name ownership, ActionInvoked/NotificationClosed);
//! honest Windows toast / macOS bridge stubs with tested payload
//! conversion; and text-file persistence.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! is a tabbed notification center on the shared Crabby UI
//! engine.
//!
//! Quiet-hours/focus-schedule clock is DST-aware (`tz`:
//! pure-Rust TZif + POSIX footer rules over the host
//! zoneinfo, `--tz NAME` / `TZ` / `/etc/localtime`, with the
//! legacy fixed offset as fallback).
//!
//! Honest limits: the D-Bus server center is not merged with
//! the GUI center yet (`--serve-dbus` runs it headless), banners
//! are drawn by this window rather than the OS, the digest
//! (`digest`) delivers on the GUI tick, `--digest flush`, or
//! headlessly via the digest daemon / one-shot tick
//! (`digest_daemon`; automatic delivery defers under focus,
//! per-app opt-out on the permission row). Per-app sound
//! preferences gate a recorded sound decision at post time
//! (freedesktop `suppress-sound`/`sound-name` honoured), and
//! the sound engine (`sound`) plays it: a theme sound when
//! the sender named a resolvable one, else a synthesised
//! chime, through one allowlisted OS player (no player on
//! the host is an honest no-sound outcome).

pub mod a11y;
pub mod agent;
pub mod banner;
pub mod dbus_server;
pub mod digest;
pub mod digest_daemon;
pub mod i18n;
pub mod model;
pub mod persist;
pub mod platform_bridge;
pub mod post;
pub mod schedule;
pub mod sound;
pub mod tz;
pub use crabby_suite_ui::png;

pub use a11y::{inbox_lines, inbox_tree, A11yNode};
pub use agent::{
    ActionInfo, AgentApi, AgentPermissions, AuditEntry, DigestFlushReport, RedactedNotification,
    Summary,
};
pub use banner::{Banner, BannerOutcome, BannerPolicy, BannerQueue};
pub use dbus_server::{
    classify_sender_identity, exe_slug, is_unique_sender_name, IdentityVerdict, NotificationServer,
    OutgoingSignal, Reply as DBusReply, SenderCredentials,
};
pub use digest::{
    merge_digest, DigestEntry, DigestGroup, DigestPolicy, DigestQueue, DigestStatus, DigestSummary,
    MAX_DIGEST_ENTRIES, MAX_DIGEST_PER_APP,
};
pub use digest_daemon::{
    acquire_digest_daemon_lock, digest_backoff_secs, digest_daemon_lock_path,
    digest_next_sleep_secs, digest_tick_in_store, run_digest_daemon, DigestDaemonLock, DigestTick,
    DEFAULT_DIGEST_POLL_SECS, MAX_DIGEST_BACKOFF_SECS, MAX_DIGEST_POLL_SECS, MIN_DIGEST_POLL_SECS,
};
pub use i18n::Locale;
pub use model::{
    future_label, relative_label, seed_demo, AppPermission, Center, CloseReason, Delivery,
    DigestOutcome, FocusMode, Group, HistoryEntry, NewNotification, Notification,
    NotificationAction, PostOutcome, QuietHours, SoundDecision, Source, Urgency, DIGEST_APP_ID,
    DIGEST_APP_NAME,
};
pub use persist::{
    acquire_store_lock, acquire_store_lock_with_timeout, deserialize, load, merge_centers, save,
    serialize, store_entry_exists, store_fingerprint, store_lock_path, StoreFingerprint, StoreLock,
    StoreSync, STORE_LOCK_TIMEOUT,
};
pub use platform_bridge::{all_bridges, BridgeInfo, BridgeStatus};
pub use png::{encode_png_argb, encode_png_rgba};
pub use post::{
    default_store_path, default_store_path_from, digest_status_in_store, flush_digest_in_store,
    post_coalescing, post_to_store, post_to_store_with_clock, post_to_store_with_offset,
    set_app_digest_in_store, set_app_sound_in_store, set_digest_policy_in_store,
    store_summary_line, store_summary_line_with_clock, store_summary_line_with_offset, Poster,
};
pub use schedule::{
    days_label, days_tag, discover_offset_min, parse_days, parse_env_offset_secs,
    parse_offset_hhmm, weekday_minute_from_unix, FocusSchedule, ScheduleSet,
};
pub use sound::{
    chime_pcm, chime_pcm_at, chime_wav, chime_wav_at, find_in_path, find_theme_sound, host_os,
    now_ms, plan_playback, plan_playback_with, scale_pcm, sound_enabled_for_env_value,
    sound_enabled_from_env, theme_sound_roots, valid_output_device, valid_sound_name, OsRunner,
    PlayPlan, SoundEngine, SoundOs, SoundOutcome, SoundRunner, SoundSettings,
    CRITICAL_MIN_INTERVAL_MS, MAX_OUTPUT_DEVICE_CHARS, MAX_SOUND_NAME_CHARS, MAX_THEME_SOUND_BYTES,
    MIN_INTERVAL_MS, PLAYER_TIMEOUT_MS, SAMPLE_RATE as SOUND_SAMPLE_RATE, WINDOWS_PLAY_SCRIPT,
};
pub use tz::{
    discover_local_clock, discover_local_zone, format_utc_offset, load_zone_named, parse_posix_tz,
    valid_zone_name, zone_from_tz_value, CivilDateTime, LocalClock, LocalOffset, PosixTz, TimeZone,
    TzType, MAX_TZIF_BYTES,
};

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
