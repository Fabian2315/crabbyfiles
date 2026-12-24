//! Notifications & Focus settings model for Crabby Shell.
//!
//! Pure `std`, no UI and no platform backend: this module owns the
//! *preferences* and the *delivery decision* (banner / sound / badge /
//! lock screen / notification center) so the shell, a settings page,
//! and an agent API can all share one validated source of truth.
//! [`NotificationsSettings::evaluate`] decides what *should*
//! happen; the bridges at the bottom of this file carry it to the
//! host (notify-send/gsettings/daemon CLIs, Windows toast, macOS
//! osascript) and apply Do Not Disturb / clear / sound for real,
//! refusing honestly where the host has no stock command.
//!
//! Time is caller-supplied (`now_unix` plus local weekday/time-of-day)
//! so the model needs no timezone database and stays deterministic
//! in tests. Schedules therefore mean "local wall-clock time", which
//! is what a user picking "22:00-07:00" expects.
//!
//! Persistence is a small line-based `key=value` format
//! ([`NotificationsSettings::to_config_text`] /
//! [`NotificationsSettings::from_config_text`]) with strict parsing:
//! unknown keys, duplicates, and bad values are reported, never
//! silently dropped. [`NotificationsSettings::validate`] collects
//! *all* problems at once so a settings UI can show them together;
//! [`NotificationsSettings::normalized`] clamps numeric ranges and
//! canonicalises ids for hand-edited configs.

use std::collections::BTreeMap;
use std::fmt;

// ---------- small value types ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl Weekday {
    pub const ALL: [Weekday; 7] = [
        Weekday::Monday,
        Weekday::Tuesday,
        Weekday::Wednesday,
        Weekday::Thursday,
        Weekday::Friday,
        Weekday::Saturday,
        Weekday::Sunday,
    ];
    /// Bit for this day in a weekday mask (Monday = bit 0).
    pub fn bit(self) -> u8 {
        1 << self.index()
    }
    pub fn index(self) -> usize {
        Weekday::ALL.iter().position(|d| *d == self).unwrap_or(0)
    }
    pub fn next(self) -> Weekday {
        Weekday::ALL[(self.index() + 1) % 7]
    }
    pub fn previous(self) -> Weekday {
        Weekday::ALL[(self.index() + 6) % 7]
    }
    pub fn short_label(self) -> &'static str {
        match self {
            Weekday::Monday => "mon",
            Weekday::Tuesday => "tue",
            Weekday::Wednesday => "wed",
            Weekday::Thursday => "thu",
            Weekday::Friday => "fri",
            Weekday::Saturday => "sat",
            Weekday::Sunday => "sun",
        }
    }
    pub fn from_name(name: &str) -> Option<Weekday> {
        Weekday::ALL
            .iter()
            .copied()
            .find(|d| d.short_label() == name.trim().to_ascii_lowercase())
    }
}

pub const WEEKDAYS_MASK: u8 = 0b0001_1111; // Mon-Fri
pub const WEEKEND_MASK: u8 = 0b0110_0000; // Sat-Sun
pub const EVERY_DAY_MASK: u8 = 0b0111_1111;

pub fn mask_label(mask: u8) -> String {
    if mask & EVERY_DAY_MASK == EVERY_DAY_MASK {
        return "every day".into();
    }
    if mask == WEEKDAYS_MASK {
        return "weekdays".into();
    }
    if mask == WEEKEND_MASK {
        return "weekends".into();
    }
    Weekday::ALL
        .iter()
        .filter(|d| mask & d.bit() != 0)
        .map(|d| d.short_label())
        .collect::<Vec<_>>()
        .join(",")
}

/// Minutes since local midnight, `0..1440`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOfDay {
    pub minutes: u16,
}

impl TimeOfDay {
    pub fn new(hour: u8, minute: u8) -> Option<TimeOfDay> {
        if hour > 23 || minute > 59 {
            return None;
        }
        Some(TimeOfDay {
            minutes: hour as u16 * 60 + minute as u16,
        })
    }
    pub fn from_minutes(minutes: u16) -> Option<TimeOfDay> {
        (minutes < 1440).then_some(TimeOfDay { minutes })
    }
    pub fn parse(text: &str) -> Option<TimeOfDay> {
        let (h, m) = text.trim().split_once(':')?;
        if h.len() != 2 || m.len() != 2 {
            return None;
        }
        TimeOfDay::new(h.parse().ok()?, m.parse().ok()?)
    }
    pub fn hour(self) -> u8 {
        (self.minutes / 60) as u8
    }
    pub fn minute(self) -> u8 {
        (self.minutes % 60) as u8
    }
}

impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour(), self.minute())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    Low,
    Normal,
    High,
    Critical,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Normal => "normal",
            Priority::High => "high",
            Priority::Critical => "critical",
        }
    }
    pub fn from_name(name: &str) -> Option<Priority> {
        match name.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Priority::Low),
            "normal" => Some(Priority::Normal),
            "high" => Some(Priority::High),
            "critical" => Some(Priority::Critical),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BannerStyle {
    /// No banner; notification center / badges only.
    None,
    /// Banner that dismisses itself after the timeout.
    Temporary,
    /// Banner stays until the user dismisses it.
    Persistent,
}

impl BannerStyle {
    pub fn label(self) -> &'static str {
        match self {
            BannerStyle::None => "none",
            BannerStyle::Temporary => "temporary",
            BannerStyle::Persistent => "persistent",
        }
    }
    pub fn from_name(name: &str) -> Option<BannerStyle> {
        match name.trim().to_ascii_lowercase().as_str() {
            "none" => Some(BannerStyle::None),
            "temporary" => Some(BannerStyle::Temporary),
            "persistent" => Some(BannerStyle::Persistent),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BannerPosition {
    TopRight,
    TopLeft,
    BottomRight,
    BottomLeft,
    TopCenter,
}

impl BannerPosition {
    pub fn label(self) -> &'static str {
        match self {
            BannerPosition::TopRight => "top-right",
            BannerPosition::TopLeft => "top-left",
            BannerPosition::BottomRight => "bottom-right",
            BannerPosition::BottomLeft => "bottom-left",
            BannerPosition::TopCenter => "top-center",
        }
    }
    pub fn from_name(name: &str) -> Option<BannerPosition> {
        match name.trim().to_ascii_lowercase().as_str() {
            "top-right" => Some(BannerPosition::TopRight),
            "top-left" => Some(BannerPosition::TopLeft),
            "bottom-right" => Some(BannerPosition::BottomRight),
            "bottom-left" => Some(BannerPosition::BottomLeft),
            "top-center" => Some(BannerPosition::TopCenter),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SoundChoice {
    Silent,
    Default,
    Chime,
    Alert,
    /// User-picked sound, identified by name (never a raw path, so a
    /// config file cannot point the shell at arbitrary files).
    Custom(String),
}

impl SoundChoice {
    pub fn label(&self) -> String {
        match self {
            SoundChoice::Silent => "silent".into(),
            SoundChoice::Default => "default".into(),
            SoundChoice::Chime => "chime".into(),
            SoundChoice::Alert => "alert".into(),
            SoundChoice::Custom(name) => format!("custom:{name}"),
        }
    }
    pub fn from_name(name: &str) -> Option<SoundChoice> {
        let name = name.trim();
        match name.to_ascii_lowercase().as_str() {
            "silent" => Some(SoundChoice::Silent),
            "default" => Some(SoundChoice::Default),
            "chime" => Some(SoundChoice::Chime),
            "alert" => Some(SoundChoice::Alert),
            _ => name
                .strip_prefix("custom:")
                .map(|n| SoundChoice::Custom(n.trim().to_string())),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BadgeStyle {
    None,
    Dot,
    Count,
}

impl BadgeStyle {
    pub fn label(self) -> &'static str {
        match self {
            BadgeStyle::None => "none",
            BadgeStyle::Dot => "dot",
            BadgeStyle::Count => "count",
        }
    }
    pub fn from_name(name: &str) -> Option<BadgeStyle> {
        match name.trim().to_ascii_lowercase().as_str() {
            "none" => Some(BadgeStyle::None),
            "dot" => Some(BadgeStyle::Dot),
            "count" => Some(BadgeStyle::Count),
            _ => None,
        }
    }
}

/// How much of a notification body may be shown on the lock screen.
/// Ordered by restrictiveness: the effective value is the *maximum*
/// of global, per-app, and focus-profile settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreviewVisibility {
    Always,
    WhenUnlocked,
    Never,
}

impl PreviewVisibility {
    pub fn label(self) -> &'static str {
        match self {
            PreviewVisibility::Always => "always",
            PreviewVisibility::WhenUnlocked => "when-unlocked",
            PreviewVisibility::Never => "never",
        }
    }
    pub fn from_name(name: &str) -> Option<PreviewVisibility> {
        match name.trim().to_ascii_lowercase().as_str() {
            "always" => Some(PreviewVisibility::Always),
            "when-unlocked" => Some(PreviewVisibility::WhenUnlocked),
            "never" => Some(PreviewVisibility::Never),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NewAppPolicy {
    /// Apps with no saved settings notify with the defaults.
    AllowWithDefaults,
    /// Apps with no saved settings are silenced until configured.
    DenyUntilConfigured,
}

impl NewAppPolicy {
    pub fn label(self) -> &'static str {
        match self {
            NewAppPolicy::AllowWithDefaults => "allow",
            NewAppPolicy::DenyUntilConfigured => "deny",
        }
    }
    pub fn from_name(name: &str) -> Option<NewAppPolicy> {
        match name.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(NewAppPolicy::AllowWithDefaults),
            "deny" => Some(NewAppPolicy::DenyUntilConfigured),
            _ => None,
        }
    }
}

// ---------- validation ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// Dotted field path, e.g. `app.org.example.mail.sound`.
    pub field: String,
    pub message: String,
}

impl ConfigError {
    fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}
impl std::error::Error for ConfigError {}

/// Ids are reverse-DNS-ish (`org.example.mail`, `work-focus`):
/// ASCII letters/digits plus `.` `-` `_`, starting and ending with a
/// letter or digit, no empty dot segments. Compared case-insensitively
/// everywhere; [`NotificationsSettings::normalized`] lowercases them.
pub fn is_valid_id(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id.chars().last().is_some_and(|c| c.is_ascii_alphanumeric())
        && !id.contains("..")
}

fn check_name(errors: &mut Vec<ConfigError>, field: &str, name: &str, what: &str) {
    let name = name.trim();
    if name.is_empty() {
        errors.push(ConfigError::new(field, format!("{what} name is empty")));
    } else if name.chars().count() > 80 {
        errors.push(ConfigError::new(
            field,
            format!("{what} name is longer than 80 characters"),
        ));
    } else if name.chars().any(|c| c.is_control()) {
        errors.push(ConfigError::new(
            field,
            format!("{what} name contains control characters"),
        ));
    }
}

fn check_range(
    errors: &mut Vec<ConfigError>,
    field: &str,
    value: i64,
    lo: i64,
    hi: i64,
    what: &str,
) {
    if value < lo || value > hi {
        errors.push(ConfigError::new(
            field,
            format!("{what} must be between {lo} and {hi}, got {value}"),
        ));
    }
}

fn check_unique_ids<'a>(
    errors: &mut Vec<ConfigError>,
    field: &str,
    ids: impl Iterator<Item = &'a str>,
    what: &str,
) {
    let mut seen: Vec<String> = Vec::new();
    for id in ids {
        let key = id.trim().to_ascii_lowercase();
        if seen.contains(&key) {
            errors.push(ConfigError::new(
                field,
                format!("duplicate {what} id {id:?} (ids are case-insensitive)"),
            ));
        } else {
            seen.push(key);
        }
    }
}

// ---------- per-app and global settings ----------

#[derive(Clone, Debug, PartialEq)]
pub struct AppNotificationSettings {
    pub app_id: String,
    pub display_name: String,
    pub enabled: bool,
    pub banner_style: BannerStyle,
    /// Seconds before a temporary banner dismisses itself.
    /// `0` inherits the global timeout.
    pub banner_timeout_secs: u16,
    pub sound_enabled: bool,
    pub sound: SoundChoice,
    /// Per-app volume, combined multiplicatively with the global one.
    pub sound_volume_pct: u8,
    pub badges_enabled: bool,
    pub badge_style: BadgeStyle,
    /// Counts above this render as e.g. `99+`.
    pub badge_max: u16,
    pub show_in_center: bool,
    pub show_on_lock_screen: bool,
    pub lock_preview: PreviewVisibility,
    /// May this app's *critical* notifications break through Focus /
    /// Do Not Disturb (the focus profile must also allow it)?
    pub breakthrough: bool,
    /// Notifications below this priority are dropped entirely.
    pub min_priority: Priority,
}

impl AppNotificationSettings {
    pub fn new(app_id: &str, display_name: &str) -> Self {
        Self {
            app_id: app_id.trim().to_ascii_lowercase(),
            display_name: display_name.trim().to_string(),
            enabled: true,
            banner_style: BannerStyle::Temporary,
            banner_timeout_secs: 0,
            sound_enabled: true,
            sound: SoundChoice::Default,
            sound_volume_pct: 100,
            badges_enabled: true,
            badge_style: BadgeStyle::Count,
            badge_max: 99,
            show_in_center: true,
            show_on_lock_screen: true,
            lock_preview: PreviewVisibility::WhenUnlocked,
            breakthrough: false,
            min_priority: Priority::Low,
        }
    }

    fn validate(&self, errors: &mut Vec<ConfigError>) {
        let base = format!("app.{}", self.app_id.trim().to_ascii_lowercase());
        if !is_valid_id(&self.app_id) {
            errors.push(ConfigError::new(
                format!("{base}.id"),
                format!("invalid app id {:?}", self.app_id),
            ));
        }
        check_name(
            errors,
            &format!("{base}.display_name"),
            &self.display_name,
            "app",
        );
        check_range(
            errors,
            &format!("{base}.banner_timeout_secs"),
            self.banner_timeout_secs as i64,
            0,
            60,
            "banner timeout (0 = inherit)",
        );
        check_range(
            errors,
            &format!("{base}.sound_volume_pct"),
            self.sound_volume_pct as i64,
            0,
            100,
            "sound volume percent",
        );
        check_range(
            errors,
            &format!("{base}.badge_max"),
            self.badge_max as i64,
            1,
            999,
            "badge maximum",
        );
        if self.sound_enabled && self.sound == SoundChoice::Silent {
            errors.push(ConfigError::new(
                format!("{base}.sound"),
                "sound is enabled but the chosen sound is silent",
            ));
        }
        if let SoundChoice::Custom(name) = &self.sound {
            let ok = !name.trim().is_empty()
                && name.chars().count() <= 64
                && !name.starts_with('.')
                && name
                    .chars()
                    .all(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':'));
            if !ok {
                errors.push(ConfigError::new(
                    format!("{base}.sound"),
                    "custom sound must be a plain name (no path separators), 1-64 characters",
                ));
            }
        }
        if self.badges_enabled && self.badge_style == BadgeStyle::None {
            errors.push(ConfigError::new(
                format!("{base}.badge_style"),
                "badges are enabled but the badge style is none",
            ));
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GlobalNotificationSettings {
    /// Master switch: off silences every app, Focus or not.
    pub enabled: bool,
    pub new_app_policy: NewAppPolicy,
    pub banners_enabled: bool,
    pub banner_position: BannerPosition,
    pub banner_timeout_secs: u16,
    pub max_visible_banners: u8,
    pub sounds_enabled: bool,
    pub sound_volume_pct: u8,
    pub badges_enabled: bool,
    pub history_enabled: bool,
    pub history_retention_days: u16,
    pub group_by_app: bool,
    /// Plain Do Not Disturb (no profile) still lets critical
    /// notifications from breakthrough-enabled apps through.
    pub allow_critical_in_dnd: bool,
}

impl Default for GlobalNotificationSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            new_app_policy: NewAppPolicy::AllowWithDefaults,
            banners_enabled: true,
            banner_position: BannerPosition::TopRight,
            banner_timeout_secs: 5,
            max_visible_banners: 3,
            sounds_enabled: true,
            sound_volume_pct: 70,
            badges_enabled: true,
            history_enabled: true,
            history_retention_days: 30,
            group_by_app: true,
            allow_critical_in_dnd: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LockScreenSettings {
    pub show_notifications: bool,
    pub preview: PreviewVisibility,
    pub show_app_name: bool,
    /// Wake the display when a lock-screen notification arrives.
    pub wake_screen: bool,
    pub show_badges: bool,
}

impl Default for LockScreenSettings {
    fn default() -> Self {
        Self {
            show_notifications: true,
            preview: PreviewVisibility::WhenUnlocked,
            show_app_name: true,
            wake_screen: false,
            show_badges: true,
        }
    }
}

// ---------- Focus / Do Not Disturb ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FocusKind {
    DoNotDisturb,
    Work,
    Personal,
    Sleep,
    Driving,
    Custom,
}

impl FocusKind {
    pub fn label(self) -> &'static str {
        match self {
            FocusKind::DoNotDisturb => "do-not-disturb",
            FocusKind::Work => "work",
            FocusKind::Personal => "personal",
            FocusKind::Sleep => "sleep",
            FocusKind::Driving => "driving",
            FocusKind::Custom => "custom",
        }
    }
    pub fn from_name(name: &str) -> Option<FocusKind> {
        match name.trim().to_ascii_lowercase().as_str() {
            "do-not-disturb" => Some(FocusKind::DoNotDisturb),
            "work" => Some(FocusKind::Work),
            "personal" => Some(FocusKind::Personal),
            "sleep" => Some(FocusKind::Sleep),
            "driving" => Some(FocusKind::Driving),
            "custom" => Some(FocusKind::Custom),
            _ => None,
        }
    }
}

/// One Focus mode. While active it silences the chosen channels for
/// every app except `allowed_app_ids` (full breakthrough at any
/// priority) and, if `allow_critical`, critical notifications from
/// apps whose own `breakthrough` flag is on. Silenced notifications
/// still land in the notification center unless history is off.
#[derive(Clone, Debug, PartialEq)]
pub struct FocusProfile {
    pub id: String,
    pub name: String,
    pub kind: FocusKind,
    pub enabled: bool,
    pub allowed_app_ids: Vec<String>,
    pub allow_critical: bool,
    pub silence_banners: bool,
    pub silence_sounds: bool,
    pub silence_badges: bool,
    /// Overrides the lock-screen preview while active; `None` inherits.
    pub lock_preview: Option<PreviewVisibility>,
}

impl FocusProfile {
    pub fn new(id: &str, name: &str, kind: FocusKind) -> Self {
        Self {
            id: id.trim().to_ascii_lowercase(),
            name: name.trim().to_string(),
            kind,
            enabled: true,
            allowed_app_ids: Vec::new(),
            allow_critical: kind == FocusKind::DoNotDisturb,
            silence_banners: true,
            silence_sounds: true,
            silence_badges: false,
            lock_preview: None,
        }
    }

    /// The implicit profile behind a plain manual Do Not Disturb.
    fn implicit_dnd(allow_critical: bool) -> FocusProfile {
        let mut p = FocusProfile::new("do-not-disturb", "Do Not Disturb", FocusKind::DoNotDisturb);
        p.allow_critical = allow_critical;
        p
    }

    fn allows_app(&self, app_id: &str) -> bool {
        self.allowed_app_ids
            .iter()
            .any(|a| a.eq_ignore_ascii_case(app_id.trim()))
    }
}

/// A recurring weekly window that activates a focus profile.
/// `end <= start` means the window crosses midnight: `22:00-07:00`
/// on Friday covers Friday evening *and* Saturday morning.
#[derive(Clone, Debug, PartialEq)]
pub struct FocusSchedule {
    pub id: String,
    pub profile_id: String,
    pub enabled: bool,
    pub weekdays_mask: u8,
    pub start: TimeOfDay,
    pub end: TimeOfDay,
}

impl FocusSchedule {
    pub fn crosses_midnight(&self) -> bool {
        self.end.minutes < self.start.minutes
    }

    pub fn contains(&self, weekday: Weekday, time: TimeOfDay) -> bool {
        if self.start == self.end {
            return false; // invalid; validate() reports it
        }
        if !self.crosses_midnight() {
            self.weekdays_mask & weekday.bit() != 0
                && time.minutes >= self.start.minutes
                && time.minutes < self.end.minutes
        } else if time.minutes >= self.start.minutes {
            // Evening leg: the scheduled day itself.
            self.weekdays_mask & weekday.bit() != 0
        } else if time.minutes < self.end.minutes {
            // Morning leg: belongs to the previous day's window.
            self.weekdays_mask & weekday.previous().bit() != 0
        } else {
            false
        }
    }

    /// Minutes from `time` until this window ends, if it is active.
    fn minutes_until_end(&self, weekday: Weekday, time: TimeOfDay) -> Option<u16> {
        if !self.contains(weekday, time) {
            return None;
        }
        Some(if !self.crosses_midnight() {
            self.end.minutes - time.minutes
        } else if time.minutes >= self.start.minutes {
            (1440 - time.minutes) + self.end.minutes
        } else {
            self.end.minutes - time.minutes
        })
    }

    /// Expand to `(weekday, start_min, end_min)` segments for overlap
    /// checks; overnight windows split at midnight.
    fn segments(&self) -> Vec<(Weekday, u16, u16)> {
        let mut out = Vec::new();
        if self.start == self.end {
            return out;
        }
        for day in Weekday::ALL {
            if self.weekdays_mask & day.bit() == 0 {
                continue;
            }
            if self.crosses_midnight() {
                out.push((day, self.start.minutes, 1440));
                out.push((day.next(), 0, self.end.minutes));
            } else {
                out.push((day, self.start.minutes, self.end.minutes));
            }
        }
        out
    }
}

/// A focus session started manually (or by an agent) rather than by
/// schedule. `ends_unix: None` runs until explicitly ended.
#[derive(Clone, Debug, PartialEq)]
pub struct FocusSession {
    pub profile_id: String,
    pub started_unix: i64,
    pub ends_unix: Option<i64>,
}

impl FocusSession {
    pub fn is_active(&self, now_unix: i64) -> bool {
        now_unix >= self.started_unix && self.ends_unix.is_none_or(|end| now_unix < end)
    }
    pub fn remaining_secs(&self, now_unix: i64) -> Option<i64> {
        self.ends_unix.map(|end| (end - now_unix).max(0))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FocusSettings {
    pub profiles: Vec<FocusProfile>,
    pub schedules: Vec<FocusSchedule>,
    /// Plain Do Not Disturb until this Unix time, if set.
    pub manual_dnd_until_unix: Option<i64>,
    /// Profile manual DND activates; `None` uses the implicit
    /// Do Not Disturb profile.
    pub manual_profile_id: Option<String>,
    pub active_session: Option<FocusSession>,
}

impl FocusSettings {
    pub fn profile(&self, id: &str) -> Option<&FocusProfile> {
        self.profiles
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(id.trim()))
    }
    pub fn profile_mut(&mut self, id: &str) -> Option<&mut FocusProfile> {
        self.profiles
            .iter_mut()
            .find(|p| p.id.eq_ignore_ascii_case(id.trim()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusSource {
    ManualDnd,
    Session,
    Schedule,
}

impl FocusSource {
    pub fn label(self) -> &'static str {
        match self {
            FocusSource::ManualDnd => "manual do not disturb",
            FocusSource::Session => "focus session",
            FocusSource::Schedule => "schedule",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActiveFocus {
    pub profile: FocusProfile,
    pub source: FocusSource,
    /// When it ends, if known. Schedule ends are computed from the
    /// wall-clock window, so they are minute-accurate.
    pub ends_unix: Option<i64>,
}

// ---------- agent permissions & audit config ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    ReadOnly,
    Operator,
    Admin,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::ReadOnly => "read-only",
            Permission::Operator => "operator",
            Permission::Admin => "administrator",
        }
    }
    pub fn from_name(name: &str) -> Option<Permission> {
        match name.trim().to_ascii_lowercase().as_str() {
            "read-only" | "readonly" => Some(Permission::ReadOnly),
            "operator" => Some(Permission::Operator),
            "admin" | "administrator" => Some(Permission::Admin),
            _ => None,
        }
    }
}

/// What an AI agent may do with these settings. Deny-by-default:
/// agents are off until the user enables them, and the two
/// sensitive areas (Focus control, lock screen) have their own
/// gates on top of the permission level.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentPermissions {
    pub enabled: bool,
    pub max_permission: Permission,
    pub allow_focus_control: bool,
    pub allow_lock_screen_changes: bool,
    /// Every agent mutation needs explicit user confirmation,
    /// not just the destructive ones.
    pub require_confirmation_for_mutations: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            enabled: false,
            max_permission: Permission::ReadOnly,
            allow_focus_control: false,
            allow_lock_screen_changes: false,
            require_confirmation_for_mutations: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub retention_days: u16,
    /// Record denied / confirmation-required attempts, not just
    /// successful actions.
    pub include_denied: bool,
    pub include_reads: bool,
    /// Replace app/profile ids in audit targets with `[redacted]`.
    pub redact_targets: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 1000,
            retention_days: 90,
            include_denied: true,
            include_reads: false,
            redact_targets: false,
        }
    }
}

// ---------- top-level settings ----------

#[derive(Clone, Debug, PartialEq)]
pub struct NotificationsSettings {
    pub global: GlobalNotificationSettings,
    pub apps: Vec<AppNotificationSettings>,
    pub lock_screen: LockScreenSettings,
    pub focus: FocusSettings,
    pub agent: AgentPermissions,
    pub audit: AuditConfig,
}

impl Default for NotificationsSettings {
    fn default() -> Self {
        Self {
            global: GlobalNotificationSettings::default(),
            apps: Vec::new(),
            lock_screen: LockScreenSettings::default(),
            focus: FocusSettings::default(),
            agent: AgentPermissions::default(),
            audit: AuditConfig::default(),
        }
    }
}

impl NotificationsSettings {
    pub fn app(&self, app_id: &str) -> Option<&AppNotificationSettings> {
        self.apps
            .iter()
            .find(|a| a.app_id.eq_ignore_ascii_case(app_id.trim()))
    }
    pub fn app_mut(&mut self, app_id: &str) -> Option<&mut AppNotificationSettings> {
        self.apps
            .iter_mut()
            .find(|a| a.app_id.eq_ignore_ascii_case(app_id.trim()))
    }
    /// Insert or replace one app's settings (matched by id).
    pub fn upsert_app(&mut self, app: AppNotificationSettings) {
        if let Some(existing) = self.app_mut(&app.app_id) {
            *existing = app;
        } else {
            self.apps.push(app);
        }
    }
    pub fn remove_app(&mut self, app_id: &str) -> bool {
        let before = self.apps.len();
        self.apps
            .retain(|a| !a.app_id.eq_ignore_ascii_case(app_id.trim()));
        self.apps.len() != before
    }

    /// Which focus profile (if any) is active right now.
    /// Precedence: manual DND, then a running session, then the
    /// first matching enabled schedule (list order).
    pub fn active_focus(
        &self,
        now_unix: i64,
        weekday: Weekday,
        time: TimeOfDay,
    ) -> Option<ActiveFocus> {
        if let Some(until) = self.focus.manual_dnd_until_unix {
            if now_unix < until {
                let profile = self
                    .focus
                    .manual_profile_id
                    .as_deref()
                    .and_then(|id| self.focus.profile(id))
                    .cloned()
                    .unwrap_or_else(|| {
                        FocusProfile::implicit_dnd(self.global.allow_critical_in_dnd)
                    });
                return Some(ActiveFocus {
                    profile,
                    source: FocusSource::ManualDnd,
                    ends_unix: Some(until),
                });
            }
        }
        if let Some(session) = &self.focus.active_session {
            if session.is_active(now_unix) {
                if let Some(profile) = self.focus.profile(&session.profile_id) {
                    return Some(ActiveFocus {
                        profile: profile.clone(),
                        source: FocusSource::Session,
                        ends_unix: session.ends_unix,
                    });
                }
            }
        }
        for schedule in &self.focus.schedules {
            if !schedule.enabled || !schedule.contains(weekday, time) {
                continue;
            }
            let Some(profile) = self.focus.profile(&schedule.profile_id) else {
                continue;
            };
            if !profile.enabled {
                continue;
            }
            let ends_unix = schedule
                .minutes_until_end(weekday, time)
                .map(|mins| now_unix + mins as i64 * 60);
            return Some(ActiveFocus {
                profile: profile.clone(),
                source: FocusSource::Schedule,
                ends_unix,
            });
        }
        None
    }

    /// Collect every configuration problem. An empty result means
    /// the settings are safe to apply and persist.
    pub fn validate(&self) -> Vec<ConfigError> {
        let mut errors = Vec::new();
        let g = &self.global;
        check_range(
            &mut errors,
            "global.banner_timeout_secs",
            g.banner_timeout_secs as i64,
            1,
            60,
            "global banner timeout",
        );
        check_range(
            &mut errors,
            "global.max_visible_banners",
            g.max_visible_banners as i64,
            1,
            10,
            "max visible banners",
        );
        check_range(
            &mut errors,
            "global.sound_volume_pct",
            g.sound_volume_pct as i64,
            0,
            100,
            "global sound volume percent",
        );
        check_range(
            &mut errors,
            "global.history_retention_days",
            g.history_retention_days as i64,
            1,
            365,
            "history retention days",
        );

        check_unique_ids(
            &mut errors,
            "apps",
            self.apps.iter().map(|a| a.app_id.as_str()),
            "app",
        );
        for app in &self.apps {
            app.validate(&mut errors);
        }

        let lock = &self.lock_screen;
        if !lock.show_notifications {
            if lock.preview == PreviewVisibility::Always {
                errors.push(ConfigError::new(
                    "lock_screen.preview",
                    "preview is always shown but lock-screen notifications are off",
                ));
            }
            if lock.wake_screen {
                errors.push(ConfigError::new(
                    "lock_screen.wake_screen",
                    "wake screen is on but lock-screen notifications are off",
                ));
            }
            if lock.show_app_name {
                errors.push(ConfigError::new(
                    "lock_screen.show_app_name",
                    "show app name is on but lock-screen notifications are off",
                ));
            }
        }

        check_unique_ids(
            &mut errors,
            "focus.profiles",
            self.focus.profiles.iter().map(|p| p.id.as_str()),
            "focus profile",
        );
        let mut profile_names: Vec<String> = Vec::new();
        for profile in &self.focus.profiles {
            let base = format!("focus.{}", profile.id.trim().to_ascii_lowercase());
            if !is_valid_id(&profile.id) {
                errors.push(ConfigError::new(
                    format!("{base}.id"),
                    format!("invalid focus profile id {:?}", profile.id),
                ));
            }
            check_name(&mut errors, &format!("{base}.name"), &profile.name, "focus");
            let name_key = profile.name.trim().to_ascii_lowercase();
            if profile_names.contains(&name_key) {
                errors.push(ConfigError::new(
                    format!("{base}.name"),
                    format!("duplicate focus profile name {:?}", profile.name),
                ));
            } else {
                profile_names.push(name_key);
            }
            check_unique_ids(
                &mut errors,
                &format!("{base}.allowed_apps"),
                profile.allowed_app_ids.iter().map(|a| a.as_str()),
                "allowed app",
            );
            for app_id in &profile.allowed_app_ids {
                if !is_valid_id(app_id) {
                    errors.push(ConfigError::new(
                        format!("{base}.allowed_apps"),
                        format!("invalid allowed app id {app_id:?}"),
                    ));
                }
            }
        }

        check_unique_ids(
            &mut errors,
            "focus.schedules",
            self.focus.schedules.iter().map(|s| s.id.as_str()),
            "focus schedule",
        );
        for schedule in &self.focus.schedules {
            let base = format!("schedule.{}", schedule.id.trim().to_ascii_lowercase());
            if !is_valid_id(&schedule.id) {
                errors.push(ConfigError::new(
                    format!("{base}.id"),
                    format!("invalid schedule id {:?}", schedule.id),
                ));
            }
            if self.focus.profile(&schedule.profile_id).is_none() {
                errors.push(ConfigError::new(
                    format!("{base}.profile"),
                    format!(
                        "schedule references unknown focus profile {:?}",
                        schedule.profile_id
                    ),
                ));
            }
            if schedule.weekdays_mask & !EVERY_DAY_MASK != 0 {
                errors.push(ConfigError::new(
                    format!("{base}.weekdays"),
                    "weekday mask has bits outside Monday-Sunday",
                ));
            }
            if schedule.weekdays_mask & EVERY_DAY_MASK == 0 {
                errors.push(ConfigError::new(
                    format!("{base}.weekdays"),
                    "schedule has no weekdays selected",
                ));
            }
            if schedule.start == schedule.end {
                errors.push(ConfigError::new(
                    format!("{base}.end"),
                    "schedule start and end are the same; use a 24h window explicitly",
                ));
            }
            if schedule.start.minutes >= 1440 || schedule.end.minutes >= 1440 {
                errors.push(ConfigError::new(
                    format!("{base}.start"),
                    "schedule times must be within a day",
                ));
            }
        }
        // Overlapping enabled schedules for *different* profiles are
        // ambiguous (which one wins depends on list order), so flag
        // them; same-profile overlaps just merge harmlessly.
        let enabled: Vec<&FocusSchedule> =
            self.focus.schedules.iter().filter(|s| s.enabled).collect();
        for i in 0..enabled.len() {
            for j in (i + 1)..enabled.len() {
                let (a, b) = (enabled[i], enabled[j]);
                if a.profile_id.eq_ignore_ascii_case(&b.profile_id) {
                    continue;
                }
                let overlap = a.segments().iter().any(|(day, start, end)| {
                    b.segments()
                        .iter()
                        .any(|(day2, start2, end2)| day == day2 && start < end2 && start2 < end)
                });
                if overlap {
                    errors.push(ConfigError::new(
                        format!("schedule.{}", b.id.trim().to_ascii_lowercase()),
                        format!(
                            "overlaps schedule {:?} but activates a different focus profile ({:?} vs {:?})",
                            a.id, b.profile_id, a.profile_id
                        ),
                    ));
                }
            }
        }

        if let Some(until) = self.focus.manual_dnd_until_unix {
            if until < 0 {
                errors.push(ConfigError::new(
                    "focus.manual_dnd_until",
                    "manual do not disturb end is before the Unix epoch",
                ));
            }
        }
        if let Some(id) = &self.focus.manual_profile_id {
            if self.focus.profile(id).is_none() {
                errors.push(ConfigError::new(
                    "focus.manual_profile",
                    format!("manual do not disturb references unknown profile {id:?}"),
                ));
            }
        }
        if let Some(session) = &self.focus.active_session {
            if self.focus.profile(&session.profile_id).is_none() {
                errors.push(ConfigError::new(
                    "focus.session.profile",
                    format!(
                        "active session references unknown profile {:?}",
                        session.profile_id
                    ),
                ));
            }
            if session.started_unix < 0 {
                errors.push(ConfigError::new(
                    "focus.session.started_unix",
                    "session start is before the Unix epoch",
                ));
            }
            if let Some(end) = session.ends_unix {
                if end <= session.started_unix {
                    errors.push(ConfigError::new(
                        "focus.session.ends_unix",
                        "session ends at or before it starts",
                    ));
                } else if end - session.started_unix > 31 * 24 * 3600 {
                    errors.push(ConfigError::new(
                        "focus.session.ends_unix",
                        "session is longer than 31 days",
                    ));
                }
            }
        }

        check_range(
            &mut errors,
            "audit.max_entries",
            self.audit.max_entries as i64,
            10,
            100_000,
            "audit max entries",
        );
        check_range(
            &mut errors,
            "audit.retention_days",
            self.audit.retention_days as i64,
            1,
            3650,
            "audit retention days",
        );
        if self.agent.enabled
            && self.agent.max_permission > Permission::ReadOnly
            && !self.audit.enabled
        {
            errors.push(ConfigError::new(
                "audit.enabled",
                "agents may change settings but the audit log is disabled; \
                 enable auditing or limit agents to read-only",
            ));
        }
        errors
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_empty()
    }

    /// Clamp numeric ranges, canonicalise ids to lowercase, trim
    /// names, de-duplicate allowed-app lists, and sort apps /
    /// profiles / schedules by id. Does not fix contradictions or
    /// duplicate ids; [`Self::validate`] still reports those.
    pub fn normalized(mut self) -> Self {
        let g = &mut self.global;
        g.banner_timeout_secs = g.banner_timeout_secs.clamp(1, 60);
        g.max_visible_banners = g.max_visible_banners.clamp(1, 10);
        g.sound_volume_pct = g.sound_volume_pct.min(100);
        g.history_retention_days = g.history_retention_days.clamp(1, 365);
        for app in &mut self.apps {
            app.app_id = app.app_id.trim().to_ascii_lowercase();
            app.display_name = app.display_name.trim().to_string();
            app.banner_timeout_secs = app.banner_timeout_secs.min(60);
            app.sound_volume_pct = app.sound_volume_pct.min(100);
            app.badge_max = app.badge_max.clamp(1, 999);
            if let SoundChoice::Custom(name) = &mut app.sound {
                *name = name.trim().to_string();
            }
        }
        self.apps.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        for profile in &mut self.focus.profiles {
            profile.id = profile.id.trim().to_ascii_lowercase();
            profile.name = profile.name.trim().to_string();
            let mut allowed: Vec<String> = Vec::new();
            for app_id in &profile.allowed_app_ids {
                let key = app_id.trim().to_ascii_lowercase();
                if !allowed.contains(&key) {
                    allowed.push(key);
                }
            }
            allowed.sort();
            profile.allowed_app_ids = allowed;
        }
        self.focus.profiles.sort_by(|a, b| a.id.cmp(&b.id));
        for schedule in &mut self.focus.schedules {
            schedule.id = schedule.id.trim().to_ascii_lowercase();
            schedule.profile_id = schedule.profile_id.trim().to_ascii_lowercase();
            schedule.weekdays_mask &= EVERY_DAY_MASK;
        }
        self.focus.schedules.sort_by(|a, b| a.id.cmp(&b.id));
        if let Some(id) = &mut self.focus.manual_profile_id {
            *id = id.trim().to_ascii_lowercase();
        }
        if let Some(session) = &mut self.focus.active_session {
            session.profile_id = session.profile_id.trim().to_ascii_lowercase();
        }
        self.audit.max_entries = self.audit.max_entries.clamp(10, 100_000);
        self.audit.retention_days = self.audit.retention_days.clamp(1, 3650);
        self
    }
}

// ---------- delivery decision ----------

#[derive(Clone, Debug, PartialEq)]
pub struct NotificationRequest {
    pub app_id: String,
    pub priority: Priority,
    /// Unread count for this app *including* this notification,
    /// used to render the badge label.
    pub unread_count: u32,
    pub locked: bool,
    pub now_unix: i64,
    pub weekday: Weekday,
    pub time: TimeOfDay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewLevel {
    /// Title and body may be shown.
    Full,
    /// App/title only; body hidden until unlock.
    Redacted,
    /// Presence/count only; even the title is hidden.
    CountOnly,
    /// Nothing shown on this surface.
    Hidden,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuppressionReason {
    MasterDisabled,
    AppDisabled,
    UnknownApp,
    BelowMinimumPriority,
    FocusSilencedBanner,
    FocusSilencedSound,
    FocusSilencedBadge,
    LockScreenHidden,
}

impl SuppressionReason {
    pub fn label(self) -> &'static str {
        match self {
            SuppressionReason::MasterDisabled => "notifications are off",
            SuppressionReason::AppDisabled => "app notifications are off",
            SuppressionReason::UnknownApp => "app is not configured yet",
            SuppressionReason::BelowMinimumPriority => "below the app's minimum priority",
            SuppressionReason::FocusSilencedBanner => "focus mode silenced the banner",
            SuppressionReason::FocusSilencedSound => "focus mode silenced the sound",
            SuppressionReason::FocusSilencedBadge => "focus mode silenced the badge",
            SuppressionReason::LockScreenHidden => "hidden on the lock screen",
        }
    }
}

/// What should happen for one incoming notification. `show_banner`
/// is the unlocked surface; `show_on_lock_screen` only fires while
/// locked. A silenced notification usually still lands in the
/// center (`store_in_center`) so nothing is silently lost.
#[derive(Clone, Debug, PartialEq)]
pub struct DeliveryDecision {
    pub store_in_center: bool,
    pub show_banner: bool,
    /// `None` with `show_banner` means a persistent banner.
    pub banner_timeout_secs: Option<u16>,
    pub play_sound: bool,
    pub sound: Option<SoundChoice>,
    pub sound_volume_pct: u8,
    pub update_badge: bool,
    pub badge_label: Option<String>,
    pub show_on_lock_screen: bool,
    pub wake_screen: bool,
    pub preview: PreviewLevel,
    pub group_key: Option<String>,
    pub active_focus_profile_id: Option<String>,
    pub focus_breakthrough: bool,
    pub suppressed: Vec<SuppressionReason>,
}

impl DeliveryDecision {
    fn suppressed_all(reason: SuppressionReason, active_focus_profile_id: Option<String>) -> Self {
        Self {
            store_in_center: false,
            show_banner: false,
            banner_timeout_secs: None,
            play_sound: false,
            sound: None,
            sound_volume_pct: 0,
            update_badge: false,
            badge_label: None,
            show_on_lock_screen: false,
            wake_screen: false,
            preview: PreviewLevel::Hidden,
            group_key: None,
            active_focus_profile_id,
            focus_breakthrough: false,
            suppressed: vec![reason],
        }
    }
}

/// Render a badge: dot style is a plain marker, count style caps at
/// `badge_max` with a `+` (e.g. `99+`). Zero unread clears the badge.
pub fn badge_label(style: BadgeStyle, unread_count: u32, badge_max: u16) -> Option<String> {
    if unread_count == 0 {
        return None;
    }
    match style {
        BadgeStyle::None => None,
        BadgeStyle::Dot => Some("•".into()),
        BadgeStyle::Count => {
            let max = badge_max.max(1) as u32;
            if unread_count > max {
                Some(format!("{max}+"))
            } else {
                Some(unread_count.to_string())
            }
        }
    }
}

impl NotificationsSettings {
    pub fn evaluate(&self, request: &NotificationRequest) -> DeliveryDecision {
        let focus = self.active_focus(request.now_unix, request.weekday, request.time);
        let focus_id = focus.as_ref().map(|f| f.profile.id.clone());

        if !self.global.enabled {
            return DeliveryDecision::suppressed_all(SuppressionReason::MasterDisabled, focus_id);
        }
        let configured = self.app(&request.app_id);
        let app = match configured {
            Some(app) => app.clone(),
            None => match self.global.new_app_policy {
                NewAppPolicy::AllowWithDefaults => {
                    AppNotificationSettings::new(&request.app_id, &request.app_id)
                }
                NewAppPolicy::DenyUntilConfigured => {
                    return DeliveryDecision::suppressed_all(
                        SuppressionReason::UnknownApp,
                        focus_id,
                    );
                }
            },
        };
        if !app.enabled {
            return DeliveryDecision::suppressed_all(SuppressionReason::AppDisabled, focus_id);
        }
        if request.priority < app.min_priority {
            return DeliveryDecision::suppressed_all(
                SuppressionReason::BelowMinimumPriority,
                focus_id,
            );
        }

        let mut suppressed = Vec::new();
        let store_in_center = self.global.history_enabled && app.show_in_center;
        let mut banner = self.global.banners_enabled && app.banner_style != BannerStyle::None;
        let mut sound =
            self.global.sounds_enabled && app.sound_enabled && app.sound != SoundChoice::Silent;
        let mut badge =
            self.global.badges_enabled && app.badges_enabled && app.badge_style != BadgeStyle::None;
        let mut lock_visible = self.lock_screen.show_notifications && app.show_on_lock_screen;

        let mut breakthrough = false;
        if let Some(active) = &focus {
            let profile = &active.profile;
            breakthrough = profile.allows_app(&app.app_id)
                || (request.priority == Priority::Critical
                    && app.breakthrough
                    && profile.allow_critical);
            if !breakthrough {
                if profile.silence_banners && banner {
                    banner = false;
                    suppressed.push(SuppressionReason::FocusSilencedBanner);
                }
                if profile.silence_sounds && sound {
                    sound = false;
                    suppressed.push(SuppressionReason::FocusSilencedSound);
                }
                if profile.silence_badges && badge {
                    badge = false;
                    suppressed.push(SuppressionReason::FocusSilencedBadge);
                }
                if profile.silence_banners {
                    lock_visible = false;
                }
            }
        }

        let show_banner = banner && !request.locked;
        let show_on_lock_screen = lock_visible && request.locked;
        if request.locked && !show_on_lock_screen && banner {
            // Would have bannered unlocked, but the lock screen
            // (or Focus) hides it; say why in the decision.
            if !suppressed.contains(&SuppressionReason::FocusSilencedBanner) {
                suppressed.push(SuppressionReason::LockScreenHidden);
            }
        }
        let wake_screen = show_on_lock_screen && self.lock_screen.wake_screen;

        let preview = if request.locked {
            if !show_on_lock_screen {
                PreviewLevel::Hidden
            } else {
                let mut effective = self.lock_screen.preview.max(app.lock_preview);
                if let Some(active) = &focus {
                    if let Some(focus_preview) = active.profile.lock_preview {
                        effective = effective.max(focus_preview);
                    }
                }
                match effective {
                    PreviewVisibility::Always => PreviewLevel::Full,
                    PreviewVisibility::WhenUnlocked => PreviewLevel::Redacted,
                    PreviewVisibility::Never => PreviewLevel::CountOnly,
                }
            }
        } else if show_banner || store_in_center {
            PreviewLevel::Full
        } else {
            PreviewLevel::Hidden
        };

        let banner_timeout_secs = if show_banner || show_on_lock_screen {
            match app.banner_style {
                BannerStyle::Persistent => None,
                BannerStyle::Temporary => Some(if app.banner_timeout_secs == 0 {
                    self.global.banner_timeout_secs
                } else {
                    app.banner_timeout_secs
                        .min(self.global.banner_timeout_secs.max(1))
                }),
                BannerStyle::None => None,
            }
        } else {
            None
        };

        DeliveryDecision {
            store_in_center,
            show_banner,
            banner_timeout_secs,
            play_sound: sound,
            sound: sound.then(|| app.sound.clone()),
            sound_volume_pct: if sound {
                ((self.global.sound_volume_pct as u16 * app.sound_volume_pct as u16) / 100) as u8
            } else {
                0
            },
            update_badge: badge,
            badge_label: if badge {
                badge_label(app.badge_style, request.unread_count, app.badge_max)
            } else {
                None
            },
            show_on_lock_screen,
            wake_screen,
            preview,
            group_key: (store_in_center && self.global.group_by_app)
                .then(|| app.app_id.to_ascii_lowercase()),
            active_focus_profile_id: focus_id,
            focus_breakthrough: breakthrough,
            suppressed,
        }
    }
}

// ---------- config text ----------

fn escape_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape_value(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

const APP_KEYS: [&str; 15] = [
    "display_name",
    "enabled",
    "banner_style",
    "banner_timeout_secs",
    "sound_enabled",
    "sound",
    "sound_volume_pct",
    "badges_enabled",
    "badge_style",
    "badge_max",
    "show_in_center",
    "show_on_lock_screen",
    "lock_preview",
    "breakthrough",
    "min_priority",
];
const FOCUS_KEYS: [&str; 9] = [
    "name",
    "kind",
    "enabled",
    "allowed_apps",
    "allow_critical",
    "silence_banners",
    "silence_sounds",
    "silence_badges",
    "lock_preview",
];
const SCHEDULE_KEYS: [&str; 5] = ["profile", "enabled", "weekdays", "start", "end"];

impl NotificationsSettings {
    /// Deterministic `key=value` text. Lists are written in stored
    /// order; call [`Self::normalized`] first for canonical output.
    pub fn to_config_text(&self) -> String {
        let mut out = String::from("# Crabby notifications & focus settings\nversion=1\n");
        let mut put = |key: &str, value: &str| {
            out.push_str(key);
            out.push('=');
            out.push_str(&escape_value(value));
            out.push('\n');
        };
        let g = &self.global;
        put("global.enabled", &g.enabled.to_string());
        put("global.new_app_policy", g.new_app_policy.label());
        put("global.banners_enabled", &g.banners_enabled.to_string());
        put("global.banner_position", g.banner_position.label());
        put(
            "global.banner_timeout_secs",
            &g.banner_timeout_secs.to_string(),
        );
        put(
            "global.max_visible_banners",
            &g.max_visible_banners.to_string(),
        );
        put("global.sounds_enabled", &g.sounds_enabled.to_string());
        put("global.sound_volume_pct", &g.sound_volume_pct.to_string());
        put("global.badges_enabled", &g.badges_enabled.to_string());
        put("global.history_enabled", &g.history_enabled.to_string());
        put(
            "global.history_retention_days",
            &g.history_retention_days.to_string(),
        );
        put("global.group_by_app", &g.group_by_app.to_string());
        put(
            "global.allow_critical_in_dnd",
            &g.allow_critical_in_dnd.to_string(),
        );
        let lock = &self.lock_screen;
        put(
            "lock.show_notifications",
            &lock.show_notifications.to_string(),
        );
        put("lock.preview", lock.preview.label());
        put("lock.show_app_name", &lock.show_app_name.to_string());
        put("lock.wake_screen", &lock.wake_screen.to_string());
        put("lock.show_badges", &lock.show_badges.to_string());
        for app in &self.apps {
            let base = format!("app.{}", app.app_id);
            put(&format!("{base}.display_name"), &app.display_name);
            put(&format!("{base}.enabled"), &app.enabled.to_string());
            put(&format!("{base}.banner_style"), app.banner_style.label());
            put(
                &format!("{base}.banner_timeout_secs"),
                &app.banner_timeout_secs.to_string(),
            );
            put(
                &format!("{base}.sound_enabled"),
                &app.sound_enabled.to_string(),
            );
            put(&format!("{base}.sound"), &app.sound.label());
            put(
                &format!("{base}.sound_volume_pct"),
                &app.sound_volume_pct.to_string(),
            );
            put(
                &format!("{base}.badges_enabled"),
                &app.badges_enabled.to_string(),
            );
            put(&format!("{base}.badge_style"), app.badge_style.label());
            put(&format!("{base}.badge_max"), &app.badge_max.to_string());
            put(
                &format!("{base}.show_in_center"),
                &app.show_in_center.to_string(),
            );
            put(
                &format!("{base}.show_on_lock_screen"),
                &app.show_on_lock_screen.to_string(),
            );
            put(&format!("{base}.lock_preview"), app.lock_preview.label());
            put(
                &format!("{base}.breakthrough"),
                &app.breakthrough.to_string(),
            );
            put(&format!("{base}.min_priority"), app.min_priority.label());
        }
        put(
            "focus.manual_dnd_until",
            &self
                .focus
                .manual_dnd_until_unix
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".into()),
        );
        put(
            "focus.manual_profile",
            self.focus.manual_profile_id.as_deref().unwrap_or("none"),
        );
        for profile in &self.focus.profiles {
            let base = format!("focus.{}", profile.id);
            put(&format!("{base}.name"), &profile.name);
            put(&format!("{base}.kind"), profile.kind.label());
            put(&format!("{base}.enabled"), &profile.enabled.to_string());
            put(
                &format!("{base}.allowed_apps"),
                &profile.allowed_app_ids.join(","),
            );
            put(
                &format!("{base}.allow_critical"),
                &profile.allow_critical.to_string(),
            );
            put(
                &format!("{base}.silence_banners"),
                &profile.silence_banners.to_string(),
            );
            put(
                &format!("{base}.silence_sounds"),
                &profile.silence_sounds.to_string(),
            );
            put(
                &format!("{base}.silence_badges"),
                &profile.silence_badges.to_string(),
            );
            put(
                &format!("{base}.lock_preview"),
                profile.lock_preview.map(|p| p.label()).unwrap_or("inherit"),
            );
        }
        for schedule in &self.focus.schedules {
            let base = format!("schedule.{}", schedule.id);
            put(&format!("{base}.profile"), &schedule.profile_id);
            put(&format!("{base}.enabled"), &schedule.enabled.to_string());
            let days = Weekday::ALL
                .iter()
                .filter(|d| schedule.weekdays_mask & d.bit() != 0)
                .map(|d| d.short_label())
                .collect::<Vec<_>>()
                .join(",");
            put(&format!("{base}.weekdays"), &days);
            put(&format!("{base}.start"), &schedule.start.to_string());
            put(&format!("{base}.end"), &schedule.end.to_string());
        }
        if let Some(session) = &self.focus.active_session {
            put("session.profile", &session.profile_id);
            put("session.started_unix", &session.started_unix.to_string());
            put(
                "session.ends_unix",
                &session
                    .ends_unix
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".into()),
            );
        }
        put("agent.enabled", &self.agent.enabled.to_string());
        put("agent.max_permission", self.agent.max_permission.label());
        put(
            "agent.allow_focus_control",
            &self.agent.allow_focus_control.to_string(),
        );
        put(
            "agent.allow_lock_screen_changes",
            &self.agent.allow_lock_screen_changes.to_string(),
        );
        put(
            "agent.require_confirmation",
            &self.agent.require_confirmation_for_mutations.to_string(),
        );
        put("audit.enabled", &self.audit.enabled.to_string());
        put("audit.max_entries", &self.audit.max_entries.to_string());
        put(
            "audit.retention_days",
            &self.audit.retention_days.to_string(),
        );
        put(
            "audit.include_denied",
            &self.audit.include_denied.to_string(),
        );
        put("audit.include_reads", &self.audit.include_reads.to_string());
        put(
            "audit.redact_targets",
            &self.audit.redact_targets.to_string(),
        );
        out
    }

    /// Strict parse: unknown keys, duplicate keys, malformed values,
    /// and semantic validation failures are all reported together.
    /// Missing keys keep their defaults, so old config files keep
    /// working when new settings are added.
    pub fn from_config_text(text: &str) -> Result<Self, Vec<ConfigError>> {
        let mut errors: Vec<ConfigError> = Vec::new();
        let mut entries: BTreeMap<String, (String, usize)> = BTreeMap::new();
        for (index, raw_line) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                errors.push(ConfigError::new(
                    format!("line {line_no}"),
                    "expected key=value",
                ));
                continue;
            };
            // Dynamic ids are case-insensitive identities:
            // canonicalize the whole dynamic key so
            // `app.Foo.enabled=false` cannot be accepted as
            // known and then discarded when the lowercase
            // record is built (and case-alias duplicates are
            // caught as duplicates).
            let raw_key = key.trim();
            let key = if ["app.", "focus.", "schedule."]
                .iter()
                .any(|p| raw_key.to_ascii_lowercase().starts_with(p))
            {
                raw_key.to_ascii_lowercase()
            } else {
                raw_key.to_string()
            };
            let Some(value) = unescape_value(value.trim()) else {
                errors.push(ConfigError::new(key, "invalid backslash escape in value"));
                continue;
            };
            if entries.contains_key(&key) {
                errors.push(ConfigError::new(key, "duplicate key"));
            } else {
                entries.insert(key, (value, line_no));
            }
        }

        let mut settings = NotificationsSettings::default();
        // Typed getters record an error and yield None on bad input.
        macro_rules! get_bool {
            ($key:expr) => {
                entries.get($key).and_then(|(v, _)| match v.as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => {
                        errors.push(ConfigError::new(
                            $key,
                            format!("expected true or false, got {v:?}"),
                        ));
                        None
                    }
                })
            };
        }
        macro_rules! get_int {
            ($key:expr) => {
                entries.get($key).and_then(|(v, _)| {
                    v.parse::<i64>().ok().or_else(|| {
                        errors.push(ConfigError::new(
                            $key,
                            format!("expected an integer, got {v:?}"),
                        ));
                        None
                    })
                })
            };
        }
        macro_rules! get_str {
            ($key:expr) => {
                entries.get($key).map(|(v, _)| v.clone())
            };
        }

        match get_str!("version").as_deref() {
            None => errors.push(ConfigError::new("version", "missing version (expected 1)")),
            Some("1") => {}
            Some(other) => errors.push(ConfigError::new(
                "version",
                format!("unsupported config version {other:?} (expected 1)"),
            )),
        }

        let g = &mut settings.global;
        if let Some(v) = get_bool!("global.enabled") {
            g.enabled = v;
        }
        if let Some(v) = get_str!("global.new_app_policy") {
            match NewAppPolicy::from_name(&v) {
                Some(p) => g.new_app_policy = p,
                None => errors.push(ConfigError::new(
                    "global.new_app_policy",
                    format!("expected allow or deny, got {v:?}"),
                )),
            }
        }
        if let Some(v) = get_bool!("global.banners_enabled") {
            g.banners_enabled = v;
        }
        if let Some(v) = get_str!("global.banner_position") {
            match BannerPosition::from_name(&v) {
                Some(p) => g.banner_position = p,
                None => errors.push(ConfigError::new(
                    "global.banner_position",
                    format!("unknown banner position {v:?}"),
                )),
            }
        }
        if let Some(v) = get_int!("global.banner_timeout_secs") {
            g.banner_timeout_secs = v.clamp(0, u16::MAX as i64) as u16;
        }
        if let Some(v) = get_int!("global.max_visible_banners") {
            g.max_visible_banners = v.clamp(0, u8::MAX as i64) as u8;
        }
        if let Some(v) = get_bool!("global.sounds_enabled") {
            g.sounds_enabled = v;
        }
        if let Some(v) = get_int!("global.sound_volume_pct") {
            g.sound_volume_pct = v.clamp(0, u8::MAX as i64) as u8;
        }
        if let Some(v) = get_bool!("global.badges_enabled") {
            g.badges_enabled = v;
        }
        if let Some(v) = get_bool!("global.history_enabled") {
            g.history_enabled = v;
        }
        if let Some(v) = get_int!("global.history_retention_days") {
            g.history_retention_days = v.clamp(0, u16::MAX as i64) as u16;
        }
        if let Some(v) = get_bool!("global.group_by_app") {
            g.group_by_app = v;
        }
        if let Some(v) = get_bool!("global.allow_critical_in_dnd") {
            g.allow_critical_in_dnd = v;
        }

        let lock = &mut settings.lock_screen;
        if let Some(v) = get_bool!("lock.show_notifications") {
            lock.show_notifications = v;
        }
        if let Some(v) = get_str!("lock.preview") {
            match PreviewVisibility::from_name(&v) {
                Some(p) => lock.preview = p,
                None => errors.push(ConfigError::new(
                    "lock.preview",
                    format!("unknown preview visibility {v:?}"),
                )),
            }
        }
        if let Some(v) = get_bool!("lock.show_app_name") {
            lock.show_app_name = v;
        }
        if let Some(v) = get_bool!("lock.wake_screen") {
            lock.wake_screen = v;
        }
        if let Some(v) = get_bool!("lock.show_badges") {
            lock.show_badges = v;
        }

        // Dynamic records: app.<id>.<key>, focus.<id>.<key>,
        // schedule.<id>.<key>. Ids may contain dots, so match the
        // known suffix instead of splitting at the first dot.
        let mut app_ids: Vec<String> = Vec::new();
        let mut profile_ids: Vec<String> = Vec::new();
        let mut schedule_ids: Vec<String> = Vec::new();
        for key in entries.keys() {
            let classify = |prefix: &str, suffixes: &[&str], ids: &mut Vec<String>| {
                if let Some(rest) = key.strip_prefix(prefix) {
                    for suffix in suffixes {
                        if let Some(id) = rest.strip_suffix(&format!(".{suffix}")) {
                            if !id.is_empty() && !ids.iter().any(|i| i.eq_ignore_ascii_case(id)) {
                                ids.push(id.to_ascii_lowercase());
                            }
                            return true;
                        }
                    }
                }
                false
            };
            if classify("app.", &APP_KEYS, &mut app_ids)
                || classify("schedule.", &SCHEDULE_KEYS, &mut schedule_ids)
            {
                continue;
            }
            // focus.manual_* are scalars, not profiles.
            if key != "focus.manual_dnd_until" && key != "focus.manual_profile" {
                classify("focus.", &FOCUS_KEYS, &mut profile_ids);
            }
        }

        for id in &app_ids {
            let base = format!("app.{id}");
            let mut app = AppNotificationSettings::new(id, id);
            if let Some(v) = get_str!(&format!("{base}.display_name")) {
                app.display_name = v;
            }
            if let Some(v) = get_bool!(&format!("{base}.enabled")) {
                app.enabled = v;
            }
            if let Some(v) = get_str!(&format!("{base}.banner_style")) {
                match BannerStyle::from_name(&v) {
                    Some(s) => app.banner_style = s,
                    None => errors.push(ConfigError::new(
                        format!("{base}.banner_style"),
                        format!("unknown banner style {v:?}"),
                    )),
                }
            }
            if let Some(v) = get_int!(&format!("{base}.banner_timeout_secs")) {
                app.banner_timeout_secs = v.clamp(0, u16::MAX as i64) as u16;
            }
            if let Some(v) = get_bool!(&format!("{base}.sound_enabled")) {
                app.sound_enabled = v;
            }
            if let Some(v) = get_str!(&format!("{base}.sound")) {
                match SoundChoice::from_name(&v) {
                    Some(s) => app.sound = s,
                    None => errors.push(ConfigError::new(
                        format!("{base}.sound"),
                        format!("unknown sound {v:?}"),
                    )),
                }
            }
            if let Some(v) = get_int!(&format!("{base}.sound_volume_pct")) {
                app.sound_volume_pct = v.clamp(0, u8::MAX as i64) as u8;
            }
            if let Some(v) = get_bool!(&format!("{base}.badges_enabled")) {
                app.badges_enabled = v;
            }
            if let Some(v) = get_str!(&format!("{base}.badge_style")) {
                match BadgeStyle::from_name(&v) {
                    Some(s) => app.badge_style = s,
                    None => errors.push(ConfigError::new(
                        format!("{base}.badge_style"),
                        format!("unknown badge style {v:?}"),
                    )),
                }
            }
            if let Some(v) = get_int!(&format!("{base}.badge_max")) {
                app.badge_max = v.clamp(0, u16::MAX as i64) as u16;
            }
            if let Some(v) = get_bool!(&format!("{base}.show_in_center")) {
                app.show_in_center = v;
            }
            if let Some(v) = get_bool!(&format!("{base}.show_on_lock_screen")) {
                app.show_on_lock_screen = v;
            }
            if let Some(v) = get_str!(&format!("{base}.lock_preview")) {
                match PreviewVisibility::from_name(&v) {
                    Some(p) => app.lock_preview = p,
                    None => errors.push(ConfigError::new(
                        format!("{base}.lock_preview"),
                        format!("unknown preview visibility {v:?}"),
                    )),
                }
            }
            if let Some(v) = get_bool!(&format!("{base}.breakthrough")) {
                app.breakthrough = v;
            }
            if let Some(v) = get_str!(&format!("{base}.min_priority")) {
                match Priority::from_name(&v) {
                    Some(p) => app.min_priority = p,
                    None => errors.push(ConfigError::new(
                        format!("{base}.min_priority"),
                        format!("unknown priority {v:?}"),
                    )),
                }
            }
            settings.apps.push(app);
        }

        match get_str!("focus.manual_dnd_until").as_deref() {
            None | Some("none") => {}
            Some(v) => match v.parse::<i64>() {
                Ok(until) => settings.focus.manual_dnd_until_unix = Some(until),
                Err(_) => errors.push(ConfigError::new(
                    "focus.manual_dnd_until",
                    format!("expected a Unix time or none, got {v:?}"),
                )),
            },
        }
        match get_str!("focus.manual_profile").as_deref() {
            None | Some("none") => {}
            Some(v) => settings.focus.manual_profile_id = Some(v.to_ascii_lowercase()),
        }

        for id in &profile_ids {
            let base = format!("focus.{id}");
            let mut profile = FocusProfile::new(id, id, FocusKind::Custom);
            if let Some(v) = get_str!(&format!("{base}.name")) {
                profile.name = v;
            }
            if let Some(v) = get_str!(&format!("{base}.kind")) {
                match FocusKind::from_name(&v) {
                    Some(k) => profile.kind = k,
                    None => errors.push(ConfigError::new(
                        format!("{base}.kind"),
                        format!("unknown focus kind {v:?}"),
                    )),
                }
            }
            if let Some(v) = get_bool!(&format!("{base}.enabled")) {
                profile.enabled = v;
            }
            if let Some(v) = get_str!(&format!("{base}.allowed_apps")) {
                profile.allowed_app_ids = v
                    .split(',')
                    .map(|a| a.trim().to_ascii_lowercase())
                    .filter(|a| !a.is_empty())
                    .collect();
            }
            if let Some(v) = get_bool!(&format!("{base}.allow_critical")) {
                profile.allow_critical = v;
            }
            if let Some(v) = get_bool!(&format!("{base}.silence_banners")) {
                profile.silence_banners = v;
            }
            if let Some(v) = get_bool!(&format!("{base}.silence_sounds")) {
                profile.silence_sounds = v;
            }
            if let Some(v) = get_bool!(&format!("{base}.silence_badges")) {
                profile.silence_badges = v;
            }
            if let Some(v) = get_str!(&format!("{base}.lock_preview")) {
                if v == "inherit" {
                    profile.lock_preview = None;
                } else {
                    match PreviewVisibility::from_name(&v) {
                        Some(p) => profile.lock_preview = Some(p),
                        None => errors.push(ConfigError::new(
                            format!("{base}.lock_preview"),
                            format!("unknown preview visibility {v:?}"),
                        )),
                    }
                }
            }
            settings.focus.profiles.push(profile);
        }

        for id in &schedule_ids {
            let base = format!("schedule.{id}");
            let mut schedule = FocusSchedule {
                id: id.clone(),
                profile_id: String::new(),
                enabled: true,
                weekdays_mask: 0,
                start: TimeOfDay { minutes: 0 },
                end: TimeOfDay { minutes: 0 },
            };
            if let Some(v) = get_str!(&format!("{base}.profile")) {
                schedule.profile_id = v.to_ascii_lowercase();
            }
            if let Some(v) = get_bool!(&format!("{base}.enabled")) {
                schedule.enabled = v;
            }
            if let Some(v) = get_str!(&format!("{base}.weekdays")) {
                for day in v.split(',').map(str::trim).filter(|d| !d.is_empty()) {
                    match Weekday::from_name(day) {
                        Some(d) => schedule.weekdays_mask |= d.bit(),
                        None => errors.push(ConfigError::new(
                            format!("{base}.weekdays"),
                            format!("unknown weekday {day:?} (use mon,tue,wed,thu,fri,sat,sun)"),
                        )),
                    }
                }
            }
            for (suffix, slot) in [("start", &mut schedule.start), ("end", &mut schedule.end)] {
                if let Some(v) = get_str!(&format!("{base}.{suffix}")) {
                    match TimeOfDay::parse(&v) {
                        Some(t) => *slot = t,
                        None => errors.push(ConfigError::new(
                            format!("{base}.{suffix}"),
                            format!("expected HH:MM, got {v:?}"),
                        )),
                    }
                }
            }
            settings.focus.schedules.push(schedule);
        }

        if let Some(profile_id) = get_str!("session.profile") {
            let started = get_int!("session.started_unix").unwrap_or(0);
            let ends = match get_str!("session.ends_unix").as_deref() {
                None | Some("none") => None,
                Some(v) => match v.parse::<i64>() {
                    Ok(end) => Some(end),
                    Err(_) => {
                        errors.push(ConfigError::new(
                            "session.ends_unix",
                            format!("expected a Unix time or none, got {v:?}"),
                        ));
                        None
                    }
                },
            };
            settings.focus.active_session = Some(FocusSession {
                profile_id: profile_id.to_ascii_lowercase(),
                started_unix: started,
                ends_unix: ends,
            });
        }

        if let Some(v) = get_bool!("agent.enabled") {
            settings.agent.enabled = v;
        }
        if let Some(v) = get_str!("agent.max_permission") {
            match Permission::from_name(&v) {
                Some(p) => settings.agent.max_permission = p,
                None => errors.push(ConfigError::new(
                    "agent.max_permission",
                    format!("unknown permission {v:?}"),
                )),
            }
        }
        if let Some(v) = get_bool!("agent.allow_focus_control") {
            settings.agent.allow_focus_control = v;
        }
        if let Some(v) = get_bool!("agent.allow_lock_screen_changes") {
            settings.agent.allow_lock_screen_changes = v;
        }
        if let Some(v) = get_bool!("agent.require_confirmation") {
            settings.agent.require_confirmation_for_mutations = v;
        }
        if let Some(v) = get_bool!("audit.enabled") {
            settings.audit.enabled = v;
        }
        if let Some(v) = get_int!("audit.max_entries") {
            // Validation enforces 10..=100_000; clamp wide here so an
            // out-of-range file value is reported, not truncated.
            settings.audit.max_entries = v.clamp(0, 1_000_000) as usize;
        }
        if let Some(v) = get_int!("audit.retention_days") {
            settings.audit.retention_days = v.clamp(0, u16::MAX as i64) as u16;
        }
        if let Some(v) = get_bool!("audit.include_denied") {
            settings.audit.include_denied = v;
        }
        if let Some(v) = get_bool!("audit.include_reads") {
            settings.audit.include_reads = v;
        }
        if let Some(v) = get_bool!("audit.redact_targets") {
            settings.audit.redact_targets = v;
        }

        // Anything not consumed above is an unknown key.
        const SCALARS: [&str; 35] = [
            "version",
            "global.enabled",
            "global.new_app_policy",
            "global.banners_enabled",
            "global.banner_position",
            "global.banner_timeout_secs",
            "global.max_visible_banners",
            "global.sounds_enabled",
            "global.sound_volume_pct",
            "global.badges_enabled",
            "global.history_enabled",
            "global.history_retention_days",
            "global.group_by_app",
            "global.allow_critical_in_dnd",
            "lock.show_notifications",
            "lock.preview",
            "lock.show_app_name",
            "lock.wake_screen",
            "lock.show_badges",
            "focus.manual_dnd_until",
            "focus.manual_profile",
            "session.profile",
            "session.started_unix",
            "session.ends_unix",
            "agent.enabled",
            "agent.max_permission",
            "agent.allow_focus_control",
            "agent.allow_lock_screen_changes",
            "agent.require_confirmation",
            "audit.enabled",
            "audit.max_entries",
            "audit.retention_days",
            "audit.include_denied",
            "audit.include_reads",
            "audit.redact_targets",
        ];
        for key in entries.keys() {
            if SCALARS.contains(&key.as_str()) {
                continue;
            }
            let dynamic = [("app.", &APP_KEYS[..]), ("schedule.", &SCHEDULE_KEYS[..])]
                .iter()
                .any(|(prefix, suffixes)| {
                    key.strip_prefix(prefix).is_some_and(|rest| {
                        suffixes.iter().any(|s| {
                            rest.strip_suffix(&format!(".{s}"))
                                .is_some_and(|id| !id.is_empty())
                        })
                    })
                })
                || key.strip_prefix("focus.").is_some_and(|rest| {
                    FOCUS_KEYS.iter().any(|s| {
                        rest.strip_suffix(&format!(".{s}"))
                            .is_some_and(|id| !id.is_empty())
                    })
                });
            if !dynamic {
                errors.push(ConfigError::new(key.clone(), "unknown key"));
            }
        }

        errors.extend(settings.validate());
        if errors.is_empty() {
            Ok(settings)
        } else {
            Err(errors)
        }
    }
}

// ---------- agent actions, permissions, audit ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Human,
    Agent,
}

impl Actor {
    pub fn label(self) -> &'static str {
        match self {
            Actor::Human => "human",
            Actor::Agent => "agent",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum AgentAction {
    ListApps,
    GetSettings,
    GetFocusState,
    ExportConfig,
    SetGlobalEnabled {
        enabled: bool,
    },
    SetAppEnabled {
        app_id: String,
        enabled: bool,
    },
    SetAppBannerStyle {
        app_id: String,
        style: BannerStyle,
    },
    SetAppSoundEnabled {
        app_id: String,
        enabled: bool,
    },
    SetAppBadgesEnabled {
        app_id: String,
        enabled: bool,
    },
    SetLockScreenPreview {
        preview: PreviewVisibility,
    },
    StartFocus {
        profile_id: String,
        duration_mins: u32,
    },
    EndFocus,
    SetManualDnd {
        until_unix: Option<i64>,
    },
    ResetApp {
        app_id: String,
    },
    ResetAll,
    ImportConfig {
        text: String,
    },
}

impl AgentAction {
    pub fn label(&self) -> &'static str {
        match self {
            AgentAction::ListApps => "List app notification settings",
            AgentAction::GetSettings => "Read notification settings",
            AgentAction::GetFocusState => "Read focus state",
            AgentAction::ExportConfig => "Export notification config",
            AgentAction::SetGlobalEnabled { .. } => "Turn notifications on/off",
            AgentAction::SetAppEnabled { .. } => "Turn app notifications on/off",
            AgentAction::SetAppBannerStyle { .. } => "Change app banner style",
            AgentAction::SetAppSoundEnabled { .. } => "Turn app sound on/off",
            AgentAction::SetAppBadgesEnabled { .. } => "Turn app badges on/off",
            AgentAction::SetLockScreenPreview { .. } => "Change lock-screen preview",
            AgentAction::StartFocus { .. } => "Start focus session",
            AgentAction::EndFocus => "End focus session",
            AgentAction::SetManualDnd { .. } => "Set manual do not disturb",
            AgentAction::ResetApp { .. } => "Reset app notification settings",
            AgentAction::ResetAll => "Reset all notification settings",
            AgentAction::ImportConfig { .. } => "Import notification config",
        }
    }
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            AgentAction::ListApps
                | AgentAction::GetSettings
                | AgentAction::GetFocusState
                | AgentAction::ExportConfig
        )
    }
    pub fn required_permission(&self) -> Permission {
        match self {
            AgentAction::ListApps
            | AgentAction::GetSettings
            | AgentAction::GetFocusState
            | AgentAction::ExportConfig => Permission::ReadOnly,
            AgentAction::SetLockScreenPreview { .. }
            | AgentAction::ResetApp { .. }
            | AgentAction::ResetAll
            | AgentAction::ImportConfig { .. } => Permission::Admin,
            _ => Permission::Operator,
        }
    }
    /// Destructive or privacy-weakening actions always need an
    /// explicit confirmation, whoever asks.
    pub fn always_needs_confirmation(&self) -> bool {
        matches!(
            self,
            AgentAction::ResetApp { .. } | AgentAction::ResetAll | AgentAction::ImportConfig { .. }
        ) || matches!(
            self,
            AgentAction::SetLockScreenPreview {
                preview: PreviewVisibility::Always
            }
        )
    }
    fn target(&self) -> Option<String> {
        match self {
            AgentAction::SetAppEnabled { app_id, .. }
            | AgentAction::SetAppBannerStyle { app_id, .. }
            | AgentAction::SetAppSoundEnabled { app_id, .. }
            | AgentAction::SetAppBadgesEnabled { app_id, .. }
            | AgentAction::ResetApp { app_id } => Some(app_id.clone()),
            AgentAction::StartFocus { profile_id, .. } => Some(profile_id.clone()),
            _ => None,
        }
    }
    fn is_focus_control(&self) -> bool {
        matches!(
            self,
            AgentAction::StartFocus { .. }
                | AgentAction::EndFocus
                | AgentAction::SetManualDnd { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    AgentsDisabled,
    PermissionDenied {
        needed: Permission,
        have: Permission,
    },
    NotPermitted(String),
    ConfirmationRequired(&'static str),
    NotFound(String),
    Invalid(String),
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActionError::AgentsDisabled => {
                write!(f, "agent access to notification settings is disabled")
            }
            ActionError::PermissionDenied { needed, have } => write!(
                f,
                "permission denied: needs {}, actor has {}",
                needed.label(),
                have.label()
            ),
            ActionError::NotPermitted(m) => write!(f, "not permitted: {m}"),
            ActionError::ConfirmationRequired(label) => {
                write!(f, "{label} requires explicit confirmation")
            }
            ActionError::NotFound(m) => write!(f, "{m}"),
            ActionError::Invalid(m) => write!(f, "invalid: {m}"),
        }
    }
}
impl std::error::Error for ActionError {}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionOutcome {
    pub action_label: &'static str,
    pub message: String,
    /// Full config text, for `ExportConfig` only.
    pub config_text: Option<String>,
    /// Active focus profile id after the action, if any.
    pub focus_profile_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    Applied,
    Read,
    Denied,
    ConfirmationRequired,
    Failed,
}

impl AuditOutcome {
    pub fn label(self) -> &'static str {
        match self {
            AuditOutcome::Applied => "applied",
            AuditOutcome::Read => "read",
            AuditOutcome::Denied => "denied",
            AuditOutcome::ConfirmationRequired => "confirmation-required",
            AuditOutcome::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub actor: Actor,
    pub permission: Permission,
    pub action_label: &'static str,
    pub target: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: String,
}

/// Append-only audit log bounded by [`AuditConfig`]. There is
/// deliberately no agent action that clears or edits it.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    next_seq: u64,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 1,
        }
    }
}

impl AuditLog {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn record(
        &mut self,
        config: &AuditConfig,
        at_unix: i64,
        actor: Actor,
        permission: Permission,
        action: &AgentAction,
        outcome: AuditOutcome,
        detail: String,
    ) {
        if !config.enabled {
            return;
        }
        match outcome {
            AuditOutcome::Read if !config.include_reads => return,
            AuditOutcome::Denied | AuditOutcome::ConfirmationRequired if !config.include_denied => {
                return
            }
            _ => {}
        }
        let target = action.target().map(|t| {
            if config.redact_targets {
                "[redacted]".to_string()
            } else {
                t
            }
        });
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.push(AuditEntry {
            seq,
            at_unix,
            actor,
            permission,
            action_label: action.label(),
            target,
            outcome,
            detail,
        });
        let max = config.max_entries.max(1);
        while self.entries.len() > max {
            self.entries.remove(0);
        }
    }

    /// Drop entries older than the configured retention.
    pub fn prune(&mut self, config: &AuditConfig, now_unix: i64) -> usize {
        let cutoff = now_unix - config.retention_days as i64 * 24 * 3600;
        let before = self.entries.len();
        self.entries.retain(|e| e.at_unix >= cutoff);
        before - self.entries.len()
    }
}

/// Execute one action against the settings, enforcing agent
/// permissions and confirmation rules and writing an audit entry
/// for every attempt the audit config asks to keep. Mutations are
/// validated as a whole and rolled back if the result is invalid,
/// so a bad import or toggle can never leave broken settings.
/// Humans bypass agent permission gates but not confirmation for
/// destructive actions.
#[allow(clippy::too_many_arguments)]
pub fn dispatch(
    settings: &mut NotificationsSettings,
    audit: &mut AuditLog,
    actor: Actor,
    permission: Permission,
    action: &AgentAction,
    confirmed: bool,
    now_unix: i64,
    weekday: Weekday,
    time: TimeOfDay,
) -> Result<ActionOutcome, ActionError> {
    let audit_config = settings.audit.clone();
    let result = dispatch_inner(
        settings, actor, permission, action, confirmed, now_unix, weekday, time,
    );
    let (outcome, detail) = match &result {
        Ok(out) => (
            if action.is_mutating() {
                AuditOutcome::Applied
            } else {
                AuditOutcome::Read
            },
            out.message.clone(),
        ),
        Err(ActionError::ConfirmationRequired(_)) => (
            AuditOutcome::ConfirmationRequired,
            result.as_ref().unwrap_err().to_string(),
        ),
        Err(ActionError::NotFound(_)) | Err(ActionError::Invalid(_)) => (
            AuditOutcome::Failed,
            result.as_ref().unwrap_err().to_string(),
        ),
        Err(e) => (AuditOutcome::Denied, e.to_string()),
    };
    audit.record(
        &audit_config,
        now_unix,
        actor,
        permission,
        action,
        outcome,
        detail,
    );
    result
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inner(
    settings: &mut NotificationsSettings,
    actor: Actor,
    permission: Permission,
    action: &AgentAction,
    confirmed: bool,
    now_unix: i64,
    weekday: Weekday,
    time: TimeOfDay,
) -> Result<ActionOutcome, ActionError> {
    if actor == Actor::Agent {
        if !settings.agent.enabled {
            return Err(ActionError::AgentsDisabled);
        }
        // The granted ceiling caps whatever permission was presented.
        let effective = permission.min(settings.agent.max_permission);
        let needed = action.required_permission();
        if effective < needed {
            return Err(ActionError::PermissionDenied {
                needed,
                have: effective,
            });
        }
        if action.is_focus_control() && !settings.agent.allow_focus_control {
            return Err(ActionError::NotPermitted(
                "agent focus control is disabled in settings".into(),
            ));
        }
        if matches!(action, AgentAction::SetLockScreenPreview { .. })
            && !settings.agent.allow_lock_screen_changes
        {
            return Err(ActionError::NotPermitted(
                "agent lock-screen changes are disabled in settings".into(),
            ));
        }
    }
    let needs_confirmation = action.always_needs_confirmation()
        || (actor == Actor::Agent
            && action.is_mutating()
            && settings.agent.require_confirmation_for_mutations);
    if needs_confirmation && !confirmed {
        return Err(ActionError::ConfirmationRequired(action.label()));
    }

    let backup = settings.clone();
    let outcome = apply(settings, action, now_unix, weekday, time);
    match outcome {
        Ok(out) => {
            let errors = settings.validate();
            if errors.is_empty() {
                Ok(out)
            } else {
                *settings = backup;
                Err(ActionError::Invalid(
                    errors
                        .iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("; "),
                ))
            }
        }
        Err(e) => {
            *settings = backup;
            Err(e)
        }
    }
}

fn apply(
    settings: &mut NotificationsSettings,
    action: &AgentAction,
    now_unix: i64,
    weekday: Weekday,
    time: TimeOfDay,
) -> Result<ActionOutcome, ActionError> {
    let focus_id = |s: &NotificationsSettings| {
        s.active_focus(now_unix, weekday, time)
            .map(|f| f.profile.id)
    };
    let outcome = |message: String, settings: &NotificationsSettings| ActionOutcome {
        action_label: action.label(),
        message,
        config_text: None,
        focus_profile_id: focus_id(settings),
    };
    match action {
        AgentAction::ListApps => Ok(outcome(
            format!(
                "{} app(s) configured: {}",
                settings.apps.len(),
                settings
                    .apps
                    .iter()
                    .map(|a| a.app_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            settings,
        )),
        AgentAction::GetSettings => Ok(outcome(
            format!(
                "notifications {}, {} app(s), {} focus profile(s), {} schedule(s)",
                if settings.global.enabled { "on" } else { "off" },
                settings.apps.len(),
                settings.focus.profiles.len(),
                settings.focus.schedules.len()
            ),
            settings,
        )),
        AgentAction::GetFocusState => Ok(outcome(
            match settings.active_focus(now_unix, weekday, time) {
                Some(active) => format!(
                    "focus {:?} active via {}",
                    active.profile.name,
                    active.source.label()
                ),
                None => "no focus mode active".into(),
            },
            settings,
        )),
        AgentAction::ExportConfig => {
            let mut out = outcome("config exported".into(), settings);
            out.config_text = Some(settings.to_config_text());
            Ok(out)
        }
        AgentAction::SetGlobalEnabled { enabled } => {
            settings.global.enabled = *enabled;
            Ok(outcome(
                format!(
                    "notifications turned {}",
                    if *enabled { "on" } else { "off" }
                ),
                settings,
            ))
        }
        AgentAction::SetAppEnabled { app_id, enabled } => {
            let app = settings
                .app_mut(app_id)
                .ok_or_else(|| ActionError::NotFound(format!("no settings for app {app_id:?}")))?;
            app.enabled = *enabled;
            Ok(outcome(
                format!(
                    "{app_id} notifications turned {}",
                    if *enabled { "on" } else { "off" }
                ),
                settings,
            ))
        }
        AgentAction::SetAppBannerStyle { app_id, style } => {
            let app = settings
                .app_mut(app_id)
                .ok_or_else(|| ActionError::NotFound(format!("no settings for app {app_id:?}")))?;
            app.banner_style = *style;
            Ok(outcome(
                format!("{app_id} banner style set to {}", style.label()),
                settings,
            ))
        }
        AgentAction::SetAppSoundEnabled { app_id, enabled } => {
            let app = settings
                .app_mut(app_id)
                .ok_or_else(|| ActionError::NotFound(format!("no settings for app {app_id:?}")))?;
            app.sound_enabled = *enabled;
            if *enabled && app.sound == SoundChoice::Silent {
                app.sound = SoundChoice::Default;
            }
            Ok(outcome(
                format!(
                    "{app_id} sound turned {}",
                    if *enabled { "on" } else { "off" }
                ),
                settings,
            ))
        }
        AgentAction::SetAppBadgesEnabled { app_id, enabled } => {
            let app = settings
                .app_mut(app_id)
                .ok_or_else(|| ActionError::NotFound(format!("no settings for app {app_id:?}")))?;
            app.badges_enabled = *enabled;
            if *enabled && app.badge_style == BadgeStyle::None {
                app.badge_style = BadgeStyle::Count;
            }
            Ok(outcome(
                format!(
                    "{app_id} badges turned {}",
                    if *enabled { "on" } else { "off" }
                ),
                settings,
            ))
        }
        AgentAction::SetLockScreenPreview { preview } => {
            settings.lock_screen.preview = *preview;
            Ok(outcome(
                format!("lock-screen preview set to {}", preview.label()),
                settings,
            ))
        }
        AgentAction::StartFocus {
            profile_id,
            duration_mins,
        } => {
            if *duration_mins == 0 || *duration_mins > 7 * 24 * 60 {
                return Err(ActionError::Invalid(
                    "focus duration must be 1 minute to 7 days".into(),
                ));
            }
            let profile = settings
                .focus
                .profile(profile_id)
                .ok_or_else(|| ActionError::NotFound(format!("no focus profile {profile_id:?}")))?;
            if !profile.enabled {
                return Err(ActionError::Invalid(format!(
                    "focus profile {profile_id:?} is disabled"
                )));
            }
            let name = profile.name.clone();
            settings.focus.active_session = Some(FocusSession {
                profile_id: profile_id.trim().to_ascii_lowercase(),
                started_unix: now_unix,
                ends_unix: Some(now_unix + *duration_mins as i64 * 60),
            });
            Ok(outcome(
                format!("focus {name:?} started for {duration_mins} minute(s)"),
                settings,
            ))
        }
        AgentAction::EndFocus => {
            let had = settings.focus.active_session.take().is_some()
                || settings.focus.manual_dnd_until_unix.take().is_some();
            Ok(outcome(
                if had {
                    "focus ended".into()
                } else {
                    "no focus session or manual do not disturb was active".into()
                },
                settings,
            ))
        }
        AgentAction::SetManualDnd { until_unix } => {
            if let Some(until) = until_unix {
                if *until <= now_unix {
                    return Err(ActionError::Invalid(
                        "do not disturb end must be in the future".into(),
                    ));
                }
                if *until - now_unix > 7 * 24 * 3600 {
                    return Err(ActionError::Invalid(
                        "manual do not disturb is capped at 7 days".into(),
                    ));
                }
            }
            settings.focus.manual_dnd_until_unix = *until_unix;
            Ok(outcome(
                match until_unix {
                    Some(until) => format!("do not disturb on until {until}"),
                    None => "do not disturb turned off".into(),
                },
                settings,
            ))
        }
        AgentAction::ResetApp { app_id } => {
            let existing = settings
                .app(app_id)
                .ok_or_else(|| ActionError::NotFound(format!("no settings for app {app_id:?}")))?
                .clone();
            settings.upsert_app(AppNotificationSettings::new(
                &existing.app_id,
                &existing.display_name,
            ));
            Ok(outcome(format!("{app_id} settings reset"), settings))
        }
        AgentAction::ResetAll => {
            // Agent permissions and audit config survive a reset:
            // wiping them would silently change who may act.
            let agent = settings.agent.clone();
            let audit = settings.audit.clone();
            *settings = NotificationsSettings {
                agent,
                audit,
                ..NotificationsSettings::default()
            };
            Ok(outcome("all notification settings reset".into(), settings))
        }
        AgentAction::ImportConfig { text } => {
            let imported = NotificationsSettings::from_config_text(text).map_err(|errors| {
                ActionError::Invalid(
                    errors
                        .iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("; "),
                )
            })?;
            *settings = imported;
            Ok(outcome("notification config imported".into(), settings))
        }
    }
}

// ---------- tests ----------

// ---------------------------------------------------------------------
// Backend bridges: deliver / Do Not Disturb / clear / sound
// ---------------------------------------------------------------------
//
// The model decides (`evaluate`); this section carries the decision
// to the host notification system through stock unprivileged tools:
// Linux `notify-send` (freedesktop), GNOME `gsettings`, and the
// swaync/dunst/mako control CLIs; Windows toast via a fixed
// PowerShell template (text XML-escaped, then PowerShell-escaped)
// and HKCU toast switches; macOS `osascript display notification`
// and `afplay`. Focus/DND on macOS has no stock command and
// refuses. A suppressed decision is reported as Suppressed, never
// dressed up as delivered.

use crate::settings_display::Platform as BridgePlatform;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    Applied,
    Suppressed,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub status: ExecStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
}

impl ExecOutcome {
    fn new(status: ExecStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
        }
    }
    pub fn applied(&self) -> bool {
        self.status == ExecStatus::Applied
    }
}

pub const NOTIFICATION_BACKEND_PROGRAMS: &[&str] = &[
    "notify-send",
    "gsettings",
    "swaync-client",
    "dunstctl",
    "makoctl",
    "powershell",
    "reg",
    "osascript",
    "afplay",
    "paplay",
    "pw-play",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(NOTIFICATION_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

fn last_line(text: &str) -> String {
    text.trim()
        .lines()
        .last()
        .unwrap_or("no output")
        .trim()
        .to_string()
}

/// Notification text hygiene: strip control characters, cap length.
/// The text is user/app content, so it is data in argv / escaped
/// template slots only, never a command.
pub fn clean_notification_text(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Escape for a PowerShell single-quoted string literal.
pub fn powershell_single_quote_escape(text: &str) -> String {
    text.replace('\'', "''")
}

/// Escape for an AppleScript double-quoted string literal.
pub fn applescript_escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Fixed Windows toast template; title/body arrive XML-escaped and
/// PowerShell-escaped. Uses PowerShell's own AppUserModelID (the
/// stock identity a toast can be raised under without installing
/// a Start-menu shortcut first), and the outcome says so.
pub fn windows_toast_script(app: &str, title: &str, body: &str) -> String {
    let xml = format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
        xml_escape(title),
        xml_escape(body)
    );
    format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
         $xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
         $xml.LoadXml('{}'); \
         $toast = New-Object Windows.UI.Notifications.ToastNotification $xml; \
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($toast); \
         Write-Output 'CRABBY_TOAST {}'",
        powershell_single_quote_escape(&xml),
        powershell_single_quote_escape(&clean_notification_text(app, 64))
    )
}

/// Deliver one notification exactly as `decision` says. Banner
/// suppressed by the model (Focus, master off, ...) short-circuits
/// before any tool runs.
pub fn deliver_with(
    runner: Runner<'_>,
    platform: BridgePlatform,
    decision: &DeliveryDecision,
    app_name: &str,
    title: &str,
    body: &str,
    priority: Priority,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !decision.show_banner && !decision.show_on_lock_screen {
        let why = decision
            .suppressed
            .first()
            .map(|r| r.label())
            .unwrap_or("banner not requested by the delivery decision");
        return ExecOutcome::new(
            ExecStatus::Suppressed,
            format!(
                "Notification not shown: {why} (stored in center: {})",
                decision.store_in_center
            ),
            attempted,
        );
    }
    // Lock-screen preview redaction is enforced here, not trusted
    // to the caller: count-only/hidden never leak title or body.
    let (title, body) = match decision.preview {
        PreviewLevel::Full => (
            clean_notification_text(title, 128),
            clean_notification_text(body, 512),
        ),
        PreviewLevel::Redacted => (clean_notification_text(app_name, 128), String::new()),
        PreviewLevel::CountOnly | PreviewLevel::Hidden => {
            ("Notification".to_string(), String::new())
        }
    };
    let app = clean_notification_text(app_name, 64);
    if title.is_empty() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "notification title is empty after cleaning; nothing shown".into(),
            attempted,
        );
    }
    match platform {
        BridgePlatform::Linux => {
            let urgency = match priority {
                Priority::Low => "low",
                Priority::Normal => "normal",
                Priority::High | Priority::Critical => "critical",
            };
            let timeout_ms = decision
                .banner_timeout_secs
                .map(|s| (u32::from(s) * 1000).to_string())
                .unwrap_or_else(|| "0".into());
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "notify-send",
                    "-a",
                    &app,
                    "-u",
                    urgency,
                    "-t",
                    &timeout_ms,
                    "--",
                    &title,
                    &body,
                ],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Notification shown via notify-send ({urgency})"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("notify-send failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("notify-send unavailable: {e}; notification kept in center only"),
                    attempted,
                ),
            }
        }
        BridgePlatform::Windows => {
            let script = windows_toast_script(&app, &title, &body);
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &script,
                ],
            ) {
                Ok(out) if out.success && out.stdout.contains("CRABBY_TOAST") => ExecOutcome::new(
                    ExecStatus::Applied,
                    "Windows toast shown via PowerShell toast identity".into(),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "Windows toast not confirmed: {}",
                        last_line(if out.stderr.is_empty() {
                            &out.stdout
                        } else {
                            &out.stderr
                        })
                    ),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("powershell unavailable: {e}; toast not shown"),
                    attempted,
                ),
            }
        }
        BridgePlatform::MacOs => {
            let script = if body.is_empty() {
                format!(
                    "display notification \"{}\" with title \"{}\"",
                    applescript_escape(&title),
                    applescript_escape(&app)
                )
            } else {
                format!(
                    "display notification \"{}\" with title \"{}\" subtitle \"{}\"",
                    applescript_escape(&body),
                    applescript_escape(&title),
                    applescript_escape(&app)
                )
            };
            match run_argv(runner, &mut attempted, &["osascript", "-e", &script]) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    "macOS notification shown via osascript".into(),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("osascript failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("osascript unavailable: {e}; notification not shown"),
                    attempted,
                ),
            }
        }
        BridgePlatform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no notification bridge for this platform".into(),
            attempted,
        ),
    }
}

/// Apply Do Not Disturb to the host. Linux tries the running
/// notification daemon's own CLI, then GNOME show-banners with
/// read-back. Windows flips the HKCU toast master switch (labelled
/// as such). macOS Focus has no stock command: refuse.
pub fn set_do_not_disturb_with(
    runner: Runner<'_>,
    platform: BridgePlatform,
    on: bool,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    match platform {
        BridgePlatform::Linux => {
            let daemon_chain: Vec<Vec<&str>> = vec![
                vec!["swaync-client", if on { "--dnd-on" } else { "--dnd-off" }],
                vec!["dunstctl", "set-paused", if on { "true" } else { "false" }],
                vec![
                    "makoctl",
                    "mode",
                    if on { "-a" } else { "-r" },
                    "do-not-disturb",
                ],
            ];
            for argv in daemon_chain {
                if let Ok(out) = run_argv(runner, &mut attempted, &argv) {
                    if out.success {
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Do Not Disturb {} via {}",
                                if on { "on" } else { "off" },
                                argv[0]
                            ),
                            attempted,
                        );
                    }
                }
            }
            let value = if on { "false" } else { "true" };
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                    value,
                ],
            ) {
                Ok(out) if out.success => {
                    let back = run_argv(
                        runner,
                        &mut attempted,
                        &[
                            "gsettings",
                            "get",
                            "org.gnome.desktop.notifications",
                            "show-banners",
                        ],
                    )
                    .ok()
                    .filter(|o| o.success)
                    .map(|o| o.stdout.trim().to_string());
                    if back.as_deref() == Some(value) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Do Not Disturb {} via GNOME show-banners={value} (read back)",
                                if on { "on" } else { "off" }
                            ),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "gsettings show-banners read-back mismatch: wanted {value}, got {}",
                                back.as_deref().unwrap_or("no answer")
                            ),
                            attempted,
                        )
                    }
                }
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("gsettings show-banners failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "no notification daemon CLI or gsettings answered ({e}); Crabby still silences its own banners"
                    ),
                    attempted,
                ),
            }
        }
        BridgePlatform::Windows => {
            let value = if on { "0" } else { "1" };
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "reg",
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications",
                    "/v",
                    "ToastEnabled",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    value,
                    "/f",
                ],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Windows toasts {} via HKCU ToastEnabled={value} (master toast switch; Focus Assist itself has no stock command)",
                        if on { "silenced" } else { "enabled" }
                    ),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("reg add ToastEnabled failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("reg unavailable: {e}; Do Not Disturb unchanged"),
                    attempted,
                ),
            }
        }
        BridgePlatform::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS Focus/Do Not Disturb has no stock command; Crabby still silences its own banners".into(),
            attempted,
        ),
        BridgePlatform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no notification bridge for this platform".into(),
            attempted,
        ),
    }
}

/// Clear visible notifications / history on the host daemon.
pub fn clear_notifications_with(runner: Runner<'_>, platform: BridgePlatform) -> ExecOutcome {
    let mut attempted = Vec::new();
    match platform {
        BridgePlatform::Linux => {
            let chain: Vec<Vec<&str>> = vec![
                vec!["swaync-client", "--close-all"],
                vec!["dunstctl", "close-all"],
                vec!["makoctl", "dismiss", "--all"],
            ];
            for argv in chain {
                if let Ok(out) = run_argv(runner, &mut attempted, &argv) {
                    if out.success {
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Visible notifications cleared via {}", argv[0]),
                            attempted,
                        );
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                "no swaync/dunst/mako daemon CLI answered; Crabby center cleared locally only"
                    .into(),
                attempted,
            )
        }
        BridgePlatform::Windows | BridgePlatform::MacOs | BridgePlatform::Other => {
            ExecOutcome::new(
                ExecStatus::Refused,
                "no stock command clears the host notification center on this OS; Crabby center cleared locally only".into(),
                attempted,
            )
        }
    }
}

/// Play the decision's notification sound on the host. Silent (or
/// a decision that says no sound) is Suppressed, not played.
pub fn play_notification_sound_with(
    runner: Runner<'_>,
    platform: BridgePlatform,
    decision: &DeliveryDecision,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !decision.play_sound {
        return ExecOutcome::new(
            ExecStatus::Suppressed,
            "Notification sound silenced by the delivery decision".into(),
            attempted,
        );
    }
    let choice = decision.sound.clone().unwrap_or(SoundChoice::Default);
    if choice == SoundChoice::Silent {
        return ExecOutcome::new(
            ExecStatus::Suppressed,
            "Notification sound choice is Silent".into(),
            attempted,
        );
    }
    match platform {
        BridgePlatform::Linux => {
            let file = match &choice {
                SoundChoice::Alert => "/usr/share/sounds/freedesktop/stereo/dialog-warning.oga",
                SoundChoice::Chime => "/usr/share/sounds/freedesktop/stereo/complete.oga",
                _ => "/usr/share/sounds/freedesktop/stereo/message.oga",
            };
            if !std::path::Path::new(file).is_file() {
                return ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("system notification sound {file} not found; nothing played"),
                    attempted,
                );
            }
            for player in ["paplay", "pw-play"] {
                if let Ok(out) = run_argv(runner, &mut attempted, &[player, file]) {
                    if out.success {
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Notification sound played via {player}"),
                            attempted,
                        );
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                "paplay/pw-play unavailable; notification sound not played".into(),
                attempted,
            )
        }
        BridgePlatform::MacOs => {
            let file = match &choice {
                SoundChoice::Alert => "/System/Library/Sounds/Sosumi.aiff",
                SoundChoice::Chime => "/System/Library/Sounds/Glass.aiff",
                _ => "/System/Library/Sounds/Ping.aiff",
            };
            match run_argv(runner, &mut attempted, &["afplay", file]) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Notification sound played via afplay ({file})"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("afplay failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("afplay unavailable: {e}; notification sound not played"),
                    attempted,
                ),
            }
        }
        BridgePlatform::Windows => {
            let sound = match &choice {
                SoundChoice::Alert => "Exclamation",
                SoundChoice::Chime => "Asterisk",
                _ => "Beep",
            };
            let script = format!("[System.Media.SystemSounds]::{sound}.Play(); Start-Sleep -Milliseconds 400; Write-Output 'CRABBY_SOUND'");
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &script,
                ],
            ) {
                Ok(out) if out.success && out.stdout.contains("CRABBY_SOUND") => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Notification sound {sound} played via PowerShell SystemSounds"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "SystemSounds playback not confirmed: {}",
                        last_line(&out.stderr)
                    ),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("powershell unavailable: {e}; notification sound not played"),
                    attempted,
                ),
            }
        }
        BridgePlatform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no notification bridge for this platform".into(),
            attempted,
        ),
    }
}

// ---------------------------------------------------------------------
// Host executor round 2: whole Notifications settings -> host
// ---------------------------------------------------------------------
// Distinct from `set_do_not_disturb_with` (the transient DND toggle
// on the running daemon): this applies the stored global / lock
// screen / per-app preferences. Linux: GNOME notifications schema
// plus the relocatable per-application schema (read back). Windows:
// HKCU PushNotifications + per-app Notifications\Settings values
// Explorer reads. macOS: per-app/banner state lives in the
// notification-center prefs plist with no stock writer, so those
// legs are refused by name instead of editing a binary plist.
// Focus profiles/schedules, banner position/timeout/stacking,
// history retention and badge styling are Crabby-shell behaviour
// with no host equivalent and are refused, never dropped.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

/// GNOME relocatable-schema path segment for an app id: GNOME uses
/// the desktop id with `.`/`_` kept and other chars folded to `-`.
pub fn gnome_notification_app_path(app_id: &str) -> Option<String> {
    let stem = app_id.strip_suffix(".desktop").unwrap_or(app_id);
    if !valid_host_token(stem) {
        return None;
    }
    Some(format!(
        "org.gnome.desktop.notifications.application:/org/gnome/desktop/notifications/application/{}/",
        stem.replace('.', "-")
    ))
}

pub fn apply_notifications_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &NotificationsSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let g = &s.global;
    match os {
        OsKind::Linux => {
            let n = "org.gnome.desktop.notifications";
            a.gsettings_bool(
                runner,
                "banners",
                n,
                "show-banners",
                g.enabled && g.banners_enabled,
            );
            a.gsettings_bool(
                runner,
                "lock-screen notifications",
                n,
                "show-in-lock-screen",
                g.enabled && s.lock_screen.show_notifications,
            );
            a.gsettings_bool(
                runner,
                "notification sounds",
                "org.gnome.desktop.sound",
                "event-sounds",
                g.enabled && g.sounds_enabled,
            );
            for app in &s.apps {
                match gnome_notification_app_path(&app.app_id) {
                    Some(schema) => {
                        a.gsettings_bool(
                            runner,
                            &format!("app {} enabled", app.app_id),
                            &schema,
                            "enable",
                            app.enabled,
                        );
                        a.gsettings_bool(
                            runner,
                            &format!("app {} banners", app.app_id),
                            &schema,
                            "show-banners",
                            app.enabled && app.banner_style != BannerStyle::None,
                        );
                        a.gsettings_bool(
                            runner,
                            &format!("app {} lock screen", app.app_id),
                            &schema,
                            "show-in-lock-screen",
                            app.enabled && app.show_on_lock_screen,
                        );
                    }
                    None => a.leg_refused(
                        &format!("app {}", app.app_id),
                        "app id is not a safe desktop-id token",
                    ),
                }
            }
            a.leg_refused(
                "banner position/timeout/stacking",
                "GNOME exposes no stock banner geometry setting; Crabby shell applies it",
            );
            a.leg_refused("history retention/grouping",
                "GNOME notification history has no stock retention setting; Crabby center applies it");
        }
        OsKind::Windows => {
            let push = r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications";
            a.reg_dword(
                runner,
                "toasts master switch",
                push,
                "ToastEnabled",
                u32::from(g.enabled && g.banners_enabled),
            );
            let global = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings";
            a.reg_dword(
                runner,
                "lock-screen toasts",
                global,
                "NOC_GLOBAL_SETTING_ALLOW_TOASTS_ABOVE_LOCK",
                u32::from(g.enabled && s.lock_screen.show_notifications),
            );
            a.reg_dword(
                runner,
                "notification sound",
                global,
                "NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND",
                u32::from(g.enabled && g.sounds_enabled),
            );
            a.reg_dword(
                runner,
                "critical toasts above lock",
                global,
                "NOC_GLOBAL_SETTING_ALLOW_CRITICAL_TOASTS_ABOVE_LOCK",
                u32::from(g.allow_critical_in_dnd),
            );
            for app in &s.apps {
                if valid_host_token(&app.app_id) {
                    let key = format!(r"{global}\{}", app.app_id);
                    a.reg_dword(
                        runner,
                        &format!("app {} enabled", app.app_id),
                        &key,
                        "Enabled",
                        u32::from(app.enabled),
                    );
                    a.reg_dword(
                        runner,
                        &format!("app {} banner", app.app_id),
                        &key,
                        "ShowBanner",
                        u32::from(app.enabled && app.banner_style != BannerStyle::None),
                    );
                    a.reg_dword(
                        runner,
                        &format!("app {} sound", app.app_id),
                        &key,
                        "ShowInActionCenter",
                        u32::from(app.enabled && app.show_in_center),
                    );
                } else {
                    a.leg_refused(
                        &format!("app {}", app.app_id),
                        "app id is not a safe registry token",
                    );
                }
            }
            a.leg_refused(
                "banner position/timeout/stacking",
                "Windows exposes no stock banner geometry setting; Crabby shell applies it",
            );
            a.leg_refused("history retention/grouping",
                "Windows notification history has no stock retention setting; Crabby center applies it");
        }
        OsKind::MacOs => {
            // The one user-writable stock key: banner style is not
            // among them. Sound/alert volume lives in Sound settings.
            a.leg_refused("banners and per-app notification style",
                "macOS stores them in the notification-center prefs plist with no stock writer; not editing a binary plist");
            a.leg_refused(
                "lock-screen notifications",
                "no stock macOS command; Crabby lock screen applies its own policy",
            );
            a.leg_refused(
                "notification sounds",
                "applied through Sound settings, not a notification-center command",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "notification settings",
                "no host notification backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused("focus profiles and schedules",
            "Focus/DND profiles are Crabby-shell policy; the transient host DND toggle is set_do_not_disturb_with");
        a.leg_refused(
            "badge style and counts",
            "no stock host badge-style setting; Crabby shell renders badges",
        );
        if g.new_app_policy == NewAppPolicy::DenyUntilConfigured {
            a.leg_refused(
                "new-app default-deny",
                "no host default-deny switch for unknown apps; Crabby shell enforces it",
            );
        }
    }
    a.finish("Notifications")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_notifications_gsettings_with_read_back_and_per_app() {
        let mut s = NotificationsSettings::default();
        s.apps
            .push(AppNotificationSettings::new("org.example.mail", "Mail"));
        let probe = apply_notifications_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_notifications_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 6, "{}", out.message);
        assert!(out.message.contains("focus profiles"), "{}", out.message);
        assert_eq!(
            gnome_notification_app_path("org.example.mail.desktop").as_deref(),
            Some("org.gnome.desktop.notifications.application:/org/gnome/desktop/notifications/application/org-example-mail/")
        );
        assert_eq!(gnome_notification_app_path("a; rm"), None);
    }

    #[test]
    fn windows_and_mac_notifications_honesty() {
        let s = NotificationsSettings::default();
        let out = apply_notifications_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("banner position"), "{}", out.message);
        let out = apply_notifications_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
        let out = apply_notifications_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn request(app_id: &str, priority: Priority) -> NotificationRequest {
        NotificationRequest {
            app_id: app_id.into(),
            priority,
            unread_count: 3,
            locked: false,
            now_unix: NOW,
            weekday: Weekday::Wednesday,
            time: TimeOfDay::new(10, 0).unwrap(),
        }
    }

    fn with_mail() -> NotificationsSettings {
        let mut s = NotificationsSettings::default();
        s.upsert_app(AppNotificationSettings::new("org.example.mail", "Mail"));
        s
    }

    fn with_work_focus() -> NotificationsSettings {
        let mut s = with_mail();
        s.upsert_app(AppNotificationSettings::new("org.example.chat", "Chat"));
        let mut work = FocusProfile::new("work", "Work", FocusKind::Work);
        work.allowed_app_ids = vec!["org.example.chat".into()];
        s.focus.profiles.push(work);
        s.focus.schedules.push(FocusSchedule {
            id: "work-hours".into(),
            profile_id: "work".into(),
            enabled: true,
            weekdays_mask: WEEKDAYS_MASK,
            start: TimeOfDay::new(9, 0).unwrap(),
            end: TimeOfDay::new(17, 0).unwrap(),
        });
        s
    }

    fn agent_ready() -> NotificationsSettings {
        let mut s = with_work_focus();
        s.agent.enabled = true;
        s.agent.max_permission = Permission::Operator;
        s.agent.allow_focus_control = true;
        s.agent.require_confirmation_for_mutations = false;
        s
    }

    fn run(
        s: &mut NotificationsSettings,
        audit: &mut AuditLog,
        actor: Actor,
        permission: Permission,
        action: &AgentAction,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        dispatch(
            s,
            audit,
            actor,
            permission,
            action,
            confirmed,
            NOW,
            Weekday::Wednesday,
            TimeOfDay::new(10, 0).unwrap(),
        )
    }

    #[test]
    fn defaults_are_valid_and_agent_is_deny_by_default() {
        let s = NotificationsSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert!(s.global.enabled);
        assert_eq!(s.lock_screen.preview, PreviewVisibility::WhenUnlocked);
        assert!(!s.agent.enabled);
        assert_eq!(s.agent.max_permission, Permission::ReadOnly);
        assert!(s.audit.enabled && s.audit.include_denied);
        assert_eq!(TimeOfDay::parse("07:05").unwrap().to_string(), "07:05");
        assert!(TimeOfDay::parse("24:00").is_none());
        assert!(TimeOfDay::parse("7:05").is_none());
        assert_eq!(mask_label(WEEKDAYS_MASK), "weekdays");
        assert_eq!(mask_label(EVERY_DAY_MASK), "every day");
    }

    #[test]
    fn normal_delivery_uses_all_channels() {
        let s = with_mail();
        let d = s.evaluate(&request("org.example.mail", Priority::Normal));
        assert!(d.store_in_center && d.show_banner && d.play_sound && d.update_badge);
        assert_eq!(d.banner_timeout_secs, Some(5));
        assert_eq!(d.sound, Some(SoundChoice::Default));
        assert_eq!(d.sound_volume_pct, 70);
        assert_eq!(d.badge_label.as_deref(), Some("3"));
        assert_eq!(d.preview, PreviewLevel::Full);
        assert_eq!(d.group_key.as_deref(), Some("org.example.mail"));
        assert!(d.suppressed.is_empty());
        assert!(!d.show_on_lock_screen && !d.wake_screen);
    }

    #[test]
    fn per_app_overrides_banner_sound_badge_and_priority() {
        let mut s = with_mail();
        s.global.sound_volume_pct = 80;
        let app = s.app_mut("ORG.EXAMPLE.MAIL").unwrap();
        app.banner_style = BannerStyle::Persistent;
        app.sound = SoundChoice::Custom("soft bell".into());
        app.sound_volume_pct = 50;
        app.badge_style = BadgeStyle::Dot;
        app.min_priority = Priority::High;
        assert!(s.is_valid(), "{:?}", s.validate());

        let d = s.evaluate(&request("org.example.mail", Priority::High));
        assert!(d.show_banner);
        assert_eq!(d.banner_timeout_secs, None, "persistent banner");
        assert_eq!(d.sound_volume_pct, 40, "80% global x 50% app");
        assert_eq!(d.badge_label.as_deref(), Some("•"));

        let low = s.evaluate(&request("org.example.mail", Priority::Normal));
        assert!(!low.store_in_center && !low.show_banner && !low.play_sound);
        assert_eq!(
            low.suppressed,
            vec![SuppressionReason::BelowMinimumPriority]
        );
    }

    #[test]
    fn banner_timeout_inherits_and_is_capped_by_global() {
        let mut s = with_mail();
        s.app_mut("org.example.mail").unwrap().banner_timeout_secs = 3;
        assert_eq!(
            s.evaluate(&request("org.example.mail", Priority::Normal))
                .banner_timeout_secs,
            Some(3)
        );
        s.app_mut("org.example.mail").unwrap().banner_timeout_secs = 30;
        assert_eq!(
            s.evaluate(&request("org.example.mail", Priority::Normal))
                .banner_timeout_secs,
            Some(5),
            "global timeout caps the per-app one"
        );
    }

    #[test]
    fn master_app_and_unknown_app_suppression() {
        let mut s = with_mail();
        s.global.enabled = false;
        let d = s.evaluate(&request("org.example.mail", Priority::Critical));
        assert!(!d.store_in_center && !d.show_banner && !d.update_badge);
        assert_eq!(d.suppressed, vec![SuppressionReason::MasterDisabled]);

        let mut s = with_mail();
        s.app_mut("org.example.mail").unwrap().enabled = false;
        let d = s.evaluate(&request("org.example.mail", Priority::Critical));
        assert_eq!(d.suppressed, vec![SuppressionReason::AppDisabled]);

        // Unknown apps: defaults under Allow, silenced under Deny.
        let s = NotificationsSettings::default();
        assert!(
            s.evaluate(&request("org.new.app", Priority::Normal))
                .show_banner
        );
        let mut s = NotificationsSettings::default();
        s.global.new_app_policy = NewAppPolicy::DenyUntilConfigured;
        let d = s.evaluate(&request("org.new.app", Priority::Normal));
        assert!(!d.show_banner && !d.store_in_center);
        assert_eq!(d.suppressed, vec![SuppressionReason::UnknownApp]);
    }

    #[test]
    fn badge_labels_dot_count_cap_and_zero() {
        assert_eq!(badge_label(BadgeStyle::Count, 0, 99), None);
        assert_eq!(badge_label(BadgeStyle::Count, 7, 99).as_deref(), Some("7"));
        assert_eq!(
            badge_label(BadgeStyle::Count, 250, 99).as_deref(),
            Some("99+")
        );
        assert_eq!(badge_label(BadgeStyle::Dot, 250, 99).as_deref(), Some("•"));
        assert_eq!(badge_label(BadgeStyle::None, 5, 99), None);
    }

    #[test]
    fn focus_schedule_silences_but_keeps_center_and_badge() {
        let s = with_work_focus();
        assert!(s.is_valid(), "{:?}", s.validate());
        let d = s.evaluate(&request("org.example.mail", Priority::Normal));
        assert_eq!(d.active_focus_profile_id.as_deref(), Some("work"));
        assert!(!d.show_banner && !d.play_sound);
        assert!(d.store_in_center, "silenced, not lost");
        assert!(d.update_badge, "work profile does not silence badges");
        assert!(d
            .suppressed
            .contains(&SuppressionReason::FocusSilencedBanner));
        assert!(d
            .suppressed
            .contains(&SuppressionReason::FocusSilencedSound));

        // Allowed apps break through at any priority.
        let d = s.evaluate(&request("org.example.chat", Priority::Low));
        assert!(d.focus_breakthrough && d.show_banner && d.play_sound);

        // Outside the schedule window nothing is silenced.
        let mut evening = request("org.example.mail", Priority::Normal);
        evening.time = TimeOfDay::new(18, 0).unwrap();
        let d = s.evaluate(&evening);
        assert!(d.active_focus_profile_id.is_none() && d.show_banner);
    }

    #[test]
    fn critical_breakthrough_needs_app_and_profile_opt_in() {
        let mut s = with_work_focus();
        // Neither side opted in.
        let d = s.evaluate(&request("org.example.mail", Priority::Critical));
        assert!(!d.focus_breakthrough && !d.show_banner);
        // Profile only.
        s.focus.profile_mut("work").unwrap().allow_critical = true;
        let d = s.evaluate(&request("org.example.mail", Priority::Critical));
        assert!(!d.focus_breakthrough && !d.show_banner);
        // Both: critical breaks through, high does not.
        s.app_mut("org.example.mail").unwrap().breakthrough = true;
        let d = s.evaluate(&request("org.example.mail", Priority::Critical));
        assert!(d.focus_breakthrough && d.show_banner && d.play_sound);
        let d = s.evaluate(&request("org.example.mail", Priority::High));
        assert!(!d.focus_breakthrough && !d.show_banner);
    }

    #[test]
    fn overnight_schedule_wraps_midnight_and_week() {
        let schedule = FocusSchedule {
            id: "sleep".into(),
            profile_id: "sleep".into(),
            enabled: true,
            weekdays_mask: Weekday::Friday.bit() | Weekday::Sunday.bit(),
            start: TimeOfDay::new(22, 0).unwrap(),
            end: TimeOfDay::new(7, 0).unwrap(),
        };
        assert!(schedule.crosses_midnight());
        assert!(schedule.contains(Weekday::Friday, TimeOfDay::new(23, 0).unwrap()));
        assert!(schedule.contains(Weekday::Saturday, TimeOfDay::new(6, 0).unwrap()));
        assert!(!schedule.contains(Weekday::Saturday, TimeOfDay::new(23, 0).unwrap()));
        assert!(schedule.contains(Weekday::Monday, TimeOfDay::new(6, 59).unwrap()));
        assert!(!schedule.contains(Weekday::Monday, TimeOfDay::new(7, 0).unwrap()));
        assert!(!schedule.contains(Weekday::Friday, TimeOfDay::new(21, 59).unwrap()));
        assert_eq!(
            schedule.minutes_until_end(Weekday::Friday, TimeOfDay::new(23, 0).unwrap()),
            Some(8 * 60)
        );
    }

    #[test]
    fn focus_precedence_manual_then_session_then_schedule() {
        let mut s = with_work_focus();
        let sleep = FocusProfile::new("sleep", "Sleep", FocusKind::Sleep);
        s.focus.profiles.push(sleep);
        s.focus.active_session = Some(FocusSession {
            profile_id: "sleep".into(),
            started_unix: NOW - 60,
            ends_unix: Some(NOW + 3600),
        });
        let at = |s: &NotificationsSettings, now: i64| {
            s.active_focus(now, Weekday::Wednesday, TimeOfDay::new(10, 0).unwrap())
                .map(|f| (f.profile.id, f.source))
        };
        assert_eq!(
            at(&s, NOW),
            Some(("sleep".into(), FocusSource::Session)),
            "session beats schedule"
        );
        s.focus.manual_dnd_until_unix = Some(NOW + 600);
        assert_eq!(
            at(&s, NOW),
            Some(("do-not-disturb".into(), FocusSource::ManualDnd)),
            "manual DND beats session"
        );
        assert_eq!(
            at(&s, NOW + 601),
            Some(("sleep".into(), FocusSource::Session)),
            "expired manual DND falls through"
        );
        assert_eq!(
            at(&s, NOW + 3601),
            Some(("work".into(), FocusSource::Schedule)),
            "expired session falls through to schedule"
        );
        // Session boundaries: start inclusive, end exclusive.
        let session = s.focus.active_session.as_ref().unwrap();
        assert!(session.is_active(NOW - 60));
        assert!(!session.is_active(NOW + 3600));
        assert_eq!(session.remaining_secs(NOW), Some(3600));
    }

    #[test]
    fn lock_screen_preview_is_most_restrictive_wins() {
        let mut s = with_mail();
        s.lock_screen.wake_screen = true;
        let mut locked = request("org.example.mail", Priority::Normal);
        locked.locked = true;

        let d = s.evaluate(&locked);
        assert!(!d.show_banner && d.show_on_lock_screen && d.wake_screen);
        assert_eq!(d.preview, PreviewLevel::Redacted);

        // App wants Always, global still WhenUnlocked: redacted.
        s.app_mut("org.example.mail").unwrap().lock_preview = PreviewVisibility::Always;
        assert_eq!(s.evaluate(&locked).preview, PreviewLevel::Redacted);
        // Both Always: full preview.
        s.lock_screen.preview = PreviewVisibility::Always;
        assert_eq!(s.evaluate(&locked).preview, PreviewLevel::Full);
        // Never anywhere: count only.
        s.app_mut("org.example.mail").unwrap().lock_preview = PreviewVisibility::Never;
        assert_eq!(s.evaluate(&locked).preview, PreviewLevel::CountOnly);

        // Lock screen off entirely.
        s.lock_screen.show_notifications = false;
        s.lock_screen.preview = PreviewVisibility::WhenUnlocked;
        s.lock_screen.wake_screen = false;
        s.lock_screen.show_app_name = false;
        let d = s.evaluate(&locked);
        assert!(!d.show_on_lock_screen && !d.wake_screen);
        assert_eq!(d.preview, PreviewLevel::Hidden);
        assert!(d.suppressed.contains(&SuppressionReason::LockScreenHidden));
        assert!(d.store_in_center, "still in the center after unlock");
    }

    #[test]
    fn validation_collects_all_problems() {
        let mut s = with_mail();
        s.global.banner_timeout_secs = 0;
        s.global.max_visible_banners = 99;
        let mut dup = AppNotificationSettings::new("ORG.EXAMPLE.MAIL", "Mail again");
        dup.sound = SoundChoice::Silent; // enabled but silent
        dup.badge_style = BadgeStyle::None; // enabled but none
        dup.sound_volume_pct = 101;
        s.apps.push(dup);
        s.apps.push(AppNotificationSettings::new("bad id!", ""));
        s.lock_screen.show_notifications = false;
        s.lock_screen.preview = PreviewVisibility::Always;
        s.lock_screen.wake_screen = true;
        let mut a = FocusProfile::new("work", "Work", FocusKind::Work);
        a.allowed_app_ids = vec!["org.example.mail".into(), "ORG.EXAMPLE.MAIL".into()];
        s.focus.profiles.push(a);
        s.focus
            .profiles
            .push(FocusProfile::new("work2", "work", FocusKind::Custom));
        s.focus.schedules.push(FocusSchedule {
            id: "broken".into(),
            profile_id: "missing".into(),
            enabled: true,
            weekdays_mask: 0,
            start: TimeOfDay::new(9, 0).unwrap(),
            end: TimeOfDay::new(9, 0).unwrap(),
        });
        s.agent.enabled = true;
        s.agent.max_permission = Permission::Operator;
        s.audit.enabled = false;

        let errors = s.validate();
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        for expected in [
            "global.banner_timeout_secs",
            "global.max_visible_banners",
            "apps",
            "app.org.example.mail.sound",
            "app.org.example.mail.badge_style",
            "app.org.example.mail.sound_volume_pct",
            "lock_screen.preview",
            "lock_screen.wake_screen",
            "focus.work.allowed_apps",
            "focus.work2.name",
            "schedule.broken.profile",
            "schedule.broken.weekdays",
            "schedule.broken.end",
            "audit.enabled",
        ] {
            assert!(fields.contains(&expected), "missing {expected}: {fields:?}");
        }
        assert!(errors.len() >= 14, "{errors:?}");
    }

    #[test]
    fn overlapping_schedules_for_different_profiles_are_flagged() {
        let mut s = with_work_focus();
        s.focus.profiles.push(FocusProfile::new(
            "personal",
            "Personal",
            FocusKind::Personal,
        ));
        s.focus.schedules.push(FocusSchedule {
            id: "lunch".into(),
            profile_id: "personal".into(),
            enabled: true,
            weekdays_mask: WEEKDAYS_MASK,
            start: TimeOfDay::new(12, 0).unwrap(),
            end: TimeOfDay::new(13, 0).unwrap(),
        });
        assert!(
            s.validate()
                .iter()
                .any(|e| e.field == "schedule.lunch" && e.message.contains("overlaps")),
            "{:?}",
            s.validate()
        );
        // Same-profile overlap and disabled overlap are fine.
        s.focus.schedules[1].profile_id = "work".into();
        assert!(s.is_valid(), "{:?}", s.validate());
        s.focus.schedules[1].profile_id = "personal".into();
        s.focus.schedules[1].enabled = false;
        assert!(s.is_valid(), "{:?}", s.validate());
    }

    #[test]
    fn normalized_clamps_sorts_and_dedupes() {
        let mut s = NotificationsSettings::default();
        s.global.banner_timeout_secs = 600;
        s.global.max_visible_banners = 0;
        s.global.history_retention_days = 0;
        let mut app = AppNotificationSettings::new("  Org.Example.Mail ", "  Mail  ");
        app.badge_max = 0;
        app.sound_volume_pct = 200;
        s.apps.push(app);
        s.apps
            .push(AppNotificationSettings::new("org.example.chat", "Chat"));
        let mut work = FocusProfile::new("WORK", " Work ", FocusKind::Work);
        work.allowed_app_ids = vec![
            "Org.Example.Mail".into(),
            "org.example.mail".into(),
            "org.example.chat".into(),
        ];
        s.focus.profiles.push(work);
        s.focus.schedules.push(FocusSchedule {
            id: "Hours".into(),
            profile_id: "WORK".into(),
            enabled: true,
            weekdays_mask: WEEKDAYS_MASK | 0b1000_0000,
            start: TimeOfDay::new(9, 0).unwrap(),
            end: TimeOfDay::new(17, 0).unwrap(),
        });
        let s = s.normalized();
        assert_eq!(s.global.banner_timeout_secs, 60);
        assert_eq!(s.global.max_visible_banners, 1);
        assert_eq!(s.global.history_retention_days, 1);
        assert_eq!(s.apps[0].app_id, "org.example.chat");
        assert_eq!(s.apps[1].display_name, "Mail");
        assert_eq!(s.apps[1].badge_max, 1);
        assert_eq!(s.apps[1].sound_volume_pct, 100);
        assert_eq!(
            s.focus.profiles[0].allowed_app_ids,
            vec!["org.example.chat".to_string(), "org.example.mail".into()]
        );
        assert_eq!(s.focus.schedules[0].weekdays_mask, WEEKDAYS_MASK);
        assert!(s.is_valid(), "{:?}", s.validate());
    }

    #[test]
    fn config_round_trip() {
        let mut s = with_work_focus();
        s.global.banner_position = BannerPosition::BottomRight;
        s.global.new_app_policy = NewAppPolicy::DenyUntilConfigured;
        let mail = s.app_mut("org.example.mail").unwrap();
        mail.display_name = "Mail = 📬".into();
        mail.banner_style = BannerStyle::Persistent;
        mail.sound = SoundChoice::Custom("soft bell".into());
        mail.breakthrough = true;
        mail.min_priority = Priority::High;
        s.focus.profile_mut("work").unwrap().lock_preview = Some(PreviewVisibility::Never);
        s.focus.schedules.push(FocusSchedule {
            id: "sleep".into(),
            profile_id: "work".into(),
            enabled: false,
            weekdays_mask: EVERY_DAY_MASK,
            start: TimeOfDay::new(22, 30).unwrap(),
            end: TimeOfDay::new(6, 45).unwrap(),
        });
        s.focus.manual_dnd_until_unix = Some(NOW + 900);
        s.focus.manual_profile_id = Some("work".into());
        s.focus.active_session = Some(FocusSession {
            profile_id: "work".into(),
            started_unix: NOW,
            ends_unix: None,
        });
        s.agent.enabled = true;
        s.agent.max_permission = Permission::Admin;
        s.agent.allow_lock_screen_changes = true;
        s.audit.redact_targets = true;
        let s = s.normalized();
        assert!(s.is_valid(), "{:?}", s.validate());

        let text = s.to_config_text();
        let parsed = NotificationsSettings::from_config_text(&text)
            .unwrap_or_else(|e| panic!("round trip failed: {e:?}\n{text}"));
        assert_eq!(parsed, s);
        // Version-only config is exactly the defaults.
        assert_eq!(
            NotificationsSettings::from_config_text("version=1\n").unwrap(),
            NotificationsSettings::default()
        );
    }

    #[test]
    fn config_parse_reports_every_problem() {
        let text = "\
version=2
global.enabled=yes
global.enabled=true
global.bogus=1
app.org.example.mail.banner_style=shiny
app.org.example.mail.bogus=1
schedule.night.profile=ghost
schedule.night.weekdays=mon,funday
schedule.night.start=25:00
schedule.night.end=07:00
not-a-key-value
";
        let errors = NotificationsSettings::from_config_text(text).unwrap_err();
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        for expected in [
            "version",
            "global.enabled",
            "global.bogus",
            "app.org.example.mail.banner_style",
            "app.org.example.mail.bogus",
            "schedule.night.profile",
            "schedule.night.weekdays",
            "schedule.night.start",
        ] {
            assert!(fields.contains(&expected), "missing {expected}: {fields:?}");
        }
        assert!(
            errors.iter().any(|e| e.message.contains("duplicate")),
            "{errors:?}"
        );
        assert!(
            NotificationsSettings::from_config_text("global.enabled=true\n").is_err(),
            "missing version is an error"
        );
    }

    #[test]
    fn agent_disabled_and_permission_ceiling_are_enforced() {
        let mut s = with_work_focus();
        let mut audit = AuditLog::default();
        let action = AgentAction::SetAppEnabled {
            app_id: "org.example.mail".into(),
            enabled: false,
        };
        assert_eq!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &action,
                true
            ),
            Err(ActionError::AgentsDisabled)
        );
        assert!(s.app("org.example.mail").unwrap().enabled);
        assert_eq!(audit.entries()[0].outcome, AuditOutcome::Denied);

        // Enabled but capped at read-only, even presenting Admin.
        s.agent.enabled = true;
        s.agent.require_confirmation_for_mutations = false;
        assert_eq!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &action,
                true
            ),
            Err(ActionError::PermissionDenied {
                needed: Permission::Operator,
                have: Permission::ReadOnly,
            })
        );
        // Reads work at read-only.
        let out = run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::ReadOnly,
            &AgentAction::ListApps,
            false,
        )
        .unwrap();
        assert!(out.message.contains("org.example.mail"));
    }

    #[test]
    fn agent_mutations_need_confirmation_when_configured() {
        let mut s = agent_ready();
        s.agent.require_confirmation_for_mutations = true;
        let mut audit = AuditLog::default();
        let action = AgentAction::SetAppEnabled {
            app_id: "org.example.mail".into(),
            enabled: false,
        };
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &action,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        assert!(s.app("org.example.mail").unwrap().enabled, "unchanged");
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Operator,
            &action,
            true,
        )
        .unwrap();
        assert!(!s.app("org.example.mail").unwrap().enabled);
        let outcomes: Vec<AuditOutcome> = audit.entries().iter().map(|e| e.outcome).collect();
        assert_eq!(
            outcomes,
            vec![AuditOutcome::ConfirmationRequired, AuditOutcome::Applied]
        );
        assert_eq!(
            audit.entries()[1].target.as_deref(),
            Some("org.example.mail")
        );
    }

    #[test]
    fn agent_focus_control_gate_and_session_lifecycle() {
        let mut s = agent_ready();
        s.agent.allow_focus_control = false;
        let mut audit = AuditLog::default();
        let start = AgentAction::StartFocus {
            profile_id: "work".into(),
            duration_mins: 45,
        };
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &start,
                true
            ),
            Err(ActionError::NotPermitted(_))
        ));
        s.agent.allow_focus_control = true;
        let out = run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Operator,
            &start,
            false,
        )
        .unwrap();
        assert_eq!(out.focus_profile_id.as_deref(), Some("work"));
        assert_eq!(
            s.focus.active_session.as_ref().unwrap().ends_unix,
            Some(NOW + 45 * 60)
        );
        // Bad durations and unknown profiles fail without side effects.
        for bad in [
            AgentAction::StartFocus {
                profile_id: "work".into(),
                duration_mins: 0,
            },
            AgentAction::StartFocus {
                profile_id: "ghost".into(),
                duration_mins: 10,
            },
        ] {
            assert!(run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &bad,
                true
            )
            .is_err());
        }
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Operator,
            &AgentAction::EndFocus,
            false,
        )
        .unwrap();
        assert!(s.focus.active_session.is_none());
        // Manual DND bounds.
        assert!(run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Operator,
            &AgentAction::SetManualDnd {
                until_unix: Some(NOW - 1)
            },
            false,
        )
        .is_err());
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Operator,
            &AgentAction::SetManualDnd {
                until_unix: Some(NOW + 1800),
            },
            false,
        )
        .unwrap();
        assert_eq!(s.focus.manual_dnd_until_unix, Some(NOW + 1800));
    }

    #[test]
    fn lock_screen_changes_need_admin_gate_and_confirmation_to_weaken() {
        let mut s = agent_ready();
        s.agent.max_permission = Permission::Admin;
        let mut audit = AuditLog::default();
        let weaken = AgentAction::SetLockScreenPreview {
            preview: PreviewVisibility::Always,
        };
        // Operator is not enough.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &weaken,
                true
            ),
            Err(ActionError::PermissionDenied { .. })
        ));
        // Admin but the lock-screen gate is off.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &weaken,
                true
            ),
            Err(ActionError::NotPermitted(_))
        ));
        // Gate on: weakening privacy still needs confirmation.
        s.agent.allow_lock_screen_changes = true;
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &weaken,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Admin,
            &weaken,
            true,
        )
        .unwrap();
        assert_eq!(s.lock_screen.preview, PreviewVisibility::Always);
        // Tightening does not need confirmation.
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Admin,
            &AgentAction::SetLockScreenPreview {
                preview: PreviewVisibility::Never,
            },
            false,
        )
        .unwrap();
        assert_eq!(s.lock_screen.preview, PreviewVisibility::Never);
    }

    #[test]
    fn reset_and_import_are_confirmed_and_rolled_back_on_error() {
        let mut s = agent_ready();
        s.agent.max_permission = Permission::Admin;
        let mut audit = AuditLog::default();
        // Even a human must confirm a full reset.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &AgentAction::ResetAll,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        assert_eq!(s.apps.len(), 2);
        // Invalid import leaves everything untouched.
        let before = s.clone();
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::ImportConfig {
                    text: "version=1\nglobal.enabled=nope\n".into()
                },
                true
            ),
            Err(ActionError::Invalid(_))
        ));
        assert_eq!(s, before);
        // Valid import replaces, export round-trips.
        let mut other = NotificationsSettings::default();
        other.global.enabled = false;
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Admin,
            &AgentAction::ImportConfig {
                text: other.to_config_text(),
            },
            true,
        )
        .unwrap();
        assert!(!s.global.enabled && s.apps.is_empty());
        // Reset preserves agent permissions and audit config.
        s.agent.enabled = true;
        s.audit.max_entries = 500;
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &AgentAction::ResetAll,
            true,
        )
        .unwrap();
        assert!(s.global.enabled);
        assert!(s.agent.enabled, "agent gate survives reset");
        assert_eq!(s.audit.max_entries, 500);
    }

    #[test]
    fn audit_log_caps_redacts_and_prunes() {
        let mut config = AuditConfig {
            max_entries: 3,
            include_reads: true,
            redact_targets: true,
            ..AuditConfig::default()
        };
        let mut audit = AuditLog::default();
        let action = AgentAction::SetAppEnabled {
            app_id: "org.example.mail".into(),
            enabled: false,
        };
        for i in 0..5 {
            audit.record(
                &config,
                NOW + i,
                Actor::Agent,
                Permission::Operator,
                &action,
                AuditOutcome::Applied,
                "done".into(),
            );
        }
        assert_eq!(audit.len(), 3);
        assert_eq!(audit.entries()[0].seq, 3, "oldest evicted");
        assert_eq!(audit.entries()[0].target.as_deref(), Some("[redacted]"));

        config.include_denied = false;
        audit.record(
            &config,
            NOW + 10,
            Actor::Agent,
            Permission::Operator,
            &action,
            AuditOutcome::Denied,
            "no".into(),
        );
        assert_eq!(audit.len(), 3, "denied entries excluded by config");

        config.retention_days = 1;
        let removed = audit.prune(&config, NOW + 2 * 24 * 3600);
        assert_eq!(removed, 3);
        assert!(audit.is_empty());
    }

    #[test]
    fn unknown_app_action_is_not_found_and_audited_as_failed() {
        let mut s = agent_ready();
        let mut audit = AuditLog::default();
        let action = AgentAction::SetAppBannerStyle {
            app_id: "org.ghost.app".into(),
            style: BannerStyle::None,
        };
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &action,
                true
            ),
            Err(ActionError::NotFound(_))
        ));
        assert_eq!(audit.entries()[0].outcome, AuditOutcome::Failed);
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn decision(show: bool) -> DeliveryDecision {
        DeliveryDecision {
            store_in_center: true,
            show_banner: show,
            banner_timeout_secs: Some(5),
            play_sound: show,
            sound: Some(SoundChoice::Default),
            sound_volume_pct: 70,
            update_badge: true,
            badge_label: Some("1".into()),
            show_on_lock_screen: false,
            wake_screen: false,
            preview: PreviewLevel::Full,
            group_key: None,
            active_focus_profile_id: None,
            focus_breakthrough: false,
            suppressed: if show {
                Vec::new()
            } else {
                vec![SuppressionReason::FocusSilencedBanner]
            },
        }
    }

    #[test]
    fn escaping_is_exact() {
        assert_eq!(xml_escape("<a & 'b'>"), "&lt;a &amp; &apos;b&apos;&gt;");
        assert_eq!(powershell_single_quote_escape("it's"), "it''s");
        assert_eq!(applescript_escape(r#"say "hi"\"#), r#"say \"hi\"\\"#);
        assert_eq!(clean_notification_text("a\nb\tc", 10), "abc");
        let script = windows_toast_script("Mail", "<b>Hi</b>", "it's <here>");
        assert!(script.contains("&lt;b&gt;Hi&lt;/b&gt;"));
        assert!(script.contains("it&apos;&apos;s") || script.contains("it&apos;s"));
        assert!(!script.contains("<b>Hi</b>"));
    }

    #[test]
    fn suppressed_decision_never_reaches_a_tool() {
        let out = deliver_with(
            &MockRunner::new(),
            BridgePlatform::Linux,
            &decision(false),
            "Mail",
            "Hi",
            "Body",
            Priority::Normal,
        );
        assert_eq!(out.status, ExecStatus::Suppressed);
        assert!(out.attempted.is_empty());
        assert!(out.message.contains("focus mode silenced"));
    }

    #[test]
    fn linux_deliver_and_redaction() {
        let runner = MockRunner::new().on(
            &[
                "notify-send",
                "-a",
                "Mail",
                "-u",
                "critical",
                "-t",
                "5000",
                "--",
                "Hi",
                "Body",
            ],
            CommandOutput::ok(""),
        );
        let out = deliver_with(
            &runner,
            BridgePlatform::Linux,
            &decision(true),
            "Mail",
            "Hi",
            "Body",
            Priority::Critical,
        );
        assert!(out.applied(), "{}", out.message);
        // Count-only preview leaks neither title nor body.
        let mut d = decision(true);
        d.preview = PreviewLevel::CountOnly;
        let runner = MockRunner::new().on(
            &[
                "notify-send",
                "-a",
                "Mail",
                "-u",
                "normal",
                "-t",
                "5000",
                "--",
                "Notification",
                "",
            ],
            CommandOutput::ok(""),
        );
        assert!(deliver_with(
            &runner,
            BridgePlatform::Linux,
            &d,
            "Mail",
            "Secret subject",
            "Secret body",
            Priority::Normal,
        )
        .applied());
        assert_eq!(
            deliver_with(
                &MockRunner::new(),
                BridgePlatform::Linux,
                &decision(true),
                "Mail",
                "Hi",
                "Body",
                Priority::Normal,
            )
            .status,
            ExecStatus::Unavailable
        );
    }

    #[test]
    fn dnd_chains_and_refusals() {
        let runner =
            MockRunner::new().on(&["dunstctl", "set-paused", "true"], CommandOutput::ok(""));
        let out = set_do_not_disturb_with(&runner, BridgePlatform::Linux, true);
        assert!(out.applied() && out.message.contains("dunstctl"));
        // GNOME fallback with read-back.
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                    "false",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                ],
                CommandOutput::ok("false\n"),
            );
        assert!(set_do_not_disturb_with(&runner, BridgePlatform::Linux, true).applied());
        assert_eq!(
            set_do_not_disturb_with(&MockRunner::new(), BridgePlatform::MacOs, true).status,
            ExecStatus::Refused
        );
        let runner = MockRunner::new().on(
            &[
                "reg",
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications",
                "/v",
                "ToastEnabled",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ],
            CommandOutput::ok(""),
        );
        let out = set_do_not_disturb_with(&runner, BridgePlatform::Windows, true);
        assert!(out.applied() && out.message.contains("master toast switch"));
    }

    #[test]
    fn clear_and_sound() {
        let runner = MockRunner::new().on(&["makoctl", "dismiss", "--all"], CommandOutput::ok(""));
        assert!(clear_notifications_with(&runner, BridgePlatform::Linux).applied());
        assert_eq!(
            clear_notifications_with(&MockRunner::new(), BridgePlatform::Windows).status,
            ExecStatus::Refused
        );
        let mut d = decision(true);
        d.play_sound = false;
        assert_eq!(
            play_notification_sound_with(&MockRunner::new(), BridgePlatform::Linux, &d).status,
            ExecStatus::Suppressed
        );
        let runner = MockRunner::new().on(
            &["afplay", "/System/Library/Sounds/Ping.aiff"],
            CommandOutput::ok(""),
        );
        assert!(
            play_notification_sound_with(&runner, BridgePlatform::MacOs, &decision(true)).applied()
        );
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_app_id_case_variant_restrictive_fields_apply() {
        let text = "version=1\napp.Foo.enabled=false\napp.Foo.show_on_lock_screen=false\napp.foo.lock_preview=always\n";
        let s = NotificationsSettings::from_config_text(text).unwrap();
        assert_eq!(s.apps.len(), 1);
        assert!(!s.apps[0].enabled, "case-variant enabled=false discarded");
        assert!(
            !s.apps[0].show_on_lock_screen,
            "case-variant lock field discarded"
        );
    }
}
