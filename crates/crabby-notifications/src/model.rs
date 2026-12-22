//! Notification model: the UI-free core of Crabby Notifications.
//!
//! A [`Center`] owns live notifications, closed-notification
//! history, per-app permissions and the focus (do-not-disturb)
//! mode. Posting runs a delivery decision (banner, silent
//! history, or suppressed) from urgency + per-app permission +
//! focus mode + quiet hours. Grouping is by app, with an
//! optional per-notification thread key shown inside the group.
//!
//! Focus scheduling (named weekday windows, next-transition)
//! lives in [`crate::schedule`]; the single legacy quiet-hours
//! window below still works and combines with schedules.
//!
//! Times are Unix seconds supplied by the caller, so every rule
//! is deterministic and unit-testable. Critical notifications
//! never auto-expire (freedesktop convention); other urgencies
//! expire at their deadline or a default TTL.

use crate::digest::{DigestEntry, DigestPolicy, DigestQueue, DigestStatus, DigestSummary};
use crate::schedule::{weekday_minute_from_unix, ScheduleSet};

pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_BODY_CHARS: usize = 1000;
pub const MAX_ACTIONS: usize = 5;
pub const DEFAULT_TTL_SECS: i64 = 7 * 24 * 3600;
pub const DEFAULT_MAX_ITEMS: usize = 200;
pub const DEFAULT_MAX_HISTORY: usize = 500;
/// Hard ceiling for `Center::max_items` / `max_history`, however
/// a caller sets the public fields: the inbox/history can never
/// be grown into an unbounded store.
pub const MAX_ITEMS_CEILING: usize = 10_000;
/// Stored per-app permission rows cap (shared with persist).
pub const MAX_PERMISSIONS: usize = 512;
/// Ids stay inside the freedesktop uint32 space so D-Bus
/// replies/signals never truncate-collide.
pub const MAX_NOTIFICATION_ID: u64 = u32::MAX as u64;
/// Persisted/restored timestamps are clamped into
/// 1970..=2100; anything outside is hostile or corrupt and
/// would poison relative-label / expiry arithmetic.
pub const MAX_TIMESTAMP_UNIX: i64 = 4_102_444_800; // 2100-01-01 UTC
/// App identity the delivered digest summary posts under. It
/// gets a normal permission row (the user can banner-off or
/// block it in Apps), but it is never itself queued for a
/// digest: a silenced summary summarizing itself would loop.
pub const DIGEST_APP_ID: &str = "crabby-digest";
pub const DIGEST_APP_NAME: &str = "Crabby Digest";

pub(crate) fn clamp_timestamp(t: i64) -> i64 {
    t.clamp(0, MAX_TIMESTAMP_UNIX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    Low,
    Normal,
    Critical,
}

impl Urgency {
    pub fn label(self) -> &'static str {
        match self {
            Urgency::Low => "Low",
            Urgency::Normal => "Normal",
            Urgency::Critical => "Critical",
        }
    }
    /// freedesktop `urgency` hint byte: 0 low, 1 normal, 2 critical.
    pub fn dbus_byte(self) -> u8 {
        match self {
            Urgency::Low => 0,
            Urgency::Normal => 1,
            Urgency::Critical => 2,
        }
    }
    pub fn from_dbus_byte(b: u8) -> Urgency {
        match b {
            0 => Urgency::Low,
            2 => Urgency::Critical,
            // Unknown bytes never escalate to critical.
            _ => Urgency::Normal,
        }
    }
    pub fn parse(s: &str) -> Option<Urgency> {
        // Bounded, allocation-free: hostile megabyte "urgency"
        // strings are rejected, never lowercased wholesale.
        if s.len() > 16 {
            return None;
        }
        if s.eq_ignore_ascii_case("low") {
            Some(Urgency::Low)
        } else if s.eq_ignore_ascii_case("normal") {
            Some(Urgency::Normal)
        } else if s.eq_ignore_ascii_case("critical") || s.eq_ignore_ascii_case("urgent") {
            Some(Urgency::Critical)
        } else {
            None
        }
    }
}

/// Where a notification entered the center. Bridge sources are
/// labelled so the UI never implies a platform path is wired
/// when it is only designed (see `platform_bridge`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Posted by a Crabby suite app / the center itself.
    Local,
    /// Arrived through the Linux D-Bus server (stub, not wired).
    DBus,
    /// Mirrored from a Windows toast (stub, not wired).
    WindowsToast,
    /// Mirrored from macOS Notification Center (stub, not wired).
    MacToast,
    /// Seeded demo data, always labelled in the UI.
    Demo,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Local => "Crabby app",
            Source::DBus => "D-Bus",
            Source::WindowsToast => "Windows toast (stub)",
            Source::MacToast => "macOS (stub)",
            Source::Demo => "Demo data",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            Source::Local => "local",
            Source::DBus => "dbus",
            Source::WindowsToast => "windows",
            Source::MacToast => "macos",
            Source::Demo => "demo",
        }
    }
    pub fn from_tag(s: &str) -> Source {
        match s {
            "dbus" => Source::DBus,
            "windows" => Source::WindowsToast,
            "macos" => Source::MacToast,
            "demo" => Source::Demo,
            _ => Source::Local,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationAction {
    pub id: String,
    pub label: String,
}

impl NotificationAction {
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
        }
    }
}

/// Input for [`Center::post`]. `expires_in_secs: None` uses the
/// default TTL; `Some(0)` (or negative) means "never expires"
/// for non-critical items, matching freedesktop
/// `expire_timeout = 0`.
#[derive(Clone, Debug)]
pub struct NewNotification {
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    pub category: Option<String>,
    pub group_key: Option<String>,
    pub actions: Vec<NotificationAction>,
    pub expires_in_secs: Option<i64>,
    pub source: Source,
    /// freedesktop `replaces_id`: update this live notification
    /// in place instead of stacking a new one.
    pub replaces_id: Option<u64>,
    /// freedesktop `transient` hint: show live only. Never
    /// written to the shared store and never kept in history
    /// after close/suppression (senders use it for content
    /// that must not linger, e.g. one-time codes).
    pub transient: bool,
    /// freedesktop `suppress-sound` hint: the sender asks for
    /// no sound even if the app's sound setting is on. The
    /// user's per-app setting and focus silencing still win
    /// over a sender that does *not* suppress.
    pub suppress_sound: bool,
    /// freedesktop `sound-name` hint: requested theme sound
    /// name (bounded/sanitised at post). Recorded with the
    /// sound decision; no sound engine plays it yet.
    pub sound_name: Option<String>,
}

impl NewNotification {
    pub fn new(
        app_id: impl Into<String>,
        app_name: impl Into<String>,
        title: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            app_name: app_name.into(),
            title: title.into(),
            body: body.into(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: Vec::new(),
            expires_in_secs: None,
            source: Source::Local,
            replaces_id: None,
            transient: false,
            suppress_sound: false,
            sound_name: None,
        }
    }
    pub fn transient(mut self, transient: bool) -> Self {
        self.transient = transient;
        self
    }
    pub fn suppress_sound(mut self, suppress: bool) -> Self {
        self.suppress_sound = suppress;
        self
    }
    pub fn sound_name(mut self, name: &str) -> Self {
        self.sound_name = Some(name.into());
        self
    }
    pub fn urgency(mut self, u: Urgency) -> Self {
        self.urgency = u;
        self
    }
    pub fn action(mut self, id: &str, label: &str) -> Self {
        // Builder-side cap too: at most MAX_ACTIONS survive
        // posting, so queueing thousands only wastes memory.
        if self.actions.len() < MAX_ACTIONS * 4 {
            self.actions.push(NotificationAction::new(id, label));
        }
        self
    }
    pub fn group(mut self, key: &str) -> Self {
        self.group_key = Some(key.into());
        self
    }
    pub fn category(mut self, c: &str) -> Self {
        self.category = Some(c.into());
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Notification {
    pub id: u64,
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    pub category: Option<String>,
    pub group_key: Option<String>,
    pub actions: Vec<NotificationAction>,
    pub created_unix: i64,
    pub expires_unix: Option<i64>,
    pub read: bool,
    pub snoozed_until_unix: Option<i64>,
    pub source: Source,
    /// Live-only (freedesktop `transient`): excluded from the
    /// persisted store and from history on close.
    pub transient: bool,
    /// Requested theme sound name, if the sender named one.
    pub sound_name: Option<String>,
    /// Sound decision recorded at post time (see
    /// [`SoundDecision`]). Restored items from a store written
    /// before sound decisions existed carry
    /// `Silent("no sound decision recorded")`, never a
    /// fabricated play.
    pub sound: SoundDecision,
}

/// What the center decided about sound for one post. There
/// is no sound engine yet, so `Play` means "this post was
/// allowed to make sound and a future engine / OS bridge
/// should honour that", not that anything was heard. The UI
/// and docs say so; nothing claims playback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoundDecision {
    /// Bannered, per-app sound on, sender did not suppress.
    /// Carries the requested theme sound name, if any.
    Play(Option<String>),
    /// No sound, with the reason (blocked, banners off,
    /// focus/quiet silencing, per-app sound off, or sender
    /// `suppress-sound`).
    Silent(String),
}

impl SoundDecision {
    pub fn should_play(&self) -> bool {
        matches!(self, SoundDecision::Play(_))
    }
    pub fn label(&self) -> String {
        match self {
            SoundDecision::Play(Some(name)) => {
                format!("Sound allowed ({name}); no sound engine yet, nothing played")
            }
            SoundDecision::Play(None) => {
                "Sound allowed; no sound engine yet, nothing played".into()
            }
            SoundDecision::Silent(why) => format!("No sound ({why})"),
        }
    }
}

impl Notification {
    pub fn is_snoozed(&self, now_unix: i64) -> bool {
        self.snoozed_until_unix
            .map(|t| t > now_unix)
            .unwrap_or(false)
    }
    pub fn is_expired(&self, now_unix: i64) -> bool {
        // Critical items never auto-expire, even with a deadline.
        self.urgency != Urgency::Critical
            && self.expires_unix.map(|t| t <= now_unix).unwrap_or(false)
    }
}

/// Focus / do-not-disturb modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusMode {
    /// Everything banners (subject to per-app permission).
    Off,
    /// Only critical notifications banner; the rest land silently.
    DoNotDisturb,
    /// Critical plus apps the user allow-listed for focus.
    Focus,
}

impl FocusMode {
    pub fn label(self) -> &'static str {
        match self {
            FocusMode::Off => "Off",
            FocusMode::DoNotDisturb => "Do not disturb",
            FocusMode::Focus => "Focus",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            FocusMode::Off => "off",
            FocusMode::DoNotDisturb => "dnd",
            FocusMode::Focus => "focus",
        }
    }
    pub fn parse(s: &str) -> Option<FocusMode> {
        if s.len() > 16 {
            return None;
        }
        if s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
            Some(FocusMode::Off)
        } else if s.eq_ignore_ascii_case("dnd")
            || s.eq_ignore_ascii_case("do-not-disturb")
            || s.eq_ignore_ascii_case("donotdisturb")
        {
            Some(FocusMode::DoNotDisturb)
        } else if s.eq_ignore_ascii_case("focus") {
            Some(FocusMode::Focus)
        } else {
            None
        }
    }
}

/// A daily quiet-hours window in local minutes-of-day. Wraps
/// midnight when `start > end` (e.g. 22:00-07:00). While active
/// it behaves like Do Not Disturb unless a stricter manual mode
/// is already on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietHours {
    pub start_min: u16,
    pub end_min: u16,
    pub enabled: bool,
}

impl Default for QuietHours {
    fn default() -> Self {
        Self {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: false,
        }
    }
}

impl QuietHours {
    pub fn is_active(&self, minute_of_day: u16) -> bool {
        // Public fields may hold out-of-range minutes from a
        // hand-built/restored value; fail closed instead of
        // modulo-coercing them into a real window.
        if !self.enabled
            || self.start_min >= 1440
            || self.end_min >= 1440
            || minute_of_day >= 1440
            || self.start_min == self.end_min
        {
            return false;
        }
        let (start, end, m) = (self.start_min, self.end_min, minute_of_day);
        if start < end {
            m >= start && m < end
        } else {
            m >= start || m < end
        }
    }
    pub fn label(&self) -> String {
        // Out-of-range/equal minutes are invalid, never
        // modulo-repaired into a window nobody configured
        // (is_active already fails closed on them).
        if self.start_min >= 1440 || self.end_min >= 1440 || self.start_min == self.end_min {
            return "invalid".into();
        }
        let start = self.start_min;
        let end = self.end_min;
        format!(
            "{:02}:{:02}-{:02}:{:02}",
            start / 60,
            start % 60,
            end / 60,
            end % 60
        )
    }
}

/// Per-app permission row. Unknown apps get a default-allow row
/// created on first post (OS convention), which the user can
/// then tighten in the Apps tab. This is separate from the
/// agent API, which is deny-by-default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPermission {
    pub app_id: String,
    pub app_name: String,
    /// May post at all. Off = suppressed (still audited in history).
    pub allowed: bool,
    /// May show a banner/toast. Off = silent history only.
    pub banners: bool,
    /// May banner while Focus mode is on (critical always may).
    pub allow_in_focus: bool,
    /// Keep closed items in history. Off = closed means gone.
    pub keep_history: bool,
    /// Include silenced items in the grouped digest summary.
    /// Off = per-app digest opt-out: silenced items wait in
    /// the inbox only and are never summarized (titles of an
    /// app the user silenced need not reappear in a banner).
    pub digest: bool,
    /// May make sound when a notification banners. Off =
    /// banner/inbox only, never sound, critical included
    /// (the user's explicit per-app choice beats urgency).
    /// No sound engine plays anything yet; this gates the
    /// recorded [`SoundDecision`] a future engine honours.
    pub sound: bool,
}

impl AppPermission {
    pub fn new(app_id: &str, app_name: &str) -> Self {
        Self {
            app_id: app_id.into(),
            app_name: app_name.into(),
            allowed: true,
            banners: true,
            allow_in_focus: false,
            keep_history: true,
            digest: true,
            sound: true,
        }
    }
}

/// What happened to a posted notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Show a banner/toast now.
    Banner,
    /// Stored in the inbox without interrupting.
    Silent(String),
    /// Refused by per-app permission; not stored live.
    Suppressed(String),
}

impl Delivery {
    pub fn label(&self) -> String {
        match self {
            Delivery::Banner => "Banner shown".into(),
            Delivery::Silent(why) => format!("Delivered silently ({why})"),
            Delivery::Suppressed(why) => format!("Suppressed ({why})"),
        }
    }
    pub fn is_banner(&self) -> bool {
        matches!(self, Delivery::Banner)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostOutcome {
    /// Live id, or `None` when suppressed.
    pub id: Option<u64>,
    pub delivery: Delivery,
    pub replaced: bool,
    /// Sound decision for this post (same value stored on
    /// the live item; suppressed posts are always silent).
    pub sound: SoundDecision,
}

/// Result of [`Center::deliver_due_digest`]. Non-delivered
/// variants leave the queue intact (stale entries pruned).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestOutcome {
    Empty,
    NotDue {
        queued: usize,
        next_due_unix: Option<i64>,
    },
    /// Due, but a focus mode is in effect; automatic
    /// delivery waits for it to end.
    DeferredFocus {
        queued: usize,
        next_due_unix: Option<i64>,
    },
    /// The user blocked the digest app; nothing drained.
    Blocked {
        queued: usize,
    },
    Delivered {
        summary: DigestSummary,
        outcome: PostOutcome,
    },
    /// Drained but the summary post itself was refused
    /// (defensive; see `deliver_due_digest`).
    Suppressed {
        summary: DigestSummary,
        why: String,
    },
}

impl DigestOutcome {
    pub fn delivered(&self) -> Option<(&DigestSummary, &PostOutcome)> {
        match self {
            DigestOutcome::Delivered { summary, outcome } => Some((summary, outcome)),
            _ => None,
        }
    }
    /// Short label for status lines / CLI output. Counts
    /// only, never titles.
    pub fn label(&self) -> String {
        match self {
            DigestOutcome::Empty => "digest empty".into(),
            DigestOutcome::NotDue { queued, .. } => format!("digest not due ({queued} queued)"),
            DigestOutcome::DeferredFocus { queued, .. } => {
                format!("digest deferred by focus ({queued} queued)")
            }
            DigestOutcome::Blocked { queued } => {
                format!("digest blocked in Apps ({queued} queued)")
            }
            DigestOutcome::Delivered { summary, outcome } => format!(
                "digest delivered ({} notifications, {})",
                summary.total,
                outcome.delivery.label()
            ),
            DigestOutcome::Suppressed { summary, why } => {
                format!("digest suppressed ({} notifications: {why})", summary.total)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseReason {
    Dismissed,
    /// `CloseNotification` D-Bus call from the owning app.
    ClosedByCall,
    Expired,
    Cleared,
    ActionInvoked(String),
    Suppressed(String),
    Replaced,
}

impl CloseReason {
    pub fn label(&self) -> String {
        match self {
            CloseReason::Dismissed => "Dismissed".into(),
            CloseReason::ClosedByCall => "Closed by app".into(),
            CloseReason::Expired => "Expired".into(),
            CloseReason::Cleared => "Cleared".into(),
            // Bounded/sanitized: a restored reason string is
            // untrusted text headed for UI/audit surfaces.
            CloseReason::ActionInvoked(id) => {
                format!("Action: {}", sanitize_text(id, 64, false))
            }
            CloseReason::Suppressed(why) => {
                format!("Suppressed: {}", sanitize_text(why, 128, false))
            }
            CloseReason::Replaced => "Replaced".into(),
        }
    }
    /// freedesktop `NotificationClosed` reason codes:
    /// 1 expired, 2 dismissed, 3 closed by call, 4 undefined.
    pub fn dbus_code(&self) -> u32 {
        match self {
            CloseReason::Expired => 1,
            CloseReason::Dismissed => 2,
            CloseReason::Cleared | CloseReason::ClosedByCall | CloseReason::ActionInvoked(_) => 3,
            CloseReason::Suppressed(_) | CloseReason::Replaced => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HistoryEntry {
    pub id: u64,
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    pub created_unix: i64,
    pub closed_unix: i64,
    pub reason: CloseReason,
    pub source: Source,
}

/// One app group in the inbox.
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub app_id: String,
    pub app_name: String,
    pub notification_ids: Vec<u64>,
    pub unread: usize,
    pub critical: usize,
    pub latest_unix: i64,
}

impl Group {
    /// Ids shown in the inbox for this group: all of them, or
    /// just the newest when the group is collapsed (the rest
    /// sit behind a "+N more" pill in the UI).
    pub fn visible_ids(&self, collapsed: bool) -> &[u64] {
        if collapsed {
            &self.notification_ids[..1.min(self.notification_ids.len())]
        } else {
            &self.notification_ids
        }
    }
    /// How many notifications a collapsed group hides.
    pub fn hidden_count(&self, collapsed: bool) -> usize {
        self.notification_ids.len() - self.visible_ids(collapsed).len()
    }
}

/// Strip control and bidi-override characters (shell/a11y
/// spoofing) and cap length. Bodies may keep newlines/tabs;
/// single-line fields may not. Markup is never interpreted by
/// the center, so `<b>` etc. stay literal text.
pub fn sanitize_text(s: &str, max: usize, allow_newlines: bool) -> String {
    // Bound scan work on hostile oversized input too.
    let cleaned: String = s
        .chars()
        .take(max.saturating_mul(4).saturating_add(64))
        .filter_map(|c| match c {
            '\n' | '\t' if allow_newlines => Some(c),
            c if c.is_control() => Some(' '),
            c if (c as u32 & 0xffff) >= 0xfffe => None,
            '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
            // Invisible/tag characters used to smuggle hidden
            // text past readers and filters (soft hyphen, word
            // joiner, invisible operators, language/tag chars).
            | '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{fffc}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}' => None,
            c => Some(c),
        })
        .collect();
    truncate_chars(&cleaned, max)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let t = s.trim();
    if t.chars().count() <= max {
        return t.to_string();
    }
    let mut out: String = t.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub(crate) fn sanitize_actions(actions: Vec<NotificationAction>) -> Vec<NotificationAction> {
    let mut out: Vec<NotificationAction> = Vec::new();
    // Bound scan work: only the first few candidates can ever
    // survive the MAX_ACTIONS cap.
    for a in actions.into_iter().take(64) {
        let id = sanitize_text(&a.id, 64, false);
        let label = sanitize_text(&a.label, 40, false);
        if id.is_empty() || label.is_empty() || out.iter().any(|x| x.id == id) {
            continue;
        }
        out.push(NotificationAction { id, label });
        if out.len() >= MAX_ACTIONS {
            break;
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct Center {
    items: Vec<Notification>,   // newest first
    history: Vec<HistoryEntry>, // newest first
    pub permissions: Vec<AppPermission>,
    pub focus: FocusMode,
    pub quiet_hours: QuietHours,
    /// Named weekday focus windows (work hours, weeknights,
    /// ...). Combined with manual mode and quiet hours by
    /// [`Center::effective_focus_at`].
    pub schedules: ScheduleSet,
    /// Silenced notifications awaiting a grouped digest
    /// summary (see `crate::digest`). Fed by `post` whenever
    /// delivery is silent; drained by `take_due_digest`.
    pub digest: DigestQueue,
    /// Local minute-of-day used for quiet-hours/schedule
    /// decisions; the GUI updates it each tick (see
    /// [`Center::set_clock_from_unix`]), tests set it directly.
    pub minute_of_day: u16,
    /// Local weekday, 0 = Monday .. 6 = Sunday.
    pub weekday: u8,
    next_id: u64,
    pub max_items: usize,
    pub max_history: usize,
    /// Scratch row returned by `permission_mut` when the stored
    /// permission table is full: mutations land here and are
    /// dropped instead of growing the table (or evicting a real
    /// row, which could silently unblock a blocked app).
    overflow_permission: AppPermission,
}

impl Default for Center {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            history: Vec::new(),
            permissions: Vec::new(),
            focus: FocusMode::Off,
            quiet_hours: QuietHours::default(),
            schedules: ScheduleSet::new(),
            digest: DigestQueue::default(),
            minute_of_day: 12 * 60,
            weekday: 0,
            next_id: 1,
            max_items: DEFAULT_MAX_ITEMS,
            max_history: DEFAULT_MAX_HISTORY,
            overflow_permission: AppPermission::new("", ""),
        }
    }
}

impl Center {
    /// Effective inbox cap: caller-set `max_items` clamped into
    /// `1..=MAX_ITEMS_CEILING`.
    pub fn item_cap(&self) -> usize {
        self.max_items.clamp(1, MAX_ITEMS_CEILING)
    }
    /// Effective history cap, likewise clamped.
    pub fn history_cap(&self) -> usize {
        self.max_history.clamp(1, MAX_ITEMS_CEILING)
    }
    pub fn items(&self) -> &[Notification] {
        &self.items
    }
    pub fn history(&self) -> &[HistoryEntry] {
        &self.history
    }
    pub fn get(&self, id: u64) -> Option<&Notification> {
        self.items.iter().find(|n| n.id == id)
    }
    /// Restore previously dismissed/cleared notifications
    /// (agent undo): items whose id is not currently live are
    /// re-inserted in snapshot order; live items and history
    /// are untouched. Returns how many came back.
    pub fn restore_items(&mut self, snapshot: Vec<Notification>) -> usize {
        // A snapshot is untrusted input like any other: bound
        // its size, drop invalid/duplicate ids, and re-sanitize
        // every text field so a crafted snapshot cannot smuggle
        // oversized or bidi-spoofed content past `post`.
        let mut restored = 0;
        for mut item in snapshot.into_iter().rev().take(self.item_cap()) {
            if item.id == 0
                || item.id > MAX_NOTIFICATION_ID
                || self.items.iter().any(|n| n.id == item.id)
                // One shared id space (as in restore): a snapshot
                // reusing a history id would duplicate on close.
                || self.history.iter().any(|h| h.id == item.id)
                || self.items.len() >= self.item_cap()
            {
                continue;
            }
            item.app_id = sanitize_text(&item.app_id, 128, false);
            item.app_name = sanitize_text(&item.app_name, 60, false);
            item.title = sanitize_text(&item.title, MAX_TITLE_CHARS, false);
            item.body = sanitize_text(&item.body, MAX_BODY_CHARS, true);
            if item.app_id.is_empty() || item.app_name.is_empty() || item.title.is_empty() {
                continue;
            }
            item.category = item
                .category
                .as_deref()
                .map(|c| sanitize_text(c, 128, false))
                .filter(|c| !c.is_empty());
            item.group_key = item
                .group_key
                .as_deref()
                .map(|g| sanitize_text(g, 128, false))
                .filter(|g| !g.is_empty());
            item.actions = sanitize_actions(std::mem::take(&mut item.actions));
            item.created_unix = clamp_timestamp(item.created_unix);
            item.expires_unix = item.expires_unix.map(clamp_timestamp);
            item.snoozed_until_unix = item.snoozed_until_unix.map(clamp_timestamp);
            if item.expires_unix.is_some_and(|exp| exp < item.created_unix) {
                continue;
            }
            self.items.insert(0, item);
            restored += 1;
        }
        restored
    }
    pub fn unread(&self, now_unix: i64) -> usize {
        self.items
            .iter()
            .filter(|n| !n.read && !n.is_snoozed(now_unix))
            .count()
    }
    pub fn snoozed_count(&self, now_unix: i64) -> usize {
        self.items.iter().filter(|n| n.is_snoozed(now_unix)).count()
    }
    pub fn critical_count(&self) -> usize {
        self.items
            .iter()
            .filter(|n| n.urgency == Urgency::Critical)
            .count()
    }

    pub fn permission(&self, app_id: &str) -> Option<&AppPermission> {
        self.permissions.iter().find(|p| p.app_id == app_id)
    }
    pub fn permission_mut(&mut self, app_id: &str, app_name: &str) -> &mut AppPermission {
        // Inputs are sanitized/capped here so no caller (agent
        // API included) can store control/bidi text or megabyte
        // ids in the permission table.
        let app_id = sanitize_text(app_id, 128, false);
        let app_name = sanitize_text(app_name, 60, false);
        if app_id.is_empty() {
            self.overflow_permission = AppPermission::new("", &app_name);
            return &mut self.overflow_permission;
        }
        if !self.permissions.iter().any(|p| p.app_id == app_id) {
            if self.permissions.len() >= MAX_PERMISSIONS {
                self.overflow_permission = AppPermission::new(&app_id, &app_name);
                return &mut self.overflow_permission;
            }
            self.permissions
                .push(AppPermission::new(&app_id, &app_name));
            self.permissions.sort_by(|a, b| a.app_name.cmp(&b.app_name));
        }
        // No expect: if the row somehow is not there, hand back
        // the overflow row instead of panicking.
        match self.permissions.iter_mut().position(|p| p.app_id == app_id) {
            Some(idx) => &mut self.permissions[idx],
            None => {
                self.overflow_permission = AppPermission::new(&app_id, &app_name);
                &mut self.overflow_permission
            }
        }
    }

    /// Set the local clock used for schedule/quiet-hours
    /// decisions from Unix seconds and the local UTC offset
    /// in minutes (e.g. -300 for EST). DST handling is the
    /// caller's: pass the offset in force at `now_unix`.
    pub fn set_clock_from_unix(&mut self, now_unix: i64, offset_min: i32) {
        let (weekday, minute) = weekday_minute_from_unix(now_unix, offset_min);
        self.weekday = weekday;
        self.minute_of_day = minute;
    }

    /// Set the local clock from a [`crate::tz::LocalClock`]:
    /// a real timezone (offset in force at `now_unix`, DST
    /// included) or the legacy fixed offset. This is what
    /// the GUI, D-Bus server and `--post` use so quiet hours
    /// stay correct across a DST transition without a
    /// restart.
    pub fn set_clock(&mut self, now_unix: i64, clock: &crate::tz::LocalClock) {
        let (weekday, minute) = clock.weekday_minute_at(now_unix);
        self.weekday = weekday;
        self.minute_of_day = minute;
    }

    /// Effective focus mode at a weekday/minute. Precedence:
    /// a manual mode (anything but Off) wins outright, as
    /// before; otherwise the strictest active schedule wins
    /// (Do Not Disturb over Focus); otherwise legacy quiet
    /// hours raise Off to Do Not Disturb.
    pub fn effective_focus_at(&self, weekday: u8, minute: u16) -> FocusMode {
        if self.focus != FocusMode::Off {
            return self.focus;
        }
        if let Some(mode) = self.schedules.active_mode(weekday, minute) {
            return mode;
        }
        if self.quiet_hours.is_active(minute) {
            FocusMode::DoNotDisturb
        } else {
            FocusMode::Off
        }
    }

    /// Effective focus mode at the center's current clock.
    pub fn effective_focus(&self) -> FocusMode {
        self.effective_focus_at(self.weekday, self.minute_of_day)
    }

    /// Minutes until the effective focus mode next changes on
    /// its own (schedule/quiet-hours boundary), and the mode
    /// it changes to. `None` when a manual mode is pinned on
    /// (it changes only when the user changes it) or when no
    /// enabled window ever changes the mode within a week.
    /// Lets the shell label "Focus until 17:00" and schedule
    /// a wake-up instead of polling.
    pub fn next_focus_transition(&self) -> Option<(u32, FocusMode)> {
        if self.focus != FocusMode::Off {
            return None;
        }
        let current = self.effective_focus();
        let start = u32::from(self.weekday % 7) * 1440 + u32::from(self.minute_of_day % 1440);
        for delta in 1..=7 * 1440u32 {
            let t = start + delta;
            let mode = self.effective_focus_at(((t / 1440) % 7) as u8, (t % 1440) as u16);
            if mode != current {
                return Some((delta, mode));
            }
        }
        None
    }

    fn decide(&self, perm: &AppPermission, urgency: Urgency) -> Delivery {
        if !perm.allowed {
            return Delivery::Suppressed(format!("{} is blocked in Apps", perm.app_name));
        }
        if !perm.banners {
            return Delivery::Silent(format!("banners off for {}", perm.app_name));
        }
        match self.effective_focus() {
            FocusMode::Off => Delivery::Banner,
            FocusMode::DoNotDisturb => {
                if urgency == Urgency::Critical {
                    Delivery::Banner
                } else {
                    Delivery::Silent("do not disturb is on".into())
                }
            }
            FocusMode::Focus => {
                if urgency == Urgency::Critical || perm.allow_in_focus {
                    Delivery::Banner
                } else {
                    Delivery::Silent("focus mode is on".into())
                }
            }
        }
    }

    /// Sound decision for one post, from the delivery the
    /// banner rules already chose. Only a banner may make
    /// sound: anything focus/quiet/banners-off silenced is
    /// silent too (a digest summary is the one later chance
    /// to be noticed, and it posts as its own app with its
    /// own sound setting). Critical urgency banners through
    /// focus but never overrides the user's per-app sound
    /// off or the sender's `suppress-sound`.
    fn decide_sound(
        &self,
        perm: &AppPermission,
        delivery: &Delivery,
        suppress_sound: bool,
        sound_name: &Option<String>,
    ) -> SoundDecision {
        match delivery {
            Delivery::Suppressed(_) => {
                SoundDecision::Silent(format!("{} is blocked in Apps", perm.app_name))
            }
            Delivery::Silent(why) => SoundDecision::Silent(why.clone()),
            Delivery::Banner => {
                if !perm.sound {
                    SoundDecision::Silent(format!("sound off for {}", perm.app_name))
                } else if suppress_sound {
                    SoundDecision::Silent("sender asked for no sound".into())
                } else {
                    SoundDecision::Play(sound_name.clone())
                }
            }
        }
    }

    /// Post a notification. Returns an error only for invalid
    /// input (empty title/app); permission and focus outcomes
    /// are reported in [`PostOutcome::delivery`], never errors.
    pub fn post(&mut self, new: NewNotification, now_unix: i64) -> Result<PostOutcome, String> {
        let now_unix = clamp_timestamp(now_unix);
        let app_id = sanitize_text(&new.app_id, 128, false);
        let app_name = sanitize_text(&new.app_name, 60, false);
        let title = sanitize_text(&new.title, MAX_TITLE_CHARS, false);
        if app_id.is_empty() || app_name.is_empty() {
            return Err("notification needs an app id and name".into());
        }
        if title.is_empty() {
            return Err("notification title is empty".into());
        }
        // Bound stored per-app prefs: a poster minting endless
        // app ids must not grow the store without limit.
        let perm = if self.permission(&app_id).is_some() || self.permissions.len() < MAX_PERMISSIONS
        {
            self.permission_mut(&app_id, &app_name).clone()
        } else {
            AppPermission::new(&app_id, &app_name)
        };
        let delivery = self.decide(&perm, new.urgency);
        let sound_name = new
            .sound_name
            .as_deref()
            .map(|n| sanitize_text(n, 128, false))
            .filter(|n| !n.is_empty());
        let sound = self.decide_sound(&perm, &delivery, new.suppress_sound, &sound_name);
        let expires_unix = match new.expires_in_secs {
            None => Some(clamp_timestamp(now_unix.saturating_add(DEFAULT_TTL_SECS))),
            // Cap at a year and at the sane timestamp ceiling.
            Some(secs) if secs > 0 => Some(clamp_timestamp(
                now_unix.saturating_add(secs.min(365 * 24 * 3600)),
            )),
            Some(_) => None, // 0 / negative = never expires
        };
        let body = sanitize_text(&new.body, MAX_BODY_CHARS, true);
        let category = new
            .category
            .as_deref()
            .map(|c| sanitize_text(c, 128, false))
            .filter(|c| !c.is_empty());
        let group_key = new
            .group_key
            .as_deref()
            .map(|g| sanitize_text(g, 128, false))
            .filter(|g| !g.is_empty());
        let actions = sanitize_actions(new.actions);

        if let Delivery::Suppressed(why) = &delivery {
            // keep_history=false means closed is gone, including
            // suppressed: a blocked app must not retain bodies
            // in (or flood/evict) history it opted out of.
            // Transient likewise never enters history.
            if !perm.keep_history || new.transient {
                return Ok(PostOutcome {
                    id: None,
                    delivery,
                    replaced: false,
                    sound,
                });
            }
            let id = self.alloc_id();
            self.push_history(HistoryEntry {
                id,
                app_id,
                app_name,
                title,
                body,
                urgency: new.urgency,
                created_unix: now_unix,
                closed_unix: now_unix,
                reason: CloseReason::Suppressed(why.clone()),
                source: new.source,
            });
            return Ok(PostOutcome {
                id: None,
                delivery,
                replaced: false,
                sound,
            });
        }

        // Replacement updates the live item in place (same id,
        // fresh content, unread again) per freedesktop rules.
        if let Some(rid) = new.replaces_id {
            // Only the owning app may replace its live item;
            // another poster naming the id gets a fresh item.
            if let Some(existing) = self
                .items
                .iter_mut()
                .find(|n| n.id == rid && n.app_id == app_id)
            {
                existing.app_id = app_id;
                existing.app_name = app_name;
                existing.title = title;
                existing.body = body;
                existing.urgency = new.urgency;
                existing.category = category.clone();
                existing.group_key = group_key.clone();
                existing.actions = actions;
                existing.created_unix = now_unix;
                existing.expires_unix = expires_unix;
                existing.read = false;
                existing.snoozed_until_unix = None;
                existing.source = new.source;
                existing.transient = new.transient;
                existing.sound_name = sound_name;
                existing.sound = sound.clone();
                self.sync_digest(rid, &delivery, new.transient, now_unix);
                return Ok(PostOutcome {
                    id: Some(rid),
                    delivery,
                    replaced: true,
                    sound,
                });
            }
        }

        // Make room BEFORE inserting, from existing items only.
        // Insert-then-enforce could evict the just-posted item
        // itself (the only non-critical in a critical-full
        // inbox) while still reporting Banner + a live id.
        while self.items.len() >= self.item_cap() {
            let idx = self
                .items
                .iter()
                .rposition(|n| n.read && n.urgency != Urgency::Critical)
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.urgency != Urgency::Critical)
                })
                .or_else(|| {
                    // All-critical inbox: only a new critical may
                    // displace the oldest critical.
                    (new.urgency == Urgency::Critical).then(|| self.items.len().saturating_sub(1))
                });
            match idx {
                Some(idx) => {
                    let dropped = self.items.remove(idx);
                    self.digest.remove(dropped.id);
                    self.record_closed(dropped, now_unix, CloseReason::Expired);
                }
                None => {
                    let why = "inbox is full of critical notifications".to_string();
                    if perm.keep_history && !new.transient {
                        let id = self.alloc_id();
                        self.push_history(HistoryEntry {
                            id,
                            app_id,
                            app_name,
                            title,
                            body,
                            urgency: new.urgency,
                            created_unix: now_unix,
                            closed_unix: now_unix,
                            reason: CloseReason::Suppressed(why.clone()),
                            source: new.source,
                        });
                    }
                    return Ok(PostOutcome {
                        id: None,
                        delivery: Delivery::Suppressed(why),
                        replaced: false,
                        sound: SoundDecision::Silent(
                            "inbox is full of critical notifications".into(),
                        ),
                    });
                }
            }
        }
        let id = self.alloc_id();
        self.items.insert(
            0,
            Notification {
                id,
                app_id,
                app_name,
                title,
                body,
                urgency: new.urgency,
                category,
                group_key,
                actions,
                created_unix: now_unix,
                expires_unix,
                read: false,
                snoozed_until_unix: None,
                source: new.source,
                transient: new.transient,
                sound_name,
                sound: sound.clone(),
            },
        );
        self.enforce_cap(now_unix);
        self.sync_digest(id, &delivery, new.transient, now_unix);
        Ok(PostOutcome {
            id: Some(id),
            delivery,
            replaced: false,
            sound,
        })
    }

    /// Keep the digest in step with a live item's delivery:
    /// silenced items queue for the summary, bannered items
    /// (including a replacement that escalates out of silence)
    /// leave it. Transient items never queue: their content
    /// must not linger anywhere, digest included.
    fn sync_digest(&mut self, id: u64, delivery: &Delivery, transient: bool, now_unix: i64) {
        if transient || delivery.is_banner() {
            self.digest.remove(id);
            return;
        }
        // Per-app opt-out (and the digest summary itself):
        // never queue, and drop any entry queued before the
        // opt-out was set.
        let opted_out = self.items.iter().find(|n| n.id == id).is_some_and(|n| {
            n.app_id == DIGEST_APP_ID || self.permission(&n.app_id).is_some_and(|p| !p.digest)
        });
        if opted_out {
            self.digest.remove(id);
            return;
        }
        if let Some(n) = self.items.iter().find(|n| n.id == id) {
            let entry = DigestEntry {
                notification_id: id,
                app_id: n.app_id.clone(),
                app_name: n.app_name.clone(),
                title: n.title.clone(),
                urgency: n.urgency,
                queued_unix: now_unix,
            };
            self.digest.enqueue(entry, now_unix);
        }
    }

    /// Drain the digest into a grouped summary when due (or
    /// immediately with `force`) without delivering it.
    /// [`Center::deliver_due_digest`] is the wired path the
    /// GUI timer, CLI and agent use; this stays for callers
    /// that render the summary themselves.
    pub fn take_due_digest(&mut self, now_unix: i64, force: bool) -> Option<DigestSummary> {
        self.digest.take_due(now_unix, force)
    }

    /// Counts-only digest state (no titles): queued/critical/
    /// apps, policy, next automatic due time, and whether an
    /// automatic flush would currently defer to focus mode.
    /// Stale entries past the policy max age are excluded
    /// from the counts without mutating the queue.
    pub fn digest_status(&self, now_unix: i64) -> DigestStatus {
        self.digest
            .status(now_unix, self.effective_focus() != FocusMode::Off)
    }

    /// Replace the digest policy, storing the clamped
    /// effective values so what persists is what runs.
    /// Disabling stops collecting and automatic flushing; a
    /// queued digest is kept for a manual flush, not dropped.
    pub fn set_digest_policy(&mut self, policy: DigestPolicy) -> DigestPolicy {
        self.digest.policy = DigestPolicy {
            enabled: policy.enabled,
            interval_secs: policy.effective_interval_secs(),
            flush_threshold: policy.effective_threshold(),
            max_age_secs: policy.effective_max_age_secs(),
        };
        self.digest.policy
    }

    /// Set one app's digest opt-in/opt-out. Turning it off
    /// drops that app's already-queued entries (returns how
    /// many); turning it on does not retro-queue items that
    /// were silenced while opted out. Errors, changing
    /// nothing, on an empty id or a full permission table.
    pub fn set_app_digest(
        &mut self,
        app_id: &str,
        app_name: &str,
        enabled: bool,
    ) -> Result<usize, String> {
        let app_id = sanitize_text(app_id, 128, false);
        if app_id.is_empty() {
            return Err("app id is empty".into());
        }
        if self.permission(&app_id).is_none() && self.permissions.len() >= MAX_PERMISSIONS {
            return Err("permission table is full".into());
        }
        self.permission_mut(&app_id, app_name).digest = enabled;
        Ok(if enabled {
            0
        } else {
            self.digest.remove_app(&app_id)
        })
    }

    /// Set one app's sound on/off. Applies to future posts
    /// only: live items keep the decision recorded when they
    /// posted (rewriting it would falsify what the user was
    /// or was not alerted with). Errors, changing nothing,
    /// on an empty id or a full permission table.
    pub fn set_app_sound(
        &mut self,
        app_id: &str,
        app_name: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let app_id = sanitize_text(app_id, 128, false);
        if app_id.is_empty() {
            return Err("app id is empty".into());
        }
        if self.permission(&app_id).is_none() && self.permissions.len() >= MAX_PERMISSIONS {
            return Err("permission table is full".into());
        }
        self.permission_mut(&app_id, app_name).sound = enabled;
        Ok(())
    }

    /// Deliver a due digest as one summary notification
    /// under [`DIGEST_APP_ID`]. Automatic delivery (`force`
    /// false) waits until the policy says due *and* no focus
    /// mode is in effect: banner-ing a "what you missed"
    /// summary into the do-not-disturb that silenced the
    /// originals would defeat it, so the queue holds (still
    /// ageing out) until focus ends. A manual flush drains
    /// immediately even under focus/disabled policy; the
    /// summary then obeys the digest app's own permission
    /// row and focus mode like any post (silent inbox under
    /// DND, banner when allowed), and never re-queues
    /// itself. If the user blocked the digest app outright,
    /// nothing drains: the entries stay queued (and age
    /// out) rather than being summarized into a suppression.
    pub fn deliver_due_digest(&mut self, now_unix: i64, force: bool) -> DigestOutcome {
        let now_unix = clamp_timestamp(now_unix);
        self.digest.prune(now_unix);
        if self.digest.is_empty() {
            return DigestOutcome::Empty;
        }
        if !force {
            if !self.digest.is_due(now_unix) {
                return DigestOutcome::NotDue {
                    queued: self.digest.len(),
                    next_due_unix: self.digest.next_due_unix(),
                };
            }
            if self.effective_focus() != FocusMode::Off {
                return DigestOutcome::DeferredFocus {
                    queued: self.digest.len(),
                    next_due_unix: self.digest.next_due_unix(),
                };
            }
        }
        if self.permission(DIGEST_APP_ID).is_some_and(|p| !p.allowed) {
            return DigestOutcome::Blocked {
                queued: self.digest.len(),
            };
        }
        let Some(summary) = self.digest.take_due(now_unix, true) else {
            return DigestOutcome::Empty;
        };
        let urgency = if summary.critical > 0 {
            Urgency::Critical
        } else {
            Urgency::Normal
        };
        let new = NewNotification::new(
            DIGEST_APP_ID,
            DIGEST_APP_NAME,
            summary.title(),
            summary.body(),
        )
        .urgency(urgency)
        .category("digest");
        match self.post(new, now_unix) {
            Ok(outcome) => DigestOutcome::Delivered { summary, outcome },
            // Title/app are constants and the body is bounded,
            // so post cannot refuse; keep the summary visible
            // to the caller rather than dropping it silently.
            Err(why) => DigestOutcome::Suppressed { summary, why },
        }
    }

    /// Drop digest entries whose live item is gone (restore /
    /// merge): summarizing a notification the inbox no longer
    /// holds would send the user looking for nothing.
    pub(crate) fn prune_digest_to_live(&mut self) {
        let live: std::collections::HashSet<u64> = self.items.iter().map(|n| n.id).collect();
        let kept: Vec<DigestEntry> = self
            .digest
            .entries()
            .iter()
            .filter(|e| {
                live.contains(&e.notification_id)
                    && e.app_id != DIGEST_APP_ID
                    && !self.permission(&e.app_id).is_some_and(|p| !p.digest)
            })
            .cloned()
            .collect();
        if kept.len() != self.digest.len() {
            let policy = self.digest.policy;
            self.digest = DigestQueue::new(policy);
            // Entries were already sanitized when queued;
            // restore with their own queued time as "now" so
            // the future-pin does not move them.
            let now = kept.iter().map(|e| e.queued_unix).max().unwrap_or(0);
            self.digest.restore(kept, now);
        }
    }

    fn alloc_id(&mut self) -> u64 {
        // Stay in uint32 space and never hand out a live/history
        // id twice, even after restoring a store whose ids sit
        // at the ceiling: fall back to the smallest free id
        // (inbox+history are capped, so one always exists).
        if self.next_id >= 1
            && self.next_id <= MAX_NOTIFICATION_ID
            && !self.items.iter().any(|n| n.id == self.next_id)
            && !self.history.iter().any(|h| h.id == self.next_id)
        {
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            return id;
        }
        let mut candidate = 1u64;
        while self.items.iter().any(|n| n.id == candidate)
            || self.history.iter().any(|h| h.id == candidate)
        {
            candidate += 1;
        }
        self.next_id = candidate.saturating_add(1);
        candidate
    }

    fn enforce_cap(&mut self, now_unix: i64) {
        while self.items.len() > self.item_cap() {
            // Drop oldest read non-critical first, then oldest
            // non-critical, then oldest overall (never the newest).
            let idx = self
                .items
                .iter()
                .rposition(|n| n.read && n.urgency != Urgency::Critical)
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.urgency != Urgency::Critical)
                })
                .unwrap_or_else(|| self.items.len().saturating_sub(1));
            let dropped = self.items.remove(idx);
            self.digest.remove(dropped.id);
            self.record_closed(dropped, now_unix, CloseReason::Expired);
        }
    }

    fn record_closed(&mut self, n: Notification, now_unix: i64, reason: CloseReason) {
        if n.transient {
            return;
        }
        let keep = self
            .permission(&n.app_id)
            .map(|p| p.keep_history)
            .unwrap_or(true);
        if !keep {
            return;
        }
        self.push_history(HistoryEntry {
            id: n.id,
            app_id: n.app_id,
            app_name: n.app_name,
            title: n.title,
            body: n.body,
            urgency: n.urgency,
            created_unix: n.created_unix,
            closed_unix: now_unix,
            reason,
            source: n.source,
        });
    }

    fn push_history(&mut self, mut entry: HistoryEntry) {
        entry.created_unix = clamp_timestamp(entry.created_unix);
        entry.closed_unix = clamp_timestamp(entry.closed_unix);
        self.history.insert(0, entry);
        self.history.truncate(self.history_cap());
    }

    fn close(&mut self, id: u64, now_unix: i64, reason: CloseReason) -> bool {
        if let Some(idx) = self.items.iter().position(|n| n.id == id) {
            let n = self.items.remove(idx);
            self.digest.remove(id);
            self.record_closed(n, now_unix, reason);
            true
        } else {
            false
        }
    }

    pub fn dismiss(&mut self, id: u64, now_unix: i64) -> bool {
        self.close(id, now_unix, CloseReason::Dismissed)
    }

    /// Close via the freedesktop `CloseNotification` call
    /// (reason code 3, distinct from user dismissal).
    pub fn close_by_call(&mut self, id: u64, now_unix: i64) -> bool {
        self.close(id, now_unix, CloseReason::ClosedByCall)
    }

    /// Invoke one of a notification's actions; closes the item
    /// into history. Errors if the id or action does not exist.
    pub fn invoke_action(
        &mut self,
        id: u64,
        action_id: &str,
        now_unix: i64,
    ) -> Result<NotificationAction, String> {
        let action = self
            .get(id)
            .ok_or_else(|| format!("no live notification with id {id}"))?
            .actions
            .iter()
            .find(|a| a.id == action_id)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "notification {id} has no action {:?}",
                    sanitize_text(action_id, 64, false)
                )
            })?;
        self.close(id, now_unix, CloseReason::ActionInvoked(action.id.clone()));
        Ok(action)
    }

    /// Clear every live item. Critical items survive unless
    /// `include_critical` is set (the GUI asks first).
    pub fn clear_all(&mut self, now_unix: i64, include_critical: bool) -> usize {
        let mut cleared = 0;
        let mut i = 0;
        while i < self.items.len() {
            if include_critical || self.items[i].urgency != Urgency::Critical {
                let n = self.items.remove(i);
                self.digest.remove(n.id);
                self.record_closed(n, now_unix, CloseReason::Cleared);
                cleared += 1;
            } else {
                i += 1;
            }
        }
        cleared
    }

    pub fn clear_group(&mut self, app_id: &str, now_unix: i64) -> usize {
        let ids: Vec<u64> = self
            .items
            .iter()
            .filter(|n| n.app_id == app_id)
            .map(|n| n.id)
            .collect();
        let n = ids.len();
        for id in ids {
            self.close(id, now_unix, CloseReason::Cleared);
        }
        n
    }

    pub fn clear_history(&mut self) -> usize {
        let n = self.history.len();
        self.history.clear();
        n
    }

    /// Snooze for `minutes` (clamped 1..=10080). Snoozed items
    /// stay live but leave the unread count until they wake.
    pub fn snooze(&mut self, id: u64, minutes: i64, now_unix: i64) -> Result<i64, String> {
        let until = clamp_timestamp(
            clamp_timestamp(now_unix).saturating_add(minutes.clamp(1, 10_080) * 60),
        );
        let n = self
            .items
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or_else(|| format!("no live notification with id {id}"))?;
        n.snoozed_until_unix = Some(until);
        n.read = true;
        Ok(until)
    }

    /// Wake snoozed items whose time has come; returns their ids.
    pub fn wake_due(&mut self, now_unix: i64) -> Vec<u64> {
        let mut woken = Vec::new();
        for n in &mut self.items {
            if let Some(until) = n.snoozed_until_unix {
                if until <= now_unix {
                    n.snoozed_until_unix = None;
                    n.read = false;
                    woken.push(n.id);
                }
            }
        }
        woken
    }

    /// Move expired items to history; returns how many.
    pub fn expire_due(&mut self, now_unix: i64) -> usize {
        self.expire_due_ids(now_unix).len()
    }

    /// Like [`Center::expire_due`] but returns the expired ids,
    /// so the D-Bus server can emit `NotificationClosed` per id.
    pub fn expire_due_ids(&mut self, now_unix: i64) -> Vec<u64> {
        let ids: Vec<u64> = self
            .items
            .iter()
            .filter(|n| n.is_expired(now_unix))
            .map(|n| n.id)
            .collect();
        for id in &ids {
            self.close(*id, now_unix, CloseReason::Expired);
        }
        ids
    }

    pub fn mark_read(&mut self, id: u64) -> bool {
        if let Some(n) = self.items.iter_mut().find(|n| n.id == id) {
            n.read = true;
            self.digest.remove(id);
            true
        } else {
            false
        }
    }

    pub fn mark_all_read(&mut self) -> usize {
        let mut n = 0;
        for item in &mut self.items {
            if !item.read {
                item.read = true;
                n += 1;
            }
        }
        // Everything was just seen in the inbox; nothing is
        // still "missed" for the digest to summarize.
        self.digest.clear();
        n
    }

    /// Inbox grouped by app, most recent group first; ids inside
    /// a group stay newest-first.
    pub fn groups(&self) -> Vec<Group> {
        let mut groups: Vec<Group> = Vec::new();
        for n in &self.items {
            if let Some(g) = groups.iter_mut().find(|g| g.app_id == n.app_id) {
                g.notification_ids.push(n.id);
                if !n.read {
                    g.unread += 1;
                }
                if n.urgency == Urgency::Critical {
                    g.critical += 1;
                }
                g.latest_unix = g.latest_unix.max(n.created_unix);
            } else {
                groups.push(Group {
                    app_id: n.app_id.clone(),
                    app_name: n.app_name.clone(),
                    notification_ids: vec![n.id],
                    unread: usize::from(!n.read),
                    critical: usize::from(n.urgency == Urgency::Critical),
                    latest_unix: n.created_unix,
                });
            }
        }
        groups.sort_by(|a, b| b.latest_unix.cmp(&a.latest_unix));
        groups
    }

    /// Case-insensitive substring search over app, title, body.
    /// Query and field scans are bounded: a hostile query or a
    /// hand-built oversized item cannot force unbounded
    /// lowercasing work per call.
    pub fn search<'a>(&'a self, query: &str) -> Vec<&'a Notification> {
        let q: String = query
            .trim()
            .chars()
            .take(256)
            .collect::<String>()
            .to_ascii_lowercase();
        if q.is_empty() {
            return self.items.iter().collect();
        }
        fn bounded_contains(field: &str, q: &str, max_chars: usize) -> bool {
            field
                .chars()
                .take(max_chars)
                .collect::<String>()
                .to_ascii_lowercase()
                .contains(q)
        }
        self.items
            .iter()
            .filter(|n| {
                bounded_contains(&n.app_name, &q, 128)
                    || bounded_contains(&n.title, &q, MAX_TITLE_CHARS + 64)
                    || bounded_contains(&n.body, &q, MAX_BODY_CHARS + 64)
            })
            .collect()
    }

    // -- persistence support (see persist.rs) --
    pub fn restore(
        &mut self,
        items: Vec<Notification>,
        history: Vec<HistoryEntry>,
        permissions: Vec<AppPermission>,
        focus: FocusMode,
        quiet_hours: QuietHours,
    ) {
        // Restore is a trust boundary (persist hands us parsed
        // file content): cap counts, drop invalid/duplicate
        // live ids and duplicate permission rows, re-sanitize
        // text, clamp timestamps. Persist already does most of
        // this; doing it here too keeps direct callers honest.
        let mut seen_ids = std::collections::HashSet::new();
        let mut items: Vec<Notification> = items
            .into_iter()
            .take(self.item_cap())
            .filter(|n| n.id >= 1 && n.id <= MAX_NOTIFICATION_ID && seen_ids.insert(n.id))
            .collect();
        for n in &mut items {
            n.app_id = sanitize_text(&n.app_id, 128, false);
            n.app_name = sanitize_text(&n.app_name, 60, false);
            n.title = sanitize_text(&n.title, MAX_TITLE_CHARS, false);
            n.body = sanitize_text(&n.body, MAX_BODY_CHARS, true);
            n.actions = sanitize_actions(std::mem::take(&mut n.actions));
            n.category = n
                .category
                .as_deref()
                .map(|c| sanitize_text(c, 128, false))
                .filter(|c| !c.is_empty());
            n.group_key = n
                .group_key
                .as_deref()
                .map(|g| sanitize_text(g, 128, false))
                .filter(|g| !g.is_empty());
            n.created_unix = clamp_timestamp(n.created_unix);
            n.expires_unix = n.expires_unix.map(clamp_timestamp);
            n.snoozed_until_unix = n.snoozed_until_unix.map(clamp_timestamp);
        }
        items.retain(|n| {
            !n.app_id.is_empty()
                && !n.app_name.is_empty()
                && !n.title.is_empty()
                && n.expires_unix.is_none_or(|exp| exp >= n.created_unix)
        });
        let mut seen_hist = std::collections::HashSet::new();
        let mut history: Vec<HistoryEntry> = history
            .into_iter()
            .take(self.history_cap())
            .filter(|h| h.id >= 1 && h.id <= MAX_NOTIFICATION_ID && seen_hist.insert(h.id))
            .collect();
        for h in &mut history {
            h.app_id = sanitize_text(&h.app_id, 128, false);
            h.app_name = sanitize_text(&h.app_name, 60, false);
            h.title = sanitize_text(&h.title, MAX_TITLE_CHARS, false);
            h.body = sanitize_text(&h.body, MAX_BODY_CHARS, true);
            h.created_unix = clamp_timestamp(h.created_unix);
            h.closed_unix = clamp_timestamp(h.closed_unix);
            h.reason = match std::mem::replace(&mut h.reason, CloseReason::Dismissed) {
                CloseReason::ActionInvoked(id) => {
                    CloseReason::ActionInvoked(sanitize_text(&id, 64, false))
                }
                CloseReason::Suppressed(why) => {
                    CloseReason::Suppressed(sanitize_text(&why, 128, false))
                }
                other => other,
            };
        }
        // One shared id space: a history row reusing a live
        // item's id would duplicate when that item closes and
        // shadow it in id lookups. Live wins; drop the copy.
        let live_ids: std::collections::HashSet<u64> = items.iter().map(|n| n.id).collect();
        history.retain(|h| {
            !h.app_id.is_empty()
                && !h.app_name.is_empty()
                && !h.title.is_empty()
                && h.closed_unix >= h.created_unix
                && match &h.reason {
                    CloseReason::ActionInvoked(id) => !id.is_empty(),
                    CloseReason::Suppressed(why) => !why.is_empty(),
                    _ => true,
                }
                && !live_ids.contains(&h.id)
        });
        let mut seen_apps = std::collections::HashSet::new();
        let mut deduped: Vec<AppPermission> = Vec::new();
        for mut p in permissions.into_iter().take(MAX_PERMISSIONS) {
            p.app_id = sanitize_text(&p.app_id, 128, false);
            p.app_name = sanitize_text(&p.app_name, 60, false);
            if !p.app_id.is_empty() && !p.app_name.is_empty() && seen_apps.insert(p.app_id.clone())
            {
                deduped.push(p);
            }
        }
        self.next_id = items
            .iter()
            .map(|n| n.id)
            .chain(history.iter().map(|h| h.id))
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        self.items = items;
        self.prune_digest_to_live();
        self.history = history;
        self.permissions = deduped;
        self.focus = focus;
        self.quiet_hours = if quiet_hours.start_min >= 1440
            || quiet_hours.end_min >= 1440
            || quiet_hours.start_min == quiet_hours.end_min
        {
            QuietHours::default()
        } else {
            quiet_hours
        };
    }
}

/// "just now", "5m ago", "2h ago", "3d ago", else a day count.
pub fn relative_label(now_unix: i64, then_unix: i64) -> String {
    let d = now_unix.saturating_sub(then_unix);
    if d < -45 {
        // A future timestamp (clock skew, restored store) is
        // not "just now"; label it as future, symmetric with
        // future_label.
        return future_label(now_unix, then_unix);
    }
    if d < 45 {
        "just now".into()
    } else if d < 3600 {
        format!("{}m ago", (d / 60).max(1))
    } else if d < 86_400 {
        format!("{}h ago", d / 3600)
    } else if d < 7 * 86_400 {
        format!("{}d ago", d / 86_400)
    } else {
        format!("{}w ago", d / (7 * 86_400))
    }
}

/// "in 15m", "in 2h", for snooze/expiry hints.
pub fn future_label(now_unix: i64, then_unix: i64) -> String {
    let d = then_unix.saturating_sub(now_unix);
    if d <= 0 {
        "now".into()
    } else if d < 3600 {
        format!("in {}m", (d / 60).max(1))
    } else if d < 86_400 {
        format!("in {}h", d / 3600)
    } else {
        format!("in {}d", d / 86_400)
    }
}

/// Deterministic demo seed shared by the GUI `--demo` mode and
/// tests. Clearly labelled demo data; never mixed with a real
/// store.
pub fn seed_demo(center: &mut Center, now_unix: i64) {
    let post = |c: &mut Center, new: NewNotification, ago: i64| {
        let _ = c.post(new, now_unix.saturating_sub(ago));
    };
    let mut mail = NewNotification::new(
        "crabby-mail",
        "Crabby Mail",
        "3 unread messages",
        "Latest from the release list: v0.1.4 checklist and the signed-build thread.",
    )
    .group("inbox")
    .action("open", "Open inbox")
    .action("mark-read", "Mark read");
    mail.source = Source::Demo;

    let mut mail2 = NewNotification::new(
        "crabby-mail",
        "Crabby Mail",
        "Build report ready",
        "Nightly matrix finished: Linux, Windows and macOS jobs all green.",
    )
    .group("inbox")
    .action("open", "Open");
    mail2.source = Source::Demo;

    let mut backup = NewNotification::new(
        "crabby-backup",
        "Crabby Backup",
        "Backup completed",
        "Home folder snapshot finished in 4m 12s. 1,284 files, 212 MB changed.",
    )
    .urgency(Urgency::Low)
    .action("details", "Details");
    backup.source = Source::Demo;

    let mut security = NewNotification::new(
        "crabby-security",
        "Crabby Security",
        "New sign-in needs review",
        "A new device signed in to your account. Review it before the session is trusted.",
    )
    .urgency(Urgency::Critical)
    .category("security")
    .action("review", "Review sign-in")
    .action("dismiss-device", "Not me");
    security.source = Source::Demo;

    let mut calendar = NewNotification::new(
        "crabby-calendar",
        "Crabby Calendar",
        "Design review in 30 minutes",
        "Weekly suite review with the shell team. Agenda is attached to the event.",
    )
    .action("join", "Join")
    .action("snooze-event", "Snooze");
    calendar.source = Source::Demo;

    let mut store = NewNotification::new(
        "crabby-store",
        "Crabby Store",
        "2 updates available",
        "Crabby Clock and Crabby Notes have updates ready to install.",
    )
    .urgency(Urgency::Low)
    .action("update", "Update all");
    store.source = Source::Demo;

    let mut files = NewNotification::new(
        "crabbyfiles",
        "CrabbyFiles",
        "Large copy finished",
        "Copied 5,000 files to Archive in 1.58s.",
    )
    .urgency(Urgency::Low);
    files.source = Source::Demo;

    // Post oldest-first so the inbox order is chronological.
    post(center, store, 7200);
    post(center, backup, 5400);
    post(center, mail2, 3600);
    post(center, security, 900);
    post(center, mail, 240);
    post(center, files, 180);
    post(center, calendar, 120);

    // Closed items so History shows varied reasons,
    // inserted oldest-first.
    let mut promo = NewNotification::new(
        "crabby-store",
        "Crabby Store",
        "Weekend sale ends soon",
        "Discounts on suite add-ons end Sunday.",
    )
    .urgency(Urgency::Low);
    promo.source = Source::Demo;
    promo.expires_in_secs = Some(60);
    let _ = center.post(promo, now_unix.saturating_sub(86_400));
    center.expire_due(now_unix.saturating_sub(86_300));
    if let Ok(out) = center.post(
        {
            let mut n = NewNotification::new(
                "crabby-clock",
                "Crabby Clock",
                "Timer finished",
                "Tea timer reached zero.",
            );
            n.source = Source::Demo;
            n
        },
        now_unix.saturating_sub(10_800),
    ) {
        if let Some(id) = out.id {
            center.dismiss(id, now_unix.saturating_sub(10_700));
        }
    }
    if let Ok(out) = center.post(
        {
            let mut n = NewNotification::new(
                "crabby-backup",
                "Crabby Backup",
                "Backup finished",
                "Weekly snapshot completed without errors.",
            )
            .action("details", "Details");
            n.source = Source::Demo;
            n
        },
        now_unix.saturating_sub(7_200),
    ) {
        if let Some(id) = out.id {
            let _ = center.invoke_action(id, "details", now_unix.saturating_sub(7_100));
        }
    }
    // Focus allow-list example: Calendar may banner in Focus.
    center
        .permission_mut("crabby-calendar", "Crabby Calendar")
        .allow_in_focus = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn note(app: &str, title: &str) -> NewNotification {
        NewNotification::new(app, app, title, "body")
    }

    #[test]
    fn post_banner_and_unread() {
        let mut c = Center::default();
        let out = c.post(note("mail", "Hi"), NOW).unwrap();
        assert_eq!(out.delivery, Delivery::Banner);
        assert_eq!(c.unread(NOW), 1);
        assert!(c.mark_read(out.id.unwrap()));
        assert_eq!(c.unread(NOW), 0);
    }

    #[test]
    fn sound_decision_matrix() {
        let mut c = Center::default();
        // Default: banner + sound allowed, name recorded.
        let out = c
            .post(note("mail", "Hi").sound_name("message-new-instant"), NOW)
            .unwrap();
        assert_eq!(
            out.sound,
            SoundDecision::Play(Some("message-new-instant".into()))
        );
        assert_eq!(c.get(out.id.unwrap()).unwrap().sound, out.sound);
        assert!(out.sound.label().contains("nothing played"));
        // Sender suppress-sound silences even a critical.
        let out = c
            .post(
                note("sec", "Alert")
                    .urgency(Urgency::Critical)
                    .suppress_sound(true),
                NOW,
            )
            .unwrap();
        assert_eq!(out.delivery, Delivery::Banner);
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        // Per-app sound off beats critical urgency, applies
        // to future posts only.
        c.set_app_sound("sec", "Sec", false).unwrap();
        let out = c
            .post(note("sec", "Alert 2").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert_eq!(out.delivery, Delivery::Banner);
        assert_eq!(out.sound, SoundDecision::Silent("sound off for sec".into()));
        assert!(c.set_app_sound("  ", "X", true).is_err());
        // Focus silencing is silent; critical through DND
        // may sound when the app allows it.
        c.focus = FocusMode::DoNotDisturb;
        let out = c.post(note("mail", "Quiet"), NOW).unwrap();
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        let out = c
            .post(note("mail", "Loud").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert!(out.sound.should_play());
        // Banners off and blocked are silent.
        c.focus = FocusMode::Off;
        c.permission_mut("chat", "Chat").banners = false;
        let out = c.post(note("chat", "Hi"), NOW).unwrap();
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        c.permission_mut("spam", "Spam").allowed = false;
        let out = c.post(note("spam", "Hi"), NOW).unwrap();
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        assert!(out.id.is_none());
        // Hostile sound name is bounded/sanitised, empty drops.
        let out = c
            .post(note("mail", "Named").sound_name("  \u{202e}bell\n"), NOW)
            .unwrap();
        assert_eq!(out.sound, SoundDecision::Play(Some("bell".into())));
    }

    #[test]
    fn empty_title_rejected() {
        let mut c = Center::default();
        assert!(c.post(note("mail", "  "), NOW).is_err());
        assert!(c.items().is_empty());
    }

    #[test]
    fn dnd_silences_normal_but_not_critical() {
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        let n = c.post(note("mail", "Hi"), NOW).unwrap();
        assert!(matches!(n.delivery, Delivery::Silent(_)));
        let crit = c
            .post(note("sec", "Alert").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert_eq!(crit.delivery, Delivery::Banner);
        // Silenced items are still in the inbox.
        assert_eq!(c.items().len(), 2);
    }

    #[test]
    fn focus_allows_allowlisted_app() {
        let mut c = Center::default();
        c.focus = FocusMode::Focus;
        c.permission_mut("cal", "Cal").allow_in_focus = true;
        assert_eq!(
            c.post(note("cal", "Soon"), NOW).unwrap().delivery,
            Delivery::Banner
        );
        assert!(matches!(
            c.post(note("mail", "Hi"), NOW).unwrap().delivery,
            Delivery::Silent(_)
        ));
    }

    #[test]
    fn blocked_app_suppressed_and_audited() {
        let mut c = Center::default();
        c.permission_mut("spam", "Spam").allowed = false;
        let out = c.post(note("spam", "Buy now"), NOW).unwrap();
        assert!(out.id.is_none());
        assert!(matches!(out.delivery, Delivery::Suppressed(_)));
        assert!(c.items().is_empty());
        assert_eq!(c.history().len(), 1);
        assert!(matches!(c.history()[0].reason, CloseReason::Suppressed(_)));
    }

    #[test]
    fn banners_off_is_silent() {
        let mut c = Center::default();
        c.permission_mut("mail", "Mail").banners = false;
        let out = c.post(note("mail", "Hi"), NOW).unwrap();
        assert!(matches!(out.delivery, Delivery::Silent(_)));
        assert_eq!(c.items().len(), 1);
    }

    #[test]
    fn quiet_hours_wrap_midnight() {
        let q = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        assert!(q.is_active(23 * 60));
        assert!(q.is_active(3 * 60));
        assert!(!q.is_active(12 * 60));
        assert!(!q.is_active(7 * 60));
        let mut c = Center::default();
        c.quiet_hours = q;
        c.minute_of_day = 23 * 60 + 30;
        assert_eq!(c.effective_focus(), FocusMode::DoNotDisturb);
        // Manual Focus wins over quiet hours.
        c.focus = FocusMode::Focus;
        assert_eq!(c.effective_focus(), FocusMode::Focus);
    }

    #[test]
    fn replaces_updates_in_place() {
        let mut c = Center::default();
        let first = c
            .post(note("dl", "Downloading 10%"), NOW)
            .unwrap()
            .id
            .unwrap();
        let mut update = note("dl", "Downloading 90%");
        update.replaces_id = Some(first);
        let out = c.post(update, NOW + 60).unwrap();
        assert!(out.replaced);
        assert_eq!(out.id, Some(first));
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].title, "Downloading 90%");
    }

    #[test]
    fn expiry_and_critical_never_expires() {
        let mut c = Center::default();
        let mut short = note("mail", "Short");
        short.expires_in_secs = Some(60);
        c.post(short, NOW).unwrap();
        let mut crit = note("sec", "Alert").urgency(Urgency::Critical);
        crit.expires_in_secs = Some(60);
        c.post(crit, NOW).unwrap();
        let mut never = note("mail", "Never");
        never.expires_in_secs = Some(0);
        c.post(never, NOW).unwrap();
        assert_eq!(c.expire_due(NOW + 61), 1);
        assert_eq!(c.items().len(), 2);
        assert_eq!(c.history()[0].reason, CloseReason::Expired);
    }

    #[test]
    fn snooze_wake_cycle() {
        let mut c = Center::default();
        let id = c.post(note("mail", "Hi"), NOW).unwrap().id.unwrap();
        let until = c.snooze(id, 15, NOW).unwrap();
        assert_eq!(until, NOW + 900);
        assert_eq!(c.unread(NOW), 0);
        assert_eq!(c.snoozed_count(NOW), 1);
        assert!(c.wake_due(NOW + 899).is_empty());
        assert_eq!(c.wake_due(NOW + 900), vec![id]);
        assert_eq!(c.unread(NOW + 900), 1);
        assert!(c.snooze(9999, 15, NOW).is_err());
    }

    #[test]
    fn invoke_action_closes_to_history() {
        let mut c = Center::default();
        let id = c
            .post(note("mail", "Hi").action("open", "Open"), NOW)
            .unwrap()
            .id
            .unwrap();
        assert!(c.invoke_action(id, "nope", NOW).is_err());
        let a = c.invoke_action(id, "open", NOW + 5).unwrap();
        assert_eq!(a.label, "Open");
        assert!(c.items().is_empty());
        assert_eq!(
            c.history()[0].reason,
            CloseReason::ActionInvoked("open".into())
        );
    }

    #[test]
    fn clear_all_spares_critical_unless_asked() {
        let mut c = Center::default();
        c.post(note("mail", "Hi"), NOW).unwrap();
        c.post(note("sec", "Alert").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert_eq!(c.clear_all(NOW, false), 1);
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.clear_all(NOW, true), 1);
        assert!(c.items().is_empty());
        assert_eq!(c.history().len(), 2);
    }

    #[test]
    fn grouping_by_app_newest_first() {
        let mut c = Center::default();
        c.post(note("mail", "One"), NOW).unwrap();
        c.post(note("cal", "Soon"), NOW + 10).unwrap();
        c.post(note("mail", "Two"), NOW + 20).unwrap();
        let groups = c.groups();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].app_id, "mail");
        assert_eq!(groups[0].notification_ids.len(), 2);
        assert_eq!(groups[0].unread, 2);
        assert_eq!(c.clear_group("mail", NOW + 30), 2);
        assert_eq!(c.items().len(), 1);
    }

    #[test]
    fn collapsed_group_shows_newest_and_counts_hidden() {
        let mut c = Center::default();
        c.post(note("mail", "One"), NOW).unwrap();
        c.post(note("mail", "Two"), NOW + 10).unwrap();
        c.post(note("mail", "Three"), NOW + 20).unwrap();
        let groups = c.groups();
        let g = &groups[0];
        assert_eq!(g.visible_ids(false).len(), 3);
        assert_eq!(g.hidden_count(false), 0);
        assert_eq!(g.visible_ids(true).len(), 1);
        assert_eq!(g.hidden_count(true), 2);
        // The visible one is the newest.
        assert_eq!(c.get(g.visible_ids(true)[0]).unwrap().title, "Three");
    }

    #[test]
    fn cap_drops_oldest_read_first() {
        let mut c = Center::default();
        c.max_items = 2;
        let a = c.post(note("mail", "A"), NOW).unwrap().id.unwrap();
        c.post(note("mail", "B"), NOW + 1).unwrap();
        c.mark_read(a);
        c.post(note("mail", "C"), NOW + 2).unwrap();
        let titles: Vec<&str> = c.items().iter().map(|n| n.title.as_str()).collect();
        assert_eq!(titles, vec!["C", "B"]);
    }

    #[test]
    fn keep_history_off_drops_closed() {
        let mut c = Center::default();
        c.permission_mut("mail", "Mail").keep_history = false;
        let id = c.post(note("mail", "Hi"), NOW).unwrap().id.unwrap();
        assert!(c.dismiss(id, NOW));
        assert!(c.history().is_empty());
    }

    #[test]
    fn sanitizes_long_text_and_actions() {
        let mut c = Center::default();
        let long = "x".repeat(2000);
        let mut n = NewNotification::new("mail", "Mail", long.clone(), long);
        for i in 0..9 {
            n = n.action(&format!("a{i}"), "Go");
        }
        n = n.action("a0", "Duplicate");
        let id = c.post(n, NOW).unwrap().id.unwrap();
        let item = c.get(id).unwrap();
        assert_eq!(item.title.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(item.body.chars().count(), MAX_BODY_CHARS);
        assert_eq!(item.actions.len(), MAX_ACTIONS);
    }

    #[test]
    fn search_and_labels() {
        let mut c = Center::default();
        seed_demo(&mut c, NOW);
        assert!(!c.search("backup").is_empty());
        assert!(c.search("zzzz").is_empty());
        assert_eq!(relative_label(NOW, NOW - 10), "just now");
        assert_eq!(relative_label(NOW, NOW - 300), "5m ago");
        assert_eq!(relative_label(NOW, NOW - 7200), "2h ago");
        assert_eq!(future_label(NOW, NOW + 900), "in 15m");
        assert_eq!(Urgency::from_dbus_byte(2), Urgency::Critical);
        assert_eq!(Urgency::Critical.dbus_byte(), 2);
        assert_eq!(FocusMode::parse("dnd"), Some(FocusMode::DoNotDisturb));
    }

    #[test]
    fn schedules_drive_delivery_and_precedence() {
        use crate::schedule::FocusSchedule;
        let mut c = Center::default();
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        // Tuesday 10:00: scheduled Focus silences normal mail,
        // critical still banners.
        c.weekday = 1;
        c.minute_of_day = 10 * 60;
        assert_eq!(c.effective_focus(), FocusMode::Focus);
        assert!(matches!(
            c.post(note("mail", "Hi"), NOW).unwrap().delivery,
            Delivery::Silent(_)
        ));
        assert_eq!(
            c.post(note("sec", "Alert").urgency(Urgency::Critical), NOW)
                .unwrap()
                .delivery,
            Delivery::Banner
        );
        // Saturday 10:00: no window, banners flow.
        c.weekday = 5;
        assert_eq!(c.effective_focus(), FocusMode::Off);
        assert_eq!(
            c.post(note("mail", "Hi"), NOW).unwrap().delivery,
            Delivery::Banner
        );
        // Manual mode still wins over a schedule.
        c.weekday = 1;
        c.focus = FocusMode::DoNotDisturb;
        assert_eq!(c.effective_focus(), FocusMode::DoNotDisturb);
        assert_eq!(c.next_focus_transition(), None);
    }

    #[test]
    fn next_transition_combines_schedule_and_quiet_hours() {
        use crate::schedule::FocusSchedule;
        let mut c = Center::default();
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        c.quiet_hours = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        // Wed 16:30 Focus -> Off at 17:00.
        c.weekday = 2;
        c.minute_of_day = 16 * 60 + 30;
        assert_eq!(c.next_focus_transition(), Some((30, FocusMode::Off)));
        // Wed 21:00 Off -> quiet-hours DND at 22:00.
        c.minute_of_day = 21 * 60;
        assert_eq!(
            c.next_focus_transition(),
            Some((60, FocusMode::DoNotDisturb))
        );
        // Clock conversion: Tue 2026-12-15 22:05 UTC at UTC-5
        // is Tue 17:05, just after work Focus ends.
        c.set_clock_from_unix(1_797_372_330, -300);
        assert_eq!((c.weekday, c.minute_of_day), (1, 17 * 60 + 5));
        assert_eq!(c.effective_focus(), FocusMode::Off);
    }

    #[test]
    fn demo_seed_shape() {
        let mut c = Center::default();
        seed_demo(&mut c, NOW);
        assert_eq!(c.items().len(), 7);
        assert_eq!(c.critical_count(), 1);
        assert_eq!(c.history().len(), 3);
        assert!(c.groups().len() >= 5);
        assert!(c
            .permission("crabby-calendar")
            .map(|p| p.allow_in_focus)
            .unwrap_or(false));
    }
    #[test]
    fn post_sanitizes_controls_bidi_and_bounds_fields() {
        let mut c = Center::default();
        let mut new = NewNotification::new(
            "app\u{202e}evil",
            "App\nName",
            "Hi\u{202e} there\u{7}",
            "<b>bold</b>\nline2",
        );
        new.category = Some("x".repeat(500));
        new.expires_in_secs = Some(i64::MAX);
        let out = c.post(new, NOW).unwrap();
        let item = c.get(out.id.unwrap()).unwrap();
        assert!(!item.app_id.contains('\u{202e}'));
        assert!(!item.title.contains('\u{202e}') && !item.title.contains('\u{7}'));
        assert_eq!(item.body, "<b>bold</b>\nline2"); // markup literal
        assert_eq!(item.category.as_ref().unwrap().chars().count(), 128);
        assert_eq!(item.expires_unix, Some(NOW + 365 * 24 * 3600));
    }

    #[test]
    fn extreme_times_and_labels_do_not_overflow() {
        let mut c = Center::default();
        let id = c
            .post(note("mail", "Hi"), i64::MAX - 10)
            .unwrap()
            .id
            .unwrap();
        // Snooze near i64::MAX clamps to the sane ceiling.
        assert_eq!(
            c.snooze(id, i64::MAX, i64::MAX - 10).unwrap(),
            MAX_TIMESTAMP_UNIX
        );
        assert_eq!(relative_label(i64::MAX, i64::MIN).contains("w ago"), true);
        assert_eq!(future_label(i64::MIN, i64::MAX).contains("in "), true);
        // Far-future is labelled future, never "just now".
        assert!(relative_label(i64::MIN, i64::MAX).starts_with("in "));
        // Oversized parse inputs are rejected, not allocated.
        assert_eq!(Urgency::parse(&"x".repeat(100_000)), None);
        assert_eq!(FocusMode::parse(&"x".repeat(100_000)), None);
        // Tag/invisible smuggling characters are stripped.
        let cleaned = sanitize_text("a\u{e0041}b\u{2060}c\u{00ad}d", 120, false);
        assert_eq!(cleaned, "abcd");
    }

    #[test]
    fn restore_and_restore_items_bound_hostile_snapshots() {
        let hostile = |id: u64| Notification {
            id,
            app_id: "app\u{202e}".into(),
            app_name: "App".into(),
            title: "t".repeat(5000),
            body: "b".repeat(5000),
            urgency: Urgency::Normal,
            category: Some("c".repeat(500)),
            group_key: None,
            actions: (0..50)
                .map(|i| NotificationAction::new(format!("a{i}"), "L"))
                .collect(),
            created_unix: i64::MIN,
            expires_unix: Some(i64::MAX),
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        let mut c = Center::default();
        c.max_items = usize::MAX; // public field cannot unbound us
        assert_eq!(c.item_cap(), MAX_ITEMS_CEILING);
        let restored = c.restore_items(vec![hostile(1), hostile(1), hostile(0), hostile(u64::MAX)]);
        assert_eq!(restored, 1);
        let item = &c.items()[0];
        assert!(item.title.chars().count() <= MAX_TITLE_CHARS);
        assert!(item.body.chars().count() <= MAX_BODY_CHARS);
        assert_eq!(item.actions.len(), MAX_ACTIONS);
        assert_eq!(item.created_unix, 0);
        assert_eq!(item.expires_unix, Some(MAX_TIMESTAMP_UNIX));
        // Permission table is capped; overflow rows are dropped,
        // never evicting a stored (possibly blocked) app.
        let mut c2 = Center::default();
        c2.permission_mut("blocked", "Blocked").allowed = false;
        for i in 0..(MAX_PERMISSIONS + 50) {
            c2.permission_mut(&format!("app{i}"), "App").allowed = false;
        }
        assert_eq!(c2.permissions.len(), MAX_PERMISSIONS);
        assert!(!c2.permission("blocked").unwrap().allowed);
    }

    #[test]
    fn depth_ids_never_collide_and_post_times_are_clamped() {
        let mut c = Center::default();
        let snap = Notification {
            id: 1,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Old".into(),
            body: String::new(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: vec![],
            created_unix: NOW,
            expires_unix: None,
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        assert_eq!(c.restore_items(vec![snap]), 1);
        let out = c.post(note("mail", "New"), NOW).unwrap();
        assert_ne!(out.id, Some(1));
        let mut ids: Vec<u64> = c.items().iter().map(|n| n.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), c.items().len());
        let mut c2 = Center::default();
        let id = c2.post(note("mail", "Hi"), i64::MAX).unwrap().id.unwrap();
        let item = c2.get(id).unwrap();
        assert_eq!(item.created_unix, MAX_TIMESTAMP_UNIX);
        assert!(item.expires_unix.is_some_and(|t| t <= MAX_TIMESTAMP_UNIX));
        assert_eq!(
            Urgency::from_dbus_byte(9),
            Urgency::Normal,
            "unknown urgency must not escalate to critical"
        );
    }

    #[test]
    fn replace_only_by_owning_app() {
        let mut c = Center::default();
        let first = c
            .post(NewNotification::new("mail", "Mail", "Hi", "b"), NOW)
            .unwrap();
        let mut hijack = NewNotification::new("evil", "Evil", "Pwned", "b");
        hijack.replaces_id = first.id;
        let second = c.post(hijack, NOW + 1).unwrap();
        assert_ne!(second.id, first.id);
        assert!(!second.replaced);
        assert_eq!(c.get(first.id.unwrap()).unwrap().title, "Hi");
    }

    #[test]
    fn proof25_relative_label_future_not_just_now() {
        assert_eq!(relative_label(1_000, 1_000 + 86_400), "in 1d");
        assert_eq!(relative_label(1_000, 1_000 + 3_600), "in 1h");
        assert_eq!(relative_label(1_000, 990), "just now");
    }

    #[test]
    fn proof25_cap_eviction_never_drops_just_posted_as_banner() {
        let mut c = Center::default();
        c.max_items = 1;
        let crit = c
            .post(
                NewNotification::new("sys", "Sys", "Disk failing", "b").urgency(Urgency::Critical),
                NOW,
            )
            .unwrap();
        let normal = c
            .post(NewNotification::new("mail", "Mail", "Hi", "b"), NOW + 1)
            .unwrap();
        // Inbox is full of critical items: the normal post must
        // not report Banner + a live id for an item cap
        // eviction immediately dropped.
        assert_eq!(normal.id, None);
        assert!(matches!(normal.delivery, Delivery::Suppressed(_)));
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].id, crit.id.unwrap());
        // A new critical does make room (oldest critical closes).
        let crit2 = c
            .post(
                NewNotification::new("sys", "Sys", "Fire", "b").urgency(Urgency::Critical),
                NOW + 2,
            )
            .unwrap();
        assert!(crit2.id.is_some());
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].title, "Fire");
    }

    #[test]
    fn proof25_suppressed_post_honours_keep_history_off() {
        let mut c = Center::default();
        {
            let perm = c.permission_mut("spam", "Spam");
            perm.allowed = false;
            perm.keep_history = false;
        }
        let out = c
            .post(NewNotification::new("spam", "Spam", "Buy now", "body"), NOW)
            .unwrap();
        assert!(matches!(out.delivery, Delivery::Suppressed(_)));
        assert!(c.history().is_empty(), "keep_history=false means gone");
    }

    #[test]
    fn proof35_sanitize_strips_invisible_fillers() {
        for c in [
            '\u{034f}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{17b5}', '\u{3164}', '\u{ffa0}',
            '\u{2800}',
        ] {
            assert_eq!(
                sanitize_text(&format!("ma{c}il"), 128, false),
                "mail",
                "{c:?}"
            );
        }
    }
    #[test]
    fn proof75_restore_coherence() {
        let item = |id: u64| Notification {
            id,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Hi".into(),
            body: String::new(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: vec![],
            created_unix: 1_000,
            expires_unix: None,
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        let hist = |id: u64| HistoryEntry {
            id,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Old".into(),
            body: String::new(),
            urgency: Urgency::Normal,
            created_unix: 900,
            closed_unix: 950,
            reason: CloseReason::Dismissed,
            source: Source::Local,
        };
        let mut bad_item = item(1);
        bad_item.expires_unix = Some(500);
        let mut bad_hist = hist(2);
        bad_hist.closed_unix = 100;
        let mut nameless_hist = hist(3);
        nameless_hist.app_name = "\u{200b}".into();
        let mut empty_reason = hist(4);
        empty_reason.reason = CloseReason::ActionInvoked("\u{202e}".into());
        let mut c = Center::default();
        c.restore(
            vec![bad_item, item(5)],
            vec![bad_hist, nameless_hist, empty_reason, hist(6)],
            vec![AppPermission::new("ghost", "\u{200b}")],
            FocusMode::Off,
            QuietHours::default(),
        );
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].id, 5);
        assert_eq!(c.history().len(), 1);
        assert_eq!(c.history()[0].id, 6);
        assert!(c.permissions.is_empty(), "nameless permission row kept");
        let mut collide = item(6);
        collide.title = "Zombie".into();
        let mut nameless = item(7);
        nameless.app_name = "\u{2060}".into();
        let mut backwards = item(8);
        backwards.expires_unix = Some(1);
        assert_eq!(c.restore_items(vec![collide, nameless, backwards]), 0);
        assert_eq!(c.items().len(), 1);
    }

    #[test]
    fn proof63_quiet_hours_out_of_range_never_active() {
        let q = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        assert!(q.is_active(23 * 60));
        assert!(!q.is_active(1440 + 23 * 60), "minute wraps into window");
        let bad = QuietHours {
            start_min: 1440 + 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        assert!(!bad.is_active(23 * 60), "hand-built start wraps");
        let bad = QuietHours {
            start_min: 22 * 60,
            end_min: 1440 + 7 * 60,
            enabled: true,
        };
        assert!(!bad.is_active(3 * 60), "hand-built end wraps");
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert_eq!(
                sanitize_text(&format!("a{c}b"), 80, false),
                "ab",
                "{c:?} kept"
            );
        }
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;
    use crate::schedule::{days_label, FocusSchedule};

    #[test]
    fn proof177_invalid_quiet_and_schedule_never_labelled_valid() {
        let bad = QuietHours {
            start_min: 2040,
            end_min: 420,
            enabled: true,
        };
        assert!(!bad.is_active(600));
        assert_eq!(bad.label(), "invalid");
        let same = QuietHours {
            start_min: 600,
            end_min: 600,
            enabled: true,
        };
        assert_eq!(same.label(), "invalid");
        // Restore normalizes an invalid quiet window to disabled
        // defaults instead of carrying a modulo-repaired window.
        let mut center = Center::default();
        center.restore(Vec::new(), Vec::new(), Vec::new(), FocusMode::Off, bad);
        assert!(!center.quiet_hours.enabled);
        assert_eq!(center.quiet_hours.label(), "22:00-07:00");

        let mut sched = FocusSchedule::work_focus();
        sched.start_min = 2040;
        assert!(sched.label().contains("invalid"), "{}", sched.label());
        assert_eq!(days_label(0x80), "No days");
        assert_eq!(days_label(0xFF), "Every day");
    }
}
