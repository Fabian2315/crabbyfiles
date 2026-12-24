//! Login / greeter model: users, desktop sessions, masked
//! password/PIN entry, lockout/backoff, power-action planning,
//! language/keyboard selection and accessibility settings.
//!
//! SECURITY BOUNDARY (read before integrating): by default this
//! module does NOT handle, store or verify real passwords or PINs,
//! and it does not log anyone in. [`CredentialEntry`] deliberately
//! tracks only the *length* of what was typed so the preview can
//! draw masked dots; characters are validated for class and
//! discarded at the input boundary. The single exception is the
//! binary's explicit `--greetd` mode: only then does the
//! controller keep typed characters, in a capped [`SecureEntry`]
//! wiped on clear/switch/cancel/submit/drop, relayed as PAM
//! answers to greetd (which owns verification). Authentication
//! otherwise sits behind the shared [`Authenticator`] trait whose
//! only implementations are a fail-closed unavailable stub and a
//! labelled demo stub. Power actions are planned/confirmed here;
//! execution (logind, greetd mode only) lives in the binary. Real
//! login on other platforms belongs to Winlogon credential
//! providers and loginwindow — see `docs/LOGIN_SCREEN.md`.
//!
//! All state machines take `now` (Unix seconds) so lockout timing
//! is deterministic in tests.

// Shared login/lock model (single copy in `crabby-auth`):
// credential entry, lockout, authenticator boundary.
pub use crabby_auth::family_gate::{
    load_family_gate, parse_family_gate, FamilyGate, GateDecision, GateVerdict,
};
/// Historical name for the shared authenticator trait.
pub use crabby_auth::Authenticator as LoginAuthenticator;
pub use crabby_auth::{
    AuthContext, AuthOutcome, Authenticator, CredentialEntry, CredentialKind, DemoAuthenticator,
    LockoutPolicy, LockoutState, UnavailableAuthenticator,
};

// ---------- users ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginUser {
    pub username: String,
    pub display_name: String,
    pub uid: u32,
    pub shell: String,
    /// e.g. "Last session: Crabby Shell". Never a credential hint.
    pub hint: String,
    /// True for the labelled sample fallback, false for a real
    /// `/etc/passwd` readout.
    pub sample: bool,
}

impl LoginUser {
    pub fn new(
        username: impl Into<String>,
        display_name: impl Into<String>,
        uid: u32,
        shell: impl Into<String>,
        hint: impl Into<String>,
        sample: bool,
    ) -> Self {
        Self {
            username: username.into(),
            display_name: display_name.into(),
            uid,
            shell: shell.into(),
            hint: hint.into(),
            sample,
        }
    }

    /// Up-to-two-letter avatar initials drawn in a circle.
    pub fn initials(&self) -> String {
        // A word starting with a format/combining character
        // (bidi override, stray accent) must not yield that
        // invisible mark as the avatar initial.
        let cleaned: String = self
            .display_name
            .split_whitespace()
            .map(|word| {
                word.trim_start_matches(|c: char| {
                    c.is_control()
                        || crabby_auth::is_format_spoof(c)
                        || ('\u{300}'..='\u{36f}').contains(&c)
                })
            })
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        crabby_auth::initials_for(&cleaned, &self.username)
    }
}

/// Labelled sample users, used only when the real readout finds no
/// login users (or in `--demo` / screenshot QA). Always labelled
/// as sample in the window; never presented as real accounts.
pub fn sample_users() -> Vec<LoginUser> {
    vec![
        LoginUser::new(
            "roshan",
            "Roshan Kumar Singh",
            1000,
            "/bin/bash",
            "Last session: Crabby Shell",
            true,
        ),
        LoginUser::new(
            "family",
            "Family",
            1001,
            "/bin/bash",
            "Last session: Crabby Shell",
            true,
        ),
        LoginUser::new(
            "guest",
            "Guest",
            1002,
            "/bin/bash",
            "Temporary session",
            true,
        ),
    ]
}

// ---------- desktop sessions ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Wayland,
    X11,
    /// Sample/fallback entry with no real desktop file behind it.
    Sample,
}

impl SessionKind {
    pub fn label(self) -> &'static str {
        match self {
            SessionKind::Wayland => "Wayland",
            SessionKind::X11 => "X11",
            SessionKind::Sample => "Sample",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DesktopSession {
    /// Desktop-file id (file stem), e.g. `crabby-shell`.
    pub id: String,
    pub name: String,
    pub kind: SessionKind,
    /// `Exec=` line from the desktop file. Parsed to argv (never
    /// a shell) and handed to greetd `start_session` only in
    /// `--greetd` mode after PAM success; never executed here.
    pub exec: String,
    /// Source path of the desktop file, or "sample" for fallback.
    pub source: String,
}

/// Debug never carries the `Exec=` line: it is model text
/// that can embed arguments/tokens and is excluded from the
/// agent tree for the same reason.
impl std::fmt::Debug for DesktopSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopSession")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("exec", &"<redacted>")
            .field("source", &self.source)
            .finish()
    }
}

impl DesktopSession {
    pub fn sample(id: &str, name: &str, kind: SessionKind) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            kind,
            exec: String::new(),
            source: "sample".into(),
        }
    }
    pub fn is_sample(&self) -> bool {
        self.source == "sample"
    }
}

/// Labelled sample sessions for when no XDG session files exist
/// on the machine (or in `--demo`).
pub fn sample_sessions() -> Vec<DesktopSession> {
    vec![
        DesktopSession::sample("crabby-shell", "Crabby Shell", SessionKind::Wayland),
        DesktopSession::sample("crabby-shell-x11", "Crabby Shell (X11)", SessionKind::X11),
        DesktopSession::sample("recovery", "Recovery Console", SessionKind::Sample),
    ]
}

// ---------- power menu: plan + confirm, never execute ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerAction {
    Sleep,
    Restart,
    ShutDown,
}

impl PowerAction {
    pub fn label(self) -> &'static str {
        match self {
            PowerAction::Sleep => "Sleep",
            PowerAction::Restart => "Restart",
            PowerAction::ShutDown => "Shut down",
        }
    }
    pub fn confirm_label(self) -> &'static str {
        match self {
            PowerAction::Sleep => "Sleep now",
            PowerAction::Restart => "Restart now",
            PowerAction::ShutDown => "Shut down now",
        }
    }
    /// What a production greeter would ask the OS to do (logind /
    /// Winlogon / loginwindow). Shown as a plan; never run here.
    pub fn plan(self) -> &'static str {
        match self {
            PowerAction::Sleep => {
                "Ask logind to suspend (org.freedesktop.login1.Manager.Suspend); \
                 on Windows/macOS the equivalent OS power call. Not executed in this preview."
            }
            PowerAction::Restart => {
                "Ask logind to reboot (org.freedesktop.login1.Manager.Reboot), \
                 honouring inhibitor locks. Not executed in this preview."
            }
            PowerAction::ShutDown => {
                "Ask logind to power off (org.freedesktop.login1.Manager.PowerOff), \
                 honouring inhibitor locks. Not executed in this preview."
            }
        }
    }
    /// logind Manager method for this action (greetd mode).
    pub fn logind_method(self) -> &'static str {
        match self {
            PowerAction::Sleep => "Suspend",
            PowerAction::Restart => "Reboot",
            PowerAction::ShutDown => "PowerOff",
        }
    }
    pub fn destructive(self) -> bool {
        matches!(self, PowerAction::Restart | PowerAction::ShutDown)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerPhase {
    Idle,
    /// Awaiting explicit confirmation in an opaque dialog.
    Confirming(PowerAction),
    /// Confirmed, but deliberately not executed (preview).
    PlannedNotExecuted(PowerAction),
}

/// Power menu state machine. Confirmation produces a *plan*;
/// the binary executes it via logind only in `--greetd` mode,
/// and only records the plan in preview/demo.
/// Seconds a power confirmation stays valid. A stale dialog
/// must not be confirmable minutes later by a stray Enter.
pub const POWER_CONFIRM_TIMEOUT_SECS: i64 = 30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerMenu {
    pub phase: PowerPhase,
    /// Other users with live sessions; a real greeter warns (or
    /// requires auth) before restart/shutdown in that case.
    pub other_sessions: u32,
    /// Deadline for the pending confirmation, when requested
    /// via `request_at`. `None` = no deadline recorded (legacy
    /// `request` path).
    pub confirm_deadline_unix: Option<i64>,
}

impl Default for PowerMenu {
    fn default() -> Self {
        Self {
            phase: PowerPhase::Idle,
            other_sessions: 0,
            confirm_deadline_unix: None,
        }
    }
}

impl PowerMenu {
    pub fn request(&mut self, action: PowerAction) {
        self.phase = PowerPhase::Confirming(action);
        self.confirm_deadline_unix = None;
    }
    /// Request with a confirmation deadline: confirming after
    /// `now_unix + POWER_CONFIRM_TIMEOUT_SECS` is refused and
    /// the dialog resets to idle instead of planning.
    pub fn request_at(&mut self, action: PowerAction, now_unix: i64) {
        self.phase = PowerPhase::Confirming(action);
        // Overflow must not saturate into a never-expiring
        // confirmation: an unrepresentable deadline is
        // already expired (proof19).
        self.confirm_deadline_unix = Some(
            now_unix
                .checked_add(POWER_CONFIRM_TIMEOUT_SECS)
                .unwrap_or(i64::MIN),
        );
    }
    pub fn cancel(&mut self) {
        self.phase = PowerPhase::Idle;
        self.confirm_deadline_unix = None;
    }
    /// True when a pending confirmation has passed its deadline.
    pub fn confirmation_expired(&self, now_unix: i64) -> bool {
        matches!(self.phase, PowerPhase::Confirming(_))
            && self
                .confirm_deadline_unix
                .map(|deadline| {
                    // Confirming before the request time
                    // (clock stepped back) cannot prove
                    // freshness either (proof19).
                    now_unix > deadline
                        || now_unix < deadline.saturating_sub(POWER_CONFIRM_TIMEOUT_SECS)
                })
                .unwrap_or(false)
    }
    /// True while a confirmation is still pending at
    /// `now_unix`: confirming and not past its deadline.
    /// A deadline-less legacy request stays pending (it
    /// has no expiry to pass); an expired one is no
    /// longer confirmable, so snapshot/diagnostics must
    /// not report it as pending (proof17).
    pub(crate) fn confirmation_pending(&self, now_unix: i64) -> bool {
        matches!(self.phase, PowerPhase::Confirming(_)) && !self.confirmation_expired(now_unix)
    }
    /// Confirm, honouring the deadline from `request_at`. An
    /// expired confirmation resets to idle and plans nothing.
    pub fn confirm_at(&mut self, now_unix: i64) -> Option<&'static str> {
        // A deadline-less (legacy/forged) confirmation cannot
        // prove freshness against a clock (proof14).
        if matches!(self.phase, PowerPhase::Confirming(_)) && self.confirm_deadline_unix.is_none() {
            self.cancel();
            return None;
        }
        if self.confirmation_expired(now_unix) {
            self.cancel();
            return None;
        }
        match self.phase {
            PowerPhase::Confirming(action) => {
                self.phase = PowerPhase::PlannedNotExecuted(action);
                self.confirm_deadline_unix = None;
                Some(action.plan())
            }
            _ => None,
        }
    }
    /// Confirm the pending action. Returns the plan text. This is
    /// the terminal state — nothing is executed, ever. A
    /// deadline-bearing request (`request_at`) cannot be
    /// confirmed here: this path has no clock, so it cannot
    /// prove the confirmation is still fresh. It refuses
    /// (leaving the dialog pending) instead of bypassing the
    /// deadline; callers with a clock use `confirm_at`.
    pub fn confirm(&mut self) -> Option<&'static str> {
        // A recorded deadline can only be honoured by
        // confirm_at(now); the timeless path must not bypass it.
        if self.confirm_deadline_unix.is_some() {
            return None;
        }
        match self.phase {
            PowerPhase::Confirming(action) => {
                self.phase = PowerPhase::PlannedNotExecuted(action);
                self.confirm_deadline_unix = None;
                Some(action.plan())
            }
            _ => None,
        }
    }
    pub fn warning(&self) -> Option<String> {
        match self.phase {
            PowerPhase::Confirming(a) if a.destructive() && self.other_sessions > 0 => {
                Some(format!(
                    "{} other user session(s) are signed in. A real greeter would warn \
                     and may require authentication first.",
                    self.other_sessions
                ))
            }
            _ => None,
        }
    }
}

// ---------- language / keyboard picker (model only) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocaleOption {
    pub code: &'static str,
    pub name: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyboardLayout {
    pub code: &'static str,
    pub name: &'static str,
}

pub const LOCALES: &[LocaleOption] = &[
    LocaleOption {
        code: "en_US.UTF-8",
        name: "English (US)",
    },
    LocaleOption {
        code: "en_GB.UTF-8",
        name: "English (UK)",
    },
    LocaleOption {
        code: "es_ES.UTF-8",
        name: "Espanol",
    },
    LocaleOption {
        code: "fr_FR.UTF-8",
        name: "Francais",
    },
    LocaleOption {
        code: "de_DE.UTF-8",
        name: "Deutsch",
    },
    LocaleOption {
        code: "hi_IN.UTF-8",
        name: "Hindi",
    },
];

pub const KEYBOARDS: &[KeyboardLayout] = &[
    KeyboardLayout {
        code: "us",
        name: "English (US)",
    },
    KeyboardLayout {
        code: "us-intl",
        name: "English (US, intl.)",
    },
    KeyboardLayout {
        code: "gb",
        name: "English (UK)",
    },
    KeyboardLayout {
        code: "de",
        name: "German",
    },
    KeyboardLayout {
        code: "fr",
        name: "French",
    },
    KeyboardLayout {
        code: "es",
        name: "Spanish",
    },
];

/// Language + keyboard selection model. Selecting here changes
/// only the model (and the labels on screen); applying a layout
/// to the greeter session is compositor/OS work (xkbcommon
/// keymap, `localectl`, per-user AccountsService `Language` /
/// `X11Layout`) and is not done in this preview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalePicker {
    pub locale: usize,
    pub keyboard: usize,
}

impl Default for LocalePicker {
    fn default() -> Self {
        Self {
            locale: 0,
            keyboard: 0,
        }
    }
}

impl LocalePicker {
    pub fn cycle_locale(&mut self, forward: bool) {
        self.locale = cycle(self.locale, LOCALES.len(), forward);
    }
    pub fn cycle_keyboard(&mut self, forward: bool) {
        self.keyboard = cycle(self.keyboard, KEYBOARDS.len(), forward);
    }
    pub fn locale(&self) -> &'static LocaleOption {
        // Forged index falls back to default, never clamps to
        // a real unrelated locale (proof14).
        LOCALES.get(self.locale).unwrap_or(&LOCALES[0])
    }
    pub fn keyboard(&self) -> &'static KeyboardLayout {
        KEYBOARDS.get(self.keyboard).unwrap_or(&KEYBOARDS[0])
    }
    /// Match a `LANG`-style value to a known locale, if present.
    /// Accepts `de_DE.UTF-8`, `de_DE`, `de_DE@euro` and a bare
    /// language (`de`); empty, `C`/`POSIX` and unknown values
    /// keep the default. Matching is on whole components, so a
    /// hostile or truncated value like `e` or `en_G` cannot
    /// prefix-match its way to a locale.
    pub fn from_lang(lang: &str) -> Self {
        let mut p = Self::default();
        // Exact LANG grammar, no trim-repair: a padded,
        // format-spoofed or junk-suffixed value is not a
        // locale anyone configured. Shape:
        //   C | POSIX | lang[_territory][.encoding][@modifier]
        // with lowercase language, uppercase territory,
        // encoding of ASCII alphanumerics/'-'/'_' and a
        // lowercase modifier.
        if lang.is_empty()
            || lang.len() > 64
            || lang.chars().any(|c| c.is_control() || c.is_whitespace())
            || lang.chars().any(crabby_auth::is_format_spoof)
        {
            return p;
        }
        if lang == "C" || lang == "POSIX" {
            return p;
        }
        let (rest, modifier) = match lang.split_once('@') {
            Some((rest, modifier)) => (rest, Some(modifier)),
            None => (lang, None),
        };
        if let Some(m) = modifier {
            // Only the modifier locale writers emit here
            // (proof14): `de@anything` is not a selection.
            if m != "euro" {
                return p;
            }
        }
        let (base, encoding) = match rest.split_once('.') {
            Some((base, encoding)) => (base, Some(encoding)),
            None => (rest, None),
        };
        if let Some(e) = encoding {
            // Canonical UTF-8 spellings only (proof14).
            if !matches!(e, "UTF-8" | "utf8" | "UTF8") {
                return p;
            }
        }
        let language_ok =
            |l: &str| (2..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase());
        let base_ok = match base.split_once('_') {
            Some((language, territory)) => {
                language_ok(language)
                    && territory.len() == 2
                    && territory.bytes().all(|b| b.is_ascii_uppercase())
            }
            None => language_ok(base),
        };
        if !base_ok {
            return p;
        }
        if let Some(i) = LOCALES.iter().position(|l| l.code == lang) {
            p.locale = i;
            return p;
        }
        // Full language_territory match on a component boundary.
        if let Some(i) = LOCALES.iter().position(|l| {
            l.code
                .split('.')
                .next()
                .map(|code_base| code_base == base)
                .unwrap_or(false)
        }) {
            p.locale = i;
            return p;
        }
        // Bare language: first locale with that language.
        if !base.contains('_') {
            if let Some(i) = LOCALES
                .iter()
                .position(|l| l.code.split('_').next() == Some(base))
            {
                p.locale = i;
            }
        }
        p
    }
}

fn cycle(i: usize, len: usize, forward: bool) -> usize {
    if len == 0 {
        return 0;
    }
    // A forged/out-of-range index falls back to the default
    // (as locale()/keyboard() do, proof14) and steps from
    // there (proof16): modulo would silently adopt it as an
    // unrelated real selection.
    let i = if i >= len { 0 } else { i };
    if forward {
        (i + 1) % len
    } else {
        (i + len - 1) % len
    }
}

// ---------- accessibility ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessibilitySettings {
    pub large_text: bool,
    pub high_contrast: bool,
    pub reduce_motion: bool,
    pub announcements: bool,
    pub screen_reader: bool,
    pub on_screen_keyboard: bool,
    pub magnifier: bool,
}

impl Default for AccessibilitySettings {
    fn default() -> Self {
        Self {
            large_text: false,
            high_contrast: false,
            reduce_motion: false,
            announcements: true,
            screen_reader: false,
            on_screen_keyboard: false,
            magnifier: false,
        }
    }
}

impl AccessibilitySettings {
    pub fn text_scale(&self) -> f32 {
        if self.large_text {
            1.25
        } else {
            1.0
        }
    }
    /// Count of active options, for the agent snapshot (no detail).
    pub fn active_count(&self) -> u32 {
        [
            self.large_text,
            self.high_contrast,
            self.reduce_motion,
            self.announcements,
            self.screen_reader,
            self.on_screen_keyboard,
            self.magnifier,
        ]
        .iter()
        .filter(|b| **b)
        .count() as u32
    }
}

// ---------- secure entry (greetd mode only) ----------

/// Best-effort wipe the compiler may not elide.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: b is a valid, uniquely borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::hint::black_box(bytes);
}

fn wipe_spare(bytes: &mut Vec<u8>) {
    for slot in bytes.spare_capacity_mut() {
        // SAFETY: slot is valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    std::hint::black_box(bytes);
}

/// Capped answer buffer used ONLY in `--greetd` mode, where typed
/// characters must reach greetd as PAM answers. In every other
/// mode the controller never constructs one. Wiped on clear,
/// backspace (spare capacity included), kind switch, user/session
/// switch, cancel, submit and drop. No `Clone`/`Display`,
/// redacted `Debug`. Not `mlock`ed — an honest limit.
pub struct SecureEntry {
    bytes: Vec<u8>,
    chars: usize,
}

impl SecureEntry {
    pub fn new() -> Self {
        Self {
            bytes: Vec::new(),
            chars: 0,
        }
    }
    pub fn char_len(&self) -> usize {
        self.chars
    }
    pub fn is_empty(&self) -> bool {
        self.chars == 0
    }
    pub fn push(&mut self, kind: CredentialKind, c: char) -> bool {
        let ok = match kind {
            CredentialKind::Pin => c.is_ascii_digit(),
            // Parity with CredentialEntry/SecretAnswer: the
            // length mirror and the real buffer must accept
            // exactly the same characters. The shared
            // crabby_auth::is_format_spoof set is a superset
            // of proof16's invisible-char list (soft hyphen,
            // ALM, MVS, variation selectors, CGJ, Khmer
            // inherent, tags), so this keeps both contracts.
            CredentialKind::Password => {
                !c.is_control()
                    && !crabby_auth::is_format_spoof(c)
                    // Tag chars past the shared set's U+E007F end
                    // (proof23 explicit list) stay refused too.
                    && !matches!(c, '\u{1d17b}'..='\u{1d182}' | '\u{e0080}'..='\u{e00ff}')
            }
        };
        if !ok || self.chars >= kind.max_len() {
            return false;
        }
        let mut buf = [0u8; 4];
        self.bytes
            .extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        self.chars += 1;
        true
    }
    pub fn backspace(&mut self) -> bool {
        if self.chars == 0 {
            return false;
        }
        while let Some(b) = self.bytes.pop() {
            if b & 0xC0 != 0x80 {
                break;
            }
        }
        wipe_spare(&mut self.bytes);
        self.chars -= 1;
        true
    }
    pub fn clear(&mut self) {
        wipe_bytes(&mut self.bytes);
        self.bytes.clear();
        wipe_spare(&mut self.bytes);
        self.chars = 0;
    }
    /// The answer text, for a *visible* PAM prompt only (the UI
    /// shows what was typed, by definition of that prompt kind)
    /// and for handing the answer to greetd. Callers must not
    /// retain it beyond the prompt.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
    /// Take the answer out (visible prompt), wiping the buffer.
    pub fn take_string(&mut self) -> String {
        let out = self.as_str().to_string();
        self.clear();
        out
    }
    #[cfg(test)]
    pub(crate) fn spare_is_zeroed(&self) -> bool {
        let spare = self.bytes.capacity() - self.bytes.len();
        // SAFETY: spare capacity is allocated and uniquely owned.
        let slice =
            unsafe { std::slice::from_raw_parts(self.bytes.as_ptr().add(self.bytes.len()), spare) };
        slice.iter().all(|b| *b == 0)
    }
}

impl Default for SecureEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SecureEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecureEntry(<redacted, {} chars>)", self.chars)
    }
}

impl Drop for SecureEntry {
    fn drop(&mut self) {
        wipe_bytes(&mut self.bytes);
        wipe_spare(&mut self.bytes);
    }
}

// ---------- greeter controller ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GreeterPhase {
    /// Waiting for a credential.
    Greeter,
    /// Only reachable through the demo stub. No session started.
    SignedInDemo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitResult {
    AcceptedDemo,
    Rejected {
        failures: u32,
        lockout_secs: i64,
    },
    BackendUnavailable,
    LockedOut {
        remaining_secs: i64,
    },
    EntryTooShort,
    NoUserSelected,
    /// No desktop session to sign into: a greeter
    /// configuration fault, not a wrong credential. The
    /// authenticator is not consulted and no lockout penalty
    /// is recorded.
    NoSessionSelected,
    /// Demo flow already signed in; submit again is refused
    /// rather than re-running the authenticator.
    AlreadySignedInDemo,
    /// Family limits refuse this user right now (fresh block,
    /// or a stale blocking verdict failing closed). The
    /// authenticator was not consulted and no lockout penalty
    /// was recorded.
    FamilyBlocked {
        reason: &'static str,
    },
}

// ---------- entry feedback (wrong attempt / caps / shake) ----------

/// What the credential field should communicate right now.
/// Derived purely from the per-user lockout counters, so the
/// UI, the announcement line and tests all agree. This is
/// feedback about a preview entry only: nothing here verifies
/// a real credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryFeedback {
    /// No recent failure for the selected user.
    Ready,
    /// The last entry was rejected. `attempts_before_lockout`
    /// counts further failures before throttling starts (0
    /// once the free allowance is used up).
    WrongEntry {
        failures: u32,
        attempts_before_lockout: u32,
    },
    /// Throttled: entry is refused until the countdown ends.
    LockedOut { remaining_secs: i64 },
}

/// Horizontal shake offset (px) for the credential field
/// `elapsed_ms` after a rejected entry: a short decaying
/// oscillation, exactly 0 when reduced motion is on or the
/// animation has finished. Pure and deterministic for tests
/// and frozen-frame screenshots.
pub fn shake_offset_ms(elapsed_ms: u64, reduce_motion: bool) -> f32 {
    if reduce_motion || elapsed_ms >= 360 {
        return 0.0;
    }
    let t = elapsed_ms as f32 / 360.0;
    let decay = 1.0 - t;
    // Three half-cycles across the animation.
    (t * std::f32::consts::PI * 6.0).sin() * 9.0 * decay * decay
}

/// Caps-Lock hint text, shown only when it can actually bite:
/// password entry with Caps Lock on. PIN entry is digits, so
/// Caps Lock is irrelevant there and no hint is shown. The
/// preview cannot read the real Caps Lock state on every
/// platform, so the UI toggles this as a labelled simulation.
pub fn caps_lock_hint(caps_lock_on: bool, kind: CredentialKind) -> Option<&'static str> {
    if caps_lock_on && kind == CredentialKind::Password {
        Some("Caps Lock is on")
    } else {
        None
    }
}

/// Owns users, sessions, selection, masked entry and per-user
/// lockout counters. Switching user or session clears the entry;
/// per-user lockout survives switching within the process.
pub struct GreeterController {
    pub users: Vec<LoginUser>,
    pub sessions: Vec<DesktopSession>,
    pub selected_user: usize,
    pub selected_session: usize,
    pub entry: CredentialEntry,
    /// Present only in `--greetd` mode; `entry` is the
    /// length-only mirror the UI draws.
    secure_entry: Option<SecureEntry>,
    pub policy: LockoutPolicy,
    pub phase: GreeterPhase,
    lockouts: Vec<(String, LockoutState)>,
    pub announcement: String,
    /// Where the user list came from, shown honestly in the UI.
    pub users_source: String,
    pub sessions_source: String,
    /// Family-limits verdict consulted before an attempt, when
    /// the binary loaded one (`CRABBY_FAMILY_GATE_FILE`). `None`
    /// = no gate; behaviour is then exactly as before.
    family_gate: Option<FamilyGate>,
    /// Why an explicitly configured gate file failed to load.
    /// Present = fail closed (corrupt-state block), never
    /// silently "no gate": the file was configured on purpose.
    family_gate_error: Option<String>,
    /// Local offset (minutes east of UTC) used to turn `now`
    /// into the civil date/hour the gate is keyed by.
    family_offset_min: i32,
}

impl GreeterController {
    pub fn new(
        users: Vec<LoginUser>,
        sessions: Vec<DesktopSession>,
        users_source: String,
        sessions_source: String,
    ) -> Self {
        Self {
            users,
            sessions,
            selected_user: 0,
            selected_session: 0,
            entry: CredentialEntry::new(CredentialKind::Password),
            secure_entry: None,
            policy: LockoutPolicy::default(),
            phase: GreeterPhase::Greeter,
            lockouts: Vec::new(),
            announcement: "Sign in. Choose a user and enter your password.".into(),
            users_source,
            sessions_source,
            family_gate: None,
            family_gate_error: None,
            family_offset_min: 0,
        }
    }

    /// Enable the secure buffer (`--greetd` mode only).
    pub fn enable_secure_entry(&mut self) {
        self.entry.clear();
        self.secure_entry = Some(SecureEntry::new());
    }
    pub fn secure_entry_enabled(&self) -> bool {
        self.secure_entry.is_some()
    }
    pub fn secure_entry(&self) -> Option<&SecureEntry> {
        self.secure_entry.as_ref()
    }
    pub fn secure_entry_mut(&mut self) -> Option<&mut SecureEntry> {
        self.secure_entry.as_mut()
    }
    /// Route one typed character: counted-and-discarded normally,
    /// into the secure buffer (length mirror only) in greetd mode.
    pub fn entry_push(&mut self, c: char) -> bool {
        // Entry only at the greeter with a user selected
        // (proof24), mirroring crabby-lock.
        if self.phase != GreeterPhase::Greeter || self.users.is_empty() {
            return false;
        }
        match &mut self.secure_entry {
            Some(secure) => {
                if !secure.push(self.entry.kind, c) {
                    return false;
                }
                if !self.entry.push(c) {
                    secure.backspace();
                    return false;
                }
                true
            }
            None => self.entry.push(c),
        }
    }
    pub fn entry_backspace(&mut self) -> bool {
        if let Some(secure) = &mut self.secure_entry {
            secure.backspace();
        }
        self.entry.backspace()
    }
    pub fn entry_clear(&mut self) {
        if let Some(secure) = &mut self.secure_entry {
            secure.clear();
        }
        self.entry.clear();
    }
    pub fn entry_set_kind(&mut self, kind: CredentialKind) {
        // Switching credential kind discards the typed entry
        // entirely: clearing only the secure buffer left the
        // mirror length (and, without secure entry, a PIN
        // typed as a password) submittable under the new kind.
        self.entry_clear();
        self.entry.set_kind(kind);
    }
    /// Record a greetd/PAM rejection in the per-user lockout
    /// counters. Returns (failures, lockout_secs).
    pub fn note_auth_failure(&mut self, username: &str, now_unix: i64) -> (u32, i64) {
        // Only known users get lockout state: arbitrary typed
        // usernames must not grow this vec without bound.
        if !self.users.iter().any(|u| u.username == username) {
            return (0, 0);
        }
        let policy = self.policy;
        let state = self.lockout_mut(username);
        let lockout_secs = state.record_failure(&policy, now_unix);
        (state.consecutive_failures, lockout_secs)
    }
    pub fn note_auth_success(&mut self, username: &str) {
        if !self.users.iter().any(|u| u.username == username) {
            return;
        }
        self.lockout_mut(username).record_success();
    }
    /// Family-limits refusal for starting a greetd conversation
    /// for the selected user/session, if any.
    pub fn greetd_blocked_reason(&self, now_unix: i64) -> Option<&'static str> {
        if let Some(reason) = self.family_blocked_reason(now_unix) {
            return Some(reason);
        }
        if self.family_session_launch_verdict(now_unix) == Some(GateVerdict::AppNotAllowed) {
            return GateVerdict::AppNotAllowed.reason();
        }
        None
    }

    /// Install (or clear) the family-limits gate. `offset_min`
    /// is the local fixed offset the gate's date/hour are in.
    /// Installing a gate clears any recorded load error.
    pub fn set_family_gate(&mut self, gate: Option<FamilyGate>, offset_min: i32) {
        self.family_gate = gate;
        self.family_gate_error = None;
        // Clamp to real timezone offsets (-12h..=+14h): an
        // absurd offset (CLI/env) would shift the gate's
        // civil date/hour by days and evaluate bedtime /
        // screen-time against the wrong day.
        self.family_offset_min = offset_min.clamp(-12 * 60, 14 * 60);
    }

    /// Record that an explicitly configured gate file failed
    /// to load (corrupt/unreadable). Verdicts then fail
    /// closed as corrupt-state until a gate loads cleanly;
    /// the child identity inside a corrupt file is unknowable,
    /// so the block is not scoped to one account.
    pub fn set_family_gate_load_error(&mut self, error: Option<String>, offset_min: i32) {
        self.family_gate = None;
        self.family_gate_error = error;
        // Clamp to real timezone offsets (-12h..=+14h): an
        // absurd offset (CLI/env) would shift the gate's
        // civil date/hour by days and evaluate bedtime /
        // screen-time against the wrong day.
        self.family_offset_min = offset_min.clamp(-12 * 60, 14 * 60);
    }

    pub fn family_gate_error(&self) -> Option<&str> {
        self.family_gate_error.as_deref()
    }

    pub fn family_gate(&self) -> Option<&FamilyGate> {
        self.family_gate.as_ref()
    }

    /// Gate verdict for the selected user at `now_unix`, or
    /// `None` when no gate is installed / no user is selected.
    pub fn family_verdict(&self, now_unix: i64) -> Option<GateVerdict> {
        if self.family_gate_error.is_some() {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        }
        let gate = self.family_gate.as_ref()?;
        let user = self.current_user()?;
        let local = crate::time::civil_from_unix(now_unix, self.family_offset_min);
        let date = format!("{:04}-{:02}-{:02}", local.year, local.month, local.day);
        Some(gate.evaluate_at(
            &user.username,
            &date,
            local.hour as u8,
            now_unix,
            Some(crabby_auth::family_gate::MAX_FAMILY_GATE_AGE_SECS),
        ))
    }

    /// Launch verdict for exactly `app` for the selected user:
    /// the gate snapshot passes/refuses only the identity it
    /// checked; any other app is `UnknownApp` (allowlist not
    /// consulted for it) and fails closed for launch. `None`
    /// when no gate is installed and none failed to load.
    pub fn family_launch_verdict(&self, now_unix: i64, app: &str) -> Option<GateVerdict> {
        if self.family_gate_error.is_some() {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        }
        let gate = self.family_gate.as_ref()?;
        let user = self.current_user()?;
        let local = crate::time::civil_from_unix(now_unix, self.family_offset_min);
        let date = format!("{:04}-{:02}-{:02}", local.year, local.month, local.day);
        Some(gate.evaluate_launch_at(
            &user.username,
            &date,
            local.hour as u8,
            app,
            now_unix,
            Some(crabby_auth::family_gate::MAX_FAMILY_GATE_AGE_SECS),
        ))
    }

    /// Launch verdict for the selected desktop session, using
    /// its real session id as the identity being launched.
    /// Only an exact `app-not-allowed` refusal of that id
    /// blocks sign-in (see `submit`): allowed-apps entries
    /// are usually app names, not session ids, so an
    /// `UnknownApp` here means "this snapshot checked a
    /// different identity", not "this session is refused" —
    /// blocking sign-in on it would over-block every account
    /// whenever any app was refused.
    pub fn family_session_launch_verdict(&self, now_unix: i64) -> Option<GateVerdict> {
        let session_id = self.current_session()?.id.clone();
        self.family_launch_verdict(now_unix, &session_id)
    }

    /// Human reason when launching exactly `app` is refused
    /// for the selected user (exact refusal, session-level
    /// block, corrupt state, or unchecked identity).
    pub fn family_launch_blocked_reason(&self, now_unix: i64, app: &str) -> Option<&'static str> {
        self.family_launch_verdict(now_unix, app)
            .filter(|v| v.blocks_launch())
            .and_then(|v| v.reason())
    }

    /// Human reason when family limits currently refuse the
    /// selected user, for the announcement/status line.
    pub fn family_blocked_reason(&self, now_unix: i64) -> Option<&'static str> {
        self.family_verdict(now_unix)
            .filter(|v| v.blocks_login())
            .and_then(|v| v.reason())
    }

    pub fn current_user(&self) -> Option<&LoginUser> {
        self.users.get(self.selected_user)
    }
    pub fn current_session(&self) -> Option<&DesktopSession> {
        self.sessions.get(self.selected_session)
    }

    pub fn select_user(&mut self, index: usize) -> bool {
        if index >= self.users.len() || index == self.selected_user {
            return false;
        }
        self.selected_user = index;
        self.entry_clear();
        self.phase = GreeterPhase::Greeter;
        if let Some(u) = self.current_user() {
            self.announcement = format!(
                "Signing in as {}. Enter your password.",
                crate::shell::sanitize_display_text(&u.display_name, 64)
            );
        }
        true
    }

    pub fn select_session(&mut self, index: usize) -> bool {
        if index >= self.sessions.len() || index == self.selected_session {
            return false;
        }
        self.selected_session = index;
        // A session change must not carry a typed entry across,
        // and (like a user change) ends any demo signed-in state.
        self.entry_clear();
        self.phase = GreeterPhase::Greeter;
        if let Some(s) = self.current_session() {
            self.announcement = format!(
                "Session: {} ({}).",
                crate::shell::sanitize_display_text(&s.name, 64),
                s.kind.label()
            );
        }
        true
    }

    fn lockout_mut(&mut self, username: &str) -> &mut LockoutState {
        if let Some(pos) = self.lockouts.iter().position(|(id, _)| id == username) {
            &mut self.lockouts[pos].1
        } else {
            self.lockouts
                .push((username.to_string(), LockoutState::default()));
            &mut self.lockouts.last_mut().expect("just pushed").1
        }
    }

    pub fn lockout_state(&self, username: &str) -> LockoutState {
        self.lockouts
            .iter()
            .find(|(id, _)| id == username)
            .map(|(_, s)| *s)
            .unwrap_or_default()
    }

    pub fn current_lockout(&self) -> LockoutState {
        match self.current_user() {
            Some(u) => self.lockout_state(&u.username.clone()),
            None => LockoutState::default(),
        }
    }

    /// Current wrong-attempt feedback for the selected user.
    pub fn feedback(&self, now_unix: i64) -> EntryFeedback {
        let state = self.current_lockout();
        let remaining = state.remaining_secs(now_unix);
        if remaining > 0 {
            return EntryFeedback::LockedOut {
                remaining_secs: remaining,
            };
        }
        if state.consecutive_failures == 0 {
            return EntryFeedback::Ready;
        }
        EntryFeedback::WrongEntry {
            failures: state.consecutive_failures,
            // The lockout delay clamps free_attempts to 100;
            // feedback must not promise more than that.
            attempts_before_lockout: self
                .policy
                .free_attempts
                .min(100)
                .saturating_add(1)
                .saturating_sub(state.consecutive_failures),
        }
    }

    pub fn submit(&mut self, auth: &mut dyn LoginAuthenticator, now_unix: i64) -> SubmitResult {
        if self.secure_entry.is_some() {
            // greetd mode relays answers itself; the length-only
            // path must never see (or keep) a real secret.
            self.entry_clear();
            self.announcement = "Sign-in is handled by greetd in this mode.".into();
            return SubmitResult::BackendUnavailable;
        }
        let Some(username) = self.current_user().map(|u| u.username.clone()) else {
            // Nothing may stay entered with nobody to submit to.
            self.entry_clear();
            return SubmitResult::NoUserSelected;
        };
        if self.phase == GreeterPhase::SignedInDemo {
            self.entry_clear();
            return SubmitResult::AlreadySignedInDemo;
        }
        // Family limits refuse before lockout/authenticator:
        // not a wrong credential, so no penalty, and the entry
        // is cleared rather than left sitting in the field.
        if let Some(reason) = self.family_blocked_reason(now_unix) {
            self.entry_clear();
            self.announcement = format!("{reason} Preview only: does not log you in.");
            return SubmitResult::FamilyBlocked { reason };
        }
        // App-identity threading: if the gate snapshot
        // refused exactly the selected session's id, that
        // launch is refused here. A refusal of some other
        // app (or an unchecked identity) does not block
        // sign-in; see `family_session_launch_verdict`.
        if self.family_session_launch_verdict(now_unix) == Some(GateVerdict::AppNotAllowed) {
            let reason = GateVerdict::AppNotAllowed
                .reason()
                .expect("app refusal has a reason");
            self.entry_clear();
            self.announcement = format!("{reason} Preview only: does not log you in.");
            return SubmitResult::FamilyBlocked { reason };
        }
        let Some(session_id) = self.current_session().map(|s| s.id.clone()) else {
            // No session selected is not a sign-in target; an
            // empty session id must not reach the authenticator,
            // and it is not a credential failure (no lockout).
            self.entry_clear();
            self.announcement = "No desktop session is available to sign into.".into();
            return SubmitResult::NoSessionSelected;
        };
        let remaining = self.lockout_state(&username).remaining_secs(now_unix);
        if remaining > 0 {
            // A credential typed during lockout must not sit
            // in the field until the lockout expires.
            self.entry_clear();
            self.announcement = format!(
                "Too many attempts. Try again in {}.",
                crate::time::format_countdown(remaining)
            );
            return SubmitResult::LockedOut {
                remaining_secs: remaining,
            };
        }
        if !self.entry.is_submittable() {
            self.announcement = format!("Enter at least {} characters.", self.entry.kind.min_len());
            return SubmitResult::EntryTooShort;
        }
        let outcome = auth.verify(&AuthContext {
            user_id: &username,
            session_id: Some(&session_id),
            kind: self.entry.kind,
            entry_len: self.entry.len(),
        });
        self.entry_clear(); // cleared on every submit path
        match outcome {
            AuthOutcome::Accepted => {
                self.lockout_mut(&username).record_success();
                self.phase = GreeterPhase::SignedInDemo;
                self.announcement =
                    "Preview only: does not log you in. Demo stub accepted the entry.".into();
                SubmitResult::AcceptedDemo
            }
            AuthOutcome::Rejected => {
                let policy = self.policy;
                let state = self.lockout_mut(&username);
                let lockout_secs = state.record_failure(&policy, now_unix);
                let failures = state.consecutive_failures;
                self.announcement = if lockout_secs > 0 {
                    format!(
                        "Incorrect {}. Try again in {}.",
                        self.entry.kind.label(),
                        crate::time::format_countdown(lockout_secs)
                    )
                } else {
                    format!("Incorrect {}. Try again.", self.entry.kind.label())
                };
                SubmitResult::Rejected {
                    failures,
                    lockout_secs,
                }
            }
            AuthOutcome::BackendUnavailable => {
                self.announcement =
                    "Preview only: does not log you in. No authentication backend is wired up."
                        .into();
                SubmitResult::BackendUnavailable
            }
        }
    }

    /// Back to the greeter (demo flow only).
    pub fn sign_out_demo(&mut self) {
        self.phase = GreeterPhase::Greeter;
        self.entry_clear();
        self.announcement = "Sign in. Choose a user and enter your password.".into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller() -> GreeterController {
        GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        )
    }

    struct RejectAuth;
    impl LoginAuthenticator for RejectAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            AuthOutcome::Rejected
        }
        fn backend_label(&self) -> &'static str {
            "test reject"
        }
    }

    fn type_pw(c: &mut GreeterController, s: &str) {
        for ch in s.chars() {
            assert!(c.entry.push(ch));
        }
    }

    #[test]
    fn entry_is_length_only_and_kind_rules_apply() {
        let mut e = CredentialEntry::new(CredentialKind::Pin);
        assert!(!e.push('a'));
        for c in "123".chars() {
            assert!(e.push(c));
        }
        assert!(!e.is_submittable());
        assert!(e.push('4') && e.is_submittable());
        e.set_kind(CredentialKind::Password);
        assert_eq!(e.len(), 0, "kind switch clears");
        assert!(e.push('x') && e.push(' '));
        assert!(!e.push('\n'));
        let mut pin = CredentialEntry::new(CredentialKind::Pin);
        for _ in 0..20 {
            pin.push('9');
        }
        assert_eq!(pin.len(), CredentialKind::Pin.max_len());
    }

    #[test]
    fn lockout_backoff_and_per_user_isolation() {
        let policy = LockoutPolicy::default();
        assert_eq!(policy.delay_after(3), 0);
        assert_eq!(policy.delay_after(4), 5);
        assert_eq!(policy.delay_after(5), 10);
        assert_eq!(policy.delay_after(10), 300);
        assert_eq!(policy.delay_after(50), 300);

        let mut c = controller();
        let mut auth = RejectAuth;
        let t0 = 1_000_000;
        for i in 0..4 {
            type_pw(&mut c, "secret");
            let r = c.submit(&mut auth, t0 + i);
            if i < 3 {
                assert_eq!(
                    r,
                    SubmitResult::Rejected {
                        failures: (i + 1) as u32,
                        lockout_secs: 0
                    }
                );
            } else {
                assert_eq!(
                    r,
                    SubmitResult::Rejected {
                        failures: 4,
                        lockout_secs: 5
                    }
                );
            }
            assert_eq!(c.entry.len(), 0);
        }
        // During lockout: refused, no attempt consumed, no extension.
        type_pw(&mut c, "secret");
        assert_eq!(
            c.submit(&mut auth, t0 + 5),
            SubmitResult::LockedOut { remaining_secs: 3 }
        );
        assert_eq!(c.current_lockout().consecutive_failures, 4);
        // Switching user: clean counter there, preserved back here.
        assert!(c.select_user(1));
        assert_eq!(c.current_lockout().consecutive_failures, 0);
        assert!(c.select_user(0));
        assert_eq!(c.current_lockout().consecutive_failures, 4);
        // Demo success resets.
        let mut demo = DemoAuthenticator::new(false, "test stub");
        type_pw(&mut c, "secret");
        assert_eq!(c.submit(&mut demo, t0 + 100), SubmitResult::AcceptedDemo);
        assert_eq!(c.current_lockout(), LockoutState::default());
        assert_eq!(c.phase, GreeterPhase::SignedInDemo);
    }

    #[test]
    fn unavailable_backend_fails_closed_without_penalty() {
        let mut c = controller();
        let mut auth = UnavailableAuthenticator::new(
            "Preview only: does not log you in (no auth backend wired)",
        );
        assert!(auth.backend_label().contains("does not log you in"));
        for i in 0..6 {
            type_pw(&mut c, "secret");
            assert_eq!(
                c.submit(&mut auth, 2_000_000 + i),
                SubmitResult::BackendUnavailable
            );
        }
        assert_eq!(c.phase, GreeterPhase::Greeter);
        assert_eq!(c.current_lockout().consecutive_failures, 0);
    }

    #[test]
    fn session_switch_clears_entry() {
        let mut c = controller();
        type_pw(&mut c, "secret");
        assert!(c.select_session(1));
        assert_eq!(c.entry.len(), 0);
        assert!(!c.select_session(1));
        assert!(!c.select_session(99));
        assert_eq!(c.current_session().unwrap().kind, SessionKind::X11);
    }

    #[test]
    fn power_plan_confirm_never_executes() {
        let mut p = PowerMenu {
            phase: PowerPhase::Idle,
            other_sessions: 2,
            confirm_deadline_unix: None,
        };
        assert_eq!(p.confirm(), None, "nothing pending");
        p.request(PowerAction::ShutDown);
        assert!(p.warning().unwrap().contains("2 other"));
        let plan = p.confirm().unwrap();
        assert!(plan.contains("Not executed"));
        assert_eq!(
            p.phase,
            PowerPhase::PlannedNotExecuted(PowerAction::ShutDown)
        );
        p.request(PowerAction::Sleep);
        assert!(p.warning().is_none(), "sleep is not destructive");
        p.cancel();
        assert_eq!(p.phase, PowerPhase::Idle);
    }

    #[test]
    fn locale_picker_cycles_and_matches_lang() {
        let mut p = LocalePicker::default();
        assert_eq!(p.locale().code, "en_US.UTF-8");
        p.cycle_locale(true);
        assert_eq!(p.locale().code, "en_GB.UTF-8");
        p.cycle_locale(false);
        p.cycle_locale(false);
        assert_eq!(p.locale().code, "hi_IN.UTF-8", "wraps backwards");
        p.cycle_keyboard(true);
        assert_eq!(p.keyboard().code, "us-intl");
        assert_eq!(
            LocalePicker::from_lang("de_DE.UTF-8").locale().code,
            "de_DE.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("de_DE").locale().code,
            "de_DE.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("xx_YY.UTF-8").locale().code,
            "en_US.UTF-8"
        );
    }

    #[test]
    fn initials_and_accessibility() {
        let u = &sample_users()[0];
        assert_eq!(u.initials(), "RK");
        assert_eq!(sample_users()[1].initials(), "F");
        let mut a = AccessibilitySettings::default();
        assert_eq!(a.text_scale(), 1.0);
        a.large_text = true;
        assert_eq!(a.text_scale(), 1.25);
        assert!(a.active_count() >= 2);
    }
}

#[cfg(test)]
mod feedback_tests {
    use super::*;

    #[test]
    fn shake_is_zero_for_reduce_motion_and_after_animation() {
        assert_eq!(shake_offset_ms(0, true), 0.0);
        assert_eq!(shake_offset_ms(90, true), 0.0);
        assert_eq!(shake_offset_ms(360, false), 0.0);
        assert_eq!(shake_offset_ms(10_000, false), 0.0);
        // Mid-animation it actually moves, and decays.
        assert!(shake_offset_ms(30, false).abs() > 1.0);
        assert!(shake_offset_ms(300, false).abs() < shake_offset_ms(30, false).abs());
    }

    #[test]
    fn caps_hint_only_for_password_entry() {
        assert_eq!(
            caps_lock_hint(true, CredentialKind::Password),
            Some("Caps Lock is on")
        );
        assert_eq!(caps_lock_hint(true, CredentialKind::Pin), None);
        assert_eq!(caps_lock_hint(false, CredentialKind::Password), None);
    }
}

#[cfg(test)]
mod feedback_controller_tests {
    use super::*;

    #[test]
    fn feedback_tracks_failures_then_lockout() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        assert_eq!(c.feedback(1_000), EntryFeedback::Ready);
        let mut auth = DemoAuthenticator::new(true, "demo");
        for c_ in "password".chars() {
            c.entry.push(c_);
        }
        c.submit(&mut auth, 1_000);
        assert_eq!(
            c.feedback(1_000),
            EntryFeedback::WrongEntry {
                failures: 1,
                attempts_before_lockout: 3
            }
        );
        for i in 0..3 {
            for c_ in "password".chars() {
                c.entry.push(c_);
            }
            c.submit(&mut auth, 1_001 + i);
        }
        assert!(matches!(c.feedback(1_004), EntryFeedback::LockedOut { .. }));
        // Switching user does not carry the feedback across.
        assert!(c.select_user(1));
        assert_eq!(c.feedback(1_004), EntryFeedback::Ready);
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;

    #[test]
    fn power_confirmation_expires() {
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::Restart, 1_000);
        assert!(!p.confirmation_expired(1_000 + POWER_CONFIRM_TIMEOUT_SECS));
        assert!(p.confirm_at(1_000 + POWER_CONFIRM_TIMEOUT_SECS).is_some());
        p.request_at(PowerAction::ShutDown, 2_000);
        assert!(p.confirmation_expired(2_000 + POWER_CONFIRM_TIMEOUT_SECS + 1));
        assert_eq!(p.confirm_at(2_100), None, "stale dialog plans nothing");
        assert_eq!(p.phase, PowerPhase::Idle);
        // Overflow deadline is already expired, never a
        // never-expiring confirmation (proof19).
        p.request_at(PowerAction::Sleep, i64::MAX - 1);
        assert_eq!(p.confirm_deadline_unix, Some(i64::MIN));
        assert_eq!(p.confirm_at(i64::MAX), None);
    }

    #[test]
    fn locale_picker_hostile_inputs() {
        assert_eq!(LocalePicker::from_lang("").locale().code, "en_US.UTF-8");
        assert_eq!(LocalePicker::from_lang("C").locale().code, "en_US.UTF-8");
        assert_eq!(
            LocalePicker::from_lang("POSIX").locale().code,
            "en_US.UTF-8"
        );
        assert_eq!(LocalePicker::from_lang("e").locale().code, "en_US.UTF-8");
        assert_eq!(LocalePicker::from_lang("en_G").locale().code, "en_US.UTF-8");
        assert_eq!(LocalePicker::from_lang("de").locale().code, "de_DE.UTF-8");
        assert_eq!(
            LocalePicker::from_lang("fr_FR@euro").locale().code,
            "fr_FR.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang(&"x".repeat(500)).locale().code,
            "en_US.UTF-8"
        );
        // Forged indexes cycle without overflow.
        let mut p = LocalePicker {
            locale: usize::MAX,
            keyboard: usize::MAX,
        };
        p.cycle_locale(true);
        p.cycle_keyboard(false);
        assert!(p.locale < LOCALES.len() && p.keyboard < KEYBOARDS.len());
    }

    #[test]
    fn submit_after_demo_sign_in_and_session_switch_reset() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut demo = DemoAuthenticator::new(false, "demo");
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(c.submit(&mut demo, 1_000), SubmitResult::AcceptedDemo);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(
            c.submit(&mut demo, 1_001),
            SubmitResult::AlreadySignedInDemo
        );
        assert_eq!(c.entry.len(), 0);
        // Session switch ends the demo signed-in state.
        assert!(c.select_session(1));
        assert_eq!(c.phase, GreeterPhase::Greeter);
    }
}

#[cfg(test)]
mod family_gate_tests {
    use super::*;

    // now = 0 at offset 0 is 1970-01-01 hour 0.
    fn gate(child: &str, date: &str, hour: u8, decision: &str, rest: &str) -> FamilyGate {
        parse_family_gate(&format!(
            "crabby-family-gate 1\nchild\t{child}\ndate\t{date}\nhour\t{hour}\n\
             decision\t{decision}\n{rest}"
        ))
        .unwrap()
    }

    fn fresh(decision: &str, rest: &str) -> FamilyGate {
        gate("roshan", "1970-01-01", 0, decision, rest)
    }

    struct PanicAuth;
    impl LoginAuthenticator for PanicAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            panic!("authenticator must not be consulted when family-blocked")
        }
        fn backend_label(&self) -> &'static str {
            "panic"
        }
    }

    fn controller_with(gate: Option<FamilyGate>) -> GreeterController {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        c.set_family_gate(gate, 0);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        c
    }

    #[test]
    fn blocked_refuses_with_reason_and_no_penalty() {
        for (decision, rest, needle) in [
            (
                "bedtime",
                "remaining-mins\tnone\ncategory\tnone\n",
                "bedtime",
            ),
            (
                "screen-time-exhausted",
                "remaining-mins\tnone\ncategory\tnone\n",
                "Screen time",
            ),
            (
                "category-blocked",
                "remaining-mins\tnone\ncategory\tgames\n",
                "category",
            ),
        ] {
            let mut c = controller_with(Some(fresh(decision, rest)));
            let reason = c.family_blocked_reason(0).expect("blocked state exposed");
            assert!(reason.contains(needle), "{reason}");
            let result = c.submit(&mut PanicAuth, 0);
            assert_eq!(result, SubmitResult::FamilyBlocked { reason });
            assert!(c.announcement.contains(needle));
            assert!(c.announcement.contains("does not log you in"));
            assert_eq!(c.entry.len(), 0, "entry cleared");
            assert_eq!(c.current_lockout().consecutive_failures, 0, "no penalty");
            assert_eq!(c.phase, GreeterPhase::Greeter);
        }
    }

    #[test]
    fn stale_blocking_fails_closed() {
        let stale = gate(
            "roshan",
            "1969-12-31",
            23,
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(stale));
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
    }

    #[test]
    fn allowed_stale_allowed_no_gate_and_other_child_unchanged() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        // Fresh allowed, with and without remaining minutes.
        for rest in [
            "remaining-mins\t30\ncategory\tnone\n",
            "remaining-mins\tnone\ncategory\tnone\n",
        ] {
            let mut c = controller_with(Some(fresh("allowed", rest)));
            assert_eq!(c.family_blocked_reason(0), None);
            assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        }
        // Stale allowed does not block.
        let stale = gate(
            "roshan",
            "1969-12-31",
            23,
            "allowed",
            "remaining-mins\t30\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(stale));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        // No gate at all.
        let mut c = controller_with(None);
        assert_eq!(c.family_verdict(0), None);
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        // Gate for a different child, and no-profile for this one.
        let other = gate(
            "family",
            "1970-01-01",
            0,
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(other));
        assert_eq!(c.family_verdict(0), Some(GateVerdict::NoProfile));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        let mut c = controller_with(Some(fresh(
            "no-profile",
            "remaining-mins\tnone\ncategory\tnone\n",
        )));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }

    #[test]
    fn switching_user_leaves_the_block_behind() {
        let mut c = controller_with(Some(fresh(
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        )));
        assert!(c.family_blocked_reason(0).is_some());
        assert!(c.select_user(1)); // family, not the gated child
        assert_eq!(c.family_blocked_reason(0), None);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }
    fn v3_gate(decision: &str, app: &str) -> FamilyGate {
        parse_family_gate(&format!(
            "crabby-family-gate 3\nchild\troshan\ndate\t1970-01-01\nhour\t0\n\
             decision\t{decision}\nremaining-mins\tnone\ncategory\tnone\n\
             app\t{app}\nwriter-pid\t4242\nupdated-epoch-secs\t0\n"
        ))
        .unwrap()
    }

    #[test]
    fn app_identity_threads_through_login_seam() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        // Allowed checked app passes its launch verdict;
        // unchecked apps fail closed for launch only.
        let mut c = controller_with(Some(v3_gate("allowed", "Paint")));
        assert!(matches!(
            c.family_launch_verdict(0, "Paint"),
            Some(GateVerdict::Allowed { .. })
        ));
        assert_eq!(
            c.family_launch_verdict(0, "Browser"),
            Some(GateVerdict::UnknownApp)
        );
        assert!(c.family_launch_blocked_reason(0, "Browser").is_some());
        assert_eq!(c.family_launch_blocked_reason(0, "Paint"), None);
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);

        // A refused app that is not the selected session does
        // not block sign-in, but its exact launch is refused.
        let mut c = controller_with(Some(v3_gate("app-not-allowed", "Browser")));
        assert_eq!(
            c.family_launch_verdict(0, "Browser"),
            Some(GateVerdict::AppNotAllowed)
        );
        assert_eq!(c.family_blocked_reason(0), None);
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);

        // Refusing exactly the selected session id
        // (sample session 0 is `crabby-shell`) blocks sign-in
        // before the authenticator, with no penalty.
        let mut c = controller_with(Some(v3_gate("app-not-allowed", "crabby-shell")));
        assert_eq!(
            c.family_session_launch_verdict(0),
            Some(GateVerdict::AppNotAllowed)
        );
        let result = c.submit(&mut PanicAuth, 0);
        assert!(matches!(result, SubmitResult::FamilyBlocked { .. }));
        assert!(c.announcement.contains("allowed-apps"));
        assert_eq!(c.current_lockout().consecutive_failures, 0);

        // Corrupt-state gate and a failed gate load both fail
        // closed for sign-in and launch.
        let mut c = controller_with(Some(v3_gate("corrupt-state", "Paint")));
        assert!(c
            .family_blocked_reason(0)
            .unwrap()
            .contains("could not be read"));
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
        let mut c = controller_with(None);
        c.set_family_gate_load_error(Some("bad header".into()), 0);
        assert_eq!(
            c.family_verdict(0),
            Some(GateVerdict::Blocked(GateDecision::CorruptState))
        );
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
        // A clean gate install clears the load error.
        c.set_family_gate(Some(v3_gate("allowed", "Paint")), 0);
        assert_eq!(c.family_gate_error(), None);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }
}

#[cfg(test)]
mod hostile_submit_tests {
    use super::*;

    #[test]
    fn debug_never_leaks_session_exec() {
        let s = DesktopSession {
            id: "x".into(),
            name: "X".into(),
            kind: SessionKind::Wayland,
            exec: "run --token=secret-exec-value".into(),
            source: "/usr/share/wayland-sessions/x.desktop".into(),
        };
        assert!(!format!("{s:?}").contains("secret-exec-value"));
    }

    #[test]
    fn locked_out_and_no_user_submits_clear_entry() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut reject = DemoAuthenticator::new(true, "demo");
        for i in 0..4 {
            for ch in "secret".chars() {
                c.entry.push(ch);
            }
            c.submit(&mut reject, 1_000 + i);
        }
        // Locked out now: a typed entry submitted during the
        // lockout must not sit in the field until it expires.
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert!(matches!(
            c.submit(&mut reject, 1_004),
            SubmitResult::LockedOut { .. }
        ));
        assert_eq!(c.entry.len(), 0, "locked-out submit clears the entry");
        // No user selected: same, nothing is left entered.
        let mut empty = GreeterController::new(vec![], sample_sessions(), "s".into(), "s".into());
        for ch in "secret".chars() {
            empty.entry.push(ch);
        }
        assert_eq!(
            empty.submit(&mut reject, 1_000),
            SubmitResult::NoUserSelected
        );
        assert_eq!(empty.entry.len(), 0);
    }

    #[test]
    fn secure_entry_wipe_cap_and_greetd_routing() {
        let mut e = SecureEntry::new();
        for c in "hunter2".chars() {
            assert!(e.push(CredentialKind::Password, c));
        }
        assert!(!format!("{e:?}").contains("hunter"));
        assert!(e.backspace());
        assert!(e.spare_is_zeroed());
        assert_eq!(e.take_string(), "hunter");
        assert!(e.is_empty() && e.spare_is_zeroed());
        let mut pin = SecureEntry::new();
        assert!(!pin.push(CredentialKind::Pin, 'x'));
        for _ in 0..12 {
            assert!(pin.push(CredentialKind::Pin, '9'));
        }
        assert!(!pin.push(CredentialKind::Pin, '9'), "cap enforced");

        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        assert!(!c.secure_entry_enabled());
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(c.entry.len(), 7);
        assert_eq!(c.secure_entry().unwrap().as_str(), "hunter2");
        // User switch wipes; length-only submit refuses + wipes.
        assert!(c.select_user(1));
        assert_eq!(c.entry.len(), 0);
        assert!(c.secure_entry().unwrap().is_empty());
        for ch in "hunter2".chars() {
            c.entry_push(ch);
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::BackendUnavailable);
        assert!(c.secure_entry().unwrap().is_empty());
        // Lockout recording for greetd outcomes.
        let (failures, _) = c.note_auth_failure("family", 100);
        assert_eq!(failures, 1);
        c.note_auth_success("family");
        assert_eq!(c.lockout_state("family").consecutive_failures, 0);
    }

    #[test]
    fn proof5_lockout_recording_bounded_to_known_users() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        for i in 0..600 {
            c.note_auth_failure(&format!("ghost{i}"), 100);
        }
        assert_eq!(
            c.lockout_state("ghost599").consecutive_failures,
            0,
            "unknown usernames must not grow lockout state"
        );
        let (failures, _) = c.note_auth_failure("roshan", 100);
        assert_eq!(failures, 1);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn select_announcements_are_sanitised() {
        let users = vec![
            LoginUser::new("a", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("b", "Evil\u{202e}\u{1b}[31m", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession::sample("s1", "One", SessionKind::Wayland),
            DesktopSession::sample("s2", "Evil\u{202e}Session", SessionKind::Wayland),
        ];
        let mut c = GreeterController::new(users, sessions, "test".into(), "test".into());
        assert!(c.select_user(1));
        assert!(!c.announcement.contains('\u{202e}') && !c.announcement.contains('\u{1b}'));
        assert!(c.select_session(1));
        assert!(!c.announcement.contains('\u{202e}'));
    }
    #[test]
    fn entry_set_kind_clears_mirror_and_secure() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "test".into(),
            "test".into(),
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            c.entry_push(ch);
        }
        c.entry_set_kind(CredentialKind::Pin);
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.secure_entry.as_ref().map(|e| e.char_len()), Some(0));
    }
    #[test]
    fn family_offset_is_clamped_to_real_timezones() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "test".into(),
            "test".into(),
        );
        c.set_family_gate(None, i32::MAX);
        assert_eq!(c.family_offset_min, 14 * 60);
        c.set_family_gate_load_error(Some("x".into()), i32::MIN);
        assert_eq!(c.family_offset_min, -12 * 60);
    }
    #[test]
    fn initials_skip_format_and_combining_leaders() {
        let u = LoginUser::new("alice", "\u{202e}Alice Smith", 1000, "/bin/bash", "", false);
        assert_eq!(u.initials(), "AS");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_deadline_bearing_confirmation_cannot_use_confirm() {
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::ShutDown, 1_000);
        // confirm() has no clock: it must not bypass the deadline.
        assert_eq!(p.confirm(), None);
        // Main (proof70) semantics: the refused clock-less
        // confirm leaves the dialog pending for confirm_at.
        assert_eq!(p.phase, PowerPhase::Confirming(PowerAction::ShutDown));
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_secure_entry_power_deadline_feedback_and_no_session() {
        let mut e = SecureEntry::new();
        for c in [
            '\u{a0}', '\u{ad}', '\u{61c}', '\u{180e}', '\u{2065}', '\u{206a}', '\u{2800}',
            '\u{17b4}', '\u{ffa0}', '\u{fe0f}',
        ] {
            assert!(
                !e.push(CredentialKind::Password, c),
                "{c:?} must match CredentialEntry refusal"
            );
        }
        assert!(e.is_empty());
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::ShutDown, 1_000);
        assert_eq!(
            p.confirm(),
            None,
            "confirm() must not bypass a recorded deadline"
        );
        assert!(p.confirm_at(1_010).is_some());
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        c.policy.free_attempts = u32::MAX;
        c.note_auth_failure("roshan", 1_000);
        match c.feedback(1_000) {
            EntryFeedback::WrongEntry {
                attempts_before_lockout,
                ..
            } => assert!(attempts_before_lockout <= 101, "{attempts_before_lockout}"),
            other => panic!("{other:?}"),
        }
        let mut c = GreeterController::new(sample_users(), Vec::new(), "s".into(), "s".into());
        for ch in "hunter2!".chars() {
            assert!(c.entry_push(ch));
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(
            c.submit(&mut demo, 1_000),
            SubmitResult::NoSessionSelected,
            "no session selected is not a sign-in"
        );
        assert!(c.entry.is_empty());
    }
}

#[cfg(test)]
mod proof154_tests {
    use super::*;

    #[test]
    fn proof154_from_lang_exact_grammar() {
        // Canonical LANG shapes still match.
        for (lang, code) in [
            ("de_DE.UTF-8", "de_DE.UTF-8"),
            ("de_DE", "de_DE.UTF-8"),
            ("de", "de_DE.UTF-8"),
            ("fr_FR@euro", "fr_FR.UTF-8"),
            ("de_DE.UTF-8@euro", "de_DE.UTF-8"),
            ("C", "en_US.UTF-8"),
            ("POSIX", "en_US.UTF-8"),
        ] {
            assert_eq!(
                LocalePicker::from_lang(lang).locale().code,
                code,
                "{lang:?}"
            );
        }
        // Padded, format-spoofed or junk-suffixed values are
        // not repaired into a locale nobody configured.
        for lang in [
            " de_DE.UTF-8",
            "de_DE.UTF-8 ",
            "de_DE.UTF-8\n",
            "\u{a0}de_DE",
            "de\u{200b}_DE",
            "de_DE@!!!",
            "de_DE.",
            "de@",
            "de.",
            "de_DE.UTF-8.junk",
            "de_DE .UTF-8",
            "de_DE@euro@x",
            "de_DE@euro.UTF-8",
            "de_DE..UTF-8",
        ] {
            assert_eq!(
                LocalePicker::from_lang(lang).locale().code,
                "en_US.UTF-8",
                "{lang:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_submit_without_session_is_not_credential_failure() {
        let mut c = GreeterController::new(sample_users(), vec![], "s".into(), "s".into());
        for ch in "secret".chars() {
            c.entry_push(ch);
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 1_000), SubmitResult::NoSessionSelected);
        assert_eq!(
            c.current_lockout().consecutive_failures,
            0,
            "no-session consumed lockout"
        );
        assert_eq!(c.phase, GreeterPhase::Greeter);
    }
    #[test]
    fn proof7_lockout_feedback_clamps_free_attempts() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        c.policy.free_attempts = u32::MAX;
        let user = c.current_user().unwrap().username.clone();
        c.note_auth_failure(&user, 1_000);
        match c.feedback(1_000) {
            EntryFeedback::WrongEntry {
                attempts_before_lockout,
                ..
            } => {
                assert!(
                    attempts_before_lockout <= 100,
                    "claimed {attempts_before_lockout} free attempts"
                );
            }
            other => panic!("expected WrongEntry, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_deadline_less_confirmation_cannot_confirm_at_any_time() {
        let mut p = PowerMenu::default();
        p.request(PowerAction::ShutDown);
        assert_eq!(
            p.confirm_at(i64::MAX),
            None,
            "no-deadline dialog confirmed at i64::MAX"
        );
        assert_eq!(p.phase, PowerPhase::Idle);
    }
    #[test]
    fn proof14_forged_locale_index_and_junk_lang_fall_back() {
        let p = LocalePicker {
            locale: 999,
            keyboard: 999,
        };
        assert_eq!(p.locale().code, LocalePicker::default().locale().code);
        assert_eq!(p.keyboard().code, LocalePicker::default().keyboard().code);
        for lang in [
            "de_DE.UTF-8;evil",
            "de@anything",
            " de_DE ",
            "de_DE@euro;junk",
        ] {
            assert_eq!(
                LocalePicker::from_lang(lang).locale().code,
                LocalePicker::default().locale().code,
                "{lang:?} repaired into a locale"
            );
        }
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_secure_entry_refuses_invisible_format_chars() {
        for c in [
            '\u{ad}',
            '\u{61c}',
            '\u{180e}',
            '\u{fe0f}',
            '\u{34f}',
            '\u{17b4}',
            '\u{e0061}',
        ] {
            let mut e = SecureEntry::new();
            assert!(
                !e.push(CredentialKind::Password, c) && e.char_len() == 0,
                "invisible U+{:04X} accepted into secure entry",
                c as u32
            );
        }
    }

    #[test]
    fn proof16_forged_picker_index_cycles_from_default_not_modulo() {
        // locale()/keyboard() fall back to the default for a
        // forged index (proof14); cycling must step from that
        // default, not adopt the forged index modulo the list.
        let mut p = LocalePicker {
            locale: 7,
            keyboard: usize::MAX,
        };
        p.cycle_locale(true);
        assert_eq!(p.locale, 1, "forged locale index adopted modulo");
        p.cycle_keyboard(true);
        assert_eq!(p.keyboard, 1, "forged keyboard index adopted modulo");
        let mut q = LocalePicker {
            locale: 7,
            keyboard: usize::MAX,
        };
        q.cycle_locale(false);
        assert_eq!(
            q.locale,
            LOCALES.len() - 1,
            "backward step not from default"
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_secure_entry_refuses_extra_invisible_chars() {
        // The display sanitiser strips these invisible /
        // filler characters; a masked credential must not
        // accept what the screen cannot show either.
        let mut accepted = Vec::new();
        for cp in [
            0x180b, 0x180c, 0x180d, 0xfff9, 0xfffa, 0xfffb, 0x1bca0, 0x1d173, 0x13430, 0xfffc,
            0x115f, 0x1160, 0x3164, 0xffa0, 0x2800,
        ] {
            let c = char::from_u32(cp).unwrap();
            let mut e = SecureEntry::new();
            if e.push(CredentialKind::Password, c) || e.char_len() != 0 {
                accepted.push(cp);
            }
        }
        assert!(
            accepted.is_empty(),
            "invisible chars accepted into secure entry: {accepted:04x?}"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_power_confirm_clock_backwards_or_overflow_refuses() {
        // Confirming at a time before the request (clock
        // stepped back) cannot prove freshness.
        let mut menu = PowerMenu::default();
        menu.request_at(PowerAction::ShutDown, 1_000_000);
        assert_eq!(menu.confirm_at(500_000), None);
        // A request near i64::MAX saturates the deadline to
        // "never expires" instead of refusing.
        let mut menu = PowerMenu::default();
        menu.request_at(PowerAction::ShutDown, i64::MAX - 1);
        assert_eq!(menu.confirm_at(i64::MAX), None);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_spoof_ranges_refused_in_entry() {
        for c in ['\u{fff0}', '\u{e0000}', '\u{e0080}'] {
            let mut e = SecureEntry::new();
            assert!(
                !e.push(CredentialKind::Password, c),
                "invisible {c:?} accepted into masked entry"
            );
        }
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_entry_push_refused_after_sign_in_or_no_user() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        c.enable_secure_entry();
        c.phase = GreeterPhase::SignedInDemo;
        assert!(!c.entry_push('x'), "secret accepted after sign-in");
        assert_eq!(c.entry.len(), 0);
        let mut empty =
            GreeterController::new(Vec::new(), sample_sessions(), "s".into(), "s".into());
        empty.enable_secure_entry();
        assert!(!empty.entry_push('x'), "secret accepted with no user");
        assert_eq!(empty.entry.len(), 0);
    }
}
