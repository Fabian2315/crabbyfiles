//! Family-limits gate seam: a small tab-separated verdict file
//! written by the family-controls side and consulted by the
//! login/lock previews before an authentication attempt.
//!
//! Format (fixed key order, tab-separated, trailing newline):
//!
//! ```text
//! crabby-family-gate 3
//! child\t<name>
//! date\tYYYY-MM-DD
//! hour\t<0-23>
//! decision\tallowed|bedtime|screen-time-exhausted|category-blocked|app-not-allowed|corrupt-state|no-profile
//! remaining-mins\t<N|none>
//! category\t<name|none>
//! app\t<name|none>
//! writer-pid\t<N>
//! updated-epoch-secs\t<N>
//! ```
//!
//! Version 2 stamps the writer pid and publish epoch so a
//! reader can tell a live, refreshed verdict from an artefact
//! left by a dead session (see [`FamilyGate::freshness_at`]).
//! Version 1 files (no stamp lines) still parse as legacy;
//! their freshness is unknowable and judged by date/hour only.
//! Version 3 adds the `app` line: the exact app identity the
//! writer checked against the child's allowed-apps list, or
//! `none` when no app identity was supplied (a session-level
//! verdict only). `app-not-allowed` requires a named app;
//! `corrupt-state` is the writer's fail-closed verdict for
//! unreadable family state, distinct from bedtime. The seam
//! is a per-app snapshot, not the allowlist itself (the list
//! can be far larger than this file): a launch reader whose
//! app differs from the checked `app` gets
//! [`GateVerdict::UnknownApp`] and must refuse/warn rather
//! than claim the allowlist was consulted for its app.
//!
//! The parser is strict on purpose: this file decides whether a
//! child may sign in, so anything the writer did not exactly
//! produce — reordered or extra keys, leading zeros, a remaining
//! allowance on a blocked decision, a category on a non-category
//! decision — is refused whole rather than interpreted.
//!
//! SECURITY BOUNDARY: consulting this file does not make the
//! previews log anyone in or lock any session (they still do
//! neither). It only lets the model refuse an attempt with the
//! family-limits reason. A stale blocking verdict fails closed
//! (see [`GateVerdict::blocks_login`]); a missing/unreadable
//! file is the caller's choice to treat as "no gate", which the
//! preview binaries do with a printed warning.

use std::io::Read;
use std::path::Path;

/// Gate files are a few hundred bytes; anything larger is
/// corrupt or forged and refused whole.
pub const MAX_FAMILY_GATE_BYTES: usize = 4096;
/// Child/category names are capped at 64 bytes, no control chars.
pub const MAX_GATE_NAME_BYTES: usize = 64;
/// App identities are capped at 96 bytes, matching the family
/// model's allowed-apps entry cap, no control characters.
/// The literal `none` is reserved for "no identity checked".
pub const MAX_GATE_APP_BYTES: usize = 96;

const HEADER_V1: &str = "crabby-family-gate 1";
const HEADER_V2: &str = "crabby-family-gate 2";
const HEADER_V3: &str = "crabby-family-gate 3";
/// How far ahead of the reader clock a stamp may be before it
/// is clock skew rather than a fresh verdict.
pub const MAX_GATE_CLOCK_SKEW_SECS: u64 = 120;
/// Age past which a stamped verdict is unrefreshed. The
/// session loop republishes at least every
/// [`GATE_REFRESH_SECS`], so this is several missed refreshes.
pub const MAX_FAMILY_GATE_AGE_SECS: u64 = 600;
/// Writer refresh cadence for an unchanged verdict.
pub const GATE_REFRESH_SECS: u64 = 120;
const KEYS: [&str; 6] = [
    "child",
    "date",
    "hour",
    "decision",
    "remaining-mins",
    "category",
];
const STAMP_KEYS: [&str; 2] = ["writer-pid", "updated-epoch-secs"];
const APP_KEYS: [&str; 1] = ["app"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDecision {
    Allowed,
    Bedtime,
    ScreenTimeExhausted,
    CategoryBlocked,
    /// The checked app is not on the child's non-empty
    /// allowed-apps list. App-scoped: it refuses that launch,
    /// not sign-in itself.
    AppNotAllowed,
    /// Family state exists but is corrupt/unreadable; the
    /// writer failed closed. Blocks sign-in and launch.
    CorruptState,
    NoProfile,
}

impl GateDecision {
    /// The exact token used in the seam file.
    pub fn as_str(self) -> &'static str {
        match self {
            GateDecision::Allowed => "allowed",
            GateDecision::Bedtime => "bedtime",
            GateDecision::ScreenTimeExhausted => "screen-time-exhausted",
            GateDecision::CategoryBlocked => "category-blocked",
            GateDecision::AppNotAllowed => "app-not-allowed",
            GateDecision::CorruptState => "corrupt-state",
            GateDecision::NoProfile => "no-profile",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "allowed" => GateDecision::Allowed,
            "bedtime" => GateDecision::Bedtime,
            "screen-time-exhausted" => GateDecision::ScreenTimeExhausted,
            "category-blocked" => GateDecision::CategoryBlocked,
            "app-not-allowed" => GateDecision::AppNotAllowed,
            "corrupt-state" => GateDecision::CorruptState,
            "no-profile" => GateDecision::NoProfile,
            _ => return None,
        })
    }

    /// True for decisions that refuse sign-in. `Allowed`,
    /// `NoProfile` (no family profile for this child) and the
    /// app-scoped `AppNotAllowed` do not: a child refused one
    /// app may still sign in and use an allowed one.
    pub fn is_blocking(self) -> bool {
        matches!(
            self,
            GateDecision::Bedtime
                | GateDecision::ScreenTimeExhausted
                | GateDecision::CategoryBlocked
                | GateDecision::CorruptState
        )
    }

    /// True for decisions that refuse launching the checked
    /// app: every sign-in block, plus `AppNotAllowed`.
    pub fn is_launch_blocking(self) -> bool {
        self.is_blocking() || self == GateDecision::AppNotAllowed
    }
}

/// One parsed gate file: the verdict for `child` at `date`/`hour`
/// (local civil time at the writer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyGate {
    pub child: String,
    /// `YYYY-MM-DD`.
    pub date: String,
    /// Local hour, 0..=23.
    pub hour: u8,
    pub decision: GateDecision,
    /// Screen-time minutes left. Only meaningful (and only
    /// present) for `Allowed`; `None` there means unlimited.
    pub remaining_mins: Option<u32>,
    /// Checked category name, when one was supplied; always
    /// present for `CategoryBlocked`.
    pub category: Option<String>,
    /// Checked app identity (v3 only; `None` for v1/v2 and
    /// for v3 session-level verdicts with no app supplied).
    /// Always present for `AppNotAllowed`.
    pub app: Option<String>,
    /// Publishing process (v2 only; `None` for legacy v1).
    pub writer_pid: Option<u32>,
    /// Publish time, epoch seconds (v2 only).
    pub updated_epoch_secs: Option<u64>,
}

/// Freshness of a stamped verdict at a reader instant.
/// Precedence: clock skew, then stale age, then writer-gone,
/// so an old artefact is stale even if its pid was reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateFreshness {
    /// Legacy v1 file: no stamp, freshness unknowable.
    Legacy,
    /// Stamped, within skew/age bounds, writer alive (or
    /// liveness unknowable on this platform).
    Live { age_secs: u64 },
    /// Stamped and within age bounds, but the writer process
    /// is gone: a one-shot snapshot, usable until it ages out.
    WriterGone { age_secs: u64 },
    /// Stamp is more than [`MAX_GATE_CLOCK_SKEW_SECS`] ahead
    /// of the reader clock: not a trustworthy "now".
    ClockSkew,
    /// Stamp is older than the caller's max age: the verdict
    /// has not been refreshed and must not be trusted fresh.
    StaleAge { age_secs: u64 },
}

impl GateFreshness {
    pub fn token(self) -> &'static str {
        match self {
            GateFreshness::Legacy => "legacy",
            GateFreshness::Live { .. } => "live",
            GateFreshness::WriterGone { .. } => "writer-gone",
            GateFreshness::ClockSkew => "clock-skew",
            GateFreshness::StaleAge { .. } => "stale-age",
        }
    }
    /// True when the stamp cannot support a fresh verdict.
    pub fn unrefreshed(self) -> bool {
        matches!(
            self,
            GateFreshness::ClockSkew | GateFreshness::StaleAge { .. }
        )
    }
}

/// The gate consulted for a specific child at a specific local
/// date/hour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateVerdict {
    /// Fresh `allowed` verdict.
    Allowed { remaining_mins: Option<u32> },
    /// Fresh blocking verdict.
    Blocked(GateDecision),
    /// The file is for this child but a different date/hour, so
    /// it no longer describes "now". `was_blocking` remembers
    /// whether the stale verdict refused sign-in.
    Stale { was_blocking: bool },
    /// The file is for a different child, or says this child
    /// has no family profile: family limits do not apply.
    NoProfile,
    /// Fresh `app-not-allowed` verdict for the checked app.
    /// Refuses that launch; never blocks sign-in by itself
    /// (a login seam blocks only when the identity it is
    /// about to launch is exactly the refused app).
    AppNotAllowed,
    /// Launch verdict only: the snapshot checked a different
    /// app (or no app at all, including legacy v1/v2), so the
    /// allowlist was never consulted for the requested app.
    /// Fail closed for launch; never blocks sign-in.
    UnknownApp,
}

impl GateVerdict {
    /// Fail-closed rule: a fresh block refuses, and so does a
    /// stale verdict that was blocking (the limits may still be
    /// in effect; only a fresh verdict can lift them). A stale
    /// `allowed`, a fresh `allowed` and `NoProfile` never block.
    pub fn blocks_login(self) -> bool {
        matches!(
            self,
            GateVerdict::Blocked(_) | GateVerdict::Stale { was_blocking: true }
        )
    }

    /// Fail-closed rule for launching one app, for verdicts
    /// from [`FamilyGate::evaluate_launch`]: a fresh block, an
    /// exact app refusal, an unchecked identity
    /// (`UnknownApp`), and a stale launch-blocking verdict
    /// all refuse the launch.
    pub fn blocks_launch(self) -> bool {
        matches!(
            self,
            GateVerdict::Blocked(_)
                | GateVerdict::AppNotAllowed
                | GateVerdict::UnknownApp
                | GateVerdict::Stale { was_blocking: true }
        )
    }

    /// Human reason for a blocking verdict, for the login/lock
    /// announcement. No child name: whoever is at the keyboard
    /// already selected the account.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            GateVerdict::Blocked(GateDecision::Bedtime) => {
                Some("It's bedtime. Family limits pause sign-in until morning.")
            }
            GateVerdict::Blocked(GateDecision::ScreenTimeExhausted) => {
                Some("Screen time is used up for today. Family limits pause sign-in.")
            }
            GateVerdict::Blocked(GateDecision::CategoryBlocked) => {
                Some("This category is blocked by family limits right now.")
            }
            GateVerdict::Blocked(GateDecision::CorruptState) => Some(
                "Family limits could not be read, so sign-in stays paused. \
                 Ask a parent to review the limits.",
            ),
            GateVerdict::AppNotAllowed => {
                Some("This app is not on the allowed-apps list for this account.")
            }
            GateVerdict::UnknownApp => Some(
                "Family limits have not checked this app, so it cannot launch yet. \
                 Ask a parent to review the allowed-apps list.",
            ),
            GateVerdict::Stale { was_blocking: true } => Some(
                "Family limits were in effect at the last check and have not been \
                 refreshed, so sign-in stays paused. Ask a parent to review the limits.",
            ),
            _ => None,
        }
    }
}

impl FamilyGate {
    /// Consult the gate for `child` at local `date`
    /// (`YYYY-MM-DD`) and `hour` (0..=23).
    /// Fields are public: a hand-built gate that could never
    /// have come from `parse_family_gate` (impossible date,
    /// hour past 23, remaining past a day, spoofed names,
    /// incoherent decision payloads) must fail closed, not
    /// evaluate as a fresh verdict.
    fn coherent(&self) -> bool {
        valid_name(&self.child)
            && valid_date(&self.date)
            && self.hour <= 23
            && self.remaining_mins.is_none_or(|n| n <= 1440)
            && (self.decision == GateDecision::Allowed || self.remaining_mins.is_none())
            && self.category.as_deref().is_none_or(valid_name)
            && (self.decision != GateDecision::CategoryBlocked || self.category.is_some())
            && self
                .app
                .as_deref()
                .is_none_or(|a| a != "none" && valid_app(a))
            && (self.decision != GateDecision::AppNotAllowed || self.app.is_some())
            && self.writer_pid.is_none_or(|pid| pid >= 1)
            && self.writer_pid.is_some() == self.updated_epoch_secs.is_some()
    }

    pub fn evaluate(&self, child: &str, date: &str, hour: u8) -> GateVerdict {
        if child != self.child {
            return GateVerdict::NoProfile;
        }
        if !self.coherent() {
            return GateVerdict::Stale { was_blocking: true };
        }
        if self.decision == GateDecision::NoProfile {
            return GateVerdict::NoProfile;
        }
        if date != self.date || hour != self.hour {
            return GateVerdict::Stale {
                was_blocking: self.decision.is_blocking(),
            };
        }
        match self.decision {
            GateDecision::Allowed => GateVerdict::Allowed {
                remaining_mins: self.remaining_mins,
            },
            // App-scoped refusal: surfaced, but sign-in itself
            // is not refused (see `blocks_login`).
            GateDecision::AppNotAllowed => GateVerdict::AppNotAllowed,
            decision => GateVerdict::Blocked(decision),
        }
    }

    /// Consult the gate for launching exactly `app` for
    /// `child` at local `date`/`hour`. Identity is exact-match,
    /// mirroring the allowed-apps list. A fresh `allowed`
    /// verdict passes only when the writer checked this same
    /// app; a snapshot that checked another app (or none, as
    /// in legacy v1/v2) is [`GateVerdict::UnknownApp`] and
    /// fails closed via [`GateVerdict::blocks_launch`], never
    /// a fabricated pass. An empty or reserved (`none`)
    /// identity is likewise unknown. Session-level blocks
    /// (bedtime, screen time, category, corrupt state) refuse
    /// every app; another child's verdict never refuses.
    pub fn evaluate_launch(&self, child: &str, date: &str, hour: u8, app: &str) -> GateVerdict {
        if child != self.child {
            return GateVerdict::NoProfile;
        }
        if !self.coherent() {
            return GateVerdict::Stale { was_blocking: true };
        }
        if self.decision == GateDecision::NoProfile {
            return GateVerdict::NoProfile;
        }
        let checked_this_app = self.app.as_deref() == Some(app) && !app.is_empty() && app != "none";
        if date != self.date || hour != self.hour {
            // Stale: fail closed when the old verdict refused
            // this launch, or when it never checked this app
            // and a launch block may have been in effect. A
            // stale exact-app `allowed` does not block (the
            // date/hour rule `evaluate` already applies).
            let was_blocking = match self.decision {
                // An unchecked app (different, none, or legacy)
                // was UnknownApp when fresh; going stale must
                // not turn that refusal into a pass. Only a
                // stale exact-app allowed does not block.
                GateDecision::Allowed => !checked_this_app,
                GateDecision::AppNotAllowed => true,
                decision => decision.is_launch_blocking(),
            };
            return GateVerdict::Stale { was_blocking };
        }
        match self.decision {
            GateDecision::Allowed if checked_this_app => GateVerdict::Allowed {
                remaining_mins: self.remaining_mins,
            },
            GateDecision::Allowed => GateVerdict::UnknownApp,
            GateDecision::AppNotAllowed if checked_this_app => GateVerdict::AppNotAllowed,
            GateDecision::AppNotAllowed => GateVerdict::UnknownApp,
            decision => GateVerdict::Blocked(decision),
        }
    }

    pub fn is_stamped(&self) -> bool {
        self.writer_pid.is_some() && self.updated_epoch_secs.is_some()
    }

    /// Freshness at `now_epoch_secs`, with writer liveness
    /// supplied by the caller (tests, other platforms).
    pub fn freshness_at_with(
        &self,
        now_epoch_secs: i64,
        max_age_secs: Option<u64>,
        pid_alive: impl Fn(u32) -> bool,
    ) -> GateFreshness {
        let (pid, updated) = match (self.writer_pid, self.updated_epoch_secs) {
            (None, None) => return GateFreshness::Legacy,
            (Some(pid), Some(updated)) => (pid, updated),
            // A partial stamp is corrupt/hand-built state, not a
            // legacy file: never let it pass as fresh.
            _ => return GateFreshness::StaleAge { age_secs: u64::MAX },
        };
        if pid == 0 {
            // Pid 0 is never a writer process.
            return GateFreshness::StaleAge { age_secs: u64::MAX };
        }
        if now_epoch_secs < 0 {
            // A pre-epoch reader clock cannot judge age; clamping
            // it to 0 would call an epoch-0 stamp fresh.
            return GateFreshness::ClockSkew;
        }
        if updated > now_epoch_secs.max(0) as u64 + MAX_GATE_CLOCK_SKEW_SECS {
            return GateFreshness::ClockSkew;
        }
        let age_secs = (now_epoch_secs.max(0) as u64).saturating_sub(updated);
        if let Some(max_age) = max_age_secs {
            if age_secs > max_age {
                return GateFreshness::StaleAge { age_secs };
            }
        }
        if pid_alive(pid) {
            GateFreshness::Live { age_secs }
        } else {
            GateFreshness::WriterGone { age_secs }
        }
    }

    /// Freshness using OS pid liveness (`/proc` on Linux;
    /// elsewhere liveness is unknowable and treated as live,
    /// so age/skew remain the guards there). Pid reuse can
    /// make a dead writer look live; the age bound is the
    /// backstop, which is why stale-age outranks writer-gone.
    pub fn freshness_at(&self, now_epoch_secs: i64, max_age_secs: Option<u64>) -> GateFreshness {
        self.freshness_at_with(now_epoch_secs, max_age_secs, pid_alive)
    }

    /// [`Self::evaluate`] plus stamp freshness: a stamped
    /// verdict that is clock-skewed or older than
    /// `max_age_secs` is unrefreshed and fails closed as
    /// `Stale { was_blocking: true }` even when it said
    /// `allowed` (limits may have tightened since). Legacy
    /// v1 and writer-gone-but-young snapshots keep the
    /// date/hour verdict. Another child's verdict never
    /// blocks; a same-child unrefreshed `no-profile` does.
    pub fn evaluate_at(
        &self,
        child: &str,
        date: &str,
        hour: u8,
        now_epoch_secs: i64,
        max_age_secs: Option<u64>,
    ) -> GateVerdict {
        let verdict = self.evaluate(child, date, hour);
        if child != self.child {
            // Another child's verdict never blocks this child.
            // A same-child `no-profile` verdict does not get
            // this pass when unrefreshed: a profile may have
            // been created since it was stamped.
            return verdict;
        }
        if self
            .freshness_at(now_epoch_secs, max_age_secs)
            .unrefreshed()
        {
            return GateVerdict::Stale { was_blocking: true };
        }
        verdict
    }

    /// [`Self::evaluate_launch`] plus stamp freshness, with
    /// the same fail-closed unrefreshed rule as
    /// [`Self::evaluate_at`].
    pub fn evaluate_launch_at(
        &self,
        child: &str,
        date: &str,
        hour: u8,
        app: &str,
        now_epoch_secs: i64,
        max_age_secs: Option<u64>,
    ) -> GateVerdict {
        let verdict = self.evaluate_launch(child, date, hour, app);
        if child != self.child {
            return verdict;
        }
        if self
            .freshness_at(now_epoch_secs, max_age_secs)
            .unrefreshed()
        {
            return GateVerdict::Stale { was_blocking: true };
        }
        verdict
    }
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyGateError {
    /// Larger than [`MAX_FAMILY_GATE_BYTES`].
    TooLarge,
    /// First line is none of `crabby-family-gate 1`/`2`/`3`.
    BadHeader,
    /// Not exactly the header plus the key lines in order
    /// (six for v1, eight for v2, nine for v3), or no
    /// trailing newline.
    BadStructure,
    /// Child name empty, over 64 bytes, or has control/format
    /// characters.
    BadChild,
    /// Date is not `YYYY-MM-DD` with month 01-12, day 01-31.
    BadDate,
    /// Hour is not canonical decimal 0-23.
    BadHour,
    /// Decision token is not one of the five contract tokens.
    BadDecision,
    /// Remaining-mins is neither `none` nor canonical decimal,
    /// or a number appears on a non-`allowed` decision.
    BadRemainingMins,
    /// Category is malformed, or missing on
    /// `category-blocked`. A checked category may be recorded
    /// on other decisions, like the checked app.
    BadCategory,
    /// App identity is malformed (empty, over 96 bytes,
    /// control/format characters), or missing (`none`) on
    /// `app-not-allowed`.
    BadApp,
    /// V2 writer-pid is not canonical decimal >= 1.
    BadWriterPid,
    /// V2 updated-epoch-secs is not canonical decimal.
    BadUpdatedEpoch,
}

impl std::fmt::Display for FamilyGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            FamilyGateError::TooLarge => "family gate file is too large",
            FamilyGateError::BadHeader => {
                "family gate header is not 'crabby-family-gate 1', '2' or '3'"
            }
            FamilyGateError::BadStructure => {
                "family gate file is not the header plus its key lines in order"
            }
            FamilyGateError::BadChild => "family gate child name is invalid",
            FamilyGateError::BadDate => "family gate date is not YYYY-MM-DD",
            FamilyGateError::BadHour => "family gate hour is not 0-23",
            FamilyGateError::BadDecision => "family gate decision token is unknown",
            FamilyGateError::BadRemainingMins => "family gate remaining-mins is invalid",
            FamilyGateError::BadCategory => "family gate category is invalid",
            FamilyGateError::BadApp => "family gate app identity is invalid",
            FamilyGateError::BadWriterPid => "family gate writer-pid is invalid",
            FamilyGateError::BadUpdatedEpoch => "family gate updated-epoch-secs is invalid",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for FamilyGateError {}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.len() <= MAX_GATE_NAME_BYTES
        && !name
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
}

/// App identity as recorded in the seam: exact-match text up
/// to [`MAX_GATE_APP_BYTES`], no control/format characters
/// (tab/newline included, keeping the line format safe). The
/// reserved `none` is handled by the caller, not here.
fn valid_app(app: &str) -> bool {
    !app.is_empty()
        && app.trim() == app
        && app.len() <= MAX_GATE_APP_BYTES
        && !app
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
}

/// Canonical decimal: digits only, no leading zeros except `0`
/// itself, no sign, fits `u32`.
fn parse_canonical_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| {
        range
            .clone()
            .all(|i| b[i].is_ascii_digit())
            .then(|| s[range].parse::<u32>().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    // A real calendar date: 2026-02-31 is not writer output.
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days_in_month
}

/// Parse a gate file's text strictly per the contract.
pub fn parse_family_gate(text: &str) -> Result<FamilyGate, FamilyGateError> {
    if text.len() > MAX_FAMILY_GATE_BYTES {
        return Err(FamilyGateError::TooLarge);
    }
    // Trailing newline is part of the format; a missing one (or
    // CRLF, whose '\r' then fails the exact matches below) is a
    // truncated/foreign file, not a verdict.
    let Some(body) = text.strip_suffix('\n') else {
        return Err(FamilyGateError::BadStructure);
    };
    let lines: Vec<&str> = body.split('\n').collect();
    // (stamped, has app line) per version: v1 legacy, v2
    // stamped, v3 stamped with the checked-app line.
    let (stamped, has_app) = match lines.first().copied() {
        Some(HEADER_V1) => (false, false),
        Some(HEADER_V2) => (true, false),
        Some(HEADER_V3) => (true, true),
        _ if [
            KEYS.len() + 1,
            KEYS.len() + STAMP_KEYS.len() + 1,
            KEYS.len() + APP_KEYS.len() + STAMP_KEYS.len() + 1,
        ]
        .contains(&lines.len()) =>
        {
            return Err(FamilyGateError::BadHeader);
        }
        _ => return Err(FamilyGateError::BadStructure),
    };
    let mut keys: Vec<&str> = KEYS.to_vec();
    if has_app {
        keys.extend(APP_KEYS.iter().copied());
    }
    if stamped {
        keys.extend(STAMP_KEYS.iter().copied());
    }
    if lines.len() != keys.len() + 1 {
        return Err(FamilyGateError::BadStructure);
    }
    let mut values = vec![""; keys.len()];
    for (i, key) in keys.iter().enumerate() {
        let Some((found, value)) = lines[i + 1].split_once('\t') else {
            return Err(FamilyGateError::BadStructure);
        };
        if found != *key {
            return Err(FamilyGateError::BadStructure);
        }
        values[i] = value;
    }
    let [child, date, hour, decision, remaining, category] = [
        values[0], values[1], values[2], values[3], values[4], values[5],
    ];
    let stamp_at = if has_app { 7 } else { 6 };
    let (writer_pid, updated_epoch_secs) = if stamped {
        let pid = parse_canonical_u32(values[stamp_at])
            .filter(|pid| *pid >= 1)
            .ok_or(FamilyGateError::BadWriterPid)?;
        let updated =
            parse_canonical_u64(values[stamp_at + 1]).ok_or(FamilyGateError::BadUpdatedEpoch)?;
        (Some(pid), Some(updated))
    } else {
        (None, None)
    };

    if !valid_name(child) {
        return Err(FamilyGateError::BadChild);
    }
    if !valid_date(date) {
        return Err(FamilyGateError::BadDate);
    }
    let hour = parse_canonical_u32(hour)
        .filter(|h| *h <= 23)
        .ok_or(FamilyGateError::BadHour)? as u8;
    let decision = GateDecision::from_token(decision).ok_or(FamilyGateError::BadDecision)?;

    let remaining_mins = if remaining == "none" {
        None
    } else {
        Some(
            parse_canonical_u32(remaining)
                .filter(|n| *n <= 1440)
                .ok_or(FamilyGateError::BadRemainingMins)?,
        )
    };
    // A number only for `allowed` (where `none` means
    // unlimited); every other decision must say `none`.
    if decision != GateDecision::Allowed && remaining_mins.is_some() {
        return Err(FamilyGateError::BadRemainingMins);
    }

    // The checked category may be recorded on any decision
    // (the writer renders the category it checked, as with
    // the app); `category-blocked` must name one, and a real
    // category named `none` is unrepresentable by design.
    let category = if category == "none" {
        if decision == GateDecision::CategoryBlocked {
            return Err(FamilyGateError::BadCategory);
        }
        None
    } else if valid_name(category) {
        Some(category.to_string())
    } else {
        return Err(FamilyGateError::BadCategory);
    };

    // App identity: v1/v2 carry none. In v3, `none` means no
    // identity was checked; `app-not-allowed` must name the
    // refused app, and any named app must be well-formed.
    let app = if has_app {
        let raw = values[6];
        if raw == "none" {
            if decision == GateDecision::AppNotAllowed {
                return Err(FamilyGateError::BadApp);
            }
            None
        } else if valid_app(raw) {
            Some(raw.to_string())
        } else {
            return Err(FamilyGateError::BadApp);
        }
    } else {
        if decision == GateDecision::AppNotAllowed {
            // A refusal with no identity cannot be honoured
            // exactly; refuse the file whole.
            return Err(FamilyGateError::BadApp);
        }
        None
    };

    Ok(FamilyGate {
        child: child.to_string(),
        date: date.to_string(),
        hour,
        decision,
        remaining_mins,
        category,
        app,
        writer_pid,
        updated_epoch_secs,
    })
}

/// Load and parse a gate file with a guarded, bounded read:
/// no-follow, non-blocking open (a symlink is refused, a fifo
/// refuses instead of blocking), regular files only, at most
/// [`MAX_FAMILY_GATE_BYTES`] bytes, strict UTF-8. The same
/// house pattern as the login/lock prefs readers; on non-Unix
/// the open has no no-follow flag, so only the regular-file and
/// size checks apply there.
pub fn load_family_gate(path: &Path) -> std::io::Result<FamilyGate> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK raw values (no libc dep):
        // Linux/Android vs macOS/BSD, as in crabby-login persist.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The writer publishes 0600. A group/world-writable
        // gate file is forgeable by others (a child could
        // write their own `allowed`), so refuse it whole.
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "family gate file is group/world-writable",
            ));
        }
    }
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "family gate path is not a regular file",
        ));
    }
    // Read cap+1 bytes so oversize is proven, not truncated
    // into a parseable prefix.
    let mut buf = Vec::new();
    file.take(MAX_FAMILY_GATE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_FAMILY_GATE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            FamilyGateError::TooLarge,
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "family gate file is not UTF-8",
        )
    })?;
    parse_family_gate(&text).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate_text(
        child: &str,
        date: &str,
        hour: &str,
        decision: &str,
        remaining: &str,
        category: &str,
    ) -> String {
        format!(
            "crabby-family-gate 1\nchild\t{child}\ndate\t{date}\nhour\t{hour}\n\
             decision\t{decision}\nremaining-mins\t{remaining}\ncategory\t{category}\n"
        )
    }

    fn valid(decision: &str, remaining: &str, category: &str) -> String {
        gate_text("roshan", "2026-12-18", "21", decision, remaining, category)
    }

    #[test]
    fn parses_every_decision() {
        let g = parse_family_gate(&valid("allowed", "45", "none")).unwrap();
        assert_eq!(
            g,
            FamilyGate {
                child: "roshan".into(),
                date: "2026-12-18".into(),
                hour: 21,
                decision: GateDecision::Allowed,
                remaining_mins: Some(45),
                category: None,
                app: None,
                writer_pid: None,
                updated_epoch_secs: None,
            }
        );
        // Allowed + none = unlimited.
        let g = parse_family_gate(&valid("allowed", "none", "none")).unwrap();
        assert_eq!(g.remaining_mins, None);
        // Allowed + 0 is a number like any other.
        assert_eq!(
            parse_family_gate(&valid("allowed", "0", "none"))
                .unwrap()
                .remaining_mins,
            Some(0)
        );
        for (token, decision) in [
            ("bedtime", GateDecision::Bedtime),
            ("screen-time-exhausted", GateDecision::ScreenTimeExhausted),
            ("no-profile", GateDecision::NoProfile),
        ] {
            let g = parse_family_gate(&valid(token, "none", "none")).unwrap();
            assert_eq!(g.decision, decision);
            assert_eq!(g.decision.as_str(), token);
            assert_eq!(g.remaining_mins, None);
            assert_eq!(g.category, None);
        }
        let g = parse_family_gate(&valid("category-blocked", "none", "games")).unwrap();
        assert_eq!(g.decision, GateDecision::CategoryBlocked);
        assert_eq!(g.category.as_deref(), Some("games"));
        assert_eq!(GateDecision::Allowed.as_str(), "allowed");
        assert_eq!(GateDecision::CategoryBlocked.as_str(), "category-blocked");
    }

    #[test]
    fn refuses_structure_violations() {
        let good = valid("allowed", "45", "none");
        // Missing trailing newline, extra blank line, extra line.
        assert_eq!(
            parse_family_gate(good.trim_end_matches('\n')),
            Err(FamilyGateError::BadStructure)
        );
        assert_eq!(
            parse_family_gate(&format!("{good}\n")),
            Err(FamilyGateError::BadStructure)
        );
        assert_eq!(
            parse_family_gate(&format!("{good}extra\tline\n")),
            Err(FamilyGateError::BadStructure)
        );
        // Missing a line.
        let missing = good.replace("hour\t21\n", "");
        assert_eq!(
            parse_family_gate(&missing),
            Err(FamilyGateError::BadStructure)
        );
        // Reordered keys.
        let reordered = gate_text("roshan", "2026-12-18", "21", "allowed", "45", "none").replace(
            "child\troshan\ndate\t2026-12-18",
            "date\t2026-12-18\nchild\troshan",
        );
        assert_eq!(
            parse_family_gate(&reordered),
            Err(FamilyGateError::BadStructure)
        );
        // Space instead of tab, wrong key spelling.
        assert_eq!(
            parse_family_gate(&good.replace("child\t", "child ")),
            Err(FamilyGateError::BadStructure)
        );
        assert_eq!(
            parse_family_gate(&good.replace("remaining-mins", "remaining")),
            Err(FamilyGateError::BadStructure)
        );
        // CRLF is not the format.
        assert!(parse_family_gate(&good.replace('\n', "\r\n")).is_err());
        // Empty / header only.
        assert_eq!(parse_family_gate(""), Err(FamilyGateError::BadStructure));
        assert_eq!(
            parse_family_gate("crabby-family-gate 1\n"),
            Err(FamilyGateError::BadStructure)
        );
        // Header variants.
        for header in [
            "crabby-family-gate 4",
            "crabby-family-gate",
            "crabby-family-gate 1 ",
            "CRABBY-FAMILY-GATE 1",
        ] {
            let text = good.replacen("crabby-family-gate 1", header, 1);
            assert_eq!(
                parse_family_gate(&text),
                Err(FamilyGateError::BadHeader),
                "{header:?}"
            );
        }
        // Oversize, even with a valid prefix.
        let big = format!("{good}{}", "x".repeat(MAX_FAMILY_GATE_BYTES));
        assert_eq!(parse_family_gate(&big), Err(FamilyGateError::TooLarge));
    }

    #[test]
    fn refuses_bad_child_and_category_names() {
        for child in ["", "a\tb", "evil\u{202e}name", "zero\u{200b}width"] {
            assert_eq!(
                parse_family_gate(&gate_text(
                    child,
                    "2026-12-18",
                    "21",
                    "allowed",
                    "45",
                    "none"
                )),
                Err(FamilyGateError::BadChild),
                "{child:?}"
            );
        }
        let long = "x".repeat(MAX_GATE_NAME_BYTES + 1);
        assert_eq!(
            parse_family_gate(&gate_text(
                &long,
                "2026-12-18",
                "21",
                "allowed",
                "45",
                "none"
            )),
            Err(FamilyGateError::BadChild)
        );
        // Exactly 64 bytes is fine, including multibyte at cap.
        let at_cap = "x".repeat(MAX_GATE_NAME_BYTES);
        assert!(parse_family_gate(&gate_text(
            &at_cap,
            "2026-12-18",
            "21",
            "allowed",
            "45",
            "none"
        ))
        .is_ok());
        // Category: required (and not "none") on
        // category-blocked; a checked category may be
        // recorded on other decisions (the shell writer has
        // always rendered it), but must be well-formed.
        assert_eq!(
            parse_family_gate(&valid("category-blocked", "none", "none")),
            Err(FamilyGateError::BadCategory)
        );
        assert_eq!(
            parse_family_gate(&valid("category-blocked", "none", "")),
            Err(FamilyGateError::BadCategory)
        );
        assert_eq!(
            parse_family_gate(&valid("category-blocked", "none", &long)),
            Err(FamilyGateError::BadCategory)
        );
        for decision in ["allowed", "bedtime", "screen-time-exhausted", "no-profile"] {
            let g = parse_family_gate(&valid(decision, "none", "games")).unwrap();
            assert_eq!(g.category.as_deref(), Some("games"), "{decision}");
            assert_eq!(
                parse_family_gate(&valid(decision, "none", &long)),
                Err(FamilyGateError::BadCategory),
                "{decision} with malformed category"
            );
        }
    }

    #[test]
    fn refuses_bad_date_hour_decision_remaining() {
        for date in [
            "2026-13-01",
            "2026-00-01",
            "2026-12-32",
            "2026-12-00",
            "2026-1-18",
            "26-12-18",
            "2026/12/18",
            "20261218",
            "abcd-12-18",
            "",
        ] {
            assert_eq!(
                parse_family_gate(&gate_text("roshan", date, "21", "allowed", "45", "none")),
                Err(FamilyGateError::BadDate),
                "{date:?}"
            );
        }
        for hour in ["24", "99", "07", "00", "-1", "+7", " 7", "7 ", "", "7.0"] {
            assert_eq!(
                parse_family_gate(&gate_text(
                    "roshan",
                    "2026-12-18",
                    hour,
                    "allowed",
                    "45",
                    "none"
                )),
                Err(FamilyGateError::BadHour),
                "{hour:?}"
            );
        }
        for hour in ["0", "9", "23"] {
            assert!(parse_family_gate(&gate_text(
                "roshan",
                "2026-12-18",
                hour,
                "allowed",
                "45",
                "none"
            ))
            .is_ok());
        }
        for decision in ["", "Allowed", "blocked", "screen_time_exhausted", "none"] {
            assert_eq!(
                parse_family_gate(&valid(decision, "none", "none")),
                Err(FamilyGateError::BadDecision),
                "{decision:?}"
            );
        }
        for remaining in [
            "045",
            "00",
            "-5",
            "+5",
            " 5",
            "5 ",
            "",
            "1.5",
            "99999999999999999999",
        ] {
            assert_eq!(
                parse_family_gate(&valid("allowed", remaining, "none")),
                Err(FamilyGateError::BadRemainingMins),
                "{remaining:?}"
            );
        }
        // A number on any non-allowed decision is refused.
        for decision in ["bedtime", "screen-time-exhausted", "no-profile"] {
            assert_eq!(
                parse_family_gate(&valid(decision, "45", "none")),
                Err(FamilyGateError::BadRemainingMins),
                "{decision}"
            );
        }
        assert_eq!(
            parse_family_gate(&valid("category-blocked", "45", "games")),
            Err(FamilyGateError::BadRemainingMins)
        );
    }

    #[test]
    fn evaluate_matrix() {
        let allowed = parse_family_gate(&valid("allowed", "45", "none")).unwrap();
        assert_eq!(
            allowed.evaluate("roshan", "2026-12-18", 21),
            GateVerdict::Allowed {
                remaining_mins: Some(45)
            }
        );
        // Child mismatch: limits do not apply to someone else.
        assert_eq!(
            allowed.evaluate("family", "2026-12-18", 21),
            GateVerdict::NoProfile
        );
        // Stale allowed does not block.
        for (date, hour) in [("2026-12-17", 21), ("2026-12-18", 20), ("2026-12-19", 0)] {
            let v = allowed.evaluate("roshan", date, hour);
            assert_eq!(
                v,
                GateVerdict::Stale {
                    was_blocking: false
                }
            );
            assert!(!v.blocks_login());
            assert_eq!(v.reason(), None);
        }

        for (token, category, decision) in [
            ("bedtime", "none", GateDecision::Bedtime),
            (
                "screen-time-exhausted",
                "none",
                GateDecision::ScreenTimeExhausted,
            ),
            ("category-blocked", "games", GateDecision::CategoryBlocked),
        ] {
            let gate = parse_family_gate(&valid(token, "none", category)).unwrap();
            let fresh = gate.evaluate("roshan", "2026-12-18", 21);
            assert_eq!(fresh, GateVerdict::Blocked(decision));
            assert!(fresh.blocks_login());
            assert!(fresh.reason().is_some());
            // Stale blocking fails closed.
            let stale = gate.evaluate("roshan", "2026-12-18", 22);
            assert_eq!(stale, GateVerdict::Stale { was_blocking: true });
            assert!(stale.blocks_login());
            assert!(stale.reason().is_some());
            // ...but never for a different child.
            assert_eq!(
                gate.evaluate("family", "2026-12-18", 21),
                GateVerdict::NoProfile
            );
        }

        let no_profile = parse_family_gate(&valid("no-profile", "none", "none")).unwrap();
        for (date, hour) in [("2026-12-18", 21), ("2020-01-01", 0)] {
            let v = no_profile.evaluate("roshan", date, hour);
            assert_eq!(v, GateVerdict::NoProfile);
            assert!(!v.blocks_login());
            assert_eq!(v.reason(), None);
        }
        assert!(!GateVerdict::Allowed {
            remaining_mins: None
        }
        .blocks_login());
    }

    #[test]
    fn reasons_are_human_and_distinct() {
        let bedtime = GateVerdict::Blocked(GateDecision::Bedtime)
            .reason()
            .unwrap();
        let screen = GateVerdict::Blocked(GateDecision::ScreenTimeExhausted)
            .reason()
            .unwrap();
        let category = GateVerdict::Blocked(GateDecision::CategoryBlocked)
            .reason()
            .unwrap();
        assert!(bedtime.contains("bedtime"));
        assert!(screen.contains("Screen time"));
        assert!(category.contains("category"));
        assert!(bedtime != screen && screen != category && bedtime != category);
    }

    fn stamped_text(decision: &str, remaining: &str, pid: &str, updated: &str) -> String {
        format!(
            "crabby-family-gate 2\nchild\troshan\ndate\t2026-12-18\nhour\t21\n\
             decision\t{decision}\nremaining-mins\t{remaining}\ncategory\tnone\n\
             writer-pid\t{pid}\nupdated-epoch-secs\t{updated}\n"
        )
    }

    #[test]
    fn v2_stamp_parses_and_refuses_bad_stamp() {
        let g = parse_family_gate(&stamped_text("allowed", "45", "4242", "1000000")).unwrap();
        assert!(g.is_stamped());
        assert_eq!(g.writer_pid, Some(4242));
        assert_eq!(g.updated_epoch_secs, Some(1_000_000));
        for pid in ["0", "042", "-1", "", "99999999999999999999"] {
            assert_eq!(
                parse_family_gate(&stamped_text("allowed", "45", pid, "1000000")),
                Err(FamilyGateError::BadWriterPid),
                "{pid:?}"
            );
        }
        for updated in ["0100", "-1", "", "99999999999999999999999999"] {
            assert_eq!(
                parse_family_gate(&stamped_text("allowed", "45", "42", updated)),
                Err(FamilyGateError::BadUpdatedEpoch),
                "{updated:?}"
            );
        }
        // V2 header with v1 body and vice versa are structure errors.
        let v1 = valid("allowed", "45", "none");
        assert_eq!(
            parse_family_gate(&v1.replacen("crabby-family-gate 1", "crabby-family-gate 2", 1)),
            Err(FamilyGateError::BadStructure)
        );
        let v2 = stamped_text("allowed", "45", "42", "1000000");
        assert_eq!(
            parse_family_gate(&v2.replacen("crabby-family-gate 2", "crabby-family-gate 1", 1)),
            Err(FamilyGateError::BadStructure)
        );
        // Legacy v1 is unstamped.
        assert!(!parse_family_gate(&v1).unwrap().is_stamped());
    }

    #[test]
    fn freshness_matrix_and_evaluate_at_fails_closed() {
        let g = parse_family_gate(&stamped_text("allowed", "45", "4242", "1000000")).unwrap();
        let alive = |_| true;
        let dead = |_| false;
        assert_eq!(
            g.freshness_at_with(1_000_100, Some(600), alive),
            GateFreshness::Live { age_secs: 100 }
        );
        assert_eq!(
            g.freshness_at_with(1_000_100, Some(600), dead),
            GateFreshness::WriterGone { age_secs: 100 }
        );
        // Age == max is live; past it stale even if pid alive/reused.
        assert_eq!(
            g.freshness_at_with(1_000_600, Some(600), alive),
            GateFreshness::Live { age_secs: 600 }
        );
        assert_eq!(
            g.freshness_at_with(1_000_601, Some(600), alive),
            GateFreshness::StaleAge { age_secs: 601 }
        );
        // No max age: old but writer-alive is live.
        assert_eq!(
            g.freshness_at_with(2_000_000, None, alive),
            GateFreshness::Live {
                age_secs: 1_000_000
            }
        );
        // Skew tolerance boundary.
        assert_eq!(
            g.freshness_at_with(1_000_000 - 120, Some(600), alive),
            GateFreshness::Live { age_secs: 0 }
        );
        assert_eq!(
            g.freshness_at_with(1_000_000 - 121, Some(600), alive),
            GateFreshness::ClockSkew
        );
        assert_eq!(GateFreshness::ClockSkew.token(), "clock-skew");
        assert!(GateFreshness::StaleAge { age_secs: 1 }.unrefreshed());
        assert!(!GateFreshness::WriterGone { age_secs: 1 }.unrefreshed());

        // evaluate_at: fresh allowed passes, unrefreshed allowed blocks.
        let fresh = g.evaluate_at("roshan", "2026-12-18", 21, 1_000_100, Some(600));
        assert_eq!(
            fresh,
            GateVerdict::Allowed {
                remaining_mins: Some(45)
            }
        );
        let stale = g.evaluate_at("roshan", "2026-12-18", 21, 1_000_601, Some(600));
        assert_eq!(stale, GateVerdict::Stale { was_blocking: true });
        assert!(stale.blocks_login());
        assert!(stale.reason().is_some());
        let skewed = g.evaluate_at("roshan", "2026-12-18", 21, 999_000, Some(600));
        assert_eq!(skewed, GateVerdict::Stale { was_blocking: true });
        // Other child never blocks, however stale the stamp.
        assert_eq!(
            g.evaluate_at("family", "2026-12-18", 21, 2_000_000, Some(600)),
            GateVerdict::NoProfile
        );
        // Legacy v1 keeps date/hour semantics at any epoch.
        let legacy = parse_family_gate(&valid("allowed", "45", "none")).unwrap();
        assert_eq!(
            legacy.freshness_at(2_000_000, Some(600)),
            GateFreshness::Legacy
        );
        assert_eq!(
            legacy.evaluate_at("roshan", "2026-12-18", 21, 2_000_000, Some(600)),
            GateVerdict::Allowed {
                remaining_mins: Some(45)
            }
        );
    }

    fn v3_text(decision: &str, remaining: &str, category: &str, app: &str) -> String {
        format!(
            "crabby-family-gate 3\nchild\troshan\ndate\t2026-12-18\nhour\t21\n\
             decision\t{decision}\nremaining-mins\t{remaining}\ncategory\t{category}\n\
             app\t{app}\nwriter-pid\t4242\nupdated-epoch-secs\t1000000\n"
        )
    }

    #[test]
    fn v3_app_identity_parses_and_refuses_bad_app() {
        let g = parse_family_gate(&v3_text("allowed", "45", "school", "Paint")).unwrap();
        assert_eq!(g.app.as_deref(), Some("Paint"));
        assert_eq!(g.category.as_deref(), Some("school"));
        assert!(g.is_stamped());
        // Session-level v3 verdict: no identity checked.
        let g = parse_family_gate(&v3_text("allowed", "45", "none", "none")).unwrap();
        assert_eq!(g.app, None);
        // App names may contain spaces (exact-match identity).
        let g =
            parse_family_gate(&v3_text("app-not-allowed", "none", "none", "Reader: Kids")).unwrap();
        assert_eq!(g.decision, GateDecision::AppNotAllowed);
        assert_eq!(g.app.as_deref(), Some("Reader: Kids"));
        // A refusal must name the refused app.
        assert_eq!(
            parse_family_gate(&v3_text("app-not-allowed", "none", "none", "none")),
            Err(FamilyGateError::BadApp)
        );
        // Legacy files cannot carry an app refusal at all.
        assert_eq!(
            parse_family_gate(&valid("app-not-allowed", "none", "none")),
            Err(FamilyGateError::BadApp)
        );
        // Malformed identities refuse whole.
        for app in ["", &"x".repeat(MAX_GATE_APP_BYTES + 1), "a\tb", "a\u{7}b"] {
            assert_eq!(
                parse_family_gate(&v3_text("allowed", "45", "none", app)),
                Err(FamilyGateError::BadApp),
                "{app:?}"
            );
        }
        let at_cap = "x".repeat(MAX_GATE_APP_BYTES);
        assert!(parse_family_gate(&v3_text("allowed", "45", "none", &at_cap)).is_ok());
        // Corrupt-state is its own token, blocking sign-in.
        let g = parse_family_gate(&v3_text("corrupt-state", "none", "none", "Paint")).unwrap();
        assert_eq!(g.decision, GateDecision::CorruptState);
        assert!(g.decision.is_blocking() && g.decision.is_launch_blocking());
        assert!(!GateDecision::AppNotAllowed.is_blocking());
        assert!(GateDecision::AppNotAllowed.is_launch_blocking());
        // Version/body mismatches are structure errors.
        let v3 = v3_text("allowed", "45", "none", "Paint");
        assert_eq!(
            parse_family_gate(&v3.replacen("crabby-family-gate 3", "crabby-family-gate 2", 1)),
            Err(FamilyGateError::BadStructure)
        );
        assert_eq!(
            parse_family_gate(&v3.replace("app\tPaint\n", "")),
            Err(FamilyGateError::BadStructure)
        );
    }

    #[test]
    fn launch_evaluation_threads_exact_app_identity() {
        // Allowed app passes; a different app was never checked.
        let allowed = parse_family_gate(&v3_text("allowed", "45", "none", "Paint")).unwrap();
        assert_eq!(
            allowed.evaluate_launch("roshan", "2026-12-18", 21, "Paint"),
            GateVerdict::Allowed {
                remaining_mins: Some(45)
            }
        );
        for app in ["Browser", "paint", "", "none"] {
            let v = allowed.evaluate_launch("roshan", "2026-12-18", 21, app);
            assert_eq!(v, GateVerdict::UnknownApp, "{app:?}");
            assert!(v.blocks_launch() && !v.blocks_login());
            assert!(v.reason().is_some());
        }
        // Sign-in evaluation is unaffected by the app check.
        assert!(!allowed.evaluate("roshan", "2026-12-18", 21).blocks_login());

        // Disallowed app refused exactly; other apps unknown;
        // sign-in itself not blocked by the app refusal.
        let refused =
            parse_family_gate(&v3_text("app-not-allowed", "none", "none", "Browser")).unwrap();
        let v = refused.evaluate_launch("roshan", "2026-12-18", 21, "Browser");
        assert_eq!(v, GateVerdict::AppNotAllowed);
        assert!(v.blocks_launch() && !v.blocks_login());
        assert!(v.reason().unwrap().contains("allowed-apps"));
        assert_eq!(
            refused.evaluate_launch("roshan", "2026-12-18", 21, "Paint"),
            GateVerdict::UnknownApp
        );
        assert_eq!(
            refused.evaluate("roshan", "2026-12-18", 21),
            GateVerdict::AppNotAllowed
        );
        assert!(!refused.evaluate("roshan", "2026-12-18", 21).blocks_login());
        // Stale exact refusal still fails closed for launch.
        let stale = refused.evaluate_launch("roshan", "2026-12-18", 22, "Browser");
        assert_eq!(stale, GateVerdict::Stale { was_blocking: true });
        assert!(stale.blocks_launch());

        // Legacy/no-identity allowed never proves an app pass.
        let legacy = parse_family_gate(&valid("allowed", "45", "none")).unwrap();
        assert_eq!(
            legacy.evaluate_launch("roshan", "2026-12-18", 21, "Paint"),
            GateVerdict::UnknownApp
        );
        // Session-level blocks refuse every app; corrupt fails
        // closed for both sign-in and launch.
        for (decision, expected) in [
            ("bedtime", GateDecision::Bedtime),
            ("corrupt-state", GateDecision::CorruptState),
        ] {
            let g = parse_family_gate(&v3_text(decision, "none", "none", "Paint")).unwrap();
            for app in ["Paint", "Browser"] {
                let v = g.evaluate_launch("roshan", "2026-12-18", 21, app);
                assert_eq!(v, GateVerdict::Blocked(expected), "{decision} {app}");
                assert!(v.blocks_launch() && v.blocks_login());
            }
        }
        // Other child / no profile never refuse a launch.
        assert_eq!(
            refused.evaluate_launch("family", "2026-12-18", 21, "Browser"),
            GateVerdict::NoProfile
        );
        // Freshness: unrefreshed exact-allowed fails closed.
        let v =
            allowed.evaluate_launch_at("roshan", "2026-12-18", 21, "Paint", 1_000_601, Some(600));
        assert_eq!(v, GateVerdict::Stale { was_blocking: true });
        assert!(v.blocks_launch());
        let v =
            allowed.evaluate_launch_at("roshan", "2026-12-18", 21, "Paint", 1_000_100, Some(600));
        assert!(matches!(v, GateVerdict::Allowed { .. }));
    }

    #[test]
    fn stale_unchecked_app_and_stale_no_profile_fail_closed() {
        // Fresh legacy allowed is UnknownApp for launch; an hour
        // later it must not become a pass merely by going stale.
        let legacy = parse_family_gate(&valid("allowed", "45", "none")).unwrap();
        let stale = legacy.evaluate_launch("roshan", "2026-12-18", 22, "Paint");
        assert_eq!(stale, GateVerdict::Stale { was_blocking: true });
        assert!(stale.blocks_launch());
        // Same for a refusal that checked a different app.
        let refused =
            parse_family_gate(&v3_text("app-not-allowed", "none", "none", "Browser")).unwrap();
        let stale = refused.evaluate_launch("roshan", "2026-12-18", 22, "Paint");
        assert_eq!(stale, GateVerdict::Stale { was_blocking: true });
        assert!(stale.blocks_launch());
        // Stale exact-app allowed still does not block launch.
        let allowed = parse_family_gate(&v3_text("allowed", "45", "none", "Paint")).unwrap();
        let stale = allowed.evaluate_launch("roshan", "2026-12-18", 22, "Paint");
        assert_eq!(
            stale,
            GateVerdict::Stale {
                was_blocking: false
            }
        );

        // Same-child no-profile with an unrefreshed stamp fails
        // closed (a profile may have been created since); a
        // fresh no-profile and another child's stale file pass.
        let no_profile =
            parse_family_gate(&stamped_text("no-profile", "none", "4242", "1000000")).unwrap();
        let fresh = no_profile.evaluate_at("roshan", "2026-12-18", 21, 1_000_100, Some(600));
        assert_eq!(fresh, GateVerdict::NoProfile);
        let stale = no_profile.evaluate_at("roshan", "2026-12-18", 21, 1_000_601, Some(600));
        assert_eq!(stale, GateVerdict::Stale { was_blocking: true });
        assert!(stale.blocks_login());
        assert_eq!(
            no_profile.evaluate_at("family", "2026-12-18", 21, 1_000_601, Some(600)),
            GateVerdict::NoProfile
        );
        // Impossible calendar dates are not writer output.
        for date in ["2026-02-31", "2023-02-29", "2026-04-31", "0000-01-01"] {
            assert_eq!(
                parse_family_gate(&gate_text("roshan", date, "21", "allowed", "45", "none")),
                Err(FamilyGateError::BadDate),
                "{date}"
            );
        }
        assert!(parse_family_gate(&gate_text(
            "roshan",
            "2024-02-29",
            "21",
            "allowed",
            "45",
            "none"
        ))
        .is_ok());
    }

    // ----- load guards -----

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-family-gate-test-{}-{tag}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn load_round_trip_and_refusals() {
        let dir = temp_dir("load");
        let path = dir.join("gate.txt");
        std::fs::write(&path, valid("bedtime", "none", "none")).unwrap();
        #[cfg(unix)]
        {
            // Writer contract is 0600; the loader refuses
            // group/world-writable files (test umask may differ).
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let gate = load_family_gate(&path).unwrap();
        assert_eq!(gate.decision, GateDecision::Bedtime);

        // Missing file and directory refuse.
        assert!(load_family_gate(&dir.join("absent.txt")).is_err());
        assert!(load_family_gate(&dir).is_err());

        // Garbage and non-UTF8 refuse.
        std::fs::write(&path, "not a gate\n").unwrap();
        assert!(load_family_gate(&path).is_err());
        std::fs::write(&path, [0xff, 0xfe, b'\n']).unwrap();
        assert!(load_family_gate(&path).is_err());

        // Oversize refuses and leaves the file untouched.
        let big = format!("{}{}", valid("allowed", "45", "none"), "x".repeat(8192));
        std::fs::write(&path, &big).unwrap();
        assert!(load_family_gate(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), big);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_symlink_and_fifo_victim_intact() {
        let dir = temp_dir("guards");
        let victim = dir.join("victim.txt");
        let victim_text = valid("allowed", "45", "none");
        std::fs::write(&victim, &victim_text).unwrap();
        let link = dir.join("gate-link.txt");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(load_family_gate(&link).is_err(), "symlink refused");
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            victim_text,
            "victim intact"
        );

        // A group/world-writable gate file is forgeable by
        // others: refuse it (the writer publishes 0600).
        {
            use std::os::unix::fs::PermissionsExt;
            let writable = dir.join("gate-writable.txt");
            std::fs::write(&writable, valid("allowed", "45", "none")).unwrap();
            std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(
                load_family_gate(&writable).is_err(),
                "writable gate refused"
            );
            std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(load_family_gate(&writable).is_ok(), "0600/0640 gate loads");
        }

        let fifo = dir.join("gate-fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available on unix test hosts");
        assert!(status.success());
        // Must refuse, not block waiting for a writer.
        assert!(load_family_gate(&fifo).is_err(), "fifo refused");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn proof5_partial_stamp_is_unrefreshed_not_legacy() {
        let mut gate = parse_family_gate(&valid("allowed", "45", "none")).unwrap();
        gate.writer_pid = Some(4242);
        // updated_epoch_secs deliberately missing: hand-built partial stamp.
        let verdict = gate.evaluate_at("roshan", "2026-12-18", 21, 1_000_000, Some(600));
        assert!(
            verdict.blocks_login(),
            "partial stamp must fail closed: {verdict:?}"
        );
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_gate_names_and_remaining_are_writer_shaped() {
        for (child, remaining, category) in [
            (" roshan", "45", "none"),
            ("roshan ", "45", "none"),
            ("roshan\u{a0}", "45", "none"),
            ("roshan\u{2800}", "45", "none"),
            ("roshan", "1441", "none"),
            ("roshan", "4294967295", "none"),
            ("roshan", "45", " games"),
        ] {
            let text = format!("crabby-family-gate 1\nchild\t{child}\ndate\t2026-12-18\nhour\t21\ndecision\tallowed\nremaining-mins\t{remaining}\ncategory\t{category}\n");
            assert!(
                parse_family_gate(&text).is_err(),
                "{child:?}/{remaining}/{category:?} must refuse"
            );
        }
        let ok = "crabby-family-gate 1\nchild\troshan\ndate\t2026-12-18\nhour\t21\ndecision\tallowed\nremaining-mins\t1440\ncategory\tnone\n";
        assert!(parse_family_gate(ok).is_ok());
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    fn gate() -> FamilyGate {
        FamilyGate {
            child: "kid".into(),
            date: "2026-12-20".into(),
            hour: 10,
            decision: GateDecision::Allowed,
            remaining_mins: Some(30),
            category: None,
            app: Some("app".into()),
            writer_pid: Some(1),
            updated_epoch_secs: Some(1000),
        }
    }
    #[test]
    fn proof70_handbuilt_incoherent_gate_fails_closed() {
        for mut g in [gate(), gate(), gate(), gate()] {
            g.remaining_mins = Some(9999);
            assert!(g.evaluate("kid", "2026-12-20", 10).blocks_login());
            g = gate();
            g.hour = 99;
            assert!(g.evaluate("kid", "2026-12-20", 99).blocks_login());
            g = gate();
            g.date = "2026-02-31".into();
            assert!(g.evaluate("kid", "2026-02-31", 10).blocks_login());
            g = gate();
            g.app = Some("app\u{202e}".into());
            assert!(g
                .evaluate_launch("kid", "2026-12-20", 10, "app\u{202e}")
                .blocks_launch());
            break;
        }
        // Coherent gate still passes; another child never blocks.
        assert!(!gate().evaluate("kid", "2026-12-20", 10).blocks_login());
        let mut g = gate();
        g.hour = 99;
        assert!(!g.evaluate("other", "2026-12-20", 99).blocks_login());
    }
}

#[cfg(test)]
mod proof157_tests {
    use super::*;

    #[test]
    fn proof157_ogham_space_name_and_unfresh_stamp_refused() {
        // U+1680 internal to a child/app identity is a space
        // spoof the canonical format set refuses elsewhere.
        for text in [
            "crabby-family-gate 1\nchild\tkid\u{1680}x\ndate\t2026-12-20\nhour\t10\ndecision\tallowed\nremaining-mins\t30\ncategory\tnone\n",
            "crabby-family-gate 3\nchild\tkid\ndate\t2026-12-20\nhour\t10\ndecision\tallowed\nremaining-mins\t30\ncategory\tnone\napp\tmy\u{1680}app\nwriter-pid\t7\nupdated-epoch-secs\t1000\n",
        ] {
            assert!(parse_family_gate(text).is_err(), "{text:?} must refuse");
        }
        let mut gate = FamilyGate {
            child: "kid".into(),
            date: "2026-12-20".into(),
            hour: 10,
            decision: GateDecision::Allowed,
            remaining_mins: Some(30),
            category: None,
            app: None,
            writer_pid: Some(0),
            updated_epoch_secs: Some(1000),
        };
        // Pid 0 is never a writer; a pre-epoch reader clock is
        // not "age zero, live" either.
        assert!(gate
            .freshness_at_with(1000, Some(600), |_| true)
            .unrefreshed());
        gate.writer_pid = Some(7);
        gate.updated_epoch_secs = Some(0);
        assert!(gate
            .freshness_at_with(-5, Some(600), |_| true)
            .unrefreshed());
        // Pin: ordinary stamped gate still live.
        gate.updated_epoch_secs = Some(1000);
        assert!(!gate
            .freshness_at_with(1100, Some(600), |_| true)
            .unrefreshed());
    }
}
