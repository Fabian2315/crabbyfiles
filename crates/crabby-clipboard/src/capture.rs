//! Clipboard capture/watcher planning (Clipboard Leap-10).
//!
//! The model docs are honest that capture today is
//! on-demand or poll-while-open: there is no watcher
//! deciding, for each clipboard change, whether it should
//! enter history. That decision layer is what a watcher
//! needs before any platform plumbing, and it is pure:
//! feed it a timestamped stream of observations (what a
//! poller saw, including Crabby's own writes) and it
//! returns a decision per observation plus statistics and
//! an adaptive poll interval. A host can replay a recorded
//! stream against a candidate policy before shipping it.
//!
//! Decisions cover the cases that make naive watchers
//! unusable: the app echoing its own paste back as a
//! "new" copy, format-negotiation rewrites of the same
//! content milliseconds apart (debounce), consecutive
//! duplicates, copy storms (rate limit), denylisted source
//! apps, internal-marker payloads, oversized payloads,
//! out-of-order polls, and sensitive content.
//!
//! Privacy: sensitive observations are withheld and never
//! fingerprinted into retained state, never counted in
//! accepted bytes, and their decision carries only a size
//! bucket — not text, not a hash (a stored hash of a
//! secret is a guessing oracle). Fingerprints of accepted
//! non-sensitive content are internal to the simulation
//! and never returned. App labels in decisions are
//! sanitised and truncated, since they are caller/host
//! supplied strings headed for logs and UI.

use crate::model::{looks_sensitive, MAX_ENTRY_BYTES};

/// Observations in one simulation.
pub const MAX_OBSERVATIONS: usize = 10_000;
/// Aggregate observation text+app bytes in one
/// simulation, charged before any sensitivity scan: the
/// per-observation cap alone lets a stream of
/// just-under-cap payloads make the simulation
/// sensitivity-scan unbounded text. Refused whole, like
/// the observation-count cap.
pub const MAX_CAPTURE_SCAN_BYTES: usize = 4 << 20;
/// Denylisted apps / ignored prefixes in one config.
pub const MAX_CAPTURE_RULES: usize = 64;
/// Bytes in one rule string.
pub const MAX_CAPTURE_RULE_BYTES: usize = 128;
/// App label chars retained in a decision.
pub const MAX_APP_LABEL_CHARS: usize = 64;

/// Watcher policy. Defaults suit a poll-while-open host.
#[derive(Clone, Debug, PartialEq)]
pub struct CaptureConfig {
    /// Same content re-seen within this window is a
    /// format-rewrite echo of one copy, not a new copy.
    pub debounce_ms: i64,
    /// After Crabby writes the clipboard itself, the same
    /// content seen within this window is our own echo.
    pub echo_window_ms: i64,
    /// Minimum spacing between accepted captures; faster
    /// distinct copies are `TooSoon`.
    pub min_interval_ms: i64,
    /// Accepted captures allowed per rolling minute.
    pub max_per_minute: usize,
    /// Payload ceiling; larger is `TooLarge`.
    pub max_bytes: usize,
    /// Source-app labels never captured (case-insensitive).
    pub ignore_apps: Vec<String>,
    /// Text prefixes marking internal payloads.
    pub ignore_prefixes: Vec<String>,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 300,
            echo_window_ms: 2_000,
            min_interval_ms: 50,
            max_per_minute: 120,
            max_bytes: MAX_ENTRY_BYTES,
            ignore_apps: Vec::new(),
            ignore_prefixes: Vec::new(),
        }
    }
}

impl CaptureConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("debounce_ms", self.debounce_ms),
            ("echo_window_ms", self.echo_window_ms),
            ("min_interval_ms", self.min_interval_ms),
        ] {
            if !(0..=60_000).contains(&value) {
                return Err(format!("{name} {value} is outside 0..=60000"));
            }
        }
        if self.max_per_minute == 0 || self.max_per_minute > 10_000 {
            return Err("max_per_minute must be within 1..=10000".into());
        }
        // Accepted payloads must be storable: a cap past
        // the model entry cap reports Accepted for
        // entries that can never land.
        if self.max_bytes == 0 || self.max_bytes > MAX_ENTRY_BYTES {
            return Err(format!("max_bytes must be within 1..={MAX_ENTRY_BYTES}"));
        }
        for rules in [&self.ignore_apps, &self.ignore_prefixes] {
            if rules.len() > MAX_CAPTURE_RULES {
                return Err(format!("more than {MAX_CAPTURE_RULES} capture rules"));
            }
            for rule in rules {
                if rule.is_empty() || rule.len() > MAX_CAPTURE_RULE_BYTES {
                    return Err("capture rules must be 1..=128 bytes".into());
                }
            }
        }
        Ok(())
    }
}

/// One thing a poller saw. `self_write` marks Crabby's own
/// clipboard writes (paste/copy actions), which arm echo
/// suppression for the content written.
#[derive(Clone, PartialEq)]
pub struct Observation {
    pub at_ms: i64,
    pub app: String,
    pub text: String,
    pub self_write: bool,
}

/// Hand-written `Debug`: observation text is clipboard
/// content and must not ride a `{:?}` into logs.
impl std::fmt::Debug for Observation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observation")
            .field("at_ms", &self.at_ms)
            .field("app_bytes", &self.app.len())
            .field("text_bytes", &self.text.len())
            .field("self_write", &self.self_write)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureDecisionKind {
    Accepted,
    /// Consecutive repeat of the last accepted content.
    Duplicate,
    /// Same content re-seen inside the debounce window.
    Debounced,
    /// Our own write coming back at us.
    EchoSuppressed,
    /// Crabby's own write; recorded only to arm echo
    /// suppression, never captured.
    SelfWrite,
    SensitiveWithheld,
    IgnoredApp,
    IgnoredPrefix,
    Empty,
    TooLarge,
    TooSoon,
    RateLimited,
    OutOfOrder,
}

impl CaptureDecisionKind {
    pub fn label(self) -> &'static str {
        match self {
            CaptureDecisionKind::Accepted => "accepted",
            CaptureDecisionKind::Duplicate => "duplicate",
            CaptureDecisionKind::Debounced => "debounced",
            CaptureDecisionKind::EchoSuppressed => "echo-suppressed",
            CaptureDecisionKind::SelfWrite => "self-write",
            CaptureDecisionKind::SensitiveWithheld => "sensitive-withheld",
            CaptureDecisionKind::IgnoredApp => "ignored-app",
            CaptureDecisionKind::IgnoredPrefix => "ignored-prefix",
            CaptureDecisionKind::Empty => "empty",
            CaptureDecisionKind::TooLarge => "too-large",
            CaptureDecisionKind::TooSoon => "too-soon",
            CaptureDecisionKind::RateLimited => "rate-limited",
            CaptureDecisionKind::OutOfOrder => "out-of-order",
        }
    }
}

/// Coarse size bucket: enough for diagnostics, never an
/// exact length for withheld content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeBucket {
    Empty,
    Small,
    Medium,
    Large,
    Oversized,
}

impl SizeBucket {
    pub fn of(bytes: usize) -> SizeBucket {
        match bytes {
            0 => SizeBucket::Empty,
            1..=255 => SizeBucket::Small,
            256..=4095 => SizeBucket::Medium,
            4096..=262_143 => SizeBucket::Large,
            _ => SizeBucket::Oversized,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SizeBucket::Empty => "empty",
            SizeBucket::Small => "small",
            SizeBucket::Medium => "medium",
            SizeBucket::Large => "large",
            SizeBucket::Oversized => "oversized",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CaptureDecision {
    pub index: usize,
    pub at_ms: i64,
    pub app: String,
    pub kind: CaptureDecisionKind,
    pub size: SizeBucket,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CaptureStats {
    pub accepted: usize,
    pub duplicates: usize,
    pub debounced: usize,
    pub echoes_suppressed: usize,
    pub self_writes: usize,
    pub sensitive_withheld: usize,
    pub ignored: usize,
    pub empty: usize,
    pub too_large: usize,
    pub too_soon: usize,
    pub rate_limited: usize,
    pub out_of_order: usize,
    /// Bytes of accepted (non-sensitive) content only.
    pub accepted_bytes: usize,
    pub first_accepted_ms: Option<i64>,
    pub last_accepted_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CaptureReport {
    pub decisions: Vec<CaptureDecision>,
    pub stats: CaptureStats,
    /// Poll interval the host should use next, given how
    /// the stream ended (see `next_poll_interval_ms`).
    pub suggested_poll_ms: i64,
}

fn sanitize_app(app: &str) -> String {
    let cleaned: String = app
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{61c}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .take(MAX_APP_LABEL_CHARS)
        .collect::<String>()
        .trim()
        .to_string();
    // An app label is caller-supplied text headed for
    // logs/UI; a sensitive-looking label is redacted
    // whole (only the retained prefix is checked, so
    // the scan is bounded by the label cap).
    if looks_sensitive(&cleaned) {
        "<redacted>".to_string()
    } else {
        cleaned
    }
}

/// FNV-1a over trimmed text. Internal only; never
/// returned, and never computed for sensitive content.
fn fingerprint(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.trim().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Adaptive poll interval: tighten while copies are
/// flowing, back off exponentially while idle, always
/// within 100ms..=5s. `idle_ms` is time since the last
/// accepted capture (or since start); `recent_accepted`
/// counts accepts in the last minute.
pub fn next_poll_interval_ms(idle_ms: i64, recent_accepted: usize) -> i64 {
    if recent_accepted >= 5 && idle_ms < 10_000 {
        return 100;
    }
    if idle_ms < 5_000 {
        return 250;
    }
    if idle_ms < 30_000 {
        return 500;
    }
    if idle_ms < 120_000 {
        return 1_000;
    }
    if idle_ms < 600_000 {
        return 2_500;
    }
    5_000
}

/// Simulate a watcher over an observation stream under
/// `config`. Pure and bounded; decisions are in input
/// order. Out-of-order observations are reported and do
/// not disturb watcher state.
pub fn simulate_capture(
    observations: &[Observation],
    config: &CaptureConfig,
) -> Result<CaptureReport, String> {
    config.validate()?;
    if observations.len() > MAX_OBSERVATIONS {
        return Err(format!(
            "{} observations; the limit is {MAX_OBSERVATIONS}",
            observations.len()
        ));
    }
    let mut scan_bytes = 0usize;
    for obs in observations {
        scan_bytes = scan_bytes
            .saturating_add(obs.text.len())
            .saturating_add(obs.app.len());
        if scan_bytes > MAX_CAPTURE_SCAN_BYTES {
            return Err(format!(
                "observation stream exceeds the {MAX_CAPTURE_SCAN_BYTES}-byte aggregate scan budget; refusing whole rather than sensitivity-scanning unbounded text"
            ));
        }
    }
    let ignore_apps: Vec<String> = config
        .ignore_apps
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let mut decisions = Vec::with_capacity(observations.len());
    let mut stats = CaptureStats::default();
    let mut last_seen_ms: Option<i64> = None;
    let mut last_accepted: Option<(u64, i64)> = None;
    let mut echo: Option<(u64, i64)> = None;
    let mut accepted_times: Vec<i64> = Vec::new();

    for (index, obs) in observations.iter().enumerate() {
        let app = sanitize_app(&obs.app);
        let size = SizeBucket::of(obs.text.len());
        let mut decide = |kind: CaptureDecisionKind, stats: &mut CaptureStats| {
            match kind {
                CaptureDecisionKind::Accepted => stats.accepted += 1,
                CaptureDecisionKind::Duplicate => stats.duplicates += 1,
                CaptureDecisionKind::Debounced => stats.debounced += 1,
                CaptureDecisionKind::EchoSuppressed => stats.echoes_suppressed += 1,
                CaptureDecisionKind::SelfWrite => stats.self_writes += 1,
                CaptureDecisionKind::SensitiveWithheld => stats.sensitive_withheld += 1,
                CaptureDecisionKind::IgnoredApp | CaptureDecisionKind::IgnoredPrefix => {
                    stats.ignored += 1
                }
                CaptureDecisionKind::Empty => stats.empty += 1,
                CaptureDecisionKind::TooLarge => stats.too_large += 1,
                CaptureDecisionKind::TooSoon => stats.too_soon += 1,
                CaptureDecisionKind::RateLimited => stats.rate_limited += 1,
                CaptureDecisionKind::OutOfOrder => stats.out_of_order += 1,
            }
            decisions.push(CaptureDecision {
                index,
                at_ms: obs.at_ms,
                app: app.clone(),
                kind,
                size,
            });
        };

        if last_seen_ms.is_some_and(|last| obs.at_ms < last) {
            decide(CaptureDecisionKind::OutOfOrder, &mut stats);
            continue;
        }
        last_seen_ms = Some(obs.at_ms);

        if ignore_apps.contains(&obs.app.to_ascii_lowercase()) {
            decide(CaptureDecisionKind::IgnoredApp, &mut stats);
            continue;
        }
        if obs.text.trim().is_empty() {
            decide(CaptureDecisionKind::Empty, &mut stats);
            continue;
        }
        if obs.text.len() > config.max_bytes {
            decide(CaptureDecisionKind::TooLarge, &mut stats);
            continue;
        }
        // Sensitive check precedes prefix/echo/duplicate
        // handling and fingerprinting: a secret is withheld
        // whatever else is true of the observation, and no
        // hash of it is retained.
        if looks_sensitive(&obs.text) {
            decide(CaptureDecisionKind::SensitiveWithheld, &mut stats);
            continue;
        }
        if config
            .ignore_prefixes
            .iter()
            .any(|prefix| obs.text.starts_with(prefix.as_str()))
        {
            decide(CaptureDecisionKind::IgnoredPrefix, &mut stats);
            continue;
        }

        let print = fingerprint(&obs.text);
        if obs.self_write {
            echo = Some((print, obs.at_ms));
            decide(CaptureDecisionKind::SelfWrite, &mut stats);
            continue;
        }
        if let Some((echo_print, echo_at)) = echo {
            if print == echo_print && obs.at_ms.saturating_sub(echo_at) <= config.echo_window_ms {
                decide(CaptureDecisionKind::EchoSuppressed, &mut stats);
                continue;
            }
        }
        if let Some((last_print, last_at)) = last_accepted {
            if print == last_print {
                if obs.at_ms.saturating_sub(last_at) <= config.debounce_ms {
                    decide(CaptureDecisionKind::Debounced, &mut stats);
                } else {
                    decide(CaptureDecisionKind::Duplicate, &mut stats);
                }
                continue;
            }
            if obs.at_ms.saturating_sub(last_at) < config.min_interval_ms {
                decide(CaptureDecisionKind::TooSoon, &mut stats);
                continue;
            }
        }
        accepted_times.retain(|t| obs.at_ms.saturating_sub(*t) < 60_000);
        if accepted_times.len() >= config.max_per_minute {
            decide(CaptureDecisionKind::RateLimited, &mut stats);
            continue;
        }

        last_accepted = Some((print, obs.at_ms));
        accepted_times.push(obs.at_ms);
        stats.accepted_bytes += obs.text.len();
        if stats.first_accepted_ms.is_none() {
            stats.first_accepted_ms = Some(obs.at_ms);
        }
        stats.last_accepted_ms = Some(obs.at_ms);
        decide(CaptureDecisionKind::Accepted, &mut stats);
    }

    let end_ms = observations.last().map(|o| o.at_ms).unwrap_or(0);
    let idle_ms = stats
        .last_accepted_ms
        .map(|last| end_ms.saturating_sub(last).max(0))
        .unwrap_or(i64::MAX / 2);
    let recent = accepted_times
        .iter()
        .filter(|t| end_ms.saturating_sub(**t) < 60_000)
        .count();
    Ok(CaptureReport {
        decisions,
        stats,
        suggested_poll_ms: next_poll_interval_ms(idle_ms, recent),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(at_ms: i64, text: &str) -> Observation {
        Observation {
            at_ms,
            app: "editor".into(),
            text: text.into(),
            self_write: false,
        }
    }

    fn kinds(report: &CaptureReport) -> Vec<CaptureDecisionKind> {
        report.decisions.iter().map(|d| d.kind).collect()
    }

    #[test]
    fn accepts_distinct_copies_and_dedupes_repeats() {
        let stream = vec![
            obs(0, "alpha"),
            obs(100, "alpha"),
            obs(5_000, "alpha"),
            obs(6_000, "bravo"),
        ];
        let report = simulate_capture(&stream, &CaptureConfig::default()).unwrap();
        assert_eq!(
            kinds(&report),
            vec![
                CaptureDecisionKind::Accepted,
                CaptureDecisionKind::Debounced,
                CaptureDecisionKind::Duplicate,
                CaptureDecisionKind::Accepted,
            ]
        );
        assert_eq!(report.stats.accepted, 2);
        assert_eq!(report.stats.accepted_bytes, 10);
    }

    #[test]
    fn self_write_echo_is_suppressed_then_expires() {
        let mut write = obs(0, "pasted text");
        write.self_write = true;
        let stream = vec![write, obs(500, "pasted text"), obs(10_000, "pasted text")];
        let report = simulate_capture(&stream, &CaptureConfig::default()).unwrap();
        assert_eq!(
            kinds(&report),
            vec![
                CaptureDecisionKind::SelfWrite,
                CaptureDecisionKind::EchoSuppressed,
                CaptureDecisionKind::Accepted,
            ]
        );
    }

    #[test]
    fn sensitive_is_withheld_without_fingerprint_or_bytes() {
        let stream = vec![
            obs(0, "password: hunter2hunter2"),
            obs(1_000, "password: hunter2hunter2"),
            obs(2_000, "ordinary note"),
        ];
        let report = simulate_capture(&stream, &CaptureConfig::default()).unwrap();
        assert_eq!(report.stats.sensitive_withheld, 2);
        assert_eq!(report.stats.accepted_bytes, "ordinary note".len());
        assert_eq!(report.decisions[0].size, SizeBucket::Small);
        assert!(!format!("{report:?}").contains("hunter2"));
    }

    #[test]
    fn ignore_rules_empty_and_oversized() {
        let config = CaptureConfig {
            ignore_apps: vec!["PasswordVault".into()],
            ignore_prefixes: vec!["internal:".into()],
            max_bytes: 24,
            ..CaptureConfig::default()
        };
        let mut vault = obs(0, "anything");
        vault.app = "passwordvault".into();
        let stream = vec![
            vault,
            obs(1_000, "internal: state dump"),
            obs(2_000, "   "),
            obs(3_000, "this payload is far too long"),
        ];
        let report = simulate_capture(&stream, &config).unwrap();
        assert_eq!(
            kinds(&report),
            vec![
                CaptureDecisionKind::IgnoredApp,
                CaptureDecisionKind::IgnoredPrefix,
                CaptureDecisionKind::Empty,
                CaptureDecisionKind::TooLarge,
            ]
        );
    }

    #[test]
    fn rate_limit_and_too_soon_and_out_of_order() {
        let config = CaptureConfig {
            max_per_minute: 2,
            min_interval_ms: 500,
            ..CaptureConfig::default()
        };
        let stream = vec![
            obs(0, "one"),
            obs(100, "two"),
            obs(1_000, "two"),
            obs(2_000, "three"),
            obs(1_500, "late poll"),
            obs(61_000, "three"),
        ];
        let report = simulate_capture(&stream, &config).unwrap();
        assert_eq!(
            kinds(&report),
            vec![
                CaptureDecisionKind::Accepted,
                CaptureDecisionKind::TooSoon,
                CaptureDecisionKind::Accepted,
                CaptureDecisionKind::RateLimited,
                CaptureDecisionKind::OutOfOrder,
                CaptureDecisionKind::Accepted,
            ]
        );
    }

    #[test]
    fn poll_interval_tightens_with_activity_and_backs_off_idle() {
        assert_eq!(next_poll_interval_ms(0, 9), 100);
        assert_eq!(next_poll_interval_ms(1_000, 0), 250);
        assert_eq!(next_poll_interval_ms(60_000, 0), 1_000);
        assert_eq!(next_poll_interval_ms(3_600_000, 0), 5_000);
    }

    #[test]
    fn hostile_config_and_stream_are_refused() {
        let bad = CaptureConfig {
            debounce_ms: -1,
            ..CaptureConfig::default()
        };
        assert!(simulate_capture(&[], &bad).is_err());
        let huge = vec![obs(0, "x"); MAX_OBSERVATIONS + 1];
        assert!(simulate_capture(&huge, &CaptureConfig::default()).is_err());
    }

    #[test]
    fn app_labels_are_sanitised_for_logs() {
        let mut weird = obs(0, "note");
        weird.app = "evil\u{202e}app\n".into();
        let report = simulate_capture(&[weird], &CaptureConfig::default()).unwrap();
        assert!(!report.decisions[0].app.contains('\u{202e}'));
        assert!(!report.decisions[0].app.contains('\n'));
    }
}
