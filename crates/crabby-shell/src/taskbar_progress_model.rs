//! Taskbar progress model: per-window progress reporting for
//! long-running work (downloads, copies, renders, installs),
//! aggregated per app for the taskbar button and per window for
//! thumbnail overlays.
//!
//! What existed before: per-app badges and jump lists
//! ([`crate::taskbar_pins`]). What was missing is the progress
//! channel every desktop shell exposes (Windows
//! `ITaskbarList3::SetProgressState/SetProgressValue`, Unity
//! launcher progress, KDE task manager progress): a state
//! (normal / paused / error / indeterminate), a fraction, and
//! the aggregation rules when several windows of one app report
//! at once.
//!
//! Design rules, all enforced here rather than in renderers:
//! - Fractions are clamped to `0.0..=1.0`; NaN is rejected, so a
//!   buggy reporter can never paint a broken bar.
//! - Aggregation priority is Error > Paused > Normal >
//!   Indeterminate: the state most needing attention wins the
//!   button, matching Windows behaviour. Within the winning
//!   state the fraction is the mean of that state's windows, so
//!   one finished window does not hide a stalled sibling.
//! - Reports go stale: a window that stops reporting (crash,
//!   hung worker) expires after [`STALE_AFTER_SECS`] instead of
//!   pinning a phantom bar forever. Indeterminate reports expire
//!   faster ([`INDETERMINATE_STALE_SECS`]) because they carry no
//!   value to judge liveness by.
//! - Rate/ETA estimation uses an exponentially smoothed rate
//!   over reported fractions; ETA is only offered when the rate
//!   is positive and the sample span is meaningful, never as a
//!   fabricated number.
//! - No telemetry: everything is local, in-memory, and dropped
//!   when the window closes or the report expires.

use std::collections::BTreeMap;

/// Seconds after which a determinate report with no refresh is
/// treated as abandoned and removed.
pub const STALE_AFTER_SECS: i64 = 120;
/// Indeterminate reports carry no fraction, so liveness can only
/// be judged by refresh cadence; expire sooner.
pub const INDETERMINATE_STALE_SECS: i64 = 30;
/// Hard cap on tracked windows, so a runaway reporter cannot
/// grow the model without bound. New windows beyond the cap are
/// refused (existing ones keep updating).
pub const MAX_TRACKED_WINDOWS: usize = 512;
/// Minimum elapsed span before an ETA is offered.
pub const MIN_ETA_SPAN_SECS: f64 = 2.0;

/// Progress state for one window, mirroring the states desktop
/// shells render distinctly (colour / animation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProgressState {
    /// No progress to show; the bar is hidden.
    None,
    /// Working, fraction unknown; animated bar.
    Indeterminate,
    /// Working, fraction known.
    Normal,
    /// Suspended by user or system; fraction frozen.
    Paused,
    /// Failed or blocked needing attention; fraction frozen.
    Error,
}

impl ProgressState {
    /// Aggregation priority: higher wins the app button.
    pub fn priority(self) -> u8 {
        match self {
            ProgressState::None => 0,
            ProgressState::Indeterminate => 1,
            ProgressState::Normal => 2,
            ProgressState::Paused => 3,
            ProgressState::Error => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ProgressState::None => "No progress",
            ProgressState::Indeterminate => "Working",
            ProgressState::Normal => "In progress",
            ProgressState::Paused => "Paused",
            ProgressState::Error => "Needs attention",
        }
    }

    /// Theme token suffix renderers map to Light/Dark/Glass
    /// colours; the model itself stays colour-free.
    pub fn theme_token(self) -> &'static str {
        match self {
            ProgressState::None => "progress-none",
            ProgressState::Indeterminate => "progress-indeterminate",
            ProgressState::Normal => "progress-normal",
            ProgressState::Paused => "progress-paused",
            ProgressState::Error => "progress-error",
        }
    }

    pub fn is_determinate(self) -> bool {
        matches!(
            self,
            ProgressState::Normal | ProgressState::Paused | ProgressState::Error
        )
    }
}

/// One window's latest progress report.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowProgress {
    pub window_id: u64,
    pub app_id: String,
    pub state: ProgressState,
    /// `0.0..=1.0` for determinate states; ignored otherwise.
    pub fraction: f32,
    /// Optional short caption ("Copying 3 of 12 files"). Bounded
    /// and control-character free; see [`sanitize_caption`].
    pub caption: Option<String>,
    pub updated_unix: i64,
    /// Smoothed fraction-per-second rate for ETA; `None` until
    /// two determinate samples span enough time.
    rate_per_sec: Option<f64>,
    first_sample_unix: i64,
    first_fraction: f32,
}

impl WindowProgress {
    /// Whole percent for labels, rounded, clamped.
    pub fn percent(&self) -> u32 {
        (self.fraction.clamp(0.0, 1.0) * 100.0).round() as u32
    }

    /// Estimated seconds remaining, only when honestly
    /// computable: determinate Normal state, positive smoothed
    /// rate, meaningful sample span, not already complete.
    pub fn eta_secs(&self, now_unix: i64) -> Option<f64> {
        if self.state != ProgressState::Normal {
            return None;
        }
        let rate = self.rate_per_sec?;
        if rate <= 0.0 || self.fraction >= 1.0 {
            return None;
        }
        if now_unix.saturating_sub(self.first_sample_unix) as f64 <= MIN_ETA_SPAN_SECS {
            return None;
        }
        Some((1.0 - self.fraction as f64) / rate)
    }

    /// Accessibility label for the button/thumbnail, e.g.
    /// "In progress, 42 percent, Copying 3 of 12 files".
    pub fn a11y_label(&self) -> String {
        let mut s = String::from(self.state.label());
        if self.state.is_determinate() {
            s.push_str(&format!(", {} percent", self.percent()));
        }
        if let Some(c) = &self.caption {
            s.push_str(", ");
            s.push_str(c);
        }
        s
    }

    fn is_stale(&self, now_unix: i64) -> bool {
        let limit = if self.state == ProgressState::Indeterminate {
            INDETERMINATE_STALE_SECS
        } else {
            STALE_AFTER_SECS
        };
        // A stamp implausibly far in the future (forged or a
        // broken clock, e.g. i64::MAX) is stale too: without
        // this it would pin a phantom bar until wall time
        // caught up. Small clock skew within the limit is
        // tolerated.
        now_unix.saturating_sub(self.updated_unix) > limit
            || self.updated_unix > now_unix.saturating_add(limit)
    }
}

/// Aggregated progress for one app's taskbar button.
#[derive(Clone, Debug, PartialEq)]
pub struct AppProgress {
    pub app_id: String,
    pub state: ProgressState,
    /// Mean fraction of the windows in the winning state.
    pub fraction: f32,
    pub window_count: usize,
    /// Windows in Error state, surfaced separately so the UI can
    /// badge even when another state somehow wins (it cannot
    /// today; Error has top priority, but the count is still the
    /// honest number to show in tooltips).
    pub error_windows: usize,
    pub paused_windows: usize,
}

impl AppProgress {
    pub fn percent(&self) -> u32 {
        (self.fraction.clamp(0.0, 1.0) * 100.0).round() as u32
    }

    /// Tooltip text: "42% - 3 windows, 1 paused".
    pub fn tooltip(&self) -> String {
        let mut s = if self.state.is_determinate() {
            format!("{}%", self.percent())
        } else {
            self.state.label().to_string()
        };
        if self.window_count > 1 {
            s.push_str(&format!(" - {} windows", self.window_count));
        }
        if self.error_windows > 0 {
            s.push_str(&format!(", {} needs attention", self.error_windows));
        }
        if self.paused_windows > 0 {
            s.push_str(&format!(", {} paused", self.paused_windows));
        }
        s
    }
}

/// Why a report was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// Fraction was NaN or infinite.
    InvalidFraction,
    /// Empty or control-character app id.
    InvalidAppId,
    /// Model at [`MAX_TRACKED_WINDOWS`]; new window refused.
    CapacityFull,
    /// The window already has a live report from a different
    /// app; another app cannot clear or hijack it. (A stale
    /// report may be taken over: window ids get reused.)
    WindowOwnedByOtherApp,
}

/// Bound and clean a caption: control characters stripped,
/// whitespace collapsed, capped at 80 chars on a char boundary.
pub fn sanitize_caption(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_space = true; // trims leading space too
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        last_space = false;
        if out.chars().count() >= 80 {
            break;
        }
    }
    let trimmed = out.trim_end().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn valid_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.chars().count() <= 128
        && !app_id.chars().any(|c| c.is_control() || c == '\t')
}

/// The progress store. Keyed by window id; app aggregation is
/// derived, never stored, so it cannot drift from window state.
#[derive(Clone, Debug, Default)]
pub struct TaskbarProgress {
    windows: BTreeMap<u64, WindowProgress>,
}

impl TaskbarProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.windows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    /// Report (or refresh) one window's progress. Reporting
    /// [`ProgressState::None`] clears the window, matching how
    /// apps dismiss their bar on completion. Fraction is clamped
    /// for determinate states; NaN/infinite is refused and the
    /// previous report (if any) is kept.
    pub fn report(
        &mut self,
        window_id: u64,
        app_id: &str,
        state: ProgressState,
        fraction: f32,
        caption: Option<&str>,
        now_unix: i64,
    ) -> Result<(), ReportError> {
        // Identity first, even for a clearing report: an
        // empty or foreign app id must not clear (or, below,
        // replace) another app's live report for this window.
        if !valid_app_id(app_id) {
            return Err(ReportError::InvalidAppId);
        }
        if let Some(existing) = self.windows.get(&window_id) {
            if existing.app_id != app_id
                && (state == ProgressState::None || !existing.is_stale(now_unix))
            {
                return Err(ReportError::WindowOwnedByOtherApp);
            }
        }
        if state == ProgressState::None {
            self.windows.remove(&window_id);
            return Ok(());
        }
        if state.is_determinate() && !fraction.is_finite() {
            return Err(ReportError::InvalidFraction);
        }
        let fraction = if state.is_determinate() {
            fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if !self.windows.contains_key(&window_id) && self.windows.len() >= MAX_TRACKED_WINDOWS {
            // Dead reports must not crowd out live windows
            // (proof22): expire stale entries first.
            self.expire_stale(now_unix);
        }
        if !self.windows.contains_key(&window_id) && self.windows.len() >= MAX_TRACKED_WINDOWS {
            return Err(ReportError::CapacityFull);
        }
        let caption = caption.and_then(sanitize_caption);
        match self.windows.get_mut(&window_id) {
            Some(existing) if existing.app_id == app_id => {
                // Smooth the rate only across forward Normal
                // progress; a restart (fraction drops) resets
                // estimation instead of producing a negative ETA.
                if state == ProgressState::Normal
                    && existing.state == ProgressState::Normal
                    && fraction >= existing.fraction
                    && now_unix > existing.updated_unix
                {
                    let dt = now_unix.saturating_sub(existing.updated_unix) as f64;
                    let inst = (fraction - existing.fraction) as f64 / dt;
                    existing.rate_per_sec = Some(match existing.rate_per_sec {
                        Some(prev) => prev * 0.7 + inst * 0.3,
                        None => inst,
                    });
                } else if fraction < existing.fraction || state != ProgressState::Normal {
                    existing.rate_per_sec = None;
                    existing.first_sample_unix = now_unix;
                    existing.first_fraction = fraction;
                }
                existing.state = state;
                existing.fraction = fraction;
                existing.caption = caption;
                existing.updated_unix = now_unix;
            }
            _ => {
                self.windows.insert(
                    window_id,
                    WindowProgress {
                        window_id,
                        app_id: app_id.to_string(),
                        state,
                        fraction,
                        caption,
                        updated_unix: now_unix,
                        rate_per_sec: None,
                        first_sample_unix: now_unix,
                        first_fraction: fraction,
                    },
                );
            }
        }
        Ok(())
    }

    /// Window closed: drop its report immediately.
    pub fn window_closed(&mut self, window_id: u64) -> bool {
        self.windows.remove(&window_id).is_some()
    }

    /// All windows of an app closed / app exited.
    pub fn app_exited(&mut self, app_id: &str) -> usize {
        let before = self.windows.len();
        self.windows.retain(|_, w| w.app_id != app_id);
        before - self.windows.len()
    }

    /// Remove stale reports; returns how many expired. Callers
    /// run this on their existing tick, no timer lives here.
    pub fn expire_stale(&mut self, now_unix: i64) -> usize {
        let before = self.windows.len();
        self.windows.retain(|_, w| !w.is_stale(now_unix));
        before - self.windows.len()
    }

    pub fn window(&self, window_id: u64) -> Option<&WindowProgress> {
        self.windows.get(&window_id)
    }

    /// Aggregated button state for one app, or `None` when the
    /// app has no reporting windows (button shows no bar).
    pub fn app_progress(&self, app_id: &str) -> Option<AppProgress> {
        let wins: Vec<&WindowProgress> = self
            .windows
            .values()
            .filter(|w| w.app_id == app_id)
            .collect();
        if wins.is_empty() {
            return None;
        }
        let winning = wins
            .iter()
            .map(|w| w.state)
            .max_by_key(|s| s.priority())
            .unwrap_or(ProgressState::None);
        let in_state: Vec<&&WindowProgress> = wins.iter().filter(|w| w.state == winning).collect();
        let fraction = if winning.is_determinate() && !in_state.is_empty() {
            in_state.iter().map(|w| w.fraction).sum::<f32>() / in_state.len() as f32
        } else {
            0.0
        };
        Some(AppProgress {
            app_id: app_id.to_string(),
            state: winning,
            fraction,
            window_count: wins.len(),
            error_windows: wins
                .iter()
                .filter(|w| w.state == ProgressState::Error)
                .count(),
            paused_windows: wins
                .iter()
                .filter(|w| w.state == ProgressState::Paused)
                .count(),
        })
    }

    /// Every app with progress, app-id sorted for stable UI.
    pub fn all_apps(&self) -> Vec<AppProgress> {
        let mut ids: Vec<&str> = self.windows.values().map(|w| w.app_id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.into_iter()
            .filter_map(|id| self.app_progress(id))
            .collect()
    }

    /// Apps needing attention (any Error window), for tray /
    /// notification-center surfacing. Sorted by app id.
    pub fn attention_apps(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .windows
            .values()
            .filter(|w| w.state == ProgressState::Error)
            .map(|w| w.app_id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
}

/// Human ETA: "about 5 seconds", "about 3 minutes",
/// "about 2 hours". `None` stays `None` upstream; this only
/// formats a value the model already vouched for.
pub fn format_eta(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "unknown".to_string();
    }
    if secs < 90.0 {
        let n = secs.round().max(1.0) as u64;
        format!("about {n} second{}", if n == 1 { "" } else { "s" })
    } else if secs < 5400.0 {
        let n = (secs / 60.0).round().max(1.0) as u64;
        format!("about {n} minute{}", if n == 1 { "" } else { "s" })
    } else {
        let n = (secs / 3600.0).round().max(1.0) as u64;
        format!("about {n} hour{}", if n == 1 { "" } else { "s" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(
        m: &mut TaskbarProgress,
        win: u64,
        app: &str,
        state: ProgressState,
        frac: f32,
        now: i64,
    ) {
        m.report(win, app, state, frac, None, now).unwrap();
    }

    #[test]
    fn fraction_clamped_and_nan_refused_keeping_previous() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 1.7, 100);
        assert_eq!(m.window(1).unwrap().fraction, 1.0);
        report(&mut m, 1, "files", ProgressState::Normal, -0.5, 101);
        assert_eq!(m.window(1).unwrap().fraction, 0.0);
        assert_eq!(
            m.report(1, "files", ProgressState::Normal, f32::NAN, None, 102),
            Err(ReportError::InvalidFraction)
        );
        assert_eq!(m.window(1).unwrap().fraction, 0.0);
        assert_eq!(
            m.report(2, "", ProgressState::Normal, 0.5, None, 102),
            Err(ReportError::InvalidAppId)
        );
    }

    #[test]
    fn none_state_clears_and_close_and_exit_drop() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 0);
        report(&mut m, 2, "files", ProgressState::Normal, 0.5, 0);
        report(&mut m, 3, "mail", ProgressState::Indeterminate, 0.0, 0);
        report(&mut m, 1, "files", ProgressState::None, 0.0, 1);
        assert!(m.window(1).is_none());
        assert!(m.window_closed(2));
        assert!(!m.window_closed(2));
        assert_eq!(m.app_exited("mail"), 1);
        assert!(m.is_empty());
    }

    #[test]
    fn aggregation_priority_error_paused_normal_indeterminate() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Indeterminate, 0.0, 0);
        report(&mut m, 2, "files", ProgressState::Normal, 0.4, 0);
        let a = m.app_progress("files").unwrap();
        assert_eq!(a.state, ProgressState::Normal);
        assert_eq!(a.fraction, 0.4);
        report(&mut m, 3, "files", ProgressState::Paused, 0.8, 0);
        let a = m.app_progress("files").unwrap();
        assert_eq!(a.state, ProgressState::Paused);
        assert_eq!(a.fraction, 0.8);
        assert_eq!(a.paused_windows, 1);
        report(&mut m, 4, "files", ProgressState::Error, 0.25, 0);
        let a = m.app_progress("files").unwrap();
        assert_eq!(a.state, ProgressState::Error);
        assert_eq!(a.fraction, 0.25);
        assert_eq!(a.window_count, 4);
        assert_eq!(m.attention_apps(), vec!["files".to_string()]);
        assert!(m.app_progress("absent").is_none());
    }

    #[test]
    fn winning_state_fraction_is_mean_of_that_state_only() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.2, 0);
        report(&mut m, 2, "files", ProgressState::Normal, 0.6, 0);
        report(&mut m, 3, "files", ProgressState::Indeterminate, 0.0, 0);
        let a = m.app_progress("files").unwrap();
        assert!((a.fraction - 0.4).abs() < 1e-6);
        assert_eq!(a.percent(), 40);
        assert_eq!(a.tooltip(), "40% - 3 windows");
    }

    #[test]
    fn stale_reports_expire_indeterminate_first() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 0);
        report(&mut m, 2, "mail", ProgressState::Indeterminate, 0.0, 0);
        assert_eq!(m.expire_stale(INDETERMINATE_STALE_SECS), 0);
        assert_eq!(m.expire_stale(INDETERMINATE_STALE_SECS + 1), 1);
        assert!(m.window(1).is_some());
        // Refresh keeps it alive.
        report(&mut m, 1, "files", ProgressState::Normal, 0.6, 100);
        assert_eq!(m.expire_stale(100 + STALE_AFTER_SECS), 0);
        assert_eq!(m.expire_stale(100 + STALE_AFTER_SECS + 1), 1);
        assert!(m.is_empty());
    }

    #[test]
    fn eta_needs_rate_span_and_normal_state() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.0, 0);
        assert_eq!(m.window(1).unwrap().eta_secs(10), None);
        // 0 -> 0.5 in 10s: rate 0.05/s, ETA about 10s.
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 10);
        let eta = m.window(1).unwrap().eta_secs(10).unwrap();
        assert!((eta - 10.0).abs() < 0.01, "eta {eta}");
        // Paused: no ETA even with a known rate.
        report(&mut m, 1, "files", ProgressState::Paused, 0.5, 11);
        assert_eq!(m.window(1).unwrap().eta_secs(11), None);
        // Restart (fraction drops) resets estimation.
        report(&mut m, 1, "files", ProgressState::Normal, 0.1, 12);
        assert_eq!(m.window(1).unwrap().eta_secs(20), None);
        // Complete: no ETA.
        report(&mut m, 1, "files", ProgressState::Normal, 0.9, 22);
        report(&mut m, 1, "files", ProgressState::Normal, 1.0, 23);
        assert_eq!(m.window(1).unwrap().eta_secs(23), None);
    }

    #[test]
    fn caption_sanitized_and_a11y_label() {
        assert_eq!(
            sanitize_caption("  Copying\t3\nof  12 files\u{7} "),
            Some("Copying 3 of 12 files".to_string())
        );
        assert_eq!(sanitize_caption(" \t\n "), None);
        let long = "x".repeat(200);
        assert_eq!(sanitize_caption(&long).unwrap().chars().count(), 80);
        let mut m = TaskbarProgress::new();
        m.report(
            1,
            "files",
            ProgressState::Normal,
            0.42,
            Some("Copying 3 of 12 files"),
            0,
        )
        .unwrap();
        assert_eq!(
            m.window(1).unwrap().a11y_label(),
            "In progress, 42 percent, Copying 3 of 12 files"
        );
    }

    #[test]
    fn capacity_refuses_new_windows_but_updates_existing() {
        let mut m = TaskbarProgress::new();
        for i in 0..MAX_TRACKED_WINDOWS as u64 {
            report(&mut m, i, "files", ProgressState::Normal, 0.5, 0);
        }
        assert_eq!(
            m.report(9999, "files", ProgressState::Normal, 0.5, None, 0),
            Err(ReportError::CapacityFull)
        );
        report(&mut m, 0, "files", ProgressState::Normal, 0.9, 1);
        assert_eq!(m.window(0).unwrap().fraction, 0.9);
    }

    #[test]
    fn window_reassigned_to_another_app_replaces_report() {
        // Reassignment only once the previous report is stale
        // (window-id reuse); a live report cannot be hijacked
        // (see proof5_progress_identity_and_future_stamp).
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 0);
        report(
            &mut m,
            1,
            "mail",
            ProgressState::Normal,
            0.1,
            STALE_AFTER_SECS + 1,
        );
        assert!(m.app_progress("files").is_none());
        assert_eq!(m.app_progress("mail").unwrap().fraction, 0.1);
    }

    #[test]
    fn all_apps_sorted_and_eta_formatting() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "zeta", ProgressState::Normal, 0.5, 0);
        report(&mut m, 2, "alpha", ProgressState::Indeterminate, 0.0, 0);
        let apps = m.all_apps();
        assert_eq!(apps[0].app_id, "alpha");
        assert_eq!(apps[0].tooltip(), "Working");
        assert_eq!(apps[1].app_id, "zeta");
        assert_eq!(format_eta(1.0), "about 1 second");
        assert_eq!(format_eta(45.0), "about 45 seconds");
        assert_eq!(format_eta(180.0), "about 3 minutes");
        assert_eq!(format_eta(7200.0), "about 2 hours");
        assert_eq!(format_eta(f64::NAN), "unknown");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_progress_identity_and_future_stamp() {
        let mut m = TaskbarProgress::new();
        m.report(1, "app-a", ProgressState::Normal, 0.5, None, 1_000)
            .unwrap();
        // Another app (or an empty id) cannot clear/hijack it.
        assert!(m
            .report(1, "", ProgressState::None, 0.0, None, 1_001)
            .is_err());
        assert!(m
            .report(1, "app-b", ProgressState::None, 0.0, None, 1_001)
            .is_err());
        assert!(m
            .report(1, "app-b", ProgressState::Normal, 0.9, None, 1_001)
            .is_err());
        assert_eq!(m.window(1).unwrap().app_id, "app-a");
        // Future-dated report does not pin forever.
        let mut m = TaskbarProgress::new();
        m.report(2, "app-a", ProgressState::Normal, 0.5, None, i64::MAX)
            .unwrap();
        assert_eq!(m.expire_stale(1_700_000_000), 1);
        assert!(m.is_empty());
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_stale_reports_do_not_crowd_out_new_window() {
        let mut m = TaskbarProgress::new();
        for i in 0..MAX_TRACKED_WINDOWS as u64 {
            m.report(i + 1, "files", ProgressState::Normal, 0.5, None, 0)
                .unwrap();
        }
        assert!(m
            .report(
                9999,
                "files",
                ProgressState::Normal,
                0.5,
                None,
                STALE_AFTER_SECS + 1
            )
            .is_ok());
    }
}
