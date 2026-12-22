//! Speed test dialog: runs `crabby_core::run_speed_test` on a worker
//! thread and shows the results with their methodology, so the
//! numbers are shareable without becoming a misleading claim.
//!
//! Entry points: command palette ("Speed Test…"), the background
//! context menu (Tools group), and the `CRABBY_SPEEDTEST=1` debug
//! hook (`=run` also starts immediately; `CRABBY_SPEEDTEST_ENTRIES`
//! / `CRABBY_SPEEDTEST_COPY_FILES` shrink the fixture for tests).

use crate::*;
use crabby_core::{
    run_speed_test, speed_fmt_bytes, speed_fmt_duration, SpeedConfig, SpeedProgress, SpeedReport,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

enum SpeedMsg {
    Progress(SpeedProgress),
    Done(Result<SpeedReport, String>),
}

pub(crate) struct SpeedDlg {
    config: SpeedConfig,
    running: bool,
    stage: String,
    detail: String,
    fraction: f32,
    started: Option<Instant>,
    report: Option<SpeedReport>,
    error: Option<String>,
    copied: bool,
    cancel: Arc<AtomicBool>,
    rx: Option<Receiver<SpeedMsg>>,
}

impl SpeedDlg {
    fn new(config: SpeedConfig) -> Self {
        Self {
            config,
            running: false,
            stage: String::new(),
            detail: String::new(),
            fraction: 0.0,
            started: None,
            report: None,
            error: None,
            copied: false,
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
        }
    }
}

/// Canonical debug-hook count: plain decimal in range, or None.
/// Out-of-range/signed/padded values are refused (default kept),
/// never silently clamped into a different fixture than asked.
fn parse_env_count(value: &str, min: usize, max: usize) -> Option<usize> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    let n: usize = value.parse().ok()?;
    (min..=max).contains(&n).then_some(n)
}

/// Progress fraction that can never be NaN/inf in the UI.
fn sane_fraction(fraction: f32) -> f32 {
    if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Fixture sizes, with debug-hook overrides for screenshots/tests.
fn speed_config() -> SpeedConfig {
    let mut config = SpeedConfig::default();
    if let Some(entries) = std::env::var("CRABBY_SPEEDTEST_ENTRIES")
        .ok()
        .and_then(|v| parse_env_count(&v, 100, 500_000))
    {
        config.entries = entries;
    }
    if let Some(files) = std::env::var("CRABBY_SPEEDTEST_COPY_FILES")
        .ok()
        .and_then(|v| parse_env_count(&v, 10, 50_000))
    {
        config.copy_files = files;
    }
    config
}

fn dialog_rect(w: f32, h: f32) -> Rect {
    let bw = 736.0f32.min(w - 32.0).max(360.0);
    let bh = 584.0f32.min(h - 32.0).max(400.0);
    Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
}

/// (run/cancel, copy, close) button rects, shared by draw + click.
fn button_rects(r: Rect) -> (Rect, Rect, Rect) {
    let y = r.bottom() - 64.0;
    let close = Rect::new(r.right() - 24.0 - 104.0, y, 104.0, 40.0);
    let copy = Rect::new(close.left() - 12.0 - 148.0, y, 148.0, 40.0);
    let run = Rect::new(r.left() + 24.0, y, 168.0, 40.0);
    (run, copy, close)
}

impl App {
    pub(crate) fn open_speed_test(&mut self, autostart: bool) {
        if self.speed.is_none() {
            self.speed = Some(SpeedDlg::new(speed_config()));
        }
        self.focus = Focus::None;
        if autostart {
            self.start_speed_test();
        }
    }

    pub(crate) fn start_speed_test(&mut self) {
        let Some(dlg) = &mut self.speed else { return };
        if dlg.running {
            return;
        }
        dlg.running = true;
        dlg.report = None;
        dlg.error = None;
        dlg.copied = false;
        dlg.stage = crate::i18n::t("speed.stage_preparing");
        dlg.detail = crate::i18n::t("speed.starting");
        dlg.fraction = 0.0;
        dlg.started = Some(Instant::now());
        dlg.cancel = Arc::new(AtomicBool::new(false));
        let cancel = dlg.cancel.clone();
        let config = dlg.config.clone();
        let (tx, rx) = channel::<SpeedMsg>();
        dlg.rx = Some(rx);
        std::thread::Builder::new()
            .name("crabby-speedtest".into())
            .spawn(move || {
                let progress_tx = tx.clone();
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let result = run_speed_test(&config, &cancel, &mut |p| {
                    // Copy progress can fire per file; throttle the
                    // channel so the UI thread is not flooded.
                    if last_sent.elapsed() >= Duration::from_millis(80) || p.fraction >= 0.99 {
                        last_sent = Instant::now();
                        let _ = progress_tx.send(SpeedMsg::Progress(p.clone()));
                    }
                });
                let _ = tx.send(SpeedMsg::Done(result));
            })
            .expect("spawn speed test thread");
    }

    fn cancel_speed_test(&mut self) {
        if let Some(dlg) = &self.speed {
            dlg.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// Drain worker messages. Returns true when the dialog changed
    /// (or is running, so the elapsed timer keeps repainting).
    pub(crate) fn poll_speed_test(&mut self) -> bool {
        let Some(dlg) = &mut self.speed else {
            return false;
        };
        let mut changed = dlg.running;
        if let Some(rx) = &dlg.rx {
            while let Ok(msg) = rx.try_recv() {
                changed = true;
                match msg {
                    SpeedMsg::Progress(p) => {
                        dlg.stage = match p.stage {
                            "Preparing fixtures" => crate::i18n::t("speed.stage_preparing"),
                            "Folder open" => crate::i18n::t("speed.stage_folder"),
                            "Search" => crate::i18n::t("speed.stage_search"),
                            "Small-file copy" => crate::i18n::t("speed.stage_copy"),
                            "Verifying" => crate::i18n::t("speed.stage_verifying"),
                            "Done" => crate::i18n::t("speed.stage_done"),
                            other => other.to_string(),
                        };
                        dlg.detail = p.detail;
                        dlg.fraction = sane_fraction(p.fraction);
                    }
                    SpeedMsg::Done(Ok(report)) => {
                        dlg.running = false;
                        dlg.fraction = 1.0;
                        dlg.report = Some(report);
                        dlg.rx = None;
                        break;
                    }
                    SpeedMsg::Done(Err(err)) => {
                        eprintln!("crabbyfiles: speed test failed: {err}");
                        dlg.running = false;
                        dlg.error = Some(if err == "cancelled" {
                            crate::i18n::t("speed.cancelled")
                        } else {
                            err
                        });
                        dlg.rx = None;
                        break;
                    }
                }
            }
        }
        changed
    }

    pub(crate) fn speed_test_key(
        &mut self,
        key: Key,
        mods: Modifiers,
        window: &mut dyn Window,
    ) -> bool {
        let Some(dlg) = &self.speed else {
            return false;
        };
        let running = dlg.running;
        let has_report = dlg.report.is_some();
        match key {
            Key::Escape => {
                if running {
                    self.cancel_speed_test();
                } else {
                    self.speed = None;
                }
            }
            Key::Enter if !running => self.start_speed_test(),
            Key::Char('c') if has_report && !mods.primary() => {
                self.copy_speed_results(window);
            }
            _ => {}
        }
        true
    }

    fn copy_speed_results(&mut self, window: &mut dyn Window) {
        if let Some(report) = self.speed.as_ref().and_then(|d| d.report.as_ref()) {
            let text = report.to_text();
            window.set_clipboard_text(text.clone());
            window.set_primary_text(text);
            if let Some(dlg) = &mut self.speed {
                dlg.copied = true;
            }
        }
    }

    pub(crate) fn speed_test_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        if self.speed.is_none() {
            return false;
        }
        let r = dialog_rect(w, h);
        let pt = Point::new(x, y);
        let (run, copy, close) = button_rects(r);
        let running = self.speed.as_ref().is_some_and(|d| d.running);
        if run.contains(pt) {
            if running {
                self.cancel_speed_test();
            } else {
                self.start_speed_test();
            }
        } else if copy.contains(pt) {
            self.copy_speed_results(window);
        } else if close.contains(pt) {
            if running {
                self.cancel_speed_test();
            } else {
                self.speed = None;
            }
        } else if !r.contains(pt) && !running {
            self.speed = None;
        }
        true
    }

    pub(crate) fn draw_speed_test(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.speed else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = dialog_rect(w, h);
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 8.0),
            28.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 14.0, t.dialog_surface());
        p.border(r, 14.0, 1.0, t.border);

        // Header: gauge glyph + title + honest subtitle.
        icons::glyph(
            p,
            Rect::new(r.left() + 24.0, r.top() + 22.0, 26.0, 26.0),
            icons::Glyph::Gauge,
            t.accent,
        );
        text.draw(
            p,
            &crate::i18n::t("speed.title"),
            r.left() + 62.0,
            r.top() + 44.0,
            20.0,
            t.text,
        );
        let subtitle = crate::i18n::t("speed.subtitle");
        text.draw(
            p,
            &text.fit(&subtitle, 12.5, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 68.0,
            12.5,
            t.text_muted,
        );

        let content_x = r.left() + 24.0;
        let content_w = r.width() - 48.0;
        if dlg.running {
            let y = r.top() + 104.0;
            text.draw(p, &dlg.stage, content_x, y, 16.0, t.text);
            text.draw(
                p,
                &text.fit(&dlg.detail, 13.0, content_w),
                content_x,
                y + 28.0,
                13.0,
                t.text_muted,
            );
            let bar = Rect::new(content_x, y + 52.0, content_w, 10.0);
            p.rounded_rect(bar, 5.0, t.surface_hover);
            let fill_w = (bar.width() * dlg.fraction).max(10.0);
            p.rounded_rect(
                Rect::new(bar.left(), bar.top(), fill_w, bar.height()),
                5.0,
                t.accent,
            );
            let elapsed = dlg
                .started
                .map(|s| speed_fmt_duration(s.elapsed()))
                .unwrap_or_default();
            text.draw(
                p,
                &crate::i18n::tf(
                    "speed.progress",
                    &[
                        ("pct", &((dlg.fraction * 100.0).round() as i32).to_string()),
                        ("elapsed", &elapsed),
                    ],
                ),
                content_x,
                y + 92.0,
                12.5,
                t.text_muted,
            );
        } else if let Some(report) = &dlg.report {
            // Three result cards.
            let cards: [(String, String, String, f32); 3] = [
                (
                    crate::i18n::tf(
                        "speed.card_folder",
                        &[("count", &crate::i18n::fmt_int(report.entries as i64))],
                    ),
                    speed_fmt_duration(report.open_median),
                    crate::i18n::tf(
                        "speed.card_folder_detail",
                        &[
                            ("runs", &crate::i18n::fmt_int(report.open_runs as i64)),
                            ("best", &speed_fmt_duration(report.open_best)),
                            ("rate", &format!("{:.0}", report.open_entries_per_sec())),
                        ],
                    ),
                    (report.open_entries_per_sec() / 500_000.0) as f32,
                ),
                (
                    crate::i18n::tf(
                        "speed.card_search",
                        &[
                            ("query", &report.search_query),
                            ("count", &crate::i18n::fmt_int(report.entries as i64)),
                        ],
                    ),
                    speed_fmt_duration(report.search_median),
                    crate::i18n::tf(
                        "speed.card_search_detail",
                        &[
                            ("runs", &crate::i18n::fmt_int(report.search_runs as i64)),
                            (
                                "matches",
                                &crate::i18n::fmt_int(report.search_matches as i64),
                            ),
                            ("rate", &format!("{:.0}", report.search_entries_per_sec())),
                        ],
                    ),
                    (report.search_entries_per_sec() / 5_000_000.0) as f32,
                ),
                (
                    crate::i18n::tf(
                        "speed.card_copy",
                        &[
                            ("count", &crate::i18n::fmt_int(report.copy_files as i64)),
                            ("size", &speed_fmt_bytes(report.copy_file_bytes as u64)),
                        ],
                    ),
                    speed_fmt_duration(report.copy_time),
                    crate::i18n::tf(
                        "speed.card_copy_detail",
                        &[
                            ("rate", &format!("{:.0}", report.copy_files_per_sec())),
                            ("mib", &format!("{:.1}", report.copy_mib_per_sec())),
                            ("folders", &crate::i18n::fmt_int(report.copy_folders as i64)),
                            ("workers", &crate::i18n::fmt_int(report.copy_workers as i64)),
                        ],
                    ),
                    (report.copy_files_per_sec() / 20_000.0) as f32,
                ),
            ];
            let mut y = r.top() + 92.0;
            for (label, value, detail, frac) in &cards {
                let card = Rect::new(content_x, y, content_w, 76.0);
                p.rounded_rect(card, 10.0, t.background);
                p.border(card, 10.0, 1.0, t.border);
                text.draw(
                    p,
                    &text.fit(label, 13.5, content_w - 190.0),
                    card.left() + 16.0,
                    card.top() + 28.0,
                    13.5,
                    t.text,
                );
                let vw = text.width(value, 24.0);
                text.draw(
                    p,
                    value,
                    card.right() - 16.0 - vw,
                    card.top() + 34.0,
                    24.0,
                    t.accent,
                );
                text.draw(
                    p,
                    &text.fit(detail, 12.0, content_w - 32.0),
                    card.left() + 16.0,
                    card.top() + 52.0,
                    12.0,
                    t.text_muted,
                );
                // Illustrative bar, capped (caps in methodology).
                let bar = Rect::new(
                    card.left() + 16.0,
                    card.bottom() - 12.0,
                    content_w - 32.0,
                    4.0,
                );
                p.rounded_rect(bar, 2.0, t.surface_hover);
                p.rounded_rect(
                    Rect::new(
                        bar.left(),
                        bar.top(),
                        (bar.width() * frac.clamp(0.02, 1.0)).max(6.0),
                        bar.height(),
                    ),
                    2.0,
                    t.accent,
                );
                y += 88.0;
            }
            let notes = [
                crate::i18n::tf(
                    "speed.note_setup",
                    &[
                        ("setup", &speed_fmt_duration(report.setup)),
                        ("total", &speed_fmt_duration(report.total)),
                    ],
                ),
                crate::i18n::t("speed.note_warm"),
                crate::i18n::t("speed.note_folder"),
                crate::i18n::t("speed.note_verified"),
                crate::i18n::t("speed.note_machine"),
                crate::i18n::t("speed.note_elsewhere"),
                crate::i18n::tf(
                    "speed.note_fixtures",
                    &[("path", &report.temp_root.display().to_string())],
                ),
            ];
            let mut ny = y + 8.0;
            for note in &notes {
                text.draw(
                    p,
                    &text.fit(note, 12.0, content_w),
                    content_x,
                    ny,
                    12.0,
                    t.text_muted,
                );
                ny += 19.0;
            }
            if dlg.copied {
                text.draw(
                    p,
                    &crate::i18n::t("speed.copied_status"),
                    content_x,
                    r.bottom() - 76.0,
                    12.0,
                    t.accent,
                );
            }
        } else {
            // Idle / failed explainer.
            let cfg = &dlg.config;
            let mut y = r.top() + 110.0;
            if let Some(err) = &dlg.error {
                // Wrap by characters so the tail (the actual OS
                // error) is not ellipsized away.
                let mut rest = err.as_str();
                for _ in 0..3 {
                    if rest.is_empty() {
                        break;
                    }
                    let mut end = rest.len().min(88);
                    while end < rest.len() && !rest.is_char_boundary(end) {
                        end += 1;
                    }
                    text.draw(p, &rest[..end], content_x, y, 13.0, t.danger);
                    rest = &rest[end..];
                    y += 22.0;
                }
                y += 14.0;
            }
            let lines = [
                crate::i18n::tf(
                    "speed.explain1",
                    &[
                        ("count", &crate::i18n::fmt_int(cfg.entries as i64)),
                        ("runs", &crate::i18n::fmt_int(cfg.open_runs as i64)),
                    ],
                ),
                crate::i18n::tf(
                    "speed.explain2",
                    &[
                        ("count", &crate::i18n::fmt_int(cfg.entries as i64)),
                        ("runs", &crate::i18n::fmt_int(cfg.search_runs as i64)),
                    ],
                ),
                crate::i18n::tf(
                    "speed.explain3",
                    &[
                        ("count", &crate::i18n::fmt_int(cfg.copy_files as i64)),
                        ("size", &speed_fmt_bytes(cfg.copy_file_bytes as u64)),
                        ("folders", &crate::i18n::fmt_int(cfg.copy_folders as i64)),
                    ],
                ),
                String::new(),
                crate::i18n::t("speed.explain_honest"),
            ];
            for line in &lines {
                if !line.is_empty() {
                    text.draw(
                        p,
                        &text.fit(line, 13.5, content_w),
                        content_x,
                        y,
                        13.5,
                        t.text,
                    );
                }
                y += 26.0;
            }
        }

        // Buttons.
        let (run, copy, close) = button_rects(r);
        let run_label = if dlg.running {
            crate::i18n::t("common.cancel")
        } else if dlg.report.is_some() || dlg.error.is_some() {
            crate::i18n::t("speed.run_again")
        } else {
            crate::i18n::t("speed.run")
        };
        self.draw_segment(p, text, run, &run_label, !dlg.running);
        if dlg.report.is_some() {
            self.draw_segment(
                p,
                text,
                copy,
                &if dlg.copied {
                    crate::i18n::t("common.copied")
                } else {
                    crate::i18n::t("speed.copy_results")
                },
                false,
            );
        }
        self.draw_segment(p, text, close, &crate::i18n::t("common.close"), false);
        text.draw(
            p,
            &if dlg.running {
                crate::i18n::t("speed.hint_cancel")
            } else if dlg.report.is_some() {
                crate::i18n::t("speed.hint_done")
            } else {
                crate::i18n::t("speed.hint_idle")
            },
            content_x,
            r.bottom() - 14.0,
            11.5,
            t.text_faint,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof67_env_count_and_fraction() {
        assert_eq!(parse_env_count("1000", 100, 500_000), Some(1000));
        for bad in [
            "", "+1000", " 1000", "1000 ", "01000", "99", "500001", "1e3", "-5",
        ] {
            assert_eq!(parse_env_count(bad, 100, 500_000), None, "{bad:?}");
        }
        assert_eq!(sane_fraction(f32::NAN), 0.0);
        assert_eq!(sane_fraction(f32::INFINITY), 0.0);
        assert_eq!(sane_fraction(1.5), 1.0);
        assert_eq!(sane_fraction(-0.5), 0.0);
        assert_eq!(sane_fraction(0.25), 0.25);
    }
}
