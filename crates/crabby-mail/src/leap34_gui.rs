//! Mail Leap-34 GUI: focused-inbox queue, waiting-on
//! tracker, attachment audit, folder forecast.
//!
//! Honesty rules: scores show every reason; archive needs a
//! confirming second click and never deletes; nudge copy is
//! text only (nothing sent); attachment verdicts are
//! name/size based and files are never opened; forecast
//! quota ETA is labelled unknown unless a quota is recorded.

use super::*;

pub(crate) struct Leap34State {
    pub(crate) selected: usize,
    pub(crate) notice: String,
    pub(crate) confirm: bool,
}

impl Leap34State {
    fn new(notice: String) -> Leap34State {
        Leap34State {
            selected: 0,
            notice,
            confirm: false,
        }
    }
}

pub(crate) enum Leap34Dialog {
    Focus(Box<Leap34State>),
    Waiting(Box<Leap34State>),
    AttachAudit(Box<Leap34State>),
    Forecast(Box<Leap34State>),
}

impl Leap34Dialog {
    pub(crate) fn state_mut(&mut self) -> &mut Leap34State {
        match self {
            Leap34Dialog::Focus(s)
            | Leap34Dialog::Waiting(s)
            | Leap34Dialog::AttachAudit(s)
            | Leap34Dialog::Forecast(s) => s,
        }
    }
    fn footer_count(&self) -> usize {
        match self {
            Leap34Dialog::Focus(_) => 5,
            Leap34Dialog::Waiting(_) => 3,
            _ => 2,
        }
    }
}

// ---------- sidebar doors (row under Leap-33) ----------

pub(crate) fn leap34_door_rects(app: &App, l: &Layout) -> [Rect; 4] {
    let above = leap33_door_rects(app, l);
    let m = sidebar_metrics(app, l);
    let y = above[0].bottom() + m.mini_gap;
    [
        Rect::new(above[0].x(), y, above[0].width(), m.mini_h),
        Rect::new(above[1].x(), y, above[1].width(), m.mini_h),
        Rect::new(above[2].x(), y, above[2].width(), m.mini_h),
        Rect::new(above[3].x(), y, above[3].width(), m.mini_h),
    ]
}

pub(crate) fn draw_leap34_doors(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    for (btn, key) in leap34_door_rects(app, l).iter().zip([
        "focus_door",
        "waiting_door",
        "attachaudit_door",
        "forecast_door",
    ]) {
        p.rounded_rect(
            *btn,
            10.0,
            if btn.contains(app.hover) {
                Color::WHITE.with_alpha(30)
            } else {
                Color::WHITE.with_alpha(16)
            },
        );
        p.border(*btn, 10.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw_center(
            p,
            &text.fit(app.t(key), 9.5, btn.width() - 4.0),
            btn.center().x,
            btn.y() + btn.height() - 5.0,
            9.5,
            NAVY_TEXT,
        );
    }
}

// ---------- App actions ----------

impl App {
    fn leap34_open(&mut self, dialog: Leap34Dialog) {
        self.leap34 = Some(dialog);
        self.leap33 = None;
        self.leap32 = None;
        self.leap31 = None;
        self.leap30 = None;
    }

    pub(crate) fn open_focus(&mut self) {
        self.leap34_open(Leap34Dialog::Focus(Box::new(Leap34State::new(
            "Ranked by explainable score; every point is listed. Archive needs a confirming click and never deletes.".into(),
        ))));
    }
    pub(crate) fn open_waiting(&mut self) {
        self.leap34_open(Leap34Dialog::Waiting(Box::new(Leap34State::new(
            "Sent mail with no stored reply referencing it. Copying a nudge sends nothing.".into(),
        ))));
    }
    pub(crate) fn open_attachaudit(&mut self) {
        self.leap34_open(Leap34Dialog::AttachAudit(Box::new(Leap34State::new(
            "Name/size verdicts only; attachments are never opened or deleted here.".into(),
        ))));
    }
    pub(crate) fn open_forecast(&mut self) {
        self.leap34_open(Leap34Dialog::Forecast(Box::new(Leap34State::new(
            "30-day stored-size growth per folder. Quota ETA stays unknown unless a quota is recorded.".into(),
        ))));
    }

    pub(crate) fn seed_demo_focus(&mut self) {
        self.open_focus();
        if let Some(Leap34Dialog::Focus(state)) = &mut self.leap34 {
            state.notice = "Screenshot demo: focused queue with per-message score reasons; snoozed mail resurfaces when due.".into();
        }
    }
    pub(crate) fn seed_demo_waiting(&mut self) {
        self.open_waiting();
        if let Some(Leap34Dialog::Waiting(state)) = &mut self.leap34 {
            state.notice = "Screenshot demo: waiting-on sent mail; nudge is draft text only, watch adds a follow-up reminder.".into();
        }
    }
    pub(crate) fn seed_demo_attachaudit(&mut self) {
        self.open_attachaudit();
        if let Some(Leap34Dialog::AttachAudit(state)) = &mut self.leap34 {
            state.notice =
                "Screenshot demo: risky, disguised, large and duplicate attachments by name/size."
                    .into();
        }
    }
    pub(crate) fn seed_demo_forecast(&mut self) {
        self.open_forecast();
        if let Some(Leap34Dialog::Forecast(state)) = &mut self.leap34 {
            state.notice =
                "Screenshot demo: per-folder growth forecast with honest quota ETA.".into();
        }
    }

    fn leap34_notice(&mut self, notice: String) {
        if let Some(dialog) = &mut self.leap34 {
            dialog.state_mut().notice = notice;
        }
    }
}

// ---------- dialog shell ----------

fn card34(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn shell34(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    title_key: &'static str,
    hint_key: &'static str,
    badge: &str,
) -> Rect {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = card34(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        app.t(title_key),
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw_right(
        p,
        &text.fit(badge, 12.0, 420.0),
        card.right() - 28.0,
        card.y() + 42.0,
        12.0,
        BRAND,
    );
    let mut hy = card.y() + 68.0;
    for line in text
        .wrap(app.t(hint_key), 12.5, card.width() - 56.0)
        .iter()
        .take(3)
    {
        text.draw(p, line, card.x() + 28.0, hy, 12.5, t.text_muted);
        hy += 18.0;
    }
    card
}

fn footer34_rects(card: Rect, count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
    (0..count)
        .map(|i| Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0))
        .collect()
}

fn row34_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 54.0,
        card.width() - 56.0,
        48.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row34(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    title: &str,
    detail: &str,
    badge: &str,
    selected: bool,
    warn: bool,
) {
    let t = &app.theme;
    p.rounded_rect(r, 10.0, if selected { t.control } else { t.dialog_card() });
    p.border(
        r,
        10.0,
        if selected { 1.6 } else { 1.0 },
        if selected {
            BRAND
        } else if warn {
            t.danger
        } else {
            t.border
        },
    );
    let badge_w = if badge.is_empty() {
        0.0
    } else {
        text.width(badge, 11.0) + 28.0
    };
    text.draw_bold(
        p,
        &text.fit(title, 13.5, r.width() - 28.0 - badge_w),
        r.x() + 14.0,
        r.y() + 20.0,
        13.5,
        t.text,
    );
    text.draw(
        p,
        &text.fit(detail, 12.0, r.width() - 28.0 - badge_w),
        r.x() + 14.0,
        r.y() + 38.0,
        12.0,
        t.text_muted,
    );
    if !badge.is_empty() {
        let lw = text.width(badge, 11.0) + 16.0;
        pill(
            text,
            p,
            badge,
            r.right() - 12.0 - lw,
            r.center().y,
            if warn { t.danger } else { BRAND },
            Color::WHITE,
        );
    }
}

fn draw_notice34(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = &app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

fn draw_footer34(app: &App, text: &Text, p: &mut Painter, card: Rect, labels: &[String]) {
    for (i, r) in footer34_rects(card, labels.len()).iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&labels[i], 12.5, r.width() - 14.0),
            if i == 0 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

type Row34 = (String, String, String, bool);

fn rows34(app: &App, dialog: &Leap34Dialog) -> (Vec<Row34>, String) {
    let now = now_unix();
    match dialog {
        Leap34Dialog::Focus(_) => {
            let queue = focus_queue(&app.store, now, 6);
            let badge = format!("{} in focus queue", queue.len());
            let rows = queue
                .iter()
                .map(|r| {
                    (
                        format!("[{}] {}", r.score, r.subject),
                        format!("{} | {}", r.sender, r.reasons.join(", ")),
                        if r.flagged {
                            "flagged".into()
                        } else if r.unread {
                            "unread".into()
                        } else {
                            format!("{}d", r.age_days)
                        },
                        r.score >= 80,
                    )
                })
                .collect();
            (rows, badge)
        }
        Leap34Dialog::Waiting(_) => {
            let ups = waiting_on(&app.store, now, 3);
            let badge = format!("{} waiting on a reply", ups.len());
            let rows = ups
                .iter()
                .take(6)
                .map(|u| {
                    (
                        u.subject.clone(),
                        format!(
                            "to {} | no stored reply references it",
                            u.recipients.join(", ")
                        ),
                        format!("{}d", u.sent_days_ago),
                        u.sent_days_ago >= 14,
                    )
                })
                .collect();
            (rows, badge)
        }
        Leap34Dialog::AttachAudit(_) => {
            let audit = attachment_audit(&app.store);
            let badge = audit.summary();
            let mut rows: Vec<Row34> = audit
                .rows
                .iter()
                .take(6)
                .map(|r| {
                    (
                        r.filename.clone(),
                        format!("{} | {}", r.subject, r.detail),
                        r.verdict.into(),
                        r.verdict != "large",
                    )
                })
                .collect();
            if rows.is_empty() {
                rows.push((
                    "No risky, disguised or large attachments".into(),
                    audit.summary(),
                    "clean".into(),
                    false,
                ));
            }
            (rows, badge)
        }
        Leap34Dialog::Forecast(_) => {
            let forecasts = folder_forecasts(&app.store, now, None);
            let total: u64 = forecasts.iter().map(|f| f.bytes).sum();
            let badge = format!("{} bytes stored locally", total);
            let rows = forecasts
                .iter()
                .take(6)
                .map(|f| {
                    (
                        f.folder_name.clone(),
                        f.summary(),
                        format!("{} msg", f.messages),
                        f.daily_growth_bytes > 1_000_000.0,
                    )
                })
                .collect();
            (rows, badge)
        }
    }
}

pub(crate) fn draw_leap34_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let Some(dialog) = &app.leap34 else { return };
    let (title_key, hint_key, state) = match dialog {
        Leap34Dialog::Focus(s) => ("focus_title", "focus_hint", s),
        Leap34Dialog::Waiting(s) => ("waiting_title", "waiting_hint", s),
        Leap34Dialog::AttachAudit(s) => ("attachaudit_title", "attachaudit_hint", s),
        Leap34Dialog::Forecast(s) => ("forecast_title", "forecast_hint", s),
    };
    let (rows, badge) = rows34(app, dialog);
    let card = shell34(app, text, p, w, h, title_key, hint_key, &badge);
    if rows.is_empty() {
        draw_row34(
            app,
            text,
            p,
            row34_rect(card, 0),
            "Nothing here",
            "No rows match this view right now.",
            "",
            false,
            false,
        );
    }
    for (i, (title, detail, row_badge, warn)) in rows.iter().take(6).enumerate() {
        draw_row34(
            app,
            text,
            p,
            row34_rect(card, i),
            title,
            detail,
            row_badge,
            i == state.selected,
            *warn,
        );
    }
    draw_notice34(app, text, p, card, &state.notice);
    let labels: Vec<String> = match dialog {
        Leap34Dialog::Focus(_) => vec![
            if state.confirm {
                "Confirm archive".into()
            } else {
                app.t("focus_archive").into()
            },
            app.t("focus_flag").into(),
            app.t("focus_snooze").into(),
            app.t("focus_read").into(),
            app.t("close").into(),
        ],
        Leap34Dialog::Waiting(_) => vec![
            app.t("waiting_copy_nudge").into(),
            app.t("waiting_watch").into(),
            app.t("close").into(),
        ],
        _ => vec![app.t("copy_summary").into(), app.t("close").into()],
    };
    draw_footer34(app, text, p, card, &labels);
}

pub(crate) fn click_leap34(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.leap34.is_none() {
        return false;
    }
    let card = card34(w, h);
    for i in 0..6 {
        if row34_rect(card, i).contains(pt) {
            if let Some(dialog) = &mut app.leap34 {
                let state = dialog.state_mut();
                state.selected = i;
                state.confirm = false;
            }
            return true;
        }
    }
    let count = app.leap34.as_ref().map(|d| d.footer_count()).unwrap_or(0);
    for (i, r) in footer34_rects(card, count).iter().enumerate() {
        if r.contains(pt) {
            leap34_action(app, i);
            return true;
        }
    }
    true
}

fn leap34_action(app: &mut App, i: usize) {
    let now = now_unix();
    let (selected, confirm) = match &app.leap34 {
        Some(d) => {
            let s = match d {
                Leap34Dialog::Focus(s)
                | Leap34Dialog::Waiting(s)
                | Leap34Dialog::AttachAudit(s)
                | Leap34Dialog::Forecast(s) => s,
            };
            (s.selected, s.confirm)
        }
        None => return,
    };
    match &app.leap34 {
        Some(Leap34Dialog::Focus(_)) => {
            if i == 4 {
                app.leap34 = None;
                return;
            }
            let queue = focus_queue(&app.store, now, 6);
            let Some(row) = queue.get(selected) else {
                app.leap34_notice("No focus row selected.".into());
                return;
            };
            let id = row.message_id.clone();
            let subject = row.subject.clone();
            let action = match i {
                0 => FocusAction::Archive,
                1 => FocusAction::Flag,
                2 => FocusAction::SnoozeTomorrow,
                _ => FocusAction::MarkRead,
            };
            if action == FocusAction::Archive && !confirm {
                if let Some(dialog) = &mut app.leap34 {
                    dialog.state_mut().confirm = true;
                }
                app.leap34_notice(format!(
                    "Archive {subject:?}? Click Confirm archive. Nothing is deleted."
                ));
                return;
            }
            let (done, skipped) = apply_focus_action(&mut app.store, action, &[id], now);
            if let Some(dialog) = &mut app.leap34 {
                dialog.state_mut().confirm = false;
            }
            app.save();
            app.leap34_notice(format!(
                "{} applied to {subject:?} ({done} done, {skipped} skipped).",
                action.as_str()
            ));
        }
        Some(Leap34Dialog::Waiting(_)) => {
            if i == 2 {
                app.leap34 = None;
                return;
            }
            let ups = waiting_on(&app.store, now, 3);
            let Some(up) = ups.get(selected) else {
                app.leap34_notice("No waiting-on row selected.".into());
                return;
            };
            if i == 0 {
                app.pending_clipboard = Some(up.nudge_draft.clone());
                app.leap34_notice(format!(
                    "Nudge draft for {:?} copied. Nothing was sent.",
                    up.subject
                ));
            } else {
                let msg = app.store.message(&up.message_id).cloned();
                let notice = match msg {
                    Some(m) => {
                        let watched = app.store.follow_ups.watch(FollowUp {
                            message_id: m.id.clone(),
                            message_id_header: m.message_id_header.clone(),
                            subject: m.subject.clone(),
                            sent_at_unix: m.date_unix,
                            remind_at_unix: now + 3 * 86_400,
                        });
                        if watched {
                            app.save();
                            format!(
                                "Watching {:?}; reminder in 3 days if still no reply.",
                                m.subject
                            )
                        } else {
                            "Follow-up watch refused (queue full or invalid).".into()
                        }
                    }
                    None => "Message no longer exists.".into(),
                };
                app.leap34_notice(notice);
            }
        }
        Some(Leap34Dialog::AttachAudit(_)) => {
            if i == 1 {
                app.leap34 = None;
                return;
            }
            let audit = attachment_audit(&app.store);
            let mut text = audit.summary();
            for row in audit.rows.iter().take(50) {
                text.push_str(&format!(
                    "\n{} [{}] {}",
                    row.filename, row.verdict, row.detail
                ));
            }
            app.pending_clipboard = Some(text);
            app.leap34_notice("Attachment audit summary copied.".into());
        }
        Some(Leap34Dialog::Forecast(_)) => {
            if i == 1 {
                app.leap34 = None;
                return;
            }
            let text = folder_forecasts(&app.store, now, None)
                .iter()
                .map(|f| f.summary())
                .collect::<Vec<_>>()
                .join("\n");
            app.pending_clipboard = Some(text);
            app.leap34_notice("Folder forecast copied.".into());
        }
        None => {}
    }
}
