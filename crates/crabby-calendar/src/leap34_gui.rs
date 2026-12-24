//! Calendar Leap-34 GUI: meeting load, focus blocks,
//! RSVP tracker, series health.
//!
//! Honesty rules: figures come from visible calendars in
//! wall-clock time; all-day/free events never count as
//! load; RSVP pending means no reply recorded locally;
//! booking a focus block re-checks the slot is free and
//! needs a confirming click. Dialogs are opaque.

use super::*;

pub(crate) struct Leap34GuiState {
    pub(crate) selected: usize,
    pub(crate) notice: String,
    pub(crate) confirm: bool,
}

impl Leap34GuiState {
    fn new(notice: String) -> Leap34GuiState {
        Leap34GuiState {
            selected: 0,
            notice,
            confirm: false,
        }
    }
}

pub(crate) enum Leap34Dialog {
    Load(Box<Leap34GuiState>),
    FocusBlocks(Box<Leap34GuiState>),
    Rsvp(Box<Leap34GuiState>),
    Series(Box<Leap34GuiState>),
}

impl Leap34Dialog {
    pub(crate) fn state_mut(&mut self) -> &mut Leap34GuiState {
        match self {
            Leap34Dialog::Load(s)
            | Leap34Dialog::FocusBlocks(s)
            | Leap34Dialog::Rsvp(s)
            | Leap34Dialog::Series(s) => s,
        }
    }
}

// ---------- sidebar doors (compact row above Leap-32) ----------

pub(crate) fn draw_leap34_doors(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    modal: bool,
) {
    let sb = l.sidebar;
    let (fg, _muted, _faint) = sidebar_colors(app);
    let row = Rect::new(sb.x() + 12.0, sb.bottom() - 282.0, sb.width() - 24.0, 18.0);
    let bw = (row.width() - 24.0) / 4.0;
    let labels = [
        leap34_str(app.locale.tag, "load"),
        leap34_str(app.locale.tag, "focusblocks"),
        leap34_str(app.locale.tag, "rsvp"),
        leap34_str(app.locale.tag, "series"),
    ];
    let ids = ["load-open", "focusblocks-open", "rsvp-open", "series-open"];
    for i in 0..4 {
        let rect = Rect::new(row.x() + i as f32 * (bw + 8.0), row.y(), bw, 18.0);
        p.rounded_rect(rect, 9.0, Color::WHITE.with_alpha(20));
        p.border(rect, 9.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw_center(
            p,
            &text.fit(labels[i], 10.0, bw - 4.0),
            rect.center().x,
            rect.y() + 13.0,
            10.0,
            fg,
        );
        if !modal {
            app.hits
                .push_semantic(rect, ids[i], HitMeta::button(labels[i]));
        }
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
        self.editing = true;
    }

    fn leap34_notice(&mut self, notice: String) {
        if let Some(dialog) = &mut self.leap34 {
            dialog.state_mut().notice = notice;
        }
    }

    pub(crate) fn open_load(&mut self) {
        self.leap34_open(Leap34Dialog::Load(Box::new(Leap34GuiState::new(
            "Next 7 days from the focus date, visible calendars, work hours 09:00-17:00.".into(),
        ))));
    }
    pub(crate) fn open_focusblocks(&mut self) {
        self.leap34_open(Leap34Dialog::FocusBlocks(Box::new(Leap34GuiState::new(
            "Free blocks of 2h+ in work hours. Booking re-checks the slot and needs confirmation."
                .into(),
        ))));
    }
    pub(crate) fn open_rsvp(&mut self) {
        self.leap34_open(Leap34Dialog::Rsvp(Box::new(Leap34GuiState::new(
            "Stored PARTSTAT only; pending means no reply recorded locally. No reminder is sent here.".into(),
        ))));
    }
    pub(crate) fn open_series(&mut self) {
        self.leap34_open(Leap34Dialog::Series(Box::new(Leap34GuiState::new(
            "Structural facts only: orphan overrides, exception load, series ending within 30 days.".into(),
        ))));
    }

    pub(crate) fn seed_demo_load(&mut self) {
        self.open_load();
        self.leap34_notice(
            "Screenshot demo: meeting load with back-to-back count and longest free gap per day."
                .into(),
        );
    }
    pub(crate) fn seed_demo_focusblocks(&mut self) {
        self.open_focusblocks();
        self.leap34_notice(
            "Screenshot demo: focus blocks longest first; book creates a busy Focus time event."
                .into(),
        );
    }
    pub(crate) fn seed_demo_rsvp(&mut self) {
        self.open_rsvp();
        self.leap34_notice(
            "Screenshot demo: RSVP tracker with stale pending replies first.".into(),
        );
    }
    pub(crate) fn seed_demo_series(&mut self) {
        self.open_series();
        self.leap34_notice(
            "Screenshot demo: recurring-series health, problems before healthy series.".into(),
        );
    }

    pub(crate) fn leap34_activate(&mut self, id: &str) {
        match id {
            "load-open" if self.dialog.is_none() && self.leap34.is_none() => self.open_load(),
            "focusblocks-open" if self.dialog.is_none() && self.leap34.is_none() => {
                self.open_focusblocks()
            }
            "rsvp-open" if self.dialog.is_none() && self.leap34.is_none() => self.open_rsvp(),
            "series-open" if self.dialog.is_none() && self.leap34.is_none() => self.open_series(),
            "leap34:close" => self.leap34 = None,
            "leap34:book-focus" => self.book_selected_focus(),
            "leap34:alternatives" => self.show_alternatives(),
            _ => {
                if let Some(rest) = id.strip_prefix("leap34:row-") {
                    if let Ok(index) = rest.parse::<usize>() {
                        if let Some(dialog) = &mut self.leap34 {
                            let state = dialog.state_mut();
                            state.selected = index;
                            state.confirm = false;
                        }
                    }
                }
            }
        }
    }

    fn book_selected_focus(&mut self) {
        let (selected, confirm) = match &self.leap34 {
            Some(Leap34Dialog::FocusBlocks(s)) => (s.selected, s.confirm),
            _ => return,
        };
        let blocks = focus_blocks(
            &self.store,
            DateTime::midnight(self.focus),
            7,
            120,
            9,
            17,
            false,
        );
        let Some(block) = blocks.get(selected) else {
            self.leap34_notice("No focus block selected.".into());
            return;
        };
        if !confirm {
            if let Some(dialog) = &mut self.leap34 {
                dialog.state_mut().confirm = true;
            }
            self.leap34_notice(format!(
                "Book 2h Focus time at {}? Click Confirm booking. The slot is re-checked.",
                block.start.iso()
            ));
            return;
        }
        let calendar_id = self
            .store
            .calendars
            .iter()
            .find(|c| c.visible)
            .map(|c| c.id.clone())
            .unwrap_or_default();
        let notice = match book_focus_block(&mut self.store, &calendar_id, block.start, 120, "") {
            Ok(id) => {
                self.persist();
                format!(
                    "Focus time booked ({id}) at {}. Delete it to undo.",
                    block.start.iso()
                )
            }
            Err(e) => e,
        };
        if let Some(dialog) = &mut self.leap34 {
            dialog.state_mut().confirm = false;
        }
        self.leap34_notice(notice);
    }

    fn show_alternatives(&mut self) {
        // From the RSVP dialog: alternative slots near the
        // selected event, suggestions only.
        let selected = match &self.leap34 {
            Some(Leap34Dialog::Rsvp(s)) => s.selected,
            _ => return,
        };
        let rows = rsvp_tracker(&self.store, DateTime::midnight(self.focus), 14);
        let Some(row) = rows.get(selected) else {
            self.leap34_notice("No RSVP row selected.".into());
            return;
        };
        let Some(event) = self.store.events.iter().find(|e| e.id == row.event_id) else {
            self.leap34_notice("Event no longer exists.".into());
            return;
        };
        let duration = (event.end.epoch_seconds_as_utc() - event.start.epoch_seconds_as_utc()) / 60;
        let alts = conflict_alternatives(&self.store, event.start, duration, 9, 17, 5);
        let notice = if alts.is_empty() {
            format!(
                "No free {duration} min slot in work hours within 5 days of {}.",
                event.start.iso()
            )
        } else {
            format!(
                "Nearest free slots for {:?}: {}",
                event.title,
                alts.iter()
                    .take(3)
                    .map(|a| a.summary())
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };
        self.leap34_notice(notice);
    }
}

// ---------- dialog shell / rows / footer ----------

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
    let t = app.theme;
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
    text.draw(
        p,
        leap34_str(app.locale.tag, title_key),
        card.x() + 28.0,
        card.y() + 42.0,
        19.0,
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
        .wrap(
            leap34_str(app.locale.tag, hint_key),
            12.5,
            card.width() - 56.0,
        )
        .iter()
        .take(3)
    {
        text.draw(p, line, card.x() + 28.0, hy, 12.5, t.text_muted);
        hy += 18.0;
    }
    card
}

fn row34_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 56.0,
        card.width() - 56.0,
        50.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row34(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    id: &str,
    title: &str,
    detail: &str,
    badge: &str,
    selected: bool,
) {
    let t = app.theme;
    p.rounded_rect(
        r,
        10.0,
        if selected {
            t.control_hover
        } else {
            t.dialog_card()
        },
    );
    p.border(
        r,
        10.0,
        if selected { 1.6 } else { 1.0 },
        if selected { BRAND } else { t.border },
    );
    let badge_w = if badge.is_empty() {
        0.0
    } else {
        text.width(badge, 11.0) + 30.0
    };
    text.draw(
        p,
        &text.fit(title, 13.5, r.width() - 28.0 - badge_w),
        r.x() + 14.0,
        r.y() + 21.0,
        13.5,
        t.text,
    );
    text.draw(
        p,
        &text.fit(detail, 12.0, r.width() - 28.0 - badge_w),
        r.x() + 14.0,
        r.y() + 39.0,
        12.0,
        t.text_muted,
    );
    if !badge.is_empty() {
        text.draw_right(p, badge, r.right() - 14.0, r.center().y + 4.0, 11.5, BRAND);
    }
    app.hits.push_semantic(
        r,
        id.to_string(),
        HitMeta::button(title.to_string()).selected(selected),
    );
}

fn footer34(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    card: Rect,
    items: &[(&str, String, bool)],
) {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let bw = (width - (items.len() - 1) as f32 * 10.0) / items.len() as f32;
    for (i, (id, label, primary)) in items.iter().enumerate() {
        let r = Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0);
        button(
            app,
            text,
            p,
            r,
            &text.fit(label, 12.5, r.width() - 14.0),
            *primary,
        );
        app.hits
            .push_semantic(r, id.to_string(), HitMeta::button(label.clone()));
    }
}

fn notice34(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

type Row34 = (String, String, String);

pub(crate) fn draw_leap34_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let Some(dialog) = &app.leap34 else { return };
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Load,
        FocusBlocks,
        Rsvp,
        Series,
    }
    let kind = match dialog {
        Leap34Dialog::Load(_) => Kind::Load,
        Leap34Dialog::FocusBlocks(_) => Kind::FocusBlocks,
        Leap34Dialog::Rsvp(_) => Kind::Rsvp,
        Leap34Dialog::Series(_) => Kind::Series,
    };
    let (title_key, hint_key, selected, notice, confirm) = match dialog {
        Leap34Dialog::Load(s) => (
            "load_title",
            "load_hint",
            s.selected,
            s.notice.clone(),
            s.confirm,
        ),
        Leap34Dialog::FocusBlocks(s) => (
            "focusblocks_title",
            "focusblocks_hint",
            s.selected,
            s.notice.clone(),
            s.confirm,
        ),
        Leap34Dialog::Rsvp(s) => (
            "rsvp_title",
            "rsvp_hint",
            s.selected,
            s.notice.clone(),
            s.confirm,
        ),
        Leap34Dialog::Series(s) => (
            "series_title",
            "series_hint",
            s.selected,
            s.notice.clone(),
            s.confirm,
        ),
    };
    let from = DateTime::midnight(app.focus);
    let (rows, badge): (Vec<Row34>, String) = match kind {
        Kind::Load => {
            let load = meeting_load(&app.store, from, 7, 9, 17);
            let badge = load.summary();
            let rows = load
                .days
                .iter()
                .map(|d| {
                    (
                        d.date.clone(),
                        format!(
                            "{} meeting(s), {} min, {} back-to-back, longest gap {} min{}",
                            d.meetings,
                            d.meeting_minutes,
                            d.back_to_back,
                            d.longest_gap_minutes,
                            match (&d.first_start, &d.last_end) {
                                (Some(a), Some(b)) => format!(", {a}-{b}"),
                                _ => String::new(),
                            }
                        ),
                        format!("{}m", d.meeting_minutes),
                    )
                })
                .collect();
            (rows, badge)
        }
        Kind::FocusBlocks => {
            let blocks = focus_blocks(&app.store, from, 7, 120, 9, 17, false);
            let badge = format!("{} block(s) of 2h+", blocks.len());
            let rows = blocks
                .iter()
                .take(6)
                .map(|b| {
                    (
                        b.summary(),
                        "free in work hours; book 2h Focus time".into(),
                        format!("{}m", b.minutes),
                    )
                })
                .collect();
            (rows, badge)
        }
        Kind::Rsvp => {
            let rows = rsvp_tracker(&app.store, from, 14);
            let stale = rows.iter().filter(|r| r.stale).count();
            let badge = format!("{} event(s), {} stale", rows.len(), stale);
            let rows = rows
                .iter()
                .take(6)
                .map(|r| {
                    (
                        r.title.clone(),
                        format!(
                            "{} | {} accepted, {} declined, {} tentative, pending: {}",
                            r.start,
                            r.accepted,
                            r.declined,
                            r.tentative,
                            if r.pending.is_empty() {
                                "none".into()
                            } else {
                                r.pending.join(", ")
                            }
                        ),
                        if r.stale {
                            "stale".into()
                        } else {
                            format!("{}d", r.days_until)
                        },
                    )
                })
                .collect();
            (rows, badge)
        }
        Kind::Series => {
            let health = series_health(&app.store, from);
            let badge = health.summary();
            let rows = health
                .rows
                .iter()
                .take(6)
                .map(|r| {
                    (
                        r.title.clone(),
                        format!(
                            "{} | {} exception(s), {} override(s){}",
                            r.frequency,
                            r.exceptions,
                            r.overrides,
                            if r.detail.is_empty() {
                                String::new()
                            } else {
                                format!(" | {}", r.detail)
                            }
                        ),
                        r.verdict.into(),
                    )
                })
                .collect();
            (rows, badge)
        }
    };
    let card = shell34(app, text, p, w, h, title_key, hint_key, &badge);
    if rows.is_empty() {
        draw_row34(
            app,
            text,
            p,
            row34_rect(card, 0),
            "leap34:row-0",
            "Nothing here",
            "No rows match this view right now.",
            "",
            false,
        );
    }
    for (i, (title, detail, row_badge)) in rows.iter().take(6).enumerate() {
        draw_row34(
            app,
            text,
            p,
            row34_rect(card, i),
            &format!("leap34:row-{i}"),
            title,
            detail,
            row_badge,
            i == selected,
        );
    }
    notice34(app, text, p, card, &notice);
    let close = leap34_str(app.locale.tag, "close").to_string();
    match kind {
        Kind::FocusBlocks => footer34(
            app,
            text,
            p,
            card,
            &[
                (
                    "leap34:book-focus",
                    if confirm {
                        "Confirm booking".into()
                    } else {
                        leap34_str(app.locale.tag, "focus_book").into()
                    },
                    true,
                ),
                ("leap34:close", close, false),
            ],
        ),
        Kind::Rsvp => footer34(
            app,
            text,
            p,
            card,
            &[
                (
                    "leap34:alternatives",
                    leap34_str(app.locale.tag, "alternatives").into(),
                    true,
                ),
                ("leap34:close", close, false),
            ],
        ),
        _ => footer34(app, text, p, card, &[("leap34:close", close, true)]),
    }
}
