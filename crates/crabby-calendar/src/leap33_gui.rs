//! Calendar Leap-33 GUI: resource booking picker +
//! new-invitee creation, event attachments + advanced
//! search, week planner + travel mode, reminder
//! escalation.
//!
//! Honesty rules: booking/invitee records are local
//! (nothing sent, owner never granted), attachment scan
//! state is unknown until a scanner reports, planner
//! moves re-check conflicts and need confirmation,
//! travel conversion labels all-day/floating honestly.
//! Dialogs are opaque in every theme.

use super::*;

pub(crate) struct Leap33GuiState {
    pub(crate) selected: usize,
    pub(crate) notice: String,
    pub(crate) confirm: bool,
    pub(crate) text: String,
    pub(crate) role: SharePermission,
    pub(crate) resource_idx: usize,
}

impl Leap33GuiState {
    fn new(notice: String) -> Leap33GuiState {
        Leap33GuiState {
            selected: 0,
            notice,
            confirm: false,
            text: String::new(),
            role: SharePermission::Viewer,
            resource_idx: 0,
        }
    }
}

pub(crate) enum Leap33Dialog {
    Picker(Box<Leap33GuiState>),
    AttachSearch(Box<Leap33GuiState>),
    Planner(Box<Leap33GuiState>),
    Escalate(Box<Leap33GuiState>),
}

impl Leap33Dialog {
    pub(crate) fn state_mut(&mut self) -> &mut Leap33GuiState {
        match self {
            Leap33Dialog::Picker(s)
            | Leap33Dialog::AttachSearch(s)
            | Leap33Dialog::Planner(s)
            | Leap33Dialog::Escalate(s) => s,
        }
    }
}

// ---------- sidebar doors (compact row under Leap-32) ----------

pub(crate) fn draw_leap33_doors(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    modal: bool,
) {
    let sb = l.sidebar;
    let (fg, _muted, faint) = sidebar_colors(app);
    let row = Rect::new(sb.x() + 12.0, sb.bottom() - 242.0, sb.width() - 24.0, 18.0);
    let bw = (row.width() - 24.0) / 4.0;
    let labels = [
        leap33_str(app.locale.tag, "picker"),
        leap33_str(app.locale.tag, "attach"),
        leap33_str(app.locale.tag, "planner"),
        leap33_str(app.locale.tag, "escalate"),
    ];
    let ids = [
        "picker-open",
        "attach-open",
        "planner-open",
        "escalate-open",
    ];
    let counts = [
        app.resources.resources.len(),
        app.leap33_state.attachments.attachments.len(),
        7,
        app.leap33_state.escalations.entries.len(),
    ];
    for i in 0..4 {
        let rect = Rect::new(row.x() + i as f32 * (bw + 8.0), row.y(), bw, 18.0);
        p.rounded_rect(rect, 9.0, Color::WHITE.with_alpha(20));
        p.border(rect, 9.0, 1.0, Color::WHITE.with_alpha(36));
        let _ = faint;
        text.draw_center(
            p,
            &text.fit(&format!("{} {}", labels[i], counts[i]), 10.0, bw - 4.0),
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
    fn leap33_open(&mut self, dialog: Leap33Dialog) {
        self.leap33 = Some(dialog);
        self.leap32 = None;
        self.leap31 = None;
        self.leap30 = None;
        self.editing = true;
    }

    fn leap33_notice(&mut self, notice: String) {
        if let Some(dialog) = &mut self.leap33 {
            dialog.state_mut().notice = notice;
        }
    }

    pub(crate) fn open_picker(&mut self) {
        let candidates = booking_candidates(&self.store, DateTime::midnight(self.focus), 6);
        let mut state = Leap33GuiState::new(format!(
            "{} event(s) to book for; pick one, cycle the resource, then check conflicts before confirming. New invitee address goes in the field.",
            candidates.len()
        ));
        state.text = "new.person@example.com".into();
        self.leap33_open(Leap33Dialog::Picker(Box::new(state)));
    }

    pub(crate) fn seed_demo_picker(&mut self) {
        self.open_picker();
        self.leap33_notice(
            "Screenshot demo: booking picker over demo events with conflict check; new-invitee field below (local record, owner excluded)."
                .into(),
        );
        self.status = "Book a resource for an event (screenshot demo)".into();
    }

    pub(crate) fn open_attach_search(&mut self) {
        let mut state = Leap33GuiState::new(format!(
            "{} Type to filter events (text/attendee/location/category); attach a file path to the first hit.",
            self.leap33_state.attachments.summary()
        ));
        state.text = "standup".into();
        self.leap33_open(Leap33Dialog::AttachSearch(Box::new(state)));
    }

    pub(crate) fn seed_demo_attach_search(&mut self) {
        if let Some(event) = self.store.events.first().cloned() {
            let _ = self.leap33_state.attachments.add(EventAttachment {
                event_id: event.id.clone(),
                name: "agenda.pdf".into(),
                media_type: "application/pdf".into(),
                reference: Some("https://example.com/agenda.pdf".into()),
                inline: Vec::new(),
                size_bytes: 12_345,
                scan_state: ScanState::Unknown,
            });
            let _ = self.leap33_state.attachments.add(EventAttachment {
                event_id: event.id,
                name: "notes.txt".into(),
                media_type: "text/plain".into(),
                reference: None,
                inline: b"Demo notes".to_vec(),
                size_bytes: 0,
                scan_state: ScanState::Unknown,
            });
        }
        let _ = self.leap33_state.saved_filters.upsert(
            "Standups",
            EventFilter {
                text: "standup".into(),
                ..EventFilter::default()
            },
        );
        self.open_attach_search();
        self.leap33_notice(
            "Screenshot demo: reference + inline attachments (scan unknown) and advanced filter hits for \"standup\" with a saved filter set."
                .into(),
        );
        self.status = "Event attachments and search (screenshot demo)".into();
    }

    pub(crate) fn open_planner(&mut self) {
        self.leap33_state.travel.enabled = true;
        let notice = format!(
            "{} Keyboard: Left/Right move 15 minutes, Up/Down move a day, Shift+Left/Right resize. Conflicts are re-checked before confirm.",
            self.leap33_state.travel.summary()
        );
        self.leap33_open(Leap33Dialog::Planner(Box::new(Leap33GuiState::new(notice))));
    }

    pub(crate) fn seed_demo_planner(&mut self) {
        self.open_planner();
        self.leap33_notice(
            "Screenshot demo: week planner with dual-zone travel times (home America/New_York, travel Europe/London); keyboard moves re-check conflicts."
                .into(),
        );
        self.status = "Week planner and travel (screenshot demo)".into();
    }

    pub(crate) fn open_escalate(&mut self) {
        let now = DateTime::midnight(self.today);
        let rows = reminder_escalations(&self.store, now, 14, &self.leap33_state.escalations);
        let overdue = rows
            .iter()
            .filter(|r| r.state == EscalationState::Overdue)
            .count();
        let notice = format!(
            "{} reminder(s) in the next 14 days, {} overdue. Select one, then snooze or dismiss.",
            rows.len(),
            overdue
        );
        self.leap33_open(Leap33Dialog::Escalate(Box::new(Leap33GuiState::new(
            notice,
        ))));
    }

    pub(crate) fn seed_demo_escalate(&mut self) {
        // Seed a tomorrow event with two reminders so
        // escalation rows are populated in screenshots.
        if !self.store.events.iter().any(|e| e.id == "demo-escalation") {
            if let Some(mut event) = self.store.events.first().cloned() {
                event.id = "demo-escalation".into();
                event.title = "Design review prep".into();
                event.start = DateTime::at(self.today.add_days(1), 9, 0);
                event.end = DateTime::at(self.today.add_days(1), 10, 0);
                event.reminders = vec![Reminder::display(1440), Reminder::display(15)];
                event.recurrence = None;
                self.store.events.push(event);
            }
        }
        self.open_escalate();
        self.leap33_notice(
            "Screenshot demo: multiple reminders per event with snooze/dismiss/overdue escalation states."
                .into(),
        );
        self.status = "Reminder escalation (screenshot demo)".into();
    }

    fn planner_target(&self) -> Option<Event> {
        booking_candidates(&self.store, DateTime::midnight(self.focus), 20)
            .first()
            .and_then(|c| self.store.event(&c.event_id).cloned())
    }

    pub(crate) fn planner_keyboard(&mut self, key: Key, shift: bool) -> bool {
        if !matches!(self.leap33, Some(Leap33Dialog::Planner(_))) {
            return false;
        }
        let mv = match (key, shift) {
            (Key::Left, true) => PlannerMove::ResizeEndByMinutes(-15),
            (Key::Right, true) => PlannerMove::ResizeEndByMinutes(15),
            (Key::Left, false) => PlannerMove::MoveByMinutes(-15),
            (Key::Right, false) => PlannerMove::MoveByMinutes(15),
            (Key::Up, _) => PlannerMove::MoveByDays(-1),
            (Key::Down, _) => PlannerMove::MoveByDays(1),
            _ => return false,
        };
        self.planner_apply_move(mv);
        true
    }

    fn planner_apply_move(&mut self, mv: PlannerMove) {
        let Some(event) = self.planner_target() else {
            self.leap33_notice("No upcoming event to move.".into());
            return;
        };
        let confirm = matches!(&self.leap33, Some(Leap33Dialog::Planner(s)) if s.confirm);
        let plan = match plan_planner_move(&self.store, &event.id, mv) {
            Ok(plan) => plan,
            Err(e) => {
                self.leap33_notice(e);
                return;
            }
        };
        if !plan.conflicts.is_empty() && !confirm {
            if let Some(Leap33Dialog::Planner(state)) = &mut self.leap33 {
                state.confirm = true;
            }
            self.leap33_notice(format!(
                "{} Conflicts: {}. Press the move key/button again to force, or pick another slot.",
                plan.summary(),
                plan.conflicts.join(", ")
            ));
            return;
        }
        let notice = match apply_planner_move(&mut self.store, &plan, true, confirm) {
            Ok(out) => {
                self.persist();
                format!("{out}. {}", mv.keyboard_label())
            }
            Err(e) => e,
        };
        if let Some(Leap33Dialog::Planner(state)) = &mut self.leap33 {
            state.confirm = false;
        }
        self.leap33_notice(notice);
    }

    pub(crate) fn leap33_activate(&mut self, id: &str) {
        match id {
            "picker-open" if self.dialog.is_none() && self.leap33.is_none() => self.open_picker(),
            "attach-open" if self.dialog.is_none() && self.leap33.is_none() => {
                self.open_attach_search()
            }
            "planner-open" if self.dialog.is_none() && self.leap33.is_none() => self.open_planner(),
            "escalate-open" if self.dialog.is_none() && self.leap33.is_none() => {
                self.open_escalate()
            }
            "leap33:close" => self.leap33 = None,
            "leap33:book" => self.picker_book(),
            "leap33:next-resource" => {
                let count = self.resources.resources.len().max(1);
                if let Some(Leap33Dialog::Picker(state)) = &mut self.leap33 {
                    state.resource_idx = (state.resource_idx + 1) % count;
                    state.confirm = false;
                    let name = self
                        .resources
                        .resources
                        .get(state.resource_idx)
                        .map(|r| r.summary())
                        .unwrap_or_default();
                    state.notice = format!("Resource: {name}. Check conflicts before booking.");
                }
            }
            "leap33:invitee" => {
                let (address, role) = match &self.leap33 {
                    Some(Leap33Dialog::Picker(s)) => (s.text.clone(), s.role),
                    _ => return,
                };
                let cal = self
                    .store
                    .calendars
                    .first()
                    .map(|c| c.id.clone())
                    .unwrap_or_default();
                let notice = match create_invitee(
                    &mut self.sharing_book,
                    &cal,
                    &address,
                    role,
                    role == SharePermission::Editor,
                ) {
                    Ok(out) => {
                        self.persist();
                        out
                    }
                    Err(e) => e,
                };
                self.leap33_notice(notice);
            }
            "leap33:role" => {
                if let Some(Leap33Dialog::Picker(state)) = &mut self.leap33 {
                    state.role = next_invitee_role(state.role);
                    state.notice = format!(
                        "New invitee role: {} (owner is excluded from the cycle). {}",
                        state.role.label(),
                        permission_preview(state.role).summary()
                    );
                }
            }
            "leap33:attach" => self.attach_action(),
            "leap33:filter-save" => {
                let text = match &self.leap33 {
                    Some(Leap33Dialog::AttachSearch(s)) => s.text.clone(),
                    _ => return,
                };
                let name = if text.trim().is_empty() {
                    "All events".to_string()
                } else {
                    format!("Filter: {}", text.trim())
                };
                let notice = match self.leap33_state.saved_filters.upsert(
                    &name,
                    EventFilter {
                        text: text.clone(),
                        ..EventFilter::default()
                    },
                ) {
                    Ok(()) => {
                        self.persist();
                        format!(
                            "Saved filter set {name:?}. {}",
                            self.leap33_state.saved_filters.summary()
                        )
                    }
                    Err(e) => e,
                };
                self.leap33_notice(notice);
            }
            "leap33:move-later" => self.planner_apply_move(PlannerMove::MoveByMinutes(15)),
            "leap33:move-day" => self.planner_apply_move(PlannerMove::MoveByDays(1)),
            "leap33:travel" => {
                self.leap33_state.travel.enabled = !self.leap33_state.travel.enabled;
                if self.leap33_state.travel.enabled
                    && self.leap33_state.travel.travel_zone == "Europe/London"
                {
                    self.leap33_state.travel.travel_zone = "Asia/Kolkata".into();
                } else if self.leap33_state.travel.enabled {
                    self.leap33_state.travel.travel_zone = "Europe/London".into();
                }
                self.persist();
                let notice = format!(
                    "{} Dual-zone times are listed above; all-day/floating never shift.",
                    self.leap33_state.travel.summary()
                );
                self.leap33_notice(notice);
            }
            "leap33:snooze" | "leap33:dismiss" => self.escalate_action(id == "leap33:snooze"),
            _ => {
                if let Some(rest) = id.strip_prefix("leap33:row-") {
                    if let Ok(index) = rest.parse::<usize>() {
                        if let Some(dialog) = &mut self.leap33 {
                            let state = dialog.state_mut();
                            state.selected = index;
                            state.confirm = false;
                        }
                    }
                }
            }
        }
    }

    fn picker_book(&mut self) {
        let (selected, resource_idx, confirm) = match &self.leap33 {
            Some(Leap33Dialog::Picker(s)) => (s.selected, s.resource_idx, s.confirm),
            _ => return,
        };
        let candidates = booking_candidates(&self.store, DateTime::midnight(self.focus), 6);
        let Some(candidate) = candidates.get(selected) else {
            self.leap33_notice("No event selected to book.".into());
            return;
        };
        let Some(resource) = self.resources.resources.get(resource_idx).cloned() else {
            self.leap33_notice("No resource in the directory.".into());
            return;
        };
        let plan = match plan_picker_booking(
            &self.resources,
            &self.store,
            &candidate.event_id,
            &resource.id,
            None,
        ) {
            Ok(plan) => plan,
            Err(e) => {
                self.leap33_notice(e);
                return;
            }
        };
        if !confirm {
            if let Some(Leap33Dialog::Picker(state)) = &mut self.leap33 {
                state.confirm = true;
            }
            self.leap33_notice(format!(
                "{} Request: {} Click Check and book again to confirm.",
                plan.summary(),
                plan.request_text
            ));
            return;
        }
        let notice = match self.resources.book(
            &resource.id,
            &candidate.event_id,
            &candidate.title,
            candidate.start,
            candidate.end,
            !plan.conflicts.is_empty(),
        ) {
            Ok(id) => {
                self.persist();
                format!(
                    "Booked {} for {:?} locally as {id}; no request was sent.",
                    resource.name, candidate.title
                )
            }
            Err(e) => e,
        };
        if let Some(Leap33Dialog::Picker(state)) = &mut self.leap33 {
            state.confirm = false;
        }
        self.leap33_notice(notice);
    }

    fn attach_action(&mut self) {
        let text = match &self.leap33 {
            Some(Leap33Dialog::AttachSearch(s)) => s.text.clone(),
            _ => return,
        };
        // A path/URI attaches by reference to the first
        // filter hit; otherwise explain the field's dual use.
        let filter = EventFilter {
            text: text.clone(),
            ..EventFilter::default()
        };
        let hits = search_events_filtered(&self.store, &filter, 6);
        let Some(event) = hits
            .first()
            .map(|e| (*e).clone())
            .or_else(|| self.store.events.first().cloned())
        else {
            self.leap33_notice("No event to attach to.".into());
            return;
        };
        let name = text
            .rsplit(['/', '\\'])
            .next()
            .filter(|n| n.contains('.'))
            .unwrap_or("attachment.txt")
            .to_string();
        let notice = match self.leap33_state.attachments.add(EventAttachment {
            event_id: event.id.clone(),
            name: name.clone(),
            media_type: "application/octet-stream".into(),
            reference: Some(if text.contains("://") || text.contains('/') {
                text.clone()
            } else {
                format!("~/Documents/{name}")
            }),
            inline: Vec::new(),
            size_bytes: 0,
            scan_state: ScanState::Unknown,
        }) {
            Ok(()) => {
                self.persist();
                format!(
                    "Attached {name} by reference to {:?}; scan state unknown until a scanner reports.",
                    event.title
                )
            }
            Err(e) => e,
        };
        self.leap33_notice(notice);
    }

    fn escalate_action(&mut self, snooze: bool) {
        let selected = match &self.leap33 {
            Some(Leap33Dialog::Escalate(s)) => s.selected,
            _ => return,
        };
        let now = DateTime::midnight(self.today);
        let rows = reminder_escalations(&self.store, now, 14, &self.leap33_state.escalations);
        let Some(row) = rows.get(selected) else {
            self.leap33_notice("No reminder selected.".into());
            return;
        };
        let notice = if snooze {
            match self.leap33_state.escalations.snooze(
                &row.event_id,
                row.minutes_before,
                now.add_days(1),
                now,
            ) {
                Ok(out) => {
                    self.persist();
                    out
                }
                Err(e) => e,
            }
        } else {
            let out = self
                .leap33_state
                .escalations
                .dismiss(&row.event_id, row.minutes_before);
            self.persist();
            out
        };
        self.leap33_notice(notice);
    }
}

// ---------- dialog shell / rows / footer ----------

fn card33(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn shell33(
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
    let card = card33(w, h);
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
        leap33_str(app.locale.tag, title_key),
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
            leap33_str(app.locale.tag, hint_key),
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

fn row33_rect(card: Rect, i: usize, with_field: bool) -> Rect {
    let top = if with_field { 176.0 } else { 132.0 };
    Rect::new(
        card.x() + 28.0,
        card.y() + top + i as f32 * 56.0,
        card.width() - 56.0,
        50.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row33(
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

fn draw_field33(app: &App, text: &Text, p: &mut Painter, card: Rect, label: &str, value: &str) {
    let t = app.theme;
    let r = Rect::new(card.x() + 28.0, card.y() + 118.0, card.width() - 56.0, 44.0);
    p.rounded_rect(r, 9.0, t.dialog_card());
    p.border(r, 9.0, 1.6, BRAND);
    text.draw(p, label, r.x() + 12.0, r.y() + 16.0, 10.5, t.text_muted);
    let shown = if value.is_empty() {
        "(type here)"
    } else {
        value
    };
    text.draw(
        p,
        &text.fit(shown, 13.0, r.width() - 24.0),
        r.x() + 12.0,
        r.y() + 35.0,
        13.0,
        t.text,
    );
}

fn footer33(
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

fn notice33(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

pub(crate) fn draw_leap33_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    match &app.leap33 {
        None => {}
        Some(Leap33Dialog::Picker(_)) => {
            let (selected, notice_text, confirm, field_text, role, resource_idx) = match &app.leap33
            {
                Some(Leap33Dialog::Picker(s)) => (
                    s.selected,
                    s.notice.clone(),
                    s.confirm,
                    s.text.clone(),
                    s.role,
                    s.resource_idx,
                ),
                _ => unreachable!(),
            };
            let candidates = booking_candidates(&app.store, DateTime::midnight(app.focus), 6);
            let resource_name = app
                .resources
                .resources
                .get(resource_idx)
                .map(|r| r.summary())
                .unwrap_or_else(|| "no resource".into());
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "picker_title",
                "picker_hint",
                &resource_name,
            );
            draw_field33(
                app,
                text,
                p,
                card,
                &format!(
                    "New invitee e-mail (role: {}; owner excluded)",
                    role.label()
                ),
                &field_text,
            );
            for (i, candidate) in candidates.iter().take(5).enumerate() {
                let conflicts = app
                    .resources
                    .resources
                    .get(resource_idx)
                    .map(|r| {
                        app.resources
                            .conflicts_for(
                                &r.id,
                                candidate.start,
                                candidate.end,
                                &candidate.event_id,
                            )
                            .len()
                    })
                    .unwrap_or(0);
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, i, true),
                    &format!("leap33:row-{i}"),
                    &candidate.title,
                    &format!(
                        "{} to {} | {} attendee(s) | {} conflict(s) for selected resource",
                        candidate.start.iso(),
                        candidate.end.iso(),
                        candidate.attendees,
                        conflicts
                    ),
                    if conflicts > 0 { "conflict" } else { "free" },
                    i == selected,
                );
            }
            notice33(app, text, p, card, &notice_text);
            footer33(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap33:book",
                        if confirm {
                            "Confirm booking".into()
                        } else {
                            leap33_str(app.locale.tag, "picker_book").into()
                        },
                        true,
                    ),
                    ("leap33:next-resource", "Next resource".into(), false),
                    (
                        "leap33:invitee",
                        leap33_str(app.locale.tag, "invitee_add").into(),
                        false,
                    ),
                    ("leap33:role", format!("Role: {}", role.label()), false),
                    (
                        "leap33:close",
                        leap33_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap33Dialog::AttachSearch(_)) => {
            let (selected, notice_text, field_text) = match &app.leap33 {
                Some(Leap33Dialog::AttachSearch(s)) => {
                    (s.selected, s.notice.clone(), s.text.clone())
                }
                _ => unreachable!(),
            };
            let filter = EventFilter {
                text: field_text.clone(),
                ..EventFilter::default()
            };
            let hits = search_events_filtered(&app.store, &filter, 6);
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "attach_title",
                "attach_hint",
                &format!("{} hit(s)", hits.len()),
            );
            draw_field33(
                app,
                text,
                p,
                card,
                "Filter text / attendee / location / category (or file path to attach)",
                &field_text,
            );
            let mut rows: Vec<(String, String, String)> = Vec::new();
            for attachment in app.leap33_state.attachments.attachments.iter().take(2) {
                rows.push((
                    attachment.name.clone(),
                    attachment.summary(),
                    "attachment".into(),
                ));
            }
            for event in hits.iter().take(3) {
                rows.push((
                    event.title.clone(),
                    format!(
                        "{} | {} | {} attendee(s) | categories: {}",
                        event.start.iso(),
                        if event.location.is_empty() {
                            "no location"
                        } else {
                            &event.location
                        },
                        event.attendees.len(),
                        if event.categories.is_empty() {
                            "none".into()
                        } else {
                            event.categories.join(", ")
                        }
                    ),
                    "event".into(),
                ));
            }
            for saved in app.leap33_state.saved_filters.filters.iter().take(1) {
                rows.push((
                    format!("Saved filter: {}", saved.name),
                    saved.filter.summary(),
                    "saved".into(),
                ));
            }
            if rows.is_empty() {
                rows.push((
                    "No hits".into(),
                    "Try a broader filter; saved sets keep text/attendee/location/category/dates."
                        .into(),
                    "".into(),
                ));
            }
            for (i, (title, detail, badge)) in rows.iter().take(5).enumerate() {
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, i, true),
                    &format!("leap33:row-{i}"),
                    title,
                    detail,
                    badge,
                    i == selected,
                );
            }
            notice33(app, text, p, card, &notice_text);
            footer33(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap33:attach",
                        leap33_str(app.locale.tag, "attach_add").into(),
                        true,
                    ),
                    (
                        "leap33:filter-save",
                        leap33_str(app.locale.tag, "filter_save").into(),
                        false,
                    ),
                    (
                        "leap33:close",
                        leap33_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap33Dialog::Planner(_)) => {
            let (selected, notice_text, confirm) = match &app.leap33 {
                Some(Leap33Dialog::Planner(s)) => (s.selected, s.notice.clone(), s.confirm),
                _ => unreachable!(),
            };
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "planner_title",
                "planner_hint",
                &app.leap33_state.travel.summary(),
            );
            let mut rows: Vec<(String, String, String)> = Vec::new();
            if let Some(event) = app.planner_target() {
                let dual = dual_zone_time(&event, &app.leap33_state.travel);
                rows.push((
                    format!("Next: {}", event.title),
                    dual.summary(),
                    "travel".into(),
                ));
                let leg = TravelLeg {
                    kind: TravelLegKind::Departure,
                    airport_code: "JFK".into(),
                    city: "New York".into(),
                    at: event.start,
                    zone: app.leap33_state.travel.home_zone.clone(),
                };
                rows.push((
                    leg.event_title(),
                    format!("{} | {}", leg.summary(), leg.validate().join("; ")),
                    "departure".into(),
                ));
            }
            for (day, day_rows) in planner_days(&app.store, app.focus, 7).into_iter().take(4) {
                rows.push((
                    format!("{} {}", app.locale.weekday_short(day.weekday()), day.iso()),
                    if day_rows.is_empty() {
                        "no events".into()
                    } else {
                        day_rows.join(" | ")
                    },
                    format!("{} event(s)", day_rows.len()),
                ));
            }
            for (i, (title, detail, badge)) in rows.iter().take(6).enumerate() {
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, i, false),
                    &format!("leap33:row-{i}"),
                    title,
                    detail,
                    badge,
                    i == selected,
                );
            }
            notice33(app, text, p, card, &notice_text);
            footer33(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap33:move-later",
                        if confirm {
                            "Confirm move".into()
                        } else {
                            leap33_str(app.locale.tag, "planner_move").into()
                        },
                        true,
                    ),
                    ("leap33:move-day", "Move a day".into(), false),
                    (
                        "leap33:travel",
                        leap33_str(app.locale.tag, "travel_toggle").into(),
                        false,
                    ),
                    (
                        "leap33:close",
                        leap33_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap33Dialog::Escalate(_)) => {
            let (selected, notice_text) = match &app.leap33 {
                Some(Leap33Dialog::Escalate(s)) => (s.selected, s.notice.clone()),
                _ => unreachable!(),
            };
            let now = DateTime::midnight(app.today);
            let rows = reminder_escalations(&app.store, now, 14, &app.leap33_state.escalations);
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "escalate_title",
                "escalate_hint",
                &format!("{} reminder(s)", rows.len()),
            );
            if rows.is_empty() {
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, 0, false),
                    "leap33:row-0",
                    "No reminders in the next 14 days",
                    "Add reminders to events; each one escalates independently.",
                    "",
                    false,
                );
            }
            for (i, row) in rows.iter().take(6).enumerate() {
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, i, false),
                    &format!("leap33:row-{i}"),
                    &row.title,
                    &row.summary(),
                    row.state.as_str(),
                    i == selected,
                );
            }
            notice33(app, text, p, card, &notice_text);
            footer33(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap33:snooze",
                        leap33_str(app.locale.tag, "remind_snooze").into(),
                        true,
                    ),
                    (
                        "leap33:dismiss",
                        leap33_str(app.locale.tag, "remind_dismiss").into(),
                        false,
                    ),
                    (
                        "leap33:close",
                        leap33_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
    }
}
