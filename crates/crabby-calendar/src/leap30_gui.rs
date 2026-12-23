//! Calendar Leap-30 GUI: scheduling-poll editor + results
//! grid, event-template library, and the recurring
//! occurrence scope dialog. Model logic lives in
//! [`crabby_calendar::leap30`]; this module is dialog state,
//! drawing, and activation handling.
//!
//! Honesty rules: polls/templates are local records (nothing
//! is sent), finalize/apply/delete need a confirming second
//! click, and dialogs are opaque in every theme.

use super::*;

pub(crate) struct PollState {
    pub(crate) selected_slot: usize,
    pub(crate) selected_invitee: usize,
    pub(crate) zone_idx: usize,
    pub(crate) confirm_finalize: bool,
    pub(crate) notice: String,
}

pub(crate) struct TemplateState {
    pub(crate) selected: usize,
    pub(crate) confirm_apply: bool,
    pub(crate) notice: String,
}

pub(crate) struct ScopeState {
    pub(crate) series_id: String,
    pub(crate) occurrence: DateTime,
    pub(crate) scope: EditScope,
    pub(crate) confirm: Option<bool>, // Some(delete?) armed
    pub(crate) notice: String,
}

pub(crate) enum Leap30Dialog {
    Poll(Box<PollState>),
    Templates(Box<TemplateState>),
    Scope(Box<ScopeState>),
}

const VIEWER_ZONES: [&str; 4] = ["UTC", "America/New_York", "Europe/London", "Asia/Kolkata"];

// ---------- toolbar doors ----------

pub(crate) fn leap30_door_rects(l: &Layout) -> [Rect; 3] {
    let y = l.import_btn.y();
    let end = l.import_btn.x() - 12.0;
    let w = 76.0;
    [
        Rect::new(end - 3.0 * w - 16.0, y, w, 36.0),
        Rect::new(end - 2.0 * w - 8.0, y, w, 36.0),
        Rect::new(end - w, y, w, 36.0),
    ]
}

pub(crate) fn draw_leap30_doors(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    modal: bool,
) {
    let labels = [
        leap30_str(app.locale.tag, "polls"),
        leap30_str(app.locale.tag, "templates"),
        leap30_str(app.locale.tag, "scope_title"),
    ];
    let ids = ["polls-open", "templates-open", "scope-open"];
    for (i, r) in leap30_door_rects(l).iter().enumerate() {
        button(
            app,
            text,
            p,
            *r,
            &text.fit(labels[i], 12.0, r.width() - 12.0),
            false,
        );
        if !modal {
            app.hits
                .push_semantic(*r, ids[i], HitMeta::button(labels[i]));
        }
    }
}

// ---------- App actions ----------

impl App {
    fn leap30_now_unix(&self) -> i64 {
        DateTime::midnight(self.today).epoch_seconds_as_utc()
    }

    pub(crate) fn open_polls(&mut self) {
        if self.polls.is_empty() {
            // First open seeds an editable local poll from the
            // focus day so the editor is never a dead end.
            let base = DateTime::at(self.focus.add_days(2), 14, 0).epoch_seconds_as_utc();
            self.polls.push(SchedulingPoll {
                id: format!("poll-{}", self.next_id),
                title: "Find a time".into(),
                organizer: String::new(),
                invitees: vec!["sam@example.com".into(), "maya@example.com".into()],
                slots: (0..3)
                    .map(|i| PollSlot {
                        id: format!("s{}", i + 1),
                        start_unix: base + i * 86_400,
                        end_unix: base + i * 86_400 + 3600,
                    })
                    .collect(),
                votes: Vec::new(),
                deadline_unix: Some(base - 86_400),
                status: PollStatus::Open,
                finalized_event_id: None,
                finalized_slot_id: None,
            });
            self.next_id += 1;
        }
        let notice = self.polls[0].summary();
        self.leap30 = Some(Leap30Dialog::Poll(Box::new(PollState {
            selected_slot: 0,
            selected_invitee: 0,
            zone_idx: 1,
            confirm_finalize: false,
            notice,
        })));
        self.editing = false;
    }

    pub(crate) fn seed_demo_poll(&mut self) {
        let base = DateTime::at(self.focus.add_days(2), 14, 0).epoch_seconds_as_utc();
        let mut poll = SchedulingPoll {
            id: "poll-demo".into(),
            title: "Design review".into(),
            organizer: "me@example.com".into(),
            invitees: vec![
                "sam@example.com".into(),
                "maya@example.com".into(),
                "alex@example.com".into(),
            ],
            slots: (0..3)
                .map(|i| PollSlot {
                    id: format!("s{}", i + 1),
                    start_unix: base + i * 86_400 + i * 3600,
                    end_unix: base + i * 86_400 + i * 3600 + 3600,
                })
                .collect(),
            votes: Vec::new(),
            deadline_unix: Some(base - 86_400),
            status: PollStatus::Open,
            finalized_event_id: None,
            finalized_slot_id: None,
        };
        let _ = poll.vote("sam@example.com", "s1", VoteChoice::Yes);
        let _ = poll.vote("maya@example.com", "s1", VoteChoice::Yes);
        let _ = poll.vote("alex@example.com", "s1", VoteChoice::IfNeeded);
        let _ = poll.vote("sam@example.com", "s2", VoteChoice::IfNeeded);
        let _ = poll.vote("maya@example.com", "s2", VoteChoice::No);
        let _ = poll.vote("sam@example.com", "s3", VoteChoice::Yes);
        self.polls = vec![poll];
        self.open_polls();
        self.status = "Scheduling poll (screenshot demo, nothing sent)".into();
    }

    pub(crate) fn open_templates(&mut self) {
        if self.templates.is_empty() {
            if let Some(event) = self.store.events.first().cloned() {
                self.templates
                    .push(EventTemplate::from_event("tpl-1", &event.title, &event));
            }
        }
        let notice = if self.templates.is_empty() {
            "No templates yet. Save an event as a template to start the library.".into()
        } else {
            format!("{} template(s) in the library", self.templates.len())
        };
        self.leap30 = Some(Leap30Dialog::Templates(Box::new(TemplateState {
            selected: 0,
            confirm_apply: false,
            notice,
        })));
        self.editing = false;
    }

    pub(crate) fn seed_demo_templates(&mut self) {
        self.templates = self
            .store
            .events
            .iter()
            .take(4)
            .enumerate()
            .map(|(i, e)| EventTemplate::from_event(&format!("tpl-{}", i + 1), &e.title, e))
            .collect();
        self.open_templates();
        self.status = "Event templates (screenshot demo)".into();
    }

    fn first_recurring(&self) -> Option<(String, DateTime)> {
        let from = DateTime::midnight(self.focus);
        for event in &self.store.events {
            if event.recurrence.is_some() && event.recurrence_id.is_none() {
                if let Some(occ) = event.next_occurrence(from) {
                    return Some((event.id.clone(), occ.start));
                }
                return Some((event.id.clone(), event.start));
            }
        }
        None
    }

    pub(crate) fn open_scope(&mut self) {
        let Some((series_id, occurrence)) = self.first_recurring() else {
            self.status = "No recurring series in this calendar yet".into();
            return;
        };
        let notice = format!(
            "Editing {} at {}. Choose a scope, then confirm.",
            series_id,
            occurrence.iso()
        );
        self.leap30 = Some(Leap30Dialog::Scope(Box::new(ScopeState {
            series_id,
            occurrence,
            scope: EditScope::ThisOnly,
            confirm: None,
            notice,
        })));
        self.editing = false;
    }

    pub(crate) fn seed_demo_scope(&mut self) {
        // Demo exception so the list shows a real override.
        if let Some((series_id, occurrence)) = self.first_recurring() {
            let edit = OccurrenceEdit {
                title: Some("Moved occurrence (demo)".into()),
                start: Some(occurrence.add_minutes(120)),
                ..Default::default()
            };
            let _ = apply_occurrence_scope(
                &mut self.store,
                &series_id,
                occurrence,
                EditScope::ThisOnly,
                false,
                "demo-exception-1",
                edit,
            );
            // Scope dialog targets the following occurrence.
            if let Some(event) = self.store.event(&series_id).cloned() {
                if let Some(next) = event.next_occurrence(occurrence.add_days(1)) {
                    self.leap30 = Some(Leap30Dialog::Scope(Box::new(ScopeState {
                        series_id: series_id.clone(),
                        occurrence: next.start,
                        scope: EditScope::ThisAndFollowing,
                        confirm: None,
                        notice: format!(
                            "Screenshot demo: one exception exists; scope targets {} at {}.",
                            series_id,
                            next.start.iso()
                        ),
                    })));
                    self.status = "Recurring occurrence (screenshot demo)".into();
                    return;
                }
            }
        }
        self.open_scope();
        self.status = "Recurring occurrence (screenshot demo)".into();
    }

    pub(crate) fn leap30_activate(&mut self, id: &str) {
        match id {
            "polls-open" if self.dialog.is_none() && self.leap30.is_none() => self.open_polls(),
            "templates-open" if self.dialog.is_none() && self.leap30.is_none() => {
                self.open_templates()
            }
            "scope-open" if self.dialog.is_none() && self.leap30.is_none() => self.open_scope(),
            "leap30:close" => self.leap30 = None,
            "leap30:zone" => {
                if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                    state.zone_idx = (state.zone_idx + 1) % VIEWER_ZONES.len();
                }
            }
            "leap30:invitee" => {
                let count = self.polls.first().map(|p| p.invitees.len()).unwrap_or(1);
                if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                    state.selected_invitee = (state.selected_invitee + 1) % count.max(1);
                }
            }
            "leap30:vote-yes" | "leap30:vote-if" | "leap30:vote-no" => {
                let choice = match id {
                    "leap30:vote-yes" => VoteChoice::Yes,
                    "leap30:vote-if" => VoteChoice::IfNeeded,
                    _ => VoteChoice::No,
                };
                let (invitee, slot_id) = match &self.leap30 {
                    Some(Leap30Dialog::Poll(state)) => {
                        let Some(poll) = self.polls.first() else {
                            return;
                        };
                        (
                            poll.invitees
                                .get(state.selected_invitee)
                                .cloned()
                                .unwrap_or_default(),
                            poll.slots
                                .get(state.selected_slot)
                                .map(|s| s.id.clone())
                                .unwrap_or_default(),
                        )
                    }
                    _ => return,
                };
                if let Some(poll) = self.polls.first_mut() {
                    match poll.vote(&invitee, &slot_id, choice) {
                        Ok(()) => {
                            let summary = poll.summary();
                            if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                                state.notice =
                                    format!("Vote recorded locally for {invitee}. {summary}");
                                state.confirm_finalize = false;
                            }
                            self.persist();
                        }
                        Err(e) => {
                            if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                                state.notice = e;
                            }
                        }
                    }
                }
            }
            "leap30:finalize" => {
                let armed = matches!(
                    &self.leap30,
                    Some(Leap30Dialog::Poll(state)) if state.confirm_finalize
                );
                if !armed {
                    if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                        state.confirm_finalize = true;
                        state.notice = "Confirm finalize: this creates a real event from the best slot and closes the poll. Click Finalize again.".into();
                    }
                    return;
                }
                let calendar_id = self
                    .store
                    .calendars
                    .first()
                    .map(|c| c.id.clone())
                    .unwrap_or_else(|| "personal".into());
                let new_id = format!("poll-event-{}", self.next_id);
                self.next_id += 1;
                if let Some(poll) = self.polls.first_mut() {
                    let best = poll.best_slot().map(|s| s.id.clone());
                    match best {
                        Some(slot_id) => {
                            match poll.finalize(&mut self.store, &slot_id, &calendar_id, &new_id) {
                                Ok(event) => {
                                    let msg = format!(
                                        "Poll finalized: created event {} at {} UTC; poll closed. Invitations are not sent automatically.",
                                        event.title,
                                        event.start.iso()
                                    );
                                    if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                                        state.notice = msg.clone();
                                        state.confirm_finalize = false;
                                    }
                                    self.status = msg;
                                    self.persist();
                                }
                                Err(e) => {
                                    if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                                        state.notice = e;
                                        state.confirm_finalize = false;
                                    }
                                }
                            }
                        }
                        None => {
                            if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                                state.notice = "Poll has no candidate slots.".into();
                            }
                        }
                    }
                }
            }
            "leap30:template-save" => {
                if let Some(event) = self.store.events.first().cloned() {
                    let id = format!("tpl-{}", self.next_id);
                    self.next_id += 1;
                    let template = EventTemplate::from_event(&id, &event.title, &event);
                    let summary = template.summary();
                    self.templates.push(template);
                    if let Some(Leap30Dialog::Templates(state)) = &mut self.leap30 {
                        state.selected = self.templates.len() - 1;
                        state.notice = format!("Saved template: {summary}");
                    }
                    self.persist();
                }
            }
            "leap30:template-apply" => {
                let armed = matches!(
                    &self.leap30,
                    Some(Leap30Dialog::Templates(state)) if state.confirm_apply
                );
                if !armed {
                    if let Some(Leap30Dialog::Templates(state)) = &mut self.leap30 {
                        state.confirm_apply = true;
                        state.notice = "Confirm apply: creates a new event from the selected template on the focus day at 09:00. Click Apply again.".into();
                    }
                    return;
                }
                let selected = match &self.leap30 {
                    Some(Leap30Dialog::Templates(state)) => state.selected,
                    _ => 0,
                };
                if let Some(template) = self.templates.get(selected).cloned() {
                    let new_id = format!("template-event-{}", self.next_id);
                    self.next_id += 1;
                    match template.apply(&new_id, DateTime::at(self.focus, 9, 0)) {
                        Ok(event) => {
                            let title = event.title.clone();
                            let problems = self.store.add_event(event);
                            if let Some(Leap30Dialog::Templates(state)) = &mut self.leap30 {
                                state.confirm_apply = false;
                                state.notice = if problems.is_empty() {
                                    format!(
                                        "Created {title} from template on {}.",
                                        self.focus.iso()
                                    )
                                } else {
                                    problems.join("; ")
                                };
                            }
                            self.persist();
                        }
                        Err(e) => {
                            if let Some(Leap30Dialog::Templates(state)) = &mut self.leap30 {
                                state.notice = e;
                                state.confirm_apply = false;
                            }
                        }
                    }
                }
            }
            "leap30:duplicate" => {
                if let Some(event) = self.store.events.first().cloned() {
                    let new_id = format!("duplicate-{}", self.next_id);
                    self.next_id += 1;
                    let whole = event.recurrence.is_some();
                    match duplicate_event(&mut self.store, &event.id, &new_id, 7, whole) {
                        Ok(ids) => {
                            if let Some(Leap30Dialog::Templates(state)) = &mut self.leap30 {
                                state.notice = format!(
                                    "Duplicated {} (+7 days, {} component(s): {}).",
                                    event.title,
                                    ids.len(),
                                    ids.join(", ")
                                );
                            }
                            self.persist();
                        }
                        Err(e) => {
                            if let Some(Leap30Dialog::Templates(state)) = &mut self.leap30 {
                                state.notice = e;
                            }
                        }
                    }
                }
            }
            "leap30:scope-edit" | "leap30:scope-delete" => {
                let delete = id == "leap30:scope-delete";
                let armed = matches!(
                    &self.leap30,
                    Some(Leap30Dialog::Scope(state)) if state.confirm == Some(delete)
                );
                if !armed {
                    // Show the plan first; apply needs the
                    // confirming second click.
                    let plan_text = match &self.leap30 {
                        Some(Leap30Dialog::Scope(state)) => plan_occurrence_scope(
                            &self.store,
                            &state.series_id,
                            state.occurrence,
                            state.scope,
                            delete,
                            "scope-new-series",
                            &OccurrenceEdit::default(),
                        )
                        .map(|p| p.summary())
                        .unwrap_or_else(|e| e),
                        _ => String::new(),
                    };
                    if let Some(Leap30Dialog::Scope(state)) = &mut self.leap30 {
                        state.confirm = Some(delete);
                        state.notice = format!("{plan_text}. Click again to confirm.");
                    }
                    return;
                }
                let (series_id, occurrence, scope) = match &self.leap30 {
                    Some(Leap30Dialog::Scope(state)) => {
                        (state.series_id.clone(), state.occurrence, state.scope)
                    }
                    _ => return,
                };
                let new_id = format!("scope-{}", self.next_id);
                self.next_id += 1;
                let edit = if delete {
                    OccurrenceEdit::default()
                } else {
                    OccurrenceEdit {
                        location: Some("Room 9".into()),
                        ..Default::default()
                    }
                };
                match apply_occurrence_scope(
                    &mut self.store,
                    &series_id,
                    occurrence,
                    scope,
                    delete,
                    &new_id,
                    edit,
                ) {
                    Ok(msg) => {
                        if let Some(Leap30Dialog::Scope(state)) = &mut self.leap30 {
                            state.confirm = None;
                            state.notice = msg.clone();
                        }
                        self.status = msg;
                        self.persist();
                    }
                    Err(e) => {
                        if let Some(Leap30Dialog::Scope(state)) = &mut self.leap30 {
                            state.confirm = None;
                            state.notice = e;
                        }
                    }
                }
            }
            "leap30:revert" => {
                let series_id = match &self.leap30 {
                    Some(Leap30Dialog::Scope(state)) => state.series_id.clone(),
                    _ => return,
                };
                let first = list_exceptions(&self.store, &series_id)
                    .ok()
                    .and_then(|rows| rows.first().map(|r| r.original_start));
                match first {
                    Some(start) => match revert_exception(&mut self.store, &series_id, start) {
                        Ok(msg) => {
                            if let Some(Leap30Dialog::Scope(state)) = &mut self.leap30 {
                                state.notice = msg;
                                state.confirm = None;
                            }
                            self.persist();
                        }
                        Err(e) => {
                            if let Some(Leap30Dialog::Scope(state)) = &mut self.leap30 {
                                state.notice = e;
                            }
                        }
                    },
                    None => {
                        if let Some(Leap30Dialog::Scope(state)) = &mut self.leap30 {
                            state.notice = "No exceptions to revert on this series.".into();
                        }
                    }
                }
            }
            _ => {
                if let Some(rest) = id.strip_prefix("leap30:slot-") {
                    if let Ok(i) = rest.parse::<usize>() {
                        if let Some(Leap30Dialog::Poll(state)) = &mut self.leap30 {
                            state.selected_slot = i;
                            state.confirm_finalize = false;
                        }
                    }
                } else if let Some(rest) = id.strip_prefix("leap30:template-") {
                    if let Ok(i) = rest.parse::<usize>() {
                        if let Some(Leap30Dialog::Templates(state)) = &mut self.leap30 {
                            state.selected = i;
                            state.confirm_apply = false;
                        }
                    }
                } else if let Some(rest) = id.strip_prefix("leap30:scope-") {
                    let scope = match rest {
                        "this" => Some(EditScope::ThisOnly),
                        "following" => Some(EditScope::ThisAndFollowing),
                        "series" => Some(EditScope::EntireSeries),
                        _ => None,
                    };
                    if let (Some(scope), Some(Leap30Dialog::Scope(state))) =
                        (scope, &mut self.leap30)
                    {
                        state.scope = scope;
                        state.confirm = None;
                    }
                }
            }
        }
    }
}

// ---------- drawing ----------

fn card(w: f32, h: f32) -> Rect {
    let cw = 860.0f32.min(w - 48.0);
    let ch = 640.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn shell(
    app: &mut App,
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
    let card = card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    text.draw(
        p,
        leap30_str(app.locale.tag, title_key),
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
            leap30_str(app.locale.tag, hint_key),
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

fn row_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 56.0,
        card.width() - 56.0,
        50.0,
    )
}

fn draw_row(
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

fn footer(app: &mut App, text: &Text, p: &mut Painter, card: Rect, items: &[(&str, String, bool)]) {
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

fn notice(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

pub(crate) fn draw_leap30_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    match &app.leap30 {
        None => {}
        Some(Leap30Dialog::Poll(_)) => {
            let Some(poll) = app.polls.first().cloned() else {
                return;
            };
            let (selected_slot, selected_invitee, zone_idx, confirm, notice_text) =
                match &app.leap30 {
                    Some(Leap30Dialog::Poll(s)) => (
                        s.selected_slot,
                        s.selected_invitee,
                        s.zone_idx,
                        s.confirm_finalize,
                        s.notice.clone(),
                    ),
                    _ => unreachable!(),
                };
            let zone = VIEWER_ZONES[zone_idx % VIEWER_ZONES.len()];
            let card = shell(
                app,
                text,
                p,
                w,
                h,
                "poll_title",
                "poll_hint",
                &poll.summary(),
            );
            let tally = poll.tally();
            for (i, slot) in poll.slots.iter().take(5).enumerate() {
                let t = tally.iter().find(|t| t.slot_id == slot.id);
                let votes: Vec<String> = poll
                    .invitees
                    .iter()
                    .map(|inv| {
                        format!(
                            "{}: {}",
                            inv.split('@').next().unwrap_or(inv),
                            poll.choice_of(inv, &slot.id)
                                .map(|c| c.as_str())
                                .unwrap_or("no reply")
                        )
                    })
                    .collect();
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, i),
                    &format!("leap30:slot-{i}"),
                    &format!("Slot {} - {}", slot.id, format_slot_for_zone(slot, zone)),
                    &votes.join(" | "),
                    &t.map(|t| format!("#{} score {} ({} yes)", t.rank, t.score, t.yes))
                        .unwrap_or_default(),
                    i == selected_slot,
                );
            }
            let invitee = poll
                .invitees
                .get(selected_invitee)
                .cloned()
                .unwrap_or_default();
            let mut full_notice = format!(
                "Voting as {invitee} (click Invitee to switch) in zone {zone}. {}",
                poll.reminder_plan(app.leap30_now_unix()).join(" ")
            );
            if !notice_text.is_empty() {
                full_notice = format!("{notice_text} {full_notice}");
            }
            notice(app, text, p, card, &full_notice);
            footer(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap30:vote-yes",
                        leap30_str(app.locale.tag, "poll_vote_yes").into(),
                        false,
                    ),
                    (
                        "leap30:vote-if",
                        leap30_str(app.locale.tag, "poll_vote_if_needed").into(),
                        false,
                    ),
                    (
                        "leap30:vote-no",
                        leap30_str(app.locale.tag, "poll_vote_no").into(),
                        false,
                    ),
                    ("leap30:invitee", "Invitee".into(), false),
                    (
                        "leap30:zone",
                        zone.rsplit('/').next().unwrap_or(zone).replace('_', " "),
                        false,
                    ),
                    (
                        "leap30:finalize",
                        if confirm {
                            "Confirm".into()
                        } else {
                            leap30_str(app.locale.tag, "poll_finalize").into()
                        },
                        true,
                    ),
                    (
                        "leap30:close",
                        leap30_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap30Dialog::Templates(_)) => {
            let (selected, confirm, notice_text) = match &app.leap30 {
                Some(Leap30Dialog::Templates(s)) => (s.selected, s.confirm_apply, s.notice.clone()),
                _ => unreachable!(),
            };
            let templates = app.templates.clone();
            let card = shell(
                app,
                text,
                p,
                w,
                h,
                "templates_title",
                "templates_hint",
                &format!("{} template(s)", templates.len()),
            );
            if templates.is_empty() {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, 0),
                    "leap30:template-0",
                    "No templates yet",
                    "Save the first event as a template to start the library.",
                    "",
                    false,
                );
            }
            for (i, template) in templates.iter().take(6).enumerate() {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, i),
                    &format!("leap30:template-{i}"),
                    &template.summary(),
                    &format!(
                        "attendees {} | categories {} | reminders {:?} min | zone {}",
                        template.attendees.join(", "),
                        template.categories.join(", "),
                        template.reminder_minutes,
                        template.timezone_id
                    ),
                    if template.recurrence_freq.is_some() {
                        "recurring"
                    } else {
                        "single"
                    },
                    i == selected,
                );
            }
            notice(app, text, p, card, &notice_text);
            footer(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap30:template-save",
                        leap30_str(app.locale.tag, "template_save").into(),
                        false,
                    ),
                    (
                        "leap30:template-apply",
                        if confirm {
                            "Confirm apply".into()
                        } else {
                            leap30_str(app.locale.tag, "template_apply").into()
                        },
                        true,
                    ),
                    (
                        "leap30:duplicate",
                        leap30_str(app.locale.tag, "duplicate_event").into(),
                        false,
                    ),
                    (
                        "leap30:close",
                        leap30_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap30Dialog::Scope(_)) => {
            let (series_id, occurrence, scope, confirm, notice_text) = match &app.leap30 {
                Some(Leap30Dialog::Scope(s)) => (
                    s.series_id.clone(),
                    s.occurrence,
                    s.scope,
                    s.confirm,
                    s.notice.clone(),
                ),
                _ => unreachable!(),
            };
            let title = app
                .store
                .event(&series_id)
                .map(|e| e.title.clone())
                .unwrap_or_else(|| series_id.clone());
            let exceptions = list_exceptions(&app.store, &series_id).unwrap_or_default();
            let card = shell(
                app,
                text,
                p,
                w,
                h,
                "scope_title",
                "scope_hint",
                &format!("{title} at {}", occurrence.iso()),
            );
            for (i, (id, key, value, detail)) in [
                (
                    "leap30:scope-this",
                    "scope_this",
                    EditScope::ThisOnly,
                    "EXDATE + RECURRENCE-ID override; the rest of the series is untouched",
                ),
                (
                    "leap30:scope-following",
                    "scope_following",
                    EditScope::ThisAndFollowing,
                    "Series split: COUNT/UNTIL recomputed, later exceptions migrate, fresh UID",
                ),
                (
                    "leap30:scope-series",
                    "scope_series",
                    EditScope::EntireSeries,
                    "Master component edit/delete; exceptions keep their RECURRENCE-ID",
                ),
            ]
            .iter()
            .enumerate()
            {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, i),
                    id,
                    leap30_str(app.locale.tag, key),
                    detail,
                    if scope == *value { "selected" } else { "" },
                    scope == *value,
                );
            }
            // Exception list under the scope rows.
            let t = app.theme;
            let mut ey = card.y() + 132.0 + 3.0 * 56.0 + 8.0;
            text.draw(
                p,
                &format!("Exceptions ({})", exceptions.len()),
                card.x() + 28.0,
                ey,
                13.0,
                t.text,
            );
            ey += 20.0;
            if exceptions.is_empty() {
                text.draw(
                    p,
                    "No EXDATE exceptions on this series yet.",
                    card.x() + 28.0,
                    ey,
                    12.5,
                    t.text_muted,
                );
            }
            for row in exceptions.iter().take(3) {
                text.draw(
                    p,
                    &text.fit(
                        &format!(
                            "{} - {} - {}{}",
                            row.original_start.iso(),
                            row.kind,
                            row.title,
                            row.new_start
                                .map(|s| format!(" -> {}", s.iso()))
                                .unwrap_or_default()
                        ),
                        12.5,
                        card.width() - 56.0,
                    ),
                    card.x() + 28.0,
                    ey,
                    12.5,
                    t.text_muted,
                );
                ey += 19.0;
            }
            notice(app, text, p, card, &notice_text);
            footer(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap30:scope-edit",
                        if confirm == Some(false) {
                            "Confirm edit".into()
                        } else {
                            leap30_str(app.locale.tag, "scope_apply_edit").into()
                        },
                        true,
                    ),
                    (
                        "leap30:scope-delete",
                        if confirm == Some(true) {
                            "Confirm delete".into()
                        } else {
                            leap30_str(app.locale.tag, "scope_apply_delete").into()
                        },
                        false,
                    ),
                    (
                        "leap30:revert",
                        leap30_str(app.locale.tag, "exception_revert").into(),
                        false,
                    ),
                    (
                        "leap30:close",
                        leap30_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
    }
}
