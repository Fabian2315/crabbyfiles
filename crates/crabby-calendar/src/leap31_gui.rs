//! Calendar Leap-31 GUI: category manager + calendar-set
//! switcher, working-hours editor + out-of-office/travel
//! plan, and agenda print-preview/export + birthdays.
//!
//! Honesty rules: colours are contrast-checked, set
//! switching only changes local visibility, OOO/travel are
//! plans (nothing declined, sent, or moved), agenda export
//! is escaped text/HTML, and birthday generation dedupes.
//! Dialogs are opaque in every theme.

use super::*;

pub(crate) struct CategoryState {
    pub(crate) selected: usize,
    pub(crate) notice: String,
}

pub(crate) struct WorkHoursState {
    pub(crate) selected: usize,
    pub(crate) notice: String,
}

pub(crate) struct AgendaState {
    pub(crate) notice: String,
}

pub(crate) enum Leap31Dialog {
    Categories(Box<CategoryState>),
    WorkHours(Box<WorkHoursState>),
    Agenda(Box<AgendaState>),
}

// ---------- toolbar doors (left of the Leap-30 doors) ----------

pub(crate) fn leap31_door_rects(l: &Layout) -> [Rect; 3] {
    let leap30 = leap30_door_rects(l);
    let y = l.import_btn.y();
    let end = leap30[0].x() - 12.0;
    let w = 84.0;
    [
        Rect::new(end - 3.0 * w - 16.0, y, w, 36.0),
        Rect::new(end - 2.0 * w - 8.0, y, w, 36.0),
        Rect::new(end - w, y, w, 36.0),
    ]
}

pub(crate) fn draw_leap31_doors(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    modal: bool,
) {
    let labels = [
        leap31_str(app.locale.tag, "categories"),
        leap31_str(app.locale.tag, "workhours"),
        leap31_str(app.locale.tag, "agenda"),
    ];
    let ids = ["categories-open", "workhours-open", "agenda-open"];
    for (i, r) in leap31_door_rects(l).iter().enumerate() {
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
    pub(crate) fn open_categories(&mut self) {
        // Seed a demo set from real calendars on first open.
        if self.category_book.sets.is_empty() && self.store.calendars.len() > 1 {
            let ids: Vec<String> = self
                .store
                .calendars
                .iter()
                .take(2)
                .map(|c| c.id.clone())
                .collect();
            let _ = self.category_book.upsert_set(CalendarSet {
                id: "focus".into(),
                name: "Focus".into(),
                calendar_ids: ids,
            });
        }
        let notice = self.category_book.summary();
        self.leap31 = Some(Leap31Dialog::Categories(Box::new(CategoryState {
            selected: 0,
            notice,
        })));
        self.leap30 = None;
        self.editing = false;
    }

    pub(crate) fn seed_demo_categories(&mut self) {
        self.open_categories();
        if let Some(Leap31Dialog::Categories(state)) = &mut self.leap31 {
            state.notice =
                "Screenshot demo: contrast-checked category colours, filter chips, and a Focus calendar set. Applying a set only changes local visibility."
                    .into();
        }
        self.status = "Categories (screenshot demo)".into();
    }

    pub(crate) fn open_workhours(&mut self) {
        if self.working_hours.entries.is_empty() {
            if let Some(cal) = self.store.calendars.first() {
                let _ = self.working_hours.upsert(CalendarWorkingHours {
                    calendar_id: cal.id.clone(),
                    hours: WorkingHours::default(),
                    zone_id: "America/New_York".into(),
                });
            }
        }
        let outside = self.working_hours.outside_hours(
            &self.store,
            DateTime::midnight(self.focus),
            DateTime::midnight(self.focus.add_days(7)),
        );
        self.leap31 = Some(Leap31Dialog::WorkHours(Box::new(WorkHoursState {
            selected: 0,
            notice: format!(
                "{} event(s) outside working hours this week. Travel buffers and the away plan are assessed below; nothing is declined or sent.",
                outside.len()
            ),
        })));
        self.leap30 = None;
        self.editing = false;
    }

    pub(crate) fn seed_demo_workhours(&mut self) {
        // Demo OOO block + travel buffers on real demo events.
        if self.presence.out_of_office.is_empty() {
            self.presence.out_of_office.push(OutOfOffice {
                start: DateTime::midnight(self.focus.add_days(3)),
                end: DateTime::midnight(self.focus.add_days(6)),
                message: String::new(),
                delegate: Some("maya@example.com".into()),
                policy: OooDeclinePolicy::DeclineNew,
            });
        }
        self.open_workhours();
        if let Some(Leap31Dialog::WorkHours(state)) = &mut self.leap31 {
            state.notice = format!(
                "Screenshot demo: working hours, away plan, travel buffers. {}",
                state.notice
            );
        }
        self.status = "Working hours (screenshot demo, plan only)".into();
    }

    pub(crate) fn agenda_model(&self) -> Agenda {
        build_agenda(
            &self.store,
            &self.category_book,
            "Week agenda",
            "local wall time",
            DateTime::midnight(self.focus),
            DateTime::midnight(self.focus.add_days(7)),
        )
    }

    pub(crate) fn open_agenda(&mut self) {
        let agenda = self.agenda_model();
        self.leap31 = Some(Leap31Dialog::Agenda(Box::new(AgendaState {
            notice: format!(
                "{} Export writes escaped text/HTML; birthdays generate from contact dates with dedupe.",
                agenda.summary()
            ),
        })));
        self.leap30 = None;
        self.editing = false;
    }

    pub(crate) fn seed_demo_agenda(&mut self) {
        self.open_agenda();
        if let Some(Leap31Dialog::Agenda(state)) = &mut self.leap31 {
            state.notice = format!("Screenshot demo: print preview. {}", state.notice);
        }
        self.status = "Agenda (screenshot demo)".into();
    }

    pub(crate) fn leap31_activate(&mut self, id: &str) {
        match id {
            "categories-open" if self.dialog.is_none() && self.leap31.is_none() => {
                self.open_categories()
            }
            "workhours-open" if self.dialog.is_none() && self.leap31.is_none() => {
                self.open_workhours()
            }
            "agenda-open" if self.dialog.is_none() && self.leap31.is_none() => self.open_agenda(),
            "leap31:close" => self.leap31 = None,
            "leap31:category-add" => {
                let n = self.category_book.categories.len() + 1;
                let color = self.category_book.next_color();
                let result = self.category_book.upsert_category(Category {
                    id: format!("category-{n}"),
                    name: format!("Category {n}"),
                    color_hex: color,
                });
                if let Some(Leap31Dialog::Categories(state)) = &mut self.leap31 {
                    state.notice = match result {
                        Ok(()) => self.category_book.summary(),
                        Err(e) => e,
                    };
                }
                self.persist();
            }
            "leap31:palette" => {
                self.category_book.colorblind_palette = !self.category_book.colorblind_palette;
                // Recolour categories from the chosen palette.
                let palette: Vec<String> = self
                    .category_book
                    .palette()
                    .iter()
                    .map(|c| (*c).to_string())
                    .collect();
                for (i, category) in self.category_book.categories.iter_mut().enumerate() {
                    category.color_hex = palette[i % palette.len()].clone();
                }
                if let Some(Leap31Dialog::Categories(state)) = &mut self.leap31 {
                    state.notice = self.category_book.summary();
                }
                self.persist();
            }
            "leap31:set-apply" => {
                let set_id = self.category_book.sets.first().map(|s| s.id.clone());
                let notice = match set_id {
                    Some(set_id) => match self.category_book.apply_set(&mut self.store, &set_id) {
                        Ok(changed) => format!(
                            "Applied set {set_id}: {changed} calendar(s) changed visibility (local only)."
                        ),
                        Err(e) => e,
                    },
                    None => "No calendar set yet.".into(),
                };
                if let Some(Leap31Dialog::Categories(state)) = &mut self.leap31 {
                    state.notice = notice;
                }
                self.persist();
            }
            "leap31:filter" => {
                let selected = match &self.leap31 {
                    Some(Leap31Dialog::Categories(state)) => state.selected,
                    _ => 0,
                };
                if let Some(category) = self.category_book.categories.get(selected).cloned() {
                    self.category_book.toggle_filter(&category.name);
                    if let Some(Leap31Dialog::Categories(state)) = &mut self.leap31 {
                        state.notice = format!(
                            "Filter chips: {}",
                            if self.category_book.filter.is_empty() {
                                "none (show all)".to_string()
                            } else {
                                self.category_book.filter.join(", ")
                            }
                        );
                    }
                    self.persist();
                }
            }
            "leap31:ooo" => {
                let notice = match self.presence.out_of_office.first() {
                    Some(block) => {
                        let plan = plan_out_of_office(
                            &self.store,
                            block,
                            "Away {start} to {end}; contact {delegate}.",
                        );
                        format!("{} Message: {}", plan.summary(), plan.message)
                    }
                    None => {
                        "No out-of-office block yet; add one in Presence, then plan declines here."
                            .into()
                    }
                };
                if let Some(Leap31Dialog::WorkHours(state)) = &mut self.leap31 {
                    state.notice = notice;
                }
            }
            "leap31:travel" => {
                let buffers: Vec<TravelBuffer> = self
                    .store
                    .events
                    .iter()
                    .take(4)
                    .map(|e| TravelBuffer {
                        event_id: e.id.clone(),
                        before_minutes: 30,
                        after_minutes: 30,
                    })
                    .collect();
                let assessment = assess_travel(
                    &self.store,
                    &buffers,
                    DateTime::midnight(self.focus),
                    DateTime::midnight(self.focus.add_days(7)),
                );
                if let Some(Leap31Dialog::WorkHours(state)) = &mut self.leap31 {
                    state.notice = format!(
                        "{} {}",
                        assessment.summary(),
                        assessment
                            .departure_reminders
                            .first()
                            .cloned()
                            .unwrap_or_default()
                    );
                }
            }
            "leap31:export" => {
                let agenda = self.agenda_model();
                let text = agenda_to_text(&agenda);
                let html = agenda_to_html(&agenda);
                if let Some(Leap31Dialog::Agenda(state)) = &mut self.leap31 {
                    state.notice = format!(
                        "Export ready: {} bytes plain text, {} bytes escaped HTML, {} item(s). Real printing uses the OS print path (owed).",
                        text.len(),
                        html.len(),
                        agenda.total_items
                    );
                }
            }
            "leap31:birthdays" => {
                let calendar_id = self
                    .store
                    .calendars
                    .iter()
                    .find(|c| c.id == "birthdays")
                    .map(|c| c.id.clone())
                    .or_else(|| self.store.calendars.first().map(|c| c.id.clone()))
                    .unwrap_or_else(|| "personal".into());
                // Leap-32: real records come from the mail
                // address book via the host bridge
                // (contact_dates_from_records); these two are
                // labelled demo records only.
                let contacts = vec![
                    ContactDate {
                        name: "Maya Chen (demo)".into(),
                        kind: ContactDateKind::Birthday,
                        month: 12,
                        day: 25,
                        year: Some(1990),
                    },
                    ContactDate {
                        name: "Sam and Jo (demo)".into(),
                        kind: ContactDateKind::Anniversary,
                        month: 6,
                        day: 14,
                        year: Some(2015),
                    },
                ];
                let plan = generate_contact_date_events(
                    &mut self.store,
                    &contacts,
                    &calendar_id,
                    self.focus,
                );
                if let Some(Leap31Dialog::Agenda(state)) = &mut self.leap31 {
                    state.notice = format!(
                        "{} Created: {}",
                        plan.summary(),
                        if plan.created.is_empty() {
                            "none (duplicates skipped)".to_string()
                        } else {
                            plan.created.join(", ")
                        }
                    );
                }
                self.persist();
            }
            _ => {
                if let Some(rest) = id.strip_prefix("leap31:category-") {
                    if let Ok(index) = rest.parse::<usize>() {
                        if let Some(Leap31Dialog::Categories(state)) = &mut self.leap31 {
                            state.selected = index;
                        }
                    }
                }
            }
        }
    }
}

// ---------- dialog shell / rows / footer ----------

fn card31(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn shell31(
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
    let card = card31(w, h);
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
        leap31_str(app.locale.tag, title_key),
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
            leap31_str(app.locale.tag, hint_key),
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

fn row31_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 56.0,
        card.width() - 56.0,
        50.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row31(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    id: &str,
    title: &str,
    detail: &str,
    badge: &str,
    selected: bool,
    swatch: Option<&str>,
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
    let mut tx = r.x() + 14.0;
    if let Some(hex) = swatch {
        if let Some(color) = parse_hex_color(hex) {
            let sw = Rect::new(tx, r.center().y - 9.0, 18.0, 18.0);
            p.rounded_rect(sw, 5.0, color);
            p.border(sw, 5.0, 1.0, t.border);
            tx += 28.0;
        }
    }
    let badge_w = if badge.is_empty() {
        0.0
    } else {
        text.width(badge, 11.0) + 30.0
    };
    text.draw(
        p,
        &text.fit(title, 13.5, r.right() - tx - 14.0 - badge_w),
        tx,
        r.y() + 21.0,
        13.5,
        t.text,
    );
    text.draw(
        p,
        &text.fit(detail, 12.0, r.right() - tx - 14.0 - badge_w),
        tx,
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

fn parse_hex_color(hex: &str) -> Option<Color> {
    let h = hex.strip_prefix('#')?;
    if h.len() != 6 {
        return None;
    }
    Some(Color::rgb(
        u8::from_str_radix(&h[0..2], 16).ok()?,
        u8::from_str_radix(&h[2..4], 16).ok()?,
        u8::from_str_radix(&h[4..6], 16).ok()?,
    ))
}

fn footer31(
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

fn notice31(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

pub(crate) fn draw_leap31_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    match &app.leap31 {
        None => {}
        Some(Leap31Dialog::Categories(_)) => {
            let (selected, notice_text) = match &app.leap31 {
                Some(Leap31Dialog::Categories(s)) => (s.selected, s.notice.clone()),
                _ => unreachable!(),
            };
            let book = app.category_book.clone();
            let card = shell31(
                app,
                text,
                p,
                w,
                h,
                "categories_title",
                "categories_hint",
                &book.summary(),
            );
            for (i, category) in book.categories.iter().take(6).enumerate() {
                let count = app
                    .store
                    .events
                    .iter()
                    .filter(|e| {
                        e.categories
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(&category.name))
                    })
                    .count();
                let filtered = book
                    .filter
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(&category.name));
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, i),
                    &format!("leap31:category-{i}"),
                    &category.summary(),
                    &format!(
                        "{count} event(s) | filter chip {}",
                        if filtered { "on" } else { "off" }
                    ),
                    if filtered { "filtered" } else { "" },
                    i == selected,
                    Some(&category.color_hex),
                );
            }
            notice31(app, text, p, card, &notice_text);
            footer31(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap31:category-add",
                        leap31_str(app.locale.tag, "category_add").into(),
                        false,
                    ),
                    (
                        "leap31:palette",
                        format!(
                            "{}: {}",
                            leap31_str(app.locale.tag, "palette_toggle"),
                            if book.colorblind_palette {
                                "Okabe-Ito"
                            } else {
                                "standard"
                            }
                        ),
                        false,
                    ),
                    ("leap31:filter", "Filter chip".into(), false),
                    (
                        "leap31:set-apply",
                        leap31_str(app.locale.tag, "set_apply").into(),
                        true,
                    ),
                    (
                        "leap31:close",
                        leap31_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap31Dialog::WorkHours(_)) => {
            let notice_text = match &app.leap31 {
                Some(Leap31Dialog::WorkHours(s)) => s.notice.clone(),
                _ => unreachable!(),
            };
            let entries = app.working_hours.entries.clone();
            let card = shell31(
                app,
                text,
                p,
                w,
                h,
                "workhours_title",
                "workhours_hint",
                &format!(
                    "{} working-hours entr{}",
                    entries.len(),
                    if entries.len() == 1 { "y" } else { "ies" }
                ),
            );
            let mut row = 0;
            for entry in entries.iter().take(3) {
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, row),
                    "leap31:workhours-row",
                    &entry.label(),
                    "Events outside these hours are flagged; all-day events are exempt.",
                    "hours",
                    row == 0,
                    None,
                );
                row += 1;
            }
            if let Some(block) = app.presence.out_of_office.first().cloned() {
                let plan = plan_out_of_office(&app.store, &block, "");
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, row),
                    "leap31:ooo-row",
                    &format!("Out of office {}", plan.block_label),
                    &plan.message,
                    if plan.decline_new_meetings {
                        "decline new"
                    } else {
                        "notify only"
                    },
                    false,
                    None,
                );
                row += 1;
            }
            let buffers: Vec<TravelBuffer> = app
                .store
                .events
                .iter()
                .take(4)
                .map(|e| TravelBuffer {
                    event_id: e.id.clone(),
                    before_minutes: 30,
                    after_minutes: 30,
                })
                .collect();
            let travel = assess_travel(
                &app.store,
                &buffers,
                DateTime::midnight(app.focus),
                DateTime::midnight(app.focus.add_days(7)),
            );
            draw_row31(
                app,
                text,
                p,
                row31_rect(card, row),
                "leap31:travel-row",
                "Travel time buffers (30 min each side)",
                &travel.summary(),
                &format!("{} conflict(s)", travel.conflicts.len()),
                false,
                None,
            );
            notice31(app, text, p, card, &notice_text);
            footer31(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap31:ooo",
                        leap31_str(app.locale.tag, "ooo_plan").into(),
                        true,
                    ),
                    ("leap31:travel", "Travel check".into(), false),
                    (
                        "leap31:close",
                        leap31_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap31Dialog::Agenda(_)) => {
            let notice_text = match &app.leap31 {
                Some(Leap31Dialog::Agenda(s)) => s.notice.clone(),
                _ => unreachable!(),
            };
            let agenda = app.agenda_model();
            let card = shell31(
                app,
                text,
                p,
                w,
                h,
                "agenda_title",
                "agenda_hint",
                &agenda.summary(),
            );
            let mut row = 0;
            if agenda.days.is_empty() {
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, 0),
                    "leap31:agenda-empty",
                    "No events this week",
                    "The printable agenda groups events by day, all-day first.",
                    "",
                    false,
                    None,
                );
            }
            for day in agenda.days.iter().take(3) {
                for item in day.items.iter().take(2) {
                    if row >= 6 {
                        break;
                    }
                    draw_row31(
                        app,
                        text,
                        p,
                        row31_rect(card, row),
                        &format!("leap31:agenda-{row}"),
                        &format!("{} {} - {}", day.date.pretty(), item.time_label, item.title),
                        &format!(
                            "{} | {} | {}",
                            item.calendar_name,
                            if item.categories.is_empty() {
                                "no category".to_string()
                            } else {
                                item.categories.join(", ")
                            },
                            if item.location.is_empty() {
                                item.location_kind.as_str().to_string()
                            } else {
                                format!("{} ({})", item.location, item.location_kind.as_str())
                            }
                        ),
                        if item.all_day { "all day" } else { "" },
                        false,
                        Some(&item.color_hex),
                    );
                    row += 1;
                }
            }
            notice31(app, text, p, card, &notice_text);
            footer31(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap31:export",
                        leap31_str(app.locale.tag, "agenda_export").into(),
                        true,
                    ),
                    (
                        "leap31:birthdays",
                        leap31_str(app.locale.tag, "birthdays_generate").into(),
                        false,
                    ),
                    (
                        "leap31:close",
                        leap31_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
    }
}
