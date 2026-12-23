//! Calendar Leap-32 GUI: rooms & resources, shared-calendar
//! permissions, and year view + activity heatmap.
//!
//! Honesty rules: booking requests and sharing invites are
//! local plans/records (nothing sent, no server ACL),
//! free-busy hides titles, role changes and bookings need
//! the confirming click in the footer, and the heatmap
//! counts real occurrences. Dialogs are opaque in every
//! theme.

use super::*;

pub(crate) struct Leap32State {
    pub(crate) selected: usize,
    pub(crate) notice: String,
    pub(crate) confirm: bool,
}

pub(crate) enum Leap32Dialog {
    Resources(Box<Leap32State>),
    Sharing(Box<Leap32State>),
    Year(Box<Leap32State>),
}

// ---------- sidebar doors (row above Leap-26 entry points) ----------

pub(crate) fn draw_leap32_doors(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    modal: bool,
) {
    let sb = l.sidebar;
    let (fg, _muted, faint) = sidebar_colors(app);
    let row = Rect::new(sb.x() + 12.0, sb.bottom() - 262.0, sb.width() - 24.0, 18.0);
    let bw = (row.width() - 16.0) / 3.0;
    let labels = [
        leap32_str(app.locale.tag, "resources"),
        leap32_str(app.locale.tag, "sharing32"),
        leap32_str(app.locale.tag, "year32"),
    ];
    let ids = ["resources-open", "sharing32-open", "year32-open"];
    let counts = [
        app.resources.resources.len(),
        app.sharing_book.invitees.len(),
        app.focus.year as usize,
    ];
    for i in 0..3 {
        let rect = Rect::new(row.x() + i as f32 * (bw + 8.0), row.y(), bw, 18.0);
        p.rounded_rect(rect, 9.0, Color::WHITE.with_alpha(20));
        p.border(rect, 9.0, 1.0, Color::WHITE.with_alpha(36));
        let _ = faint;
        text.draw_center(
            p,
            &text.fit(&format!("{} {}", labels[i], counts[i]), 10.5, bw - 6.0),
            rect.center().x,
            rect.y() + 13.0,
            10.5,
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
    fn leap32_open(&mut self, dialog: Leap32Dialog) {
        self.leap32 = Some(dialog);
        self.leap31 = None;
        self.leap30 = None;
    }

    pub(crate) fn open_resources(&mut self) {
        let notice = self.resources.summary();
        self.leap32_open(Leap32Dialog::Resources(Box::new(Leap32State {
            selected: 0,
            notice,
            confirm: false,
        })));
    }

    pub(crate) fn seed_demo_resources(&mut self) {
        // Screenshot demo bookings on the focus day.
        let start = DateTime::at(self.focus, 10, 0);
        let end = DateTime::at(self.focus, 11, 0);
        let _ = self.resources.book(
            "room-board",
            "demo-planning",
            "Planning session",
            start,
            end,
            true,
        );
        let _ = self.resources.book(
            "room-focus",
            "demo-focus",
            "Focus block",
            DateTime::at(self.focus, 13, 0),
            DateTime::at(self.focus, 14, 0),
            true,
        );
        self.open_resources();
        if let Some(Leap32Dialog::Resources(state)) = &mut self.leap32 {
            state.notice =
                "Screenshot demo: Boardroom and Focus room booked today (local records). Booking requests are plans; nothing is sent."
                    .into();
        }
        self.status = "Rooms and resources (screenshot demo)".into();
    }

    pub(crate) fn open_sharing32(&mut self) {
        let cal = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_default();
        let notice = self.sharing_book.summary(&cal);
        self.leap32_open(Leap32Dialog::Sharing(Box::new(Leap32State {
            selected: 0,
            notice,
            confirm: false,
        })));
    }

    pub(crate) fn seed_demo_sharing32(&mut self) {
        if let Some(cal) = self.store.calendars.first().cloned() {
            let now = now_utc().epoch_seconds_as_utc();
            let mut shares = std::mem::take(&mut self.shares);
            let _ = self.sharing_book.apply_change(
                &mut shares,
                &cal.id,
                "maya@example.com",
                Some(SharePermission::Editor),
                true,
                now,
            );
            let _ = self.sharing_book.apply_change(
                &mut shares,
                &cal.id,
                "sam@example.com",
                Some(SharePermission::FreeBusyOnly),
                false,
                now,
            );
            let _ = self.sharing_book.apply_change(
                &mut shares,
                &cal.id,
                "alex@example.com",
                Some(SharePermission::Viewer),
                false,
                now,
            );
            self.shares = shares;
            self.sharing_book
                .set_status(&cal.id, "maya@example.com", InviteStatus::Accepted);
        }
        self.open_sharing32();
        if let Some(Leap32Dialog::Sharing(state)) = &mut self.leap32 {
            state.notice =
                "Screenshot demo: editor delegate, free-busy-only and viewer invitees (local records; no invite sent, no server ACL)."
                    .into();
        }
        self.status = "Shared calendar permissions (screenshot demo)".into();
    }

    pub(crate) fn open_year32(&mut self) {
        let filter = self.category_book.filter.first().map(|s| s.as_str());
        let heat = year_heatmap(&self.store, self.focus.year, self.today, filter);
        let notice = heat.summary();
        self.leap32_open(Leap32Dialog::Year(Box::new(Leap32State {
            selected: (self.focus.month.saturating_sub(1)) as usize,
            notice,
            confirm: false,
        })));
    }

    pub(crate) fn seed_demo_year32(&mut self) {
        self.open_year32();
        if let Some(Leap32Dialog::Year(state)) = &mut self.leap32 {
            state.notice =
                "Screenshot demo: year heatmap over the demo calendar; darker cells are busier days, ring marks today."
                    .into();
        }
        self.status = "Year view and activity (screenshot demo)".into();
    }

    pub(crate) fn leap32_activate(&mut self, id: &str) {
        match id {
            "resources-open" if self.dialog.is_none() && self.leap32.is_none() => {
                self.open_resources()
            }
            "sharing32-open" if self.dialog.is_none() && self.leap32.is_none() => {
                self.open_sharing32()
            }
            "year32-open" if self.dialog.is_none() && self.leap32.is_none() => self.open_year32(),
            "leap32:close" => self.leap32 = None,
            "leap32:book" => {
                let selected = match &self.leap32 {
                    Some(Leap32Dialog::Resources(s)) => s.selected,
                    _ => 0,
                };
                let armed = matches!(&self.leap32, Some(Leap32Dialog::Resources(s)) if s.confirm);
                let resource = self.resources.resources.get(selected).cloned();
                let event = self.store.events.first().cloned();
                let notice = match (resource, event) {
                    (Some(resource), Some(event)) if !armed => {
                        match self.resources.plan_booking(
                            &resource.id,
                            &event.id,
                            &event.title,
                            event.start,
                            event.end,
                            event.attendees.len() as u32,
                        ) {
                            Ok(plan) => {
                                if let Some(Leap32Dialog::Resources(state)) = &mut self.leap32 {
                                    state.confirm = true;
                                }
                                format!("{} Request: {}", plan.summary(), plan.request_text)
                            }
                            Err(e) => e,
                        }
                    }
                    (Some(resource), Some(event)) => {
                        match self.resources.book(
                            &resource.id,
                            &event.id,
                            &event.title,
                            event.start,
                            event.end,
                            false,
                        ) {
                            Ok(id) => {
                                self.persist();
                                format!(
                                    "Booked {} locally as {id}; no request was sent.",
                                    resource.name
                                )
                            }
                            Err(e) => e,
                        }
                    }
                    _ => "No resource or event to book.".into(),
                };
                if let Some(Leap32Dialog::Resources(state)) = &mut self.leap32 {
                    if armed {
                        state.confirm = false;
                    }
                    state.notice = notice;
                }
            }
            "leap32:availability" => {
                let selected = match &self.leap32 {
                    Some(Leap32Dialog::Resources(s)) => s.selected,
                    _ => 0,
                };
                let notice = match self.resources.resources.get(selected) {
                    Some(resource) => {
                        let rows = self.resources.availability_day(&resource.id, self.focus);
                        format!(
                            "{} on {}: {}",
                            resource.name,
                            self.focus.iso(),
                            rows.iter()
                                .map(|(a, b, t)| format!(
                                    "{}-{} {}",
                                    a.time.pretty12(),
                                    b.time.pretty12(),
                                    t
                                ))
                                .collect::<Vec<_>>()
                                .join("; ")
                        )
                    }
                    None => "No resource selected.".into(),
                };
                if let Some(Leap32Dialog::Resources(state)) = &mut self.leap32 {
                    state.notice = notice;
                }
            }
            "leap32:grant" | "leap32:revoke" => {
                let selected = match &self.leap32 {
                    Some(Leap32Dialog::Sharing(s)) => s.selected,
                    _ => 0,
                };
                let armed = matches!(&self.leap32, Some(Leap32Dialog::Sharing(s)) if s.confirm);
                let invitee = self.sharing_book.invitees.get(selected).cloned();
                let notice = match invitee {
                    Some(invitee) if !armed => {
                        let role = if id == "leap32:grant" {
                            Some(invitee.role.next_grantable())
                        } else {
                            None
                        };
                        let plan = self.sharing_book.plan_change(
                            &invitee.calendar_id,
                            &invitee.address,
                            role,
                        );
                        if let Some(Leap32Dialog::Sharing(state)) = &mut self.leap32 {
                            state.confirm = true;
                        }
                        format!("{} Click again to confirm.", plan.summary())
                    }
                    Some(invitee) => {
                        let role = if id == "leap32:grant" {
                            Some(invitee.role.next_grantable())
                        } else {
                            None
                        };
                        let now = now_utc().epoch_seconds_as_utc();
                        let mut shares = std::mem::take(&mut self.shares);
                        let result = self.sharing_book.apply_change(
                            &mut shares,
                            &invitee.calendar_id,
                            &invitee.address,
                            role,
                            invitee.act_on_behalf && role.is_some(),
                            now,
                        );
                        self.shares = shares;
                        match result {
                            Ok(out) => {
                                self.persist();
                                out
                            }
                            Err(e) => e,
                        }
                    }
                    None => "No invitee selected.".into(),
                };
                if let Some(Leap32Dialog::Sharing(state)) = &mut self.leap32 {
                    if armed {
                        state.confirm = false;
                    }
                    state.notice = notice;
                }
            }
            "leap32:open-month" => {
                let selected = match &self.leap32 {
                    Some(Leap32Dialog::Year(s)) => s.selected,
                    _ => 0,
                };
                let month = (selected as u32 + 1).min(12);
                if let Some(date) = Date::new(self.focus.year, month, 1) {
                    self.focus = date;
                    self.view = ViewKind::Month;
                }
                self.leap32 = None;
                self.status = format!("Month view: {} {}", month, self.focus.year);
            }
            _ => {
                if let Some(rest) = id.strip_prefix("leap32:row-") {
                    if let Ok(index) = rest.parse::<usize>() {
                        match &mut self.leap32 {
                            Some(Leap32Dialog::Resources(s))
                            | Some(Leap32Dialog::Sharing(s))
                            | Some(Leap32Dialog::Year(s)) => {
                                s.selected = index;
                                s.confirm = false;
                            }
                            None => {}
                        }
                    }
                }
            }
        }
    }
}

// ---------- dialog shell / rows / footer ----------

fn card32(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn shell32(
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
    let card = card32(w, h);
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
        leap32_str(app.locale.tag, title_key),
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
            leap32_str(app.locale.tag, hint_key),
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

fn row32_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 56.0,
        card.width() - 56.0,
        50.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row32(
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

fn footer32(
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

fn notice32(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

pub(crate) fn draw_leap32_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    match &app.leap32 {
        None => {}
        Some(Leap32Dialog::Resources(_)) => {
            let (selected, notice_text, confirm) = match &app.leap32 {
                Some(Leap32Dialog::Resources(s)) => (s.selected, s.notice.clone(), s.confirm),
                _ => unreachable!(),
            };
            let book = app.resources.clone();
            let card = shell32(
                app,
                text,
                p,
                w,
                h,
                "resources_title",
                "resources_hint",
                &book.summary(),
            );
            for (i, resource) in book.resources.iter().take(6).enumerate() {
                let bookings = book
                    .bookings
                    .iter()
                    .filter(|b| {
                        b.resource_id == resource.id && b.status == BookingStatus::ConfirmedLocal
                    })
                    .count();
                let availability = book.availability_day(&resource.id, app.focus);
                let free_slots = availability.iter().filter(|(_, _, t)| t == "free").count();
                draw_row32(
                    app,
                    text,
                    p,
                    row32_rect(card, i),
                    &format!("leap32:row-{i}"),
                    &resource.summary(),
                    &format!(
                        "{bookings} booking(s) | {free_slots} free slot(s) on {} | request to {}",
                        app.focus.iso(),
                        if resource.booking_address.is_empty() {
                            "no booking address"
                        } else {
                            &resource.booking_address
                        }
                    ),
                    resource.kind.as_str(),
                    i == selected,
                );
            }
            notice32(app, text, p, card, &notice_text);
            footer32(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap32:book",
                        if confirm {
                            "Confirm booking".into()
                        } else {
                            leap32_str(app.locale.tag, "resource_book").into()
                        },
                        true,
                    ),
                    (
                        "leap32:availability",
                        leap32_str(app.locale.tag, "resource_availability").into(),
                        false,
                    ),
                    (
                        "leap32:close",
                        leap32_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap32Dialog::Sharing(_)) => {
            let (selected, notice_text, confirm) = match &app.leap32 {
                Some(Leap32Dialog::Sharing(s)) => (s.selected, s.notice.clone(), s.confirm),
                _ => unreachable!(),
            };
            let invitees = app.sharing_book.invitees.clone();
            let cal = app
                .store
                .calendars
                .first()
                .map(|c| c.id.clone())
                .unwrap_or_default();
            let badge = app.sharing_book.summary(&cal);
            let card = shell32(
                app,
                text,
                p,
                w,
                h,
                "sharing32_title",
                "sharing32_hint",
                &badge,
            );
            if invitees.is_empty() {
                draw_row32(
                    app,
                    text,
                    p,
                    row32_rect(card, 0),
                    "leap32:row-0",
                    "No invitees yet",
                    "Grant viewer, editor, owner or free-busy-only; the preview shows exactly what each role sees.",
                    "",
                    false,
                );
                // Decision previews for every role.
                for (i, role) in [
                    SharePermission::FreeBusyOnly,
                    SharePermission::Viewer,
                    SharePermission::Editor,
                    SharePermission::Owner,
                ]
                .iter()
                .enumerate()
                {
                    let preview = permission_preview(*role);
                    draw_row32(
                        app,
                        text,
                        p,
                        row32_rect(card, i + 1),
                        &format!("leap32:row-{}", i + 1),
                        role.label(),
                        &preview.summary(),
                        role.name(),
                        false,
                    );
                }
            }
            for (i, invitee) in invitees.iter().take(6).enumerate() {
                let preview = permission_preview(invitee.role);
                draw_row32(
                    app,
                    text,
                    p,
                    row32_rect(card, i),
                    &format!("leap32:row-{i}"),
                    &format!("{} - {}", invitee.address, invitee.role.label()),
                    &format!(
                        "{} | {} | sees: {}",
                        invitee.status.as_str(),
                        if invitee.act_on_behalf {
                            "delegate (act on behalf)"
                        } else {
                            "not a delegate"
                        },
                        preview.can_see.join(", ")
                    ),
                    invitee.role.name(),
                    i == selected,
                );
            }
            notice32(app, text, p, card, &notice_text);
            footer32(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap32:grant",
                        if confirm {
                            "Confirm grant".into()
                        } else {
                            leap32_str(app.locale.tag, "sharing_grant").into()
                        },
                        true,
                    ),
                    (
                        "leap32:revoke",
                        if confirm {
                            "Confirm revoke".into()
                        } else {
                            leap32_str(app.locale.tag, "sharing_revoke").into()
                        },
                        false,
                    ),
                    (
                        "leap32:close",
                        leap32_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
        Some(Leap32Dialog::Year(_)) => {
            let (selected, notice_text) = match &app.leap32 {
                Some(Leap32Dialog::Year(s)) => (s.selected, s.notice.clone()),
                _ => unreachable!(),
            };
            let filter = app.category_book.filter.first().cloned();
            let heat = year_heatmap(&app.store, app.focus.year, app.today, filter.as_deref());
            let card = shell32(
                app,
                text,
                p,
                w,
                h,
                "year32_title",
                "year32_hint",
                &heat.summary(),
            );
            // 12 mini months (4 x 3) with density cells.
            let grid_x = card.x() + 28.0;
            let grid_y = card.y() + 132.0;
            let cell_w = (card.width() - 56.0 - 30.0) / 4.0;
            let cell_h = 118.0;
            let t = app.theme;
            for month in 1..=12u32 {
                let col = ((month - 1) % 4) as f32;
                let row = ((month - 1) / 4) as f32;
                let rect = Rect::new(
                    grid_x + col * (cell_w + 10.0),
                    grid_y + row * (cell_h + 8.0),
                    cell_w,
                    cell_h,
                );
                let is_selected = (month - 1) as usize == selected;
                p.rounded_rect(
                    rect,
                    10.0,
                    if is_selected {
                        t.control_hover
                    } else {
                        t.dialog_card()
                    },
                );
                p.border(
                    rect,
                    10.0,
                    if is_selected { 1.6 } else { 1.0 },
                    if is_selected { BRAND } else { t.border },
                );
                let month_events: usize = heat
                    .month_days(month)
                    .iter()
                    .filter(|d| d.count > 0)
                    .count();
                text.draw(
                    p,
                    &format!("{} - {month_events} active", app.locale.month_name(month)),
                    rect.x() + 10.0,
                    rect.y() + 18.0,
                    12.5,
                    t.text,
                );
                // Day cells: 7 columns, intensity shades.
                let days = heat.month_days(month);
                let first_weekday = days
                    .first()
                    .map(|d| d.date.weekday().index() as usize)
                    .unwrap_or(0);
                let cw = (rect.width() - 20.0) / 7.0;
                for (idx, day) in days.iter().enumerate() {
                    let pos = first_weekday + idx;
                    let cx = rect.x() + 10.0 + (pos % 7) as f32 * cw;
                    let cy = rect.y() + 28.0 + (pos / 7) as f32 * 13.0;
                    let shade = match day.intensity {
                        0 => t.border.with_alpha(70),
                        1 => BRAND.with_alpha(70),
                        2 => BRAND.with_alpha(120),
                        3 => BRAND.with_alpha(180),
                        _ => BRAND,
                    };
                    let cell = Rect::new(cx + 1.0, cy, cw - 2.0, 10.0);
                    p.rounded_rect(cell, 2.5, shade);
                    if day.is_today {
                        p.border(cell, 2.5, 1.6, t.text);
                    }
                }
                app.hits.push_semantic(
                    rect,
                    format!("leap32:row-{}", month - 1),
                    HitMeta::button(format!(
                        "{} {} ({month_events} active days)",
                        app.locale.month_name(month),
                        heat.year
                    ))
                    .selected(is_selected),
                );
            }
            notice32(app, text, p, card, &notice_text);
            footer32(
                app,
                text,
                p,
                card,
                &[
                    (
                        "leap32:open-month",
                        leap32_str(app.locale.tag, "year_open_month").into(),
                        true,
                    ),
                    (
                        "leap32:close",
                        leap32_str(app.locale.tag, "close").into(),
                        false,
                    ),
                ],
            );
        }
    }
}
