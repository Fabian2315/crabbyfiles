//! Mail Leap-31 GUI: S/MIME certificate manager, canned-
//! response template picker/editor, and snooze + follow-up
//! reminder list.
//!
//! Honesty rules: public certificates only (private-key
//! import is refused by the model and named here), chain
//! trust is never claimed, live S/MIME signing is plan-only
//! until a keychain signer is bound, template insert never
//! sends, and reminders never send anything automatically.
//! Destructive actions need a confirming second click.

use super::*;

pub(crate) struct CertState {
    pub(crate) selected: usize,
    pub(crate) confirm_remove: bool,
    pub(crate) notice: String,
}

pub(crate) struct TemplateState {
    pub(crate) selected: usize,
    pub(crate) notice: String,
}

pub(crate) struct ReminderDialogState {
    pub(crate) selected: usize,
    pub(crate) notice: String,
}

pub(crate) enum Leap31Dialog {
    Certs(Box<CertState>),
    Templates(Box<TemplateState>),
    Reminders(Box<ReminderDialogState>),
}

// ---------- sidebar doors (third row) ----------

pub(crate) fn certs_btn_rect(app: &App, l: &Layout) -> Rect {
    let m = sidebar_metrics(app, l);
    let scripts = scripts_btn_rect(app, l);
    Rect::new(
        scripts.x(),
        scripts.bottom() + m.door_gap,
        scripts.width(),
        m.door_h,
    )
}
pub(crate) fn templates_btn_rect(app: &App, l: &Layout) -> Rect {
    let certs = certs_btn_rect(app, l);
    Rect::new(
        certs.right() + 8.0,
        certs.y(),
        certs.width(),
        certs.height(),
    )
}
pub(crate) fn reminders_btn_rect(app: &App, l: &Layout) -> Rect {
    let templates = templates_btn_rect(app, l);
    Rect::new(
        templates.right() + 8.0,
        templates.y(),
        templates.width(),
        templates.height(),
    )
}

pub(crate) fn draw_leap31_doors(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let badge = app.reminder_assessment().badge_count();
    for (btn, key, note) in [
        (certs_btn_rect(app, l), "certs_title", "public".to_string()),
        (
            templates_btn_rect(app, l),
            "templates_title",
            "canned".to_string(),
        ),
        (
            reminders_btn_rect(app, l),
            "reminders_title",
            if badge > 0 {
                format!("{badge} due")
            } else {
                "snooze".to_string()
            },
        ),
    ] {
        p.rounded_rect(
            btn,
            11.0,
            if btn.contains(app.hover) {
                Color::WHITE.with_alpha(30)
            } else {
                Color::WHITE.with_alpha(16)
            },
        );
        p.border(btn, 11.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw_center(
            p,
            &text.fit(app.t(key), 10.0, btn.width() - 6.0),
            btn.center().x,
            btn.center().y - 2.0,
            10.0,
            NAVY_TEXT,
        );
        text.draw_center(
            p,
            &note,
            btn.center().x,
            btn.center().y + 10.0,
            10.5,
            NAVY_MUTED,
        );
    }
}

impl App {
    fn my_addresses(&self) -> Vec<String> {
        self.store
            .accounts
            .iter()
            .map(|a| a.email.clone())
            .collect()
    }

    pub(crate) fn open_certs(&mut self) {
        let notice = self.store.cert_store.summary(now_unix());
        self.leap31 = Some(Leap31Dialog::Certs(Box::new(CertState {
            selected: 0,
            confirm_remove: false,
            notice,
        })));
        self.leap30 = None;
    }

    pub(crate) fn seed_demo_certs(&mut self) {
        let now = now_unix();
        if self.store.cert_store.certs.is_empty() {
            for (cn, email, expired) in [
                ("Ada Lovelace", "ada@example.com", false),
                ("Maya Chen", "maya@example.com", false),
                ("Old Cert", "old@example.com", true),
            ] {
                let der = demo_certificate_der(cn, email, now, expired);
                if let Ok(certs) =
                    import_certificates(&der, Some(email), Some("keychain:demo-handle"), now)
                {
                    let _ = self.store.cert_store.add(certs);
                }
            }
            if let Some(cert) = self
                .store
                .cert_store
                .lookup("ada@example.com", CertPurpose::Sign, now)
                .cloned()
            {
                let _ = self
                    .store
                    .cert_store
                    .set_default("ada@example.com", &cert.fingerprint);
            }
        }
        self.open_certs();
        if let Some(Leap31Dialog::Certs(state)) = &mut self.leap31 {
            state.notice =
                "Screenshot demo: demo public certificates (dummy SPKI, no private keys). Import real PEM/DER from a file; private-key blocks are refused."
                    .into();
        }
        self.status = "S/MIME certificates (screenshot demo, public certs only)".into();
    }

    pub(crate) fn open_templates(&mut self) {
        if self.store.template_library.templates.is_empty() {
            self.store.template_library = TemplateLibrary::builtins();
        }
        let notice = self.store.template_library.summary();
        self.leap31 = Some(Leap31Dialog::Templates(Box::new(TemplateState {
            selected: 0,
            notice,
        })));
        self.leap30 = None;
    }

    pub(crate) fn seed_demo_templates(&mut self) {
        self.open_templates();
        if let Some(Leap31Dialog::Templates(state)) = &mut self.leap31 {
            state.notice =
                "Screenshot demo: preview renders with sample values (Maya / Quarterly plan). Insert puts the rendered text in a draft; nothing sends."
                    .into();
        }
        self.status = "Message templates (screenshot demo)".into();
    }

    pub(crate) fn open_reminders(&mut self) {
        let mine = self.my_addresses();
        let refs: Vec<&str> = mine.iter().map(|s| s.as_str()).collect();
        let assessment = assess_reminders(
            &self.store.messages,
            &self.store.snoozed,
            &self.store.follow_ups,
            &refs,
            now_unix(),
        );
        self.leap31 = Some(Leap31Dialog::Reminders(Box::new(ReminderDialogState {
            selected: 0,
            notice: assessment.summary(),
        })));
        self.leap30 = None;
    }

    pub(crate) fn seed_demo_reminders(&mut self) {
        let now = now_unix();
        // Seed a resurfaced snooze, an upcoming snooze, and a
        // due follow-up on demo messages (in memory only).
        let ids: Vec<String> = self
            .store
            .messages
            .iter()
            .take(3)
            .map(|m| m.id.clone())
            .collect();
        if let Some(id) = ids.first() {
            self.store.snoozed.snooze(id, now - 1800);
        }
        if let Some(id) = ids.get(1) {
            self.store.snoozed.snooze(id, now + 86_400);
        }
        if let Some(msg) = self.store.messages.get(2).cloned() {
            self.store.follow_ups.watch(crate::triage::FollowUp {
                message_id: msg.id.clone(),
                message_id_header: msg.message_id_header.clone(),
                subject: msg.subject.clone(),
                sent_at_unix: now - 3 * 86_400,
                remind_at_unix: now - 3600,
            });
        }
        self.open_reminders();
        if let Some(Leap31Dialog::Reminders(state)) = &mut self.leap31 {
            state.notice = format!(
                "Screenshot demo: resurfaced snooze, upcoming snooze, due follow-up. {}",
                state.notice
            );
        }
        self.status = "Reminders (screenshot demo, nothing sent)".into();
    }

    pub(crate) fn reminder_assessment(&self) -> ReminderAssessment {
        let mine = self.my_addresses();
        let refs: Vec<&str> = mine.iter().map(|s| s.as_str()).collect();
        assess_reminders(
            &self.store.messages,
            &self.store.snoozed,
            &self.store.follow_ups,
            &refs,
            now_unix(),
        )
    }
}

// ---------- dialog shell (opaque in every theme) ----------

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
    let t = &app.theme;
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
        &text.fit(badge, 12.0, 440.0),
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

fn footer31_rects(card: Rect, count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
    (0..count)
        .map(|i| Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0))
        .collect()
}

fn draw_footer31(
    app: &App,
    text: &Text,
    p: &mut Painter,
    card: Rect,
    labels: &[String],
    primary: usize,
) {
    for (i, r) in footer31_rects(card, labels.len()).iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&labels[i], 13.0, r.width() - 16.0),
            if i == primary {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

fn row31_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 54.0,
        card.width() - 56.0,
        48.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row31(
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

fn draw_notice31(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = &app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

pub(crate) fn draw_leap31_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let now = now_unix();
    match &app.leap31 {
        None => {}
        Some(Leap31Dialog::Certs(state)) => {
            let badge = app.store.cert_store.summary(now);
            let card = shell31(app, text, p, w, h, "certs_title", "certs_hint", &badge);
            if app.store.cert_store.certs.is_empty() {
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, 0),
                    "No certificates yet",
                    "Import a public PEM/DER certificate. Private-key blocks are refused and never stored.",
                    "",
                    false,
                    false,
                );
            }
            for (i, cert) in app.store.cert_store.certs.iter().take(6).enumerate() {
                let validity = cert.validity_label(now);
                let is_default = app
                    .store
                    .cert_store
                    .defaults
                    .iter()
                    .any(|(_, fp)| fp == &cert.fingerprint);
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, i),
                    &format!(
                        "{}{}",
                        cert.subject,
                        if is_default { " (default)" } else { "" }
                    ),
                    &format!(
                        "issuer {} | serial {} | {} | usage {} | handle {}",
                        cert.issuer,
                        cert.serial_hex,
                        cert.emails().join(", "),
                        if cert.key_usage.is_empty() {
                            "unrestricted".to_string()
                        } else {
                            cert.key_usage.join("+")
                        },
                        cert.keychain_handle.as_deref().unwrap_or("none bound")
                    ),
                    validity,
                    i == state.selected,
                    validity == "expired" || validity == "not-yet-valid",
                );
            }
            let plan =
                app.store.accounts.first().map(|a| {
                    plan_smime_signing(&app.store.cert_store, &a.email, false, false, now)
                });
            let mut notice = state.notice.clone();
            if let Some(plan) = plan {
                notice.push_str(&format!(" Signing: {}.", plan.summary()));
            }
            draw_notice31(app, text, p, card, &notice);
            draw_footer31(
                app,
                text,
                p,
                card,
                &[
                    app.t("cert_import_demo").into(),
                    if state.confirm_remove {
                        "Confirm remove".into()
                    } else {
                        app.t("cert_remove").into()
                    },
                    app.t("templates_title").into(),
                    app.t("close").into(),
                ],
                0,
            );
        }
        Some(Leap31Dialog::Templates(state)) => {
            let badge = app.store.template_library.summary();
            let card = shell31(
                app,
                text,
                p,
                w,
                h,
                "templates_title",
                "templates_hint",
                &badge,
            );
            for (i, template) in app
                .store
                .template_library
                .templates
                .iter()
                .take(5)
                .enumerate()
            {
                let rendered = render_template(template, &TemplateValues::sample());
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, i),
                    &template.summary(),
                    &format!(
                        "preview: {} | {}",
                        rendered.subject,
                        rendered.body.lines().next().unwrap_or("")
                    ),
                    if template.category.is_empty() {
                        "general"
                    } else {
                        &template.category
                    },
                    i == state.selected,
                    !template.validate().is_empty(),
                );
            }
            draw_notice31(app, text, p, card, &state.notice);
            draw_footer31(
                app,
                text,
                p,
                card,
                &[
                    app.t("template_insert").into(),
                    app.t("template_export").into(),
                    app.t("reminders_title").into(),
                    app.t("close").into(),
                ],
                0,
            );
        }
        Some(Leap31Dialog::Reminders(state)) => {
            let assessment = app.reminder_assessment();
            let badge = format!(
                "{} reminder(s), {} due",
                assessment.rows.len(),
                assessment.badge_count()
            );
            let card = shell31(
                app,
                text,
                p,
                w,
                h,
                "reminders_title",
                "reminders_hint",
                &badge,
            );
            if assessment.rows.is_empty() {
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, 0),
                    "No reminders",
                    "Snooze a message or watch a sent message for a reply; reminders surface here.",
                    "",
                    false,
                    false,
                );
            }
            for (i, row) in assessment.rows.iter().take(6).enumerate() {
                draw_row31(
                    app,
                    text,
                    p,
                    row31_rect(card, i),
                    &format!("{} - {}", row.kind.as_str(), row.subject),
                    &format!(
                        "due {} | thread {} message(s) | {}",
                        format_date_full(row.due_unix),
                        row.thread_size,
                        row.detail
                    ),
                    row.state.as_str(),
                    i == state.selected,
                    matches!(row.state, ReminderState::Overdue | ReminderState::Due),
                );
            }
            draw_notice31(app, text, p, card, &state.notice);
            draw_footer31(
                app,
                text,
                p,
                card,
                &[
                    app.t("reminder_snooze").into(),
                    app.t("reminder_unsnooze").into(),
                    app.t("certs_title").into(),
                    app.t("close").into(),
                ],
                0,
            );
        }
    }
}

pub(crate) fn click_leap31(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.leap31.is_none() {
        return false;
    }
    let card = card31(w, h);
    match &app.leap31 {
        Some(Leap31Dialog::Certs(_)) => {
            for i in 0..app.store.cert_store.certs.len().min(6) {
                if row31_rect(card, i).contains(pt) {
                    if let Some(Leap31Dialog::Certs(state)) = &mut app.leap31 {
                        state.selected = i;
                        state.confirm_remove = false;
                    }
                    return true;
                }
            }
            for (i, r) in footer31_rects(card, 4).iter().enumerate() {
                if !r.contains(pt) {
                    continue;
                }
                match i {
                    0 => {
                        // Demo import exercises the real PEM/DER
                        // import path with a labelled demo cert.
                        let now = now_unix();
                        let email = app
                            .store
                            .accounts
                            .first()
                            .map(|a| a.email.clone())
                            .unwrap_or_else(|| "ada@example.com".into());
                        let der = demo_certificate_der("Demo Identity", &email, now, false);
                        match import_certificates(
                            &der,
                            Some(&email),
                            Some("keychain:demo-handle"),
                            now,
                        )
                        .and_then(|certs| app.store.cert_store.add(certs))
                        {
                            Ok(added) => {
                                app.save();
                                if let Some(Leap31Dialog::Certs(state)) = &mut app.leap31 {
                                    state.notice = format!(
                                        "Imported {added} demo public certificate for {email}. Real import reads PEM/DER files the same way; private keys are refused."
                                    );
                                }
                            }
                            Err(e) => {
                                if let Some(Leap31Dialog::Certs(state)) = &mut app.leap31 {
                                    state.notice = e;
                                }
                            }
                        }
                    }
                    1 => {
                        let armed = matches!(
                            &app.leap31,
                            Some(Leap31Dialog::Certs(state)) if state.confirm_remove
                        );
                        if !armed {
                            if let Some(Leap31Dialog::Certs(state)) = &mut app.leap31 {
                                state.confirm_remove = true;
                                state.notice =
                                    "Confirm remove: deletes the selected public certificate from the store. Click Remove again.".into();
                            }
                        } else {
                            let selected = match &app.leap31 {
                                Some(Leap31Dialog::Certs(state)) => state.selected,
                                _ => 0,
                            };
                            let fp = app
                                .store
                                .cert_store
                                .certs
                                .get(selected)
                                .map(|c| c.fingerprint.clone());
                            let removed = fp
                                .as_deref()
                                .map(|fp| app.store.cert_store.remove(fp))
                                .unwrap_or(false);
                            app.save();
                            if let Some(Leap31Dialog::Certs(state)) = &mut app.leap31 {
                                state.confirm_remove = false;
                                state.selected = 0;
                                state.notice = if removed {
                                    "Certificate removed from the store.".into()
                                } else {
                                    "No certificate selected to remove.".into()
                                };
                            }
                        }
                    }
                    2 => app.open_templates(),
                    _ => app.leap31 = None,
                }
                return true;
            }
            true
        }
        Some(Leap31Dialog::Templates(_)) => {
            for i in 0..app.store.template_library.templates.len().min(5) {
                if row31_rect(card, i).contains(pt) {
                    if let Some(Leap31Dialog::Templates(state)) = &mut app.leap31 {
                        state.selected = i;
                    }
                    return true;
                }
            }
            for (i, r) in footer31_rects(card, 4).iter().enumerate() {
                if !r.contains(pt) {
                    continue;
                }
                match i {
                    0 => {
                        let selected = match &app.leap31 {
                            Some(Leap31Dialog::Templates(state)) => state.selected,
                            _ => 0,
                        };
                        let template = app.store.template_library.templates.get(selected).cloned();
                        match template {
                            Some(template) => {
                                let mut values = TemplateValues::sample();
                                if let Some(msg) = app.selected_message().cloned() {
                                    values.name = msg
                                        .from
                                        .name
                                        .clone()
                                        .unwrap_or_else(|| msg.from.email.clone());
                                    values.sender = values.name.clone();
                                    values.sender_email = msg.from.email.clone();
                                    values.subject = msg.subject.clone();
                                }
                                if let Some(account) = app.store.accounts.first() {
                                    values.my_name = account.display_name.clone();
                                    values.my_email = account.email.clone();
                                }
                                values.date = format_date_full(now_unix());
                                let rendered = render_template(&template, &values);
                                let mut draft = ComposeDraft::new(
                                    &format!("draft-template-{}", now_unix()),
                                    &app.account_id,
                                    now_unix(),
                                );
                                let (subject, body) =
                                    apply_template_to_draft("", "", &rendered, false);
                                draft.subject = subject;
                                draft.body = body;
                                app.leap31 = None;
                                app.open_compose(draft, 4);
                                app.status =
                                    "Template inserted in a draft - review it, then Queue to send"
                                        .into();
                            }
                            None => {
                                if let Some(Leap31Dialog::Templates(state)) = &mut app.leap31 {
                                    state.notice = "No template selected.".into();
                                }
                            }
                        }
                    }
                    1 => {
                        let json = app.store.template_library.export_json();
                        if let Some(Leap31Dialog::Templates(state)) = &mut app.leap31 {
                            state.notice = format!(
                                "Export ready: {} bytes of crabby-mail-templates JSON ({} template(s)). Import validates every row and names errors.",
                                json.len(),
                                app.store.template_library.templates.len()
                            );
                        }
                    }
                    2 => app.open_reminders(),
                    _ => app.leap31 = None,
                }
                return true;
            }
            true
        }
        Some(Leap31Dialog::Reminders(_)) => {
            let rows = app.reminder_assessment().rows.len();
            for i in 0..rows.min(6) {
                if row31_rect(card, i).contains(pt) {
                    if let Some(Leap31Dialog::Reminders(state)) = &mut app.leap31 {
                        state.selected = i;
                    }
                    return true;
                }
            }
            for (i, r) in footer31_rects(card, 4).iter().enumerate() {
                if !r.contains(pt) {
                    continue;
                }
                match i {
                    0 => {
                        // Snooze the selected message until
                        // tomorrow morning (preset plan applied
                        // only on this explicit click).
                        let target = app
                            .selected_message()
                            .map(|m| m.id.clone())
                            .or_else(|| app.store.messages.first().map(|m| m.id.clone()));
                        match target {
                            Some(id) => {
                                let (_, until, label) = plan_snooze(
                                    &id,
                                    crate::productivity::SnoozePreset::TomorrowMorning,
                                    now_unix(),
                                    0,
                                );
                                app.store.snoozed.snooze(&id, until);
                                app.save();
                                if let Some(Leap31Dialog::Reminders(state)) = &mut app.leap31 {
                                    state.notice = label;
                                }
                            }
                            None => {
                                if let Some(Leap31Dialog::Reminders(state)) = &mut app.leap31 {
                                    state.notice = "Select a message first.".into();
                                }
                            }
                        }
                    }
                    1 => {
                        let selected = match &app.leap31 {
                            Some(Leap31Dialog::Reminders(state)) => state.selected,
                            _ => 0,
                        };
                        let row = app.reminder_assessment().rows.get(selected).cloned();
                        let notice = match row {
                            Some(row) if row.kind == ReminderKind::Snoozed => {
                                if app.store.snoozed.unsnooze(&row.message_id) {
                                    app.save();
                                    format!("Unsnoozed {} - back in the inbox.", row.subject)
                                } else {
                                    "That snooze already resurfaced.".into()
                                }
                            }
                            Some(row) => {
                                if app.store.follow_ups.cancel(&row.message_id) {
                                    app.save();
                                    format!("Follow-up watch cancelled for {}.", row.subject)
                                } else {
                                    "No follow-up watch to cancel.".into()
                                }
                            }
                            None => "No reminder selected.".into(),
                        };
                        if let Some(Leap31Dialog::Reminders(state)) = &mut app.leap31 {
                            state.notice = notice;
                        }
                    }
                    2 => app.open_certs(),
                    _ => app.leap31 = None,
                }
                return true;
            }
            true
        }
        None => false,
    }
}
