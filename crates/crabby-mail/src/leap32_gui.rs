//! Mail Leap-32 GUI: contacts/groups/birthdays completion,
//! mailbox import/export, smart-folder manager, and
//! account diagnostics.
//!
//! Honesty rules: merge/import/delete need a confirming
//! second click, import is dry-run first with quarantine,
//! export shows its manifest before any write, diagnostics
//! are redacted and the connection test is a plan (no
//! server contacted, credentials never shown). Dialogs are
//! opaque in every theme.

use super::*;

pub(crate) struct Leap32State {
    pub(crate) selected: usize,
    pub(crate) notice: String,
    pub(crate) confirm: bool,
}

pub(crate) enum Leap32Dialog {
    Contacts(Box<Leap32State>),
    ImportExport(Box<Leap32State>),
    Smart(Box<Leap32State>),
    Diagnostics(Box<Leap32State>),
}

// ---------- sidebar doors (compact row under Leap-31) ----------

pub(crate) fn leap32_door_rects(app: &App, l: &Layout) -> [Rect; 4] {
    let m = sidebar_metrics(app, l);
    let certs = certs_btn_rect(app, l);
    let y = certs.bottom() + m.mini_gap;
    let total_w = certs.width() * 3.0 + 16.0;
    let bw = (total_w - 18.0) / 4.0;
    [
        Rect::new(certs.x(), y, bw, m.mini_h),
        Rect::new(certs.x() + bw + 6.0, y, bw, m.mini_h),
        Rect::new(certs.x() + 2.0 * (bw + 6.0), y, bw, m.mini_h),
        Rect::new(certs.x() + 3.0 * (bw + 6.0), y, bw, m.mini_h),
    ]
}

pub(crate) fn draw_leap32_doors(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pinned = app.store.smart_folders.pinned().len();
    for (btn, key, note) in [
        (
            leap32_door_rects(app, l)[0],
            "contacts32_door",
            String::new(),
        ),
        (
            leap32_door_rects(app, l)[1],
            "importexport_door",
            String::new(),
        ),
        (
            leap32_door_rects(app, l)[2],
            "smart32_door",
            format!("{pinned}"),
        ),
        (
            leap32_door_rects(app, l)[3],
            "diagnostics_door",
            String::new(),
        ),
    ] {
        p.rounded_rect(
            btn,
            10.0,
            if btn.contains(app.hover) {
                Color::WHITE.with_alpha(30)
            } else {
                Color::WHITE.with_alpha(16)
            },
        );
        p.border(btn, 10.0, 1.0, Color::WHITE.with_alpha(36));
        let label = if note.is_empty() {
            app.t(key).to_string()
        } else {
            format!("{} {note}", app.t(key))
        };
        text.draw_center(
            p,
            &text.fit(&label, 9.5, btn.width() - 4.0),
            btn.center().x,
            btn.y() + btn.height() - 5.0,
            9.5,
            NAVY_TEXT,
        );
    }
}

// ---------- App actions ----------

impl App {
    fn leap32_open(&mut self, dialog: Leap32Dialog) {
        self.leap32 = Some(dialog);
        self.leap31 = None;
        self.leap30 = None;
    }

    pub(crate) fn open_contacts32(&mut self) {
        let notice = format!(
            "{} contact(s), {} group(s), {} birthday/anniversary record(s) from real contacts; {} duplicate candidate(s).",
            self.store.address_book.contacts.len(),
            self.store.address_book.groups.len(),
            contact_date_records(&self.store.address_book).len(),
            self.store.address_book.duplicate_candidates().len()
        );
        self.leap32_open(Leap32Dialog::Contacts(Box::new(Leap32State {
            selected: 0,
            notice,
            confirm: false,
        })));
    }

    pub(crate) fn seed_demo_contacts32(&mut self) {
        // Screenshot demo contacts with BDAY/ANNIVERSARY,
        // categories, a group, and a duplicate pair.
        let now = now_unix();
        let mut maya = Contact::new("demo-maya", "Maya Chen");
        maya.emails.push(ContactEmail {
            address: "maya@example.com".into(),
            kind: EmailKind::Work,
            preferred: true,
        });
        maya.groups = vec!["Team".into()];
        maya.categories = vec!["Friends".into()];
        maya.birthday = ContactDate::parse_vcard("1990-12-20");
        maya.photo_ref = Some("https://example.com/maya.png".into());
        let mut maya2 = Contact::new("demo-maya2", "Maya Chen");
        maya2.emails.push(ContactEmail {
            address: "maya.work@example.com".into(),
            kind: EmailKind::Work,
            preferred: false,
        });
        maya2.organization = "Example Corp".into();
        maya2.groups = vec!["Team".into()];
        let mut sam = Contact::new("demo-sam", "Sam Ortiz");
        sam.emails.push(ContactEmail {
            address: "sam@example.com".into(),
            kind: EmailKind::Home,
            preferred: true,
        });
        sam.groups = vec!["Team".into()];
        sam.anniversary = ContactDate::parse_vcard("--06-15");
        let mut nomail = Contact::new("demo-nomail", "No Mail Nora");
        nomail.groups = vec!["Team".into()];
        for c in [maya, maya2, sam, nomail] {
            let _ = self.store.address_book.add(c, now);
        }
        self.open_contacts32();
        if let Some(Leap32Dialog::Contacts(state)) = &mut self.leap32 {
            state.notice =
                "Screenshot demo: Team group (one member has no e-mail), Maya duplicate pair, birthday Dec 20 and anniversary Jun 15 from real contact fields."
                    .into();
        }
        self.status = "Contacts, groups and birthdays (screenshot demo)".into();
    }

    pub(crate) fn open_importexport(&mut self) {
        let messages = self.store.folder_messages(&self.folder_id);
        let (manifest, _) = plan_mailbox_export("current folder", &messages, "mbox");
        self.leap32_open(Leap32Dialog::ImportExport(Box::new(Leap32State {
            selected: 0,
            notice: manifest.summary(),
            confirm: false,
        })));
    }

    pub(crate) fn seed_demo_importexport(&mut self) {
        self.open_importexport();
        if let Some(Leap32Dialog::ImportExport(state)) = &mut self.leap32 {
            state.notice =
                "Screenshot demo: export manifest for the demo folder; dry-run re-imports it in memory and reports duplicates/quarantine. Nothing is written."
                    .into();
        }
        self.status = "Import and export mailbox (screenshot demo)".into();
    }

    pub(crate) fn open_smart32(&mut self) {
        if self.store.smart_folders.folders.iter().all(|f| f.builtin) {
            let _ = self.store.smart_folders.add(SmartFolder {
                name: "Recent plans".into(),
                query_text: "subject:plan after:2026-01-01".into(),
                pinned: true,
                builtin: false,
            });
        }
        let notice = self.store.smart_folders.summary(&self.store);
        self.leap32_open(Leap32Dialog::Smart(Box::new(Leap32State {
            selected: 0,
            notice,
            confirm: false,
        })));
    }

    pub(crate) fn seed_demo_smart32(&mut self) {
        self.open_smart32();
        if let Some(Leap32Dialog::Smart(state)) = &mut self.leap32 {
            state.notice =
                "Screenshot demo: built-in and saved smart folders with live counts over the demo mailbox; pinned folders show in the sidebar section."
                    .into();
        }
        self.status = "Smart folders (screenshot demo)".into();
    }

    pub(crate) fn open_diagnostics(&mut self) {
        let notice = match account_diagnostics(&self.store, &self.account_id, None, None, &[]) {
            Ok(diag) => diag.summary(),
            Err(e) => e,
        };
        self.leap32_open(Leap32Dialog::Diagnostics(Box::new(Leap32State {
            selected: 0,
            notice,
            confirm: false,
        })));
    }

    pub(crate) fn seed_demo_diagnostics(&mut self) {
        self.open_diagnostics();
        if let Some(Leap32Dialog::Diagnostics(state)) = &mut self.leap32 {
            state.notice =
                "Screenshot demo: redacted diagnostics for the demo account; connection test below is a plan, no server is contacted and no credential is shown."
                    .into();
        }
        self.status = "Account diagnostics (screenshot demo)".into();
    }
}

// ---------- dialog shell (opaque in every theme) ----------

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
    let t = &app.theme;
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

fn footer32_rects(card: Rect, count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
    (0..count)
        .map(|i| Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0))
        .collect()
}

fn draw_footer32(app: &App, text: &Text, p: &mut Painter, card: Rect, labels: &[String]) {
    for (i, r) in footer32_rects(card, labels.len()).iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&labels[i], 13.0, r.width() - 16.0),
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

fn row32_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 54.0,
        card.width() - 56.0,
        48.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row32(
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

fn draw_notice32(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = &app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

pub(crate) fn draw_leap32_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    match &app.leap32 {
        None => {}
        Some(Leap32Dialog::Contacts(state)) => {
            let badge = format!(
                "{} contact(s), {} group(s)",
                app.store.address_book.contacts.len(),
                app.store.address_book.groups.len()
            );
            let card = shell32(
                app,
                text,
                p,
                w,
                h,
                "contacts32_title",
                "contacts32_hint",
                &badge,
            );
            let mut rows: Vec<(String, String, String, bool)> = Vec::new();
            for group in group_summaries(&app.store.address_book) {
                rows.push((
                    format!("Group {}", group.name),
                    format!(
                        "{} member(s), {} reachable{}",
                        group.members,
                        group.with_email,
                        if group.without_email.is_empty() {
                            String::new()
                        } else {
                            format!("; no e-mail: {}", group.without_email.join(", "))
                        }
                    ),
                    "group".into(),
                    !group.without_email.is_empty(),
                ));
            }
            for (a, b, reason) in app.store.address_book.duplicate_candidates() {
                let label = |id: &str| {
                    app.store
                        .address_book
                        .contact(id)
                        .map(|c| c.label())
                        .unwrap_or_else(|| id.to_string())
                };
                rows.push((
                    format!("Duplicate? {} / {}", label(&a), label(&b)),
                    format!("{reason}; merge needs a field-level plan and confirmation"),
                    "duplicate".into(),
                    true,
                ));
            }
            for record in contact_date_records(&app.store.address_book) {
                rows.push((
                    format!("{}: {}", record.name, record.kind),
                    format!(
                        "{:02}-{:02}{} from the contact record",
                        record.month,
                        record.day,
                        record.year.map(|y| format!(" ({y})")).unwrap_or_default()
                    ),
                    record.kind.into(),
                    false,
                ));
            }
            if rows.is_empty() {
                rows.push((
                    "No groups or contact dates yet".into(),
                    "Add contacts with groups, BDAY or ANNIVERSARY (vCard import keeps them)."
                        .into(),
                    "".into(),
                    false,
                ));
            }
            for (i, (title, detail, badge, warn)) in rows.iter().take(6).enumerate() {
                draw_row32(
                    app,
                    text,
                    p,
                    row32_rect(card, i),
                    title,
                    detail,
                    badge,
                    i == state.selected,
                    *warn,
                );
            }
            draw_notice32(app, text, p, card, &state.notice);
            draw_footer32(
                app,
                text,
                p,
                card,
                &[
                    app.t("group_expand").into(),
                    if state.confirm {
                        "Confirm merge".into()
                    } else {
                        app.t("merge_plan").into()
                    },
                    app.t("importexport_title").into(),
                    app.t("close").into(),
                ],
            );
        }
        Some(Leap32Dialog::ImportExport(state)) => {
            let messages = app.store.folder_messages(&app.folder_id);
            let (manifest, payload) = plan_mailbox_export("current folder", &messages, "mbox");
            let badge = manifest.summary();
            let card = shell32(
                app,
                text,
                p,
                w,
                h,
                "importexport_title",
                "importexport_hint",
                &badge,
            );
            let plan = plan_mailbox_import(&app.store, &app.account_id, &payload).ok();
            let mut rows: Vec<(String, String, String, bool)> = manifest
                .entries
                .iter()
                .take(4)
                .map(|e| {
                    (
                        e.subject.clone(),
                        format!(
                            "{} | {} bytes | fnv1a {}",
                            e.name, e.bytes, e.checksum_fnv1a
                        ),
                        "export".into(),
                        false,
                    )
                })
                .collect();
            if let Some(plan) = &plan {
                rows.push((
                    "Dry-run re-import of this export".into(),
                    plan.summary(),
                    "dry-run".into(),
                    plan.quarantine.len() > 0,
                ));
                for row in plan.quarantine.iter().take(1) {
                    rows.push((
                        format!("Quarantine #{}: {}", row.index + 1, row.subject),
                        row.detail.clone(),
                        "quarantine".into(),
                        true,
                    ));
                }
            }
            if rows.is_empty() {
                rows.push((
                    "Folder is empty".into(),
                    "Import an mbox/.eml file after a dry-run preview.".into(),
                    "".into(),
                    false,
                ));
            }
            for (i, (title, detail, badge, warn)) in rows.iter().take(6).enumerate() {
                draw_row32(
                    app,
                    text,
                    p,
                    row32_rect(card, i),
                    title,
                    detail,
                    badge,
                    i == state.selected,
                    *warn,
                );
            }
            draw_notice32(app, text, p, card, &state.notice);
            draw_footer32(
                app,
                text,
                p,
                card,
                &[
                    app.t("import_dry_run").into(),
                    app.t("export_manifest").into(),
                    app.t("smart32_title").into(),
                    app.t("close").into(),
                ],
            );
        }
        Some(Leap32Dialog::Smart(state)) => {
            let badge = format!(
                "{} folder(s), {} pinned",
                app.store.smart_folders.folders.len(),
                app.store.smart_folders.pinned().len()
            );
            let card = shell32(app, text, p, w, h, "smart32_title", "smart32_hint", &badge);
            for (i, folder) in app.store.smart_folders.folders.iter().take(6).enumerate() {
                draw_row32(
                    app,
                    text,
                    p,
                    row32_rect(card, i),
                    &folder.name,
                    &format!(
                        "{} | {} live match(es)",
                        folder.query_text,
                        folder.live_count(&app.store)
                    ),
                    if folder.pinned {
                        "pinned"
                    } else if folder.builtin {
                        "built-in"
                    } else {
                        "saved"
                    },
                    i == state.selected,
                    !folder.validate().is_empty(),
                );
            }
            draw_notice32(app, text, p, card, &state.notice);
            draw_footer32(
                app,
                text,
                p,
                card,
                &[
                    app.t("smart_pin").into(),
                    app.t("smart_duplicate").into(),
                    if state.confirm {
                        "Confirm delete".into()
                    } else {
                        "Delete".into()
                    },
                    app.t("diagnostics_title").into(),
                    app.t("close").into(),
                ],
            );
        }
        Some(Leap32Dialog::Diagnostics(state)) => {
            let diag = account_diagnostics(&app.store, &app.account_id, None, None, &[]).ok();
            let badge = diag
                .as_ref()
                .map(|d| d.reachability.to_string())
                .unwrap_or_default();
            let card = shell32(
                app,
                text,
                p,
                w,
                h,
                "diagnostics_title",
                "diagnostics_hint",
                &badge,
            );
            let mut rows: Vec<(String, String, String, bool)> = Vec::new();
            if let Some(diag) = &diag {
                rows.push((
                    format!("{} <{}>", diag.display_name, diag.email_redacted),
                    format!(
                        "{} | auth {} | {}",
                        diag.reachability, diag.auth_method, diag.tls_summary
                    ),
                    "account".into(),
                    diag.reachability.contains("failed"),
                ));
                // IMAP session profile (RFC 9051/8508/9738):
                // seeded profile for the demo mailbox, honest
                // "after next sync" for a real account (the
                // live profile rides the cycle summary).
                let session_detail = if diag.reachability.contains("demo") {
                    let caps: Vec<String> =
                        ["IMAP4REV1", "IMAP4REV2", "REPLACE", "MESSAGELIMIT=1000"]
                            .iter()
                            .map(|c| c.to_string())
                            .collect();
                    format!(
                        "{} (demo seed)",
                        crate::imap_rev2::session_profile(&caps, &["IMAP4REV2".to_string()])
                            .summary()
                    )
                } else {
                    "recorded after next sync (rev1/rev2, atomic replace, message limits)".into()
                };
                rows.push((
                    "IMAP session".into(),
                    session_detail,
                    "session".into(),
                    false,
                ));
                rows.push((
                    "Quota".into(),
                    diag.quota_summary.clone(),
                    "quota".into(),
                    diag.quota_summary.contains("unknown"),
                ));
                for (name, total, unread) in diag.folder_counts.iter().take(2) {
                    rows.push((
                        format!("Folder {name}"),
                        format!("{total} message(s), {unread} unread (local counts)"),
                        "folder".into(),
                        false,
                    ));
                }
            }
            if let Ok(steps) = connection_test_plan(&app.store, &app.account_id) {
                for step in steps.iter().take(2) {
                    rows.push((
                        format!("Test {}: {}", step.target, step.step),
                        format!("{} ({})", step.detail, step.state),
                        "plan".into(),
                        false,
                    ));
                }
            }
            for (i, (title, detail, badge, warn)) in rows.iter().take(6).enumerate() {
                draw_row32(
                    app,
                    text,
                    p,
                    row32_rect(card, i),
                    title,
                    detail,
                    badge,
                    i == state.selected,
                    *warn,
                );
            }
            draw_notice32(app, text, p, card, &state.notice);
            draw_footer32(
                app,
                text,
                p,
                card,
                &[
                    app.t("diag_report").into(),
                    app.t("diag_test_plan").into(),
                    app.t("contacts32_title").into(),
                    app.t("close").into(),
                ],
            );
        }
    }
}

pub(crate) fn click_leap32(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.leap32.is_none() {
        return false;
    }
    let card = card32(w, h);
    // Row selection (all surfaces, up to 6 rows).
    for i in 0..6 {
        if row32_rect(card, i).contains(pt) {
            match &mut app.leap32 {
                Some(Leap32Dialog::Contacts(s))
                | Some(Leap32Dialog::ImportExport(s))
                | Some(Leap32Dialog::Smart(s))
                | Some(Leap32Dialog::Diagnostics(s)) => {
                    s.selected = i;
                    s.confirm = false;
                }
                None => {}
            }
            return true;
        }
    }
    let footer_count = match &app.leap32 {
        Some(Leap32Dialog::Smart(_)) => 5,
        _ => 4,
    };
    for (i, r) in footer32_rects(card, footer_count).iter().enumerate() {
        if !r.contains(pt) {
            continue;
        }
        match &app.leap32 {
            Some(Leap32Dialog::Contacts(_)) => match i {
                0 => {
                    let name = app
                        .store
                        .address_book
                        .groups
                        .first()
                        .map(|g| g.name.clone())
                        .unwrap_or_default();
                    let expansion =
                        expand_compose_recipients(&app.store.address_book, &[name.clone()]);
                    if let Some(Leap32Dialog::Contacts(state)) = &mut app.leap32 {
                        state.notice = format!(
                            "Group {name:?} expands to {} recipient(s), {} duplicate(s) removed, skipped without e-mail: {}.",
                            expansion.addresses.len(),
                            expansion.duplicates_removed,
                            if expansion.skipped_no_email.is_empty() {
                                "none".into()
                            } else {
                                expansion.skipped_no_email.join(", ")
                            }
                        );
                    }
                }
                1 => {
                    let armed = matches!(&app.leap32, Some(Leap32Dialog::Contacts(s)) if s.confirm);
                    let pair = app
                        .store
                        .address_book
                        .duplicate_candidates()
                        .first()
                        .cloned();
                    match pair {
                        None => {
                            if let Some(Leap32Dialog::Contacts(state)) = &mut app.leap32 {
                                state.notice = "No duplicate candidates to merge.".into();
                            }
                        }
                        Some((a, b, _)) if !armed => {
                            let plan = plan_contact_merge(&app.store.address_book, &a, &b);
                            if let Some(Leap32Dialog::Contacts(state)) = &mut app.leap32 {
                                state.confirm = true;
                                state.notice = match plan {
                                    Ok(plan) => format!(
                                        "{} Click Confirm merge to apply with keep-side choices.",
                                        plan.summary()
                                    ),
                                    Err(e) => e,
                                };
                            }
                        }
                        Some((a, b, _)) => {
                            let result = plan_contact_merge(&app.store.address_book, &a, &b)
                                .and_then(|plan| {
                                    apply_contact_merge(
                                        &mut app.store.address_book,
                                        &plan,
                                        &[],
                                        now_unix(),
                                    )
                                });
                            if result.is_ok() {
                                app.save();
                            }
                            if let Some(Leap32Dialog::Contacts(state)) = &mut app.leap32 {
                                state.confirm = false;
                                state.notice = match result {
                                    Ok(id) => format!(
                                        "Merged into {id}; the duplicate contact was removed."
                                    ),
                                    Err(e) => e,
                                };
                            }
                        }
                    }
                }
                2 => app.open_importexport(),
                _ => app.leap32 = None,
            },
            Some(Leap32Dialog::ImportExport(_)) => match i {
                0 => {
                    let messages = app.store.folder_messages(&app.folder_id);
                    let (_, payload) = plan_mailbox_export("current folder", &messages, "mbox");
                    let notice = match plan_mailbox_import(&app.store, &app.account_id, &payload) {
                        Ok(plan) => format!(
                            "{} (dry-run over this folder's export; duplicates are expected). Import apply needs confirmation and writes only to the local store.",
                            plan.summary()
                        ),
                        Err(e) => e,
                    };
                    if let Some(Leap32Dialog::ImportExport(state)) = &mut app.leap32 {
                        state.notice = notice;
                    }
                }
                1 => {
                    let messages = app.store.folder_messages(&app.folder_id);
                    let (manifest, _) = plan_mailbox_export("current folder", &messages, "eml");
                    if let Some(Leap32Dialog::ImportExport(state)) = &mut app.leap32 {
                        state.notice = format!(
                            "{} Manifest JSON is {} bytes; writing files happens only after you choose a destination.",
                            manifest.summary(),
                            manifest.to_json().len()
                        );
                    }
                }
                2 => app.open_smart32(),
                _ => app.leap32 = None,
            },
            Some(Leap32Dialog::Smart(_)) => match i {
                0 | 1 | 2 => {
                    let selected = match &app.leap32 {
                        Some(Leap32Dialog::Smart(s)) => s.selected,
                        _ => 0,
                    };
                    let armed = matches!(&app.leap32, Some(Leap32Dialog::Smart(s)) if s.confirm);
                    let name = app
                        .store
                        .smart_folders
                        .folders
                        .get(selected)
                        .map(|f| f.name.clone());
                    let notice = match (i, name) {
                        (0, Some(name)) => {
                            let pinned = app
                                .store
                                .smart_folders
                                .folders
                                .iter()
                                .find(|f| f.name == name)
                                .map(|f| f.pinned)
                                .unwrap_or(false);
                            match app.store.smart_folders.set_pinned(&name, !pinned) {
                                Ok(()) => {
                                    app.save();
                                    format!(
                                        "{name:?} {}.",
                                        if pinned {
                                            "unpinned"
                                        } else {
                                            "pinned to the sidebar"
                                        }
                                    )
                                }
                                Err(e) => e,
                            }
                        }
                        (1, Some(name)) => match app.store.smart_folders.duplicate(&name) {
                            Ok(copy) => {
                                app.save();
                                format!("Duplicated as {copy:?}; edit its query in the manager.")
                            }
                            Err(e) => e,
                        },
                        (2, Some(name)) if !armed => {
                            if let Some(Leap32Dialog::Smart(state)) = &mut app.leap32 {
                                state.confirm = true;
                            }
                            format!("Confirm delete {name:?}: click Delete again. Built-ins cannot be deleted.")
                        }
                        (2, Some(name)) => match app.store.smart_folders.delete(&name, true) {
                            Ok(true) => {
                                app.save();
                                format!("Deleted smart folder {name:?}.")
                            }
                            Ok(false) => "Built-in smart folders cannot be deleted.".into(),
                            Err(e) => e,
                        },
                        _ => "No smart folder selected.".into(),
                    };
                    if let Some(Leap32Dialog::Smart(state)) = &mut app.leap32 {
                        if i != 2 || armed {
                            state.confirm = false;
                        }
                        state.notice = notice;
                    }
                }
                3 => app.open_diagnostics(),
                _ => app.leap32 = None,
            },
            Some(Leap32Dialog::Diagnostics(_)) => match i {
                0 => {
                    let notice = match account_diagnostics(
                        &app.store,
                        &app.account_id,
                        None,
                        None,
                        &[],
                    ) {
                        Ok(diag) => {
                            let report = diag.redacted_report();
                            format!(
                                "Redacted report ready ({} bytes, {} lines). It contains no credentials, full address, or message content.",
                                report.len(),
                                report.lines().count()
                            )
                        }
                        Err(e) => e,
                    };
                    if let Some(Leap32Dialog::Diagnostics(state)) = &mut app.leap32 {
                        state.notice = notice;
                    }
                }
                1 => {
                    let notice = match connection_test_plan(&app.store, &app.account_id) {
                        Ok(steps) => format!(
                            "Connection test plan: {} step(s) ({}). Running it needs a live session; credentials come from the vault and are never shown.",
                            steps.len(),
                            steps
                                .iter()
                                .map(|s| format!("{}:{}", s.target, s.step))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        Err(e) => e,
                    };
                    if let Some(Leap32Dialog::Diagnostics(state)) = &mut app.leap32 {
                        state.notice = notice;
                    }
                }
                2 => app.open_contacts32(),
                _ => app.leap32 = None,
            },
            None => {}
        }
        return true;
    }
    true
}
