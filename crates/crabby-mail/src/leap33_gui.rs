//! Mail Leap-33 GUI: smart-query editor + mailbox file
//! apply/export/diagnostics, retention policies, source
//! inspector + print preview, identities/signatures.
//!
//! Honesty rules: query save only when valid (inline error
//! names the bad operator), import apply is bound to the
//! dry-run file hash, file writes need a chosen path and
//! overwrite confirmation, retention apply needs a dry-run
//! plus confirmation and never permanently deletes, copy
//! actions use the real clipboard, dialogs are opaque.

use super::*;

pub(crate) struct Leap33State {
    pub(crate) selected: usize,
    pub(crate) notice: String,
    pub(crate) confirm: bool,
    pub(crate) confirm_action: &'static str,
    pub(crate) field: usize,
    pub(crate) query: String,
    pub(crate) import_path: String,
    pub(crate) export_path: String,
    pub(crate) binding: Option<ImportBinding>,
    pub(crate) quarantine_rows: Vec<String>,
}

impl Leap33State {
    fn new(notice: String) -> Leap33State {
        Leap33State {
            selected: 0,
            notice,
            confirm: false,
            confirm_action: "",
            field: 0,
            query: String::new(),
            import_path: String::new(),
            export_path: String::new(),
            binding: None,
            quarantine_rows: Vec::new(),
        }
    }
    pub(crate) fn field_mut(&mut self) -> &mut String {
        match self.field {
            1 => &mut self.import_path,
            2 => &mut self.export_path,
            _ => &mut self.query,
        }
    }
}

pub(crate) enum Leap33Dialog {
    SmartEdit(Box<Leap33State>),
    Retention(Box<Leap33State>),
    SourcePrint(Box<Leap33State>),
    Identities(Box<Leap33State>),
}

impl Leap33Dialog {
    pub(crate) fn state_mut(&mut self) -> &mut Leap33State {
        match self {
            Leap33Dialog::SmartEdit(s)
            | Leap33Dialog::Retention(s)
            | Leap33Dialog::SourcePrint(s)
            | Leap33Dialog::Identities(s) => s,
        }
    }
}

// ---------- sidebar doors (row under Leap-32) ----------

pub(crate) fn leap33_door_rects(app: &App, l: &Layout) -> [Rect; 4] {
    let above = leap32_door_rects(app, l);
    let m = sidebar_metrics(app, l);
    let y = above[0].bottom() + m.mini_gap;
    [
        Rect::new(above[0].x(), y, above[0].width(), m.mini_h),
        Rect::new(above[1].x(), y, above[1].width(), m.mini_h),
        Rect::new(above[2].x(), y, above[2].width(), m.mini_h),
        Rect::new(above[3].x(), y, above[3].width(), m.mini_h),
    ]
}

pub(crate) fn draw_leap33_doors(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    for (btn, key) in leap33_door_rects(app, l).iter().zip([
        "smartedit_door",
        "retention_door",
        "sourceprint_door",
        "identities_door",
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
    fn leap33_open(&mut self, dialog: Leap33Dialog) {
        self.leap33 = Some(dialog);
        self.leap32 = None;
        self.leap31 = None;
        self.leap30 = None;
    }

    pub(crate) fn open_smartedit(&mut self) {
        // Ensure one editable folder exists to edit.
        if self.store.smart_folders.folders.iter().all(|f| f.builtin) {
            let _ = self.store.smart_folders.add(SmartFolder {
                name: "Recent plans".into(),
                query_text: "subject:plan after:2026-01-01".into(),
                pinned: true,
                builtin: false,
            });
        }
        let selected = self
            .store
            .smart_folders
            .folders
            .iter()
            .position(|f| !f.builtin)
            .unwrap_or(0);
        let query = self
            .store
            .smart_folders
            .folders
            .get(selected)
            .map(|f| f.query_text.clone())
            .unwrap_or_default();
        let mut state = Leap33State::new(
            "Edit the query (Tab moves between fields); validation is live and Save only works when valid. Import needs a dry-run first."
                .into(),
        );
        state.selected = selected;
        state.query = query;
        state.import_path = "~/Downloads/mailbox.mbox".into();
        state.export_path = "~/Downloads/crabby-export.mbox".into();
        self.leap33_open(Leap33Dialog::SmartEdit(Box::new(state)));
    }

    pub(crate) fn seed_demo_smartedit(&mut self) {
        self.open_smartedit();
        if let Some(Leap33Dialog::SmartEdit(state)) = &mut self.leap33 {
            state.query = "from:maya@example.com is:unread".into();
            state.notice =
                "Screenshot demo: query editor with live validation; import apply binds to the dry-run hash, export/diagnostics never overwrite silently."
                    .into();
        }
        self.status = "Smart query and mailbox files (screenshot demo)".into();
    }

    pub(crate) fn open_retention(&mut self) {
        if self.store.folder_policies.policies.is_empty() {
            let _ = self.store.folder_policies.upsert(FolderPolicy {
                folder_id: self.folder_id.clone(),
                enabled: true,
                older_than_days: Some(365),
                min_size_bytes: None,
                outcome: RetentionOutcome::Archive,
                exempt_flagged: true,
                exempt_unread: true,
            });
        }
        let notice = format!(
            "{} Dry-run before any apply.",
            self.store.folder_policies.summary()
        );
        self.leap33_open(Leap33Dialog::Retention(Box::new(Leap33State::new(notice))));
    }

    pub(crate) fn seed_demo_retention(&mut self) {
        // Demo: an old message + a legal hold so the dry-run
        // rows show affected and exempt side by side.
        let now = now_unix();
        if let Some(msg) = self
            .store
            .messages
            .iter_mut()
            .find(|m| m.folder_id == self.folder_id)
        {
            msg.date_unix = now - 400 * 86_400;
            let id = msg.id.clone();
            let _ = self.store.folder_policies.set_legal_hold(&id, true);
        }
        self.open_retention();
        if let Some(Leap33Dialog::Retention(state)) = &mut self.leap33 {
            state.notice =
                "Screenshot demo: archive policy for this folder with one legal-hold message exempt. Dry-run lists affected mail; nothing moves without confirmation."
                    .into();
        }
        self.status = "Retention and archive policies (screenshot demo)".into();
    }

    pub(crate) fn open_sourceprint(&mut self) {
        let notice = match self.selected_message() {
            Some(msg) => {
                let inspection = inspect_message_source(msg);
                format!("{} {}", inspection.summary(), print_preview(msg).summary())
            }
            None => "Select a message first.".into(),
        };
        self.leap33_open(Leap33Dialog::SourcePrint(Box::new(Leap33State::new(
            notice,
        ))));
    }

    pub(crate) fn seed_demo_sourceprint(&mut self) {
        self.open_sourceprint();
        if let Some(Leap33Dialog::SourcePrint(state)) = &mut self.leap33 {
            state.notice =
                "Screenshot demo: reconstructed headers with authentication summary; copy is redacted and print HTML escapes all message text."
                    .into();
        }
        self.status = "Message source and print (screenshot demo)".into();
    }

    pub(crate) fn open_identities(&mut self) {
        if self.store.identities.identities.is_empty() {
            let (name, email) = self
                .account()
                .map(|a| (a.display_name.clone(), a.email.clone()))
                .unwrap_or_else(|| ("Demo User".into(), "demo@crabby.local".into()));
            let _ = self.store.identities.upsert(MailIdentity {
                id: String::new(),
                display_name: name.clone(),
                email,
                reply_to: None,
                signature_name: "Default".into(),
                signature_text: format!("{name}\nSent with Crabby Mail"),
                crypto_default: CryptoDefault::None,
                is_default: true,
            });
        }
        let notice = self.store.identities.summary();
        self.leap33_open(Leap33Dialog::Identities(Box::new(Leap33State::new(notice))));
    }

    pub(crate) fn seed_demo_identities(&mut self) {
        self.open_identities();
        let _ = self.store.identities.upsert(MailIdentity {
            id: String::new(),
            display_name: "Demo User (work)".into(),
            email: "work@example.com".into(),
            reply_to: Some("replies@example.com".into()),
            signature_name: "Work".into(),
            signature_text: "Demo User\nExample Corp".into(),
            crypto_default: CryptoDefault::SmimeSign,
            is_default: false,
        });
        if let Some(Leap33Dialog::Identities(state)) = &mut self.leap33 {
            state.notice =
                "Screenshot demo: two identities with signatures, reply-to and crypto defaults. Public certs only; no private keys."
                    .into();
        }
        self.status = "Identities and signatures (screenshot demo)".into();
    }

    fn expand_home(path: &str) -> String {
        if let Some(rest) = path.strip_prefix("~/") {
            if let Ok(home) = std::env::var("HOME") {
                return format!("{home}/{rest}");
            }
        }
        path.to_string()
    }

    fn leap33_notice(&mut self, notice: String) {
        if let Some(dialog) = &mut self.leap33 {
            dialog.state_mut().notice = notice;
        }
    }
}

// ---------- dialog shell ----------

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
    let t = &app.theme;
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

fn footer33_rects(card: Rect, count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
    (0..count)
        .map(|i| Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0))
        .collect()
}

fn draw_footer33(app: &App, text: &Text, p: &mut Painter, card: Rect, labels: &[String]) {
    for (i, r) in footer33_rects(card, labels.len()).iter().enumerate() {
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

fn row33_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 54.0,
        card.width() - 56.0,
        48.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row33(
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

fn draw_notice33(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = &app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

fn field33_rect(card: Rect, i: usize) -> Rect {
    // Query full width, then import/export paths side by side.
    match i {
        0 => Rect::new(card.x() + 28.0, card.y() + 118.0, card.width() - 56.0, 36.0),
        1 => Rect::new(
            card.x() + 28.0,
            card.y() + 162.0,
            (card.width() - 66.0) / 2.0,
            36.0,
        ),
        _ => Rect::new(
            card.x() + 38.0 + (card.width() - 66.0) / 2.0,
            card.y() + 162.0,
            (card.width() - 66.0) / 2.0,
            36.0,
        ),
    }
}

fn draw_field33(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    value: &str,
    focused: bool,
    invalid: bool,
) {
    let t = &app.theme;
    p.rounded_rect(r, 9.0, t.dialog_card());
    p.border(
        r,
        9.0,
        if focused { 1.8 } else { 1.0 },
        if invalid {
            t.danger
        } else if focused {
            BRAND
        } else {
            t.border
        },
    );
    text.draw(p, label, r.x() + 12.0, r.y() + 15.0, 10.5, t.text_muted);
    let shown = if value.is_empty() {
        "(type here)"
    } else {
        value
    };
    text.draw(
        p,
        &text.fit(shown, 12.5, r.width() - 24.0),
        r.x() + 12.0,
        r.y() + 30.0,
        12.5,
        if invalid { t.danger } else { t.text },
    );
}

pub(crate) fn draw_leap33_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    match &app.leap33 {
        None => {}
        Some(Leap33Dialog::SmartEdit(state)) => {
            let validation = validate_smart_query(&state.query);
            let badge = match &validation {
                Ok(()) => "query valid".to_string(),
                Err(_) => "query invalid".to_string(),
            };
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "smartedit_title",
                "smartedit_hint",
                &badge,
            );
            draw_field33(
                app,
                text,
                p,
                field33_rect(card, 0),
                "Smart-folder query (operators: from: is:unread has:attachment larger:)",
                &state.query,
                state.field == 0,
                validation.is_err(),
            );
            draw_field33(
                app,
                text,
                p,
                field33_rect(card, 1),
                "Import file path (.mbox/.eml)",
                &state.import_path,
                state.field == 1,
                false,
            );
            draw_field33(
                app,
                text,
                p,
                field33_rect(card, 2),
                "Export / diagnostics path",
                &state.export_path,
                state.field == 2,
                false,
            );
            // Validation line under the fields.
            let t = &app.theme;
            let (line, color) = match &validation {
                Ok(()) => (
                    format!(
                        "Valid query. Operators: {}",
                        SMART_QUERY_OPERATORS.join(" ")
                    ),
                    t.text_muted,
                ),
                Err(e) => (e.clone(), t.danger),
            };
            text.draw(
                p,
                &text.fit(&line, 12.0, card.width() - 56.0),
                card.x() + 28.0,
                card.y() + 220.0,
                12.0,
                color,
            );
            // Rows: binding/quarantine when present, else folders.
            let mut rows: Vec<(String, String, String, bool)> = Vec::new();
            if let Some(binding) = &state.binding {
                rows.push((
                    "Dry-run binding".into(),
                    binding.summary(),
                    "bound".into(),
                    false,
                ));
                for row in state.quarantine_rows.iter().take(3) {
                    rows.push(("Quarantine".into(), row.clone(), "quarantine".into(), true));
                }
            }
            for folder in app.store.smart_folders.folders.iter().take(4) {
                rows.push((
                    folder.name.clone(),
                    format!(
                        "{} | {} live match(es){}",
                        folder.query_text,
                        folder.live_count(&app.store),
                        if folder.builtin {
                            " | built-in (duplicate to edit)"
                        } else {
                            ""
                        }
                    ),
                    if folder.builtin {
                        "built-in"
                    } else {
                        "editable"
                    }
                    .into(),
                    false,
                ));
            }
            for (i, (title, detail, badge, warn)) in rows.iter().take(4).enumerate() {
                let r = Rect::new(
                    card.x() + 28.0,
                    card.y() + 234.0 + i as f32 * 54.0,
                    card.width() - 56.0,
                    48.0,
                );
                draw_row33(app, text, p, r, title, detail, badge, false, *warn);
            }
            draw_notice33(app, text, p, card, &state.notice);
            draw_footer33(
                app,
                text,
                p,
                card,
                &[
                    app.t("query_save").into(),
                    app.t("import_dry_run").into(),
                    if state.confirm && state.confirm_action == "import" {
                        "Confirm import".into()
                    } else {
                        app.t("import_apply").into()
                    },
                    if state.confirm && state.confirm_action == "export" {
                        "Confirm overwrite".into()
                    } else {
                        app.t("export_write").into()
                    },
                    if state.confirm && state.confirm_action == "diag" {
                        "Confirm overwrite".into()
                    } else {
                        app.t("diag_export").into()
                    },
                    app.t("close").into(),
                ],
            );
        }
        Some(Leap33Dialog::Retention(state)) => {
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "retention_title",
                "retention_hint",
                &app.store.folder_policies.summary(),
            );
            let run = app.store.folder_policies.dry_run(&app.store, now_unix());
            let mut rows: Vec<(String, String, String, bool)> = Vec::new();
            for policy in app.store.folder_policies.policies.iter().take(2) {
                let folder_name = app
                    .store
                    .folder(&policy.folder_id)
                    .map(|f| f.name.clone())
                    .unwrap_or_else(|| policy.folder_id.clone());
                rows.push((
                    format!("Policy: {folder_name}"),
                    policy.summary(),
                    policy.outcome.as_str().into(),
                    false,
                ));
            }
            rows.push((
                "Dry-run preview".into(),
                run.summary(),
                "dry-run".into(),
                run.affected > 0,
            ));
            for row in run.rows.iter().take(3) {
                rows.push((
                    row.subject.clone(),
                    format!(
                        "{} day(s) old, {} bytes | {}",
                        row.age_days, row.size_bytes, row.reason
                    ),
                    row.verdict.into(),
                    row.verdict.starts_with("exempt"),
                ));
            }
            if rows.len() < 2 {
                rows.push((
                    "No policies yet".into(),
                    "Add a per-folder age/size policy; dry-run before apply.".into(),
                    "".into(),
                    false,
                ));
            }
            for (i, (title, detail, badge, warn)) in rows.iter().take(6).enumerate() {
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, i),
                    title,
                    detail,
                    badge,
                    i == state.selected,
                    *warn,
                );
            }
            draw_notice33(app, text, p, card, &state.notice);
            draw_footer33(
                app,
                text,
                p,
                card,
                &[
                    app.t("retention_dry").into(),
                    if state.confirm {
                        "Confirm apply".into()
                    } else {
                        app.t("retention_apply").into()
                    },
                    app.t("legal_hold").into(),
                    app.t("sourceprint_title").into(),
                    app.t("close").into(),
                ],
            );
        }
        Some(Leap33Dialog::SourcePrint(state)) => {
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "sourceprint_title",
                "sourceprint_hint",
                "redacted copy",
            );
            let mut rows: Vec<(String, String, String, bool)> = Vec::new();
            if let Some(msg) = app.selected_message() {
                let inspection = inspect_message_source(msg);
                rows.push((
                    "Authentication".into(),
                    inspection.auth_summary.clone(),
                    inspection.auth_verdict.into(),
                    inspection.auth_verdict == "failed",
                ));
                for line in inspection.headers.iter().take(3) {
                    rows.push((
                        line.name.clone(),
                        line.value.clone(),
                        if line.redacted_in_copy {
                            "redacted in copy"
                        } else {
                            "header"
                        }
                        .into(),
                        false,
                    ));
                }
                let preview = print_preview(msg);
                rows.push((
                    "Print preview".into(),
                    preview.summary(),
                    "print".into(),
                    false,
                ));
                for line in preview.attachment_lines.iter().take(1) {
                    rows.push(("Attachment".into(), line.clone(), "file".into(), false));
                }
            } else {
                rows.push((
                    "No message selected".into(),
                    "Select a message to inspect its source.".into(),
                    "".into(),
                    false,
                ));
            }
            for (i, (title, detail, badge, warn)) in rows.iter().take(6).enumerate() {
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, i),
                    title,
                    detail,
                    badge,
                    i == state.selected,
                    *warn,
                );
            }
            draw_notice33(app, text, p, card, &state.notice);
            draw_footer33(
                app,
                text,
                p,
                card,
                &[
                    app.t("copy_redacted").into(),
                    app.t("print_html").into(),
                    app.t("identities_title").into(),
                    app.t("close").into(),
                ],
            );
        }
        Some(Leap33Dialog::Identities(state)) => {
            let card = shell33(
                app,
                text,
                p,
                w,
                h,
                "identities_title",
                "identities_hint",
                &app.store.identities.summary(),
            );
            let mut rows: Vec<(String, String, String, bool)> = Vec::new();
            for identity in app.store.identities.identities.iter().take(4) {
                rows.push((
                    format!("{} <{}>", identity.display_name, identity.email),
                    format!(
                        "{} | {}",
                        identity.summary(),
                        identity.crypto_readiness(&app.store, now_unix())
                    ),
                    if identity.is_default {
                        "default"
                    } else {
                        identity.crypto_default.as_str()
                    }
                    .into(),
                    false,
                ));
            }
            if let Some(identity) = app.store.identities.default_identity() {
                rows.push((
                    "Signature preview".into(),
                    identity
                        .signature_preview("Thanks for the update.")
                        .replace('\n', " | "),
                    "preview".into(),
                    false,
                ));
            }
            if rows.is_empty() {
                rows.push((
                    "No identities yet".into(),
                    "Add an identity with signature and reply-to.".into(),
                    "".into(),
                    false,
                ));
            }
            for (i, (title, detail, badge, warn)) in rows.iter().take(6).enumerate() {
                draw_row33(
                    app,
                    text,
                    p,
                    row33_rect(card, i),
                    title,
                    detail,
                    badge,
                    i == state.selected,
                    *warn,
                );
            }
            draw_notice33(app, text, p, card, &state.notice);
            draw_footer33(
                app,
                text,
                p,
                card,
                &[
                    app.t("identity_add").into(),
                    app.t("crypto_cycle").into(),
                    app.t("smartedit_title").into(),
                    app.t("close").into(),
                ],
            );
        }
    }
}

pub(crate) fn click_leap33(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.leap33.is_none() {
        return false;
    }
    let card = card33(w, h);
    // Field focus (SmartEdit).
    if matches!(app.leap33, Some(Leap33Dialog::SmartEdit(_))) {
        for i in 0..3 {
            if field33_rect(card, i).contains(pt) {
                if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                    state.field = i;
                }
                return true;
            }
        }
    }
    // Row selection.
    for i in 0..6 {
        if row33_rect(card, i).contains(pt) {
            if let Some(dialog) = &mut app.leap33 {
                let state = dialog.state_mut();
                state.selected = i;
                // Selecting a smart folder loads its query.
                if matches!(app.leap33, Some(Leap33Dialog::SmartEdit(_))) {
                    if let Some(folder) = app.store.smart_folders.folders.get(i) {
                        let query = folder.query_text.clone();
                        if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                            state.query = query;
                            state.field = 0;
                        }
                    }
                }
            }
            return true;
        }
    }
    let footer_count = match &app.leap33 {
        Some(Leap33Dialog::SmartEdit(_)) => 6,
        Some(Leap33Dialog::Retention(_)) => 5,
        _ => 4,
    };
    for (i, r) in footer33_rects(card, footer_count).iter().enumerate() {
        if !r.contains(pt) {
            continue;
        }
        match &app.leap33 {
            Some(Leap33Dialog::SmartEdit(_)) => smartedit_action(app, i),
            Some(Leap33Dialog::Retention(_)) => retention_action(app, i),
            Some(Leap33Dialog::SourcePrint(_)) => sourceprint_action(app, i),
            Some(Leap33Dialog::Identities(_)) => identities_action(app, i),
            None => {}
        }
        return true;
    }
    true
}

fn smartedit_action(app: &mut App, i: usize) {
    let (query, import_path, export_path, selected, confirm, confirm_action, binding) =
        match &app.leap33 {
            Some(Leap33Dialog::SmartEdit(s)) => (
                s.query.clone(),
                s.import_path.clone(),
                s.export_path.clone(),
                s.selected,
                s.confirm,
                s.confirm_action,
                s.binding.clone(),
            ),
            _ => return,
        };
    match i {
        0 => {
            // Save query: only when valid.
            if let Err(e) = validate_smart_query(&query) {
                app.leap33_notice(format!("Not saved: {e}"));
                return;
            }
            let name = app
                .store
                .smart_folders
                .folders
                .get(selected)
                .map(|f| f.name.clone());
            let notice = match name {
                Some(name) => match app.store.smart_folders.edit(&name, &query) {
                    Ok(()) => {
                        app.save();
                        format!("Saved query for {name:?}: {query:?} (live count updates in Smart folders).")
                    }
                    Err(e) => e,
                },
                None => "No smart folder selected.".into(),
            };
            app.leap33_notice(notice);
        }
        1 => {
            // Dry-run import from the chosen path.
            let path = App::expand_home(&import_path);
            let notice = match std::fs::read_to_string(&path) {
                Ok(text) => match plan_mailbox_import(&app.store, &app.account_id, &text) {
                    Ok(plan) => {
                        let binding = bind_import_dry_run(&path, &text, &plan);
                        let quarantine: Vec<String> = plan
                            .quarantine
                            .iter()
                            .map(|row| {
                                format!("#{} {:?}: {}", row.index + 1, row.subject, row.detail)
                            })
                            .collect();
                        let summary = format!(
                            "{} Dedupe: {} duplicate(s) skipped, {} quarantined. Apply is bound to this file hash.",
                            binding.summary(),
                            plan.duplicates,
                            plan.quarantine.len()
                        );
                        if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                            state.binding = Some(binding);
                            state.quarantine_rows = quarantine;
                            state.confirm = false;
                        }
                        summary
                    }
                    Err(e) => e,
                },
                Err(e) => format!("Cannot read {path}: {e}. Check the import path."),
            };
            app.leap33_notice(notice);
        }
        2 => {
            // Confirmed apply bound to the dry-run hash.
            let Some(binding) = binding else {
                app.leap33_notice("Run the dry-run first; apply is bound to its file hash.".into());
                return;
            };
            if !(confirm && confirm_action == "import") {
                if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                    state.confirm = true;
                    state.confirm_action = "import";
                }
                app.leap33_notice(format!(
                    "{} Click Confirm import to apply into the current folder.",
                    binding.summary()
                ));
                return;
            }
            let path = App::expand_home(&import_path);
            let notice = match std::fs::read_to_string(&path) {
                Ok(text) => match verify_import_binding(&binding, &text) {
                    Ok(()) => match apply_mailbox_import(
                        &mut app.store,
                        &app.account_id.clone(),
                        &app.folder_id.clone(),
                        &text,
                        now_unix(),
                    ) {
                        Ok((imported, duplicates, unparseable)) => {
                            app.save();
                            format!(
                                "Imported {imported} message(s); {duplicates} duplicate(s) skipped, {unparseable} unparseable quarantined."
                            )
                        }
                        Err(e) => e,
                    },
                    Err(e) => e,
                },
                Err(e) => format!("Cannot re-read {path}: {e}"),
            };
            if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                state.confirm = false;
                state.confirm_action = "";
            }
            app.leap33_notice(notice);
        }
        3 => {
            // Export mbox + manifest to the chosen path.
            let path = App::expand_home(&export_path);
            let messages = app.store.folder_messages(&app.folder_id);
            let (manifest, payload) = plan_mailbox_export("current folder", &messages, "mbox");
            let manifest_path = export_manifest_path(&path);
            let (mbox_plan, manifest_plan) = plan_mailbox_export_write(
                &path,
                &manifest,
                &payload,
                std::path::Path::new(&path).exists(),
                std::path::Path::new(&manifest_path).exists(),
            );
            let armed = confirm && confirm_action == "export";
            if let Err(e) = mbox_plan
                .check_write_allowed(armed)
                .and_then(|()| manifest_plan.check_write_allowed(armed))
            {
                if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                    state.confirm = true;
                    state.confirm_action = "export";
                }
                app.leap33_notice(format!(
                    "{} {} Click Confirm overwrite to replace.",
                    mbox_plan.summary(),
                    e
                ));
                return;
            }
            let notice = match std::fs::write(&path, &payload)
                .and_then(|()| std::fs::write(&manifest_path, manifest.to_json()))
            {
                Ok(()) => format!(
                    "Wrote {} and {} ({}).",
                    path,
                    manifest_path,
                    manifest.summary()
                ),
                Err(e) => format!("Export write failed: {e}"),
            };
            if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                state.confirm = false;
                state.confirm_action = "";
            }
            app.leap33_notice(notice);
        }
        4 => {
            // Diagnostics: copy summary first, then export.
            let diag = account_diagnostics(&app.store, &app.account_id, None, None, &[]);
            let notice = match diag {
                Ok(diag) => {
                    let report = diag.redacted_report();
                    let summary = diagnostics_copy_summary(&report);
                    app.pending_clipboard = Some(summary.clone());
                    let path = format!("{}.diagnostics.txt", App::expand_home(&export_path));
                    let plan = plan_file_write(
                        "diagnostics report",
                        &path,
                        &report,
                        std::path::Path::new(&path).exists(),
                    );
                    let armed = confirm && confirm_action == "diag";
                    if let Err(e) = plan.check_write_allowed(armed) {
                        if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                            state.confirm = true;
                            state.confirm_action = "diag";
                        }
                        format!(
                            "Summary copied to clipboard. {} {} Click Confirm overwrite to export.",
                            plan.summary(),
                            e
                        )
                    } else {
                        match std::fs::write(&path, &report) {
                            Ok(()) => format!(
                                "Summary copied to clipboard. Wrote redacted report to {path} ({} bytes).",
                                report.len()
                            ),
                            Err(e) => format!("Diagnostics write failed: {e}"),
                        }
                    }
                }
                Err(e) => e,
            };
            if notice.contains("Wrote") {
                if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                    state.confirm = false;
                    state.confirm_action = "";
                }
            }
            app.leap33_notice(notice);
        }
        _ => app.leap33 = None,
    }
}

fn retention_action(app: &mut App, i: usize) {
    let confirm = matches!(&app.leap33, Some(Leap33Dialog::Retention(s)) if s.confirm);
    match i {
        0 => {
            let run = app.store.folder_policies.dry_run(&app.store, now_unix());
            app.leap33_notice(format!(
                "{} Affected rows are listed above; legal-hold rows are exempt.",
                run.summary()
            ));
        }
        1 => {
            if !confirm {
                let run = app.store.folder_policies.dry_run(&app.store, now_unix());
                if let Some(Leap33Dialog::Retention(state)) = &mut app.leap33 {
                    state.confirm = true;
                }
                app.leap33_notice(format!(
                    "{} Click Confirm apply to move affected mail (Archive/Trash only, never permanent delete).",
                    run.summary()
                ));
                return;
            }
            let notice = match app.store.folder_policies.clone().apply(
                &mut app.store,
                now_unix(),
                true,
            ) {
                Ok((archived, trashed, skipped)) => {
                    app.save();
                    format!(
                        "Retention applied: {archived} archived, {trashed} moved to Trash, {skipped} exempt/review skipped. Nothing was permanently deleted."
                    )
                }
                Err(e) => e,
            };
            if let Some(Leap33Dialog::Retention(state)) = &mut app.leap33 {
                state.confirm = false;
            }
            app.leap33_notice(notice);
        }
        2 => {
            // Toggle legal hold on the selected message.
            let notice = match app.selected.clone() {
                Some(id) => {
                    let held = app
                        .store
                        .message(&id)
                        .map(|m| app.store.folder_policies.is_legal_hold(m))
                        .unwrap_or(false);
                    match app.store.folder_policies.set_legal_hold(&id, !held) {
                        Ok(()) => {
                            app.save();
                            if held {
                                "Legal hold released for the selected message.".into()
                            } else {
                                "Legal hold placed: the selected message is exempt from every retention policy.".into()
                            }
                        }
                        Err(e) => e,
                    }
                }
                None => "Select a message to toggle legal hold.".into(),
            };
            app.leap33_notice(notice);
        }
        3 => app.open_sourceprint(),
        _ => app.leap33 = None,
    }
}

fn sourceprint_action(app: &mut App, i: usize) {
    match i {
        0 => {
            let notice = match app.selected_message() {
                Some(msg) => {
                    let copy = inspect_message_source(msg).redacted_copy();
                    app.pending_clipboard = Some(copy.clone());
                    format!(
                        "Redacted source copied to clipboard ({} bytes, addresses shortened, key material removed).",
                        copy.len()
                    )
                }
                None => "Select a message first.".into(),
            };
            app.leap33_notice(notice);
        }
        1 => {
            let notice = match app.selected_message().cloned() {
                Some(msg) => {
                    let preview = print_preview(&msg);
                    let html = preview.to_html();
                    let path = App::expand_home("~/Downloads/crabby-print.html");
                    let plan = plan_file_write(
                        "print HTML",
                        &path,
                        &html,
                        std::path::Path::new(&path).exists(),
                    );
                    let armed =
                        matches!(&app.leap33, Some(Leap33Dialog::SourcePrint(s)) if s.confirm);
                    if let Err(e) = plan.check_write_allowed(armed) {
                        if let Some(Leap33Dialog::SourcePrint(state)) = &mut app.leap33 {
                            state.confirm = true;
                        }
                        format!(
                            "{} {} Click Print HTML again to overwrite.",
                            plan.summary(),
                            e
                        )
                    } else {
                        match std::fs::write(&path, &html) {
                            Ok(()) => format!(
                                "Wrote escaped print HTML to {path}. Open it and use the OS print dialog."
                            ),
                            Err(e) => format!("Print HTML write failed: {e}"),
                        }
                    }
                }
                None => "Select a message first.".into(),
            };
            app.leap33_notice(notice);
        }
        2 => app.open_identities(),
        _ => app.leap33 = None,
    }
}

fn identities_action(app: &mut App, i: usize) {
    let selected = match &app.leap33 {
        Some(Leap33Dialog::Identities(s)) => s.selected,
        _ => 0,
    };
    match i {
        0 => {
            let n = app.store.identities.identities.len() + 1;
            let notice = match app.store.identities.upsert(MailIdentity {
                id: String::new(),
                display_name: format!("Identity {n}"),
                email: format!("identity{n}@example.com"),
                reply_to: None,
                signature_name: "Default".into(),
                signature_text: format!("Identity {n}"),
                crypto_default: CryptoDefault::None,
                is_default: false,
            }) {
                Ok(id) => {
                    app.save();
                    format!("Added identity {id}; edit its address/signature in the identity JSON or compose From picker.")
                }
                Err(e) => e,
            };
            app.leap33_notice(notice);
        }
        1 => {
            let notice = match app.store.identities.identities.get(selected).cloned() {
                Some(mut identity) => {
                    identity.crypto_default = identity.crypto_default.next();
                    let label = identity.crypto_default.as_str();
                    match app.store.identities.upsert(identity) {
                        Ok(_) => {
                            app.save();
                            format!("Crypto default is now {label}. Readiness is shown per identity; private keys stay in the keychain/keyring.")
                        }
                        Err(e) => e,
                    }
                }
                None => "No identity selected.".into(),
            };
            app.leap33_notice(notice);
        }
        2 => app.open_smartedit(),
        _ => app.leap33 = None,
    }
}
