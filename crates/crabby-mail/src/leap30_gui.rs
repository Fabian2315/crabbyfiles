//! Mail Leap-30 GUI: mailing-list actions dialog (with the
//! reading-pane list banner), Autocrypt readiness dialog,
//! and the compose crypto readiness matrix.
//!
//! Honesty rules: one-click unsubscribe shows the exact
//! host and needs an explicit confirming click; the live
//! POST is session-gated and this dialog never claims it
//! was sent. Mailto actions open a reviewable draft.
//! Autocrypt keys are unverified. S/MIME compose is
//! plan-only; PGP uses the existing verified compose path.

use super::*;

pub(crate) struct ListState {
    pub(crate) info: MailingListInfo,
    pub(crate) selected: usize,
    pub(crate) confirm_armed: bool,
    pub(crate) notice: String,
}

pub(crate) struct AutocryptState {
    pub(crate) readiness: AutocryptReadiness,
    pub(crate) summaries: Vec<AutocryptSummary>,
    pub(crate) notice: String,
}

pub(crate) struct CryptoState {
    pub(crate) recipients: Vec<String>,
    pub(crate) want_sign: bool,
    pub(crate) want_encrypt: bool,
    pub(crate) protect_subject: bool,
    pub(crate) downgrade_confirmed: bool,
    pub(crate) notice: String,
}

pub(crate) enum Leap30Dialog {
    List(Box<ListState>),
    Autocrypt(Box<AutocryptState>),
    Crypto(Box<CryptoState>),
}

// ---------- doors (third button in the Contacts / Scripts rows) ----------

pub(crate) fn list_btn_rect(app: &App, l: &Layout) -> Rect {
    let delivery = delivery_btn_rect(app, l);
    Rect::new(
        delivery.right() + 8.0,
        delivery.y(),
        delivery.width(),
        delivery.height(),
    )
}

pub(crate) fn crypto_btn_rect(app: &App, l: &Layout) -> Rect {
    let duplicates = duplicates_btn_rect(app, l);
    Rect::new(
        duplicates.right() + 8.0,
        duplicates.y(),
        duplicates.width(),
        duplicates.height(),
    )
}

pub(crate) fn draw_leap30_doors(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    for (btn, key, note) in [
        (list_btn_rect(app, l), "list_actions", "headers"),
        (crypto_btn_rect(app, l), "compose_crypto_title", "keys"),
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
            note,
            btn.center().x,
            btn.center().y + 10.0,
            10.5,
            NAVY_MUTED,
        );
    }
}

// ---------- App actions ----------

impl App {
    pub(crate) fn open_list_actions(&mut self) {
        let Some(msg) = self.selected_message().cloned() else {
            self.status = "Select a message first".into();
            return;
        };
        let info = assess_mailing_list(&msg);
        let notice = if info.is_mailing_list() {
            info.summary()
        } else {
            "This message carries no mailing-list headers (List-Id/List-Post/List-Help/List-Subscribe/List-Unsubscribe).".into()
        };
        self.leap30 = Some(Leap30Dialog::List(Box::new(ListState {
            info,
            selected: 0,
            confirm_armed: false,
            notice,
        })));
        self.server_scripts = None;
        self.duplicates = None;
    }

    pub(crate) fn seed_demo_list_actions(&mut self) {
        if let Some(msg) = self
            .store
            .messages
            .iter()
            .find(|m| m.list_id.is_some())
            .cloned()
        {
            self.selected = Some(msg.id.clone());
            self.folder_id = msg.folder_id.clone();
        }
        self.open_list_actions();
        self.status = "Mailing list (screenshot demo, nothing fetched or sent)".into();
    }

    pub(crate) fn open_autocrypt(&mut self) {
        let now = now_unix();
        let mut recipients: Vec<String> = Vec::new();
        let mut summaries = Vec::new();
        if let Some(msg) = self.selected_message().cloned() {
            recipients.push(msg.from.email.clone());
            for cc in &msg.cc {
                recipients.push(cc.email.clone());
            }
            if let Some(value) = &msg.autocrypt {
                summaries.push(summarize_autocrypt_header(value, false, now));
            }
            summaries.extend(collect_gossip_summaries(&msg, now));
        }
        for peer in &self.autocrypt_peers.peers {
            if !recipients
                .iter()
                .any(|r| r.eq_ignore_ascii_case(&peer.addr))
            {
                recipients.push(peer.addr.clone());
            }
        }
        recipients.truncate(8);
        let readiness = assess_autocrypt_readiness(
            &recipients,
            self.key_manager.own_prefer_encrypt,
            &self.keyring,
            &self.autocrypt_peers,
            now,
        );
        let notice = readiness.summary();
        self.leap30 = Some(Leap30Dialog::Autocrypt(Box::new(AutocryptState {
            readiness,
            summaries,
            notice,
        })));
    }

    pub(crate) fn seed_demo_autocrypt(&mut self) {
        let now = now_unix();
        self.autocrypt_peers.peers = vec![
            AutocryptPeer {
                addr: "peer@example.com".into(),
                fingerprint: "3FA9C1D2E4B60718293A4B5C6D7E8F9012345678".into(),
                prefer_encrypt: true,
                last_seen_unix: now - 2 * 86_400,
                via_gossip: false,
            },
            AutocryptPeer {
                addr: "maya@example.com".into(),
                fingerprint: "91BC04D5E6F708192A3B4C5D6E7F8091A2B3C4D5".into(),
                prefer_encrypt: false,
                last_seen_unix: now - 60 * 86_400,
                via_gossip: false,
            },
            AutocryptPeer {
                addr: "sam@example.com".into(),
                fingerprint: "77AA10B2C3D4E5F60718293A4B5C6D7E8F90ABCD".into(),
                prefer_encrypt: true,
                last_seen_unix: now - 86_400,
                via_gossip: true,
            },
        ];
        self.key_manager.own_prefer_encrypt = true;
        self.open_autocrypt();
        self.status = "Autocrypt readiness (screenshot demo, keys unverified)".into();
    }

    pub(crate) fn open_compose_crypto(&mut self) {
        let mut recipients: Vec<String> = Vec::new();
        if let Some(compose) = &self.compose {
            for entry in compose.draft.to.iter().chain(&compose.draft.cc) {
                for addr in parse_address_list(entry) {
                    recipients.push(addr.email);
                }
            }
        }
        if recipients.is_empty() {
            if let Some(msg) = self.selected_message().cloned() {
                recipients.push(msg.from.email.clone());
                for to in &msg.to {
                    if !recipients.iter().any(|r| r.eq_ignore_ascii_case(&to.email)) {
                        recipients.push(to.email.clone());
                    }
                }
            }
        }
        recipients.truncate(8);
        self.leap30 = Some(Leap30Dialog::Crypto(Box::new(CryptoState {
            recipients,
            want_sign: true,
            want_encrypt: true,
            protect_subject: true,
            downgrade_confirmed: false,
            notice: String::new(),
        })));
    }

    pub(crate) fn seed_demo_compose_crypto(&mut self) {
        // Demo peer key in memory only (secret stripped), so
        // the matrix shows present-but-unverified vs missing.
        if self.keyring.by_email("peer@example.com").is_empty() {
            if let Ok(mut key) = generate_key("Peer", "peer@example.com", 1_700_000_000, 0) {
                key.primary.secret = None;
                for sub in &mut key.subkeys {
                    sub.component.secret = None;
                }
                key.trust = KeyTrust::Unknown;
                self.keyring.keys.push(key);
            }
        }
        self.autocrypt_peers.peers = vec![AutocryptPeer {
            addr: "peer@example.com".into(),
            fingerprint: "3FA9C1D2E4B60718293A4B5C6D7E8F9012345678".into(),
            prefer_encrypt: true,
            last_seen_unix: now_unix() - 86_400,
            via_gossip: false,
        }];
        self.leap30 = Some(Leap30Dialog::Crypto(Box::new(CryptoState {
            recipients: vec!["peer@example.com".into(), "nokey@example.com".into()],
            want_sign: true,
            want_encrypt: true,
            protect_subject: true,
            downgrade_confirmed: false,
            notice: "Screenshot demo: one unverified PGP key, one recipient without a key.".into(),
        })));
        self.status = "Compose crypto (screenshot demo, plan only)".into();
    }

    pub(crate) fn crypto_plan(&self, state: &CryptoState) -> ComposeCryptoPlan {
        // Leap-31: real S/MIME certificate-store state feeds
        // the readiness matrix (no longer plan-only empty).
        let smime_certs = self
            .store
            .cert_store
            .readiness_inputs(&state.recipients, now_unix());
        let rows = compose_crypto_inputs(
            &state.recipients,
            &self.keyring,
            &self.autocrypt_peers,
            &smime_certs,
            now_unix(),
        );
        let confirmed: Vec<String> = if state.downgrade_confirmed {
            rows.iter()
                .filter(|r| !r.pgp.usable() && !r.smime.usable())
                .map(|r| r.addr.clone())
                .collect()
        } else {
            Vec::new()
        };
        let subject = self
            .compose
            .as_ref()
            .map(|c| c.draft.subject.clone())
            .unwrap_or_else(|| "Quarterly plan".into());
        plan_compose_crypto(
            rows,
            state.want_sign,
            state.want_encrypt,
            self.keyring
                .keys
                .iter()
                .any(|k| k.trust == KeyTrust::Own && k.has_secret()),
            &subject,
            state.protect_subject,
            &confirmed,
        )
    }
}

// ---------- reading-pane banner ----------

pub(crate) fn draw_list_banner(
    app: &App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    content_w: f32,
    body_top: &mut f32,
    msg: &Message,
) {
    let info = assess_mailing_list(msg);
    if !info.is_mailing_list() {
        return;
    }
    let t = &app.theme;
    let note = Rect::new(x, *body_top - 4.0, content_w, 50.0);
    p.rounded_rect(note, 8.0, t.control);
    p.border(note, 8.0, 1.0, BRAND);
    // List glyph: three lines with bullets, drawn vector.
    for i in 0..3 {
        let ly = note.y() + 16.0 + i as f32 * 10.0;
        p.circle(Point::new(note.x() + 16.0, ly - 3.0), 2.2, BRAND);
        p.line(
            Point::new(note.x() + 24.0, ly - 3.0),
            Point::new(note.x() + 40.0, ly - 3.0),
            2.0,
            BRAND,
        );
    }
    text.draw_bold(
        p,
        &text.fit(
            &format!("{} - {}", app.t("list_actions"), info.summary()),
            12.5,
            content_w - 70.0,
        ),
        note.x() + 52.0,
        note.y() + 20.0,
        12.5,
        t.text,
    );
    text.draw(
        p,
        &text.fit(
            "Open Mailing list in the sidebar for post/help/subscribe/unsubscribe. Nothing is fetched or sent automatically.",
            11.5,
            content_w - 70.0,
        ),
        note.x() + 52.0,
        note.y() + 38.0,
        11.5,
        t.text_muted,
    );
    *body_top = note.bottom() + 14.0;
}

// ---------- dialogs ----------

fn card(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn dialog_shell(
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
        &text.fit(badge, 12.0, 460.0),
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

fn footer_rects(card: Rect, count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
    (0..count)
        .map(|i| Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0))
        .collect()
}

fn draw_footer(
    app: &App,
    text: &Text,
    p: &mut Painter,
    card: Rect,
    labels: &[String],
    primary: usize,
) {
    for (i, r) in footer_rects(card, labels.len()).iter().enumerate() {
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

fn row_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 54.0,
        card.width() - 56.0,
        48.0,
    )
}

fn draw_row(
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

fn draw_notice(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = &app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

pub(crate) fn draw_leap30_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    match &app.leap30 {
        None => {}
        Some(Leap30Dialog::List(state)) => {
            let badge = state.info.summary();
            let card = dialog_shell(
                app,
                text,
                p,
                w,
                h,
                "list_actions",
                "list_actions_hint",
                &badge,
            );
            let plans = list_action_plans(&state.info);
            if plans.is_empty() {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, 0),
                    "No list action targets",
                    "This message carries no usable List-Post/Help/Subscribe/Unsubscribe target.",
                    "",
                    false,
                    false,
                );
            }
            for (i, plan) in plans.iter().take(7).enumerate() {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, i),
                    &format!("{} - {}", plan.label, plan.host_or_address),
                    &format!("{} | {}", plan.target, plan.note),
                    if plan.requires_confirm {
                        "confirm"
                    } else if plan.actionable {
                        "draft"
                    } else {
                        "refused"
                    },
                    i == state.selected,
                    !plan.actionable,
                );
            }
            let confirm_label = if state.confirm_armed {
                match plan_one_click_unsubscribe(&state.info) {
                    Some(plan) => format!("Confirm POST to {}", plan.host),
                    None => app.t("list_confirm_unsubscribe").into(),
                }
            } else {
                app.t("list_confirm_unsubscribe").into()
            };
            draw_notice(app, text, p, card, &state.notice);
            draw_footer(
                app,
                text,
                p,
                card,
                &[
                    app.t("list_mailto_draft").into(),
                    confirm_label,
                    app.t("autocrypt_title").into(),
                    app.t("close").into(),
                ],
                1,
            );
        }
        Some(Leap30Dialog::Autocrypt(state)) => {
            let badge = state.readiness.summary();
            let card = dialog_shell(
                app,
                text,
                p,
                w,
                h,
                "autocrypt_title",
                "autocrypt_hint",
                &badge,
            );
            if state.readiness.rows.is_empty() {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, 0),
                    "No Autocrypt peers yet",
                    "Peer state is harvested from Autocrypt headers on receipt; nothing is trusted automatically.",
                    "",
                    false,
                    false,
                );
            }
            for (i, row) in state.readiness.rows.iter().take(6).enumerate() {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, i),
                    &format!("{} - {}", row.addr, row.state),
                    &format!(
                        "key {} | last seen {} | freshness {} | usable key: {}{}",
                        row.fingerprint.as_deref().unwrap_or("none"),
                        row.last_seen_unix
                            .map(|t| format_date_full(t))
                            .unwrap_or_else(|| "never".into()),
                        row.freshness.as_str(),
                        if row.has_usable_key { "yes" } else { "no" },
                        row.warning
                            .as_deref()
                            .map(|w| format!(" | {w}"))
                            .unwrap_or_default()
                    ),
                    row.state,
                    false,
                    matches!(row.state, "stale" | "missing" | "gossip-only"),
                );
            }
            let mut notice = state.notice.clone();
            for summary in state.summaries.iter().take(2) {
                notice.push_str(&format!(" Header: {}.", summary.summary()));
            }
            draw_notice(app, text, p, card, &notice);
            draw_footer(
                app,
                text,
                p,
                card,
                &[
                    app.t("compose_crypto_title").into(),
                    app.t("list_actions").into(),
                    app.t("close").into(),
                ],
                0,
            );
        }
        Some(Leap30Dialog::Crypto(state)) => {
            let plan = app.crypto_plan(state);
            let badge = plan.summary();
            let card = dialog_shell(
                app,
                text,
                p,
                w,
                h,
                "compose_crypto_title",
                "compose_crypto_hint",
                &badge,
            );
            for (i, row) in plan.rows.iter().take(6).enumerate() {
                draw_row(
                    app,
                    text,
                    p,
                    row_rect(card, i),
                    &format!(
                        "{} - PGP {} / S/MIME {}",
                        row.addr,
                        row.pgp.as_str(),
                        row.smime.as_str()
                    ),
                    &format!(
                        "fingerprint {} | cert {} | Autocrypt mutual: {}",
                        row.pgp_fingerprint.as_deref().unwrap_or("none"),
                        row.smime_subject.as_deref().unwrap_or("none (plan-only)"),
                        match row.autocrypt_mutual {
                            Some(true) => "yes",
                            Some(false) => "nopreference",
                            None => "unknown",
                        }
                    ),
                    if row.pgp.usable() || row.smime.usable() {
                        "ready"
                    } else {
                        "no key"
                    },
                    false,
                    !(row.pgp.usable() || row.smime.usable()),
                );
            }
            let mut notice = if state.notice.is_empty() {
                plan.warnings.join(" ")
            } else {
                state.notice.clone()
            };
            if notice.is_empty() {
                notice = plan.execution_label.clone();
            }
            if !plan.inner_headers.is_empty() {
                notice.push_str(&format!(
                    " Subject protection: outer subject {:?}, inner Subject header protected.",
                    plan.outer_subject
                ));
            }
            draw_notice(app, text, p, card, &notice);
            let toggle =
                |on: bool, label: &str| format!("{}: {}", label, if on { "on" } else { "off" });
            draw_footer(
                app,
                text,
                p,
                card,
                &[
                    toggle(state.want_encrypt, "Encrypt"),
                    toggle(state.protect_subject, "Protect subject"),
                    if plan.requires_plaintext_confirm {
                        app.t("crypto_confirm_plaintext").into()
                    } else {
                        app.t("autocrypt_title").into()
                    },
                    app.t("close").into(),
                ],
                2,
            );
        }
    }
}

pub(crate) fn click_leap30(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.leap30.is_none() {
        return false;
    }
    let card = card(w, h);
    match &app.leap30 {
        Some(Leap30Dialog::List(_)) => {
            let plans_len = match &app.leap30 {
                Some(Leap30Dialog::List(state)) => list_action_plans(&state.info).len(),
                _ => 0,
            };
            for i in 0..plans_len.min(7) {
                if row_rect(card, i).contains(pt) {
                    if let Some(Leap30Dialog::List(state)) = &mut app.leap30 {
                        state.selected = i;
                        state.confirm_armed = false;
                    }
                    return true;
                }
            }
            for (i, r) in footer_rects(card, 4).iter().enumerate() {
                if !r.contains(pt) {
                    continue;
                }
                match i {
                    0 => {
                        // Mailto draft for the selected plan kind.
                        let draft = match &app.leap30 {
                            Some(Leap30Dialog::List(state)) => {
                                let plans = list_action_plans(&state.info);
                                plans
                                    .get(state.selected)
                                    .and_then(|plan| mailto_draft_for(&state.info, plan.kind))
                            }
                            _ => None,
                        };
                        match draft {
                            Some((to, subject, body)) => {
                                let mut d = ComposeDraft::new(
                                    &format!("draft-list-{}", now_unix()),
                                    &app.account_id,
                                    now_unix(),
                                );
                                d.to = vec![to];
                                d.subject = subject;
                                d.body = body;
                                app.leap30 = None;
                                app.open_compose(d, 4);
                                app.status =
                                    "List draft ready - review it, then Queue to send".into();
                            }
                            None => {
                                if let Some(Leap30Dialog::List(state)) = &mut app.leap30 {
                                    state.notice =
                                        "The selected action has no mailto target; pick a mailto row for a draft."
                                            .into();
                                }
                            }
                        }
                    }
                    1 => {
                        let plan = match &app.leap30 {
                            Some(Leap30Dialog::List(state)) => {
                                plan_one_click_unsubscribe(&state.info)
                            }
                            _ => None,
                        };
                        match plan {
                            None => {
                                if let Some(Leap30Dialog::List(state)) = &mut app.leap30 {
                                    state.notice = "No RFC 8058 one-click https unsubscribe target on this message; use the mailto draft instead. Nothing was sent.".into();
                                }
                            }
                            Some(plan) => {
                                let armed = matches!(
                                    &app.leap30,
                                    Some(Leap30Dialog::List(state)) if state.confirm_armed
                                );
                                if let Some(Leap30Dialog::List(state)) = &mut app.leap30 {
                                    if armed {
                                        state.confirm_armed = false;
                                        state.notice = format!(
                                            "Confirmed for host {}. {} Live sending needs a connected session; no POST was sent from this dialog.",
                                            plan.host, plan.summary()
                                        );
                                    } else {
                                        state.confirm_armed = true;
                                        state.notice = format!(
                                            "Confirm one-click unsubscribe: POST to {} (exact host {}). Click Confirm again to authorize; nothing is sent yet.",
                                            plan.url, plan.host
                                        );
                                    }
                                }
                            }
                        }
                    }
                    2 => app.open_autocrypt(),
                    _ => app.leap30 = None,
                }
                return true;
            }
            true
        }
        Some(Leap30Dialog::Autocrypt(_)) => {
            for (i, r) in footer_rects(card, 3).iter().enumerate() {
                if r.contains(pt) {
                    match i {
                        0 => app.open_compose_crypto(),
                        1 => app.open_list_actions(),
                        _ => app.leap30 = None,
                    }
                    return true;
                }
            }
            true
        }
        Some(Leap30Dialog::Crypto(_)) => {
            for (i, r) in footer_rects(card, 4).iter().enumerate() {
                if !r.contains(pt) {
                    continue;
                }
                match i {
                    0 => {
                        if let Some(Leap30Dialog::Crypto(state)) = &mut app.leap30 {
                            state.want_encrypt = !state.want_encrypt;
                            state.downgrade_confirmed = false;
                            state.notice.clear();
                        }
                    }
                    1 => {
                        if let Some(Leap30Dialog::Crypto(state)) = &mut app.leap30 {
                            state.protect_subject = !state.protect_subject;
                            state.notice.clear();
                        }
                    }
                    2 => {
                        let needs_confirm = match &app.leap30 {
                            Some(Leap30Dialog::Crypto(state)) => {
                                app.crypto_plan(state).requires_plaintext_confirm
                            }
                            _ => false,
                        };
                        if needs_confirm {
                            if let Some(Leap30Dialog::Crypto(state)) = &mut app.leap30 {
                                state.downgrade_confirmed = true;
                                state.notice = "Plaintext downgrade explicitly confirmed for the recipients without a usable key. This choice is recorded on the draft crypto state; nothing is sent here.".into();
                            }
                            // Persist the choice on the open draft, secret-free.
                            let plan = match &app.leap30 {
                                Some(Leap30Dialog::Crypto(state)) => app.crypto_plan(state),
                                _ => return true,
                            };
                            if let Some(compose) = &mut app.compose {
                                compose.draft.crypto_state =
                                    Some(draft_crypto_state_for(&plan, now_unix()).serialize());
                            }
                        } else {
                            app.open_autocrypt();
                        }
                    }
                    _ => app.leap30 = None,
                }
                return true;
            }
            true
        }
        None => false,
    }
}
