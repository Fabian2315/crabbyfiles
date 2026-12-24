//! Mail Leap-29 GUI surfaces: Server Scripts (ManageSieve)
//! dialog, duplicate review dialog, and the conversation
//! (threaded) message list. Kept in one module so the Leap-29
//! wiring in `main.rs` stays a handful of call sites.
//!
//! Honesty rules: the scripts dialog shows its connection
//! state (demo scripts while not connected are labelled as
//! such), planned wire commands are never presented as sent,
//! and duplicate apply moves to Trash only after the second
//! confirming click.

use super::*;

// ---------- doors ----------

pub(crate) fn scripts_btn_rect(app: &App, l: &Layout) -> Rect {
    let m = sidebar_metrics(app, l);
    let contacts = contacts_btn_rect(app, l);
    Rect::new(
        contacts.x(),
        contacts.bottom() + m.door_gap,
        contacts.width(),
        m.door_h,
    )
}

pub(crate) fn duplicates_btn_rect(app: &App, l: &Layout) -> Rect {
    let scripts = scripts_btn_rect(app, l);
    Rect::new(
        scripts.right() + 8.0,
        scripts.y(),
        scripts.width(),
        scripts.height(),
    )
}

pub(crate) fn draw_leap29_doors(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    for (btn, key, note) in [
        (scripts_btn_rect(app, l), "server_scripts", "off"),
        (duplicates_btn_rect(app, l), "duplicates_btn", "scan"),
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
    pub(crate) fn open_server_scripts(&mut self) {
        // No live ManageSieve session is held by the GUI yet:
        // open honestly not-connected (demo seed only in
        // render mode via seed_demo_server_scripts).
        self.server_scripts = Some(ServerScriptsState::new());
        if let Some(state) = &mut self.server_scripts {
            state.notice =
                "Connect a ManageSieve server from Account settings to list real scripts. Planned commands are shown, never sent silently; the password would be session-only."
                    .into();
        }
        self.duplicates = None;
    }

    pub(crate) fn seed_demo_server_scripts(&mut self) {
        self.server_scripts = Some(ServerScriptsState::demo());
        self.status = "Server scripts (screenshot demo, not connected)".into();
    }

    pub(crate) fn open_duplicates(&mut self) {
        let messages: Vec<Message> = self
            .store
            .messages
            .iter()
            .filter(|m| m.account_id == self.account_id)
            .cloned()
            .collect();
        let report = detect_duplicates(&messages);
        let mut state = DuplicateReviewState::new(report);
        state.notice = state.report.summary();
        self.duplicates = Some(state);
        self.server_scripts = None;
    }

    pub(crate) fn seed_demo_duplicates(&mut self) {
        // Render-only: clone two demo messages so exact and
        // near duplicate groups exist deterministically.
        let account_id = self.account_id.clone();
        let inbox = self
            .store
            .system_folder(&account_id, FolderKind::Inbox)
            .map(|f| f.id.clone())
            .unwrap_or_default();
        let mut seeds: Vec<Message> = self
            .store
            .messages
            .iter()
            .filter(|m| m.folder_id == inbox)
            .take(2)
            .cloned()
            .collect();
        for (i, seed) in seeds.iter_mut().enumerate() {
            seed.id = format!("demo-duplicate-{i}");
            seed.date_unix += 60;
            if seed.message_id_header.is_none() {
                seed.message_id_header = Some(format!("demo-dup-{i}@example.com"));
                // Give the original the same Message-ID so the
                // pair is an exact duplicate.
                let subject = seed.subject.clone();
                if let Some(original) = self
                    .store
                    .messages
                    .iter_mut()
                    .find(|m| m.folder_id == inbox && m.subject == subject)
                {
                    original.message_id_header = Some(format!("demo-dup-{i}@example.com"));
                }
            }
        }
        for seed in seeds {
            self.store.add_message(seed);
        }
        self.open_duplicates();
        self.status = "Duplicate review (screenshot demo)".into();
    }

    pub(crate) fn duplicates_apply(&mut self) {
        let Some(state) = &mut self.duplicates else {
            return;
        };
        let Some(plan) = state.apply() else {
            return;
        };
        let mut moved = 0usize;
        for id in &plan.message_ids {
            if self.store.trash_message(id) {
                moved += 1;
            }
        }
        self.save();
        self.status = format!("Moved {moved} duplicate message(s) to Trash (recoverable)");
        // Rescan so the dialog reflects the new mailbox.
        self.open_duplicates();
        if let Some(state) = &mut self.duplicates {
            state.notice = format!(
                "Moved {moved} duplicate(s) to Trash. {}",
                state.report.summary()
            );
        }
    }

    pub(crate) fn toggle_conversation_view(&mut self) {
        self.store.conversation_view.enabled = !self.store.conversation_view.enabled;
        self.status = if self.store.conversation_view.enabled {
            "Conversation view on: messages grouped by thread".into()
        } else {
            "Conversation view off: flat message list".into()
        };
        self.save();
    }
}

// ---------- conversation list ----------

pub(crate) fn thread_toggle_rect(l: &Layout) -> Rect {
    Rect::new(l.list.x() + 296.0, l.list.y() + 66.0, 64.0, 30.0)
}

pub(crate) fn thread_view_for(app: &App) -> ThreadView {
    let ids = app.visible_ids();
    let messages: Vec<&Message> = ids.iter().filter_map(|id| app.store.message(id)).collect();
    build_thread_view(&messages, &app.store.conversation_view)
}

pub(crate) fn thread_rows(app: &App, l: &Layout) -> Vec<(ThreadRow, Rect)> {
    let top = l.list.y() + 108.0;
    let max_rows = ((l.list.bottom() - top) / row_h()).floor().max(0.0) as usize;
    thread_view_for(app)
        .rows
        .into_iter()
        .take(max_rows)
        .enumerate()
        .map(|(i, row)| {
            (
                row,
                Rect::new(
                    l.list.x() + 10.0,
                    top + i as f32 * row_h(),
                    l.list.width() - 20.0,
                    row_h() - 4.0,
                ),
            )
        })
        .collect()
}

pub(crate) fn draw_threaded_list(app: &App, text: &Text, p: &mut Painter, l: &Layout, now: i64) {
    let t = &app.theme;
    let view = thread_view_for(app);
    // Thread summary header under the chips.
    text.draw(
        p,
        &text.fit(
            &format!(
                "{} conversation(s), {} message(s){}",
                view.thread_count,
                view.message_count,
                if view.placeholder_count > 0 {
                    format!(", {} missing parent(s)", view.placeholder_count)
                } else {
                    String::new()
                }
            ),
            11.5,
            l.list.width() - 40.0,
        ),
        l.list.x() + 20.0,
        l.list.y() + 104.0,
        11.5,
        t.text_faint,
    );
    let rows = thread_rows(app, l);
    p.push_clip(Rect::new(
        l.list.x(),
        l.list.y() + 108.0,
        l.list.width(),
        l.list.height() - 108.0,
    ));
    for (row, r) in &rows {
        let indent = (row.depth as f32 * 18.0).min(90.0);
        let selected =
            !row.message_id.is_empty() && app.selected.as_deref() == Some(row.message_id.as_str());
        suite::list_row(
            p,
            *r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        // Collapse chevron for thread headers with children.
        if row.is_thread_header && row.thread_count > 1 {
            let cx = r.x() + 16.0 + indent;
            let cy = r.y() + 26.0;
            if row.collapsed {
                p.line(
                    Point::new(cx - 3.0, cy - 5.0),
                    Point::new(cx + 3.0, cy),
                    1.8,
                    t.text_muted,
                );
                p.line(
                    Point::new(cx + 3.0, cy),
                    Point::new(cx - 3.0, cy + 5.0),
                    1.8,
                    t.text_muted,
                );
            } else {
                p.line(
                    Point::new(cx - 5.0, cy - 3.0),
                    Point::new(cx, cy + 3.0),
                    1.8,
                    t.text_muted,
                );
                p.line(
                    Point::new(cx, cy + 3.0),
                    Point::new(cx + 5.0, cy - 3.0),
                    1.8,
                    t.text_muted,
                );
            }
        }
        if row.placeholder {
            text.draw_bold(
                p,
                &text.fit(app.t("missing_parent"), 13.5, r.width() - 90.0 - indent),
                r.x() + 36.0 + indent,
                r.y() + 30.0,
                13.5,
                t.text_muted,
            );
            text.draw(
                p,
                &text.fit(&row.subject, 12.5, r.width() - 90.0 - indent),
                r.x() + 36.0 + indent,
                r.y() + 52.0,
                12.5,
                t.text_faint,
            );
            continue;
        }
        let Some(msg) = app.store.message(&row.message_id) else {
            continue;
        };
        avatar(
            text,
            p,
            &msg.from,
            r.x() + 44.0 + indent,
            r.y() + 26.0,
            15.0,
        );
        if msg.is_unread() {
            p.circle(Point::new(r.x() + 24.0 + indent, r.y() + 26.0), 4.0, BRAND);
        }
        let text_x = r.x() + 68.0 + indent;
        let date_label = format_date_label(msg.date_unix, now);
        let date_w = text.width(&date_label, 12.0);
        let name = text.fit(
            &msg.from.display(),
            14.0,
            (r.right() - 14.0 - date_w - 10.0 - text_x).max(30.0),
        );
        if msg.is_unread() {
            text.draw_bold(p, &name, text_x, r.y() + 24.0, 14.0, t.text);
        } else {
            text.draw(p, &name, text_x, r.y() + 24.0, 14.0, t.text);
        }
        text.draw_right(
            p,
            &date_label,
            r.right() - 14.0,
            r.y() + 24.0,
            12.0,
            if msg.is_unread() { BRAND } else { t.text_muted },
        );
        // Subject + thread rollup badge on the header row.
        let mut badge_w = 0.0;
        if row.is_thread_header && row.thread_count > 1 {
            let label = format!(
                "{}{}{}",
                row.thread_count,
                if row.unread > 0 {
                    format!(" - {} new", row.unread)
                } else {
                    String::new()
                },
                if row.attachments > 0 {
                    format!(" - {} files", row.attachments)
                } else {
                    String::new()
                }
            );
            badge_w = text.width(&label, 11.0) + 22.0;
            pill(
                text,
                p,
                &label,
                r.right() - 14.0 - badge_w + 6.0,
                r.y() + 41.0,
                t.control_hover,
                t.text_muted,
            );
        }
        let flag_w = if msg.flags.flagged { 22.0 } else { 0.0 };
        let subject = text.fit(
            msg.subject_display(),
            13.5,
            (r.right() - 14.0 - badge_w - flag_w - text_x).max(30.0),
        );
        if msg.is_unread() {
            text.draw_bold(p, &subject, text_x, r.y() + 45.0, 13.5, t.text);
        } else {
            text.draw(p, &subject, text_x, r.y() + 45.0, 13.5, t.text_muted);
        }
        if msg.flags.flagged {
            icon_flag(p, r.right() - 20.0, r.y() + 41.0, BRAND, true);
        }
        let snippet = text.fit(&msg.snippet(90), 12.5, r.right() - 14.0 - text_x);
        text.draw(
            p,
            &snippet,
            text_x,
            r.y() + 64.0,
            12.5,
            if selected { t.text_muted } else { t.text_faint },
        );
    }
    p.pop_clip();
}

/// Click handling for the threaded list. Returns true when
/// the click was consumed.
pub(crate) fn click_threaded(app: &mut App, pt: Point, l: &Layout) -> bool {
    if thread_toggle_rect(l).contains(pt) {
        app.toggle_conversation_view();
        return true;
    }
    if !app.store.conversation_view.enabled {
        return false;
    }
    for (row, r) in thread_rows(app, l) {
        if !r.contains(pt) {
            continue;
        }
        let indent = (row.depth as f32 * 18.0).min(90.0);
        if row.is_thread_header && row.thread_count > 1 && pt.x < r.x() + 30.0 + indent {
            app.store.conversation_view.toggle_thread(&row.thread_root);
            app.save();
            return true;
        }
        if !row.message_id.is_empty() {
            app.select_message(&row.message_id, true);
        }
        return true;
    }
    false
}

// ---------- Server Scripts dialog ----------

pub(crate) fn scripts_card(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (script rows, editor, footer [activate, deactivate,
/// check, upload, delete, close])
pub(crate) fn scripts_rects(card: Rect, visible: usize) -> (Vec<Rect>, Rect, [Rect; 6]) {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let list_w = 280.0;
    let rows = (0..visible.min(8))
        .map(|i| Rect::new(x, card.y() + 150.0 + i as f32 * 48.0, list_w, 42.0))
        .collect();
    let editor = Rect::new(
        x + list_w + 20.0,
        card.y() + 150.0,
        width - list_w - 20.0,
        330.0,
    );
    let bw = (width - 5.0 * 10.0) / 6.0;
    let footer = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0)
    });
    (rows, editor, footer)
}

pub(crate) fn draw_server_scripts_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.server_scripts else {
        return;
    };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = scripts_card(w, h);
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
        app.t("server_scripts"),
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw_right(
        p,
        &text.fit(&state.connection.label(), 12.0, 430.0),
        card.right() - 28.0,
        card.y() + 42.0,
        12.0,
        BRAND,
    );
    let mut hy = card.y() + 68.0;
    for line in text
        .wrap(app.t("server_scripts_hint"), 12.5, card.width() - 56.0)
        .iter()
        .take(2)
    {
        text.draw(p, line, card.x() + 28.0, hy, 12.5, t.text_muted);
        hy += 18.0;
    }
    text.draw(
        p,
        &format!(
            "SCRIPTS ({}) - active: {}",
            state.inventory.scripts.len(),
            state.inventory.active_name().unwrap_or("none")
        ),
        card.x() + 28.0,
        card.y() + 132.0,
        11.0,
        BRAND,
    );
    let (rows, editor, footer) = scripts_rects(card, state.inventory.scripts.len());
    if state.inventory.scripts.is_empty() {
        text.draw(
            p,
            "No scripts listed (not connected).",
            card.x() + 28.0,
            card.y() + 176.0,
            13.0,
            t.text_muted,
        );
    }
    for (i, row) in rows.iter().enumerate() {
        let Some(script) = state.inventory.scripts.get(i) else {
            break;
        };
        let selected = i == state.selected;
        p.rounded_rect(
            *row,
            10.0,
            if selected { t.control } else { t.dialog_card() },
        );
        p.border(
            *row,
            10.0,
            if selected { 1.6 } else { 1.0 },
            if selected { BRAND } else { t.border },
        );
        text.draw_bold(
            p,
            &text.fit(&script.name, 13.5, row.width() - 110.0),
            row.x() + 14.0,
            row.y() + 26.0,
            13.5,
            t.text,
        );
        if script.active {
            let label = app.t("scripts_active");
            let lw = text.width(label, 11.0) + 16.0;
            pill(
                text,
                p,
                label,
                row.right() - 12.0 - lw,
                row.center().y,
                BRAND,
                Color::WHITE,
            );
        }
    }
    // Honesty box under the script list: what a live session
    // would do, and what never happens.
    {
        let box_r = Rect::new(card.x() + 28.0, card.y() + 348.0, 280.0, 132.0);
        p.rounded_rect(box_r, 10.0, t.dialog_card());
        p.border(box_r, 10.0, 1.0, t.border);
        let lines = [
            "ManageSieve (RFC 5804)",
            "PLAIN/LOGIN only over TLS",
            "or loopback; STARTTLS first",
            "when advertised. HAVESPACE",
            "is checked before upload.",
            "Commands are planned here",
            "and sent only by a session.",
        ];
        let mut ly = box_r.y() + 24.0;
        for (i, line) in lines.iter().enumerate() {
            if i == 0 {
                text.draw_bold(p, line, box_r.x() + 14.0, ly, 12.0, t.text);
            } else {
                text.draw(p, line, box_r.x() + 14.0, ly, 11.5, t.text_muted);
            }
            ly += 17.0;
        }
    }
    // Editor pane.
    p.rounded_rect(editor, 10.0, t.dialog_card());
    p.border(editor, 10.0, 1.0, t.border);
    text.draw(
        p,
        &text.fit(
            &format!(
                "{}{}",
                if state.editor_name.is_empty() {
                    "script"
                } else {
                    &state.editor_name
                },
                if state.dirty { " (edited)" } else { "" }
            ),
            12.0,
            editor.width() - 28.0,
        ),
        editor.x() + 14.0,
        editor.y() + 22.0,
        12.0,
        t.text_muted,
    );
    let mut ly = editor.y() + 46.0;
    for line in state.editor.lines().take(16) {
        text.draw(
            p,
            &text.fit(line, 12.5, editor.width() - 28.0),
            editor.x() + 14.0,
            ly,
            12.5,
            t.text,
        );
        ly += 18.0;
    }
    // Check result + notice.
    let mut ny = card.y() + 508.0;
    if let Some(check) = &state.check {
        text.draw(
            p,
            &text.fit(
                &format!("Check: {}", check.summary()),
                12.5,
                card.width() - 56.0,
            ),
            card.x() + 28.0,
            ny,
            12.5,
            if check.ok() { t.text } else { t.danger },
        );
        ny += 20.0;
    }
    if !state.notice.is_empty() {
        for line in text
            .wrap(&state.notice, 12.5, card.width() - 56.0)
            .iter()
            .take(2)
        {
            text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text_muted);
            ny += 18.0;
        }
    }
    let labels = [
        app.t("scripts_activate").to_string(),
        app.t("scripts_deactivate").to_string(),
        app.t("scripts_check").to_string(),
        app.t("scripts_upload").to_string(),
        if state.confirm_delete {
            "Confirm delete?".to_string()
        } else {
            app.t("scripts_delete").to_string()
        },
        app.t("close").to_string(),
    ];
    for (i, r) in footer.iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&labels[i], 12.5, r.width() - 10.0),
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

pub(crate) fn click_server_scripts(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.server_scripts.is_none() {
        return false;
    }
    let card = scripts_card(w, h);
    let count = app
        .server_scripts
        .as_ref()
        .map(|s| s.inventory.scripts.len())
        .unwrap_or(0);
    let (rows, _editor, footer) = scripts_rects(card, count);
    for (i, r) in rows.iter().enumerate() {
        if r.contains(pt) {
            if let Some(state) = &mut app.server_scripts {
                // Body fetch needs a live session; selecting
                // while not connected keeps the editor honest.
                let body = if matches!(state.connection, ServerScriptsConnection::Connected { .. })
                {
                    None
                } else if i == state.selected {
                    None
                } else {
                    Some(String::new())
                };
                let had_body = body.is_some();
                state.select(i, body);
                if had_body {
                    state.notice =
                        "Script body loads over a live ManageSieve session (GETSCRIPT); not connected, so the editor is empty."
                            .into();
                }
            }
            return true;
        }
    }
    for (i, r) in footer.iter().enumerate() {
        if !r.contains(pt) {
            continue;
        }
        match i {
            0 => {
                if let Some(state) = &mut app.server_scripts {
                    if let Err(e) = state.activate_selected() {
                        state.notice = e;
                    }
                }
            }
            1 => {
                if let Some(state) = &mut app.server_scripts {
                    if let Err(e) = state.deactivate_all() {
                        state.notice = e;
                    }
                }
            }
            2 => {
                if let Some(state) = &mut app.server_scripts {
                    state.run_check();
                }
            }
            3 => {
                if let Some(state) = &mut app.server_scripts {
                    if let Err(e) = state.upload_editor() {
                        state.notice = e;
                    }
                }
            }
            4 => {
                if let Some(state) = &mut app.server_scripts {
                    if let Err(e) = state.delete_selected() {
                        state.notice = e;
                    }
                }
            }
            _ => app.server_scripts = None,
        }
        return true;
    }
    true
}

// ---------- Duplicates dialog ----------

pub(crate) fn duplicates_card(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (group rows, member rows, footer [keep-next, apply, close])
pub(crate) fn duplicates_rects(
    card: Rect,
    groups: usize,
    members: usize,
) -> (Vec<Rect>, Vec<Rect>, [Rect; 3]) {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let list_w = 380.0;
    let group_rows = (0..groups.min(7))
        .map(|i| Rect::new(x, card.y() + 150.0 + i as f32 * 52.0, list_w, 46.0))
        .collect();
    let member_rows = (0..members.min(7))
        .map(|i| {
            Rect::new(
                x + list_w + 20.0,
                card.y() + 150.0 + i as f32 * 52.0,
                width - list_w - 20.0,
                46.0,
            )
        })
        .collect();
    let bw = (width - 2.0 * 10.0) / 3.0;
    let footer = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0)
    });
    (group_rows, member_rows, footer)
}

pub(crate) fn draw_duplicates_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.duplicates else {
        return;
    };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = duplicates_card(w, h);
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
        app.t("duplicates_title"),
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw_right(
        p,
        &format!("{} group(s)", state.report.groups.len()),
        card.right() - 28.0,
        card.y() + 42.0,
        12.5,
        t.text_muted,
    );
    let mut hy = card.y() + 68.0;
    for line in text
        .wrap(app.t("duplicates_hint"), 12.5, card.width() - 56.0)
        .iter()
        .take(2)
    {
        text.draw(p, line, card.x() + 28.0, hy, 12.5, t.text_muted);
        hy += 18.0;
    }
    text.draw(p, "GROUPS", card.x() + 28.0, card.y() + 132.0, 11.0, BRAND);
    text.draw(
        p,
        "COPIES - click a copy to keep it",
        card.x() + 428.0,
        card.y() + 132.0,
        11.0,
        BRAND,
    );
    let selected = state
        .report
        .groups
        .get(state.selected_group)
        .map(|g| g.members.len())
        .unwrap_or(0);
    let (group_rows, member_rows, footer) =
        duplicates_rects(card, state.report.groups.len(), selected);
    if state.report.groups.is_empty() {
        text.draw(
            p,
            "No duplicates found in this account.",
            card.x() + 28.0,
            card.y() + 176.0,
            13.0,
            t.text_muted,
        );
    }
    for (i, row) in group_rows.iter().enumerate() {
        let Some(group) = state.report.groups.get(i) else {
            break;
        };
        let is_selected = i == state.selected_group;
        p.rounded_rect(
            *row,
            10.0,
            if is_selected {
                t.control
            } else {
                t.dialog_card()
            },
        );
        p.border(
            *row,
            10.0,
            if is_selected { 1.6 } else { 1.0 },
            if is_selected { BRAND } else { t.border },
        );
        text.draw_bold(
            p,
            &text.fit(group.subject(), 13.5, row.width() - 90.0),
            row.x() + 14.0,
            row.y() + 20.0,
            13.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &format!("{} - {} copies", group.kind.label(), group.members.len()),
                11.5,
                row.width() - 28.0,
            ),
            row.x() + 14.0,
            row.y() + 38.0,
            11.5,
            t.text_muted,
        );
        let label = format!("{}", group.members.len());
        let lw = text.width(&label, 11.0) + 16.0;
        pill(
            text,
            p,
            &label,
            row.right() - 12.0 - lw,
            row.y() + 18.0,
            t.control_hover,
            t.text_muted,
        );
    }
    if let Some(group) = state.report.groups.get(state.selected_group) {
        let keep = state
            .keep_choices
            .get(state.selected_group)
            .copied()
            .unwrap_or(group.recommended_keep);
        for (i, row) in member_rows.iter().enumerate() {
            let Some(member) = group.members.get(i) else {
                break;
            };
            let is_keep = i == keep;
            p.rounded_rect(
                *row,
                10.0,
                if is_keep { t.control } else { t.dialog_card() },
            );
            p.border(
                *row,
                10.0,
                if is_keep { 1.6 } else { 1.0 },
                if is_keep { BRAND } else { t.border },
            );
            // Keep radio.
            p.circle_border(
                Point::new(row.x() + 20.0, row.center().y),
                8.0,
                1.8,
                if is_keep { BRAND } else { t.text_faint },
            );
            if is_keep {
                p.circle(Point::new(row.x() + 20.0, row.center().y), 4.0, BRAND);
            }
            text.draw_bold(
                p,
                &text.fit(
                    &format!(
                        "{}{}",
                        member.from,
                        if is_keep {
                            format!(" - {}", app.t("duplicates_keep"))
                        } else {
                            String::new()
                        }
                    ),
                    13.0,
                    row.width() - 150.0,
                ),
                row.x() + 40.0,
                row.y() + 20.0,
                13.0,
                t.text,
            );
            text.draw(
                p,
                &text.fit(
                    &format!(
                        "{} - {} bytes{}{}",
                        format_date_full(member.date_unix),
                        member.size_bytes,
                        if member.has_attachment {
                            " - attachment"
                        } else {
                            ""
                        },
                        if member.flagged { " - flagged" } else { "" }
                    ),
                    11.5,
                    row.width() - 54.0,
                ),
                row.x() + 40.0,
                row.y() + 38.0,
                11.5,
                t.text_muted,
            );
        }
        text.draw(
            p,
            &text.fit(&format!("Key: {}", group.key), 11.5, card.width() - 56.0),
            card.x() + 28.0,
            card.y() + 506.0,
            11.5,
            t.text_faint,
        );
        text.draw(
            p,
            &text.fit(&group.rationale, 12.0, card.width() - 56.0),
            card.x() + 28.0,
            card.y() + 530.0,
            12.0,
            t.text_muted,
        );
    }
    if !state.notice.is_empty() {
        text.draw(
            p,
            &text.fit(&state.notice, 12.5, card.width() - 56.0),
            card.x() + 28.0,
            card.y() + 556.0,
            12.5,
            t.text,
        );
    }
    let labels = [
        "Keep next copy".to_string(),
        if state.confirm_apply {
            "Confirm move to Trash?".to_string()
        } else {
            app.t("duplicates_apply").to_string()
        },
        app.t("close").to_string(),
    ];
    for (i, r) in footer.iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&labels[i], 12.5, r.width() - 10.0),
            if i == 1 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

pub(crate) fn click_duplicates(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.duplicates.is_none() {
        return false;
    }
    let card = duplicates_card(w, h);
    let (groups, members) = app
        .duplicates
        .as_ref()
        .map(|s| {
            (
                s.report.groups.len(),
                s.report
                    .groups
                    .get(s.selected_group)
                    .map(|g| g.members.len())
                    .unwrap_or(0),
            )
        })
        .unwrap_or((0, 0));
    let (group_rows, member_rows, footer) = duplicates_rects(card, groups, members);
    for (i, r) in group_rows.iter().enumerate() {
        if r.contains(pt) {
            if let Some(state) = &mut app.duplicates {
                state.selected_group = i;
                state.confirm_apply = false;
            }
            return true;
        }
    }
    for (i, r) in member_rows.iter().enumerate() {
        if r.contains(pt) {
            if let Some(state) = &mut app.duplicates {
                let group = state.selected_group;
                if group < state.keep_choices.len() {
                    state.keep_choices[group] = i;
                    state.confirm_apply = false;
                }
            }
            return true;
        }
    }
    for (i, r) in footer.iter().enumerate() {
        if !r.contains(pt) {
            continue;
        }
        match i {
            0 => {
                if let Some(state) = &mut app.duplicates {
                    let group = state.selected_group;
                    state.cycle_keep(group);
                }
            }
            1 => app.duplicates_apply(),
            _ => app.duplicates = None,
        }
        return true;
    }
    true
}
