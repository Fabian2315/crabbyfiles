//! Calendar Leap-29 GUI surfaces: ICS import preview dialog
//! (dedupe + conflict resolution) and the event-editor
//! conflict banner with one-click reschedule suggestions.
//! Model logic lives in [`crabby_calendar::import_preview`]
//! and [`crabby_calendar::editor_conflicts`]; this module is
//! the dialog state, drawing, and activation handling.

use super::*;

/// Import preview dialog state: the typed ICS path, the
/// parsed incoming components, and their classification.
/// Nothing touches the store until Apply.
pub(crate) struct ImportForm {
    pub(crate) path: String,
    pub(crate) incoming: Vec<Event>,
    pub(crate) preview: Option<ImportPreview>,
    pub(crate) selected: usize,
    pub(crate) notice: String,
}

impl App {
    pub(crate) fn open_import_preview(&mut self) {
        self.dialog = Some(Dialog::ImportPreview(Box::new(ImportForm {
            path: String::new(),
            incoming: Vec::new(),
            preview: None,
            selected: 0,
            notice: String::new(),
        })));
        self.editing = true;
        self.pending_focus = Some("import:path".into());
    }

    pub(crate) fn import_preview_load(&mut self) {
        let Some(Dialog::ImportPreview(form)) = &self.dialog else {
            return;
        };
        let path = form.path.trim().to_string();
        if path.is_empty() {
            if let Some(Dialog::ImportPreview(form)) = &mut self.dialog {
                form.notice = "Type the path of an .ics file to preview.".into();
            }
            return;
        }
        let target = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_else(|| "personal".into());
        let result = (|| -> Result<Vec<Event>, String> {
            let size = std::fs::metadata(&path)
                .map_err(|e| format!("cannot read {path}: {e}"))?
                .len();
            if size > crabby_calendar::ics::MAX_ICS_BYTES as u64 {
                return Err(format!(
                    "{path}: ICS file is {size} bytes, over the import limit"
                ));
            }
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
            let parsed = crabby_calendar::ics::parse_ics(&text, &target, "Imported", "#2563EB")
                .map_err(|e| format!("{path}: {e}"))?;
            Ok(parsed.events)
        })();
        match result {
            Ok(events) => {
                let preview = classify_import(&self.store, &events);
                if let Some(Dialog::ImportPreview(form)) = &mut self.dialog {
                    form.notice = preview.summary();
                    form.incoming = events;
                    form.preview = Some(preview);
                    form.selected = 0;
                }
            }
            Err(e) => {
                if let Some(Dialog::ImportPreview(form)) = &mut self.dialog {
                    form.notice = e;
                    form.incoming = Vec::new();
                    form.preview = None;
                }
            }
        }
    }

    pub(crate) fn import_preview_apply(&mut self) {
        let Some(Dialog::ImportPreview(form)) = &self.dialog else {
            return;
        };
        let Some(preview) = form.preview.clone() else {
            if let Some(Dialog::ImportPreview(form)) = &mut self.dialog {
                form.notice = "Preview an ICS file first; nothing has changed.".into();
            }
            return;
        };
        let incoming = form.incoming.clone();
        let target = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_else(|| "personal".into());
        let report = apply_import(&mut self.store, &incoming, &preview, &target);
        self.persist();
        self.status = report.summary();
        self.dialog = None;
        self.editing = true;
    }

    /// Screenshot seed: classify a synthetic incoming set
    /// against the demo store (one of each class where the
    /// demo data allows). Render/demo only.
    pub(crate) fn seed_demo_import_preview(&mut self) {
        let mut incoming: Vec<Event> = Vec::new();
        if let Some(existing) = self.store.events.first().cloned() {
            // Duplicate: identical copy.
            incoming.push(existing.clone());
            // Updated: same UID, higher SEQUENCE, new title.
            let mut updated = existing.clone();
            updated.title = format!("{} (updated)", existing.title);
            updated.sequence = existing.sequence + 1;
            incoming.push(updated);
        }
        if let Some(existing) = self.store.events.get(1).cloned() {
            // Conflicting: same UID + SEQUENCE, changed title.
            let mut conflict = existing.clone();
            conflict.title = format!("{} (edited elsewhere)", existing.title);
            incoming.push(conflict);
        }
        let target = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_else(|| "personal".into());
        let mut fresh = Event::new(
            "import-demo-new@example.com",
            &target,
            "Imported planning session",
            DateTime::midnight(self.focus).add_minutes(14 * 60),
            DateTime::midnight(self.focus).add_minutes(15 * 60),
        );
        fresh.uid = "import-demo-new@example.com".into();
        incoming.push(fresh);
        let preview = classify_import(&self.store, &incoming);
        let notice = preview.summary();
        self.dialog = Some(Dialog::ImportPreview(Box::new(ImportForm {
            path: "demo-import.ics".into(),
            incoming,
            preview: Some(preview),
            selected: 0,
            notice,
        })));
        self.status = "Import preview (screenshot demo, nothing imported)".into();
    }

    /// Conflict assessment for the open event form.
    pub(crate) fn form_conflicts(&self, form: &NewEventForm) -> ConflictAssessment {
        let start = if form.all_day {
            DateTime::midnight(form.date)
        } else {
            DateTime::at(form.date, form.start_hour, form.start_minute)
        };
        let end = start.add_minutes(form.duration_minutes.max(1));
        let calendar_id = self
            .store
            .calendars
            .get(form.calendar_idx % self.store.calendars.len().max(1))
            .map(|c| c.id.clone())
            .unwrap_or_default();
        let proposed = ProposedEvent {
            exclude_event_id: form.editing_id.clone(),
            calendar_id,
            title: if form.title.is_empty() {
                "New event".into()
            } else {
                form.title.clone()
            },
            start,
            end,
            all_day: form.all_day,
            busy: form.busy,
            attendees: form
                .attendees
                .split(',')
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect(),
        };
        assess_proposed(
            &self.store,
            &proposed,
            &[],
            &ConflictPlannerConfig::default(),
        )
    }

    pub(crate) fn apply_conflict_suggestion(&mut self, index: usize) {
        let Some(Dialog::New(form)) = &self.dialog else {
            return;
        };
        let assessment = self.form_conflicts(form);
        let Some(slot) = assessment.suggestions.get(index).cloned() else {
            return;
        };
        if let Some(Dialog::New(form)) = &mut self.dialog {
            form.date = slot.start.date;
            form.start_hour = slot.start.time.hour;
            form.start_minute = slot.start.time.minute;
            form.duration_minutes = (slot.start.seconds_until(slot.end) / 60).max(1);
            form.all_day = false;
        }
        self.status = format!(
            "Moved to {} {} (not saved yet)",
            slot.start.date.pretty(),
            slot.start.time.pretty12()
        );
    }
}

fn leap29_button(
    theme: Theme,
    hover: Point,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    primary: bool,
) {
    let pal = suite::palette(theme.kind);
    suite::button_surface(
        p,
        r,
        if primary {
            suite::Btn::Accent
        } else {
            suite::Btn::Normal
        },
        &pal,
        suite::BtnState {
            hover: r.contains(hover),
            ..Default::default()
        },
    );
    text.draw_center(
        p,
        &text.fit(label, 13.5, r.width() - 12.0),
        r.center().x,
        r.center().y + 5.0,
        13.5,
        if primary { Color::WHITE } else { theme.text },
    );
}

/// Draw the conflict banner + suggestion chips in the event
/// editor (page 0), in the strip above the hint/buttons.
/// Returns nothing; chips register `form:conflict:{i}` hits.
pub(crate) fn draw_conflict_panel(
    hits: &mut suite::Hits,
    theme: Theme,
    locale: LocaleNames,
    hover: Point,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    assessment: &ConflictAssessment,
    blocked: bool,
) {
    let t = theme;
    let x = r.x() + 24.0;
    let width = r.width() - 48.0;
    let banner = Rect::new(x, r.bottom() - 142.0, width, 28.0);
    let conflict = assessment.has_conflicts();
    p.rounded_rect(
        banner,
        9.0,
        if conflict {
            Color::rgb(0xf0, 0x64, 0x23).with_alpha(36)
        } else {
            t.dialog_card()
        },
    );
    p.border(banner, 9.0, 1.0, if conflict { BRAND } else { t.border });
    // Status dot icon (drawn, no emoji).
    p.circle(
        Point::new(banner.x() + 16.0, banner.center().y),
        5.0,
        if conflict {
            BRAND
        } else {
            Color::rgb(0x1e, 0x9e, 0x6a)
        },
    );
    let label = if conflict {
        assessment.banner()
    } else {
        locale.conflict_none.to_string()
    };
    text.draw(
        p,
        &text.fit(&label, 12.5, width - 44.0),
        banner.x() + 30.0,
        banner.center().y + 4.5,
        12.5,
        t.text,
    );
    if conflict {
        // Suggestion chips (one-click apply to the form).
        let chips_y = r.bottom() - 108.0;
        if assessment.suggestions.is_empty() {
            text.draw(
                p,
                &text.fit(&assessment.note, 12.0, width),
                x,
                chips_y + 18.0,
                12.0,
                t.text_muted,
            );
        } else {
            text.draw(
                p,
                locale.conflict_suggestions,
                x,
                chips_y + 10.0,
                11.0,
                BRAND,
            );
            let chip_w = (width - 2.0 * 8.0) / 3.0;
            for (i, slot) in assessment.suggestions.iter().take(3).enumerate() {
                let chip = Rect::new(x + i as f32 * (chip_w + 8.0), chips_y + 16.0, chip_w, 28.0);
                p.rounded_rect(
                    chip,
                    8.0,
                    if chip.contains(hover) {
                        t.control_hover
                    } else {
                        t.dialog_card()
                    },
                );
                p.border(chip, 8.0, 1.0, BRAND);
                let label = format!(
                    "{} {}",
                    locale.weekday_short(slot.start.date.weekday()),
                    slot.start.time.pretty12()
                );
                text.draw_center(
                    p,
                    &text.fit(&label, 12.0, chip_w - 10.0),
                    chip.center().x,
                    chip.center().y + 4.5,
                    12.0,
                    t.text,
                );
                hits.push_semantic(
                    chip,
                    format!("form:conflict:{i}"),
                    HitMeta::button(format!(
                        "Move event to {} {}",
                        slot.start.date.pretty(),
                        slot.start.time.pretty12()
                    ))
                    .group(locale.conflict_label)
                    .disabled(blocked),
                );
            }
        }
    }
}

/// Import preview dialog body (drawn inside draw_dialog's
/// card). Rows register `import:row:{i}`; footer actions are
/// bulk choices + Apply/Close.
pub(crate) fn draw_import_dialog(
    hits: &mut suite::Hits,
    theme: Theme,
    locale: LocaleNames,
    hover: Point,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    form: &ImportForm,
    cancel: Rect,
    primary: Rect,
    blocked: bool,
) {
    let t = theme;
    let x = r.x() + 28.0;
    let width = r.width() - 56.0;
    text.draw(p, locale.import_title, x, r.y() + 44.0, 20.0, t.text);
    let mut hy = r.y() + 66.0;
    for line in text.wrap(locale.import_hint, 12.5, width).iter().take(2) {
        text.draw(p, line, x, hy, 12.5, t.text_muted);
        hy += 18.0;
    }
    // Path field + Preview button.
    let path_r = Rect::new(x, r.y() + 112.0, width - 132.0, 38.0);
    let preview_r = Rect::new(path_r.right() + 12.0, r.y() + 112.0, 120.0, 38.0);
    text.draw(
        p,
        locale.import_path_label,
        x + 2.0,
        path_r.y() - 6.0,
        11.5,
        t.text_muted,
    );
    p.rounded_rect(path_r, 9.0, t.dialog_card());
    p.border(path_r, 9.0, 1.0, t.border);
    let shown = if form.path.is_empty() {
        "/path/to/calendar.ics"
    } else {
        &form.path
    };
    text.draw(
        p,
        &text.fit(shown, 13.5, path_r.width() - 28.0),
        path_r.x() + 14.0,
        path_r.center().y + 5.0,
        13.5,
        if form.path.is_empty() {
            t.text_faint
        } else {
            t.text
        },
    );
    hits.push_semantic(
        path_r,
        "import:path",
        HitMeta::button(format!("{}: {shown}", locale.import_path_label))
            .role(ui::Role::TextField)
            .group(locale.import_title)
            .disabled(blocked),
    );
    hits.push_semantic(
        preview_r,
        "import:preview",
        HitMeta::button(locale.import_preview_btn)
            .group(locale.import_title)
            .disabled(blocked),
    );
    leap29_button(
        theme,
        hover,
        text,
        p,
        preview_r,
        locale.import_preview_btn,
        true,
    );

    // Classification summary + rows.
    let mut gy = r.y() + 178.0;
    if let Some(preview) = &form.preview {
        text.draw(
            p,
            &text.fit(&preview.summary(), 12.5, width),
            x,
            gy,
            12.5,
            t.text,
        );
        gy += 14.0;
        for (i, item) in preview.items.iter().take(6).enumerate() {
            let row = Rect::new(x, gy, width, 46.0);
            let selected = i == form.selected;
            p.rounded_rect(row, 9.0, if selected { t.control } else { t.dialog_card() });
            p.border(
                row,
                9.0,
                if selected { 1.6 } else { 1.0 },
                if selected { BRAND } else { t.border },
            );
            // Class badge.
            let badge = item.class.label();
            let bw = text.width(badge, 11.0) + 16.0;
            let badge_r = Rect::new(row.x() + 12.0, row.y() + 12.0, bw, 22.0);
            p.rounded_rect(
                badge_r,
                11.0,
                match item.class {
                    ImportClass::New => Color::rgb(0x1e, 0x9e, 0x6a),
                    ImportClass::Duplicate => Color::rgb(0x5b, 0x6b, 0x7f),
                    ImportClass::Updated => Color::rgb(0x25, 0x63, 0xeb),
                    ImportClass::Conflicting => BRAND,
                },
            );
            text.draw_center(
                p,
                badge,
                badge_r.center().x,
                badge_r.center().y + 4.0,
                11.0,
                Color::WHITE,
            );
            text.draw(
                p,
                &text.fit(&item.title, 13.5, width - bw - 190.0),
                badge_r.right() + 12.0,
                row.y() + 20.0,
                13.5,
                t.text,
            );
            text.draw(
                p,
                &text.fit(&item.detail, 11.5, width - bw - 190.0),
                badge_r.right() + 12.0,
                row.y() + 38.0,
                11.5,
                t.text_muted,
            );
            text.draw_right(
                p,
                if item.class == ImportClass::New {
                    "Insert"
                } else {
                    item.choice.label()
                },
                row.right() - 14.0,
                row.center().y + 4.5,
                12.5,
                BRAND,
            );
            hits.push_semantic(
                row,
                format!("import:row:{i}"),
                HitMeta::button(format!(
                    "{}: {} - {}",
                    item.class.label(),
                    item.title,
                    item.choice.label()
                ))
                .role(ui::Role::ListItem)
                .group(locale.import_title)
                .selected(selected)
                .disabled(blocked),
            );
            gy += 54.0;
        }
        if preview.items.len() > 6 {
            text.draw(
                p,
                &format!("and {} more...", preview.items.len() - 6),
                x,
                gy + 14.0,
                12.0,
                t.text_muted,
            );
            gy += 22.0;
        }
    } else {
        text.draw(
            p,
            "No file previewed yet. Classification runs before anything changes.",
            x,
            gy + 10.0,
            12.5,
            t.text_muted,
        );
        gy += 30.0;
    }
    // Bulk choice buttons.
    let bulk_y = (gy + 10.0).max(r.bottom() - 150.0);
    let bw = (width - 2.0 * 10.0) / 3.0;
    for (i, (id, label)) in [
        ("import:bulk-keep", "Keep all existing"),
        ("import:bulk-replace", "Replace all"),
        ("import:bulk-both", "Keep both (all)"),
    ]
    .iter()
    .enumerate()
    {
        let rect = Rect::new(x + i as f32 * (bw + 10.0), bulk_y, bw, 34.0);
        hits.push_semantic(
            rect,
            *id,
            HitMeta::button(*label)
                .group(locale.import_title)
                .disabled(blocked),
        );
        leap29_button(theme, hover, text, p, rect, label, false);
    }
    if !form.notice.is_empty() {
        let mut ny = bulk_y + 56.0;
        for line in text.wrap(&form.notice, 12.5, width).iter().take(2) {
            text.draw(p, line, x, ny, 12.5, t.text_muted);
            ny += 18.0;
        }
    }
    hits.push_semantic(
        cancel,
        "import:close",
        HitMeta::button(locale.close)
            .group(locale.import_title)
            .access_key('c')
            .disabled(blocked),
    );
    leap29_button(theme, hover, text, p, cancel, locale.close, false);
    hits.push_semantic(
        primary,
        "import:apply",
        HitMeta::button(locale.import_apply_btn)
            .group(locale.import_title)
            .access_key('s')
            .disabled(blocked),
    );
    leap29_button(
        theme,
        hover,
        text,
        p,
        primary,
        locale.import_apply_btn,
        true,
    );
}
