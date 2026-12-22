//! Search-index & thumbnail-cache management dialog.
//!
//! Before this surface the index was a status string: no way to
//! see what it covers, how big/stale/truncated it is, to update
//! or rebuild it on demand, to cancel a long crawl, or to
//! delete it; and the thumbnail cache had no visible occupancy,
//! clear, or budget control at all. This dialog is the whole
//! management surface over core `FileIndex::status` and
//! `ThumbCache::snapshot`:
//!
//! - state line (building / ready / none / disabled) with the
//!   live worker status underneath;
//! - roots, exclusion count, index file + size;
//! - entry/file/folder/hidden counts, content docs/terms,
//!   indexed bytes, in-memory estimate, built date, staleness
//!   and truncation honesty;
//! - Update now (incremental), Rebuild (full re-crawl,
//!   confirmation-gated), Cancel build (real cooperative
//!   cancel; the previous index is restored), Delete index
//!   (confirmation-gated; refused while building);
//! - thumbnail occupancy vs budget with a usage bar, lifetime
//!   hit/miss/eviction counters, Clear cache (reports exactly
//!   what was freed), and a persisted budget cycle
//!   (4/8/16/32 MiB, applied live via `set_budget`).
//!
//! Keyboard: U update, R rebuild, C cancel, T clear thumbs,
//! B budget, Esc close. Mouse buttons mirror the keys.

use crate::features::IndexMode;
use crate::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Confirm {
    None,
    Rebuild,
    Delete,
}

pub(crate) struct IndexDlg {
    confirm: Confirm,
    note: String,
}

/// Button ids in draw/click order.
pub(crate) const BUTTONS: [&str; 7] = [
    "update", "rebuild", "cancel", "delete", "clear", "budget", "close",
];

impl App {
    pub(crate) fn open_index_dialog(&mut self) {
        self.index_dlg = Some(IndexDlg {
            confirm: Confirm::None,
            note: String::new(),
        });
        self.focus = Focus::None;
    }

    fn index_dlg_note(&mut self, note: String) {
        if let Some(dlg) = &mut self.index_dlg {
            dlg.note = note;
        }
    }

    pub(crate) fn index_action(&mut self, id: &str) {
        match id {
            "update" => {
                if let Some(dlg) = &mut self.index_dlg {
                    dlg.confirm = Confirm::None;
                }
                if self.start_indexing_mode(IndexMode::Update) {
                    self.index_dlg_note(String::new());
                } else {
                    let status = self.index_status.clone();
                    self.index_dlg_note(status);
                }
            }
            "rebuild" => {
                let armed = self
                    .index_dlg
                    .as_ref()
                    .is_some_and(|d| d.confirm == Confirm::Rebuild);
                if !armed {
                    if let Some(dlg) = &mut self.index_dlg {
                        dlg.confirm = Confirm::Rebuild;
                    }
                    return;
                }
                if let Some(dlg) = &mut self.index_dlg {
                    dlg.confirm = Confirm::None;
                }
                if self.start_indexing_mode(IndexMode::Rebuild) {
                    self.index_dlg_note(String::new());
                } else {
                    let status = self.index_status.clone();
                    self.index_dlg_note(status);
                }
            }
            "cancel" => {
                if self.cancel_indexing() {
                    self.index_dlg_note(i18n::t("idx.cancelling"));
                }
            }
            "delete" => {
                if self.index_rx.is_some() {
                    self.index_dlg_note(i18n::t("idx.already"));
                    return;
                }
                let armed = self
                    .index_dlg
                    .as_ref()
                    .is_some_and(|d| d.confirm == Confirm::Delete);
                if !armed {
                    if let Some(dlg) = &mut self.index_dlg {
                        dlg.confirm = Confirm::Delete;
                    }
                    return;
                }
                if let Some(dlg) = &mut self.index_dlg {
                    dlg.confirm = Confirm::None;
                }
                let file = settings::index_path();
                match std::fs::remove_file(&file) {
                    Ok(()) => {
                        self.index = None;
                        self.index_status = i18n::t("idx.deleted");
                        self.index_dlg_note(i18n::t("idx.deleted"));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        self.index = None;
                        self.index_status = i18n::t("idx.deleted");
                        self.index_dlg_note(i18n::t("idx.deleted"));
                    }
                    Err(e) => {
                        self.index_dlg_note(i18n::tf(
                            "idx.delete_failed",
                            &[("error", &e.to_string())],
                        ));
                    }
                }
            }
            "clear" => {
                let (count, bytes) = self.film_thumbs.borrow_mut().clear();
                self.thumb_pending.borrow_mut().clear();
                self.index_dlg_note(i18n::tf(
                    "idx.thumb_cleared",
                    &[
                        ("count", &i18n::fmt_int(count as i64)),
                        ("size", &i18n::fmt_size(bytes as u64)),
                    ],
                ));
            }
            "budget" => {
                let next = match self.settings.thumb_budget_mb {
                    4 => 8,
                    8 => 16,
                    16 => 32,
                    _ => 4,
                };
                self.settings.thumb_budget_mb = next;
                self.film_thumbs.borrow_mut().set_budget(
                    (next as usize) * 1024 * 1024,
                    crabby_core::thumb_cache::DEFAULT_THUMB_MAX_ENTRIES,
                );
                self.save_settings();
                self.index_dlg_note(i18n::tf(
                    "idx.thumb_budget",
                    &[("mb", &i18n::fmt_int(next))],
                ));
            }
            _ => self.index_dlg = None,
        }
    }

    pub(crate) fn index_rect(w: f32, h: f32) -> Rect {
        let bw = 720.0f32.min(w - 40.0);
        let bh = 560.0f32.min(h - 40.0);
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(16.0), bw, bh)
    }

    pub(crate) fn index_button_rect(r: Rect, index: usize) -> Rect {
        // Two rows: index actions, then cache actions + close.
        let (row, col, cols) = if index < 4 {
            (0usize, index, 4usize)
        } else {
            (1usize, index - 4, 3usize)
        };
        let bw = (r.width() - 48.0 - (cols as f32 - 1.0) * 8.0) / cols as f32;
        Rect::new(
            r.left() + 24.0 + col as f32 * (bw + 8.0),
            r.bottom() - 118.0 + row as f32 * 42.0,
            bw,
            34.0,
        )
    }

    pub(crate) fn index_button_label(&self, id: &str) -> String {
        match id {
            "update" => i18n::t("idx.update"),
            "rebuild" => i18n::t("idx.rebuild"),
            "cancel" => i18n::t("idx.cancel_build"),
            "delete" => i18n::t("idx.delete"),
            "clear" => i18n::t("idx.thumb_clear"),
            "budget" => i18n::tf(
                "idx.thumb_budget",
                &[("mb", &i18n::fmt_int(self.settings.thumb_budget_mb))],
            ),
            _ => i18n::t("common.close"),
        }
    }

    fn index_button_enabled(&self, id: &str) -> bool {
        let building = self.index_rx.is_some();
        match id {
            "update" | "rebuild" | "delete" => !building,
            "cancel" => building,
            _ => true,
        }
    }

    pub(crate) fn draw_index_dialog(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.index_dlg else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::index_rect(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 8.0),
            24.0,
            Color::from_argb_u32(0x3800_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        text.draw(
            p,
            &i18n::t("idx.title"),
            r.left() + 24.0,
            r.top() + 40.0,
            18.0,
            t.text,
        );
        let building = self.index_rx.is_some();
        let disabled = std::env::var_os("CRABBY_INDEX_DISABLE").is_some();
        let state = if building {
            i18n::t("idx.state_building")
        } else if disabled {
            i18n::t("idx.state_disabled")
        } else if self.index.is_some() {
            i18n::t("idx.state_ready")
        } else {
            i18n::t("idx.state_none")
        };
        let y = std::cell::Cell::new(r.top() + 68.0);
        let line = |p: &mut Painter, s: &str, size: f32, color: Color| {
            text.draw(
                p,
                &text.fit(s, size, r.width() - 48.0),
                r.left() + 24.0,
                y.get(),
                size,
                color,
            );
            y.set(y.get() + size + 9.0);
        };
        line(p, &state, 13.5, t.text);
        if !self.index_status.is_empty() {
            let status = self.index_status.clone();
            line(p, &status, 12.5, t.text_muted);
        }
        let roots = self
            .index
            .as_ref()
            .map(|idx| idx.roots().to_vec())
            .unwrap_or_else(|| self.index_roots_resolved());
        let roots_label = roots
            .iter()
            .map(|root| root.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        line(
            p,
            &i18n::tf("idx.roots", &[("roots", &roots_label)]),
            12.5,
            t.text_muted,
        );
        line(
            p,
            &i18n::tf(
                "idx.exclusions",
                &[(
                    "count",
                    &i18n::fmt_int(self.settings.index_exclusions.len() as i64),
                )],
            ),
            12.5,
            t.text_muted,
        );
        let file = settings::index_path();
        let file_size = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        line(
            p,
            &i18n::tf(
                "idx.file",
                &[
                    ("path", &file.display().to_string()),
                    ("size", &i18n::fmt_size(file_size)),
                ],
            ),
            12.5,
            t.text_muted,
        );
        if let Some(index) = &self.index {
            let status = index.status();
            line(
                p,
                &i18n::tf(
                    "idx.entries_line",
                    &[
                        ("entries", &i18n::fmt_int(status.entries as i64)),
                        ("files", &i18n::fmt_int(status.files as i64)),
                        ("folders", &i18n::fmt_int(status.folders as i64)),
                        ("hidden", &i18n::fmt_int(status.hidden as i64)),
                    ],
                ),
                13.0,
                t.text,
            );
            line(
                p,
                &i18n::tf(
                    "idx.content_line",
                    &[
                        ("docs", &i18n::fmt_int(status.content_docs as i64)),
                        ("terms", &i18n::fmt_int(status.content_terms as i64)),
                    ],
                ),
                12.5,
                t.text_muted,
            );
            line(
                p,
                &i18n::tf(
                    "idx.size_line",
                    &[
                        ("total", &i18n::fmt_size(status.total_bytes)),
                        (
                            "memory",
                            &i18n::fmt_size(status.estimated_memory_bytes as u64),
                        ),
                    ],
                ),
                12.5,
                t.text_muted,
            );
            let mut built = i18n::tf("idx.built", &[("date", &i18n::fmt_date(status.built_unix))]);
            if status.is_stale(crabby_core::entry::now_unix()) {
                built.push_str(" · ");
                built.push_str(&i18n::t("idx.stale"));
            }
            line(p, &built, 12.5, t.text_muted);
            if status.truncated {
                line(p, &i18n::t("idx.truncated"), 12.5, t.danger);
            }
        }
        // Thumbnail cache section.
        y.set(y.get() + 6.0);
        p.fill_rect(
            Rect::new(r.left() + 24.0, y.get() - 14.0, r.width() - 48.0, 1.0),
            t.border,
        );
        line(p, &i18n::t("idx.thumb_title"), 14.0, t.text);
        let snap = self.film_thumbs.borrow().snapshot();
        line(
            p,
            &i18n::tf(
                "idx.thumb_line",
                &[
                    ("entries", &i18n::fmt_int(snap.entries as i64)),
                    ("negative", &i18n::fmt_int(snap.negative_entries as i64)),
                    ("used", &i18n::fmt_size(snap.bytes as u64)),
                    ("budget", &i18n::fmt_size(snap.budget_bytes as u64)),
                    ("pct", &i18n::fmt_int(snap.used_percent() as i64)),
                ],
            ),
            12.5,
            t.text_muted,
        );
        // Usage bar.
        let bar = Rect::new(r.left() + 24.0, y.get() - 4.0, r.width() - 48.0, 6.0);
        p.rounded_rect(bar, 3.0, t.control);
        let filled = bar.width() * (snap.used_percent() as f32 / 100.0);
        if filled > 0.0 {
            p.rounded_rect(
                Rect::new(bar.left(), bar.top(), filled, bar.height()),
                3.0,
                t.accent,
            );
        }
        y.set(y.get() + 14.0);
        line(
            p,
            &i18n::tf(
                "idx.thumb_stats",
                &[
                    (
                        "hits",
                        &i18n::fmt_int((snap.stats.hits + snap.stats.negative_hits) as i64),
                    ),
                    ("misses", &i18n::fmt_int(snap.stats.misses as i64)),
                    ("evictions", &i18n::fmt_int(snap.stats.evictions as i64)),
                ],
            ),
            12.5,
            t.text_muted,
        );
        let note = match dlg.confirm {
            Confirm::Rebuild => i18n::t("idx.confirm_rebuild"),
            Confirm::Delete => i18n::t("idx.confirm_delete"),
            Confirm::None => dlg.note.clone(),
        };
        if !note.is_empty() {
            let color = if dlg.confirm == Confirm::None {
                t.text_muted
            } else {
                t.danger
            };
            text.draw(
                p,
                &text.fit(&note, 12.0, r.width() - 48.0),
                r.left() + 24.0,
                r.bottom() - 128.0,
                12.0,
                color,
            );
        }
        for (index, id) in BUTTONS.iter().enumerate() {
            let rect = Self::index_button_rect(r, index);
            let armed = (*id == "rebuild" && dlg.confirm == Confirm::Rebuild)
                || (*id == "delete" && dlg.confirm == Confirm::Delete);
            let enabled = self.index_button_enabled(id);
            p.rounded_rect(rect, 6.0, if armed { t.danger } else { t.control });
            p.border(rect, 6.0, 1.0, t.border);
            let label = self.index_button_label(id);
            let fitted = text.fit(&label, 12.5, rect.width() - 12.0);
            let color = if armed {
                t.accent_text
            } else if enabled {
                t.text
            } else {
                t.text_faint
            };
            text.draw(
                p,
                &fitted,
                rect.center().x - text.width(&fitted, 12.5) / 2.0,
                rect.center().y + 4.5,
                12.5,
                color,
            );
        }
        text.draw(
            p,
            &text.fit(&i18n::t("idx.hint"), 11.5, r.width() - 48.0),
            r.left() + 24.0,
            r.bottom() - 16.0,
            11.5,
            t.text_faint,
        );
    }

    pub(crate) fn index_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.index_dlg.is_none() {
            return false;
        }
        let r = Self::index_rect(w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.index_dlg = None;
            return true;
        }
        for (index, id) in BUTTONS.iter().enumerate() {
            if Self::index_button_rect(r, index).contains(pt) {
                if self.index_button_enabled(id) {
                    self.index_action(id);
                }
                return true;
            }
        }
        true
    }

    pub(crate) fn index_key(&mut self, key: Key, _mods: Modifiers) -> bool {
        if self.index_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => self.index_dlg = None,
            Key::Char('u' | 'U') => self.index_action("update"),
            Key::Char('r' | 'R') => self.index_action("rebuild"),
            Key::Char('c' | 'C') => self.index_action("cancel"),
            Key::Char('t' | 'T') => self.index_action("clear"),
            Key::Char('b' | 'B') => self.index_action("budget"),
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_dialog_clear_and_confirm_gates() {
        let mut app = App::new();
        app.open_index_dialog();
        assert!(app.index_dlg.is_some());
        // Seed one thumbnail, clear reports and empties.
        let key = crabby_core::thumb_cache::ThumbKey::new(
            PathBuf::from("/photos/a.jpg"),
            10,
            1,
            180,
            140,
        );
        app.film_thumbs.borrow_mut().insert_negative(key);
        app.index_action("clear");
        assert!(app.film_thumbs.borrow().is_empty());
        // Rebuild/delete first press only arms confirmation.
        app.index_action("rebuild");
        assert!(app.index_rx.is_none() || app.index_dlg.is_some());
        assert_eq!(
            app.index_dlg.as_ref().map(|d| d.confirm),
            Some(Confirm::Rebuild)
        );
        // Delete is refused while a build runs; simulate idle first.
        app.index_rx = None;
        app.index_action("delete");
        assert_eq!(
            app.index_dlg.as_ref().map(|d| d.confirm),
            Some(Confirm::Delete)
        );
        // Esc closes; keys are modal while open.
        assert!(app.index_key(Key::Escape, Modifiers::NONE));
        assert!(app.index_dlg.is_none());
        assert!(!app.index_key(Key::Escape, Modifiers::NONE));
    }
}
