//! Saved-search / collection manager dialog.
//!
//! The sidebar could open a saved search and remove it with a
//! small ×, and global search could save one — but there was no
//! surface to rename, edit the query, duplicate, reorder, or
//! export a saved search, even though core could already write
//! Windows `.search-ms` and macOS `.savedSearch` files. This
//! dialog is that whole surface over core
//! `LibraryStore` collection management:
//!
//! - list with name, query, scope (root count or "everywhere"),
//!   and live result count against the current index (honestly
//!   "unknown" while the index is not ready);
//! - Open (Enter / double-click), Rename (F2), Edit query (E),
//!   Duplicate (D), Delete (Del, confirmation-gated),
//!   Alt+Up/Down reorder (sidebar order persists);
//! - Export to the current folder as `.search-ms` or
//!   `.savedSearch` with collision naming; clauses the target
//!   format cannot express are counted and reported, never
//!   silently dropped.
//!
//! Edits validate through core: empty/duplicate names and
//! empty queries refuse with a note and change nothing.

use crate::*;

const SAVED_VISIBLE: usize = 6;
const SAVED_ROW_H: f32 = 52.0;
/// Button ids in draw/click order (two rows of four).
pub(crate) const BUTTONS: [&str; 8] = [
    "open",
    "rename",
    "query",
    "duplicate",
    "delete",
    "export-ms",
    "export-mac",
    "close",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditKind {
    Name,
    Query,
}

pub(crate) struct SavedSearchDlg {
    selected: usize,
    scroll: usize,
    confirm_delete: bool,
    edit: Option<(EditKind, TextField)>,
    note: String,
}

impl SavedSearchDlg {
    fn clamp(&mut self, count: usize) {
        if count == 0 {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(count - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + SAVED_VISIBLE {
            self.scroll = self.selected + 1 - SAVED_VISIBLE;
        }
    }
}

impl App {
    pub(crate) fn open_saved_search_manager(&mut self) {
        self.saved_dlg = Some(SavedSearchDlg {
            selected: 0,
            scroll: 0,
            confirm_delete: false,
            edit: None,
            note: String::new(),
        });
        self.focus = Focus::None;
    }

    fn saved_note(&mut self, note: String) {
        if let Some(dlg) = &mut self.saved_dlg {
            dlg.note = note;
        }
    }

    fn saved_selected_collection(&self) -> Option<crabby_core::Collection> {
        let dlg = self.saved_dlg.as_ref()?;
        self.library.collections.get(dlg.selected).cloned()
    }

    pub(crate) fn saved_action(&mut self, id: &str) {
        let Some(collection) = self.saved_selected_collection() else {
            if id == "close" {
                self.saved_dlg = None;
            }
            return;
        };
        let selected = self.saved_dlg.as_ref().map(|d| d.selected).unwrap_or(0);
        match id {
            "open" => {
                self.saved_dlg = None;
                self.open_collection(&collection.name, &collection.query);
            }
            "rename" | "query" => {
                let (kind, value, placeholder) = if id == "rename" {
                    (EditKind::Name, collection.name.clone(), "saved.edit_name")
                } else {
                    (
                        EditKind::Query,
                        collection.query.clone(),
                        "saved.edit_query_label",
                    )
                };
                let mut field = TextField::new(ui::WidgetId(31), &i18n::t(placeholder));
                field.set_text(value);
                field.select_all();
                if let Some(dlg) = &mut self.saved_dlg {
                    dlg.edit = Some((kind, field));
                    dlg.confirm_delete = false;
                    dlg.note = String::new();
                }
            }
            "duplicate" => {
                if let Some(new_index) = self.library.duplicate_collection(selected) {
                    self.save_library();
                    let name = self.library.collections[new_index].name.clone();
                    if let Some(dlg) = &mut self.saved_dlg {
                        dlg.selected = new_index;
                        dlg.confirm_delete = false;
                        dlg.clamp(self.library.collections.len());
                    }
                    self.saved_note(i18n::tf("saved.duplicated", &[("name", &name)]));
                }
            }
            "delete" => {
                let armed = self.saved_dlg.as_ref().is_some_and(|d| d.confirm_delete);
                if !armed {
                    if let Some(dlg) = &mut self.saved_dlg {
                        dlg.confirm_delete = true;
                    }
                    return;
                }
                if let Some(removed) = self.library.remove_collection_at(selected) {
                    self.save_library();
                    if let Some(dlg) = &mut self.saved_dlg {
                        dlg.confirm_delete = false;
                        dlg.clamp(self.library.collections.len());
                    }
                    self.saved_note(i18n::tf("saved.deleted", &[("name", &removed.name)]));
                }
            }
            "export-ms" | "export-mac" => {
                self.saved_export(&collection, id == "export-ms");
            }
            _ => self.saved_dlg = None,
        }
    }

    fn saved_export(&mut self, collection: &crabby_core::Collection, windows: bool) {
        let search = crabby_core::saved_search::SavedSearch::from_collection(collection);
        let (body, unsupported, ext) = if windows {
            let (body, unsupported) = crabby_core::saved_search::write_search_ms(&search);
            (body, unsupported, "search-ms")
        } else {
            let (body, unsupported) = crabby_core::saved_search::write_saved_search(&search);
            (body, unsupported, "savedSearch")
        };
        // Collision naming: "Name.search-ms", "Name (2).search-ms", ...
        let folder = self.tab_ref().current.clone();
        let mut path = folder.join(format!("{}.{ext}", collection.name));
        let mut n = 2usize;
        while path.exists() {
            path = folder.join(format!("{} ({n}).{ext}", collection.name));
            n += 1;
        }
        match std::fs::write(&path, body) {
            Ok(()) => {
                let shown = path.display().to_string();
                if unsupported.is_empty() {
                    self.saved_note(i18n::tf("saved.exported", &[("path", &shown)]));
                } else {
                    self.saved_note(i18n::tf(
                        "saved.export_warnings",
                        &[
                            ("path", &shown),
                            ("count", &i18n::fmt_int(unsupported.len() as i64)),
                        ],
                    ));
                }
                self.reload();
            }
            Err(e) => {
                self.saved_note(i18n::tf(
                    "saved.export_failed",
                    &[("error", &e.to_string())],
                ));
            }
        }
    }

    fn saved_apply_edit(&mut self) {
        let Some(dlg) = &self.saved_dlg else { return };
        let Some((kind, field)) = &dlg.edit else {
            return;
        };
        let kind = *kind;
        let value = field.text().trim().to_string();
        let selected = dlg.selected;
        let ok = match kind {
            EditKind::Name => self.library.rename_collection(selected, &value),
            EditKind::Query => self.library.update_collection(selected, &value, None),
        };
        if ok {
            self.save_library();
            if let Some(dlg) = &mut self.saved_dlg {
                dlg.edit = None;
                dlg.note = String::new();
            }
        } else {
            // Refused: keep editing, say why, change nothing.
            let note = match kind {
                EditKind::Name => i18n::t("saved.name_taken"),
                EditKind::Query => i18n::t("saved.query_empty"),
            };
            self.saved_note(note);
        }
    }

    pub(crate) fn saved_rect(w: f32, h: f32) -> Rect {
        let bw = 760.0f32.min(w - 40.0);
        let bh = 600.0f32.min(h - 40.0);
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(16.0), bw, bh)
    }

    fn saved_row_rect(r: Rect, visible_row: usize) -> Rect {
        Rect::new(
            r.left() + 16.0,
            r.top() + 96.0 + visible_row as f32 * SAVED_ROW_H,
            r.width() - 32.0,
            SAVED_ROW_H - 4.0,
        )
    }

    pub(crate) fn saved_button_rect(r: Rect, index: usize) -> Rect {
        let (row, col) = (index / 4, index % 4);
        let bw = (r.width() - 48.0 - 24.0) / 4.0;
        Rect::new(
            r.left() + 24.0 + col as f32 * (bw + 8.0),
            r.bottom() - 118.0 + row as f32 * 42.0,
            bw,
            34.0,
        )
    }

    pub(crate) fn saved_button_label(id: &str) -> String {
        match id {
            "open" => i18n::t("saved.open"),
            "rename" => i18n::t("saved.rename"),
            "query" => i18n::t("saved.edit_query"),
            "duplicate" => i18n::t("saved.duplicate"),
            "delete" => i18n::t("saved.delete"),
            "export-ms" => i18n::t("saved.export_ms"),
            "export-mac" => i18n::t("saved.export_mac"),
            _ => i18n::t("common.close"),
        }
    }

    /// Live result count for one collection against the current
    /// index, scope-filtered the same way opening it is.
    fn saved_result_count(&self, collection: &crabby_core::Collection) -> Option<usize> {
        let index = self.index.as_ref()?;
        let (_, total) = index.search_limit(&collection.query, 1);
        if collection.roots.is_empty() {
            return Some(total);
        }
        let (hits, _) = index.search_limit(&collection.query, usize::MAX.min(100_000));
        Some(
            hits.iter()
                .filter(|e| collection.roots.iter().any(|root| e.path.starts_with(root)))
                .count(),
        )
    }

    pub(crate) fn draw_saved_search_manager(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        w: f32,
        h: f32,
    ) {
        let Some(dlg) = &self.saved_dlg else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::saved_rect(w, h);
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
            &i18n::t("saved.title"),
            r.left() + 24.0,
            r.top() + 40.0,
            18.0,
            t.text,
        );
        let summary = i18n::tf(
            "common.items",
            &[(
                "count",
                &i18n::fmt_int(self.library.collections.len() as i64),
            )],
        );
        text.draw(
            p,
            &summary,
            r.left() + 24.0,
            r.top() + 64.0,
            12.5,
            t.text_muted,
        );
        if self.library.collections.is_empty() {
            text.draw(
                p,
                &text.fit(&i18n::t("saved.empty"), 13.0, r.width() - 48.0),
                r.left() + 24.0,
                r.top() + 124.0,
                13.0,
                t.text_muted,
            );
        }
        for visible_row in 0..SAVED_VISIBLE {
            let row = dlg.scroll + visible_row;
            let Some(collection) = self.library.collections.get(row) else {
                break;
            };
            let rect = Self::saved_row_rect(r, visible_row);
            if row == dlg.selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
                p.border(rect, 6.0, 1.0, t.accent);
            }
            let results = match self.saved_result_count(collection) {
                Some(count) => {
                    i18n::tf("saved.results", &[("count", &i18n::fmt_int(count as i64))])
                }
                None => i18n::t("saved.results_unknown"),
            };
            let rw = text.width(&results, 12.0);
            text.draw(
                p,
                &text.fit(&collection.name, 14.0, rect.width() - 32.0 - rw),
                rect.left() + 16.0,
                rect.top() + 20.0,
                14.0,
                t.text,
            );
            text.draw(
                p,
                &results,
                rect.right() - 16.0 - rw,
                rect.top() + 20.0,
                12.0,
                t.text_muted,
            );
            let scope = if collection.roots.is_empty() {
                i18n::t("saved.everywhere")
            } else {
                i18n::tf(
                    "saved.roots",
                    &[("count", &i18n::fmt_int(collection.roots.len() as i64))],
                )
            };
            let sub = format!("{} · {}", collection.query, scope);
            text.draw(
                p,
                &text.fit(&sub, 11.5, rect.width() - 32.0),
                rect.left() + 16.0,
                rect.top() + 40.0,
                11.5,
                t.text_muted,
            );
        }
        // Edit field (rename / query) above the buttons.
        if let Some((kind, field)) = &dlg.edit {
            let label = i18n::t(match kind {
                EditKind::Name => "saved.edit_name",
                EditKind::Query => "saved.edit_query_label",
            });
            text.draw(p, &label, r.left() + 24.0, r.bottom() - 140.0, 12.5, t.text);
            self.draw_field(
                p,
                text,
                Rect::new(
                    r.left() + 140.0,
                    r.bottom() - 162.0,
                    r.width() - 164.0,
                    36.0,
                ),
                field,
                true,
            );
        }
        let note = if dlg.confirm_delete {
            match self.saved_selected_collection() {
                Some(c) => i18n::tf("saved.confirm_delete", &[("name", &c.name)]),
                None => String::new(),
            }
        } else {
            dlg.note.clone()
        };
        if !note.is_empty() {
            let color = if dlg.confirm_delete {
                t.danger
            } else {
                t.text_muted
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
            let rect = Self::saved_button_rect(r, index);
            let armed = *id == "delete" && dlg.confirm_delete;
            let enabled = *id == "close" || !self.library.collections.is_empty();
            p.rounded_rect(rect, 6.0, if armed { t.danger } else { t.control });
            p.border(rect, 6.0, 1.0, t.border);
            let label = Self::saved_button_label(id);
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
        let hint = if dlg.edit.is_some() {
            i18n::t("saved.edit_hint")
        } else {
            i18n::t("saved.hint")
        };
        text.draw(
            p,
            &text.fit(&hint, 11.5, r.width() - 48.0),
            r.left() + 24.0,
            r.bottom() - 16.0,
            11.5,
            t.text_faint,
        );
    }

    /// Typed text goes to the rename/query edit field; without
    /// this route it leaked into type-ahead select behind the
    /// modal (keyboard-completeness audit, Explorer next9).
    pub(crate) fn saved_text(&mut self, s: &str) -> bool {
        if let Some(dlg) = &mut self.saved_dlg {
            if let Some((_, field)) = &mut dlg.edit {
                field.insert(s);
            }
            return true;
        }
        false
    }

    pub(crate) fn saved_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.saved_dlg.is_none() {
            return false;
        }
        let r = Self::saved_rect(w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.saved_dlg = None;
            return true;
        }
        for (index, id) in BUTTONS.iter().enumerate() {
            if Self::saved_button_rect(r, index).contains(pt) {
                self.saved_action(id);
                return true;
            }
        }
        let (scroll, selected) = self
            .saved_dlg
            .as_ref()
            .map(|d| (d.scroll, d.selected))
            .unwrap_or((0, 0));
        for visible_row in 0..SAVED_VISIBLE {
            if Self::saved_row_rect(r, visible_row).contains(pt) {
                let row = scroll + visible_row;
                if row < self.library.collections.len() {
                    if row == selected {
                        self.saved_action("open");
                    } else if let Some(dlg) = &mut self.saved_dlg {
                        dlg.selected = row;
                        dlg.confirm_delete = false;
                        dlg.edit = None;
                    }
                }
                return true;
            }
        }
        true
    }

    pub(crate) fn saved_key(&mut self, key: Key, mods: Modifiers) -> bool {
        let Some(dlg) = &self.saved_dlg else {
            return false;
        };
        if dlg.edit.is_some() {
            match key {
                Key::Escape => {
                    if let Some(dlg) = &mut self.saved_dlg {
                        dlg.edit = None;
                    }
                }
                Key::Enter => self.saved_apply_edit(),
                _ => {
                    if let Some(dlg) = &mut self.saved_dlg {
                        if let Some((_, field)) = &mut dlg.edit {
                            Self::edit_field_key(field, key, mods);
                        }
                    }
                }
            }
            return true;
        }
        match key {
            Key::Escape => self.saved_dlg = None,
            Key::Enter => self.saved_action("open"),
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                let count = self.library.collections.len();
                if count > 0 {
                    if mods.alt && matches!(key, Key::Up | Key::Down) {
                        let selected = self.saved_dlg.as_ref().map(|d| d.selected).unwrap_or(0);
                        let delta = if key == Key::Up { -1 } else { 1 };
                        if let Some(new_index) = self.library.move_collection(selected, delta) {
                            self.save_library();
                            if let Some(dlg) = &mut self.saved_dlg {
                                dlg.selected = new_index;
                                dlg.confirm_delete = false;
                                dlg.clamp(count);
                            }
                        }
                    } else if let Some(dlg) = &mut self.saved_dlg {
                        dlg.selected = match key {
                            Key::Up => dlg.selected.saturating_sub(1),
                            Key::Down => (dlg.selected + 1).min(count - 1),
                            Key::PageUp => dlg.selected.saturating_sub(SAVED_VISIBLE),
                            Key::PageDown => (dlg.selected + SAVED_VISIBLE).min(count - 1),
                            Key::Home => 0,
                            _ => count - 1,
                        };
                        dlg.confirm_delete = false;
                        dlg.clamp(count);
                    }
                }
            }
            Key::F(2) => self.saved_action("rename"),
            Key::Char('e' | 'E') => self.saved_action("query"),
            Key::Char('d' | 'D') => self.saved_action("duplicate"),
            Key::Delete => self.saved_action("delete"),
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_manager_edit_duplicate_export_delete() {
        let dir_path =
            std::env::temp_dir().join(format!("crabby-saved-mgr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir_path);
        std::fs::create_dir_all(&dir_path).unwrap();
        struct TempDir(PathBuf);
        impl TempDir {
            fn path(&self) -> &Path {
                &self.0
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDir(dir_path);
        let mut app = App::new();
        app.library_path = dir.path().join("library.toml");
        app.library.collections = vec![crabby_core::Collection::new(
            "Reports",
            "ext:pdf",
            Vec::new(),
        )];
        app.tab().current = dir.path().to_path_buf();
        app.open_saved_search_manager();
        // Duplicate lands below and selects the copy.
        app.saved_action("duplicate");
        assert_eq!(app.library.collections.len(), 2);
        assert_eq!(app.library.collections[1].name, "Reports copy");
        // Rename via edit field; duplicate name refuses.
        app.saved_action("rename");
        if let Some(dlg) = &mut app.saved_dlg {
            if let Some((_, field)) = &mut dlg.edit {
                field.set_text("Reports");
            }
        }
        app.saved_apply_edit();
        assert!(app.saved_dlg.as_ref().is_some_and(|d| d.edit.is_some()));
        if let Some(dlg) = &mut app.saved_dlg {
            if let Some((_, field)) = &mut dlg.edit {
                field.set_text("Quarterly");
            }
        }
        app.saved_apply_edit();
        assert_eq!(app.library.collections[1].name, "Quarterly");
        // Export writes a real .search-ms into the current folder.
        app.saved_action("export-ms");
        assert!(dir.path().join("Quarterly.search-ms").exists());
        // Delete is confirmation-gated.
        app.saved_action("delete");
        assert_eq!(app.library.collections.len(), 2);
        app.saved_action("delete");
        assert_eq!(app.library.collections.len(), 1);
        // Library persisted to the sidecar.
        let back = crabby_core::library::LibraryStore::load(&app.library_path).unwrap();
        assert_eq!(back.collections.len(), 1);
    }
}
