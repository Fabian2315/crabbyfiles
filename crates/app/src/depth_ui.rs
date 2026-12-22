//! Explorer depth dialogs: clipboard inspector and keyboard drag.
//!
//! Clipboard: copy/cut used to be invisible state — no surface
//! showed what effect was pending, which paths, whether they
//! still exist, or which wire formats other file managers would
//! be offered. The inspector reads the session's last file
//! clipboard (recorded by `set_clipboard_files` / paste) and
//! rebuilds the core `FileClipboardOffer` to list the exact
//! target vocabulary for this platform. Actions paste here
//! (through the transfer queue / link planner, like Ctrl+V),
//! copy plain paths, copy `file://` URIs, or clear (two-step).
//! It never claims to read another app's clipboard: the OS
//! clipboard is only read on an explicit paste request, so the
//! empty state says "nothing copied from CrabbyFiles yet".
//!
//! Keyboard drag: drag-and-drop was pointer-only. This dialog
//! is the keyboard/AT path over the same core `plan_drop`
//! validation the pointer drag uses: pick a destination folder
//! (visible subfolders, parent, current folder), cycle the
//! effect with Tab (copy / move / link), Enter drops through
//! `execute_drop_plan`, rejected items are counted before the
//! drop, Esc cancels and changes nothing.

use crate::*;

pub(crate) const CLIP_BUTTONS: [&str; 5] = ["paste", "paths", "uris", "clear", "close"];
pub(crate) const KBDRAG_BUTTONS: [&str; 3] = ["effect", "drop", "close"];
const CLIP_VISIBLE: usize = 7;
const KBDRAG_VISIBLE: usize = 7;

pub(crate) struct ClipDlg {
    pub note: String,
    pub confirm_clear: bool,
}

pub(crate) struct KbDragDlg {
    pub paths: Vec<PathBuf>,
    pub dests: Vec<PathBuf>,
    pub selected: usize,
    pub scroll: usize,
    pub effect: crabby_core::DropEffect,
}

impl KbDragDlg {
    fn clamp(&mut self) {
        if self.dests.is_empty() {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(self.dests.len() - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + KBDRAG_VISIBLE {
            self.scroll = self.selected + 1 - KBDRAG_VISIBLE;
        }
    }
    pub(crate) fn plan(&self) -> Option<crabby_core::DropPlan> {
        self.dests.get(self.selected).map(|dest| {
            crabby_core::drag_drop::plan_drop_with_effect(&self.paths, dest, self.effect)
        })
    }
}

fn platform() -> crabby_core::clipboard_formats::ClipboardPlatform {
    #[cfg(windows)]
    {
        crabby_core::clipboard_formats::ClipboardPlatform::Windows
    }
    #[cfg(target_os = "macos")]
    {
        crabby_core::clipboard_formats::ClipboardPlatform::MacOs
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        crabby_core::clipboard_formats::ClipboardPlatform::X11Wayland
    }
}

impl App {
    // ---- clipboard inspector -------------------------------------------

    pub(crate) fn open_clipboard_inspector(&mut self) {
        self.clip_dlg = Some(ClipDlg {
            note: String::new(),
            confirm_clear: false,
        });
        self.focus = Focus::None;
    }

    fn clip_offer(&self) -> Option<crabby_core::clipboard_formats::FileClipboardOffer> {
        self.last_clipboard.as_ref().map(|(paths, effect)| {
            crabby_core::clipboard_formats::FileClipboardOffer::new(paths, *effect)
        })
    }

    pub(crate) fn clip_button_label(id: &str) -> String {
        match id {
            "paste" => i18n::t("clip.paste_here"),
            "paths" => i18n::t("clip.copy_paths"),
            "uris" => i18n::t("clip.copy_uris"),
            "clear" => i18n::t("clip.clear"),
            _ => i18n::t("common.close"),
        }
    }

    pub(crate) fn clip_action(&mut self, id: &str, window: &mut dyn Window) {
        let Some((paths, effect)) = self.last_clipboard.clone() else {
            if id == "close" {
                self.clip_dlg = None;
            }
            return;
        };
        match id {
            "paste" => {
                self.clip_dlg = None;
                let dest_dir = self.tab_ref().current.clone();
                if effect == crabby_core::ClipboardEffect::Link {
                    let plan = crabby_core::drag_drop::plan_drop_with_effect(
                        &paths,
                        &dest_dir,
                        crabby_core::DropEffect::Link,
                    );
                    let status = self.execute_drop_plan(plan);
                    self.tab().status = status;
                } else {
                    let kind = if effect.is_cut() {
                        crabby_core::JobKind::Move
                    } else {
                        crabby_core::JobKind::Copy
                    };
                    self.submit_op(crabby_core::OpJob::new(kind, paths, dest_dir));
                    if effect.is_cut() {
                        // A cut pastes once; the inspector must not
                        // offer the same move again afterwards.
                        self.last_clipboard = None;
                    }
                }
            }
            "paths" => {
                let text = paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n");
                window.set_primary_text(text.clone());
                window.set_clipboard_text(text);
                if let Some(dlg) = &mut self.clip_dlg {
                    dlg.note = i18n::t("common.copied");
                    dlg.confirm_clear = false;
                }
            }
            "uris" => {
                let text = crabby_core::clipboard_formats::encode_uri_list(&paths);
                window.set_primary_text(text.clone());
                window.set_clipboard_text(text);
                if let Some(dlg) = &mut self.clip_dlg {
                    dlg.note = i18n::t("common.copied");
                    dlg.confirm_clear = false;
                }
            }
            "clear" => {
                let armed = self.clip_dlg.as_ref().is_some_and(|d| d.confirm_clear);
                if !armed {
                    if let Some(dlg) = &mut self.clip_dlg {
                        dlg.confirm_clear = true;
                    }
                    return;
                }
                window.set_clipboard_text(String::new());
                window.set_primary_text(String::new());
                self.last_clipboard = None;
                if let Some(dlg) = &mut self.clip_dlg {
                    dlg.confirm_clear = false;
                    dlg.note = i18n::t("clip.cleared");
                }
            }
            _ => self.clip_dlg = None,
        }
    }

    pub(crate) fn clip_rect(w: f32, h: f32) -> Rect {
        let bw = 680.0f32.min(w - 40.0);
        let bh = 520.0f32.min(h - 40.0);
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(16.0), bw, bh)
    }

    pub(crate) fn clip_button_rect(r: Rect, index: usize) -> Rect {
        let bw = (r.width() - 48.0 - 32.0) / 5.0;
        Rect::new(
            r.left() + 24.0 + index as f32 * (bw + 8.0),
            r.bottom() - 84.0,
            bw,
            34.0,
        )
    }

    pub(crate) fn draw_clipboard_inspector(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        w: f32,
        h: f32,
    ) {
        let Some(dlg) = &self.clip_dlg else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::clip_rect(w, h);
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
            &i18n::t("clip.title"),
            r.left() + 24.0,
            r.top() + 40.0,
            18.0,
            t.text,
        );
        let mut y = r.top() + 70.0;
        match self.clip_offer() {
            None => {
                text.draw(
                    p,
                    &text.fit(&i18n::t("clip.empty"), 13.0, r.width() - 48.0),
                    r.left() + 24.0,
                    y + 20.0,
                    13.0,
                    t.text_muted,
                );
            }
            Some(offer) => {
                let effect = i18n::t(match offer.effect {
                    crabby_core::ClipboardEffect::Copy => "clip.effect_copy",
                    crabby_core::ClipboardEffect::Move => "clip.effect_cut",
                    crabby_core::ClipboardEffect::Link => "clip.effect_link",
                });
                let mut total: u64 = 0;
                let mut missing = 0usize;
                for path in &offer.paths {
                    match std::fs::symlink_metadata(path) {
                        Ok(meta) if meta.is_file() => total += meta.len(),
                        Ok(_) => {}
                        Err(_) => missing += 1,
                    }
                }
                let summary = i18n::tf(
                    "clip.summary",
                    &[
                        ("effect", &effect),
                        ("count", &i18n::fmt_int(offer.paths.len() as i64)),
                        ("size", &i18n::fmt_size(total)),
                        ("missing", &i18n::fmt_int(missing as i64)),
                    ],
                );
                text.draw(
                    p,
                    &text.fit(&summary, 13.5, r.width() - 48.0),
                    r.left() + 24.0,
                    y,
                    13.5,
                    t.text,
                );
                y += 26.0;
                let formats = offer.target_names(platform()).join(", ");
                text.draw(
                    p,
                    &text.fit(
                        &i18n::tf("clip.formats", &[("formats", &formats)]),
                        12.0,
                        r.width() - 48.0,
                    ),
                    r.left() + 24.0,
                    y,
                    12.0,
                    t.text_muted,
                );
                y += 18.0;
                for path in offer.paths.iter().take(CLIP_VISIBLE) {
                    let row = Rect::new(r.left() + 16.0, y, r.width() - 32.0, 38.0);
                    p.rounded_rect(row, 6.0, t.background);
                    p.border(row, 6.0, 1.0, t.border);
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.display().to_string());
                    let exists = std::fs::symlink_metadata(path).is_ok();
                    text.draw(
                        p,
                        &text.fit(&name, 13.5, row.width() - 120.0),
                        row.left() + 14.0,
                        row.top() + 17.0,
                        13.5,
                        t.text,
                    );
                    if !exists {
                        let label = i18n::t("clip.missing");
                        text.draw(
                            p,
                            &label,
                            row.right() - 14.0 - text.width(&label, 12.0),
                            row.top() + 17.0,
                            12.0,
                            t.danger,
                        );
                    }
                    text.draw(
                        p,
                        &text.fit(&path.display().to_string(), 11.5, row.width() - 28.0),
                        row.left() + 14.0,
                        row.top() + 33.0,
                        11.5,
                        t.text_muted,
                    );
                    y += 44.0;
                }
                if offer.paths.len() > CLIP_VISIBLE {
                    text.draw(
                        p,
                        &i18n::tf(
                            "common.more",
                            &[(
                                "count",
                                &i18n::fmt_int((offer.paths.len() - CLIP_VISIBLE) as i64),
                            )],
                        ),
                        r.left() + 24.0,
                        y + 6.0,
                        12.0,
                        t.text_muted,
                    );
                }
            }
        }
        if !dlg.note.is_empty() {
            text.draw(
                p,
                &text.fit(&dlg.note, 12.0, r.width() - 48.0),
                r.left() + 24.0,
                r.bottom() - 96.0,
                12.0,
                t.text_muted,
            );
        }
        for (index, id) in CLIP_BUTTONS.iter().enumerate() {
            let rect = Self::clip_button_rect(r, index);
            let armed = *id == "clear" && dlg.confirm_clear;
            let enabled = self.last_clipboard.is_some() || *id == "close";
            p.rounded_rect(rect, 6.0, if armed { t.danger } else { t.control });
            p.border(rect, 6.0, 1.0, t.border);
            let label = Self::clip_button_label(id);
            let fitted = text.fit(&label, 12.5, rect.width() - 12.0);
            text.draw(
                p,
                &fitted,
                rect.center().x - text.width(&fitted, 12.5) / 2.0,
                rect.center().y + 4.5,
                12.5,
                if armed {
                    t.accent_text
                } else if enabled {
                    t.text
                } else {
                    t.text_faint
                },
            );
        }
        text.draw(
            p,
            &text.fit(&i18n::t("clip.hint"), 11.5, r.width() - 48.0),
            r.left() + 24.0,
            r.bottom() - 20.0,
            11.5,
            t.text_faint,
        );
    }

    pub(crate) fn clip_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        if self.clip_dlg.is_none() {
            return false;
        }
        let r = Self::clip_rect(w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.clip_dlg = None;
            return true;
        }
        for (index, id) in CLIP_BUTTONS.iter().enumerate() {
            if Self::clip_button_rect(r, index).contains(pt) {
                self.clip_action(id, window);
                return true;
            }
        }
        true
    }

    pub(crate) fn clip_key(&mut self, key: Key, window: &mut dyn Window) -> bool {
        if self.clip_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => self.clip_dlg = None,
            Key::Char('p' | 'P') | Key::Enter => self.clip_action("paste", window),
            Key::Char('c' | 'C') => self.clip_action("paths", window),
            Key::Char('u' | 'U') => self.clip_action("uris", window),
            Key::Char('x' | 'X') => self.clip_action("clear", window),
            _ => {}
        }
        true
    }

    // ---- keyboard drag ---------------------------------------------------

    pub(crate) fn open_keyboard_drag(&mut self) {
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if paths.is_empty() {
            self.tab().status = i18n::t("dragkb.no_dest");
            return;
        }
        let current = self.tab_ref().current.clone();
        let mut dests: Vec<PathBuf> = Vec::new();
        if let Some(parent) = current.parent() {
            dests.push(parent.to_path_buf());
        }
        dests.push(current.clone());
        // Visible subfolders in list order (the same destinations
        // a pointer drag can hover), excluding the dragged items.
        let mut subs: Vec<PathBuf> = self
            .tab_ref()
            .visible
            .iter()
            .filter_map(|&i| self.tab_ref().entries.get(i))
            .filter(|e| e.is_dir && !paths.contains(&e.path))
            .map(|e| e.path.clone())
            .collect();
        subs.dedup();
        dests.extend(subs);
        dests.dedup();
        self.kb_drag = Some(KbDragDlg {
            paths,
            dests,
            selected: 0,
            scroll: 0,
            effect: crabby_core::DropEffect::Move,
        });
        self.focus = Focus::None;
    }

    pub(crate) fn kb_drag_button_label(&self, id: &str) -> String {
        match id {
            "effect" => i18n::tf("dragkb.effect", &[("effect", &self.kb_drag_effect_label())]),
            "drop" => i18n::t("dragkb.move"),
            _ => i18n::t("common.close"),
        }
    }

    pub(crate) fn kb_drag_effect_label(&self) -> String {
        let effect = self
            .kb_drag
            .as_ref()
            .map(|d| d.effect)
            .unwrap_or(crabby_core::DropEffect::Move);
        i18n::t(match effect {
            crabby_core::DropEffect::Copy => "dragkb.copy",
            crabby_core::DropEffect::Link => "dragkb.link",
            _ => "dragkb.move",
        })
    }

    pub(crate) fn kb_drag_action(&mut self, id: &str) {
        match id {
            "effect" => {
                if let Some(dlg) = &mut self.kb_drag {
                    dlg.effect = match dlg.effect {
                        crabby_core::DropEffect::Move => crabby_core::DropEffect::Copy,
                        crabby_core::DropEffect::Copy => crabby_core::DropEffect::Link,
                        _ => crabby_core::DropEffect::Move,
                    };
                }
            }
            "drop" => {
                let plan = self.kb_drag.as_ref().and_then(|d| d.plan());
                self.kb_drag = None;
                if let Some(plan) = plan {
                    let status = self.execute_drop_plan(plan);
                    self.tab().status = status;
                }
            }
            _ => self.kb_drag = None,
        }
    }

    pub(crate) fn kb_drag_rect(w: f32, h: f32) -> Rect {
        let bw = 640.0f32.min(w - 40.0);
        let bh = 540.0f32.min(h - 40.0);
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(16.0), bw, bh)
    }

    pub(crate) fn kb_drag_row_rect(r: Rect, visible_row: usize) -> Rect {
        Rect::new(
            r.left() + 16.0,
            r.top() + 118.0 + visible_row as f32 * 44.0,
            r.width() - 32.0,
            40.0,
        )
    }

    pub(crate) fn kb_drag_button_rect(r: Rect, index: usize) -> Rect {
        // Effect (wide) / Drop / Close.
        match index {
            0 => Rect::new(
                r.left() + 24.0,
                r.bottom() - 84.0,
                r.width() - 48.0 - 208.0,
                34.0,
            ),
            1 => Rect::new(r.right() - 24.0 - 196.0, r.bottom() - 84.0, 92.0, 34.0),
            _ => Rect::new(r.right() - 24.0 - 96.0, r.bottom() - 84.0, 96.0, 34.0),
        }
    }

    pub(crate) fn draw_keyboard_drag(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.kb_drag else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::kb_drag_rect(w, h);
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
            &i18n::t("dragkb.title"),
            r.left() + 24.0,
            r.top() + 40.0,
            18.0,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &i18n::tf(
                    "dragkb.summary",
                    &[("count", &i18n::fmt_int(dlg.paths.len() as i64))],
                ),
                13.0,
                r.width() - 48.0,
            ),
            r.left() + 24.0,
            r.top() + 66.0,
            13.0,
            t.text_muted,
        );
        if let Some(plan) = dlg.plan() {
            text.draw(
                p,
                &text.fit(&plan.describe(), 13.5, r.width() - 48.0),
                r.left() + 24.0,
                r.top() + 92.0,
                13.5,
                t.text,
            );
            if !plan.rejected.is_empty() {
                text.draw(
                    p,
                    &text.fit(
                        &i18n::tf(
                            "dragkb.rejected",
                            &[("count", &i18n::fmt_int(plan.rejected.len() as i64))],
                        ),
                        12.0,
                        r.width() - 48.0,
                    ),
                    r.left() + 24.0,
                    r.bottom() - 96.0,
                    12.0,
                    t.danger,
                );
            }
        }
        if dlg.dests.is_empty() {
            text.draw(
                p,
                &text.fit(&i18n::t("dragkb.no_dest"), 13.0, r.width() - 48.0),
                r.left() + 24.0,
                r.top() + 140.0,
                13.0,
                t.text_muted,
            );
        }
        for visible_row in 0..KBDRAG_VISIBLE {
            let row = dlg.scroll + visible_row;
            let Some(dest) = dlg.dests.get(row) else {
                break;
            };
            let rect = Self::kb_drag_row_rect(r, visible_row);
            if row == dlg.selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
                p.border(rect, 6.0, 1.0, t.accent);
            }
            let name = dest
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| dest.display().to_string());
            text.draw(
                p,
                &text.fit(&name, 14.0, rect.width() - 28.0),
                rect.left() + 14.0,
                rect.top() + 17.0,
                14.0,
                t.text,
            );
            text.draw(
                p,
                &text.fit(&dest.display().to_string(), 11.5, rect.width() - 28.0),
                rect.left() + 14.0,
                rect.top() + 34.0,
                11.5,
                t.text_muted,
            );
        }
        for (index, id) in KBDRAG_BUTTONS.iter().enumerate() {
            let rect = Self::kb_drag_button_rect(r, index);
            let primary = *id == "drop";
            p.rounded_rect(rect, 6.0, if primary { t.accent } else { t.control });
            p.border(rect, 6.0, 1.0, t.border);
            let label = if *id == "drop" {
                self.kb_drag_effect_label()
            } else {
                self.kb_drag_button_label(id)
            };
            let fitted = text.fit(&label, 12.5, rect.width() - 12.0);
            text.draw(
                p,
                &fitted,
                rect.center().x - text.width(&fitted, 12.5) / 2.0,
                rect.center().y + 4.5,
                12.5,
                if primary { t.accent_text } else { t.text },
            );
        }
        text.draw(
            p,
            &text.fit(&i18n::t("dragkb.hint"), 11.5, r.width() - 48.0),
            r.left() + 24.0,
            r.bottom() - 20.0,
            11.5,
            t.text_faint,
        );
    }

    pub(crate) fn kb_drag_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(dlg) = &self.kb_drag else {
            return false;
        };
        let r = Self::kb_drag_rect(w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.kb_drag = None;
            return true;
        }
        for (index, id) in KBDRAG_BUTTONS.iter().enumerate() {
            if Self::kb_drag_button_rect(r, index).contains(pt) {
                self.kb_drag_action(id);
                return true;
            }
        }
        let (scroll, count) = (dlg.scroll, dlg.dests.len());
        for visible_row in 0..KBDRAG_VISIBLE {
            if Self::kb_drag_row_rect(r, visible_row).contains(pt) {
                let row = scroll + visible_row;
                if row < count {
                    if let Some(dlg) = &mut self.kb_drag {
                        dlg.selected = row;
                        dlg.clamp();
                    }
                }
                return true;
            }
        }
        true
    }

    pub(crate) fn kb_drag_key(&mut self, key: Key, _mods: Modifiers) -> bool {
        if self.kb_drag.is_none() {
            return false;
        }
        match key {
            Key::Escape => self.kb_drag = None,
            Key::Enter => self.kb_drag_action("drop"),
            Key::Tab => self.kb_drag_action("effect"),
            Key::Char('c' | 'C') => {
                if let Some(dlg) = &mut self.kb_drag {
                    dlg.effect = crabby_core::DropEffect::Copy;
                }
            }
            Key::Char('m' | 'M') => {
                if let Some(dlg) = &mut self.kb_drag {
                    dlg.effect = crabby_core::DropEffect::Move;
                }
            }
            Key::Char('l' | 'L') => {
                if let Some(dlg) = &mut self.kb_drag {
                    dlg.effect = crabby_core::DropEffect::Link;
                }
            }
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                if let Some(dlg) = &mut self.kb_drag {
                    let count = dlg.dests.len();
                    if count > 0 {
                        dlg.selected = match key {
                            Key::Up => dlg.selected.saturating_sub(1),
                            Key::Down => (dlg.selected + 1).min(count - 1),
                            Key::PageUp => dlg.selected.saturating_sub(KBDRAG_VISIBLE),
                            Key::PageDown => (dlg.selected + KBDRAG_VISIBLE).min(count - 1),
                            Key::Home => 0,
                            _ => count - 1,
                        };
                        dlg.clamp();
                    }
                }
            }
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeWindow {
        clipboard: String,
    }
    impl Window for FakeWindow {
        fn next_event(&mut self, _timeout: std::time::Duration) -> Option<Event> {
            None
        }
        fn present(&mut self, _fb: &[u32], _w: u32, _h: u32) {}
        fn set_title(&mut self, _title: &str) {}
        fn size(&self) -> (u32, u32) {
            (1180, 760)
        }
        fn set_clipboard_text(&mut self, text: String) {
            self.clipboard = text;
        }
    }

    #[test]
    fn clipboard_inspector_copy_and_clear_confirm() {
        let mut app = App::new();
        let mut window = FakeWindow {
            clipboard: String::new(),
        };
        app.last_clipboard = Some((
            vec![PathBuf::from("/tmp/a b.txt"), PathBuf::from("/tmp/c.txt")],
            crabby_core::ClipboardEffect::Copy,
        ));
        app.open_clipboard_inspector();
        // Copy paths writes plain paths; URIs are percent-encoded.
        app.clip_action("paths", &mut window);
        assert_eq!(window.clipboard, "/tmp/a b.txt\n/tmp/c.txt");
        app.clip_action("uris", &mut window);
        assert!(window.clipboard.contains("file:///tmp/a%20b.txt"));
        // Clear is two-step.
        app.clip_action("clear", &mut window);
        assert!(app.last_clipboard.is_some());
        app.clip_action("clear", &mut window);
        assert!(app.last_clipboard.is_none());
        assert_eq!(window.clipboard, "");
        assert!(app.clip_key(Key::Escape, &mut window));
        assert!(app.clip_dlg.is_none());
    }

    #[test]
    fn keyboard_drag_cycles_effect_and_plans() {
        let mut app = App::new();
        app.kb_drag = Some(KbDragDlg {
            paths: vec![PathBuf::from("/tmp/src/file.txt")],
            dests: vec![PathBuf::from("/tmp/src"), PathBuf::from("/tmp/dst")],
            selected: 1,
            scroll: 0,
            effect: crabby_core::DropEffect::Move,
        });
        let plan = app.kb_drag.as_ref().unwrap().plan().unwrap();
        assert!(plan.is_legal());
        assert_eq!(plan.effect, crabby_core::DropEffect::Move);
        app.kb_drag_action("effect");
        assert_eq!(
            app.kb_drag.as_ref().unwrap().effect,
            crabby_core::DropEffect::Copy
        );
        // Same-folder move rejects, copy is legal (Explorer rules).
        if let Some(dlg) = &mut app.kb_drag {
            dlg.selected = 0;
            dlg.effect = crabby_core::DropEffect::Move;
        }
        let plan = app.kb_drag.as_ref().unwrap().plan().unwrap();
        assert!(!plan.is_legal());
        assert_eq!(plan.rejected.len(), 1);
        assert!(app.kb_drag_key(Key::Escape, Modifiers::NONE));
        assert!(app.kb_drag.is_none());
    }
}
