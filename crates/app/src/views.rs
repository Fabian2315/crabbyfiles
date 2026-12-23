//! Column (Miller) view, gallery view (large preview + filmstrip), and
//! rendering/input for the embedded terminal pane (`terminal.rs`).
//! Std-only, on our own crates.

use crate::terminal::{CELL_H, FONT_SIZE, TERM_H, TERM_HEADER_H};
use crate::*;
use render::image::decode_image;
use render::Image;
use std::collections::HashMap;

pub(crate) const COL_W: f32 = 248.0;
pub(crate) const COL_ROW_H: f32 = 30.0;
pub(crate) const PREVIEW_COL_W: f32 = 304.0;
pub(crate) const FILM_H: f32 = 122.0;
pub(crate) const TILE_W: f32 = 98.0;

/// One Miller column: a directory and its (sorted, filtered) entries.
pub(crate) struct Column {
    pub dir: PathBuf,
    pub entries: Vec<Entry>,
    pub scroll: f32,
}

/// Ancestor chain from the filesystem root down to `path` itself:
/// `/`, `/home`, `/home/user`, … — the columns of Miller view.
pub(crate) fn ancestor_chain(path: &Path) -> Vec<PathBuf> {
    let mut chain: Vec<PathBuf> = path.ancestors().map(|p| p.to_path_buf()).collect();
    chain.reverse();
    if chain.is_empty() {
        chain.push(path.to_path_buf());
    }
    chain
}

/// Decode + downscale an image entry. Runs on thumbnail worker
/// threads, never on the UI thread.
pub(crate) fn load_image_thumb(entry: &Entry, max_w: u32, max_h: u32) -> Option<Image> {
    if entry.is_dir || !is_image_ext(&entry.extension) || entry.size > 64 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(&entry.path).ok()?;
    let img = decode_image(&bytes).ok()?;
    Some(img.thumbnail(max_w, max_h))
}

pub(crate) fn is_image_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "ppm" | "pgm" | "pnm" | "pdf"
    )
}

/// Draw one terminal image placement (sixel native pixels or
/// a kitty cell box) with nearest-neighbour sampling,
/// run-length merged per destination row and clipped to the
/// pane, so sampling work is bounded by the visible area
/// however large the declared display box is.
#[allow(clippy::too_many_arguments)]
fn draw_term_image(
    p: &mut Painter,
    ix: f32,
    iy: f32,
    dest_w: f32,
    dest_h: f32,
    width: usize,
    height: usize,
    pixels: &[Option<Color>],
    clip: Rect,
) {
    if width == 0 || height == 0 || dest_w <= 0.0 || dest_h <= 0.0 {
        return;
    }
    let x0 = ix.floor().max(clip.left().floor()) as i32;
    let x1 = (ix + dest_w).ceil().min(clip.right().ceil()) as i32;
    let y0 = iy.floor().max(clip.top().floor()) as i32;
    let y1 = (iy + dest_h).ceil().min(clip.bottom().ceil()) as i32;
    let src = |dx: i32, dy: i32| -> Option<Color> {
        let sx = (((dx as f32 - ix) / dest_w) * width as f32)
            .floor()
            .clamp(0.0, (width - 1) as f32) as usize;
        let sy = (((dy as f32 - iy) / dest_h) * height as f32)
            .floor()
            .clamp(0.0, (height - 1) as f32) as usize;
        pixels.get(sy * width + sx).copied().flatten()
    };
    for dy in y0..y1 {
        let mut dx = x0;
        while dx < x1 {
            let Some(color) = src(dx, dy) else {
                dx += 1;
                continue;
            };
            let start = dx;
            while dx < x1 && src(dx, dy) == Some(color) {
                dx += 1;
            }
            p.fill_rect(
                Rect::new(start as f32, dy as f32, (dx - start) as f32, 1.0),
                color,
            );
        }
    }
}

/// Thumbnail area inside a grid cell: wide enough to read as a
/// picture (not an icon), short enough that name + marks still fit
/// at compact density. Pure so the layout is unit-testable.
pub(crate) fn grid_thumb_rect(cell: Rect, cell_h: f32) -> Rect {
    let thumb_h = (cell_h - 44.0).clamp(44.0, 68.0);
    let thumb_w = (cell.width() - 16.0).clamp(48.0, 92.0);
    Rect::new(
        cell.center().x - thumb_w / 2.0,
        cell.top() + 6.0,
        thumb_w,
        thumb_h,
    )
}

/// First filmstrip index so `sel` is roughly centered and the strip
/// never scrolls past either end.
pub(crate) fn strip_first(sel: usize, count: usize, avail_w: f32) -> usize {
    let fit = ((avail_w - 16.0) / TILE_W).floor().max(1.0) as usize;
    if count <= fit {
        return 0;
    }
    sel.saturating_sub(fit / 2).min(count - fit)
}

impl App {
    pub(crate) fn is_grid(&self) -> bool {
        self.view == ViewMode::Grid
    }

    /// Switch the file view; optionally persist to settings.
    pub(crate) fn apply_view(&mut self, mode: ViewMode, persist: bool) {
        self.view = mode;
        self.tab().scroll = 0.0;
        match mode {
            ViewMode::Columns => self.sync_columns(),
            ViewMode::Gallery => {
                if self.selected_entries().is_empty() {
                    if let Some(entry) = self.visible_entry(0).cloned() {
                        self.tab().selected = HashSet::from([entry.path]);
                        self.tab().anchor = Some(0);
                    }
                }
            }
            _ => {}
        }
        self.tab().status = i18n::tf("view.status", &[("view", &mode.label())]);
        if persist {
            self.save_settings();
        }
    }

    pub(crate) fn set_view(&mut self, mode: ViewMode) {
        self.apply_view(mode, true);
    }

    // ---- column (Miller) view -------------------------------------------

    /// Rebuild columns from the ancestor chain of the current folder.
    /// The deepest column mirrors the tab's visible entries (search
    /// filter included); ancestors are listed fresh, honoring the
    /// hidden-files toggle and sort. Per-directory scroll is kept.
    pub(crate) fn sync_columns(&mut self) {
        if self.view != ViewMode::Columns {
            return;
        }
        let current = self.tab_ref().current.clone();
        let old_scroll: HashMap<PathBuf, f32> = self
            .columns
            .iter()
            .map(|c| (c.dir.clone(), c.scroll))
            .collect();
        let chain = ancestor_chain(&current);
        let mut columns = Vec::with_capacity(chain.len());
        for (i, dir) in chain.iter().enumerate() {
            let entries = if i + 1 == chain.len() {
                self.tab_ref()
                    .visible
                    .iter()
                    .filter_map(|&vi| self.tab_ref().entries.get(vi).cloned())
                    .collect()
            } else {
                match list_directory(dir) {
                    Ok(mut listing) => {
                        sort_entries_spec(&mut listing.entries, &self.sort_spec.clone());
                        listing
                            .entries
                            .into_iter()
                            .filter(|e| self.show_hidden || !e.is_hidden)
                            .collect()
                    }
                    Err(_) => Vec::new(),
                }
            };
            columns.push(Column {
                scroll: old_scroll.get(dir).copied().unwrap_or(0.0),
                dir: dir.clone(),
                entries,
            });
        }
        self.columns = columns;
        // Ancestor columns are listed outside the loader, so
        // scan their child folders' customization once each
        // (the deepest column was scanned on load completion).
        let ancestors: Vec<(PathBuf, Vec<PathBuf>)> = self
            .columns
            .iter()
            .take(self.columns.len().saturating_sub(1))
            .filter(|col| !self.folder_custom_scanned.contains(&col.dir))
            .map(|col| {
                (
                    col.dir.clone(),
                    col.entries
                        .iter()
                        .filter(|e| e.is_dir)
                        .map(|e| e.path.clone())
                        .collect(),
                )
            })
            .collect();
        for (dir, child_dirs) in ancestors {
            self.refresh_folder_custom_cache(&dir, &child_dirs);
        }
    }

    fn content_rect(&self, w: f32, h: f32) -> Rect {
        let top = content_top();
        Rect::new(
            self.content_left(w),
            top,
            self.content_right(w) - self.content_left(w),
            (h - STATUS_H - self.terminal.height() - top).max(0.0),
        )
    }

    /// Visible column rects (index into `self.columns`) plus the
    /// optional preview column rect, fitted from the right so the
    /// deepest columns are always on screen.
    pub(crate) fn column_layout(&self, w: f32, h: f32) -> (Vec<(usize, Rect)>, Option<Rect>) {
        let area = self.content_rect(w, h);
        let show_preview = self.selected_entries().len() == 1 && !self.selected_entries()[0].is_dir;
        let mut widths: Vec<f32> = self.columns.iter().map(|_| COL_W).collect();
        if show_preview {
            widths.push(PREVIEW_COL_W);
        }
        // Fit from the right.
        let mut start = widths.len();
        let mut used = 0.0;
        while start > 0 && used + widths[start - 1] <= area.width() {
            used += widths[start - 1];
            start -= 1;
        }
        if start == widths.len() && !widths.is_empty() {
            start = widths.len() - 1; // always show at least the last
        }
        let mut x = area.left();
        let mut cols = Vec::new();
        let mut preview = None;
        for i in start..widths.len() {
            let rect = Rect::new(x, area.top(), widths[i], area.height());
            if i < self.columns.len() {
                cols.push((i, rect));
            } else {
                preview = Some(rect);
            }
            x += widths[i];
        }
        (cols, preview)
    }

    pub(crate) fn draw_columns(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let t = &self.theme;
        let (cols, preview) = self.column_layout(w, h);
        let current = self.tab_ref().current.clone();
        for (ci, rect) in &cols {
            let col = &self.columns[*ci];
            let is_current = col.dir == current;
            // Header
            p.fill_rect(
                Rect::new(rect.left(), rect.top(), rect.width(), 30.0),
                if is_current {
                    t.surface_selected
                } else {
                    t.surface_hover
                },
            );
            let title = col
                .dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| col.dir.display().to_string());
            crate::icons::entry(
                p,
                Rect::new(rect.left() + 10.0, rect.top() + 5.0, 20.0, 20.0),
                crabby_core::Kind::Folder,
                true,
                t,
            );
            text.draw(
                p,
                &text.fit(&title, 12.5, rect.width() - 110.0),
                rect.left() + 36.0,
                rect.top() + 20.0,
                12.5,
                if is_current { t.accent } else { t.text_muted },
            );
            // Item-count pill on the header's trailing edge.
            let count = col.entries.len().to_string();
            let pill_w = text.width(&count, 11.0) + 18.0;
            let pill = Rect::new(rect.right() - pill_w - 10.0, rect.top() + 5.0, pill_w, 20.0);
            p.rounded_rect(pill, 10.0, if is_current { t.accent } else { t.control });
            text.draw(
                p,
                &count,
                pill.center().x - text.width(&count, 11.0) / 2.0,
                pill.center().y + 4.0,
                11.0,
                if is_current {
                    t.accent_text
                } else {
                    t.text_muted
                },
            );
            if is_current {
                p.fill_rect(
                    Rect::new(rect.left(), rect.top(), rect.width(), 3.0),
                    t.accent,
                );
            }
            p.fill_rect(
                Rect::new(rect.right() - 1.0, rect.top(), 1.0, rect.height()),
                t.border,
            );
            // Rows
            let body = Rect::new(
                rect.left(),
                rect.top() + 30.0,
                rect.width(),
                rect.height() - 30.0,
            );
            p.push_clip(body);
            let next_dir = self.columns.get(ci + 1).map(|c| &c.dir);
            // Virtualized window (core viewport): O(visible) paint
            // for huge columns, clamped scroll, overscan rows.
            let window = Viewport::new(col.entries.len(), 1, COL_ROW_H, body.height())
                .visible_window(col.scroll);
            for ri in window.items.clone() {
                let entry = &col.entries[ri];
                let y = body.top() + ri as f32 * COL_ROW_H - window.scroll;
                let on_path = next_dir == Some(&entry.path);
                let selected = is_current && self.tab_ref().selected.contains(&entry.path);
                let row = Rect::new(
                    rect.left() + 4.0,
                    y + 2.0,
                    rect.width() - 8.0,
                    COL_ROW_H - 4.0,
                );
                if selected || on_path {
                    p.fill_rect(
                        row,
                        if selected {
                            t.surface_selected
                        } else {
                            t.surface_hover
                        },
                    );
                } else {
                    self.draw_hover(
                        p,
                        row,
                        6.0,
                        format!("col-row:{}", entry.path.display()),
                        row.contains(self.hover),
                    );
                }
                crate::icons::entry(
                    p,
                    Rect::new(rect.left() + 12.0, y + 5.0, 20.0, 20.0),
                    entry.kind,
                    entry.is_dir,
                    t,
                );
                if self.rename.as_ref().map(|(p, _)| p) == Some(&entry.path) && is_current {
                    let field = &self.rename.as_ref().unwrap().1;
                    self.draw_field(
                        p,
                        text,
                        Rect::new(rect.left() + 38.0, y + 1.0, rect.width() - 48.0, 28.0),
                        field,
                        true,
                    );
                } else {
                    let fitted =
                        text.fit(&self.entry_display_name(entry), 13.0, rect.width() - 76.0);
                    let name_w = text.width(&fitted, 13.0);
                    text.draw(p, &fitted, rect.left() + 40.0, y + 20.0, 13.0, t.text);
                    let used = self.draw_entry_marks(
                        p,
                        text,
                        entry,
                        rect.left() + 46.0 + name_w,
                        y + 15.0,
                    );
                    self.draw_git_badge(
                        p,
                        text,
                        entry,
                        rect.left() + 50.0 + name_w + used,
                        y + 15.0,
                    );
                }
                if entry.is_dir {
                    crate::icons::glyph(
                        p,
                        Rect::new(rect.right() - 24.0, y + 7.0, 14.0, 14.0),
                        crate::icons::Glyph::ChevronRight,
                        t.text_faint,
                    );
                }
            }
            p.pop_clip();
            // Scrollbar (core viewport thumb geometry: minimum
            // grabbable size even at 100k rows)
            let total = col.entries.len() as f32 * COL_ROW_H;
            if total > body.height() {
                let vp = Viewport::new(col.entries.len(), 1, COL_ROW_H, body.height());
                let (thumb_h, thumb_off) = vp.scrollbar_thumb(col.scroll, body.height());
                let thumb_y = body.top() + thumb_off;
                p.rounded_rect(
                    Rect::new(rect.right() - 7.0, thumb_y, 4.0, thumb_h),
                    2.0,
                    t.text_muted.with_alpha(120),
                );
            }
        }
        // Empty deepest column reads as a state, not a blank pane.
        if let Some((_, rect)) = cols.last() {
            if self.columns.last().is_some_and(|c| c.entries.is_empty()) {
                let label = i18n::t("common.empty_folder");
                let lw = text.width(&label, 13.0);
                crate::icons::entry(
                    p,
                    Rect::new(rect.center().x - 24.0, rect.top() + 84.0, 48.0, 48.0),
                    crabby_core::Kind::Folder,
                    true,
                    t,
                );
                text.draw(
                    p,
                    &label,
                    rect.center().x - lw / 2.0,
                    rect.top() + 156.0,
                    13.0,
                    t.text_muted,
                );
            }
        }
        // Ancestor columns scrolled off the left: say so, with a
        // count, instead of silently starting mid-path.
        if let Some((first_idx, rect)) = cols.first() {
            if *first_idx > 0 {
                let label = i18n::tf(
                    "columns.more",
                    &[("count", &i18n::fmt_int(*first_idx as i64))],
                );
                let pill_w = text.width(&label, 11.5) + 24.0;
                let pill = Rect::new(rect.left() + 10.0, rect.bottom() - 38.0, pill_w, 26.0);
                p.rounded_rect(pill, 13.0, t.dialog_surface());
                p.border(pill, 13.0, 1.0, t.border);
                text.draw(
                    p,
                    &label,
                    pill.center().x - text.width(&label, 11.5) / 2.0,
                    pill.center().y + 4.0,
                    11.5,
                    t.text,
                );
            }
        }
        if let Some(rect) = preview {
            self.draw_preview_column(p, text, rect);
        }
    }

    fn draw_preview_column(&self, p: &mut Painter, text: &TextRenderer, rect: Rect) {
        let t = &self.theme;
        self.ensure_preview();
        p.fill_rect(rect, t.surface);
        p.fill_rect(
            Rect::new(rect.left(), rect.top(), 1.0, rect.height()),
            t.border,
        );
        let cache = self.preview_cache.borrow();
        let Some(prev) = cache.as_ref() else { return };
        let mut y = rect.top() + 34.0;
        text.draw(
            p,
            &text.fit(&prev.title, 16.0, rect.width() - 36.0),
            rect.left() + 18.0,
            y,
            16.0,
            t.text,
        );
        y += 14.0;
        if let Some(img) = &prev.image {
            let ih = Self::blit(p, img, rect.left() + 18.0, y, rect.width() - 36.0, 240.0);
            p.border(
                Rect::new(rect.left() + 18.0, y, rect.width() - 36.0, ih),
                6.0,
                1.0,
                t.border,
            );
            y += ih + 16.0;
        } else if !prev.lines.is_empty() {
            let box_h = (prev.lines.len().min(14) as f32) * 18.0 + 18.0;
            p.rounded_rect(
                Rect::new(rect.left() + 14.0, y, rect.width() - 28.0, box_h),
                8.0,
                t.background,
            );
            p.border(
                Rect::new(rect.left() + 14.0, y, rect.width() - 28.0, box_h),
                8.0,
                1.0,
                t.border,
            );
            for (i, line) in prev.lines.iter().take(14).enumerate() {
                text.draw(
                    p,
                    &text.fit(line, 12.0, rect.width() - 52.0),
                    rect.left() + 26.0,
                    y + 24.0 + i as f32 * 18.0,
                    12.0,
                    t.text,
                );
            }
            y += box_h + 16.0;
        }
        for (label, value) in &prev.fields {
            if y > rect.bottom() - 24.0 {
                break;
            }
            text.draw(p, label, rect.left() + 18.0, y + 14.0, 12.0, t.text_muted);
            let v = text.fit(value, 12.5, rect.width() - 118.0);
            text.draw(p, &v, rect.left() + 104.0, y + 14.0, 12.5, t.text);
            y += 24.0;
        }
    }

    /// Select `entry` (navigating to its parent first when it lives in
    /// an ancestor column).
    fn select_column_entry(&mut self, entry: &Entry) {
        if let Some(parent) = entry.path.parent() {
            if parent != self.tab_ref().current {
                self.navigate(parent.to_path_buf());
            }
        }
        let vi = self.tab_ref().visible.iter().position(|&i| {
            self.tab_ref()
                .entries
                .get(i)
                .map(|e| e.path == entry.path)
                .unwrap_or(false)
        });
        self.tab().selected = HashSet::from([entry.path.clone()]);
        self.tab().anchor = vi;
    }

    /// Column-view mouse handling. Returns true when consumed.
    pub(crate) fn column_click(
        &mut self,
        x: f32,
        y: f32,
        button: MouseButton,
        mods: Modifiers,
        w: f32,
        h: f32,
        text: &TextRenderer,
    ) -> bool {
        if self.view != ViewMode::Columns || self.dual {
            return false;
        }
        let area = self.content_rect(w, h);
        if !area.contains(Point::new(x, y)) {
            return false;
        }
        let (cols, _preview) = self.column_layout(w, h);
        for (ci, rect) in &cols {
            if !rect.contains(Point::new(x, y)) {
                continue;
            }
            let col = &self.columns[*ci];
            let ri = ((y - rect.top() - 30.0 + col.scroll) / COL_ROW_H).floor();
            let entry = if ri >= 0.0 {
                col.entries.get(ri as usize).cloned()
            } else {
                None
            };
            match (button, entry) {
                (MouseButton::Left, Some(entry)) => {
                    if entry.is_dir && !mods.primary() && !mods.shift {
                        // Single click drills in, Finder-style.
                        self.navigate(entry.path.clone());
                        self.tab().selected.clear();
                        self.sync_columns();
                    } else {
                        let now = Instant::now();
                        let double = register_click(&mut self.last_click, entry.path.clone(), now);
                        self.select_column_entry(&entry);
                        if double && !entry.is_dir {
                            self.open_entry(&entry);
                        }
                    }
                }
                (MouseButton::Right, Some(entry)) => {
                    self.select_column_entry(&entry);
                    self.open_menu(x, y, w, h, text, true);
                }
                (MouseButton::Right, None) => self.open_menu(x, y, w, h, text, false),
                (MouseButton::Left, None) => {
                    self.tab().selected.clear();
                    self.tab().anchor = None;
                }
                _ => {}
            }
            return true;
        }
        // Preview column / empty space: swallow clicks.
        true
    }

    pub(crate) fn column_wheel(&mut self, delta_y: f32, w: f32, h: f32) -> bool {
        if self.view != ViewMode::Columns || self.dual {
            return false;
        }
        let (cols, _) = self.column_layout(w, h);
        for (ci, rect) in cols {
            if rect.contains(self.hover) {
                let body_h = rect.height() - 30.0;
                let vp = Viewport::new(self.columns[ci].entries.len(), 1, COL_ROW_H, body_h);
                self.columns[ci].scroll =
                    vp.clamp_scroll(self.columns[ci].scroll + delta_y * COL_ROW_H);
                return true;
            }
        }
        true
    }

    /// Keep the selected row visible in the deepest column / filmstrip.
    pub(crate) fn ensure_view_selection_visible(&mut self, w: f32, h: f32) {
        if self.view == ViewMode::Columns {
            let Some(anchor) = self.tab_ref().anchor else {
                return;
            };
            let body_h = (self.content_rect(w, h).height() - 30.0).max(COL_ROW_H);
            if let Some(col) = self.columns.last_mut() {
                let vp = Viewport::new(col.entries.len(), 1, COL_ROW_H, body_h);
                col.scroll = vp.ensure_visible(col.scroll, anchor);
            }
        }
    }

    // ---- gallery view ----------------------------------------------------

    pub(crate) fn gallery_layout(&self, w: f32, h: f32) -> (Rect, Rect) {
        let area = self.content_rect(w, h);
        let strip = Rect::new(area.left(), area.bottom() - FILM_H, area.width(), FILM_H);
        let main = Rect::new(
            area.left(),
            area.top(),
            area.width(),
            area.height() - FILM_H,
        );
        (main, strip)
    }

    fn gallery_entry(&self) -> Option<(usize, Entry)> {
        let tab = self.tab_ref();
        let vi = tab
            .anchor
            .filter(|&vi| vi < tab.visible.len())
            .or_else(|| {
                tab.visible.iter().position(|&i| {
                    tab.entries
                        .get(i)
                        .map(|e| tab.selected.contains(&e.path))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(0);
        self.visible_entry(vi).cloned().map(|e| (vi, e))
    }

    pub(crate) fn draw_gallery(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let t = &self.theme;
        let (main, strip) = self.gallery_layout(w, h);
        let tab = self.tab_ref();
        let Some((sel_vi, entry)) = self.gallery_entry() else {
            if let Some(state) = self.content_state(tab, true) {
                self.draw_content_state(p, text, main, &state);
            }
            return;
        };
        // Main preview card
        let card = Rect::new(
            main.left() + 28.0,
            main.top() + 18.0,
            main.width() - 56.0,
            main.height() - 36.0,
        );
        p.rounded_rect(card, 14.0, t.dialog_surface());
        p.border(card, 14.0, 1.0, t.border);
        // Large image (cached, decoded on a worker thread), else
        // preview lines / big icon while it loads.
        {
            let cached = self
                .gallery_image
                .borrow()
                .as_ref()
                .map(|(p, _)| p == &entry.path)
                .unwrap_or(false);
            if !cached {
                let mut pending = self.gallery_pending.borrow_mut();
                if pending.as_ref() != Some(&entry.path) {
                    *pending = Some(entry.path.clone());
                    let _ = self.thumb_tx.send(ThumbJob::Gallery(entry.clone()));
                }
            }
        }
        let cache = self.gallery_image.borrow();
        let big = cache
            .as_ref()
            .filter(|(p, _)| p == &entry.path)
            .and_then(|(_, img)| img.as_ref());
        let caption_h = 64.0;
        if let Some(img) = big {
            let avail_w = card.width() - 48.0;
            let avail_h = card.height() - caption_h - 36.0;
            let scale = (avail_w / img.width as f32)
                .min(avail_h / img.height as f32)
                .min(1.0);
            let dw = img.width as f32 * scale;
            let dh = img.height as f32 * scale;
            let x = card.center().x - dw / 2.0;
            let y = card.top() + 20.0 + (avail_h - dh) / 2.0;
            Self::blit(p, img, x, y, dw, dh);
            p.border(Rect::new(x, y, dw, dh), 4.0, 1.0, t.border);
        } else {
            drop(cache);
            self.ensure_preview();
            let cache = self.preview_cache.borrow();
            if let Some(prev) = cache.as_ref().filter(|p| p.path == entry.path) {
                if !prev.lines.is_empty() {
                    let box_w = (card.width() - 96.0).min(760.0);
                    let box_x = card.center().x - box_w / 2.0;
                    let lines = prev.lines.len().min(22);
                    let box_h = lines as f32 * 19.0 + 24.0;
                    // Centered in the card (above the caption) so a
                    // short preview does not leave a giant empty
                    // card below it.
                    let box_y = card.top() + ((card.height() - caption_h - box_h) / 2.0).max(24.0);
                    p.rounded_rect(Rect::new(box_x, box_y, box_w, box_h), 10.0, t.background);
                    p.border(Rect::new(box_x, box_y, box_w, box_h), 10.0, 1.0, t.border);
                    for (i, line) in prev.lines.iter().take(lines).enumerate() {
                        text.draw(
                            p,
                            &text.fit(line, 12.5, box_w - 36.0),
                            box_x + 18.0,
                            box_y + 26.0 + i as f32 * 19.0,
                            12.5,
                            t.text,
                        );
                    }
                } else {
                    // Folder/file placeholder centered in the card
                    // above the caption, sized to the card, instead
                    // of a small icon stranded at the top of a giant
                    // empty card.
                    let icon = (card.height() * 0.34).clamp(112.0, 176.0);
                    let block_h = icon + 36.0;
                    let block_y =
                        card.top() + ((card.height() - caption_h - block_h) / 2.0).max(16.0);
                    crate::icons::entry(
                        p,
                        Rect::new(card.center().x - icon / 2.0, block_y, icon, icon),
                        entry.kind,
                        entry.is_dir,
                        t,
                    );
                    let label = if entry.is_dir {
                        i18n::t("kind.folder")
                    } else if entry.extension.is_empty() {
                        i18n::kind_label(entry.kind)
                    } else {
                        format!(".{}", entry.extension)
                    };
                    let tw = text.width(&label, 15.0);
                    text.draw(
                        p,
                        &label,
                        card.center().x - tw / 2.0,
                        block_y + icon + 30.0,
                        15.0,
                        t.text_muted,
                    );
                }
            }
        }
        // Caption: name, meta, counter, prev/next hints
        let name = text.fit(&self.entry_display_name(&entry), 17.0, card.width() - 220.0);
        text.draw(
            p,
            &name,
            card.left() + 24.0,
            card.bottom() - 38.0,
            17.0,
            t.text,
        );
        let meta = if entry.is_dir {
            i18n::tf(
                "view.folder_date",
                &[("date", &i18n::fmt_date(entry.modified_unix))],
            )
        } else {
            format!(
                "{} · {} · {}",
                i18n::kind_label(entry.kind),
                i18n::fmt_size(entry.size),
                i18n::fmt_date(entry.modified_unix)
            )
        };
        text.draw(
            p,
            &meta,
            card.left() + 24.0,
            card.bottom() - 16.0,
            12.5,
            t.text_muted,
        );
        let counter = format!("{} / {}", sel_vi + 1, tab.visible.len());
        let cw = text.width(&counter, 13.0);
        text.draw(
            p,
            &counter,
            card.right() - 24.0 - cw,
            card.bottom() - 38.0,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            "‹ ›  or ← →",
            card.right() - 24.0 - text.width("‹ ›  or ← →", 12.0),
            card.bottom() - 16.0,
            12.0,
            t.text_muted,
        );
        // Prev / next chevrons on the card edges, in soft discs.
        for (glyph, cx) in [
            (crate::icons::Glyph::Back, card.left() + 26.0),
            (crate::icons::Glyph::Forward, card.right() - 26.0),
        ] {
            p.circle(
                foundation::Point::new(cx, card.center().y - 20.0),
                17.0,
                t.surface.with_alpha(220),
            );
            p.circle_border(
                foundation::Point::new(cx, card.center().y - 20.0),
                17.0,
                1.0,
                t.border,
            );
            crate::icons::glyph(
                p,
                Rect::new(cx - 9.0, card.center().y - 29.0, 18.0, 18.0),
                glyph,
                t.text_muted,
            );
        }

        // Filmstrip
        p.fill_rect(strip, t.surface);
        p.fill_rect(
            Rect::new(strip.left(), strip.top(), strip.width(), 1.0),
            t.border,
        );
        let first = strip_first(sel_vi, tab.visible.len(), strip.width());
        let fit = ((strip.width() - 16.0) / TILE_W).floor().max(1.0) as usize;
        for vi in first..(first + fit).min(tab.visible.len()) {
            let Some(e) = self.visible_entry(vi) else {
                continue;
            };
            let x = strip.left() + 8.0 + (vi - first) as f32 * TILE_W;
            let tile = Rect::new(x, strip.top() + 8.0, TILE_W - 8.0, FILM_H - 16.0);
            let selected = vi == sel_vi;
            if selected {
                p.rounded_rect(tile, 10.0, t.surface_selected);
                p.border(tile, 10.0, 2.0, t.accent);
            }
            // Thumbnail (LRU-cached, decoded on a worker thread,
            // bounded pending queue) or icon placeholder while the
            // decode is in flight / for non-images.
            self.with_thumb(e, |thumb| {
                if let Some(img) = thumb {
                    let avail_w = tile.width() - 12.0;
                    let avail_h = 62.0;
                    let scale = (avail_w / img.width as f32)
                        .min(avail_h / img.height as f32)
                        .min(1.0);
                    let dw = img.width as f32 * scale;
                    let dh = img.height as f32 * scale;
                    Self::blit(
                        p,
                        img,
                        tile.center().x - dw / 2.0,
                        tile.top() + 6.0 + (avail_h - dh) / 2.0,
                        dw,
                        dh,
                    );
                } else {
                    crate::icons::entry(
                        p,
                        Rect::new(tile.center().x - 21.0, tile.top() + 12.0, 42.0, 42.0),
                        e.kind,
                        e.is_dir,
                        t,
                    );
                    if !e.is_dir && !e.extension.is_empty() {
                        let label = format!(".{}", e.extension);
                        let tw = text.width(&label, 10.5);
                        text.draw(
                            p,
                            &label,
                            tile.center().x - tw / 2.0,
                            tile.top() + 66.0,
                            10.5,
                            t.text_muted,
                        );
                    }
                }
            });
            let name = text.fit(&self.entry_display_name(e), 11.0, tile.width() - 8.0);
            let tw = text.width(&name, 11.0);
            text.draw(
                p,
                &name,
                tile.center().x - tw / 2.0,
                tile.bottom() - 8.0,
                11.0,
                t.text,
            );
        }
    }

    /// Filmstrip tile index at a point (for entry_at / row_rect).
    pub(crate) fn gallery_tile_at(&self, x: f32, y: f32, w: f32, h: f32) -> Option<usize> {
        let (_main, strip) = self.gallery_layout(w, h);
        if !strip.contains(Point::new(x, y)) {
            return None;
        }
        let tab = self.tab_ref();
        let sel = self.gallery_entry().map(|(vi, _)| vi).unwrap_or(0);
        let first = strip_first(sel, tab.visible.len(), strip.width());
        let idx = ((x - strip.left() - 8.0) / TILE_W).floor();
        if idx < 0.0 {
            return None;
        }
        let vi = first + idx as usize;
        (vi < tab.visible.len()).then_some(vi)
    }

    pub(crate) fn gallery_tile_rect(&self, vi: usize, w: f32, h: f32) -> Option<Rect> {
        let (_main, strip) = self.gallery_layout(w, h);
        let tab = self.tab_ref();
        let sel = self.gallery_entry().map(|(v, _)| v).unwrap_or(0);
        let first = strip_first(sel, tab.visible.len(), strip.width());
        if vi < first {
            return None;
        }
        let x = strip.left() + 8.0 + (vi - first) as f32 * TILE_W;
        if x > strip.right() {
            return None;
        }
        Some(Rect::new(x, strip.top() + 8.0, TILE_W - 8.0, FILM_H - 16.0))
    }

    /// Gallery mouse handling for the main preview area (filmstrip
    /// clicks go through the generic entry path). True when consumed.
    pub(crate) fn gallery_click(
        &mut self,
        x: f32,
        y: f32,
        button: MouseButton,
        w: f32,
        h: f32,
    ) -> bool {
        if self.view != ViewMode::Gallery || self.dual {
            return false;
        }
        let (main, strip) = self.gallery_layout(w, h);
        if strip.contains(Point::new(x, y)) {
            return false; // generic entry_at handles tiles
        }
        if !main.contains(Point::new(x, y)) {
            return false;
        }
        if button == MouseButton::Left {
            if x < main.left() + 64.0 {
                self.gallery_step(-1);
            } else if x > main.right() - 64.0 {
                self.gallery_step(1);
            }
        }
        true
    }

    pub(crate) fn gallery_step(&mut self, delta: isize) {
        let Some((vi, _)) = self.gallery_entry() else {
            return;
        };
        let next = (vi as isize + delta)
            .clamp(0, self.tab_ref().visible.len().saturating_sub(1) as isize)
            as usize;
        self.select_click(next, Modifiers::NONE);
        self.sync_kb_focus_row(next);
    }

    // ---- terminal pane ---------------------------------------------------

    pub(crate) fn terminal_rect(&self, w: f32, h: f32) -> Rect {
        Rect::new(0.0, h - STATUS_H - TERM_H, w, TERM_H)
    }

    fn terminal_close_rect(&self, w: f32, h: f32) -> Rect {
        let r = self.terminal_rect(w, h);
        Rect::new(r.right() - 40.0, r.top() + 4.0, 28.0, 22.0)
    }
    fn terminal_restart_rect(&self, w: f32, h: f32) -> Rect {
        let r = self.terminal_rect(w, h);
        Rect::new(r.right() - 118.0, r.top() + 4.0, 70.0, 22.0)
    }

    pub(crate) fn toggle_terminal(&mut self) {
        let cwd = self.tab_ref().current.clone();
        self.terminal.toggle(&cwd);
        if self.terminal.open {
            self.focus = Focus::None;
            self.tab().status = i18n::t("term.open_status");
        }
    }

    /// Drain PTY output / sync geometry. True when redraw is needed.
    pub(crate) fn poll_terminal(&mut self, w: f32, h: f32, text: &TextRenderer) -> bool {
        if !self.terminal.open {
            return false;
        }
        let cell_w = text.mono_cell_w(FONT_SIZE).max(4.0);
        let cols = (((w - 28.0) / cell_w).floor() as usize).max(10);
        let rows = (((TERM_H - TERM_HEADER_H - 14.0) / CELL_H).floor() as usize).max(3);
        let _ = h;
        self.terminal.poll(cols, rows)
    }

    /// Terminal mouse handling. True when the click landed in the pane.
    pub(crate) fn terminal_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if !self.terminal.open {
            return false;
        }
        let rect = self.terminal_rect(w, h);
        if !rect.contains(Point::new(x, y)) {
            return false;
        }
        let p = Point::new(x, y);
        if self.terminal_close_rect(w, h).contains(p) {
            let cwd = self.tab_ref().current.clone();
            self.terminal.toggle(&cwd); // closes
            return true;
        }
        if self.terminal_restart_rect(w, h).contains(p) {
            let cwd = self.tab_ref().current.clone();
            self.terminal.restart(&cwd);
            return true;
        }
        self.terminal.focused = true;
        self.focus = Focus::None;
        true
    }

    pub(crate) fn draw_terminal(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        if !self.terminal.open {
            return;
        }
        let t = &self.theme;
        let rect = self.terminal_rect(w, h);
        let body_bg = Color::rgb(13, 17, 23);
        p.fill_rect(rect, body_bg);
        p.fill_rect(
            Rect::new(rect.left(), rect.top(), rect.width(), TERM_HEADER_H),
            t.surface_hover,
        );
        p.fill_rect(
            Rect::new(rect.left(), rect.top(), rect.width(), 1.0),
            t.border,
        );
        if self.terminal.focused {
            p.fill_rect(
                Rect::new(rect.left(), rect.top(), rect.width(), 2.0),
                t.accent,
            );
        }
        let title = if self.terminal.grid.title.is_empty() {
            i18n::t("term.title")
        } else {
            i18n::tf("term.title_named", &[("title", &self.terminal.grid.title)])
        };
        text.draw(
            p,
            &text.fit(&title, 12.5, 320.0),
            rect.left() + 14.0,
            rect.top() + 20.0,
            12.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(&self.terminal.status, 12.0, (w - 520.0).max(80.0)),
            rect.left() + 340.0,
            rect.top() + 20.0,
            12.0,
            t.text_muted,
        );
        for (r, label) in [
            (self.terminal_restart_rect(w, h), i18n::t("term.restart")),
            (self.terminal_close_rect(w, h), "×".to_string()),
        ] {
            p.rounded_rect(r, 6.0, t.background);
            let tw = text.width(&label, 12.0);
            text.draw(
                p,
                &label,
                r.center().x - tw / 2.0,
                r.center().y + 4.0,
                12.0,
                t.text,
            );
        }
        // Cells
        let grid = &self.terminal.grid;
        let cell_w = text.mono_cell_w(FONT_SIZE).max(4.0);
        let origin_x = rect.left() + 12.0;
        let origin_y = rect.top() + TERM_HEADER_H + 6.0;
        let clip = Rect::new(
            rect.left(),
            rect.top() + TERM_HEADER_H,
            rect.width(),
            rect.height() - TERM_HEADER_H,
        );
        p.push_clip(clip);
        // Images (sixel + kitty, z-sorted): negative z goes
        // under the text, the rest over it.
        let images = grid.visible_images(self.terminal.scroll_offset);
        let draw_images = |p: &mut Painter, under: bool| {
            for v in images.iter().filter(|v| (v.z < 0) == under) {
                draw_term_image(
                    p,
                    origin_x + v.col as f32 * cell_w + v.offset_x as f32,
                    origin_y + v.row as f32 * CELL_H + v.offset_y as f32,
                    v.disp_cols
                        .map(|c| c as f32 * cell_w)
                        .unwrap_or(v.image.width as f32),
                    v.disp_rows
                        .map(|r| r as f32 * CELL_H)
                        .unwrap_or(v.image.height as f32),
                    v.image.width,
                    v.image.height,
                    &v.image.pixels,
                    clip,
                );
            }
        };
        draw_images(p, true);
        for row in 0..grid.rows {
            let Some(line) = grid.visible_line(self.terminal.scroll_offset, row) else {
                continue;
            };
            let y = origin_y + row as f32 * CELL_H;
            for (col, cell) in line.iter().enumerate() {
                let x = origin_x + col as f32 * cell_w;
                if x > rect.right() - 12.0 {
                    break;
                }
                if cell.bg.a != 0 {
                    p.fill_rect(Rect::new(x, y, cell_w + 0.5, CELL_H), cell.bg);
                }
                if cell.ch != ' ' {
                    let mut buf = [0u8; 4];
                    let s = cell.ch.encode_utf8(&mut buf);
                    text.draw_mono(p, s, x, y + CELL_H - 4.0, FONT_SIZE, cell.fg);
                    if cell.bold {
                        text.draw_mono(p, s, x + 0.7, y + CELL_H - 4.0, FONT_SIZE, cell.fg);
                    }
                }
            }
        }
        draw_images(p, false);
        // Cursor
        if self.terminal.focused && self.terminal.scroll_offset == 0 && grid.cursor_visible {
            let x = origin_x + grid.cursor_x as f32 * cell_w;
            let y = origin_y + grid.cursor_y as f32 * CELL_H;
            p.fill_rect(
                Rect::new(x, y, cell_w, CELL_H),
                Color::rgba(214, 222, 235, 200),
            );
            if let Some(line) = grid.visible_line(0, grid.cursor_y) {
                if let Some(cell) = line.get(grid.cursor_x) {
                    if cell.ch != ' ' {
                        let mut buf = [0u8; 4];
                        text.draw_mono(
                            p,
                            cell.ch.encode_utf8(&mut buf),
                            x,
                            y + CELL_H - 4.0,
                            FONT_SIZE,
                            body_bg,
                        );
                    }
                }
            }
        }
        p.pop_clip();
        // Scrollbar
        let total = grid.scrollback_len() + grid.rows;
        if total > grid.rows {
            let track_h = rect.height() - TERM_HEADER_H - 12.0;
            let thumb_h = (track_h * grid.rows as f32 / total as f32).max(24.0);
            let frac =
                1.0 - self.terminal.scroll_offset as f32 / grid.scrollback_len().max(1) as f32;
            let thumb_y = rect.top() + TERM_HEADER_H + 6.0 + (track_h - thumb_h) * frac;
            p.rounded_rect(
                Rect::new(rect.right() - 8.0, thumb_y, 4.0, thumb_h),
                2.0,
                Color::rgba(171, 178, 191, 130),
            );
        }
        if self.terminal.scroll_offset > 0 {
            let label = i18n::tf(
                "term.scroll_lines",
                &[("count", &i18n::fmt_int(self.terminal.scroll_offset as i64))],
            );
            let tw = text.width(&label, 11.5);
            p.rounded_rect(
                Rect::new(
                    rect.right() - tw - 36.0,
                    rect.top() + TERM_HEADER_H + 8.0,
                    tw + 20.0,
                    22.0,
                ),
                6.0,
                t.surface_selected,
            );
            text.draw(
                p,
                &label,
                rect.right() - tw - 26.0,
                rect.top() + TERM_HEADER_H + 23.0,
                11.5,
                t.text,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_chain_root_to_leaf() {
        let chain = ancestor_chain(Path::new("/home/user/docs"));
        assert_eq!(
            chain,
            vec![
                PathBuf::from("/"),
                PathBuf::from("/home"),
                PathBuf::from("/home/user"),
                PathBuf::from("/home/user/docs"),
            ]
        );
        assert_eq!(ancestor_chain(Path::new("/")), vec![PathBuf::from("/")]);
    }

    #[test]
    fn strip_first_centers_and_clamps() {
        assert_eq!(strip_first(0, 5, 1000.0), 0);
        assert_eq!(strip_first(50, 100, 1000.0), 45);
        assert_eq!(strip_first(99, 100, 1000.0), 90);
        assert_eq!(strip_first(3, 100, 200.0), 3);
    }

    #[test]
    fn grid_thumb_rect_fits_every_density() {
        for cell_h in [92.0, 108.0, 124.0] {
            let cell = Rect::new(10.0, 20.0, 108.0, cell_h - 10.0);
            let thumb = grid_thumb_rect(cell, cell_h);
            assert!(thumb.left() >= cell.left() && thumb.right() <= cell.right());
            // Name baseline (thumb bottom + 16) and marks (+28) fit.
            assert!(thumb.bottom() + 28.0 <= cell.bottom() + 6.0, "{cell_h}");
            assert!(thumb.height() >= 44.0 && thumb.width() >= 88.0);
        }
    }

    #[test]
    fn image_extensions() {
        assert!(is_image_ext("jpg"));
        assert!(is_image_ext("webp"));
        assert!(!is_image_ext("txt"));
    }
}
