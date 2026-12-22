//! Phase: preview/details pane, quick look, themes + settings, dual pane,
//! breadcrumbs, command palette, batch rename dialog, duplicate finder,
//! disk-usage treemap, nearby-share dialog. Std-only, on our own crates.

use crate::*;
use crabby_core::dup_plan::{build_plan, PlanOptions};
use crabby_core::duplicates::{find_duplicates_with, DuplicateOptions};
use crabby_core::nearby::{
    pairing_payload, send_files_with_control, TransferControl, TransferState, TrustAssessment,
};
use crabby_core::preview::preview_document_file;
use crabby_core::rename::RenameSpec;
use render::image::decode_image;
use render::Image;
use std::net::ToSocketAddrs;
use std::sync::mpsc::channel;

pub(crate) const PREVIEW_W: f32 = 304.0;

/// Worker duplicate scan: the finder used to hash synchronously
/// on the UI thread, freezing the window on large trees.
pub(crate) struct DupJob {
    rx: std::sync::mpsc::Receiver<crabby_core::duplicates::DuplicateReport>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    progress: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

pub(crate) struct PreviewData {
    pub path: PathBuf,
    pub title: String,
    pub image: Option<Image>,
    pub lines: Vec<String>,
    pub fields: Vec<(String, String)>,
    /// Which core preview handler claimed the file (None for
    /// folders, whose listing is built here). Shown in the pane
    /// and quick look so a masquerading extension is visible:
    /// dispatch is magic-first, so the handler can disagree
    /// with the name.
    pub handler: Option<crabby_core::preview::PreviewHandlerKind>,
    /// Handler had more lines than shown.
    pub truncated: bool,
}

pub(crate) struct Palette {
    pub field: TextField,
    pub sel: usize,
}
pub(crate) struct BatchDlg {
    pub field: TextField,
    pub find: TextField,
    pub replace: TextField,
    /// 0 = pattern, 1 = find, 2 = replace.
    pub focus_idx: usize,
    pub case: crabby_core::RenameCase,
    pub start: u64,
    pub step: u64,
    /// First visible preview row.
    pub scroll: usize,
    pub error: Option<String>,
    pub paths: Vec<PathBuf>,
}

impl BatchDlg {
    pub(crate) fn spec(&self) -> RenameSpec {
        RenameSpec {
            pattern: self.field.text().to_string(),
            find: self.find.text().to_string(),
            replace: self.replace.text().to_string(),
            case_sensitive: false,
            start: self.start,
            step: self.step.max(1),
            case: self.case,
        }
    }
    pub(crate) fn focused_field(&mut self) -> &mut TextField {
        match self.focus_idx {
            1 => &mut self.find,
            2 => &mut self.replace,
            _ => &mut self.field,
        }
    }
}
#[derive(Clone)]
pub(crate) struct GlobalHit {
    pub entry: crabby_core::IndexedEntry,
    pub snippet: Option<crabby_core::Snippet>,
}
pub(crate) struct GlobalSearch {
    pub field: TextField,
    pub results: Vec<GlobalHit>,
    pub total: usize,
    pub sel: usize,
    /// Saved-search / collection name when opened from the sidebar.
    pub title: Option<String>,
    /// Ctrl+S save-as-collection name field, while editing.
    pub save_name: Option<TextField>,
}

/// Messages from the background indexer thread.
pub(crate) enum IndexMsg {
    Progress(usize),
    Ready(Box<crabby_core::FileIndex>, String),
    Failed(String),
}

/// How a background index run treats the stored crawl.
/// `Auto` is startup/settings behavior (incremental, full
/// refresh when older than a day); `Update` and `Rebuild` are
/// the index/cache dialog's explicit actions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IndexMode {
    Auto,
    Update,
    Rebuild,
}

pub(crate) struct NearbyDlg {
    pub addr: TextField,
    pub pin: TextField,
    pub pin_focus: bool,
    pub paths: Vec<PathBuf>,
    pub selected_device: Option<usize>,
    /// Cached pairing QR (payload, symbol) so redraws don't re-encode.
    pub qr_cache: RefCell<Option<(String, crabby_core::QrCode)>>,
}

/// Algorithm named by a `checksum-create-<tag>` command id
/// (the bare `checksum-create` is SHA-256 and handled
/// separately). `None` for any other id.
pub(crate) fn checksum_create_alg(id: &str) -> Option<crabby_core::ChecksumAlg> {
    let tag = id.strip_prefix("checksum-create-")?;
    crabby_core::ChecksumAlg::ALL
        .into_iter()
        .find(|alg| alg.tag() == tag && *alg != crabby_core::ChecksumAlg::Sha256)
}

/// (id, i18n label key, shortcut). Labels resolve in `palette_items`.
pub(crate) const COMMANDS: &[(&str, &str, &str)] = &[
    ("global-search", "cmd.global_search", "Ctrl+Shift+F"),
    ("quick-look", "cmd.quick_look", "Space"),
    ("toggle-preview", "cmd.toggle_preview", "Ctrl+Shift+V"),
    ("toggle-theme", "cmd.toggle_theme", ""),
    ("toggle-dual", "cmd.toggle_dual", ""),
    ("switch-pane", "cmd.switch_pane", "F6"),
    ("batch-rename", "cmd.batch_rename", ""),
    ("duplicates", "cmd.duplicates", ""),
    ("treemap", "cmd.treemap", ""),
    ("name-audit", "cmd.name_audit", ""),
    ("checksum-create", "cmd.checksum_create", ""),
    ("checksum-create-sha512", "cmd.checksum_create_alg", ""),
    ("checksum-create-sha384", "cmd.checksum_create_alg", ""),
    ("checksum-create-blake2b512", "cmd.checksum_create_alg", ""),
    ("checksum-create-blake2s256", "cmd.checksum_create_alg", ""),
    ("checksum-create-sha224", "cmd.checksum_create_alg", ""),
    ("checksum-create-sha1", "cmd.checksum_create_alg", ""),
    ("checksum-create-md5", "cmd.checksum_create_alg", ""),
    ("checksum-create-crc32", "cmd.checksum_create_alg", ""),
    ("checksum-verify", "cmd.checksum_verify", ""),
    ("nearby", "cmd.nearby", ""),
    ("nearby-receiver", "cmd.nearby_receiver", ""),
    ("new-folder", "cmd.new_folder", "Ctrl+Shift+N"),
    ("new-tab", "cmd.new_tab", "Ctrl+T"),
    ("refresh", "cmd.refresh", "F5"),
    ("toggle-hidden", "cmd.toggle_hidden", "Ctrl+H"),
    ("view-list", "cmd.view_list", "Ctrl+1"),
    ("view-grid", "cmd.view_grid", "Ctrl+2"),
    ("view-columns", "cmd.view_columns", "Ctrl+3"),
    ("view-gallery", "cmd.view_gallery", "Ctrl+4"),
    ("toggle-terminal", "cmd.toggle_terminal", "Ctrl+`"),
    ("properties", "cmd.properties", "Alt+Enter"),
    ("copy-path", "cmd.copy_path", "Ctrl+Shift+C"),
    ("trash", "cmd.trash", "Del"),
    ("go-home", "cmd.go_home", ""),
    ("go-up", "cmd.go_up", "Backspace"),
    ("sort-name", "cmd.sort_name", ""),
    ("sort-size", "cmd.sort_size", ""),
    ("sort-date", "cmd.sort_date", ""),
    ("select-all", "cmd.select_all", "Ctrl+A"),
    ("settings", "cmd.settings", "Ctrl+,"),
    ("network-connect", "cmd.network_connect", ""),
    ("network-disconnect", "cmd.network_disconnect", "Esc"),
    ("tags", "cmd.tags", ""),
    ("open-with", "menu.open_with", ""),
    ("trash-browser", "cmd.trash_browser", ""),
    ("this-pc", "cmd.this_pc", ""),
    ("cleanup", "cmd.cleanup", ""),
    ("toggle-shelf", "cmd.toggle_shelf", "Ctrl+Shift+D"),
    ("add-shelf", "cmd.add_shelf", ""),
    ("paste-file", "cmd.paste_file", "Ctrl+Alt+V"),
    ("clear-tag-filter", "cmd.clear_tag_filter", ""),
    ("save-search", "cmd.save_search", "Ctrl+S"),
    ("collections", "cmd.collections", ""),
    ("index-cache", "cmd.index_cache", ""),
    ("clipboard-inspector", "cmd.clipboard_inspector", ""),
    ("keyboard-drag", "cmd.keyboard_drag", ""),
    ("transfer-queue", "cmd.transfer_queue", ""),
    ("copy-preview", "cmd.copy_preview", ""),
    ("compress-zip", "cmd.compress_zip", ""),
    ("compress-targz", "cmd.compress_targz", ""),
    ("compress-7z", "cmd.compress_7z", ""),
    ("open-archive", "cmd.open_archive", ""),
    ("extract-here", "cmd.extract_here", ""),
    ("extract-folder", "cmd.extract_folder", ""),
    ("arc-extract", "cmd.arc_extract", "Ctrl+E"),
    ("arc-extract-all", "cmd.arc_extract_all", "Ctrl+Shift+E"),
    ("arc-close", "cmd.arc_close", "Esc"),
    ("check-updates", "cmd.check_updates", ""),
    ("reload-plugins", "cmd.reload_plugins", ""),
    ("migration", "cmd.migration", ""),
    ("compare", "cmd.compare", ""),
    ("organize", "cmd.organize", ""),
    ("storage", "cmd.storage", ""),
    ("links", "cmd.links", ""),
    ("journal", "cmd.journal", ""),
    ("pin", "cmd.pin", ""),
    ("speed-test", "cmd.speed_test", ""),
    ("toggle-reduce-motion", "cmd.toggle_reduce_motion", ""),
];

fn fuzzy_score(query: &str, label: &str) -> Option<i32> {
    if query.is_empty() {
        return Some(0);
    }
    let q: Vec<char> = query.to_lowercase().chars().collect();
    let l: Vec<char> = label.to_lowercase().chars().collect();
    let (mut qi, mut score, mut last) = (0usize, 0i32, None::<usize>);
    for (i, c) in l.iter().enumerate() {
        if qi < q.len() && *c == q[qi] {
            score += 10;
            if last == Some(i.wrapping_sub(1)) {
                score += 6;
            }
            if i == 0 || l[i - 1] == ' ' {
                score += 8;
            }
            last = Some(i);
            qi += 1;
        }
    }
    if qi != q.len() {
        return None;
    }
    // Contiguous substring (especially at a word start) beats subsequence.
    let qstr: String = q.iter().collect();
    let lstr: String = l.iter().collect();
    if let Some(pos) = lstr.find(&qstr) {
        score += 60;
        if pos == 0 || lstr.as_bytes()[pos - 1] == b' ' {
            score += 40;
        }
    }
    Some(score - l.len() as i32 / 4)
}

impl App {
    /// Persist current preferences (syncing the live preview/dual/view
    /// state into the settings record first).
    pub(crate) fn save_settings(&mut self) {
        self.settings.preview = self.preview_open;
        self.settings.dual = self.dual;
        self.settings.view = self.view;
        self.settings.show_hidden = self.show_hidden;
        self.settings.save();
    }
    pub(crate) fn toggle_theme(&mut self) {
        self.settings.theme_pref = if self.theme.is_dark() {
            crate::settings::ThemePref::Light
        } else {
            crate::settings::ThemePref::Dark
        };
        self.apply_appearance();
        self.save_settings();
        self.tab().status = i18n::tf(
            "status.theme_saved",
            &[
                (
                    "theme",
                    &i18n::t(if self.theme.is_dark() {
                        "common.theme_dark"
                    } else {
                        "common.theme_light"
                    }),
                ),
                (
                    "path",
                    &crate::settings::settings_path().display().to_string(),
                ),
            ],
        );
    }
    pub(crate) fn toggle_preview(&mut self) {
        self.preview_open = !self.preview_open;
        self.save_settings();
    }
    pub(crate) fn content_right(&self, w: f32) -> f32 {
        if i18n::is_rtl() {
            // Sidebar occupies the right edge; preview is on the left.
            return w - SIDEBAR_W;
        }
        if matches!(self.view, ViewMode::Columns | ViewMode::Gallery) && !self.dual {
            return w;
        }
        if self.preview_open && w > 920.0 {
            w - PREVIEW_W
        } else {
            w
        }
    }
    pub(crate) fn toggle_dual(&mut self) {
        self.dual = !self.dual;
        if self.dual && self.pane_b.is_none() {
            let cur = self.tab_ref().current.clone();
            self.pane_b = Some(TabState::new(cur));
            let saved = self.active_pane;
            self.active_pane = 1;
            self.reload();
            self.active_pane = saved;
        }
        if !self.dual {
            self.active_pane = 0;
            self.sync_address();
        }
        self.save_settings();
        self.tab().status = i18n::t(if self.dual {
            "status.dual_on"
        } else {
            "status.dual_off"
        });
    }
    pub(crate) fn switch_pane(&mut self) {
        if !self.dual {
            self.toggle_dual();
        }
        self.remember_current_folder_view();
        self.active_pane = 1 - self.active_pane;
        self.search.set_text("");
        let here = self.tab_ref().current.clone();
        self.switch_folder_view(&here);
        self.sync_address();
        self.focus = Focus::None;
        self.tab().status = i18n::tf(
            "status.pane_active",
            &[("count", &i18n::fmt_int((self.active_pane + 1) as i64))],
        );
    }

    // ---- preview ---------------------------------------------------------
    pub(crate) fn build_preview(entry: &Entry) -> PreviewData {
        let mut fields: Vec<(String, String)> =
            vec![(i18n::t("preview.type"), i18n::kind_label(entry.kind))];
        let mut lines = Vec::new();
        let mut image = None;
        let mut handler = None;
        let mut truncated = false;
        if entry.is_dir {
            let (files, folders) = crabby_core::entry::folder_counts(&entry.path);
            fields.push((
                i18n::t("preview.size"),
                i18n::fmt_size(crabby_core::folder_size(&entry.path)),
            ));
            fields.push((
                i18n::t("preview.contains"),
                i18n::tf(
                    "prop.contains",
                    &[
                        ("files", &i18n::fmt_int(files as i64)),
                        ("folders", &i18n::fmt_int(folders as i64)),
                    ],
                ),
            ));
            if let Ok(listing) = list_directory(&entry.path) {
                lines = listing
                    .entries
                    .iter()
                    .take(28)
                    .map(|e| format!("{}{}", e.name, if e.is_dir { "/" } else { "" }))
                    .collect();
                if listing.entries.len() > 28 {
                    lines.push(i18n::tf(
                        "common.more",
                        &[("count", &i18n::fmt_int((listing.entries.len() - 28) as i64))],
                    ));
                }
            }
        } else {
            fields.push((i18n::t("preview.size"), i18n::fmt_size(entry.size)));
            if !entry.extension.is_empty() {
                fields.push((
                    i18n::t("preview.extension"),
                    format!(".{}", entry.extension),
                ));
            }
            if crate::views::is_image_ext(&entry.extension) && entry.size <= 64 * 1024 * 1024 {
                if let Ok(bytes) = std::fs::read(&entry.path) {
                    if let Ok(img) = decode_image(&bytes) {
                        fields.push((
                            i18n::t("preview.dimensions"),
                            format!("{} × {} px", img.width, img.height),
                        ));
                        image = Some(img.thumbnail(900, 700));
                    }
                }
            }
            // Preview-handler dispatch (core): archive/Office/table/
            // structured/markdown/text/binary lines plus image/audio/
            // video/PDF metadata fields, magic-first and size-capped.
            // The decoded image above still wins the visual slot.
            if let Some(doc) = preview_document_file(&entry.path, 40) {
                handler = Some(doc.handler);
                truncated = doc.truncated;
                fields.push((i18n::t("preview.format"), doc.handler.label().into()));
                if image.is_none() {
                    lines = doc.lines;
                    if doc.truncated {
                        lines.push("…".into());
                    }
                }
                for (label, value) in doc.fields {
                    if !fields.iter().any(|(l, _)| *l == label) {
                        fields.push((label, value));
                    }
                }
            }
        }
        fields.push((
            i18n::t("preview.modified"),
            i18n::fmt_date(entry.modified_unix),
        ));
        fields.push((i18n::t("preview.path"), entry.path.display().to_string()));
        PreviewData {
            path: entry.path.clone(),
            title: entry.name.clone(),
            image,
            lines,
            fields,
            handler,
            truncated,
        }
    }
    /// Request a preview for the single selected entry if not already
    /// cached or in flight. Decoding happens on a worker thread;
    /// the pane shows a placeholder until `poll_thumbs` lands it.
    pub(crate) fn ensure_preview(&self) {
        match self.single_selected_entry() {
            Some(entry) => {
                let cached = self
                    .preview_cache
                    .borrow()
                    .as_ref()
                    .map(|p| p.path == entry.path)
                    .unwrap_or(false);
                if cached {
                    return;
                }
                // Don't show the previous file's preview meanwhile.
                *self.preview_cache.borrow_mut() = None;
                let mut pending = self.preview_pending.borrow_mut();
                if pending.as_ref() != Some(&entry.path) {
                    *pending = Some(entry.path.clone());
                    let _ = self.thumb_tx.send(ThumbJob::Preview(entry));
                }
            }
            None => {
                *self.preview_cache.borrow_mut() = None;
                *self.preview_pending.borrow_mut() = None;
            }
        }
    }

    /// Plain-text rendering of the current preview (handler,
    /// lines, fields) for copy / accessibility value. Private
    /// material never reaches here: the core handlers redact it
    /// before lines/fields exist.
    pub(crate) fn preview_text(&self) -> Option<String> {
        let cache = self.preview_cache.borrow();
        let prev = cache.as_ref()?;
        let mut out = String::new();
        if let Some(handler) = prev.handler {
            out.push_str(&i18n::tf(
                "preview.handler",
                &[("handler", handler.label())],
            ));
            out.push('\n');
        }
        for line in &prev.lines {
            out.push_str(line);
            out.push('\n');
        }
        if prev.truncated {
            out.push_str(&i18n::t("preview.truncated"));
            out.push('\n');
        }
        for (label, value) in &prev.fields {
            out.push_str(&format!("{label}: {value}\n"));
        }
        Some(out)
    }

    pub(crate) fn copy_preview_text(&mut self, window: &mut dyn Window) {
        self.ensure_preview();
        match self.preview_text() {
            Some(text) if !text.trim().is_empty() => {
                window.set_primary_text(text.clone());
                window.set_clipboard_text(text);
                self.tab().status = i18n::t("preview.copied");
            }
            _ => {
                self.tab().status = i18n::t("preview.nothing_selected");
            }
        }
    }

    /// Draw an image scaled to fit, via the painter (CPU bilinear
    /// blit or GPU image-atlas quad, depending on the frame path).
    pub(crate) fn blit(
        p: &mut Painter,
        img: &Image,
        x: f32,
        y: f32,
        max_w: f32,
        max_h: f32,
    ) -> f32 {
        p.image_scaled(img, x, y, max_w, max_h)
    }

    pub(crate) fn draw_preview_pane(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        if !self.preview_open
            || w <= 920.0
            || (matches!(self.view, ViewMode::Columns | ViewMode::Gallery) && !self.dual)
        {
            return;
        }
        self.ensure_preview();
        let t = &self.theme;
        let x = if i18n::is_rtl() { 0.0 } else { w - PREVIEW_W };
        let top = TABS_H + TOOLBAR_H;
        let bottom = h - STATUS_H - self.terminal.height();
        p.fill_rect(Rect::new(x, top, PREVIEW_W, bottom - top), t.surface);
        p.fill_rect(
            Rect::new(
                if i18n::is_rtl() {
                    x + PREVIEW_W - 1.0
                } else {
                    x
                },
                top,
                1.0,
                bottom - top,
            ),
            t.border,
        );
        text.draw(
            p,
            &i18n::t("top.preview"),
            x + 18.0,
            top + 30.0,
            11.0,
            t.text_muted,
        );
        let cache = self.preview_cache.borrow();
        let Some(prev) = cache.as_ref() else {
            // Empty state as a roomy card (accent-soft eye mark +
            // fitted, centered hint), not a lone grey sentence
            // floating in a blank pane.
            let card = Rect::new(x + 18.0, top + 52.0, PREVIEW_W - 36.0, 168.0);
            p.rounded_rect(card, 14.0, t.background);
            p.border(card, 14.0, 1.0, t.border);
            let cx = card.center().x;
            p.circle(Point::new(cx, card.top() + 52.0), 27.0, t.surface_selected);
            p.circle_border(
                Point::new(cx, card.top() + 52.0),
                27.0,
                1.5,
                t.accent.with_alpha(130),
            );
            icons::glyph(
                p,
                Rect::new(cx - 22.0, card.top() + 30.0, 44.0, 44.0),
                icons::Glyph::Eye,
                t.accent,
            );
            let hint = text.fit(&i18n::t("preview.select"), 13.5, card.width() - 36.0);
            let hw = text.width(&hint, 13.5);
            text.draw(
                p,
                &hint,
                cx - hw / 2.0,
                card.top() + 112.0,
                13.5,
                t.text_muted,
            );
            let sub = text.fit(
                &i18n::t("preview.space_quicklook"),
                11.5,
                card.width() - 36.0,
            );
            let sw = text.width(&sub, 11.5);
            text.draw(
                p,
                &sub,
                cx - sw / 2.0,
                card.top() + 138.0,
                11.5,
                t.text_faint,
            );
            return;
        };
        let mut y = top + 58.0;
        text.draw(
            p,
            &text.fit(&prev.title, 16.0, PREVIEW_W - 36.0),
            x + 18.0,
            y,
            16.0,
            t.text,
        );
        y += 16.0;
        if let Some(img) = &prev.image {
            let ih = Self::blit(p, img, x + 18.0, y, PREVIEW_W - 36.0, 210.0);
            p.border(
                Rect::new(x + 18.0, y, PREVIEW_W - 36.0, ih),
                6.0,
                1.0,
                t.border,
            );
            y += ih + 16.0;
        } else if !prev.lines.is_empty() {
            let box_h = (prev.lines.len().min(12) as f32) * 18.0 + 18.0;
            p.rounded_rect(
                Rect::new(x + 14.0, y, PREVIEW_W - 28.0, box_h),
                8.0,
                t.background,
            );
            p.border(
                Rect::new(x + 14.0, y, PREVIEW_W - 28.0, box_h),
                8.0,
                1.0,
                t.border,
            );
            for (i, line) in prev.lines.iter().take(12).enumerate() {
                text.draw(
                    p,
                    &text.fit(line, 12.0, PREVIEW_W - 52.0),
                    x + 26.0,
                    y + 24.0 + i as f32 * 18.0,
                    12.0,
                    t.text,
                );
            }
            y += box_h + 16.0;
        }
        for (label, value) in &prev.fields {
            if y > bottom - 24.0 {
                break;
            }
            text.draw(p, label, x + 18.0, y + 14.0, 12.0, t.text_muted);
            let v = text.fit(value, 12.5, PREVIEW_W - 118.0);
            text.draw(p, &v, x + 104.0, y + 14.0, 12.5, t.text);
            y += 24.0;
        }
        if let Some(handler) = prev.handler {
            let mut line = i18n::tf("preview.handler", &[("handler", handler.label())]);
            line.push_str(" · ");
            line.push_str(&i18n::tf(
                "preview.lines",
                &[("count", &i18n::fmt_int(prev.lines.len() as i64))],
            ));
            if prev.truncated {
                line.push_str(" · ");
                line.push_str(&i18n::t("preview.truncated"));
            }
            text.draw(
                p,
                &text.fit(&line, 11.5, PREVIEW_W - 36.0),
                x + 18.0,
                bottom - 34.0,
                11.5,
                t.text_muted,
            );
        }
        text.draw(
            p,
            &text.fit(&i18n::t("preview.hint"), 11.5, PREVIEW_W - 36.0),
            x + 18.0,
            bottom - 16.0,
            11.5,
            t.text_muted,
        );
    }

    pub(crate) fn draw_quicklook(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        if !self.quicklook {
            return;
        }
        self.ensure_preview();
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x9900_0000));
        let bw = (w * 0.72).min(860.0);
        let bh = (h * 0.8).min(640.0);
        let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
        p.shadow(
            r,
            16.0,
            Point::new(0.0, 10.0),
            32.0,
            Color::from_argb_u32(0x6600_0000),
        );
        p.rounded_rect(r, 16.0, t.dialog_surface());
        p.border(r, 16.0, 1.0, t.border);
        let cache = self.preview_cache.borrow();
        let Some(prev) = cache.as_ref() else {
            text.draw(
                p,
                &i18n::t("preview.nothing_selected"),
                r.left() + 28.0,
                r.top() + 48.0,
                18.0,
                t.text,
            );
            return;
        };
        text.draw(
            p,
            &text.fit(&prev.title, 20.0, bw - 56.0),
            r.left() + 28.0,
            r.top() + 44.0,
            20.0,
            t.text,
        );
        let mut y = r.top() + 64.0;
        if let Some(img) = &prev.image {
            let ih = Self::blit(p, img, r.left() + 28.0, y, bw - 56.0, bh - 190.0);
            y += ih + 18.0;
        } else {
            for line in prev.lines.iter().take(24) {
                if y > r.bottom() - 90.0 {
                    break;
                }
                text.draw(
                    p,
                    &text.fit(line, 13.5, bw - 56.0),
                    r.left() + 28.0,
                    y + 14.0,
                    13.5,
                    t.text,
                );
                y += 21.0;
            }
            y += 8.0;
        }
        for (label, value) in prev.fields.iter().take(5) {
            if y > r.bottom() - 44.0 {
                break;
            }
            text.draw(p, label, r.left() + 28.0, y + 14.0, 12.5, t.text_muted);
            text.draw(
                p,
                &text.fit(value, 12.5, bw - 170.0),
                r.left() + 130.0,
                y + 14.0,
                12.5,
                t.text,
            );
            y += 23.0;
        }
        if let Some(handler) = prev.handler {
            let mut line = i18n::tf("preview.handler", &[("handler", handler.label())]);
            line.push_str(" \u{00b7} ");
            line.push_str(&i18n::tf(
                "preview.lines",
                &[("count", &i18n::fmt_int(prev.lines.len() as i64))],
            ));
            if prev.truncated {
                line.push_str(" \u{00b7} ");
                line.push_str(&i18n::t("preview.truncated"));
            }
            text.draw(
                p,
                &text.fit(&line, 11.5, bw - 56.0),
                r.left() + 28.0,
                r.bottom() - 40.0,
                11.5,
                t.text_muted,
            );
        }
        text.draw(
            p,
            &i18n::t("preview.space_esc_close"),
            r.left() + 28.0,
            r.bottom() - 20.0,
            12.0,
            t.text_muted,
        );
    }
}

impl App {
    // ---- breadcrumbs -----------------------------------------------------
    /// Ancestor chain + fitted labels + overflow layout for the
    /// address bar. Long segment names truncate instead of pushing
    /// the current folder off-screen.
    fn breadcrumb_chain_layout(
        &self,
        text: &TextRenderer,
        w: f32,
    ) -> (
        Vec<PathBuf>,
        Vec<String>,
        crate::explorer_depth::BreadcrumbLayout,
        Rect,
    ) {
        let rect = address_rect(w);
        let cur = self.tab_ref().current.clone();
        let mut chain: Vec<PathBuf> = cur.ancestors().map(|p| p.to_path_buf()).collect();
        chain.reverse();
        if chain.is_empty() {
            chain.push(cur);
        }
        let labels: Vec<String> = chain
            .iter()
            .map(|p| {
                let raw = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.display().to_string());
                text.fit(&raw, 13.5, 190.0)
            })
            .collect();
        let widths: Vec<f32> = labels
            .iter()
            .map(|lab| text.width(lab, 13.5) + 18.0)
            .collect();
        let layout = crate::explorer_depth::breadcrumb_layout(&widths, 12.0, rect.width() - 20.0);
        (chain, labels, layout, rect)
    }

    /// Parent folders hidden behind the breadcrumb ellipsis.
    pub(crate) fn breadcrumb_elided(&self, text: &TextRenderer, w: f32) -> Vec<PathBuf> {
        let (chain, _, layout, _) = self.breadcrumb_chain_layout(text, w);
        layout
            .elided
            .iter()
            .filter_map(|&i| chain.get(i).cloned())
            .collect()
    }

    pub(crate) fn breadcrumb_rects(
        &self,
        text: &TextRenderer,
        w: f32,
    ) -> Vec<(Rect, PathBuf, String)> {
        let (chain, labels, layout, rect) = self.breadcrumb_chain_layout(text, w);
        // Display sequence: visible segments with one ellipsis item
        // where the elided run sits.
        #[derive(Clone)]
        enum Item {
            Seg(usize),
            Ellipsis,
        }
        let mut items: Vec<Item> = Vec::new();
        for (pos, &idx) in layout.visible.iter().enumerate() {
            if !layout.elided.is_empty() {
                let ellipsis_here = if layout.visible.first() == Some(&0) {
                    pos == 1
                } else {
                    pos == 0
                };
                if ellipsis_here {
                    items.push(Item::Ellipsis);
                }
            }
            items.push(Item::Seg(idx));
        }
        let item_width = |item: &Item| match item {
            Item::Ellipsis => 36.0,
            Item::Seg(i) => text.width(&labels[*i], 13.5) + 18.0,
        };
        let mut out = Vec::new();
        if i18n::is_rtl() {
            let mut x = rect.right() - 10.0;
            for item in &items {
                let sw = item_width(item);
                x -= sw;
                let r = Rect::new(x, rect.top() + 5.0, sw, 26.0);
                match item {
                    Item::Ellipsis => out.push((r, chain[layout.elided[0]].clone(), "…".into())),
                    Item::Seg(i) => out.push((r, chain[*i].clone(), labels[*i].clone())),
                }
                x -= 12.0;
            }
            return out;
        }
        let mut x = rect.left() + 10.0;
        for item in &items {
            let sw = item_width(item);
            let r = Rect::new(x, rect.top() + 5.0, sw, 26.0);
            match item {
                Item::Ellipsis => out.push((r, chain[layout.elided[0]].clone(), "…".into())),
                Item::Seg(i) => out.push((r, chain[*i].clone(), labels[*i].clone())),
            }
            x += sw + 12.0;
        }
        out
    }
    pub(crate) fn draw_breadcrumbs(&self, p: &mut Painter, text: &TextRenderer, w: f32) {
        let t = &self.theme;
        let rect = address_rect(w);
        p.rounded_rect(rect, 9.0, t.background);
        p.border(rect, 9.0, 1.0, t.border);
        let segs = self.breadcrumb_rects(text, w);
        let n = segs.len();
        for (i, (r, _, lab)) in segs.iter().enumerate() {
            let last = i + 1 == n;
            if lab == "…" {
                // Ellipsis pill: opens the parent-folder dropdown.
                let open = self.crumb_overflow.is_some();
                p.rounded_rect(*r, 7.0, if open { t.surface_selected } else { t.control });
                p.border(*r, 7.0, 1.0, t.border);
                self.draw_hover(p, *r, 7.0, "crumb:ellipsis".into(), r.contains(self.hover));
                let tw = text.width("…", 14.0);
                text.draw(
                    p,
                    "…",
                    r.center().x - tw / 2.0 - 3.0,
                    r.center().y + 4.0,
                    14.0,
                    t.text,
                );
                // Chevron-down: this is a menu, not a folder.
                let cx = r.right() - 9.0;
                let cy = r.center().y;
                p.line(
                    Point::new(cx - 3.5, cy - 2.0),
                    Point::new(cx, cy + 2.0),
                    1.6,
                    t.text_muted,
                );
                p.line(
                    Point::new(cx, cy + 2.0),
                    Point::new(cx + 3.5, cy - 2.0),
                    1.6,
                    t.text_muted,
                );
            } else {
                if last {
                    p.rounded_rect(*r, 7.0, t.surface_selected);
                } else {
                    self.draw_hover(
                        p,
                        *r,
                        7.0,
                        format!("crumb:{}", r.left() as i32),
                        r.contains(self.hover),
                    );
                }
                text.draw(
                    p,
                    lab,
                    r.left() + 9.0,
                    r.center().y + 5.0,
                    13.5,
                    if last { t.text } else { t.accent },
                );
            }
            if !last {
                text.draw(
                    p,
                    if i18n::is_rtl() { "‹" } else { "›" },
                    if i18n::is_rtl() {
                        r.left() - 10.0
                    } else {
                        r.right() + 2.0
                    },
                    r.center().y + 5.0,
                    13.5,
                    t.text_muted,
                );
            }
        }
    }

    // ---- top buttons -----------------------------------------------------
    pub(crate) fn top_buttons(w: f32) -> Vec<(&'static str, Rect)> {
        Self::top_buttons_for(w, i18n::is_rtl())
    }
    /// Pure form (`rtl` passed in) so tab-bar geometry tests can
    /// check the "+" button against the real cluster rects in
    /// both directions without the global locale.
    pub(crate) fn top_buttons_for(w: f32, rtl: bool) -> Vec<(&'static str, Rect)> {
        let labels = [
            ("settings", 44.0),
            ("terminal", 78.0),
            ("dual", 66.0),
            ("preview", 98.0),
            ("theme", 74.0),
            ("view-gallery", 74.0),
            ("view-columns", 86.0),
            ("view-grid", 88.0),
            ("view-list", 56.0),
        ];
        let mut out = Vec::new();
        if rtl {
            // Mirrored: cluster hugs the left edge, order flipped.
            let mut x = 10.0;
            for (id, bw) in labels.into_iter().rev() {
                out.push((id, Rect::new(x, 6.0, bw - 6.0, TABS_H - 8.0)));
                x += bw;
            }
        } else {
            let mut x = w - 10.0;
            for (id, bw) in labels {
                x -= bw;
                out.push((id, Rect::new(x, 6.0, bw - 6.0, TABS_H - 8.0)));
            }
        }
        out
    }
    pub(crate) fn draw_top_buttons(&self, p: &mut Painter, text: &TextRenderer, w: f32) {
        let t = &self.theme;
        for (id, r) in Self::top_buttons(w) {
            let (label, on) = match id {
                // Label/glyph name the CURRENT theme (like the view
                // buttons name the current view), not the target.
                "theme" => (
                    i18n::t(match t.kind {
                        ui::ThemeKind::Glass => "settings.glass",
                        ui::ThemeKind::Dark => "top.dark",
                        ui::ThemeKind::Light => "top.light",
                    }),
                    t.is_dark(),
                ),
                "preview" => (i18n::t("top.preview"), self.preview_open),
                "dual" => (i18n::t("top.dual"), self.dual),
                "terminal" => (i18n::t("top.term"), self.terminal.open),
                "settings" => ("\u{2699}".to_string(), self.settings_dlg.is_some()),
                "view-list" => (i18n::t("view.list"), self.view == ViewMode::List),
                "view-grid" => (i18n::t("view.grid"), self.view == ViewMode::Grid),
                "view-columns" => (i18n::t("view.columns"), self.view == ViewMode::Columns),
                _ => (i18n::t("view.gallery"), self.view == ViewMode::Gallery),
            };
            p.rounded_rect(r, 6.0, if on { t.surface_selected } else { t.background });
            if !on {
                self.draw_hover(p, r, 6.0, format!("top:{id}"), r.contains(self.hover));
            }
            let glyph = match id {
                "theme" => Some(if t.is_dark() {
                    crate::icons::Glyph::Moon
                } else {
                    crate::icons::Glyph::Sun
                }),
                "preview" => Some(crate::icons::Glyph::Preview),
                "dual" => Some(crate::icons::Glyph::Split),
                "terminal" => Some(crate::icons::Glyph::Terminal),
                "settings" => Some(crate::icons::Glyph::Gear),
                "view-list" => Some(crate::icons::Glyph::List),
                "view-grid" => Some(crate::icons::Glyph::Grid),
                "view-columns" => Some(crate::icons::Glyph::Columns),
                _ => Some(crate::icons::Glyph::Gallery),
            };
            if id == "settings" {
                if let Some(g) = glyph {
                    crate::icons::glyph(
                        p,
                        Rect::new(r.center().x - 9.0, r.center().y - 9.0, 18.0, 18.0),
                        g,
                        t.text,
                    );
                }
            } else {
                let tw = text.width(&label, 12.5);
                let total = tw + 22.0;
                let gx = r.left() + (r.width() - total) / 2.0;
                if let Some(g) = glyph {
                    crate::icons::glyph(
                        p,
                        Rect::new(gx, r.center().y - 8.0, 16.0, 16.0),
                        g,
                        if on { t.accent } else { t.text_muted },
                    );
                }
                text.draw(p, &label, gx + 22.0, r.center().y + 4.5, 12.5, t.text);
            }
        }
    }

    // ---- dual pane -------------------------------------------------------
    pub(crate) fn pane_rects(&self, w: f32, h: f32) -> (Rect, Rect) {
        let right = self.content_right(w);
        let left = self.content_left(w);
        let top = content_top();
        let mid = left + (right - left) * self.dual_split.clamp(0.25, 0.75);
        (
            Rect::new(
                left,
                top,
                mid - left,
                h - top - STATUS_H - self.terminal.height(),
            ),
            Rect::new(
                mid,
                top,
                right - mid,
                h - top - STATUS_H - self.terminal.height(),
            ),
        )
    }
    fn draw_pane(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        state: &TabState,
        active: bool,
    ) {
        let t = &self.theme;
        // Opaque header: in Glass the translucent surface let the
        // sort-header text behind it show through.
        p.fill_rect(
            Rect::new(rect.left(), rect.top() - HEADER_H, rect.width(), HEADER_H),
            t.dialog_surface(),
        );
        crate::icons::entry(
            p,
            Rect::new(rect.left() + 12.0, rect.top() - HEADER_H + 7.0, 24.0, 24.0),
            crabby_core::Kind::Folder,
            true,
            t,
        );
        let folder_name = state
            .current
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| state.current.display().to_string());
        let name = text.fit(&folder_name, 13.5, 180.0);
        text.draw(
            p,
            &name,
            rect.left() + 44.0,
            rect.top() - 14.0,
            13.5,
            if active { t.accent } else { t.text },
        );
        let name_w = text.width(&name, 13.5);
        text.draw(
            p,
            &text.fit(
                &state.current.display().to_string(),
                11.5,
                (rect.width() - 210.0 - name_w).max(0.0),
            ),
            rect.left() + 54.0 + name_w,
            rect.top() - 14.0,
            11.5,
            t.text_muted,
        );
        // Item count + Active pill on the header's trailing edge.
        let count = i18n::tf(
            "common.items",
            &[("count", &i18n::fmt_int(state.visible.len() as i64))],
        );
        let cw = text.width(&count, 11.5);
        text.draw(
            p,
            &count,
            rect.right() - 86.0 - cw,
            rect.top() - 14.0,
            11.5,
            t.text_muted,
        );
        if active {
            let pill = Rect::new(rect.right() - 74.0, rect.top() - HEADER_H + 8.0, 62.0, 22.0);
            p.rounded_rect(pill, 11.0, t.accent);
            let label = i18n::t("pane.active");
            let lw = text.width(&label, 11.5);
            text.draw(
                p,
                &label,
                pill.center().x - lw / 2.0,
                pill.center().y + 4.0,
                11.5,
                t.accent_text,
            );
            p.fill_rect(
                Rect::new(rect.left(), rect.top() - 3.0, rect.width(), 3.0),
                t.accent,
            );
        }
        if let Some(empty) = self.content_state(state, active) {
            self.draw_content_state(p, text, rect, &empty);
        }
        p.push_clip(rect);
        // Grouped panes render header bands with the same core
        // geometry as single-pane list (draw/click/wheel agree).
        let headers = &state.group_headers;
        let scroll = if headers.is_empty() {
            Viewport::new(state.visible.len(), 1, self.row_h(), rect.height())
                .visible_window(state.scroll)
                .scroll
        } else {
            let max_scroll = (crabby_core::grouped_content_height(
                state.visible.len(),
                headers.len(),
                self.row_h(),
                crate::GROUP_BAND_H,
            ) - rect.height())
            .max(0.0);
            state.scroll.clamp(0.0, max_scroll)
        };
        for (hi, header) in headers.iter().enumerate() {
            let y = rect.top()
                + crabby_core::grouped_header_top(hi, headers, self.row_h(), crate::GROUP_BAND_H)
                - scroll;
            if y + crate::GROUP_BAND_H < rect.top() || y > rect.bottom() {
                continue;
            }
            let band = Rect::new(
                rect.left() + 6.0,
                y + 2.0,
                rect.width() - 12.0,
                crate::GROUP_BAND_H - 4.0,
            );
            p.rounded_rect(band, 6.0, t.surface_hover);
            let mut label = format!(
                "{} {}  ({})",
                if header.collapsed { "▸" } else { "▾" },
                i18n::group_bucket_label(&header.id, &header.label),
                i18n::fmt_int(header.count as i64)
            );
            if header.total_size > 0 {
                label.push_str(&format!("  ·  {}", i18n::fmt_size(header.total_size)));
            }
            let label = text.fit(&label, 12.5, rect.width() - 32.0);
            text.draw(
                p,
                &label,
                rect.left() + 16.0,
                y + crate::GROUP_BAND_H / 2.0 + 4.5,
                12.5,
                t.text,
            );
        }
        let start_vi = ((scroll / self.row_h()) as usize)
            .saturating_sub(headers.len() + 1)
            .min(state.visible.len());
        for vi in start_vi..state.visible.len() {
            let Some(entry) = state.visible.get(vi).and_then(|&i| state.entries.get(i)) else {
                continue;
            };
            let y = rect.top()
                + crabby_core::grouped_row_top(vi, headers, self.row_h(), crate::GROUP_BAND_H)
                - scroll;
            if y > rect.bottom() {
                break;
            }
            if y + self.row_h() < rect.top() {
                continue;
            }
            if state.selected.contains(&entry.path) {
                p.fill_rect(
                    Rect::new(rect.left(), y, rect.width(), self.row_h()),
                    if active {
                        t.surface_selected
                    } else {
                        t.surface_hover
                    },
                );
            } else {
                let row = Rect::new(
                    rect.left() + 6.0,
                    y + 2.0,
                    rect.width() - 12.0,
                    self.row_h() - 4.0,
                );
                self.draw_hover(
                    p,
                    row,
                    6.0,
                    format!("pane-row:{}", entry.path.display()),
                    row.contains(self.hover),
                );
            }
            crate::icons::entry(
                p,
                Rect::new(rect.left() + 12.0, y + 6.0, 24.0, 24.0),
                entry.kind,
                entry.is_dir,
                t,
            );
            let fitted = text.fit(&entry.name, 13.5, rect.width() - 130.0);
            let name_w = text.width(&fitted, 13.5);
            text.draw(p, &fitted, rect.left() + 46.0, y + 24.0, 13.5, t.text);
            let used = self.draw_entry_marks(
                p,
                text,
                entry,
                rect.left() + 52.0 + name_w,
                y + self.row_h() / 2.0,
            );
            self.draw_git_badge(
                p,
                text,
                entry,
                rect.left() + 56.0 + name_w + used,
                y + self.row_h() / 2.0,
            );
            let size = if entry.is_dir {
                "—".into()
            } else {
                format_size(entry.size)
            };
            let sw = text.width(&size, 12.5);
            text.draw(
                p,
                &size,
                rect.right() - 14.0 - sw,
                y + 24.0,
                12.5,
                t.text_muted,
            );
        }
        p.pop_clip();
        p.fill_rect(
            Rect::new(
                rect.right() - 1.0,
                rect.top() - HEADER_H,
                1.0,
                rect.height() + HEADER_H,
            ),
            t.border,
        );
    }
    pub(crate) fn draw_dual(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let t = &self.theme;
        let (a, b) = self.pane_rects(w, h);
        let primary = {
            let id = self.tabs.active_id().expect("tab");
            &self.states[&id]
        };
        self.draw_pane(p, text, a, primary, self.active_pane == 0);
        if let Some(state) = &self.pane_b {
            self.draw_pane(p, text, b, state, self.active_pane == 1);
        }
        // Draggable splitter grip (dragging is wired in main's
        // mouse handlers; ratio persists in the session).
        let grip = Rect::new(
            a.right() - 5.0,
            a.top() - HEADER_H,
            10.0,
            a.height() + HEADER_H,
        );
        if self.dual_dragging || grip.contains(self.hover) {
            p.rounded_rect(
                Rect::new(a.right() - 2.0, grip.top(), 4.0, grip.height()),
                2.0,
                t.accent,
            );
        }
        let cy = grip.center().y;
        for dy in [-14.0, 0.0, 14.0] {
            p.circle(
                Point::new(a.right(), cy + dy),
                2.2,
                if self.dual_dragging {
                    t.accent
                } else {
                    t.text_muted
                },
            );
        }
    }
    /// Returns true if the click was handled as a dual-pane content click.
    pub(crate) fn dual_click(
        &mut self,
        x: f32,
        y: f32,
        button: MouseButton,
        mods: Modifiers,
        w: f32,
        h: f32,
        text: &TextRenderer,
    ) -> bool {
        if !self.dual || y < content_top() || x < self.content_left(w) || x >= self.content_right(w)
        {
            return false;
        }
        let (a, b) = self.pane_rects(w, h);
        let pane = if a.contains(Point::new(x, y)) { 0 } else { 1 };
        let rect = if pane == 0 { a } else { b };
        if pane != self.active_pane {
            self.remember_current_folder_view();
            self.active_pane = pane;
            self.search.set_text("");
            let here = self.tab_ref().current.clone();
            self.switch_folder_view(&here);
            self.sync_address();
        }
        // Group header band click toggles collapse in this pane.
        if !self.tab_ref().group_headers.is_empty() {
            if let crabby_core::GroupedHit::Header(hi) = crabby_core::grouped_hit(
                y - rect.top() + self.tab_ref().scroll,
                self.tab_ref().visible.len(),
                &self.tab_ref().group_headers,
                self.row_h(),
                crate::GROUP_BAND_H,
            ) {
                if button == MouseButton::Left {
                    if let Some(id) = self.tab_ref().group_headers.get(hi).map(|g| g.id.clone()) {
                        self.toggle_group_collapsed(&id);
                    }
                }
                return true;
            }
        }
        let vi = if self.tab_ref().group_headers.is_empty() {
            ((y - rect.top() + self.tab_ref().scroll) / self.row_h()).floor() as usize
        } else {
            match crabby_core::grouped_hit(
                y - rect.top() + self.tab_ref().scroll,
                self.tab_ref().visible.len(),
                &self.tab_ref().group_headers,
                self.row_h(),
                crate::GROUP_BAND_H,
            ) {
                crabby_core::GroupedHit::Row(vi) => vi,
                _ => usize::MAX,
            }
        };
        match button {
            MouseButton::Right => {
                if vi < self.tab_ref().visible.len() {
                    self.select_click(vi, Modifiers::NONE);
                    self.open_menu(x, y, w, h, text, true);
                } else {
                    self.open_menu(x, y, w, h, text, false);
                }
            }
            MouseButton::Left => {
                if vi < self.tab_ref().visible.len() {
                    let entry = self.visible_entry(vi).cloned();
                    self.select_click(vi, mods);
                    if let Some(entry) = entry {
                        let now = Instant::now();
                        let double = register_click(&mut self.last_click, entry.path.clone(), now);
                        if (double || self.settings.single_click) && !mods.primary() && !mods.shift
                        {
                            self.open_entry(&entry);
                        }
                    }
                } else if !mods.primary() && !mods.shift {
                    self.tab().selected.clear();
                }
            }
            _ => {}
        }
        true
    }
    pub(crate) fn on_wheel(&mut self, delta_y: f32, w: f32, h: f32) {
        if let Some(batch) = &mut self.batch {
            if delta_y > 0.0 {
                batch.scroll = (batch.scroll + 1).min(batch.paths.len().saturating_sub(1));
            } else if delta_y < 0.0 {
                batch.scroll = batch.scroll.saturating_sub(1);
            }
            return;
        }
        // A tall context menu scrolls under the wheel instead of
        // the listing behind it.
        if let Some(menu) = &mut self.menu {
            if menu.bounds().contains(self.hover) {
                menu.mouse_wheel(delta_y);
                return;
            }
        }
        if self.settings_dlg.is_some() || self.confirm_delete.is_some() {
            return;
        }
        if self.network.job.is_some() || self.network.confirm_delete.is_some() {
            return;
        }
        if self.properties_wheel(delta_y) {
            return;
        }
        if self.wizard_wheel(delta_y) {
            return;
        }
        if self.name_audit_wheel(delta_y) {
            return;
        }
        if self.compare_wheel(delta_y) {
            return;
        }
        if self.organize_wheel(delta_y) {
            return;
        }
        if self.storage_wheel(delta_y) {
            return;
        }
        if self.links_wheel(delta_y) {
            return;
        }
        if self.journal_wheel(delta_y) {
            return;
        }
        if self.archive.session.is_some()
            && self.hover.x >= self.content_left(w)
            && self.hover.x < self.content_right(w)
        {
            self.archive_wheel(delta_y);
            return;
        }
        if self.network.session.is_some()
            && self.hover.x >= self.content_left(w)
            && self.hover.x < self.content_right(w)
        {
            self.network_wheel(delta_y);
            return;
        }
        if self.terminal.open && self.terminal_rect(w, h).contains(self.hover) {
            self.terminal.scroll_by(if delta_y > 0.0 { -3 } else { 3 });
            return;
        }
        if self.column_wheel(delta_y, w, h) {
            return;
        }
        if self.view == ViewMode::Gallery && !self.dual {
            self.gallery_step(if delta_y > 0.0 { 1 } else { -1 });
            return;
        }
        if let Some(global) = &mut self.global {
            let step = if delta_y > 0.0 { 1 } else { -1 };
            let next = global.sel as isize + step;
            global.sel = next.clamp(0, global.results.len().saturating_sub(1) as isize) as usize;
            return;
        }
        if self.dup_view.is_some() {
            self.overlay_scroll = (self.overlay_scroll + delta_y * 3.0).max(0.0);
            return;
        }
        if self.dual {
            let (a, _) = self.pane_rects(w, h);
            let pane = if self.hover.x < a.right() { 0 } else { 1 };
            let saved = self.active_pane;
            self.active_pane = pane;
            let pane_h = h - content_top() - STATUS_H - self.terminal.height();
            if self.tab_ref().group_headers.is_empty() {
                let vp = Viewport::new(self.tab_ref().visible.len(), 1, self.row_h(), pane_h);
                self.tab().scroll = vp.clamp_scroll(self.tab_ref().scroll + delta_y * self.row_h());
            } else {
                let max_scroll = (crabby_core::grouped_content_height(
                    self.tab_ref().visible.len(),
                    self.tab_ref().group_headers.len(),
                    self.row_h(),
                    crate::GROUP_BAND_H,
                ) - pane_h)
                    .max(0.0);
                self.tab().scroll =
                    (self.tab_ref().scroll + delta_y * self.row_h()).clamp(0.0, max_scroll);
            }
            self.active_pane = saved;
            return;
        }
        let content_h = h - content_top() - STATUS_H - self.terminal.height();
        if self.view == ViewMode::Grid && !self.tab_ref().group_headers.is_empty() {
            // Grouped grid height includes header bands.
            let cols = grid_cols(self.content_right(w) - self.content_left(w));
            let max_scroll = (10.0
                + crabby_core::grouped_grid_content_height(
                    self.tab_ref().visible.len(),
                    &self.tab_ref().group_headers,
                    cols,
                    self.cell_h(),
                    crate::GROUP_BAND_H,
                )
                - content_h)
                .max(0.0);
            self.tab().scroll =
                (self.tab_ref().scroll + delta_y * self.cell_h()).clamp(0.0, max_scroll);
            return;
        }
        if self.view == ViewMode::List && !self.tab_ref().group_headers.is_empty() {
            // Grouped list height includes header bands.
            let max_scroll = (crabby_core::grouped_content_height(
                self.tab_ref().visible.len(),
                self.tab_ref().group_headers.len(),
                self.row_h(),
                crate::GROUP_BAND_H,
            ) - content_h)
                .max(0.0);
            self.tab().scroll =
                (self.tab_ref().scroll + delta_y * self.row_h()).clamp(0.0, max_scroll);
            return;
        }
        let cols = grid_cols(self.content_right(w) - self.content_left(w));
        let (vp_cols, step) = if self.is_grid() {
            (cols, self.cell_h())
        } else {
            (1, self.row_h())
        };
        let vp = Viewport::new(self.tab_ref().visible.len(), vp_cols, step, content_h);
        self.tab().scroll = vp.clamp_scroll(self.tab_ref().scroll + delta_y * step);
    }

    // ---- command palette -------------------------------------------------
    pub(crate) fn palette_matches(&self) -> Vec<usize> {
        let Some(pal) = &self.palette else {
            return Vec::new();
        };
        let q = pal.field.text().trim().to_string();
        let mut scored: Vec<(i32, usize)> = self
            .palette_items()
            .iter()
            .enumerate()
            .filter_map(|(i, item)| fuzzy_score(&q, &item.label).map(|s| (s, i)))
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        scored.into_iter().map(|(_, i)| i).collect()
    }
    pub(crate) fn open_palette(&mut self) {
        self.palette = Some(Palette {
            field: TextField::new(ui::WidgetId(10), &i18n::t("palette.type_command")),
            sel: 0,
        });
        self.focus = Focus::None;
    }
    pub(crate) fn run_command(&mut self, id: &str, window: &mut dyn Window) {
        if let Some(namespaced) = id.strip_prefix("plugin:") {
            self.run_plugin_command(namespaced, window);
            return;
        }
        match id {
            "global-search" => self.open_global_search(None),
            "quick-look" => {
                if !self.selected_entries().is_empty() {
                    self.quicklook = true;
                }
            }
            "toggle-preview" => self.toggle_preview(),
            "toggle-theme" => self.toggle_theme(),
            "toggle-dual" => self.toggle_dual(),
            "switch-pane" => self.switch_pane(),
            "batch-rename" => self.open_batch(),
            "duplicates" => self.open_duplicates(),
            "treemap" => self.open_treemap(),
            "name-audit" => self.open_name_audit(),
            "storage" => self.open_storage(),
            "links" => self.open_links(),
            "journal" => self.open_journal(),
            "checksum-create" => self.run_checksum_create(),
            id if checksum_create_alg(id).is_some() => {
                self.run_checksum_create_alg(checksum_create_alg(id).unwrap())
            }
            "checksum-verify" => self.run_checksum_verify(),
            "nearby" => self.open_nearby(),
            "nearby-receiver" => {
                let status = self.nearby_net.toggle_receiver();
                self.tab().status = status;
                if self.nearby.is_none() {
                    self.open_nearby();
                }
            }
            "new-folder" => self.new_folder(),
            "new-tab" => self.new_tab(),
            "refresh" => self.reload(),
            "toggle-hidden" => self.toggle_show_hidden(),
            "view-list" => self.set_view(ViewMode::List),
            "view-grid" => self.set_view(ViewMode::Grid),
            "view-columns" => self.set_view(ViewMode::Columns),
            "view-gallery" => self.set_view(ViewMode::Gallery),
            "toggle-terminal" => self.toggle_terminal(),
            "properties" => self.show_properties(),
            "copy-path" => self.menu_action("copy-path", window),
            "trash" => self.trash_selected(),
            "go-home" => {
                if let Some(home) = crabby_core::home_dir() {
                    self.navigate(home);
                }
            }
            "go-up" => {
                if let Some(parent) = self.tab_ref().current.parent().map(|p| p.to_path_buf()) {
                    self.navigate(parent);
                }
            }
            "sort-name" => {
                self.set_sort_spec(crabby_core::SortSpec::single(SortKey::Name, true));
            }
            "sort-size" => {
                self.set_sort_spec(crabby_core::SortSpec::single(SortKey::Size, false));
            }
            "sort-date" => {
                self.set_sort_spec(crabby_core::SortSpec::single(SortKey::Modified, false));
            }
            "tags" => self.open_tag_dialog(),
            "open-with" => self.open_with_selected(),
            "trash-browser" => self.open_trash_browser(),
            "this-pc" => self.open_volumes(),
            "cleanup" => self.open_cleanup(),
            "toggle-shelf" => self.toggle_shelf(),
            "add-shelf" => self.add_selected_to_shelf(),
            "paste-file" => self.paste_as_file(window),
            "clear-tag-filter" => {
                self.tag_filter = None;
                self.refilter();
            }
            "save-search" => {
                if self.global.is_none() {
                    self.open_global_search(None);
                }
                self.begin_save_search();
            }
            "collections" => self.open_saved_search_manager(),
            "index-cache" => self.open_index_dialog(),
            "clipboard-inspector" => self.open_clipboard_inspector(),
            "keyboard-drag" => self.open_keyboard_drag(),
            "transfer-queue" => self.open_transfer_queue(),
            "copy-preview" => self.copy_preview_text(window),
            "settings" => self.open_settings(0),
            "check-updates" => self.check_for_updates(true),
            "reload-plugins" => {
                let status = self.reload_plugins();
                self.tab().status = status;
            }
            "compress-zip" => self.compress_selected(crate::archive_ui::CompressFormat::Zip),
            "compress-targz" => self.compress_selected(crate::archive_ui::CompressFormat::TarGz),
            "compress-7z" => self.compress_selected(crate::archive_ui::CompressFormat::SevenZip),
            "open-archive" => {
                if let Some(e) = self.selected_entries().into_iter().next() {
                    self.try_open_archive(&e.path.clone());
                }
            }
            "extract-here" | "extract-folder" => {
                if let Some(e) = self.selected_entries().into_iter().next() {
                    self.extract_archive_file(&e.path.clone(), id == "extract-folder");
                }
            }
            "arc-extract" => self.archive_extract(false, false),
            "arc-extract-all" => self.archive_extract(true, false),
            "arc-close" => self.archive_close(),
            "migration" => self.open_wizard(),
            "compare" => self.open_compare(),
            "organize" => self.open_organize(),
            "pin" => self.toggle_pin_selected(),
            "speed-test" => self.open_speed_test(false),
            "toggle-reduce-motion" => {
                self.settings.reduce_motion = !self.settings.reduce_motion;
                self.apply_reduce_motion();
                self.save_settings();
                self.tab().status = i18n::t(if self.settings.reduce_motion {
                    "status.reduce_motion_on"
                } else {
                    "status.reduce_motion_off"
                });
            }
            "network-connect" => self.open_network_dialog(None),
            "network-disconnect" => self.network_disconnect(),
            "select-all" => {
                let paths: Vec<PathBuf> = self
                    .tab_ref()
                    .visible
                    .iter()
                    .filter_map(|&i| self.tab_ref().entries.get(i))
                    .map(|e| e.path.clone())
                    .collect();
                self.tab().selected = paths.into_iter().collect();
            }
            _ => {}
        }
    }
    fn draw_palette(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(pal) = &self.palette else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let matches = self.palette_matches();
        let bw = 560.0f32.min(w - 40.0);
        let rows = matches.len().min(10);
        let bh = 76.0 + rows as f32 * 38.0 + 14.0;
        let r = Rect::new((w - bw) / 2.0, (h * 0.16).min(h - bh - 20.0), bw, bh);
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 8.0),
            28.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 14.0, t.dialog_surface());
        p.border(r, 14.0, 1.0, t.border);
        self.draw_field(
            p,
            text,
            Rect::new(r.left() + 16.0, r.top() + 14.0, bw - 32.0, 40.0),
            &pal.field,
            true,
        );
        if matches.is_empty() {
            text.draw(
                p,
                &i18n::t("palette.no_matches"),
                r.left() + 24.0,
                r.top() + 92.0,
                13.5,
                t.text_muted,
            );
        }
        let items = self.palette_items();
        for (row, &ci) in matches.iter().take(10).enumerate() {
            let (label, shortcut) = (&items[ci].label, &items[ci].shortcut);
            let y = r.top() + 66.0 + row as f32 * 38.0;
            if row == pal.sel.min(matches.len().saturating_sub(1)) {
                p.rounded_rect(
                    Rect::new(r.left() + 10.0, y, bw - 20.0, 34.0),
                    8.0,
                    t.surface_selected,
                );
            }
            text.draw(p, label, r.left() + 24.0, y + 23.0, 14.0, t.text);
            if !shortcut.is_empty() {
                let sw = text.width(shortcut, 12.0);
                text.draw(
                    p,
                    shortcut,
                    r.right() - 24.0 - sw,
                    y + 23.0,
                    12.0,
                    t.text_muted,
                );
            }
        }
    }

    // ---- batch rename ----------------------------------------------------
    pub(crate) fn open_batch(&mut self) {
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if paths.is_empty() {
            self.tab().status = i18n::t("batch.select_first");
            return;
        }
        let mut field = TextField::new(ui::WidgetId(11), &i18n::t("batch.pattern_ph"));
        field.set_text("{name} ({n}).{ext}");
        field.select_all();
        self.batch = Some(BatchDlg {
            field,
            find: TextField::new(ui::WidgetId(12), "Find in name"),
            replace: TextField::new(ui::WidgetId(13), "Replace with"),
            focus_idx: 0,
            case: crabby_core::RenameCase::Keep,
            start: 1,
            step: 1,
            scroll: 0,
            error: None,
            paths,
        });
        self.focus = Focus::None;
    }

    fn batch_rect(w: f32, h: f32, count: usize) -> Rect {
        let bw = 780.0f32.min(w - 40.0);
        // Shrink to the preview: no dead space under short batches.
        let rows = count.clamp(3, 8) as f32;
        let bh = (362.0 + rows * 36.0).min(h - 40.0);
        Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
    }
    fn batch_visible_rows(r: Rect) -> usize {
        (((r.height() - 334.0) / 36.0).floor() as usize).clamp(3, 8)
    }
    /// (pattern, find, replace) field rects.
    fn batch_field_rects(r: Rect) -> (Rect, Rect, Rect) {
        let half = (r.width() - 60.0) / 2.0;
        (
            Rect::new(r.left() + 24.0, r.top() + 70.0, r.width() - 48.0, 38.0),
            Rect::new(r.left() + 24.0, r.top() + 154.0, half, 36.0),
            Rect::new(r.left() + 36.0 + half, r.top() + 154.0, half, 36.0),
        )
    }
    /// Case chips + start/step steppers: (rect, action id).
    /// Fixed offsets so labels, value boxes, and hit rects agree:
    /// Case chips end at +342, Start stepper +404..+516, Step
    /// stepper +578..+690 (dialog is 780 wide at full size).
    fn batch_chip_rects(r: Rect) -> Vec<(Rect, &'static str)> {
        let y = r.top() + 202.0;
        let mut out = Vec::new();
        let mut x = r.left() + 64.0;
        for (id, w) in [
            ("case-keep", 64.0),
            ("case-lower", 64.0),
            ("case-upper", 72.0),
            ("case-title", 60.0),
        ] {
            out.push((Rect::new(x, y, w, 30.0), id));
            x += w + 6.0;
        }
        for (minus_x, minus_id, plus_id) in [(404.0, "start-", "start+"), (578.0, "step-", "step+")]
        {
            out.push((Rect::new(r.left() + minus_x, y, 30.0, 30.0), minus_id));
            out.push((Rect::new(r.left() + minus_x + 82.0, y, 30.0, 30.0), plus_id));
        }
        out
    }
    fn batch_button_rects(r: Rect) -> (Rect, Rect) {
        (
            Rect::new(r.right() - 296.0, r.bottom() - 58.0, 120.0, 40.0),
            Rect::new(r.right() - 164.0, r.bottom() - 58.0, 140.0, 40.0),
        )
    }

    pub(crate) fn apply_batch(&mut self) {
        let Some(batch) = &self.batch else { return };
        let spec = batch.spec();
        let (_, summary) = crabby_core::analyze_batch_rename(&batch.paths, &spec);
        if !summary.can_apply() {
            if let Some(batch) = &mut self.batch {
                batch.error = Some(
                    if summary.ready == 0 && summary.conflicts == 0 && summary.invalid == 0 {
                        "Nothing to rename: every name is unchanged".into()
                    } else {
                        "Fix conflicts and invalid names before renaming".into()
                    },
                );
            }
            return;
        }
        let batch = self.batch.take().unwrap();
        // Journaled execution: opjournal planner (chains/cycles
        // ordered, temp staging) with a write-ahead transaction,
        // so a crash mid-batch is recoverable and the batch is
        // one undo step. See journal_depth.
        match self.journaled_batch_rename(&batch.paths, &spec) {
            Ok(new_paths) => {
                self.reload();
                self.tab().selected = new_paths.into_iter().collect();
                self.tab().status = i18n::t("batch.done");
            }
            Err(e) => {
                self.reload();
                self.tab().status = i18n::tf("batch.failed", &[("error", &e)]);
            }
        }
    }

    pub(crate) fn batch_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.batch.is_none() {
            return false;
        }
        let r = Self::batch_rect(
            w,
            h,
            self.batch.as_ref().map(|b| b.paths.len()).unwrap_or(0),
        );
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.batch = None;
            return true;
        }
        let (pattern, find, replace) = Self::batch_field_rects(r);
        for (i, rect) in [pattern, find, replace].iter().enumerate() {
            if rect.contains(pt) {
                if let Some(batch) = &mut self.batch {
                    batch.focus_idx = i;
                }
                return true;
            }
        }
        for (rect, id) in Self::batch_chip_rects(r) {
            if rect.contains(pt) {
                if let Some(batch) = &mut self.batch {
                    batch.error = None;
                    match id {
                        "case-keep" => batch.case = crabby_core::RenameCase::Keep,
                        "case-lower" => batch.case = crabby_core::RenameCase::Lower,
                        "case-upper" => batch.case = crabby_core::RenameCase::Upper,
                        "case-title" => batch.case = crabby_core::RenameCase::Title,
                        "start-" => batch.start = batch.start.saturating_sub(1),
                        "start+" => batch.start = (batch.start + 1).min(999_999),
                        "step-" => batch.step = batch.step.saturating_sub(1).max(1),
                        "step+" => batch.step = (batch.step + 1).min(999),
                        _ => {}
                    }
                }
                return true;
            }
        }
        let (cancel, apply) = Self::batch_button_rects(r);
        if cancel.contains(pt) {
            self.batch = None;
        } else if apply.contains(pt) {
            self.apply_batch();
        }
        true
    }

    fn draw_batch(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(batch) = &self.batch else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let spec = batch.spec();
        let (previews, summary) = crabby_core::analyze_batch_rename(&batch.paths, &spec);
        let r = Self::batch_rect(w, h, batch.paths.len());
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 8.0),
            28.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 16.0, t.dialog_surface());
        p.border(r, 16.0, 1.0, t.border);
        // Header: glyph, title, accent rule.
        crate::icons::glyph(
            p,
            Rect::new(r.left() + 24.0, r.top() + 18.0, 22.0, 22.0),
            crate::icons::Glyph::List,
            t.accent,
        );
        text.draw(
            p,
            &i18n::tf(
                "batch.title",
                &[("count", &i18n::fmt_int(batch.paths.len() as i64))],
            ),
            r.left() + 56.0,
            r.top() + 36.0,
            18.0,
            t.text,
        );
        p.rounded_rect(
            Rect::new(r.left() + 24.0, r.top() + 50.0, 44.0, 4.0),
            2.0,
            t.accent,
        );
        let (pattern_r, find_r, replace_r) = Self::batch_field_rects(r);
        text.draw(
            p,
            "Pattern",
            r.left() + 24.0,
            r.top() + 66.0,
            11.5,
            t.text_muted,
        );
        self.draw_field(p, text, pattern_r, &batch.field, batch.focus_idx == 0);
        text.draw(
            p,
            &i18n::t("batch.placeholders"),
            r.left() + 24.0,
            r.top() + 128.0,
            12.0,
            t.text_muted,
        );
        text.draw(
            p,
            "Find",
            find_r.left(),
            r.top() + 150.0,
            11.5,
            t.text_muted,
        );
        text.draw(
            p,
            "Replace",
            replace_r.left(),
            r.top() + 150.0,
            11.5,
            t.text_muted,
        );
        self.draw_field(p, text, find_r, &batch.find, batch.focus_idx == 1);
        self.draw_field(p, text, replace_r, &batch.replace, batch.focus_idx == 2);
        // Case chips + sequence steppers.
        text.draw(
            p,
            "Case",
            r.left() + 24.0,
            r.top() + 222.0,
            11.5,
            t.text_muted,
        );
        let case_labels = [
            ("Keep", crabby_core::RenameCase::Keep),
            ("lower", crabby_core::RenameCase::Lower),
            ("UPPER", crabby_core::RenameCase::Upper),
            ("Title", crabby_core::RenameCase::Title),
        ];
        let chips = Self::batch_chip_rects(r);
        for (i, (label, case)) in case_labels.iter().enumerate() {
            self.draw_chip(
                p,
                text,
                chips[i].0,
                label,
                batch.case == *case,
                format!("batch-case:{label}"),
            );
        }
        // Start / step labels sit left of their steppers.
        let start_minus = chips[4].0;
        let step_minus = chips[6].0;
        text.draw(
            p,
            "Start",
            start_minus.left() - 46.0,
            r.top() + 222.0,
            11.5,
            t.text_muted,
        );
        text.draw(
            p,
            "Step",
            step_minus.left() - 42.0,
            r.top() + 222.0,
            11.5,
            t.text_muted,
        );
        for (rect, id) in &chips[4..] {
            self.draw_chip(
                p,
                text,
                *rect,
                if id.ends_with('-') { "−" } else { "+" },
                false,
                format!("batch:{id}"),
            );
        }
        for (minus, value) in [(start_minus, batch.start), (step_minus, batch.step)] {
            let box_r = Rect::new(minus.right() + 4.0, minus.top(), 44.0, 30.0);
            p.rounded_rect(box_r, 8.0, t.background);
            p.border(box_r, 8.0, 1.0, t.border);
            let label = value.to_string();
            let lw = text.width(&label, 12.5);
            text.draw(
                p,
                &label,
                box_r.center().x - lw / 2.0,
                box_r.center().y + 4.5,
                12.5,
                t.text,
            );
        }
        // Summary bar.
        let summary_y = r.top() + 244.0;
        p.rounded_rect(
            Rect::new(r.left() + 24.0, summary_y, r.width() - 48.0, 32.0),
            9.0,
            t.surface_hover,
        );
        let summary_text = format!(
            "{} ready   ·   {} unchanged   ·   {} conflict{}   ·   {} invalid",
            summary.ready,
            summary.unchanged,
            summary.conflicts,
            if summary.conflicts == 1 { "" } else { "s" },
            summary.invalid
        );
        text.draw(
            p,
            &summary_text,
            r.left() + 40.0,
            summary_y + 21.0,
            12.5,
            if summary.conflicts + summary.invalid > 0 {
                t.danger
            } else {
                t.text
            },
        );
        let visible = Self::batch_visible_rows(r);
        let first = batch.scroll.min(previews.len().saturating_sub(visible));
        if previews.len() > visible {
            let range = format!(
                "Showing {}–{} of {}",
                first + 1,
                (first + visible).min(previews.len()),
                previews.len()
            );
            let rw = text.width(&range, 12.0);
            text.draw(
                p,
                &range,
                r.right() - 40.0 - rw,
                summary_y + 21.0,
                12.0,
                t.text_muted,
            );
        }
        // Preview rows: icon, old name, arrow, new name, status pill.
        let list_top = r.top() + 286.0;
        for (row, preview) in previews.iter().skip(first).take(visible).enumerate() {
            let y = list_top + row as f32 * 36.0;
            let row_r = Rect::new(r.left() + 16.0, y, r.width() - 32.0, 34.0);
            if row % 2 == 0 {
                p.rounded_rect(row_r, 8.0, t.surface_hover);
            }
            let is_dir = preview.plan.from.is_dir();
            crate::icons::entry(
                p,
                Rect::new(row_r.left() + 10.0, y + 5.0, 24.0, 24.0),
                if is_dir {
                    crabby_core::Kind::Folder
                } else {
                    crabby_core::Kind::Document
                },
                is_dir,
                t,
            );
            let old = preview
                .plan
                .from
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let col_w = (r.width() - 250.0) / 2.0;
            text.draw(
                p,
                &text.fit(&old, 13.0, col_w),
                row_r.left() + 44.0,
                y + 22.0,
                13.0,
                t.text_muted,
            );
            let arrow_x = row_r.left() + 52.0 + col_w;
            p.line(
                Point::new(arrow_x, y + 17.0),
                Point::new(arrow_x + 18.0, y + 17.0),
                1.8,
                t.accent,
            );
            p.line(
                Point::new(arrow_x + 12.0, y + 11.0),
                Point::new(arrow_x + 19.0, y + 17.0),
                1.8,
                t.accent,
            );
            p.line(
                Point::new(arrow_x + 12.0, y + 23.0),
                Point::new(arrow_x + 19.0, y + 17.0),
                1.8,
                t.accent,
            );
            let blocking = preview.status.is_blocking();
            text.draw(
                p,
                &text.fit(&preview.plan.new_name, 13.0, col_w),
                arrow_x + 28.0,
                y + 22.0,
                13.0,
                if blocking { t.danger } else { t.text },
            );
            // Status pill (invalid rows carry the reason).
            let pill_label = match preview.status {
                crabby_core::RenameStatus::Invalid(why) => format!("Invalid: {why}"),
                other => other.label().to_string(),
            };
            let pill_w = (text.width(&pill_label, 11.5) + 22.0).min(230.0);
            let pill = Rect::new(row_r.right() - pill_w - 8.0, y + 6.0, pill_w, 22.0);
            let (fill, fg) = match preview.status {
                crabby_core::RenameStatus::Ready => (t.surface_selected, t.accent),
                crabby_core::RenameStatus::Unchanged => (t.control, t.text_muted),
                _ => (t.danger, t.danger_text),
            };
            p.rounded_rect(pill, 11.0, fill);
            text.draw(
                p,
                &text.fit(&pill_label, 11.5, pill_w - 16.0),
                pill.left() + 11.0,
                pill.center().y + 4.0,
                11.5,
                fg,
            );
        }
        // Scrollbar for long batches.
        if previews.len() > visible {
            let track = Rect::new(r.right() - 14.0, list_top, 4.0, visible as f32 * 36.0);
            let thumb_h = (track.height() * visible as f32 / previews.len() as f32).max(28.0);
            let max_first = previews.len() - visible;
            let thumb_y =
                track.top() + (track.height() - thumb_h) * (first as f32 / max_first as f32);
            p.rounded_rect(track, 2.0, t.border);
            p.rounded_rect(
                Rect::new(track.left(), thumb_y, 4.0, thumb_h),
                2.0,
                t.text_muted,
            );
        }
        // Footer: hint / error, Cancel, Rename.
        if let Some(error) = &batch.error {
            text.draw(
                p,
                &text.fit(error, 12.5, r.width() - 340.0),
                r.left() + 24.0,
                r.bottom() - 34.0,
                12.5,
                t.danger,
            );
        } else {
            text.draw(
                p,
                &i18n::t("batch.footer"),
                r.left() + 24.0,
                r.bottom() - 34.0,
                12.0,
                t.text_muted,
            );
        }
        let (cancel, apply) = Self::batch_button_rects(r);
        self.draw_segment(p, text, cancel, &i18n::t("common.cancel"), false);
        if summary.can_apply() {
            self.draw_segment(
                p,
                text,
                apply,
                &i18n::tf(
                    "batch.rename_n",
                    &[("count", &i18n::fmt_int(summary.ready as i64))],
                ),
                true,
            );
        } else {
            p.rounded_rect(apply, 8.0, t.control);
            p.border(apply, 8.0, 1.0, t.border);
            let label = i18n::tf(
                "batch.rename_n",
                &[("count", &i18n::fmt_int(summary.ready as i64))],
            );
            let lw = text.width(&label, 13.0);
            text.draw(
                p,
                &label,
                apply.center().x - lw / 2.0,
                apply.center().y + 4.5,
                13.0,
                t.text_faint,
            );
        }
    }

    // ---- duplicates / treemap -------------------------------------------
    pub(crate) fn open_duplicates(&mut self) {
        if self.dup_job.is_some() {
            return;
        }
        let dir = self
            .selected_entries()
            .into_iter()
            .find(|e| e.is_dir)
            .map(|e| e.path)
            .unwrap_or_else(|| self.tab_ref().current.clone());
        self.tab().status = i18n::t("dup.scanning");
        // Bounded worker scan with cancel/progress and an honest
        // partial note: a huge tree must not hang the dialog or
        // present a capped scan as complete.
        let (tx, rx) = channel();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let progress = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (cancel_w, progress_w) = (cancel.clone(), progress.clone());
        std::thread::spawn(move || {
            let report = find_duplicates_with(
                std::slice::from_ref(&dir),
                &DuplicateOptions::default(),
                &cancel_w,
                &mut |done, _| progress_w.store(done, std::sync::atomic::Ordering::SeqCst),
            );
            let _ = tx.send(report);
        });
        self.dup_job = Some(DupJob {
            rx,
            cancel,
            progress,
        });
        self.dup_view = Some(Vec::new());
        self.dup_plan = None;
        self.dup_detect = None;
        self.dup_confirm = false;
        self.overlay_scroll = 0.0;
    }

    /// Drain the duplicate worker. Called every frame.
    pub(crate) fn poll_duplicates(&mut self) -> bool {
        let report = match self.dup_job.as_ref() {
            Some(job) => match job.rx.try_recv() {
                Ok(report) => Some(report),
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    let done = job.progress.load(std::sync::atomic::Ordering::SeqCst);
                    self.tab().status =
                        i18n::tf("sto.scanning", &[("count", &i18n::fmt_int(done as i64))]);
                    return true;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.dup_job = None;
                    self.tab().status = i18n::t("cmp.worker_lost");
                    return true;
                }
            },
            None => None,
        };
        let Some(report) = report else { return false };
        self.dup_job = None;
        if report.cancelled {
            self.dup_view = None;
            self.dup_plan = None;
            self.dup_detect = None;
            self.tab().status = i18n::t("dup.cancelled");
            return true;
        }
        let groups = report.groups;
        let wasted: u64 = groups.iter().map(|g| g.wasted_bytes()).sum();
        let summary = i18n::tf(
            "dup.summary",
            &[
                ("count", &i18n::fmt_int(groups.len() as i64)),
                ("size", &i18n::fmt_size(wasted)),
            ],
        );
        self.tab().status = if report.truncated {
            format!(
                "{summary} — {}",
                i18n::tf(
                    "dup.partial",
                    &[("count", &i18n::fmt_int(report.files_scanned as i64))],
                )
            )
        } else {
            summary
        };
        self.dup_view = Some(groups);
        self.rebuild_dup_plan();
        true
    }

    /// Core detection plan over the confirmed groups: full
    /// hashes are already known, so every group is confirmed;
    /// the planner contributes keeper selection under the
    /// current rule, name-grouping analysis, hard-link and
    /// protected/system safety gates, and confirmed-vs-potential
    /// reclaim accounting shown above the group list.
    fn rebuild_dup_detect(&mut self) {
        let Some(groups) = &self.dup_view else {
            self.dup_detect = None;
            return;
        };
        let mut candidates = Vec::new();
        for group in groups {
            for path in &group.paths {
                let modified = std::fs::metadata(path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                let mut candidate =
                    crabby_core::dup_detect::DetectCandidate::new(path.clone(), group.size)
                        .with_full_hash(group.sha256_hex.clone());
                if let Some(modified) = modified {
                    candidate = candidate.with_modified(modified);
                }
                candidates.push(candidate);
            }
        }
        let keeper = match self.dup_rule {
            crabby_core::KeepRule::Newest => crabby_core::dup_detect::KeeperPolicy::Newest,
            crabby_core::KeepRule::Oldest => crabby_core::dup_detect::KeeperPolicy::Oldest,
            _ => crabby_core::dup_detect::KeeperPolicy::ShortestPath,
        };
        self.dup_detect = Some(crabby_core::dup_detect::plan_duplicate_detection(
            &candidates,
            &crabby_core::dup_detect::DetectOptions {
                keeper,
                name_grouping: self.dup_name_grouping,
                include_empty: true,
                ..Default::default()
            },
        ));
    }

    /// Rebuild the duplicate cleanup plan under the current keep
    /// rule (Leap-9). Pure preview: touches nothing on disk, and
    /// disarms any pending confirmation because the plan the user
    /// confirmed no longer exists.
    pub(crate) fn rebuild_dup_plan(&mut self) {
        if let Some(groups) = &self.dup_view {
            self.dup_plan = Some(build_plan(
                groups,
                &PlanOptions {
                    rule: self.dup_rule,
                    ..Default::default()
                },
            ));
        }
        self.dup_confirm = false;
        self.rebuild_dup_detect();
    }
    /// Execute the confirmed duplicate plan (Leap-9): trash every
    /// `remove` copy, keep the rest. Linux goes through the core
    /// executor (confirmation fingerprint + per-file re-hash
    /// immediately before each trash move, keeper-survival
    /// guard). Windows/macOS must use the OS Recycle Bin/Trash,
    /// so there the plan is re-validated as a whole first and
    /// only still-verifying copies are recycled; a copy changed
    /// in the tiny window between validation and the OS call is
    /// the documented residual risk on those platforms.
    pub(crate) fn execute_dup_plan(&mut self) {
        let Some(plan) = self.dup_plan.clone() else {
            return;
        };
        self.dup_confirm = false;
        if plan.is_empty() {
            self.tab().status = i18n::t("dup.plan_empty");
            return;
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            // Per-volume: copies on other volumes land in
            // that volume's trash, not the home trash.
            match crabby_core::execute_plan_per_volume(&plan, &plan.fingerprint()) {
                Ok(report) => {
                    // Journal exactly what was trashed (per-file
                    // outcomes), so the cleanup is recoverable /
                    // undoable from the journal after restart.
                    let steps: Vec<crabby_core::opjournal::JournalStep> = report
                        .outcomes
                        .iter()
                        .filter_map(|outcome| match outcome {
                            crabby_core::RemovalOutcome::Trashed { path, trashed_to } => {
                                Some(crabby_core::opjournal::JournalStep::done(
                                    crabby_core::opjournal::JournalStepKind::Trash {
                                        original: path.clone(),
                                        trashed: trashed_to.clone(),
                                    },
                                ))
                            }
                            _ => None,
                        })
                        .collect();
                    if !steps.is_empty() {
                        let label = format!("Duplicate cleanup {} items", steps.len());
                        self.journal_record(&label, steps);
                    }
                    let count = i18n::fmt_int(report.trashed_count() as i64);
                    let size = i18n::fmt_size(report.reclaimed_bytes);
                    self.tab().status = if report.skipped_count() == 0 {
                        i18n::tf("dup.done", &[("count", &count), ("size", &size)])
                    } else {
                        let skipped = i18n::fmt_int(report.skipped_count() as i64);
                        i18n::tf(
                            "dup.done_skipped",
                            &[("count", &count), ("size", &size), ("skipped", &skipped)],
                        )
                    };
                }
                Err(e) => {
                    self.tab().status = i18n::tf("dup.failed", &[("detail", &e)]);
                    return;
                }
            }
        }
        #[cfg(any(windows, target_os = "macos"))]
        {
            let problems = crabby_core::validate_plan(&plan);
            let blocked: std::collections::HashSet<std::path::PathBuf> = problems
                .iter()
                .flat_map(|p| match p {
                    crabby_core::PlanProblem::CandidateChanged { path } => vec![path.clone()],
                    crabby_core::PlanProblem::KeeperUnverified { keep } => plan
                        .groups
                        .iter()
                        .filter(|g| &g.keep == keep)
                        .flat_map(|g| g.remove.clone())
                        .collect(),
                    crabby_core::PlanProblem::Structural { .. } => {
                        plan.groups.iter().flat_map(|g| g.remove.clone()).collect()
                    }
                })
                .collect();
            let paths: Vec<PathBuf> = plan
                .groups
                .iter()
                .flat_map(|g| g.remove.clone())
                .filter(|p| !blocked.contains(p))
                .collect();
            let skipped = plan.files_to_remove() - paths.len();
            if paths.is_empty() {
                self.tab().status = i18n::t("dup.plan_empty");
                return;
            }
            let count = i18n::fmt_int(paths.len() as i64);
            self.do_trash(&paths);
            if skipped > 0 {
                let skipped = i18n::fmt_int(skipped as i64);
                self.tab().status = i18n::tf(
                    "dup.done_skipped_os",
                    &[("count", &count), ("skipped", &skipped)],
                );
            }
        }
        self.dup_view = None;
        self.dup_plan = None;
        self.dup_detect = None;
        self.reload();
    }
    /// Create a `SHA256SUMS` manifest for the current folder
    /// (the default algorithm; see `run_checksum_create_alg`).
    pub(crate) fn run_checksum_create(&mut self) {
        self.run_checksum_create_alg(crabby_core::ChecksumAlg::Sha256);
    }

    /// Create a checksum manifest for the current folder with
    /// `algorithm` (Explorer Leap-8, algorithm choice added
    /// 2026-12-22): bounded recursive hashing of every regular
    /// file, written under the algorithm's conventional name
    /// (`SHA512SUMS`, `B2SUMS`, `B2SSUMS`, `MD5SUMS`,
    /// `checksums.sfv`, ...) in GNU/SFV format so the file
    /// verifies anywhere. Never overwrites an existing
    /// manifest and never writes a truncated
    /// (partial-coverage) one; skipped entries
    /// (hidden/symlink/special/unreadable) are counted in the
    /// status instead of silently omitted, and a weak
    /// algorithm (SHA-1/MD5/CRC-32, only ever chosen
    /// explicitly) is labelled weak in the status.
    pub(crate) fn run_checksum_create_alg(&mut self, algorithm: crabby_core::ChecksumAlg) {
        let dir = self.tab_ref().current.clone();
        let name = algorithm.manifest_name();
        let created = crabby_core::create_manifest(
            &dir,
            algorithm,
            &crabby_core::ManifestOptions {
                max_files: 50_000,
                ..crabby_core::ManifestOptions::default()
            },
            &std::sync::atomic::AtomicBool::new(false),
        );
        match created {
            Ok(created) => {
                let count = i18n::fmt_int(created.entries as i64);
                let mut status = if created.skipped == 0 {
                    i18n::tf("checksum.created", &[("count", &count), ("name", name)])
                } else {
                    let skipped = i18n::fmt_int(created.skipped as i64);
                    i18n::tf(
                        "checksum.created_skipped",
                        &[("count", &count), ("skipped", &skipped), ("name", name)],
                    )
                };
                if algorithm.is_weak() {
                    status.push(' ');
                    status.push_str(&i18n::t("checksum.weak_note"));
                }
                self.tab().status = status;
                self.reload();
            }
            Err(crabby_core::ManifestCreateError::AlreadyExists { .. }) => {
                self.tab().status = i18n::tf("checksum.exists", &[("name", name)]);
            }
            Err(crabby_core::ManifestCreateError::Truncated { .. }) => {
                self.tab().status = i18n::t("checksum.truncated");
            }
            Err(crabby_core::ManifestCreateError::Empty { .. }) => {
                self.tab().status = i18n::t("checksum.empty");
            }
            Err(crabby_core::ManifestCreateError::Io { message, .. }) => {
                self.tab().status = i18n::tf(
                    "checksum.write_failed",
                    &[("name", name), ("detail", &message)],
                );
            }
        }
    }
    /// Verify the current folder against its checksum manifest
    /// (Explorer Leap-8): a selected manifest file wins, otherwise
    /// the strongest conventional name in the folder (SHA256SUMS
    /// before MD5SUMS/SFV). Any supported algorithm verifies
    /// (SHA-512/384, legacy SHA-1/MD5/CRC-32, bare-digest
    /// sidecars); weak-algorithm cleans are labelled weak.
    /// Read-only; reports
    /// OK/failed counts plus the first failures. Malformed or
    /// unsafe manifest lines count as failures, never as passes.
    pub(crate) fn run_checksum_verify(&mut self) {
        let dir = self.tab_ref().current.clone();
        let selected_manifest = self
            .selected_entries()
            .into_iter()
            .find(|e| !e.is_dir && crabby_core::is_manifest_name(&e.name))
            .map(|e| e.path.clone());
        let Some(manifest_path) = selected_manifest.or_else(|| crabby_core::find_manifest(&dir))
        else {
            self.tab().status = i18n::t("checksum.none");
            return;
        };
        // Bound the read: a manifest is a text index, not a blob.
        let text = std::fs::metadata(&manifest_path)
            .ok()
            .filter(|m| m.len() <= 16 * 1024 * 1024)
            .and_then(|_| std::fs::read_to_string(&manifest_path).ok());
        let Some(text) = text else {
            let detail = manifest_path.display().to_string();
            self.tab().status = i18n::tf("checksum.unreadable", &[("detail", &detail)]);
            return;
        };
        let parse = crabby_core::parse_manifest_named(
            &text,
            manifest_path.file_name().and_then(|n| n.to_str()),
        );
        let root = manifest_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| dir.clone());
        let report = crabby_core::verify_manifest(
            &root,
            &parse.entries,
            &crabby_core::VerifyOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
        );
        let ok = i18n::fmt_int(report.ok_count() as i64);
        let failed_total = report.failed_count() + parse.errors.len();
        if failed_total == 0 && report.is_clean() {
            // A clean MD5/SHA-1/SFV verify proves only that the
            // bytes are probably uncorrupted; say so instead of
            // presenting it as SHA-256-grade verification.
            self.tab().status = if report.weak_ok_count() > 0 {
                let weak = i18n::fmt_int(report.weak_ok_count() as i64);
                i18n::tf("checksum.clean_weak", &[("count", &ok), ("weak", &weak)])
            } else {
                i18n::tf("checksum.clean", &[("count", &ok)])
            };
            return;
        }
        let mut examples = report.failure_examples(3);
        for error in &parse.errors {
            if examples.len() >= 3 {
                break;
            }
            examples.push(format!("line {}: {}", error.line, error.reason));
        }
        let detail = examples.join("; ");
        let failed = i18n::fmt_int(failed_total as i64);
        self.tab().status = i18n::tf(
            "checksum.failed",
            &[("ok", &ok), ("failed", &failed), ("detail", &detail)],
        );
    }
    pub(crate) fn open_treemap(&mut self) {
        let mut items: Vec<(String, u64, PathBuf, bool)> = self
            .tab_ref()
            .entries
            .iter()
            .map(|e| {
                let size = if e.is_dir {
                    crabby_core::folder_size(&e.path)
                } else {
                    e.size
                };
                (e.name.clone(), size.max(1), e.path.clone(), e.is_dir)
            })
            .collect();
        items.sort_by(|a, b| b.1.cmp(&a.1));
        self.treemap = Some(items);
    }
    fn content_overlay_rect(&self, w: f32, h: f32) -> Rect {
        Rect::new(
            self.content_left(w),
            TABS_H + TOOLBAR_H,
            self.content_right(w) - self.content_left(w),
            h - TABS_H - TOOLBAR_H - STATUS_H,
        )
    }
    fn draw_duplicates(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(groups) = &self.dup_view else { return };
        let t = &self.theme;
        let r = self.content_overlay_rect(w, h);
        p.fill_rect(r, t.dialog_surface());
        text.draw(
            p,
            &i18n::t("dup.title"),
            r.left() + 20.0,
            r.top() + 36.0,
            18.0,
            t.text,
        );
        let wasted: u64 = groups.iter().map(|g| g.wasted_bytes()).sum();
        text.draw(
            p,
            &i18n::tf(
                "dup.header",
                &[
                    ("count", &i18n::fmt_int(groups.len() as i64)),
                    ("size", &i18n::fmt_size(wasted)),
                ],
            ),
            r.left() + 20.0,
            r.top() + 60.0,
            13.0,
            t.text_muted,
        );
        if let Some(plan) = &self.dup_plan {
            if !plan.is_empty() {
                let (line, color) = if self.dup_confirm {
                    (
                        i18n::tf(
                            "dup.confirm",
                            &[
                                ("count", &i18n::fmt_int(plan.files_to_remove() as i64)),
                                ("size", &i18n::fmt_size(plan.reclaimable_bytes())),
                            ],
                        ),
                        t.danger,
                    )
                } else {
                    (
                        i18n::tf(
                            "dup.plan_line",
                            &[
                                ("rule", &i18n::t(&format!("dup.rule.{}", plan.rule.label()))),
                                ("count", &i18n::fmt_int(plan.files_to_remove() as i64)),
                                ("size", &i18n::fmt_size(plan.reclaimable_bytes())),
                            ],
                        ),
                        t.text_muted,
                    )
                };
                text.draw(p, &line, r.left() + 20.0, r.top() + 82.0, 13.0, color);
            }
        }
        if let Some(detect) = &self.dup_detect {
            let mut gates: Vec<&str> = Vec::new();
            for group in &detect.groups {
                for gate in &group.gates {
                    if !gates.contains(&gate.label()) {
                        gates.push(gate.label());
                    }
                }
            }
            let line = i18n::tf(
                "dup.detect_line",
                &[
                    (
                        "confirmed",
                        &i18n::fmt_int(detect.summary.confirmed_groups as i64),
                    ),
                    ("size", &i18n::fmt_size(detect.summary.reclaimable_bytes)),
                    ("gates", &gates.join(", ")),
                ],
            );
            text.draw(
                p,
                &text.fit(&line, 12.5, r.width() - 40.0),
                r.left() + 20.0,
                r.top() + 104.0,
                12.5,
                t.text_muted,
            );
            let mode = i18n::t(match self.dup_name_grouping {
                crabby_core::dup_detect::NameGrouping::SizeWithNameAffinity => "dup.name_affinity",
                crabby_core::dup_detect::NameGrouping::SizeAndName => "dup.name_size_name",
                crabby_core::dup_detect::NameGrouping::SizeOnly => "dup.name_size_only",
            });
            text.draw(
                p,
                &text.fit(
                    &format!(
                        "{} · {}",
                        i18n::tf("dup.name_grouping", &[("mode", &mode)]),
                        i18n::t("dup.hint2")
                    ),
                    11.5,
                    r.width() - 40.0,
                ),
                r.left() + 20.0,
                r.top() + 124.0,
                11.5,
                t.text_muted,
            );
        }
        if self.dup_job.is_some() {
            text.draw(
                p,
                &i18n::t("dup.scanning"),
                r.left() + 20.0,
                r.top() + 104.0,
                13.5,
                t.text_muted,
            );
        }
        if groups.is_empty() && self.dup_job.is_none() {
            text.draw(
                p,
                &i18n::t("dup.none"),
                r.left() + 20.0,
                r.top() + 148.0,
                14.0,
                t.text,
            );
        }
        p.push_clip(Rect::new(
            r.left(),
            r.top() + 130.0,
            r.width(),
            r.height() - 74.0,
        ));
        let mut y = r.top() + 152.0 - self.overlay_scroll * 22.0;
        for g in groups {
            if y > r.top() + 130.0 {
                text.draw(
                    p,
                    &i18n::tf(
                        "dup.group_line",
                        &[
                            ("count", &i18n::fmt_int(g.paths.len() as i64)),
                            ("size", &i18n::fmt_size(g.size)),
                            ("wasted", &i18n::fmt_size(g.wasted_bytes())),
                        ],
                    ),
                    r.left() + 20.0,
                    y,
                    13.5,
                    t.accent,
                );
            }
            y += 22.0;
            for path in &g.paths {
                if y > r.top() + 130.0 && y < r.bottom() {
                    // Keep/trash marker from the cleanup plan so
                    // the confirmation shows exactly what moves.
                    let (marker, color) = match &self.dup_plan {
                        Some(plan) if plan.removes(path) => (i18n::t("dup.marker_trash"), t.danger),
                        Some(_) => (i18n::t("dup.marker_keep"), t.accent),
                        None => (String::new(), t.text),
                    };
                    let label = if marker.is_empty() {
                        path.display().to_string()
                    } else {
                        format!("{marker}  {}", path.display())
                    };
                    text.draw(
                        p,
                        &text.fit(&label, 12.5, r.width() - 64.0),
                        r.left() + 40.0,
                        y,
                        12.5,
                        color,
                    );
                }
                y += 20.0;
            }
            y += 8.0;
            if y > r.bottom() + 40.0 {
                break;
            }
        }
        p.pop_clip();
    }
    fn draw_treemap(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(items) = &self.treemap else { return };
        let t = &self.theme;
        let r = self.content_overlay_rect(w, h);
        p.fill_rect(r, t.dialog_surface());
        let total: u64 = items.iter().map(|i| i.1).sum();
        text.draw(
            p,
            &i18n::tf("treemap.title", &[("size", &i18n::fmt_size(total))]),
            r.left() + 20.0,
            r.top() + 34.0,
            15.0,
            t.text,
        );
        let area = Rect::new(
            r.left() + 16.0,
            r.top() + 50.0,
            r.width() - 32.0,
            r.height() - 66.0,
        );
        let palette = [
            Color::rgb(59, 130, 246),
            Color::rgb(16, 185, 129),
            Color::rgb(245, 158, 11),
            Color::rgb(139, 92, 246),
            Color::rgb(236, 72, 153),
            Color::rgb(20, 184, 166),
            Color::rgb(249, 115, 22),
            Color::rgb(100, 116, 139),
        ];
        fn layout(
            items: &[(String, u64, PathBuf, bool)],
            rect: Rect,
            depth: usize,
            out: &mut Vec<(Rect, usize)>,
            offset: usize,
        ) {
            if items.is_empty() || rect.width() < 4.0 || rect.height() < 4.0 {
                return;
            }
            if items.len() == 1 {
                out.push((rect, offset));
                return;
            }
            let total: u64 = items.iter().map(|i| i.1).sum();
            // Split near half by size.
            let (mut acc, mut split) = (0u64, 1usize);
            for (i, item) in items.iter().enumerate() {
                acc += item.1;
                if acc * 2 >= total {
                    split = (i + 1).min(items.len() - 1).max(1);
                    break;
                }
            }
            let first_total: u64 = items[..split].iter().map(|i| i.1).sum();
            let frac = first_total as f32 / total.max(1) as f32;
            if rect.width() >= rect.height() {
                let w1 = rect.width() * frac;
                layout(
                    &items[..split],
                    Rect::new(rect.left(), rect.top(), w1, rect.height()),
                    depth + 1,
                    out,
                    offset,
                );
                layout(
                    &items[split..],
                    Rect::new(
                        rect.left() + w1,
                        rect.top(),
                        rect.width() - w1,
                        rect.height(),
                    ),
                    depth + 1,
                    out,
                    offset + split,
                );
            } else {
                let h1 = rect.height() * frac;
                layout(
                    &items[..split],
                    Rect::new(rect.left(), rect.top(), rect.width(), h1),
                    depth + 1,
                    out,
                    offset,
                );
                layout(
                    &items[split..],
                    Rect::new(
                        rect.left(),
                        rect.top() + h1,
                        rect.width(),
                        rect.height() - h1,
                    ),
                    depth + 1,
                    out,
                    offset + split,
                );
            }
        }
        let mut tiles = Vec::new();
        layout(items, area, 0, &mut tiles, 0);
        for (tile, idx) in tiles {
            let (name, size, _, is_dir) = &items[idx];
            let inset = Rect::new(
                tile.left() + 1.5,
                tile.top() + 1.5,
                (tile.width() - 3.0).max(1.0),
                (tile.height() - 3.0).max(1.0),
            );
            p.rounded_rect(
                inset,
                6.0,
                palette[idx % palette.len()].with_alpha(if *is_dir { 235 } else { 200 }),
            );
            if tile.width() > 74.0 && tile.height() > 40.0 {
                text.draw(
                    p,
                    &text.fit(name, 12.5, tile.width() - 16.0),
                    tile.left() + 9.0,
                    tile.top() + 22.0,
                    12.5,
                    Color::WHITE,
                );
                text.draw(
                    p,
                    &format_size(*size),
                    tile.left() + 9.0,
                    tile.top() + 42.0,
                    11.5,
                    Color::WHITE.with_alpha(220),
                );
            }
        }
    }
    pub(crate) fn treemap_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.treemap.is_none() {
            return false;
        }
        // Recompute tiles the same way draw does (small N in a folder view).
        let items = self.treemap.clone().unwrap();
        let r = self.content_overlay_rect(w, h);
        let area = Rect::new(
            r.left() + 16.0,
            r.top() + 50.0,
            r.width() - 32.0,
            r.height() - 66.0,
        );
        fn find(
            items: &[(String, u64, PathBuf, bool)],
            rect: Rect,
            p: Point,
            offset: usize,
        ) -> Option<usize> {
            if items.is_empty() || !rect.contains(p) {
                return None;
            }
            if items.len() == 1 {
                return Some(offset);
            }
            let total: u64 = items.iter().map(|i| i.1).sum();
            let (mut acc, mut split) = (0u64, 1usize);
            for (i, item) in items.iter().enumerate() {
                acc += item.1;
                if acc * 2 >= total {
                    split = (i + 1).min(items.len() - 1).max(1);
                    break;
                }
            }
            let first_total: u64 = items[..split].iter().map(|i| i.1).sum();
            let frac = first_total as f32 / total.max(1) as f32;
            if rect.width() >= rect.height() {
                let w1 = rect.width() * frac;
                find(
                    &items[..split],
                    Rect::new(rect.left(), rect.top(), w1, rect.height()),
                    p,
                    offset,
                )
                .or_else(|| {
                    find(
                        &items[split..],
                        Rect::new(
                            rect.left() + w1,
                            rect.top(),
                            rect.width() - w1,
                            rect.height(),
                        ),
                        p,
                        offset + split,
                    )
                })
            } else {
                let h1 = rect.height() * frac;
                find(
                    &items[..split],
                    Rect::new(rect.left(), rect.top(), rect.width(), h1),
                    p,
                    offset,
                )
                .or_else(|| {
                    find(
                        &items[split..],
                        Rect::new(
                            rect.left(),
                            rect.top() + h1,
                            rect.width(),
                            rect.height() - h1,
                        ),
                        p,
                        offset + split,
                    )
                })
            }
        }
        if let Some(idx) = find(&items, area, Point::new(x, y), 0) {
            let (_, _, path, is_dir) = items[idx].clone();
            if is_dir {
                self.treemap = None;
                self.navigate(path);
            } else {
                self.treemap = None;
                self.tab().selected = HashSet::from([path]);
            }
            return true;
        }
        false
    }

    // ---- nearby share ----------------------------------------------------
    pub(crate) fn nearby_rect(w: f32, h: f32) -> Rect {
        let bw = 720.0f32.min(w - 40.0);
        let bh = 500.0f32.min(h - 40.0);
        Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
    }
    /// Left column width (device list / fields); QR panel sits right.
    fn nearby_left_w(r: Rect) -> f32 {
        (r.width() - 280.0).max(280.0)
    }
    fn nearby_device_row(r: Rect, i: usize) -> Rect {
        Rect::new(
            r.left() + 32.0,
            r.top() + 90.0 + i as f32 * 30.0,
            Self::nearby_left_w(r) - 16.0,
            28.0,
        )
    }
    fn nearby_receiver_rect(r: Rect) -> Rect {
        Rect::new(
            r.left() + 24.0,
            r.top() + 198.0,
            Self::nearby_left_w(r),
            38.0,
        )
    }
    fn nearby_addr_rect(r: Rect) -> Rect {
        Rect::new(
            r.left() + 24.0,
            r.top() + 268.0,
            Self::nearby_left_w(r),
            40.0,
        )
    }
    fn nearby_pin_rect(r: Rect) -> Rect {
        Rect::new(r.left() + 24.0, r.top() + 338.0, 160.0, 40.0)
    }
    fn nearby_send_rect(r: Rect) -> Rect {
        Rect::new(
            r.left() + 24.0 + Self::nearby_left_w(r) - 140.0,
            r.top() + 338.0,
            140.0,
            40.0,
        )
    }
    fn nearby_qr_panel(r: Rect) -> Rect {
        Rect::new(
            r.left() + 48.0 + Self::nearby_left_w(r),
            r.top() + 64.0,
            r.width() - Self::nearby_left_w(r) - 72.0,
            314.0,
        )
    }
    fn nearby_progress_rect(r: Rect) -> Rect {
        Rect::new(r.left() + 24.0, r.bottom() - 92.0, r.width() - 48.0, 52.0)
    }
    fn nearby_pause_rect(r: Rect) -> Rect {
        let strip = Self::nearby_progress_rect(r);
        Rect::new(strip.right() - 212.0, strip.top() + 6.0, 100.0, 40.0)
    }
    fn nearby_cancel_rect(r: Rect) -> Rect {
        let strip = Self::nearby_progress_rect(r);
        Rect::new(strip.right() - 100.0, strip.top() + 6.0, 100.0, 40.0)
    }
    /// The transfer the progress strip controls: sending first, else
    /// the receiver thread's active receive.
    fn active_transfer(&self) -> Option<crate::nearby_net::ActiveTransfer> {
        if let Some(control) = &self.nearby_send_control {
            return Some(crate::nearby_net::ActiveTransfer {
                control: control.clone(),
                label: self.nearby_send_label.clone(),
                receiving: false,
            });
        }
        self.nearby_net.receiving.lock().unwrap().clone()
    }
    pub(crate) fn incoming_rect(w: f32, h: f32) -> Rect {
        let bw = 520.0f32.min(w - 40.0);
        Rect::new((w - bw) / 2.0, (h - 380.0) / 2.0, bw, 380.0)
    }

    pub(crate) fn open_nearby(&mut self) {
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.path.clone())
            .collect();
        let mut addr = TextField::new(ui::WidgetId(12), &i18n::t("nearby.addr_ph"));
        if let Some(dev) = self.nearby_net.devices.first() {
            addr.set_text(dev.addr.to_string());
        }
        // The sender types the RECEIVER's PIN; a prefilled random
        // PIN looked already-entered and was always wrong.
        let pin = TextField::new(ui::WidgetId(13), &i18n::t("nearby.pin_placeholder"));
        self.nearby = Some(NearbyDlg {
            addr,
            pin,
            pin_focus: false,
            paths,
            selected_device: if self.nearby_net.devices.is_empty() {
                None
            } else {
                Some(0)
            },
            qr_cache: RefCell::new(None),
        });
        self.focus = Focus::None;
    }

    fn nearby_pick_device(&mut self, idx: usize) {
        if let Some(dev) = self.nearby_net.devices.get(idx) {
            let addr = dev.addr.to_string();
            if let Some(dlg) = &mut self.nearby {
                dlg.selected_device = Some(idx);
                dlg.addr.set_text(addr);
                dlg.pin_focus = false;
            }
        }
    }

    fn draw_nearby(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.nearby else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::nearby_rect(w, h);
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 8.0),
            28.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 14.0, t.dialog_surface());
        p.border(r, 14.0, 1.0, t.border);
        text.draw(
            p,
            &i18n::t("nearby.title"),
            r.left() + 24.0,
            r.top() + 42.0,
            18.0,
            t.text,
        );
        text.draw(
            p,
            &i18n::t("nearby.devices"),
            r.left() + 24.0,
            r.top() + 72.0,
            13.0,
            t.text_muted,
        );
        let list = Rect::new(
            r.left() + 24.0,
            r.top() + 82.0,
            Self::nearby_left_w(r),
            98.0,
        );
        p.rounded_rect(list, 10.0, t.background);
        p.border(list, 10.0, 1.0, t.border);
        if self.nearby_net.devices.is_empty() {
            text.draw(
                p,
                &i18n::t("nearby.searching"),
                r.left() + 40.0,
                r.top() + 116.0,
                13.5,
                t.text,
            );
            let note = match &self.nearby_net.discovery_error {
                Some(e) => i18n::tf("nearby.discovery_unavailable", &[("error", e)]),
                None => i18n::t("nearby.no_devices"),
            };
            text.draw(
                p,
                &text.fit(&note, 12.0, Self::nearby_left_w(r) - 32.0),
                r.left() + 40.0,
                r.top() + 140.0,
                12.0,
                t.text_muted,
            );
        } else {
            for (i, dev) in self.nearby_net.devices.iter().take(3).enumerate() {
                let row = Self::nearby_device_row(r, i);
                if dlg.selected_device == Some(i) {
                    p.rounded_rect(row, 7.0, t.surface_selected);
                } else if row.contains(self.hover) {
                    p.rounded_rect(row, 7.0, t.surface_hover);
                }
                let badge = match self.nearby_net.assess_discovered(dev) {
                    TrustAssessment::Trusted { auto_accept: true } => {
                        i18n::t("nearby.trusted_auto")
                    }
                    TrustAssessment::Trusted { .. } => i18n::t("nearby.trusted"),
                    TrustAssessment::KeyMismatch { .. } => i18n::t("nearby.key_changed"),
                    TrustAssessment::Unknown => String::new(),
                };
                // Badge replaces the key when trusted/mismatched so the
                // trust state is never the part that gets truncated.
                let label = if !badge.is_empty() {
                    format!("{}  ·  {}{badge}", dev.name, dev.addr)
                } else if dev.fingerprint.is_empty() {
                    format!("{}  ·  {}  ·  {}", dev.name, dev.platform, dev.addr)
                } else {
                    format!(
                        "{}  ·  {}  ·  {}  ·  {}",
                        dev.name,
                        dev.platform,
                        dev.addr,
                        i18n::tf(
                            "common.key_fingerprint",
                            &[("fingerprint", &dev.fingerprint)]
                        )
                    )
                };
                text.draw(
                    p,
                    &text.fit(&label, 13.5, row.width() - 20.0),
                    row.left() + 10.0,
                    row.center().y + 5.0,
                    13.5,
                    t.text,
                );
            }
            if self.nearby_net.devices.len() > 3 {
                text.draw(
                    p,
                    &i18n::tf(
                        "common.more",
                        &[(
                            "count",
                            &i18n::fmt_int((self.nearby_net.devices.len() - 3) as i64),
                        )],
                    ),
                    r.left() + 40.0,
                    r.top() + 196.0,
                    12.0,
                    t.text_muted,
                );
            }
        }
        // Receiver toggle
        let recv = Self::nearby_receiver_rect(r);
        let receiver = &self.nearby_net.receiver;
        p.rounded_rect(
            recv,
            9.0,
            if receiver.is_some() {
                t.surface_selected
            } else {
                t.surface_hover
            },
        );
        p.border(recv, 9.0, 1.0, t.border);
        let recv_label = match receiver {
            Some(state) => i18n::tf(
                "nearby.receiving",
                &[
                    ("port", &i18n::fmt_int(state.port as i64)),
                    ("pin", &state.pin),
                ],
            ),
            None => i18n::t("nearby.receive_off"),
        };
        text.draw(
            p,
            &text.fit(&recv_label, 13.0, recv.width() - 20.0),
            recv.left() + 12.0,
            recv.center().y + 5.0,
            13.0,
            t.text,
        );
        let send_note = if dlg.paths.is_empty() {
            i18n::tf(
                "nearby.select_or_receive",
                &[("fingerprint", &self.nearby_net.identity.fingerprint())],
            )
        } else {
            i18n::tf(
                "nearby.sending_note",
                &[
                    ("count", &i18n::fmt_int(dlg.paths.len() as i64)),
                    ("fingerprint", &self.nearby_net.identity.fingerprint()),
                ],
            )
        };
        text.draw(
            p,
            &text.fit(&send_note, 13.0, Self::nearby_left_w(r)),
            r.left() + 24.0,
            r.top() + 258.0,
            13.0,
            t.text_muted,
        );
        self.draw_field(
            p,
            text,
            Self::nearby_addr_rect(r),
            &dlg.addr,
            !dlg.pin_focus,
        );
        text.draw(
            p,
            &i18n::t("nearby.pin_hint"),
            r.left() + 24.0,
            r.top() + 328.0,
            12.5,
            t.text_muted,
        );
        self.draw_field(p, text, Self::nearby_pin_rect(r), &dlg.pin, dlg.pin_focus);
        let send = Self::nearby_send_rect(r);
        p.rounded_rect(
            send,
            9.0,
            if dlg.paths.is_empty() {
                t.surface_hover
            } else {
                t.accent
            },
        );
        let send_label = i18n::t("common.send");
        text.draw(
            p,
            &send_label,
            send.left() + (send.width() - text.width(&send_label, 14.0)) / 2.0,
            send.center().y + 5.0,
            14.0,
            if dlg.paths.is_empty() {
                t.text_muted
            } else {
                t.accent_text
            },
        );
        self.draw_nearby_qr(p, text, r);
        self.draw_nearby_progress(p, text, r);
        text.draw(
            p,
            &i18n::t("nearby.hint"),
            r.left() + 24.0,
            r.bottom() - 18.0,
            12.0,
            t.text_muted,
        );
    }

    /// Pairing QR panel: while receiving, a QR carrying name, key
    /// fingerprint, PIN and LAN address for the sender to scan.
    fn draw_nearby_qr(&self, p: &mut Painter, text: &TextRenderer, r: Rect) {
        let t = &self.theme;
        let panel = Self::nearby_qr_panel(r);
        p.rounded_rect(panel, 10.0, t.background);
        p.border(panel, 10.0, 1.0, t.border);
        text.draw(
            p,
            &i18n::t("nearby.qr_title"),
            panel.left() + 14.0,
            panel.top() + 26.0,
            13.0,
            t.text_muted,
        );
        let Some(info) = self.nearby_net.pairing_info() else {
            text.draw(
                p,
                &i18n::t("nearby.qr_off_1"),
                panel.left() + 14.0,
                panel.top() + 64.0,
                13.0,
                t.text,
            );
            text.draw(
                p,
                &i18n::t("nearby.qr_off_2"),
                panel.left() + 14.0,
                panel.top() + 86.0,
                13.0,
                t.text,
            );
            text.draw(
                p,
                &i18n::t("nearby.qr_off_3"),
                panel.left() + 14.0,
                panel.top() + 108.0,
                13.0,
                t.text,
            );
            return;
        };
        let payload = pairing_payload(&info);
        let Some(dlg) = &self.nearby else { return };
        let mut cache = dlg.qr_cache.borrow_mut();
        if cache.as_ref().map(|(p, _)| p != &payload).unwrap_or(true) {
            *cache = crabby_core::qr_encode_text(&payload)
                .ok()
                .map(|qr| (payload.clone(), qr));
        }
        let Some((_, qr)) = cache.as_ref() else {
            return;
        };
        // White card with 4-module quiet zone, black modules.
        let card = panel.width() - 28.0;
        let card_rect = Rect::new(panel.left() + 14.0, panel.top() + 40.0, card, card);
        p.rounded_rect(card_rect, 6.0, Color::from_argb_u32(0xFFFF_FFFF));
        let module = card / (qr.size() as f32 + 8.0);
        for y in 0..qr.size() as i32 {
            for x in 0..qr.size() as i32 {
                if qr.get(x, y) {
                    p.fill_rect(
                        Rect::new(
                            card_rect.left() + (x as f32 + 4.0) * module,
                            card_rect.top() + (y as f32 + 4.0) * module,
                            module + 0.5,
                            module + 0.5,
                        ),
                        Color::from_argb_u32(0xFF00_0000),
                    );
                }
            }
        }
        let caption_y = card_rect.bottom() + 24.0;
        text.draw(
            p,
            &text.fit(
                &i18n::tf("nearby.qr_caption", &[("pin", &info.pin)]),
                12.5,
                panel.width() - 28.0,
            ),
            panel.left() + 14.0,
            caption_y,
            12.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &i18n::tf(
                    "common.key_fingerprint",
                    &[("fingerprint", &info.fingerprint)],
                ),
                11.5,
                panel.width() - 28.0,
            ),
            panel.left() + 14.0,
            caption_y + 20.0,
            11.5,
            t.text_muted,
        );
        if let Some(addr) = &info.addr {
            text.draw(
                p,
                &text.fit(addr, 11.5, panel.width() - 28.0),
                panel.left() + 14.0,
                caption_y + 40.0,
                11.5,
                t.text_muted,
            );
        }
    }

    /// Progress strip with pause/resume + cancel for the active transfer.
    fn draw_nearby_progress(&self, p: &mut Painter, text: &TextRenderer, r: Rect) {
        let Some(active) = self.active_transfer() else {
            return;
        };
        let t = &self.theme;
        let strip = Self::nearby_progress_rect(r);
        p.rounded_rect(strip, 10.0, t.background);
        p.border(strip, 10.0, 1.0, t.border);
        let progress = active.control.progress();
        let state_note = match progress.state {
            TransferState::Paused => i18n::t("nearby.paused_note"),
            TransferState::Cancelled => i18n::t("nearby.cancelling_note"),
            _ => String::new(),
        };
        let label = format!(
            "{} {}{state_note} — {} ({}/{})",
            if active.receiving { "↓" } else { "↑" },
            active.label,
            progress.current_file,
            progress.files_done + usize::from(progress.files_done < progress.files_total),
            progress.files_total
        );
        text.draw(
            p,
            &text.fit(&label, 12.5, strip.width() - 240.0),
            strip.left() + 14.0,
            strip.top() + 20.0,
            12.5,
            t.text,
        );
        let bar = Rect::new(
            strip.left() + 14.0,
            strip.top() + 30.0,
            strip.width() - 240.0,
            10.0,
        );
        p.rounded_rect(bar, 5.0, t.surface_hover);
        let filled = Rect::new(
            bar.left(),
            bar.top(),
            bar.width() * progress.fraction(),
            bar.height(),
        );
        p.rounded_rect(filled, 5.0, t.accent);
        text.draw(
            p,
            &format!(
                "{}%  {} / {}",
                (progress.fraction() * 100.0) as u32,
                format_size(progress.bytes_done),
                format_size(progress.bytes_total)
            ),
            strip.left() + 14.0 + bar.width() + 10.0,
            strip.top() + 20.0,
            12.0,
            t.text_muted,
        );
        let pause = Self::nearby_pause_rect(r);
        p.rounded_rect(pause, 9.0, t.surface_hover);
        p.border(pause, 9.0, 1.0, t.border);
        let pause_label = i18n::t(if progress.state == TransferState::Paused {
            "common.resume"
        } else {
            "common.pause"
        });
        let tw = text.width(&pause_label, 13.0);
        text.draw(
            p,
            &pause_label,
            pause.left() + (pause.width() - tw) / 2.0,
            pause.center().y + 5.0,
            13.0,
            t.text,
        );
        let cancel = Self::nearby_cancel_rect(r);
        p.rounded_rect(cancel, 9.0, t.surface_hover);
        p.border(cancel, 9.0, 1.0, t.border);
        let cancel_label = i18n::t("common.cancel");
        let tw = text.width(&cancel_label, 13.0);
        text.draw(
            p,
            &cancel_label,
            cancel.left() + (cancel.width() - tw) / 2.0,
            cancel.center().y + 5.0,
            13.0,
            t.danger,
        );
    }

    fn draw_incoming(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(prompt) = &self.nearby_net.incoming else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x7700_0000));
        let r = Self::incoming_rect(w, h);
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 8.0),
            28.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 14.0, t.dialog_surface());
        p.border(r, 14.0, 1.0, t.border);
        text.draw(
            p,
            &i18n::t("nearby.incoming_title"),
            r.left() + 24.0,
            r.top() + 42.0,
            18.0,
            t.text,
        );
        text.draw(
            p,
            &i18n::tf(
                "nearby.from",
                &[
                    ("name", &prompt.sender_name),
                    ("platform", &prompt.sender_platform),
                ],
            ),
            r.left() + 24.0,
            r.top() + 74.0,
            14.0,
            t.text,
        );
        text.draw(
            p,
            &i18n::tf(
                "nearby.files_total",
                &[
                    ("count", &i18n::fmt_int(prompt.files.len() as i64)),
                    ("size", &i18n::fmt_size(prompt.total_bytes)),
                ],
            ),
            r.left() + 24.0,
            r.top() + 98.0,
            13.0,
            t.text_muted,
        );
        for (i, (name, size)) in prompt.files.iter().take(5).enumerate() {
            text.draw(
                p,
                &text.fit(
                    &format!("• {name} ({})", i18n::fmt_size(*size)),
                    13.0,
                    r.width() - 48.0,
                ),
                r.left() + 24.0,
                r.top() + 128.0 + i as f32 * 22.0,
                13.0,
                t.text,
            );
        }
        let (trust_line, trust_color) = match &prompt.trust {
            TrustAssessment::Trusted { .. } => (i18n::t("nearby.trust_ok"), t.text_muted),
            TrustAssessment::Unknown => (i18n::t("nearby.trust_new"), t.text_muted),
            TrustAssessment::KeyMismatch {
                known_fingerprint,
                presented_fingerprint,
            } => (
                i18n::tf(
                    "nearby.trust_mismatch",
                    &[
                        ("known", known_fingerprint),
                        ("presented", presented_fingerprint),
                    ],
                ),
                t.danger,
            ),
        };
        text.draw(
            p,
            &text.fit(&trust_line, 12.5, r.width() - 48.0),
            r.left() + 24.0,
            r.bottom() - 116.0,
            12.5,
            trust_color,
        );
        let pin_line = if prompt.pin_ok {
            i18n::tf(
                "nearby.pin_ok",
                &[("fingerprint", &prompt.sender_fingerprint)],
            )
        } else {
            i18n::t("nearby.pin_bad")
        };
        text.draw(
            p,
            &pin_line,
            r.left() + 24.0,
            r.bottom() - 92.0,
            13.0,
            if prompt.pin_ok {
                t.text_muted
            } else {
                t.danger
            },
        );
        text.draw(
            p,
            &i18n::tf(
                "nearby.save_into",
                &[("path", &self.tab_ref().current.display().to_string())],
            ),
            r.left() + 24.0,
            r.bottom() - 68.0,
            12.5,
            t.text_muted,
        );
        let reject = Rect::new(r.left() + 24.0, r.bottom() - 56.0, 140.0, 40.0);
        let accept = Rect::new(r.right() - 164.0, r.bottom() - 56.0, 140.0, 40.0);
        p.rounded_rect(reject, 9.0, t.surface_hover);
        let reject_label = i18n::t("common.reject");
        text.draw(
            p,
            &reject_label,
            reject.left() + (reject.width() - text.width(&reject_label, 14.0)) / 2.0,
            reject.center().y + 5.0,
            14.0,
            t.text,
        );
        let mismatch = matches!(prompt.trust, TrustAssessment::KeyMismatch { .. });
        p.rounded_rect(
            accept,
            9.0,
            if !prompt.pin_ok {
                t.surface_hover
            } else if mismatch {
                t.danger
            } else {
                t.accent
            },
        );
        let accept_label = i18n::t(if mismatch {
            "nearby.trust_new_key"
        } else {
            "common.accept"
        });
        let label_w = text.width(&accept_label, 14.0);
        text.draw(
            p,
            &accept_label,
            accept.left() + (accept.width() - label_w) / 2.0,
            accept.center().y + 5.0,
            14.0,
            if prompt.pin_ok {
                t.accent_text
            } else {
                t.text_muted
            },
        );
    }

    pub(crate) fn answer_incoming(&mut self, accept: bool) {
        if let Some(prompt) = self.nearby_net.incoming.take() {
            let dest = if accept && prompt.pin_ok {
                let folder = self.settings.receive_folder.trim().to_string();
                if folder.is_empty() {
                    Some(self.tab_ref().current.clone())
                } else {
                    let path = crate::settings::expand_home(&folder);
                    let _ = std::fs::create_dir_all(&path);
                    Some(path)
                }
            } else {
                None
            };
            let mut note = String::new();
            if dest.is_some() {
                // Trust on first use: pin the authenticated key. A key
                // mismatch replaces the pin only because the user just
                // accepted the warning explicitly.
                let mismatch = matches!(prompt.trust, TrustAssessment::KeyMismatch { .. });
                let unknown = matches!(prompt.trust, TrustAssessment::Unknown);
                if self
                    .nearby_net
                    .trust
                    .lock()
                    .unwrap()
                    .trust(&prompt.sender_identity, None)
                    .is_ok()
                {
                    if mismatch {
                        note = i18n::t("nearby.note_new_key");
                    } else if unknown {
                        note = i18n::t("nearby.note_trusted");
                    }
                }
            }
            self.tab().status = if dest.is_some() {
                i18n::tf("nearby.receiving_status", &[("note", &note)])
            } else {
                i18n::t("nearby.declined")
            };
            prompt.answer(dest);
        }
    }

    pub(crate) fn nearby_send(&mut self) {
        let Some(dlg) = self.nearby.take() else {
            return;
        };
        if dlg.paths.is_empty() {
            self.tab().status = i18n::t("nearby.select_files");
            self.nearby = Some(dlg);
            return;
        }
        let addr_text = dlg.addr.text().trim().to_string();
        let pin = dlg.pin.text().trim().to_string();
        if pin.is_empty() {
            self.tab().status = i18n::t("nearby.pin_required");
            let mut dlg = dlg;
            dlg.pin_focus = true;
            self.nearby = Some(dlg);
            return;
        }
        let paths = dlg.paths.clone();
        let Some(addr) = addr_text
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
        else {
            self.tab().status = i18n::tf("nearby.cannot_resolve", &[("address", &addr_text)]);
            self.nearby = Some(dlg);
            return;
        };
        let (tx, rx) = channel::<String>();
        self.nearby_rx = Some(rx);
        let control = std::sync::Arc::new(TransferControl::new());
        self.nearby_send_control = Some(control.clone());
        self.nearby_send_label = i18n::tf("nearby.sending_to", &[("address", &addr.to_string())]);
        self.tab().status = i18n::tf(
            "nearby.sending_status",
            &[
                ("count", &i18n::fmt_int(paths.len() as i64)),
                ("address", &addr.to_string()),
            ],
        );
        // Keep the dialog open so progress / pause / cancel are visible.
        self.nearby = Some(dlg);
        let identity = self.nearby_net.identity.clone();
        std::thread::spawn(move || {
            let msg = match send_files_with_control(addr, &identity, &pin, &paths, Some(control)) {
                Ok(()) => i18n::tf(
                    "nearby.sent_status",
                    &[("count", &i18n::fmt_int(paths.len() as i64))],
                ),
                Err(e) => i18n::tf("nearby.send_failed", &[("error", &e.to_string())]),
            };
            let _ = tx.send(msg);
        });
    }
    pub(crate) fn poll_nearby(&mut self) -> bool {
        let mut changed = false;
        // Keep the auto-accept destination current.
        let folder = self.settings.receive_folder.trim().to_string();
        let dest = if folder.is_empty() {
            self.tab_ref().current.clone()
        } else {
            crate::settings::expand_home(&folder)
        };
        self.nearby_net.set_receive_dest(Some(dest));
        if self.active_transfer().is_some() {
            changed = true; // progress strip animates
        }
        if let Some(rx) = &self.nearby_rx {
            if let Ok(msg) = rx.try_recv() {
                self.tab().status = msg;
                self.nearby_rx = None;
                self.nearby_send_control = None;
                changed = true;
            }
        }
        let mut finished: Vec<String> = Vec::new();
        if self.nearby_net.poll(|msg| finished.push(msg)) {
            changed = true;
        }
        for msg in finished {
            self.tab().status = msg;
            self.reload();
            changed = true;
        }
        changed
    }

    // ---- global search / persistent index --------------------------------
    /// Spawn the background indexer: load the persisted index and
    /// bring it up to date (incremental, or a full refresh when it
    /// is more than a day old), or crawl the configured roots (home
    /// by default) from scratch, honoring configured exclusions.
    /// The UI thread only polls `index_rx`.
    pub(crate) fn start_indexing(&mut self) {
        self.start_indexing_mode(IndexMode::Auto);
    }

    /// Spawn the background indexer in `mode`. Returns false
    /// (and says why in `index_status`) when indexing is
    /// disabled, no roots resolve, or a build already runs.
    /// The previous index moves to the worker and comes back
    /// on cancel/failure, so global search never loses its
    /// index to a failed or cancelled rebuild; only a
    /// successful run replaces (and persists) it.
    pub(crate) fn start_indexing_mode(&mut self, mode: IndexMode) -> bool {
        if self.index_rx.is_some() {
            self.index_status = i18n::t("idx.already");
            return false;
        }
        if std::env::var_os("CRABBY_INDEX_DISABLE").is_some() {
            self.index_status = i18n::t("index.disabled");
            return false;
        }
        let roots = self.index_roots_resolved();
        if roots.is_empty() {
            self.index_status = i18n::t("index.unavailable");
            return false;
        }
        let file = crate::settings::index_path();
        let mut skip_paths = self.settings.index_exclusion_paths();
        skip_paths.push(file.clone());
        // Hand the live index to the worker when it covers the
        // same roots; a roots change starts from the stored
        // file (filtered the same way) or from scratch.
        let previous = self
            .index
            .take()
            .filter(|idx| idx.roots() == roots.as_slice());
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        self.index_cancel = Some(cancel.clone());
        let (tx, rx) = channel::<IndexMsg>();
        self.index_rx = Some(rx);
        self.index_status = i18n::t("index.indexing");
        std::thread::spawn(move || {
            let options = crabby_core::IndexOptions {
                skip_paths,
                ..Default::default()
            };
            let progress = |n: usize| {
                let _ = tx.send(IndexMsg::Progress(n));
            };
            let loaded = previous.or_else(|| {
                crabby_core::FileIndex::load(&file)
                    .ok()
                    .filter(|idx| idx.roots() == roots.as_slice())
            });
            // Rebuild keeps the old index only as the restore
            // copy; the crawl itself starts empty.
            let (restore, work) = match mode {
                IndexMode::Rebuild => (loaded, None),
                _ => (None, loaded),
            };
            let result = match work {
                Some(mut idx) => {
                    let age = crabby_core::entry::now_unix() - idx.built_unix();
                    let updated = if mode == IndexMode::Auto && age > 86_400 {
                        idx.refresh(&roots, &options, &progress, &cancel)
                    } else {
                        idx.update(&roots, &options, &progress, &cancel)
                    };
                    match updated {
                        Ok(stats) => {
                            let mut msg = i18n::tf(
                                "index.ready_delta",
                                &[
                                    ("count", &i18n::fmt_int(idx.len() as i64)),
                                    ("docs", &i18n::fmt_int(idx.content_doc_count() as i64)),
                                    ("added", &i18n::fmt_int(stats.added as i64)),
                                    ("removed", &i18n::fmt_int(stats.removed as i64)),
                                    ("changed", &i18n::fmt_int(stats.changed as i64)),
                                ],
                            );
                            if stats.truncated {
                                msg.push_str(&i18n::t("index.capped"));
                            }
                            Ok((idx, msg))
                        }
                        // rebuild() restores the pre-run entries
                        // on error, so `idx` is still the old
                        // index: hand it back, never drop it.
                        Err(e) => Err((Some(idx), e)),
                    }
                }
                None => {
                    match crabby_core::FileIndex::build_with(&roots, &options, &progress, &cancel) {
                        Ok((idx, stats)) => {
                            let mut msg = i18n::tf(
                                "index.ready_size",
                                &[
                                    ("count", &i18n::fmt_int(idx.len() as i64)),
                                    ("docs", &i18n::fmt_int(stats.content_docs as i64)),
                                    ("size", &i18n::fmt_size(stats.total_bytes)),
                                ],
                            );
                            if stats.truncated {
                                msg.push_str(&i18n::t("index.capped"));
                            }
                            Ok((idx, msg))
                        }
                        Err(e) => Err((restore, e)),
                    }
                }
            };
            match result {
                Ok((idx, msg)) => {
                    let _ = idx.save(&file);
                    let _ = tx.send(IndexMsg::Ready(Box::new(idx), msg));
                }
                Err((Some(idx), e)) => {
                    let msg = if matches!(e, crabby_core::IndexError::Cancelled) {
                        i18n::t("idx.cancelled")
                    } else {
                        i18n::tf("index.failed", &[("error", &e.to_string())])
                    };
                    let _ = tx.send(IndexMsg::Ready(Box::new(idx), msg));
                }
                Err((None, e)) => {
                    let msg = if matches!(e, crabby_core::IndexError::Cancelled) {
                        i18n::t("idx.cancelled")
                    } else {
                        i18n::tf("index.failed", &[("error", &e.to_string())])
                    };
                    let _ = tx.send(IndexMsg::Failed(msg));
                }
            }
        });
        true
    }

    /// Roots the indexer covers: env override, else configured
    /// roots, else home. Shared by the worker and the
    /// index/cache dialog so both report the same set.
    pub(crate) fn index_roots_resolved(&self) -> Vec<PathBuf> {
        if let Some(root) = std::env::var_os("CRABBY_INDEX_ROOT") {
            return vec![PathBuf::from(root)];
        }
        let roots = self.settings.index_root_paths();
        if !roots.is_empty() {
            return roots;
        }
        crabby_core::home_dir().into_iter().collect()
    }

    /// Ask the running index build to stop at its next
    /// checkpoint. False when nothing is building.
    pub(crate) fn cancel_indexing(&mut self) -> bool {
        match &self.index_cancel {
            Some(cancel) if self.index_rx.is_some() => {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                self.index_status = i18n::t("idx.cancelling");
                true
            }
            _ => false,
        }
    }

    pub(crate) fn poll_index(&mut self) -> bool {
        let mut changed = false;
        loop {
            let msg = match &self.index_rx {
                Some(rx) => rx.try_recv(),
                None => break,
            };
            match msg {
                Ok(IndexMsg::Progress(n)) => {
                    self.index_status =
                        i18n::tf("index.progress", &[("count", &i18n::fmt_int(n as i64))]);
                    changed = true;
                }
                Ok(IndexMsg::Ready(idx, msg)) => {
                    self.index = Some(*idx);
                    self.index_status = msg;
                    self.index_rx = None;
                    self.index_cancel = None;
                    if self.global.is_some() {
                        self.run_global_query();
                    }
                    changed = true;
                    break;
                }
                Ok(IndexMsg::Failed(msg)) => {
                    self.index_status = msg;
                    self.index_rx = None;
                    self.index_cancel = None;
                    changed = true;
                    break;
                }
                Err(_) => break,
            }
        }
        changed
    }

    pub(crate) fn open_global_search(&mut self, query: Option<String>) {
        self.open_global_search_titled(query, None);
    }

    /// Open a saved search / smart folder from the sidebar.
    pub(crate) fn open_collection(&mut self, name: &str, query: &str) {
        self.open_global_search_titled(Some(query.to_string()), Some(name.to_string()));
    }

    fn open_global_search_titled(&mut self, query: Option<String>, title: Option<String>) {
        let mut field = TextField::new(ui::WidgetId(20), &i18n::t("search.placeholder"));
        if let Some(query) = query {
            field.set_text(query);
        }
        self.global = Some(GlobalSearch {
            field,
            results: Vec::new(),
            total: 0,
            sel: 0,
            title,
            save_name: None,
        });
        self.focus = Focus::None;
        self.run_global_query();
    }

    /// Ctrl+S in global search: name the current query and persist
    /// it as a collection (saved search / smart folder).
    pub(crate) fn begin_save_search(&mut self) {
        let Some(global) = &mut self.global else {
            return;
        };
        if global.field.text().trim().is_empty() {
            return;
        }
        let mut field = TextField::new(ui::WidgetId(21), &i18n::t("search.collection_name"));
        let suggested = global
            .title
            .clone()
            .unwrap_or_else(|| global.field.text().trim().chars().take(40).collect());
        field.set_text(suggested);
        field.select_all();
        global.save_name = Some(field);
    }

    fn save_search(&mut self) {
        let Some(global) = &self.global else { return };
        let Some(name_field) = &global.save_name else {
            return;
        };
        let name = name_field.text().trim().to_string();
        let query = global.field.text().trim().to_string();
        if name.is_empty() || query.is_empty() {
            return;
        }
        let roots = self
            .index
            .as_ref()
            .map(|idx| idx.roots().to_vec())
            .unwrap_or_default();
        self.library
            .upsert_collection(crabby_core::Collection::new(&name, &query, roots));
        self.save_library();
        if let Some(global) = &mut self.global {
            global.title = Some(name.clone());
            global.save_name = None;
        }
        self.tab().status = i18n::tf("search.saved", &[("name", &name)]);
    }

    pub(crate) fn run_global_query(&mut self) {
        let Some(global) = &mut self.global else {
            return;
        };
        let query = global.field.text().to_string();
        match &self.index {
            Some(index) if !query.trim().is_empty() => {
                let (hits, total) = index.search_hits_limit(&query, 500);
                global.results = hits
                    .into_iter()
                    .map(|hit| GlobalHit {
                        entry: hit.entry.clone(),
                        snippet: hit.snippet,
                    })
                    .collect();
                global.total = total;
            }
            _ => {
                global.results.clear();
                global.total = 0;
            }
        }
        global.sel = global.sel.min(global.results.len().saturating_sub(1));
    }

    /// Enter / double-click on a result: folders navigate, files
    /// reveal in their parent folder.
    fn open_global_result(&mut self) {
        let entry = self
            .global
            .as_ref()
            .and_then(|g| g.results.get(g.sel))
            .map(|hit| hit.entry.clone());
        let Some(entry) = entry else { return };
        self.global = None;
        if entry.is_dir() {
            self.navigate(entry.path.into_path_buf());
        } else if let Some(parent) = entry.path.parent().map(|p| p.to_path_buf()) {
            self.navigate(parent);
            self.tab().selected = [entry.path.to_path_buf()].into_iter().collect();
            self.tab().status = i18n::tf("search.revealed", &[("name", &entry.name())]);
        }
    }

    /// Ctrl+Enter on a result: open its containing folder
    /// (for a folder result, its parent) with the result
    /// selected — the Explorer "Open file location" verb.
    fn open_global_containing_folder(&mut self) {
        let entry = self
            .global
            .as_ref()
            .and_then(|g| g.results.get(g.sel))
            .map(|hit| hit.entry.clone());
        let Some(entry) = entry else { return };
        let Some(parent) = entry.path.parent().map(|p| p.to_path_buf()) else {
            return;
        };
        self.global = None;
        self.navigate(parent);
        self.tab().selected = [entry.path.to_path_buf()].into_iter().collect();
        self.tab().status = i18n::tf("search.revealed", &[("name", &entry.name())]);
    }

    pub(crate) fn global_rect(w: f32, h: f32) -> Rect {
        let bw = 880.0f32.min(w - 48.0);
        let bh = 600.0f32.min(h - 64.0);
        Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
    }
    fn global_rows_top(r: Rect) -> f32 {
        // Below the query field and the two-row filter bar.
        r.top() + 186.0
    }
    fn global_bottom_margin(&self) -> f32 {
        // Extra room for the save-as-collection name field.
        if self.global.as_ref().is_some_and(|g| g.save_name.is_some()) {
            96.0
        } else {
            44.0
        }
    }
    fn global_visible_rows(&self, r: Rect) -> usize {
        (((r.bottom() - self.global_bottom_margin()) - Self::global_rows_top(r)) / 46.0)
            .floor()
            .max(1.0) as usize
    }
    fn global_first_row(&self, r: Rect) -> usize {
        let sel = self.global.as_ref().map(|g| g.sel).unwrap_or(0);
        let visible = self.global_visible_rows(r);
        sel.saturating_sub(visible - 1)
    }
    fn global_row_at(&self, _x: f32, y: f32, w: f32, h: f32) -> Option<usize> {
        let r = Self::global_rect(w, h);
        let top = Self::global_rows_top(r);
        if y < top {
            return None;
        }
        let row = self.global_first_row(r) + ((y - top) / 46.0).floor() as usize;
        let len = self.global.as_ref().map(|g| g.results.len()).unwrap_or(0);
        (row < len).then_some(row)
    }

    fn draw_global_search(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(global) = &self.global else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::global_rect(w, h);
        p.shadow(
            r,
            16.0,
            Point::new(0.0, 8.0),
            32.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 16.0, t.dialog_surface());
        p.border(r, 16.0, 1.0, t.border);
        let heading = global
            .title
            .as_deref()
            .map(|name| format!("★ {name}"))
            .unwrap_or_else(|| i18n::t("search.title"));
        text.draw(
            p,
            &text.fit(&heading, 19.0, r.width() * 0.4),
            r.left() + 24.0,
            r.top() + 38.0,
            19.0,
            t.text,
        );
        let root_label = self
            .index
            .as_ref()
            .and_then(|idx| idx.roots().first())
            .map(|root| root.display().to_string())
            .unwrap_or_default();
        let meta = if global.field.text().trim().is_empty() {
            format!("{}    {}", self.index_status, root_label)
        } else if self.index.is_none() {
            self.index_status.clone()
        } else {
            i18n::tf(
                "search.results",
                &[
                    ("count", &i18n::fmt_int(global.total as i64)),
                    ("status", &self.index_status),
                ],
            )
        };
        let mw = text.width(&meta, 12.5);
        text.draw(
            p,
            &text.fit(&meta, 12.5, r.width() * 0.55),
            (r.right() - 24.0 - mw).max(r.left() + 240.0),
            r.top() + 38.0,
            12.5,
            t.text_muted,
        );
        self.draw_field(
            p,
            text,
            Rect::new(r.left() + 20.0, r.top() + 54.0, r.width() - 40.0, 42.0),
            &global.field,
            true,
        );
        // Structured filters as clickable chips; the query string
        // stays the source of truth (see crabby_core::SearchFilters).
        self.draw_filter_bar(p, text, r);
        p.fill_rect(
            Rect::new(r.left() + 20.0, r.top() + 178.0, r.width() - 40.0, 1.0),
            t.border,
        );
        let top = Self::global_rows_top(r);
        if global.results.is_empty() {
            let msg = i18n::t(if self.index.is_none() {
                "search.building"
            } else if global.field.text().trim().is_empty() {
                "search.type_hint"
            } else {
                "search.no_matches"
            });
            text.draw(p, &msg, r.left() + 24.0, top + 28.0, 14.0, t.text_muted);
        }
        let visible = self.global_visible_rows(r);
        let first = self.global_first_row(r);
        p.push_clip(Rect::new(
            r.left(),
            top,
            r.width(),
            r.bottom() - self.global_bottom_margin() - top,
        ));
        for (i, hit) in global.results.iter().enumerate().skip(first).take(visible) {
            let entry = &hit.entry;
            let y = top + (i - first) as f32 * 46.0;
            if i == global.sel {
                p.rounded_rect(
                    Rect::new(r.left() + 10.0, y + 2.0, r.width() - 20.0, 42.0),
                    9.0,
                    t.surface_selected,
                );
            }
            crate::icons::entry(
                p,
                Rect::new(r.left() + 22.0, y + 10.0, 26.0, 26.0),
                entry.kind,
                entry.is_dir(),
                t,
            );
            let parent = entry
                .path
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            text.draw(
                p,
                &text.fit(&entry.name(), 14.5, r.width() - 300.0),
                r.left() + 60.0,
                y + 21.0,
                14.5,
                t.text,
            );
            match &hit.snippet {
                Some(snippet) => {
                    let avail = r.width() - 300.0;
                    let shown = text.fit(&snippet.text, 12.0, avail);
                    text.draw(p, &shown, r.left() + 60.0, y + 39.0, 12.0, t.text_muted);
                    // Highlight the matched span (when it survived
                    // fitting) in the accent color.
                    let m_start = snippet.match_start.min(shown.len());
                    let m_end = (snippet.match_start + snippet.match_len).min(shown.len());
                    if m_start < m_end
                        && shown.is_char_boundary(m_start)
                        && shown.is_char_boundary(m_end)
                        && shown[..m_end] == snippet.text[..m_end]
                    {
                        let before_w = text.width(&shown[..m_start], 12.0);
                        text.draw(
                            p,
                            &shown[m_start..m_end],
                            r.left() + 60.0 + before_w,
                            y + 39.0,
                            12.0,
                            t.accent,
                        );
                    }
                }
                None => {
                    text.draw(
                        p,
                        &text.fit(&parent, 12.0, r.width() - 300.0),
                        r.left() + 60.0,
                        y + 39.0,
                        12.0,
                        t.text_muted,
                    );
                }
            }
            let size = i18n::fmt_size(entry.size);
            let sw = text.width(&size, 13.0);
            text.draw(
                p,
                &size,
                r.right() - 150.0 - sw,
                y + 28.0,
                13.0,
                t.text_muted,
            );
            text.draw(
                p,
                &i18n::fmt_date(entry.modified_unix),
                r.right() - 126.0,
                y + 28.0,
                13.0,
                t.text_muted,
            );
        }
        p.pop_clip();
        if let Some(name_field) = &global.save_name {
            text.draw(
                p,
                &i18n::t("search.save_as"),
                r.left() + 24.0,
                r.bottom() - 62.0,
                12.5,
                t.text,
            );
            self.draw_field(
                p,
                text,
                Rect::new(r.left() + 160.0, r.bottom() - 84.0, r.width() - 184.0, 36.0),
                name_field,
                true,
            );
        }
        text.draw(
            p,
            &i18n::t(if global.save_name.is_some() {
                "search.save_hint"
            } else {
                "search.hint"
            }),
            r.left() + 24.0,
            r.bottom() - 16.0,
            12.0,
            t.text_muted,
        );
        if global.total > global.results.len() {
            let note = i18n::tf(
                "search.showing_first",
                &[("count", &i18n::fmt_int(global.results.len() as i64))],
            );
            let nw = text.width(&note, 12.0);
            text.draw(
                p,
                &note,
                r.right() - 24.0 - nw,
                r.bottom() - 16.0,
                12.0,
                t.text_muted,
            );
        }
    }

    pub(crate) fn draw_overlays(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        // The restore-session prompt is raised at startup, before
        // any other dialog exists, so it is the BOTTOM of the modal
        // stack: dialogs opened later (Properties, Settings, ...)
        // draw and take input above it, and it resurfaces when
        // they close instead of stacking over them.
        self.draw_crash_prompt(p, text, w, h);
        self.draw_duplicates(p, text, w, h);
        self.draw_treemap(p, text, w, h);
        self.draw_quicklook(p, text, w, h);
        self.draw_batch(p, text, w, h);
        self.draw_nearby(p, text, w, h);
        self.draw_palette(p, text, w, h);
        self.draw_global_search(p, text, w, h);
        self.draw_settings(p, text, w, h);
        self.draw_confirm_delete(p, text, w, h);
        self.draw_incoming(p, text, w, h);
        self.draw_connect_dialog(p, text, w, h);
        self.draw_hostkey_prompt(p, text, w, h);
        self.draw_tag_dialog(p, text, w, h);
        self.draw_open_with(p, text, w, h);
        self.draw_trash_browser(p, text, w, h);
        self.draw_volumes(p, text, w, h);
        self.draw_cleanup(p, text, w, h);
        self.draw_saved_search_manager(p, text, w, h);
        self.draw_index_dialog(p, text, w, h);
        self.draw_clipboard_inspector(p, text, w, h);
        self.draw_keyboard_drag(p, text, w, h);
        self.draw_properties(p, text, w, h);
        self.draw_ops(p, text, w, h);
        self.draw_wizard(p, text, w, h);
        self.draw_compare(p, text, w, h);
        self.draw_name_audit(p, text, w, h);
        self.draw_organize(p, text, w, h);
        self.draw_storage(p, text, w, h);
        self.draw_links(p, text, w, h);
        self.draw_journal(p, text, w, h);
        self.draw_update_dialog(p, text, w, h);
        self.draw_plugin_consent(p, text, w, h);
        self.draw_crash_prompt(p, text, w, h);
        self.draw_speed_test(p, text, w, h);
        // Archive password prompt is topmost: it is raised by
        // the operation it blocks and owns input until resolved.
        self.draw_archive_prompt(p, text, w, h);
        // Archive compress/extract progress dialog: modal while
        // its worker runs, above everything it blocks.
        self.draw_archive_job(p, text, w, h);
        // Network delete confirmation, then the network job
        // progress dialog: modal while its worker runs.
        self.draw_network_confirm_delete(p, text, w, h);
        self.draw_network_job(p, text, w, h);
    }

    // ---- overlay input ---------------------------------------------------
    pub(crate) fn edit_field_key(field: &mut TextField, key: Key, mods: Modifiers) {
        match key {
            Key::Backspace => field.backspace(),
            Key::Delete => field.delete(),
            Key::Left => field.move_left(mods.shift),
            Key::Right => field.move_right(mods.shift),
            Key::Home => field.home(mods.shift),
            Key::End => field.end(mods.shift),
            Key::Char('a') if mods.primary() => field.select_all(),
            Key::Char('z') if mods.primary() => field.undo(),
            Key::Char('y') if mods.primary() => field.redo(),
            _ => {}
        }
    }
    /// Some(quit) if an overlay consumed the key.
    pub(crate) fn overlay_key(
        &mut self,
        key: Key,
        mods: Modifiers,
        window: &mut dyn Window,
    ) -> Option<bool> {
        if self.archive_job_key(key) {
            return Some(false);
        }
        if self.network_job_key(key) {
            return Some(false);
        }
        if self.network.confirm_delete.is_some() {
            return self.network_key(key, mods);
        }
        if self.file_tools_key(key) {
            return Some(false);
        }
        if self.crumb_overflow_key(key) {
            return Some(false);
        }
        if self.archive_prompt_key(key) {
            return Some(false);
        }
        if self.crash_prompt_key(key) {
            return Some(false);
        }
        if self.plugin_consent_key(key) {
            return Some(false);
        }
        if self.update_dialog_key(key) {
            return Some(false);
        }
        if self.speed.is_some() {
            self.speed_test_key(key, mods, window);
            return Some(false);
        }
        if self.ops_key(key) {
            return Some(false);
        }
        if self.wizard_key(key, mods) {
            return Some(false);
        }
        if self.compare_key(key, mods, window) {
            return Some(false);
        }
        if self.name_audit_key(key, mods, window) {
            return Some(false);
        }
        if self.organize_key(key) {
            return Some(false);
        }
        if self.storage_key(key, window) {
            return Some(false);
        }
        if self.links_key(key, mods, window) {
            return Some(false);
        }
        if self.journal_key(key, window) {
            return Some(false);
        }
        if self.nearby_net.incoming.is_some() {
            match key {
                Key::Enter => self.answer_incoming(true),
                Key::Escape => self.answer_incoming(false),
                _ => {}
            }
            return Some(false);
        }
        if self.confirm_delete.is_some() {
            self.confirm_delete_key(key);
            return Some(false);
        }
        if self.open_with_dlg.is_some() {
            self.open_with_key(key, mods);
            return Some(false);
        }
        if self.trash_dlg.is_some() {
            self.trash_key(key, mods);
            return Some(false);
        }
        if self.volumes_dlg.is_some() {
            self.volumes_key(key, mods);
            return Some(false);
        }
        if self.cleanup_dlg.is_some() {
            self.cleanup_key(key, mods);
            return Some(false);
        }
        if self.saved_dlg.is_some() {
            self.saved_key(key, mods);
            return Some(false);
        }
        if self.index_dlg.is_some() {
            self.index_key(key, mods);
            return Some(false);
        }
        if self.clip_dlg.is_some() {
            self.clip_key(key, window);
            return Some(false);
        }
        if self.kb_drag.is_some() {
            self.kb_drag_key(key, mods);
            return Some(false);
        }
        if self.tag_dlg.is_some() {
            self.tag_dialog_key(key, mods);
            return Some(false);
        }
        if self.properties.is_some() {
            self.properties_key(key, mods);
            return Some(false);
        }
        if self.settings_dlg.is_some() {
            self.settings_key(key, mods);
            return Some(false);
        }
        if self.network.dialog.is_some() {
            return self.network_key(key, mods);
        }
        if self.global.is_some() {
            let saving = self.global.as_ref().is_some_and(|g| g.save_name.is_some());
            if saving {
                match key {
                    Key::Escape => {
                        if let Some(g) = &mut self.global {
                            g.save_name = None;
                        }
                    }
                    Key::Enter => self.save_search(),
                    _ => {
                        if let Some(g) = &mut self.global {
                            if let Some(field) = &mut g.save_name {
                                Self::edit_field_key(field, key, mods);
                            }
                        }
                    }
                }
                return Some(false);
            }
            match key {
                Key::Escape => self.global = None,
                Key::Char('s') if mods.primary() => self.begin_save_search(),
                // Ctrl+Shift+C copies the selected result's path
                // (the copy-path shortcut everywhere else);
                // plain Ctrl+C stays with the query field.
                Key::Char('C' | 'c') if mods.primary() && mods.shift => {
                    if let Some(entry) = self
                        .global
                        .as_ref()
                        .and_then(|g| g.results.get(g.sel))
                        .map(|hit| hit.entry.clone())
                    {
                        let path = entry.path.display().to_string();
                        window.set_primary_text(path.clone());
                        window.set_clipboard_text(path.clone());
                        self.tab().status = i18n::tf("search.copied_path", &[("path", &path)]);
                    }
                }
                Key::Up => {
                    if let Some(g) = &mut self.global {
                        g.sel = g.sel.saturating_sub(1);
                    }
                }
                Key::Down => {
                    if let Some(g) = &mut self.global {
                        g.sel = (g.sel + 1).min(g.results.len().saturating_sub(1));
                    }
                }
                Key::PageUp => {
                    if let Some(g) = &mut self.global {
                        g.sel = g.sel.saturating_sub(10);
                    }
                }
                Key::PageDown => {
                    if let Some(g) = &mut self.global {
                        g.sel = (g.sel + 10).min(g.results.len().saturating_sub(1));
                    }
                }
                Key::Home if mods.primary() => {
                    if let Some(g) = &mut self.global {
                        g.sel = 0;
                    }
                }
                Key::End if mods.primary() => {
                    if let Some(g) = &mut self.global {
                        g.sel = g.results.len().saturating_sub(1);
                    }
                }
                Key::Enter if mods.primary() => self.open_global_containing_folder(),
                Key::Enter => self.open_global_result(),
                _ => {
                    if let Some(g) = &mut self.global {
                        Self::edit_field_key(&mut g.field, key, mods);
                    }
                    self.run_global_query();
                }
            }
            return Some(false);
        }
        if self.palette.is_some() {
            match key {
                Key::Escape => self.palette = None,
                Key::Up => {
                    if let Some(pal) = &mut self.palette {
                        pal.sel = pal.sel.saturating_sub(1);
                    }
                }
                Key::Down => {
                    let n = self.palette_matches().len();
                    if let Some(pal) = &mut self.palette {
                        pal.sel = (pal.sel + 1).min(n.saturating_sub(1).min(9));
                    }
                }
                Key::Enter => {
                    let matches = self.palette_matches();
                    let sel = self.palette.as_ref().map(|p| p.sel).unwrap_or(0);
                    self.palette = None;
                    if let Some(&ci) = matches.get(sel.min(matches.len().saturating_sub(1))) {
                        let id = self.palette_items()[ci].id.clone();
                        self.run_command(&id, window);
                    }
                }
                _ => {
                    if let Some(pal) = &mut self.palette {
                        Self::edit_field_key(&mut pal.field, key, mods);
                        pal.sel = 0;
                    }
                }
            }
            return Some(false);
        }
        if self.batch.is_some() {
            match key {
                Key::Escape => self.batch = None,
                Key::Enter => self.apply_batch(),
                Key::Tab => {
                    if let Some(batch) = &mut self.batch {
                        batch.focus_idx = if mods.shift {
                            (batch.focus_idx + 2) % 3
                        } else {
                            (batch.focus_idx + 1) % 3
                        };
                        batch.focused_field().select_all();
                    }
                }
                Key::PageDown | Key::Down => {
                    if let Some(batch) = &mut self.batch {
                        let step = if key == Key::PageDown { 8 } else { 1 };
                        batch.scroll =
                            (batch.scroll + step).min(batch.paths.len().saturating_sub(1));
                    }
                }
                Key::PageUp | Key::Up => {
                    if let Some(batch) = &mut self.batch {
                        let step = if key == Key::PageUp { 8 } else { 1 };
                        batch.scroll = batch.scroll.saturating_sub(step);
                    }
                }
                _ => {
                    if let Some(batch) = &mut self.batch {
                        batch.error = None;
                        let field = batch.focused_field();
                        Self::edit_field_key(field, key, mods);
                    }
                }
            }
            return Some(false);
        }
        if self.nearby.is_some() {
            match key {
                Key::Escape => self.nearby = None,
                Key::Down | Key::Up => {
                    let n = self.nearby_net.devices.len();
                    if n > 0 {
                        let cur = self
                            .nearby
                            .as_ref()
                            .and_then(|d| d.selected_device)
                            .unwrap_or(0);
                        let next = if key == Key::Down {
                            (cur + 1) % n
                        } else {
                            (cur + n - 1) % n
                        };
                        self.nearby_pick_device(next);
                    }
                }
                Key::Tab => {
                    if let Some(dlg) = &mut self.nearby {
                        dlg.pin_focus = !dlg.pin_focus;
                    }
                }
                Key::Char('p') if mods.primary() => {
                    if let Some(active) = self.active_transfer() {
                        if active.control.state() == TransferState::Paused {
                            active.control.resume();
                        } else {
                            active.control.pause();
                        }
                    }
                }
                Key::Enter => self.nearby_send(),
                _ => {
                    if let Some(dlg) = &mut self.nearby {
                        if dlg.pin_focus {
                            Self::edit_field_key(&mut dlg.pin, key, mods);
                        } else {
                            Self::edit_field_key(&mut dlg.addr, key, mods);
                        }
                    }
                }
            }
            return Some(false);
        }
        if self.quicklook {
            match key {
                Key::Escape | Key::Space | Key::Enter => self.quicklook = false,
                Key::Down | Key::Right => {
                    self.move_selection(1, false, 1200.0);
                }
                Key::Up | Key::Left => {
                    self.move_selection(-1, false, 1200.0);
                }
                _ => {}
            }
            return Some(false);
        }
        // Restore prompt last among modals (bottom of stack, see
        // draw_overlays): only reaches here when no dialog above
        // it consumed the key.
        if self.crash_prompt_key(key) {
            return Some(false);
        }
        if self.archive.session.is_some() {
            if let Some(quit) = self.archive_key(key, mods) {
                return Some(quit);
            }
        }
        if self.network.session.is_some() {
            if let Some(quit) = self.network_key(key, mods) {
                return Some(quit);
            }
        }
        if self.dup_view.is_some() || self.treemap.is_some() {
            if self.dup_view.is_some() {
                // Duplicate cleanup plan keys (Leap-9): R or 1-5
                // pick the keep rule, Enter arms then executes
                // the confirmation, Esc disarms then closes.
                // Nothing is trashed on the first Enter.
                match key {
                    Key::Escape if self.dup_confirm => {
                        self.dup_confirm = false;
                        return Some(false);
                    }
                    Key::Char('r') | Key::Char('R') => {
                        self.dup_rule = self.dup_rule.next();
                        self.rebuild_dup_plan();
                        return Some(false);
                    }
                    Key::Char('n') | Key::Char('N') => {
                        self.dup_name_grouping = match self.dup_name_grouping {
                            crabby_core::dup_detect::NameGrouping::SizeWithNameAffinity => {
                                crabby_core::dup_detect::NameGrouping::SizeAndName
                            }
                            crabby_core::dup_detect::NameGrouping::SizeAndName => {
                                crabby_core::dup_detect::NameGrouping::SizeOnly
                            }
                            crabby_core::dup_detect::NameGrouping::SizeOnly => {
                                crabby_core::dup_detect::NameGrouping::SizeWithNameAffinity
                            }
                        };
                        self.rebuild_dup_detect();
                        return Some(false);
                    }
                    Key::Char('c') | Key::Char('C') => {
                        if let Some(detect) = &self.dup_detect {
                            let text = crabby_core::dup_detect::format_detect_plan_text(detect);
                            window.set_primary_text(text.clone());
                            window.set_clipboard_text(text);
                            self.tab().status = i18n::t("common.report_copied");
                        }
                        return Some(false);
                    }
                    Key::Char(c @ '1'..='5') => {
                        self.dup_rule = crabby_core::KeepRule::ALL[(c as u8 - b'1') as usize];
                        self.rebuild_dup_plan();
                        return Some(false);
                    }
                    Key::Enter => {
                        if self.dup_plan.as_ref().is_some_and(|p| !p.is_empty()) {
                            if self.dup_confirm {
                                self.execute_dup_plan();
                            } else {
                                self.dup_confirm = true;
                            }
                        }
                        return Some(false);
                    }
                    _ => {}
                }
            }
            if key == Key::Escape {
                if let Some(job) = &self.dup_job {
                    job.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                    return Some(false);
                }
                self.dup_view = None;
                self.dup_plan = None;
                self.dup_detect = None;
                self.dup_confirm = false;
                self.treemap = None;
            }
            return Some(false);
        }
        None
    }
    pub(crate) fn overlay_text(&mut self, s: &str) -> bool {
        if self.archive_job_text() {
            return true;
        }
        if self.network_job_text() {
            return true;
        }
        if self.network.confirm_delete.is_some() {
            return true;
        }
        if self.archive_prompt_text(s) {
            return true;
        }
        if self.archive_search_text(s) {
            return true;
        }
        if self.crash_prompt.is_some()
            || self.update.dialog.is_some()
            || self.update.restart_prompt
            || !self.plugin_consent.is_empty()
        {
            return true;
        }
        if self.speed.is_some() {
            return true;
        }
        if self.ops.visible() {
            return true;
        }
        if self.wizard_text(s) {
            return true;
        }
        if self.compare_text(s) {
            return true;
        }
        if self.name_audit.is_some() {
            return true;
        }
        if self.organize.is_some() {
            return true;
        }
        if self.storage_dlg.is_some() {
            return true;
        }
        if self.journal_dlg.is_some() {
            return true;
        }
        if self.links_text(s) {
            return true;
        }
        if self.nearby_net.incoming.is_some() {
            return true;
        }
        if self.confirm_delete.is_some() {
            return true;
        }
        if self.saved_dlg.is_some() {
            return self.saved_text(s);
        }
        if self.trash_dlg.is_some() {
            return self.trash_text(s);
        }
        if self.clip_dlg.is_some() || self.kb_drag.is_some() || self.index_dlg.is_some() {
            return true;
        }
        if self.open_with_dlg.is_some() || self.volumes_dlg.is_some() {
            return true;
        }
        if self.tag_dlg.is_some() {
            return self.tag_dialog_text(s);
        }
        if self.properties.is_some() {
            return self.properties_text(s);
        }
        if self.settings_dlg.is_some() {
            return self.settings_text(s);
        }
        if self.network.dialog.is_some() {
            return self.network_text(s);
        }
        if self.global.is_some() {
            let saving = self.global.as_ref().is_some_and(|g| g.save_name.is_some());
            if let Some(g) = &mut self.global {
                if let Some(field) = &mut g.save_name {
                    field.insert(s);
                } else {
                    g.field.insert(s);
                }
            }
            if !saving {
                self.run_global_query();
            }
            return true;
        }
        if let Some(pal) = &mut self.palette {
            pal.field.insert(s);
            pal.sel = 0;
            return true;
        }
        if let Some(batch) = &mut self.batch {
            batch.error = None;
            batch.focused_field().insert(s);
            return true;
        }
        if let Some(dlg) = &mut self.nearby {
            if dlg.pin_focus {
                dlg.pin.insert(s);
            } else {
                dlg.addr.insert(s);
            }
            return true;
        }
        self.quicklook
            || self.dup_view.is_some()
            || self.treemap.is_some()
            || self.crash_prompt.is_some()
    }
    pub(crate) fn overlay_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        if self.archive_job_click(x, y, w, h) {
            return true;
        }
        if self.network_job_click(x, y, w, h) {
            return true;
        }
        if self.network.confirm_delete.is_some() {
            return self.network_click(x, y, w, h);
        }
        if self.archive_prompt_click(x, y, w, h) {
            return true;
        }
        if self.crash_prompt_click(x, y, w, h) {
            return true;
        }
        if self.plugin_consent_click(x, y, w, h) {
            return true;
        }
        if self.update_dialog_click(x, y, w, h) {
            return true;
        }
        if self.speed.is_some() {
            return self.speed_test_click(x, y, w, h, window);
        }
        if self.ops_click(x, y, w, h) {
            return true;
        }
        if self.wizard_click(x, y, w, h) {
            return true;
        }
        if self.compare_click(x, y, w, h, window) {
            return true;
        }
        if self.name_audit_click(x, y, w, h, window) {
            return true;
        }
        if self.organize_click(x, y, w, h, window) {
            return true;
        }
        if self.storage_click(x, y, w, h, window) {
            return true;
        }
        if self.links_click(x, y, w, h, window) {
            return true;
        }
        if self.journal_click(x, y, w, h, window) {
            return true;
        }
        if self.nearby_net.incoming.is_some() {
            let r = Self::incoming_rect(w, h);
            let accept = Rect::new(r.right() - 164.0, r.bottom() - 56.0, 140.0, 40.0);
            let reject = Rect::new(r.left() + 24.0, r.bottom() - 56.0, 140.0, 40.0);
            if accept.contains(Point::new(x, y)) {
                self.answer_incoming(true);
            } else if reject.contains(Point::new(x, y)) {
                self.answer_incoming(false);
            }
            return true;
        }
        if self.confirm_delete.is_some() {
            return self.confirm_delete_click(x, y, w, h);
        }
        if self.open_with_dlg.is_some() {
            return self.open_with_click(x, y, w, h);
        }
        if self.trash_dlg.is_some() {
            return self.trash_click(x, y, w, h);
        }
        if self.volumes_dlg.is_some() {
            return self.volumes_click(x, y, w, h);
        }
        if self.cleanup_dlg.is_some() {
            return self.cleanup_click(x, y, w, h);
        }
        if self.saved_dlg.is_some() {
            return self.saved_click(x, y, w, h);
        }
        if self.index_dlg.is_some() {
            return self.index_click(x, y, w, h);
        }
        if self.clip_dlg.is_some() {
            return self.clip_click(x, y, w, h, window);
        }
        if self.kb_drag.is_some() {
            return self.kb_drag_click(x, y, w, h);
        }
        if self.tag_dlg.is_some() {
            return self.tag_dialog_click(x, y, w, h);
        }
        if self.properties.is_some() {
            return self.properties_click(x, y, w, h, window);
        }
        if self.settings_dlg.is_some() {
            return self.settings_click(x, y, w, h);
        }
        if self.network.dialog.is_some() {
            return self.network_click(x, y, w, h);
        }
        if self.global.is_some() {
            let r = Self::global_rect(w, h);
            let pt = Point::new(x, y);
            if !r.contains(pt) {
                self.global = None;
                return true;
            }
            if self.filter_bar_click(x, y, w, h) {
                return true;
            }
            if let Some(row) = self.global_row_at(x, y, w, h) {
                let entry = self
                    .global
                    .as_ref()
                    .and_then(|g| g.results.get(row))
                    .map(|hit| hit.entry.clone());
                if let Some(g) = &mut self.global {
                    g.sel = row;
                }
                if let Some(entry) = entry {
                    let now = Instant::now();
                    let double =
                        register_click(&mut self.last_click, entry.path.to_path_buf(), now);
                    if double {
                        self.open_global_result();
                    }
                }
            }
            return true;
        }
        if self.quicklook {
            self.quicklook = false;
            return true;
        }
        if self.batch.is_some() {
            return self.batch_click(x, y, w, h);
        }
        if self.palette.is_some() {
            return true; // modal; keyboard driven
        }
        if self.nearby.is_some() {
            let r = Self::nearby_rect(w, h);
            let pt = Point::new(x, y);
            if self.active_transfer().is_some() && Self::nearby_pause_rect(r).contains(pt) {
                if let Some(active) = self.active_transfer() {
                    if active.control.state() == TransferState::Paused {
                        active.control.resume();
                    } else {
                        active.control.pause();
                    }
                }
            } else if self.active_transfer().is_some() && Self::nearby_cancel_rect(r).contains(pt) {
                if let Some(active) = self.active_transfer() {
                    active.control.cancel();
                }
            } else if Self::nearby_send_rect(r).contains(pt) {
                self.nearby_send();
            } else if Self::nearby_receiver_rect(r).contains(pt) {
                let status = self.nearby_net.toggle_receiver();
                self.tab().status = status;
            } else if Self::nearby_pin_rect(r).contains(pt) {
                if let Some(dlg) = &mut self.nearby {
                    dlg.pin_focus = true;
                }
            } else if Self::nearby_addr_rect(r).contains(pt) {
                if let Some(dlg) = &mut self.nearby {
                    dlg.pin_focus = false;
                }
            } else {
                for i in 0..self.nearby_net.devices.len().min(3) {
                    if Self::nearby_device_row(r, i).contains(pt) {
                        self.nearby_pick_device(i);
                        break;
                    }
                }
            }
            return true;
        }
        // Restore prompt last among modals (bottom of stack).
        if self.crash_prompt_click(x, y, w, h) {
            return true;
        }
        if self.treemap.is_some() {
            return self.treemap_click(x, y, w, h);
        }
        if self.dup_view.is_some() {
            return true;
        }
        false
    }
}

#[cfg(test)]
mod shortcut_docs_tests {
    use super::COMMANDS;
    use std::collections::HashMap;

    /// The keyboard-shortcuts section of the user guide (issue #6).
    /// Every shortcut hint the command palette shows must be
    /// documented there, so the table cannot silently drift from
    /// the registry again.
    fn guide_shortcuts_section() -> &'static str {
        let guide = include_str!("../../../docs/USER_GUIDE.md");
        let start = guide
            .find("## Keyboard shortcuts")
            .expect("USER_GUIDE has a keyboard shortcuts section");
        let rest = &guide[start..];
        let end = rest.find("\n## ").unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn chief1111_checksum_create_commands_cover_every_algorithm() {
        use super::checksum_create_alg;
        // Bare command stays SHA-256; every other algorithm has
        // exactly one palette command naming it by tag.
        assert_eq!(checksum_create_alg("checksum-create"), None);
        assert_eq!(checksum_create_alg("checksum-verify"), None);
        assert_eq!(checksum_create_alg("checksum-create-sha3"), None);
        assert_eq!(checksum_create_alg("checksum-create-sha256"), None);
        for alg in crabby_core::ChecksumAlg::ALL {
            if alg == crabby_core::ChecksumAlg::Sha256 {
                continue;
            }
            let id = format!("checksum-create-{}", alg.tag());
            assert_eq!(checksum_create_alg(&id), Some(alg), "{id}");
            assert!(
                COMMANDS.iter().any(|(cid, _, _)| *cid == id),
                "{id} missing from palette registry"
            );
        }
    }

    #[test]
    fn palette_shortcut_hints_are_documented() {
        let section = guide_shortcuts_section();
        for (id, _label, shortcut) in COMMANDS {
            if shortcut.is_empty() {
                continue;
            }
            // The guide spells the Delete key out; palette hints
            // abbreviate it as "Del".
            let documented = if *shortcut == "Del" {
                section.contains("Delete")
            } else {
                section.contains(shortcut)
            };
            assert!(
                documented,
                "command {id} advertises shortcut {shortcut:?} in the \
                 palette but docs/USER_GUIDE.md does not document it"
            );
        }
    }

    #[test]
    fn palette_shortcuts_are_not_double_assigned() {
        // Esc is intentionally contextual: it disconnects a
        // network session or closes an archive, whichever surface
        // is open. Any other duplicate hint means one of the two
        // commands is advertising a key that runs the other.
        let mut seen: HashMap<&str, &str> = HashMap::new();
        for (id, _label, shortcut) in COMMANDS {
            if shortcut.is_empty() || *shortcut == "Esc" {
                continue;
            }
            if let Some(other) = seen.insert(shortcut, id) {
                panic!(
                    "shortcut {shortcut:?} is advertised by both \
                     {other} and {id}"
                );
            }
        }
    }

    #[test]
    fn implemented_shortcuts_outside_palette_are_documented() {
        // Bindings handled directly in `on_key`/`overlay_key`
        // rather than through the palette registry. If one of
        // these is removed from the guide, this fails; the
        // mapping itself is covered by the tab_shortcut tests.
        let section = guide_shortcuts_section();
        for shortcut in [
            "Ctrl+Shift+T",
            "Ctrl+Shift+Z",
            "Ctrl+Tab",
            "Alt+Enter",
            "Alt+←",
            "PageUp",
            "Home / End",
            "Tab / Shift+Tab",
            "Ctrl+E",
            "Ctrl+Shift+E",
        ] {
            assert!(
                section.contains(shortcut),
                "implemented shortcut {shortcut:?} is not documented \
                 in docs/USER_GUIDE.md"
            );
        }
    }
}
