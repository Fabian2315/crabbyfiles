//! Explorer depth surfaces: breadcrumb overflow dropdown, the
//! advanced-search filter bar, and the dual-pane splitter.
//!
//! The models live in crabby-core (`SearchFilters`, session
//! history/closed tabs, rename preview analysis); this module is
//! the polished Explorer-like chrome over them: padded chips with
//! real glyphs, an ellipsis that actually lists the elided parent
//! folders, and a draggable pane splitter. No emoji, no blank
//! glyphs, no telemetry.

use crate::*;
use crabby_core::{KindFilter, ModifiedBucket, SearchFilters, SizeBucket, TypeFilter};

/// Result of fitting breadcrumb segments into the address bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreadcrumbLayout {
    /// Segment indices shown, in order.
    pub visible: Vec<usize>,
    /// Segment indices hidden behind the ellipsis, in order.
    pub elided: Vec<usize>,
}

/// Fit breadcrumb segments (`widths` includes each segment's
/// padding; `sep` is the chevron gap) into `avail`.
///
/// Explorer behavior: keep the root and as many trailing segments
/// as fit, eliding the middle behind one ellipsis. The current
/// (last) segment is never elided; if even root + ellipsis +
/// current cannot fit, root is elided too and only the current
/// folder (plus ellipsis) shows.
pub fn breadcrumb_layout(widths: &[f32], sep: f32, avail: f32) -> BreadcrumbLayout {
    let n = widths.len();
    if n == 0 {
        return BreadcrumbLayout {
            visible: Vec::new(),
            elided: Vec::new(),
        };
    }
    let total: f32 = widths.iter().sum::<f32>() + sep * (n - 1) as f32;
    if total <= avail {
        return BreadcrumbLayout {
            visible: (0..n).collect(),
            elided: Vec::new(),
        };
    }
    const ELLIPSIS_W: f32 = 34.0;
    // Grow the trailing run backwards while root+ellipsis+run fits.
    let mut start = n - 1;
    let mut used = widths[0] + ELLIPSIS_W + widths[n - 1] + sep * 2.0;
    if n > 2 {
        while start > 1 && used + widths[start - 1] + sep <= avail {
            start -= 1;
            used += widths[start] + sep;
        }
    }
    if n == 1 || used > avail {
        // Only the current folder fits (with ellipsis if it has
        // ancestors at all).
        return BreadcrumbLayout {
            visible: vec![n - 1],
            elided: (0..n - 1).collect(),
        };
    }
    let mut visible = vec![0];
    visible.extend(start..n);
    BreadcrumbLayout {
        elided: (1..start).collect(),
        visible,
    }
}

/// Open breadcrumb-overflow dropdown: the elided ancestors.
pub(crate) struct CrumbOverflow {
    pub items: Vec<PathBuf>,
    /// Ellipsis rect the dropdown hangs from.
    pub anchor: Rect,
    /// Keyboard-selected row (Up/Down/Home/End, Enter opens).
    pub selected: usize,
}

/// Rows shown at once in the overflow dropdown; deeper paths
/// scroll the window instead of growing off-screen.
pub(crate) const CRUMB_MAX_ROWS: usize = 8;

impl CrumbOverflow {
    pub(crate) fn new(items: Vec<PathBuf>, anchor: Rect) -> Self {
        CrumbOverflow {
            items,
            anchor,
            selected: 0,
        }
    }
    /// First visible row: keeps the selection in view.
    pub(crate) fn window_start(&self) -> usize {
        if self.items.len() <= CRUMB_MAX_ROWS {
            return 0;
        }
        self.selected
            .saturating_sub(CRUMB_MAX_ROWS - 1)
            .min(self.items.len() - CRUMB_MAX_ROWS)
    }
    pub(crate) fn rect(&self, w: f32) -> Rect {
        let bw = 420.0f32.min(w - 24.0);
        let rows = self.items.len().min(CRUMB_MAX_ROWS);
        let bh = 44.0 + rows as f32 * 40.0 + 10.0;
        let x = self.anchor.left().min((w - bw - 12.0).max(12.0)).max(12.0);
        Rect::new(x, self.anchor.bottom() + 8.0, bw, bh)
    }
    pub(crate) fn row_at(&self, p: Point, w: f32) -> Option<usize> {
        let r = self.rect(w);
        if !r.contains(p) || p.y < r.top() + 44.0 {
            return None;
        }
        let idx = self.window_start() + ((p.y - r.top() - 44.0) / 40.0).floor() as usize;
        (idx < self.items.len()).then_some(idx)
    }
    pub(crate) fn move_selection(&mut self, delta: isize) {
        if self.items.is_empty() {
            return;
        }
        let next = (self.selected as isize + delta).clamp(0, self.items.len() as isize - 1);
        self.selected = next as usize;
    }
}

/// One clickable chip in the search filter bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Kind(KindFilter),
    Type(TypeFilter),
    Size(SizeBucket),
    Modified(ModifiedBucket),
    Clear,
}

#[derive(Debug, Clone)]
pub struct FilterChip {
    pub rect: Rect,
    pub label: String,
    pub action: FilterAction,
    pub active: bool,
}

/// Filter-bar geometry inside the global-search dialog `r`.
/// Two rows under the query field; fixed chip widths (generous
/// padding, 12.5px labels) so draw and hit-test agree without a
/// text measurer. Returns chips plus group-label positions.
pub fn filter_bar_layout(
    r: Rect,
    filters: &SearchFilters,
) -> (Vec<FilterChip>, Vec<(String, f32, f32)>) {
    // Labels are localized; chip/group widths grow with the
    // translated text (estimated from character count, since
    // layout must agree between draw and hit-test without a
    // text measurer) so longer languages never overlap.
    fn est_w(label: &str, min: f32) -> f32 {
        (label.chars().count() as f32 * 6.4 + 20.0).max(min)
    }
    let mut chips = Vec::new();
    let mut labels = Vec::new();
    let row = |chips: &mut Vec<FilterChip>,
               labels: &mut Vec<(String, f32, f32)>,
               y: f32,
               groups: &[(&str, &[(&str, f32, FilterAction, bool)])]| {
        let mut x = r.left() + 20.0;
        for (group_key, items) in groups {
            let group = crate::i18n::t(group_key);
            labels.push((group.clone(), x, y + 20.0));
            x += (group.chars().count() as f32 * 6.4 + 12.0).max(38.0);
            for (label_key, min_w, action, active) in *items {
                let label = if label_key.starts_with("filter.") {
                    crate::i18n::t(label_key)
                } else {
                    label_key.to_string()
                };
                let w = est_w(&label, *min_w);
                chips.push(FilterChip {
                    rect: Rect::new(x, y, w, 30.0),
                    label,
                    action: *action,
                    active: *active,
                });
                x += w + 6.0;
            }
            x += 14.0;
        }
    };
    let f = filters;
    row(
        &mut chips,
        &mut labels,
        r.top() + 104.0,
        &[
            (
                "filter.kind",
                &[
                    (
                        "filter.all",
                        48.0,
                        FilterAction::Kind(KindFilter::Any),
                        f.kind == KindFilter::Any,
                    ),
                    (
                        "filter.files",
                        58.0,
                        FilterAction::Kind(KindFilter::Files),
                        f.kind == KindFilter::Files,
                    ),
                    (
                        "filter.folders",
                        72.0,
                        FilterAction::Kind(KindFilter::Folders),
                        f.kind == KindFilter::Folders,
                    ),
                ],
            ),
            (
                "filter.type",
                &[
                    (
                        "filter.any",
                        48.0,
                        FilterAction::Type(TypeFilter::Any),
                        f.file_type == TypeFilter::Any,
                    ),
                    (
                        "filter.documents",
                        92.0,
                        FilterAction::Type(TypeFilter::Documents),
                        f.file_type == TypeFilter::Documents,
                    ),
                    (
                        "filter.images",
                        68.0,
                        FilterAction::Type(TypeFilter::Images),
                        f.file_type == TypeFilter::Images,
                    ),
                    (
                        "filter.media",
                        60.0,
                        FilterAction::Type(TypeFilter::Media),
                        f.file_type == TypeFilter::Media,
                    ),
                    (
                        "filter.code",
                        54.0,
                        FilterAction::Type(TypeFilter::Code),
                        f.file_type == TypeFilter::Code,
                    ),
                    (
                        "filter.archives",
                        80.0,
                        FilterAction::Type(TypeFilter::Archives),
                        f.file_type == TypeFilter::Archives,
                    ),
                ],
            ),
        ],
    );
    row(
        &mut chips,
        &mut labels,
        r.top() + 140.0,
        &[
            (
                "filter.size",
                &[
                    (
                        "filter.any",
                        48.0,
                        FilterAction::Size(SizeBucket::Any),
                        f.size == SizeBucket::Any,
                    ),
                    (
                        "< 1 MB",
                        64.0,
                        FilterAction::Size(SizeBucket::Small),
                        f.size == SizeBucket::Small,
                    ),
                    (
                        "1\u{2013}100 MB",
                        76.0,
                        FilterAction::Size(SizeBucket::Medium),
                        f.size == SizeBucket::Medium,
                    ),
                    (
                        "> 100 MB",
                        72.0,
                        FilterAction::Size(SizeBucket::Large),
                        f.size == SizeBucket::Large,
                    ),
                ],
            ),
            (
                "filter.modified",
                &[
                    (
                        "filter.any",
                        48.0,
                        FilterAction::Modified(ModifiedBucket::Any),
                        f.modified == ModifiedBucket::Any,
                    ),
                    (
                        "filter.today",
                        56.0,
                        FilterAction::Modified(ModifiedBucket::Today),
                        f.modified == ModifiedBucket::Today,
                    ),
                    (
                        "filter.week",
                        60.0,
                        FilterAction::Modified(ModifiedBucket::Week),
                        f.modified == ModifiedBucket::Week,
                    ),
                    (
                        "filter.month",
                        66.0,
                        FilterAction::Modified(ModifiedBucket::Month),
                        f.modified == ModifiedBucket::Month,
                    ),
                    (
                        "filter.year",
                        50.0,
                        FilterAction::Modified(ModifiedBucket::Year),
                        f.modified == ModifiedBucket::Year,
                    ),
                ],
            ),
        ],
    );
    if filters.is_active() {
        let label = crate::i18n::t("filter.clear_all");
        let w = est_w(&label, 76.0);
        chips.push(FilterChip {
            rect: Rect::new(r.right() - 20.0 - w, r.top() + 140.0, w, 30.0),
            label,
            action: FilterAction::Clear,
            active: false,
        });
    }
    (chips, labels)
}

/// Apply a chip click to a filter set: clicking the active facet
/// again toggles it back to Any (Explorer filter-chip behavior).
pub fn apply_filter_action(filters: &mut SearchFilters, action: FilterAction) {
    match action {
        FilterAction::Kind(v) => {
            filters.kind = if filters.kind == v && v != KindFilter::Any {
                KindFilter::Any
            } else {
                v
            }
        }
        FilterAction::Type(v) => {
            filters.file_type = if filters.file_type == v && v != TypeFilter::Any {
                TypeFilter::Any
            } else {
                v
            }
        }
        FilterAction::Size(v) => {
            filters.size = if filters.size == v && v != SizeBucket::Any {
                SizeBucket::Any
            } else {
                v
            }
        }
        FilterAction::Modified(v) => {
            filters.modified = if filters.modified == v && v != ModifiedBucket::Any {
                ModifiedBucket::Any
            } else {
                v
            }
        }
        FilterAction::Clear => filters.clear(),
    }
}

/// Dual-pane splitter: clamp a drag position to a sane ratio.
pub fn dual_split_from_x(x: f32, left: f32, right: f32) -> f32 {
    if right <= left {
        return 0.5;
    }
    ((x - left) / (right - left)).clamp(0.25, 0.75)
}

/// Blank-content explanation (see `App::content_state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ContentState {
    Loading,
    Error(String),
    Empty,
    NoMatch(String),
    HiddenOnly(usize),
    TagOnly,
}

impl ContentState {
    pub(crate) fn title_hint(&self) -> (String, String) {
        match self {
            ContentState::Loading => (crate::i18n::t("empty.loading"), String::new()),
            ContentState::Error(error) => (crate::i18n::t("empty.error_title"), error.clone()),
            ContentState::Empty => (
                crate::i18n::t("common.empty_folder"),
                crate::i18n::t("empty.hint"),
            ),
            ContentState::NoMatch(query) if query.is_empty() => (
                crate::i18n::t("search.no_matches"),
                crate::i18n::t("empty.no_match_hint"),
            ),
            ContentState::NoMatch(query) => (
                crate::i18n::tf("empty.no_match_title", &[("query", query)]),
                crate::i18n::t("empty.no_match_hint"),
            ),
            ContentState::HiddenOnly(count) => (
                crate::i18n::t("empty.hidden_title"),
                crate::i18n::tf(
                    "empty.hidden_hint",
                    &[("count", &crate::i18n::fmt_int(*count as i64))],
                ),
            ),
            ContentState::TagOnly => (
                crate::i18n::t("empty.tag_title"),
                crate::i18n::t("empty.tag_hint"),
            ),
        }
    }
}

impl App {
    /// Draw one padded filter chip (shared by search bar and the
    /// batch-rename case selector).
    pub(crate) fn draw_chip(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        label: &str,
        active: bool,
        hover_key: String,
    ) {
        let t = &self.theme;
        if active {
            p.rounded_rect(rect, 8.0, t.accent);
        } else {
            p.rounded_rect(rect, 8.0, t.control);
            p.border(rect, 8.0, 1.0, t.border);
            self.draw_hover(p, rect, 8.0, hover_key, rect.contains(self.hover));
        }
        let tw = text.width(label, 12.5);
        text.draw(
            p,
            label,
            rect.center().x - tw / 2.0,
            rect.center().y + 4.5,
            12.5,
            if active { t.accent_text } else { t.text },
        );
    }

    /// Advanced-search filter bar inside the global-search dialog.
    pub(crate) fn draw_filter_bar(&self, p: &mut Painter, text: &TextRenderer, r: Rect) {
        let Some(global) = &self.global else { return };
        let filters = SearchFilters::from_query(global.field.text());
        let (chips, labels) = filter_bar_layout(r, &filters);
        for (label, x, baseline) in &labels {
            text.draw(p, label, *x, *baseline, 11.5, self.theme.text_muted);
        }
        for chip in &chips {
            self.draw_chip(
                p,
                text,
                chip.rect,
                &chip.label,
                chip.active,
                format!("filter:{:?}", chip.action),
            );
        }
    }

    /// Click in the filter bar; returns true when a chip was hit.
    pub(crate) fn filter_bar_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(global) = &self.global else {
            return false;
        };
        let r = Self::global_rect(w, h);
        let mut filters = SearchFilters::from_query(global.field.text());
        let (chips, _) = filter_bar_layout(r, &filters);
        let pt = Point::new(x, y);
        let Some(chip) = chips.into_iter().find(|c| c.rect.contains(pt)) else {
            return false;
        };
        apply_filter_action(&mut filters, chip.action);
        if let Some(global) = &mut self.global {
            let query = filters.apply_to_query(global.field.text());
            global.field.set_text(query);
            global.sel = 0;
        }
        self.run_global_query();
        true
    }

    /// Breadcrumb-overflow dropdown (elided parent folders).
    pub(crate) fn draw_crumb_overflow(&self, p: &mut Painter, text: &TextRenderer, w: f32) {
        let Some(overflow) = &self.crumb_overflow else {
            return;
        };
        let t = &self.theme;
        let r = overflow.rect(w);
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 8.0),
            28.0,
            Color::from_argb_u32(0x4400_0000),
        );
        p.rounded_rect(r, 14.0, t.dialog_surface());
        p.border(r, 14.0, 1.0, t.border);
        crate::icons::glyph(
            p,
            Rect::new(r.left() + 16.0, r.top() + 12.0, 18.0, 18.0),
            crate::icons::Glyph::Up,
            t.accent,
        );
        text.draw(
            p,
            &crate::i18n::t("crumb.parent_folders"),
            r.left() + 42.0,
            r.top() + 27.0,
            13.5,
            t.text,
        );
        let hint = crate::i18n::t("crumb.hint");
        let hw = text.width(&hint, 11.5);
        text.draw(
            p,
            &hint,
            r.right() - 16.0 - hw,
            r.top() + 27.0,
            11.5,
            t.text_muted,
        );
        p.fill_rect(
            Rect::new(r.left() + 14.0, r.top() + 42.0, r.width() - 28.0, 1.0),
            t.border,
        );
        let start = overflow.window_start();
        for (vi, (i, path)) in overflow
            .items
            .iter()
            .enumerate()
            .skip(start)
            .take(CRUMB_MAX_ROWS)
            .enumerate()
        {
            let row = Rect::new(
                r.left() + 8.0,
                r.top() + 46.0 + vi as f32 * 40.0,
                r.width() - 16.0,
                38.0,
            );
            if i == overflow.selected {
                p.rounded_rect(row, 9.0, t.surface_selected);
                p.border(row, 9.0, 1.0, t.accent);
            } else {
                self.draw_hover(
                    p,
                    row,
                    9.0,
                    format!("crumb-overflow:{i}"),
                    row.contains(self.hover),
                );
            }
            crate::icons::entry(
                p,
                Rect::new(row.left() + 10.0, row.top() + 6.0, 26.0, 26.0),
                crabby_core::Kind::Folder,
                true,
                t,
            );
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            text.draw(
                p,
                &text.fit(&name, 13.5, row.width() - 150.0),
                row.left() + 46.0,
                row.top() + 18.0,
                13.5,
                t.text,
            );
            text.draw(
                p,
                &text.fit(&path.display().to_string(), 11.5, row.width() - 150.0),
                row.left() + 46.0,
                row.top() + 33.0,
                11.5,
                t.text_muted,
            );
            crate::icons::glyph(
                p,
                Rect::new(row.right() - 26.0, row.center().y - 7.0, 14.0, 14.0),
                crate::icons::Glyph::ChevronRight,
                t.text_faint,
            );
        }
    }

    /// Click handling for the overflow dropdown; true = consumed.
    pub(crate) fn crumb_overflow_click(&mut self, x: f32, y: f32, w: f32) -> bool {
        let Some(overflow) = &self.crumb_overflow else {
            return false;
        };
        let row = overflow.row_at(Point::new(x, y), w);
        let target = row.and_then(|i| overflow.items.get(i).cloned());
        self.crumb_overflow = None;
        if let Some(path) = target {
            self.navigate(path);
        }
        true
    }

    /// Keyboard for the breadcrumb-overflow dropdown. Returns
    /// true when the key was consumed (dropdown open).
    pub(crate) fn crumb_overflow_key(&mut self, key: Key) -> bool {
        if self.crumb_overflow.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                self.crumb_overflow = None;
            }
            Key::Up => {
                if let Some(o) = &mut self.crumb_overflow {
                    o.move_selection(-1);
                }
            }
            Key::Down | Key::Tab => {
                if let Some(o) = &mut self.crumb_overflow {
                    o.move_selection(1);
                }
            }
            Key::Home => {
                if let Some(o) = &mut self.crumb_overflow {
                    o.selected = 0;
                }
            }
            Key::End => {
                if let Some(o) = &mut self.crumb_overflow {
                    o.selected = o.items.len().saturating_sub(1);
                }
            }
            Key::Enter | Key::Space => {
                let target = self
                    .crumb_overflow
                    .as_ref()
                    .and_then(|o| o.items.get(o.selected).cloned());
                self.crumb_overflow = None;
                if let Some(path) = target {
                    self.navigate(path);
                }
            }

            _ => return false,
        }
        true
    }

    /// Why the content area is blank, when it is. `None` means
    /// rows are showing. Distinguishes loading, a load error, a
    /// truly empty folder, a search/tag filter with no matches,
    /// and a folder whose items are all hidden, so the pane
    /// never reads as a broken blank.
    pub(crate) fn content_state(&self, state: &TabState, active: bool) -> Option<ContentState> {
        if !state.visible.is_empty() {
            return None;
        }
        if let Some(error) = &state.load_error {
            return Some(ContentState::Error(error.clone()));
        }
        if active && !self.load_done && state.entries.is_empty() {
            return Some(ContentState::Loading);
        }
        if state.entries.is_empty() {
            return Some(ContentState::Empty);
        }
        if active {
            let query = self.search.text().trim().to_string();
            if !query.is_empty() {
                return Some(ContentState::NoMatch(query));
            }
            if self.tag_filter.is_some() {
                return Some(ContentState::TagOnly);
            }
        }
        if !self.show_hidden && state.entries.iter().all(|e| e.is_hidden) {
            return Some(ContentState::HiddenOnly(state.entries.len()));
        }
        Some(ContentState::NoMatch(String::new()))
    }

    /// Centered empty/error/loading card for a blank content
    /// rect: icon, title, hint. Shared by list, grid, dual
    /// panes, and gallery so every view explains itself.
    pub(crate) fn draw_content_state(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        state: &ContentState,
    ) {
        let t = &self.theme;
        let (title, hint) = state.title_hint();
        let card_w = 460.0f32.min(rect.width() - 48.0).max(240.0);
        let card = Rect::new(
            rect.center().x - card_w / 2.0,
            rect.center().y - 92.0,
            card_w,
            184.0,
        );
        p.rounded_rect(card, 16.0, t.dialog_surface());
        p.border(card, 16.0, 1.0, t.border);
        crate::icons::entry(
            p,
            Rect::new(card.center().x - 28.0, card.top() + 22.0, 56.0, 56.0),
            crabby_core::Kind::Folder,
            true,
            t,
        );
        let title_fit = text.fit(&title, 16.0, card.width() - 48.0);
        let tw = text.width(&title_fit, 16.0);
        text.draw(
            p,
            &title_fit,
            card.center().x - tw / 2.0,
            card.top() + 108.0,
            16.0,
            t.text,
        );
        // Hint wraps by words into at most three centered lines.
        let mut lines: Vec<String> = Vec::new();
        let mut line = String::new();
        for word in hint.split_whitespace() {
            let cand = if line.is_empty() {
                word.to_string()
            } else {
                format!("{line} {word}")
            };
            if text.width(&cand, 12.5) > card.width() - 56.0 && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
                line = word.to_string();
            } else {
                line = cand;
            }
        }
        if !line.is_empty() {
            lines.push(line);
        }
        // Overflow beyond three lines folds into the last line,
        // which the fit below truncates with an ellipsis.
        if lines.len() > 3 {
            let rest = lines.split_off(2).join(" ");
            lines.push(rest);
        }
        for (i, l) in lines.iter().enumerate() {
            let fitted = text.fit(l, 12.5, card.width() - 48.0);
            let lw = text.width(&fitted, 12.5);
            text.draw(
                p,
                &fitted,
                card.center().x - lw / 2.0,
                card.top() + 134.0 + i as f32 * 19.0,
                12.5,
                t.text_muted,
            );
        }
    }

    /// Reopen the most recently closed tab (Ctrl+Shift+T),
    /// restoring its folder, history, pin, and title.
    pub(crate) fn reopen_closed_tab(&mut self) {
        if self.tabs.tabs().len() >= MAX_TABS {
            // TabBar::open at the cap returns the active id;
            // inserting state for it would clobber that tab.
            self.tab().status = "Tab limit reached — close a tab first".to_string();
            return;
        }
        let Some(mut closed) = self.closed_tabs.pop() else {
            self.tab().status = crate::i18n::t("tab.no_closed");
            return;
        };
        closed.normalize();
        // The folder may have been deleted since the tab was
        // closed (possibly in a previous run): prune dead
        // history instead of reopening into a dead folder.
        let fallback = crabby_core::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        closed.prune_missing(|p| p.is_dir(), &fallback);
        let title = closed
            .title
            .clone()
            .unwrap_or_else(|| closed.path.display().to_string());
        let id = self.tabs.open(&title);
        self.tabs.set_pinned(id, closed.pinned);
        self.tabs.set_locked(id, closed.locked);
        let mut state = TabState::new(closed.path.clone());
        state.history = closed.history.clone();
        state.hist_idx = closed.hist_idx;
        state.current = closed.path.clone();
        state.scroll = closed.view_state.scroll_px as f32;
        state.selected = closed.view_state.selected.iter().cloned().collect();
        self.states.insert(id, state);
        self.search.set_text("");
        self.reload();
        self.sync_address();
        self.focus = Focus::None;
        self.tab().status = crate::i18n::tf(
            "tab.reopened",
            &[("path", &closed.path.display().to_string())],
        );
    }
}

// ---------- type-ahead select ----------

/// How long typed characters accumulate into one prefix before
/// the next keystroke starts a fresh search (Explorer uses
/// roughly a second).
pub const TYPEAHEAD_WINDOW_MS: u128 = 900;

/// Live type-ahead state: the typed prefix, when it was last
/// extended, and whether it matched (the chip says so honestly
/// instead of silently doing nothing).
#[derive(Debug, Clone)]
pub struct TypeAhead {
    pub buffer: String,
    pub updated: Instant,
    pub matched: Option<String>,
}

/// Pure type-ahead matching over visible names (in display
/// order). Returns the visible index to select.
///
/// Explorer semantics: a multi-character prefix selects the
/// first name starting with it (case-insensitive); pressing the
/// same single character repeatedly cycles through the names
/// starting with it, starting after `current`. A prefix that
/// matches nothing returns `None` and the caller keeps the
/// previous selection.
pub fn typeahead_match(names: &[&str], buffer: &str, current: Option<usize>) -> Option<usize> {
    if buffer.is_empty() || names.is_empty() {
        return None;
    }
    let needle = buffer.to_lowercase();
    let single_repeated =
        needle.chars().count() > 1 && needle.chars().all(|c| Some(c) == needle.chars().next());
    if single_repeated || needle.chars().count() == 1 {
        // Cycle: search after the current row, wrapping once.
        let first = needle.chars().next().unwrap();
        let start = current.map(|c| c + 1).unwrap_or(0);
        for step in 0..names.len() {
            let i = (start + step) % names.len();
            if names[i].to_lowercase().starts_with(first) {
                return Some(i);
            }
        }
        return None;
    }
    names
        .iter()
        .position(|n| n.to_lowercase().starts_with(&needle))
}

impl App {
    /// One text event while the file list owns the keyboard:
    /// accumulate the prefix (resetting after the window) and
    /// move the selection to the match, scrolling it into view.
    pub(crate) fn typeahead_input(&mut self, s: &str) {
        let typed: String = s.chars().filter(|c| !c.is_control()).collect();
        if typed.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut buffer = match &self.typeahead {
            Some(ta) if now.duration_since(ta.updated).as_millis() <= TYPEAHEAD_WINDOW_MS => {
                ta.buffer.clone()
            }
            _ => String::new(),
        };
        buffer.push_str(&typed);
        // Cap the prefix so a held key cannot grow it forever.
        if buffer.chars().count() > 64 {
            buffer = buffer.chars().take(64).collect();
        }
        let names: Vec<String> = {
            let tab = self.tab_ref();
            tab.visible
                .iter()
                .filter_map(|&i| tab.entries.get(i))
                .map(|e| e.name.clone())
                .collect()
        };
        let refs: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
        let current = self.tab_ref().anchor;
        let hit = typeahead_match(&refs, &buffer, current);
        let matched = hit.map(|vi| names[vi].clone());
        if let Some(vi) = hit {
            self.select_click(vi, Modifiers::NONE);
            self.sync_kb_focus_row(vi);
            self.scroll_row_into_view(vi, self.win_w.max(900.0), 820.0);
            if let Some(name) = &matched {
                self.announce(name.clone(), false);
            }
        }
        self.typeahead = Some(TypeAhead {
            buffer,
            updated: now,
            matched,
        });
    }

    /// The type-ahead chip: an opaque pill above the status bar
    /// showing the typed prefix and what it matched (or that
    /// nothing did). Density-aware height/padding; drawn last so
    /// it floats over the list in every theme, Glass included.
    pub(crate) fn draw_typeahead(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(ta) = &self.typeahead else {
            return;
        };
        if ta.updated.elapsed().as_millis() > TYPEAHEAD_WINDOW_MS + 2200 {
            return;
        }
        let t = &self.theme;
        let (label, sub) = match &ta.matched {
            Some(name) => (format!("Find: {}", ta.buffer), name.clone()),
            None => (
                format!("Find: {}", ta.buffer),
                "No name starts with that".to_string(),
            ),
        };
        let scale = crabby_suite_ui::current_density().ui().max(0.75);
        let chip_h = 52.0 * scale;
        let chip_w = (text.width(&label, 14.0).max(text.width(&sub, 12.0)) + 72.0)
            .clamp(240.0, (w - 48.0).max(240.0));
        let r = Rect::new(
            (w - chip_w) / 2.0,
            h - STATUS_H - chip_h - 16.0,
            chip_w,
            chip_h,
        );
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 6.0),
            24.0,
            Color::from_argb_u32(0x4400_0000),
        );
        p.rounded_rect(r, 14.0, t.dialog_surface());
        p.border(r, 14.0, 1.0, t.border);
        // Magnifier, drawn geometry (no emoji, no blank glyph).
        let lens = Point::new(r.left() + 26.0, r.center().y - 3.0);
        p.circle_border(lens, 8.0, 2.2, t.accent);
        p.line(
            Point::new(lens.x + 6.0, lens.y + 6.0),
            Point::new(lens.x + 12.0, lens.y + 12.0),
            2.6,
            t.accent,
        );
        text.draw(
            p,
            &text.fit(&label, 14.0, r.width() - 64.0),
            r.left() + 48.0,
            r.top() + chip_h * 0.42,
            14.0,
            t.text,
        );
        text.draw(
            p,
            &text.fit(&sub, 12.0, r.width() - 64.0),
            r.left() + 48.0,
            r.top() + chip_h * 0.42 + 18.0 * scale,
            12.0,
            if ta.matched.is_some() {
                t.text_muted
            } else {
                t.accent
            },
        );
    }
}

// ---- File Tools dialog (split / join / secure erase / attributes) --
//
// Chrome over crabby-core `file_tools` + `xattr`: tabbed modal in
// the same visual language as Tags & Rating (padded card, chips,
// right-aligned action pair), theme-driven so Light/Dark/Glass all
// render from the same code. Every action (split / join / secure
// erase / stamp / verify / write-tags) runs on a worker thread
// with throttled progress and cooperative cancellation through the
// core progress callbacks, so a multi-GB split or erase never
// pauses the window; the dialog shows a progress bar with
// bytes/files, percent, elapsed and ETA, Esc / Cancel requests
// cancellation, and tabs/chips/actions are inert while a job runs.
// Results land in the dialog body and the status bar, and the
// listing reloads after anything that changes files.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileToolsTab {
    Split,
    Join,
    Erase,
    Attrs,
}

pub(crate) struct FileToolsDlg {
    pub paths: Vec<PathBuf>,
    pub tab: FileToolsTab,
    /// Index into SPLIT_SIZES.
    pub split_size: usize,
    /// 0 = 1 pass, 1 = DoD 3-pass, 2 = 7-pass.
    pub erase_preset: usize,
    /// Two-step erase confirmation.
    pub erase_armed: bool,
    /// Body lines for the active tab (plan info / results).
    pub lines: Vec<String>,
    /// Running worker job, if any. While `Some`, the dialog is
    /// modal to itself: only cancellation is accepted.
    pub worker: Option<FileToolsWorker>,
}

impl FileToolsDlg {
    pub(crate) fn running(&self) -> bool {
        self.worker.is_some()
    }
}

// ---- shared worker-job machinery ---------------------------------
//
// One owned-job pattern for every long Explorer operation that
// used to run on the UI thread (File Tools split/join/erase/
// stamp/tags, archive compress/extract): a named worker thread,
// throttled progress over a channel, cooperative cancellation
// through the job's progress callback, a typed outcome, and a
// panic/dead-worker failure instead of a dialog spinning
// forever. Dialogs own a `JobWorker`, gate their input while it
// runs (Esc / Cancel only), and apply the outcome on the UI
// thread from their `poll_*` tick.

/// Worker -> UI messages for a [`JobWorker`].
pub(crate) enum JobMsg<O> {
    Progress(u64, u64),
    Done(O),
}

/// A job executing on its worker thread, polled by the UI.
pub(crate) struct JobWorker<O> {
    rx: std::sync::mpsc::Receiver<JobMsg<O>>,
    cancel: std::sync::Arc<AtomicBool>,
    /// Cancel requested; waiting for the job callback to stop.
    pub cancelling: bool,
    pub done: u64,
    pub total: u64,
    pub started: Instant,
    last_redraw: Instant,
}

/// Result of one [`JobWorker::poll`] tick.
pub(crate) enum JobPoll<O> {
    /// Still running; `redraw` is due (progress moved or the
    /// elapsed clock ticked).
    Running { redraw: bool },
    /// The job finished with its typed outcome.
    Done(O),
    /// The worker died without reporting (panic caught in
    /// `spawn_job` normally prevents this; a hard abort does
    /// not). The caller reports a typed failure.
    Disconnected,
}

impl<O> JobWorker<O> {
    /// A worker seeded directly with fixed progress and no
    /// thread (deterministic render scenes).
    pub(crate) fn seeded(done: u64, total: u64, started: Instant) -> JobWorker<O> {
        let (_tx, rx) = std::sync::mpsc::channel::<JobMsg<O>>();
        JobWorker {
            rx,
            cancel: std::sync::Arc::new(AtomicBool::new(false)),
            cancelling: false,
            done,
            total,
            started,
            last_redraw: Instant::now(),
        }
    }

    /// Request cooperative cancellation (Esc / Cancel button).
    pub(crate) fn request_cancel(&mut self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.cancelling = true;
    }

    /// Drain progress messages; report completion exactly once.
    pub(crate) fn poll(&mut self) -> JobPoll<O> {
        let mut progressed = false;
        loop {
            match self.rx.try_recv() {
                Ok(JobMsg::Progress(done, total)) => {
                    self.done = done;
                    self.total = total;
                    progressed = true;
                }
                Ok(JobMsg::Done(outcome)) => return JobPoll::Done(outcome),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return JobPoll::Disconnected;
                }
            }
        }
        // Still running: redraw when progress moved, and at
        // 4 Hz for the elapsed clock / indeterminate bar.
        if progressed || self.last_redraw.elapsed() >= Duration::from_millis(250) {
            self.last_redraw = Instant::now();
            JobPoll::Running { redraw: true }
        } else {
            JobPoll::Running { redraw: false }
        }
    }
}

/// Spawn `run` on a named worker thread. `run` receives the
/// progress callback: `progress(done, total)` returns `false`
/// once cancellation is requested, and the job must then stop
/// and report its cancelled outcome (partial work described,
/// never success). Progress sends are throttled (1% steps or
/// 100 ms) so a fast job cannot flood the UI channel; the
/// cancel flag is checked on every callback regardless. A
/// panicking job still reports via `panic_outcome`.
pub(crate) fn spawn_job<O, F, P>(
    name: &str,
    run: F,
    panic_outcome: P,
) -> std::io::Result<JobWorker<O>>
where
    O: Send + 'static,
    F: FnOnce(&mut dyn FnMut(u64, u64) -> bool) -> O + Send + 'static,
    P: FnOnce() -> O + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel::<JobMsg<O>>();
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let worker_cancel = cancel.clone();
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let mut last_sent = Instant::now() - Duration::from_millis(200);
            let mut last_pct: i64 = -1;
            let mut progress = |done: u64, total: u64| -> bool {
                if worker_cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    return false;
                }
                let pct = progress_fraction(done, total)
                    .map(|f| (f * 100.0) as i64)
                    .unwrap_or(-1);
                if pct != last_pct || last_sent.elapsed() >= Duration::from_millis(100) {
                    last_pct = pct;
                    last_sent = Instant::now();
                    let _ = tx.send(JobMsg::Progress(done, total));
                }
                true
            };
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&mut progress)))
                    .unwrap_or_else(|_| panic_outcome());
            let _ = tx.send(JobMsg::Done(outcome));
        })?;
    Ok(JobWorker {
        rx,
        cancel,
        cancelling: false,
        done: 0,
        total: 0,
        started: Instant::now(),
        last_redraw: Instant::now(),
    })
}

/// Draw a job progress bar plus its label line (bytes/files,
/// percent, elapsed and ETA, cancelling note) — the shared
/// rendering for File Tools and archive jobs. `bar` is the
/// track; the label sits 12px above it, left-aligned to the
/// track. An unknown total (0) draws an indeterminate
/// sweeping segment driven by elapsed time.
#[allow(clippy::too_many_arguments)]
/// Split a dialog hint into at most two lines that fit
/// `max_w` (word wrap; the second line is ellipsized by the
/// caller's fit if still too long). Hints state cancellation
/// limits, so truncating them to one line would hide the
/// limit the dialog exists to state.
pub(crate) fn wrap_two_lines(
    text: &TextRenderer,
    s: &str,
    size: f32,
    max_w: f32,
) -> (String, String) {
    if text.width(s, size) <= max_w {
        return (s.to_string(), String::new());
    }
    let mut first = String::new();
    let mut rest = String::new();
    for word in s.split_whitespace() {
        if rest.is_empty()
            && (first.is_empty() || text.width(&format!("{first} {word}"), size) <= max_w)
        {
            if !first.is_empty() {
                first.push(' ');
            }
            first.push_str(word);
        } else {
            if !rest.is_empty() {
                rest.push(' ');
            }
            rest.push_str(word);
        }
    }
    (first, rest)
}

pub(crate) fn draw_job_progress(
    p: &mut Painter,
    text: &TextRenderer,
    theme: &Theme,
    bar: Rect,
    done: u64,
    total: u64,
    unit: ProgressUnit,
    started: Instant,
    cancelling: bool,
    fill_color: Color,
) {
    let t = theme;
    p.rounded_rect(bar, 5.0, t.control);
    p.border(bar, 5.0, 1.0, t.border);
    match progress_fraction(done, total) {
        Some(frac) => {
            let fw = (bar.width() - 2.0) * frac;
            if fw > 4.0 {
                p.rounded_rect(
                    Rect::new(bar.left() + 1.0, bar.top() + 1.0, fw, bar.height() - 2.0),
                    4.0,
                    fill_color,
                );
            }
        }
        None => {
            let seg = bar.width() * 0.28;
            let span = (bar.width() - seg).max(1.0);
            let phase = (started.elapsed().as_secs_f32() * 0.45) % 2.0;
            let offset = if phase < 1.0 {
                phase * span
            } else {
                (2.0 - phase) * span
            };
            p.rounded_rect(
                Rect::new(
                    bar.left() + offset,
                    bar.top() + 1.0,
                    seg,
                    bar.height() - 2.0,
                ),
                4.0,
                fill_color,
            );
        }
    }
    let elapsed = started.elapsed();
    let mut label = match (unit, progress_fraction(done, total)) {
        (ProgressUnit::Bytes, Some(frac)) => format!(
            "{} / {} · {}%",
            i18n::fmt_size(done),
            i18n::fmt_size(total),
            (frac * 100.0).round() as u32
        ),
        (ProgressUnit::Files, Some(frac)) => {
            format!("{} / {} · {}%", done, total, (frac * 100.0).round() as u32)
        }
        (ProgressUnit::Bytes, None) => i18n::fmt_size(done),
        (ProgressUnit::Files, None) => format!("{done}"),
    };
    let eta = progress_eta_secs(done, total, elapsed.as_secs_f64());
    label.push_str(" · ");
    label.push_str(&i18n::tf(
        "tools.progress_time",
        &[
            ("elapsed", &fmt_clock(elapsed.as_secs())),
            (
                "eta",
                &eta.map(fmt_clock).unwrap_or_else(|| "—".to_string()),
            ),
        ],
    ));
    if cancelling {
        label.push_str(&i18n::t("tools.cancelling"));
    }
    text.draw(
        p,
        &text.fit(&label, 12.5, bar.width()),
        bar.left(),
        bar.top() - 12.0,
        12.5,
        t.text_muted,
    );
}

/// What a worker's progress numbers count, for the progress label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgressUnit {
    Bytes,
    Files,
}

/// A File Tools job executing on its worker thread.
pub(crate) struct FileToolsWorker {
    pub job: JobWorker<FileToolsOutcome>,
    pub unit: ProgressUnit,
    pub tab: FileToolsTab,
}

/// Worker result, applied on the UI thread by `poll_file_tools`.
pub(crate) struct FileToolsOutcome {
    result: Result<String, String>,
    /// The job stopped because the user cancelled (partial work
    /// is described in the summary; never reported as success).
    cancelled: bool,
    /// Erase success closes the dialog (the files are gone).
    close_dialog: bool,
}

/// One unit of File Tools work, fully owned so it can move to the
/// worker thread. Built on the UI thread from dialog state.
enum FileToolsJob {
    Split {
        path: PathBuf,
        part_size: u64,
    },
    Join {
        path: PathBuf,
    },
    Erase {
        paths: Vec<PathBuf>,
        preset: usize,
    },
    Stamp {
        path: PathBuf,
    },
    Verify {
        path: PathBuf,
    },
    WriteTags {
        paths: Vec<PathBuf>,
        add: Vec<crabby_core::xattr::FinderTag>,
    },
}

impl FileToolsJob {
    fn tab(&self) -> FileToolsTab {
        match self {
            FileToolsJob::Split { .. } => FileToolsTab::Split,
            FileToolsJob::Join { .. } => FileToolsTab::Join,
            FileToolsJob::Erase { .. } => FileToolsTab::Erase,
            _ => FileToolsTab::Attrs,
        }
    }
    fn unit(&self) -> ProgressUnit {
        match self {
            FileToolsJob::WriteTags { .. } => ProgressUnit::Files,
            _ => ProgressUnit::Bytes,
        }
    }
    /// Run the job (worker thread). `progress(done, total)`
    /// returns false once cancellation is requested; every core
    /// API here honours it between chunks/files.
    fn run(self, progress: &mut dyn FnMut(u64, u64) -> bool) -> FileToolsOutcome {
        let outcome = |result, cancelled, close_dialog| FileToolsOutcome {
            result,
            cancelled,
            close_dialog,
        };
        match self {
            FileToolsJob::Split { path, part_size } => {
                match crabby_core::file_tools::split_file(
                    &path,
                    &crabby_core::file_tools::SplitOptions {
                        mode: crabby_core::file_tools::SplitMode::BySize(part_size),
                        ..Default::default()
                    },
                    progress,
                ) {
                    Ok(r) => outcome(
                        Ok(format!(
                            "Split into {} part(s), SHA-256 {}…",
                            r.parts.len(),
                            &r.source_sha256_hex[..16]
                        )),
                        false,
                        false,
                    ),
                    Err(e) => {
                        let cancelled = matches!(e, crabby_core::file_tools::ToolError::Cancelled);
                        outcome(Err(e.to_string()), cancelled, false)
                    }
                }
            }
            FileToolsJob::Join { path } => {
                match crabby_core::file_tools::join_file(
                    &path,
                    &crabby_core::file_tools::JoinOptions::default(),
                    progress,
                ) {
                    Ok(r) => outcome(
                        Ok(format!(
                            "Joined {} part(s) → {} ({}{})",
                            r.parts_joined,
                            r.dest
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                            i18n::fmt_size(r.size),
                            if r.hash_verified {
                                ", hash verified"
                            } else {
                                ""
                            }
                        )),
                        false,
                        false,
                    ),
                    Err(e) => {
                        let cancelled = matches!(e, crabby_core::file_tools::ToolError::Cancelled);
                        outcome(Err(e.to_string()), cancelled, false)
                    }
                }
            }
            FileToolsJob::Erase { paths, preset } => {
                let options = match preset {
                    1 => crabby_core::file_tools::EraseOptions::dod3(),
                    2 => crabby_core::file_tools::EraseOptions::seven_pass(),
                    _ => crabby_core::file_tools::EraseOptions::default(),
                };
                let options = crabby_core::file_tools::EraseOptions {
                    recursive: true,
                    ..options
                };
                match crabby_core::file_tools::secure_erase(&paths, &options, progress) {
                    Ok(r) => {
                        let cancelled = r
                            .files
                            .iter()
                            .any(|f| f.error.as_deref() == Some("cancelled"));
                        let mut summary = r.summary();
                        if cancelled {
                            summary.push_str(
                                ". Cancelled: the file being overwritten was left                                  present, remaining files were not touched.",
                            );
                        }
                        outcome(Ok(summary), cancelled, !cancelled)
                    }
                    Err(e) => {
                        let cancelled = matches!(e, crabby_core::file_tools::ToolError::Cancelled);
                        outcome(Err(e.to_string()), cancelled, false)
                    }
                }
            }
            FileToolsJob::Stamp { path } => {
                let backend = crabby_core::xattr::OsBackend;
                let opts = crabby_core::xattr::XattrWriteOptions {
                    allow_quarantine_removal: false,
                    allow_foreign_apple: true,
                };
                match crabby_core::xattr::stamp_checksum_progress(&backend, &path, &opts, progress)
                {
                    Ok(hex) => outcome(
                        Ok(format!("SHA-256 stamped: {}…", &hex[..16])),
                        false,
                        false,
                    ),
                    Err(e) => {
                        let cancelled = matches!(e, crabby_core::xattr::XattrError::Cancelled);
                        outcome(Err(e.to_string()), cancelled, false)
                    }
                }
            }
            FileToolsJob::Verify { path } => {
                let backend = crabby_core::xattr::OsBackend;
                match crabby_core::xattr::verify_checksum_progress(&backend, &path, progress) {
                    Ok(verdict) => outcome(
                        Ok(match verdict {
                            crabby_core::xattr::ChecksumVerdict::Match => {
                                "SHA-256 stamp matches the file.".to_string()
                            }
                            crabby_core::xattr::ChecksumVerdict::Mismatch { .. } => {
                                "SHA-256 stamp does NOT match — file changed since stamping."
                                    .to_string()
                            }
                            crabby_core::xattr::ChecksumVerdict::NoStamp => {
                                "No SHA-256 stamp on this file yet.".to_string()
                            }
                            crabby_core::xattr::ChecksumVerdict::MalformedStamp(s) => {
                                format!("Malformed SHA-256 stamp: {s}")
                            }
                        }),
                        false,
                        false,
                    ),
                    Err(e) => {
                        let cancelled = matches!(e, crabby_core::xattr::XattrError::Cancelled);
                        outcome(Err(e.to_string()), cancelled, false)
                    }
                }
            }
            FileToolsJob::WriteTags { paths, add } => {
                let backend = crabby_core::xattr::OsBackend;
                let opts = crabby_core::xattr::XattrWriteOptions {
                    allow_quarantine_removal: false,
                    allow_foreign_apple: true,
                };
                let reports = crabby_core::xattr::batch_edit_tags_progress(
                    &backend,
                    &paths,
                    &add,
                    &[],
                    &opts,
                    progress,
                );
                let ok = reports.iter().filter(|r| r.error.is_none()).count();
                let cancelled = reports
                    .iter()
                    .any(|r| r.error.as_deref() == Some("cancelled"));
                let mut summary = format!("Tags written to {ok}/{} file(s)", reports.len());
                if cancelled {
                    summary.push_str(". Cancelled: remaining files were not touched.");
                }
                outcome(Ok(summary), cancelled, false)
            }
        }
    }
}

/// Progress fraction, `None` when the total is unknown/zero
/// (indeterminate bar) or the file grew past its opening size.
pub(crate) fn progress_fraction(done: u64, total: u64) -> Option<f32> {
    if total == 0 {
        return None;
    }
    Some((done as f64 / total as f64).clamp(0.0, 1.0) as f32)
}

/// Estimated seconds remaining from elapsed time and fraction;
/// `None` until there is enough signal to say anything honest.
pub(crate) fn progress_eta_secs(done: u64, total: u64, elapsed_secs: f64) -> Option<u64> {
    let frac = progress_fraction(done, total)? as f64;
    if frac < 0.02 || frac >= 1.0 || elapsed_secs < 1.0 {
        return None;
    }
    Some((elapsed_secs * (1.0 - frac) / frac).round() as u64)
}

/// `m:ss` (or `h:mm:ss`) clock label for elapsed/ETA.
pub(crate) fn fmt_clock(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
    } else {
        format!("{}:{:02}", secs / 60, secs % 60)
    }
}

const SPLIT_SIZES: [(&str, u64); 5] = [
    ("10 MB", 10 * 1024 * 1024),
    ("100 MB", 100 * 1024 * 1024),
    ("700 MB", 700 * 1024 * 1024),
    ("1 GB", 1024 * 1024 * 1024),
    ("4 GB", 4 * 1024 * 1024 * 1024),
];
const ERASE_PRESETS: [&str; 3] = ["1 pass", "3 passes (DoD)", "7 passes"];

impl FileToolsDlg {
    fn rect(w: f32, h: f32) -> Rect {
        let bw = 640.0f32.min(w - 40.0);
        let bh = 520.0f32.min(h - 40.0);
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(20.0), bw, bh)
    }
    fn tab_rect(r: Rect, i: usize) -> Rect {
        let tw = (r.width() - 48.0 - 24.0) / 4.0;
        Rect::new(
            r.left() + 24.0 + i as f32 * (tw + 8.0),
            r.top() + 92.0,
            tw,
            36.0,
        )
    }
    fn chip_rect(r: Rect, i: usize, count: usize) -> Rect {
        let tw = (r.width() - 48.0 - (count as f32 - 1.0) * 8.0) / count as f32;
        Rect::new(
            r.left() + 24.0 + i as f32 * (tw + 8.0),
            r.top() + 196.0,
            tw,
            34.0,
        )
    }
    fn action_rect(r: Rect) -> Rect {
        Rect::new(r.right() - 24.0 - 190.0, r.bottom() - 60.0, 190.0, 36.0)
    }
    fn secondary_rect(r: Rect) -> Rect {
        Rect::new(r.left() + 24.0, r.bottom() - 60.0, 170.0, 36.0)
    }
    fn close_rect(r: Rect) -> Rect {
        Rect::new(
            r.right() - 24.0 - 190.0 - 118.0,
            r.bottom() - 60.0,
            110.0,
            36.0,
        )
    }
    fn tabs() -> [(FileToolsTab, &'static str); 4] {
        [
            (FileToolsTab::Split, "tools.split"),
            (FileToolsTab::Join, "tools.join"),
            (FileToolsTab::Erase, "tools.erase"),
            (FileToolsTab::Attrs, "tools.attrs"),
        ]
    }
}

impl App {
    pub(crate) fn open_file_tools(&mut self) {
        // Never replace a dialog whose worker is still running:
        // its progress/cancel channel lives in the dialog.
        if self
            .file_tools
            .as_ref()
            .map(|d| d.running())
            .unwrap_or(false)
        {
            return;
        }
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if paths.is_empty() {
            self.tab().status = i18n::t("tools.select_first");
            return;
        }
        // Land on the tab that matches the selection: a part file
        // or manifest opens Join, anything else opens Split.
        let first_name = paths[0]
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tab = if crabby_core::file_tools::parse_part_name(&first_name).is_some()
            || crabby_core::file_tools::is_manifest_name(&first_name)
        {
            FileToolsTab::Join
        } else {
            FileToolsTab::Split
        };
        self.file_tools = Some(FileToolsDlg {
            paths,
            tab,
            split_size: 1,
            erase_preset: 0,
            erase_armed: false,
            lines: Vec::new(),
            worker: None,
        });
        self.refresh_file_tools_lines();
        self.focus = Focus::None;
    }

    fn refresh_file_tools_lines(&mut self) {
        let Some(dlg) = &self.file_tools else { return };
        if dlg.running() {
            return;
        }
        let lines = match dlg.tab {
            FileToolsTab::Split => {
                let path = &dlg.paths[0];
                let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mut lines = vec![i18n::tf(
                    "tools.split_hint",
                    &[("name", &name), ("size", &i18n::fmt_size(size))],
                )];
                if dlg.paths.len() > 1 {
                    lines.push(format!(
                        "{} item(s) selected; split uses the first file.",
                        dlg.paths.len()
                    ));
                }
                if let Ok(sizes) = crabby_core::file_tools::plan_split(
                    size,
                    crabby_core::file_tools::SplitMode::BySize(SPLIT_SIZES[dlg.split_size].1),
                ) {
                    lines.push(format!(
                        "{} part(s): {} … {}",
                        sizes.len(),
                        crabby_core::file_tools::part_name(&name, 0, sizes.len() as u32),
                        crabby_core::file_tools::part_name(
                            &name,
                            sizes.len() as u32 - 1,
                            sizes.len() as u32
                        )
                    ));
                    lines.push(format!(
                        "Manifest: {}",
                        crabby_core::file_tools::manifest_name(&name)
                    ));
                }
                lines
            }
            FileToolsTab::Join => {
                match crabby_core::file_tools::plan_join(
                    &dlg.paths[0],
                    &crabby_core::file_tools::JoinOptions::default(),
                ) {
                    Ok(plan) => {
                        let mut lines = vec![
                            format!(
                                "{} part(s) → {} ({})",
                                plan.parts.len(),
                                plan.original_name,
                                i18n::fmt_size(plan.total_size)
                            ),
                            if plan.manifest.is_some() {
                                "Hash manifest found: parts and result will be verified."
                                    .to_string()
                            } else {
                                "No manifest: hashes cannot be verified.".to_string()
                            },
                        ];
                        lines.extend(plan.notes.iter().cloned());
                        lines.extend(plan.problems.iter().map(|p| format!("⚠ {p}")));
                        lines
                    }
                    Err(e) => vec![e.to_string()],
                }
            }
            FileToolsTab::Erase => {
                let mut lines = vec![i18n::t("tools.erase_hint")];
                for path in dlg.paths.iter().take(6) {
                    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    lines.push(format!(
                        "{}  ({})",
                        path.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        i18n::fmt_size(size)
                    ));
                }
                if dlg.paths.len() > 6 {
                    lines.push(format!("… and {} more", dlg.paths.len() - 6));
                }
                lines.push(crabby_core::file_tools::ERASE_CAVEAT.to_string());
                lines
            }
            FileToolsTab::Attrs => {
                let mut lines = vec![i18n::t("tools.attrs_hint")];
                match crabby_core::xattr::os_backend_support() {
                    Ok(backend) => lines.push(format!("Backend: {backend}")),
                    Err(why) => lines.push(why.to_string()),
                }
                let backend = crabby_core::xattr::OsBackend;
                match crabby_core::xattr::snapshot(&backend, &dlg.paths[0]) {
                    Ok(snap) => {
                        if snap.entries.is_empty() {
                            lines.push("No extended attributes on this file.".to_string());
                        }
                        for entry in snap.entries.iter().take(10) {
                            lines.push(format!(
                                "{}  —  {}",
                                entry.name,
                                entry
                                    .interpretation
                                    .clone()
                                    .unwrap_or_else(|| entry.display.summary())
                            ));
                        }
                        for (name, why) in &snap.unreadable {
                            lines.push(format!("⚠ {name}: {why}"));
                        }
                    }
                    Err(e) => lines.push(e.to_string()),
                }
                lines
            }
        };
        if let Some(dlg) = &mut self.file_tools {
            dlg.lines = lines;
        }
    }

    /// Spawn `job` on a worker thread and attach it to the
    /// dialog. Progress sends are throttled (1% steps or 100 ms)
    /// so a fast job cannot flood the UI channel; the cancel flag
    /// is checked on every core progress callback regardless.
    fn start_file_tools_job(&mut self, job: FileToolsJob) {
        let Some(dlg) = &mut self.file_tools else {
            return;
        };
        if dlg.running() {
            return;
        }
        let tab = job.tab();
        let unit = job.unit();
        let spawned = spawn_job(
            "crabby-file-tools",
            move |progress| job.run(progress),
            || FileToolsOutcome {
                result: Err(i18n::t("tools.worker_failed")),
                cancelled: false,
                close_dialog: false,
            },
        );
        match spawned {
            Ok(worker) => {
                dlg.worker = Some(FileToolsWorker {
                    job: worker,
                    unit,
                    tab,
                });
                dlg.erase_armed = false;
            }
            Err(e) => {
                dlg.lines = vec![i18n::tf("tools.failed", &[("error", &e.to_string())])];
            }
        }
    }

    /// Request cancellation of the running job (Esc / Cancel).
    fn cancel_file_tools(&mut self) {
        if let Some(worker) = self.file_tools.as_mut().and_then(|d| d.worker.as_mut()) {
            worker.job.request_cancel();
        }
    }

    /// UI-tick entry point (beside `poll_properties` in the main
    /// loop): drain worker progress, apply the outcome when the
    /// job finishes. Returns true when a redraw is due — progress
    /// changed, the job finished, or the elapsed clock ticked.
    pub(crate) fn poll_file_tools(&mut self) -> bool {
        let Some(dlg) = &mut self.file_tools else {
            return false;
        };
        let Some(worker) = &mut dlg.worker else {
            return false;
        };
        let outcome = match worker.job.poll() {
            JobPoll::Running { redraw } => return redraw,
            JobPoll::Done(outcome) => outcome,
            JobPoll::Disconnected => FileToolsOutcome {
                result: Err(i18n::t("tools.worker_failed")),
                cancelled: false,
                close_dialog: false,
            },
        };
        if let Some(dlg) = &mut self.file_tools {
            dlg.worker = None;
            dlg.erase_armed = false;
        }
        match outcome.result {
            Ok(summary) => {
                self.tab().status = if outcome.cancelled {
                    i18n::tf("tools.cancelled", &[("summary", &summary)])
                } else {
                    i18n::tf("tools.done", &[("summary", &summary)])
                };
                if outcome.close_dialog {
                    self.file_tools = None;
                } else if let Some(dlg) = &mut self.file_tools {
                    dlg.lines = vec![summary];
                }
                self.reload();
            }
            Err(error) => {
                self.tab().status = if outcome.cancelled {
                    i18n::t("tools.cancelled_plain")
                } else {
                    i18n::tf("tools.failed", &[("error", &error)])
                };
                if let Some(dlg) = &mut self.file_tools {
                    dlg.lines = vec![if outcome.cancelled {
                        i18n::t("tools.cancelled_plain")
                    } else {
                        error
                    }];
                }
                // A cancelled split/join cleans its partial output;
                // reload so the listing matches disk either way.
                self.reload();
            }
        }
        true
    }

    fn file_tools_action(&mut self) {
        let Some(dlg) = &self.file_tools else { return };
        if dlg.running() {
            return;
        }
        let (tab, paths, split_size, erase_preset, armed) = (
            dlg.tab,
            dlg.paths.clone(),
            dlg.split_size,
            dlg.erase_preset,
            dlg.erase_armed,
        );
        let job = match tab {
            FileToolsTab::Split => FileToolsJob::Split {
                path: paths[0].clone(),
                part_size: SPLIT_SIZES[split_size].1,
            },
            FileToolsTab::Join => FileToolsJob::Join {
                path: paths[0].clone(),
            },
            FileToolsTab::Erase => {
                if !armed {
                    if let Some(dlg) = &mut self.file_tools {
                        dlg.erase_armed = true;
                    }
                    return;
                }
                FileToolsJob::Erase {
                    paths,
                    preset: erase_preset,
                }
            }
            FileToolsTab::Attrs => FileToolsJob::Stamp {
                path: paths[0].clone(),
            },
        };
        self.start_file_tools_job(job);
    }

    /// Secondary Attrs-tab action: verify the checksum stamp, or
    /// write sidecar tags onto the file as Finder/xdg tags. Runs
    /// on the same worker as the primary action.
    fn file_tools_secondary(&mut self) {
        let Some(dlg) = &self.file_tools else { return };
        if dlg.tab != FileToolsTab::Attrs || dlg.running() {
            return;
        }
        let paths = dlg.paths.clone();
        // Tags from the sidecar library, written natively so Finder
        // and Dolphin see them too.
        let mut add: Vec<crabby_core::xattr::FinderTag> = Vec::new();
        for path in &paths {
            if let Some(meta) = self.library.meta(path) {
                for tag in &meta.tags {
                    if !add.iter().any(|t| t.name.eq_ignore_ascii_case(tag)) {
                        add.push(crabby_core::xattr::FinderTag {
                            name: tag.clone(),
                            color: crabby_core::xattr::TagColor::None,
                        });
                    }
                }
            }
        }
        let job = if !add.is_empty() {
            FileToolsJob::WriteTags { paths, add }
        } else {
            FileToolsJob::Verify {
                path: paths[0].clone(),
            }
        };
        self.start_file_tools_job(job);
    }

    pub(crate) fn draw_file_tools(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.file_tools else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = FileToolsDlg::rect(w, h);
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
            &i18n::t("tools.title"),
            r.left() + 24.0,
            r.top() + 44.0,
            20.0,
            t.text,
        );
        let sub = if dlg.paths.len() == 1 {
            dlg.paths[0]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            i18n::tf(
                "org.items_selected",
                &[("count", &i18n::fmt_int(dlg.paths.len() as i64))],
            )
        };
        text.draw(
            p,
            &text.fit(&sub, 13.0, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 68.0,
            13.0,
            t.text_muted,
        );
        // Tabs as chips.
        let running = dlg.running();
        for (i, (tab, key)) in FileToolsDlg::tabs().iter().enumerate() {
            let tr = FileToolsDlg::tab_rect(r, i);
            let active = dlg.tab == *tab;
            p.rounded_rect(
                tr,
                6.0,
                if active && !running {
                    t.accent
                } else {
                    t.control
                },
            );
            if !active {
                p.border(tr, 6.0, 1.0, t.border);
            }
            let label = i18n::t(key);
            text.draw(
                p,
                &text.fit(&label, 13.0, tr.width() - 12.0),
                tr.center().x - text.width(&text.fit(&label, 13.0, tr.width() - 12.0), 13.0) / 2.0,
                tr.center().y + 5.0,
                13.0,
                if active && !running {
                    t.accent_text
                } else if running {
                    t.text_muted
                } else {
                    t.text
                },
            );
        }
        // Option chips for Split / Erase.
        let chips: Vec<(String, bool)> = match dlg.tab {
            FileToolsTab::Split => SPLIT_SIZES
                .iter()
                .enumerate()
                .map(|(i, (label, _))| (label.to_string(), i == dlg.split_size))
                .collect(),
            FileToolsTab::Erase => ERASE_PRESETS
                .iter()
                .enumerate()
                .map(|(i, label)| (label.to_string(), i == dlg.erase_preset))
                .collect(),
            _ => Vec::new(),
        };
        if !chips.is_empty() {
            text.draw(
                p,
                &i18n::t(if dlg.tab == FileToolsTab::Split {
                    "tools.part_size"
                } else {
                    "tools.erase"
                }),
                r.left() + 24.0,
                r.top() + 164.0,
                11.0,
                t.text_muted,
            );
            for (i, (label, active)) in chips.iter().enumerate() {
                let cr = FileToolsDlg::chip_rect(r, i, chips.len());
                p.rounded_rect(
                    cr,
                    6.0,
                    if *active && !running {
                        t.accent
                    } else {
                        t.control
                    },
                );
                if !active {
                    p.border(cr, 6.0, 1.0, t.border);
                }
                text.draw(
                    p,
                    label,
                    cr.center().x - text.width(label, 12.5) / 2.0,
                    cr.center().y + 4.5,
                    12.5,
                    if *active && !running {
                        t.accent_text
                    } else if running {
                        t.text_muted
                    } else {
                        t.text
                    },
                );
            }
        }
        // Body lines, wrapped by character budget.
        let body_top = if chips.is_empty() { 152.0 } else { 252.0 };
        let mut y = r.top() + body_top;
        let body_bottom = if running {
            r.bottom() - 132.0
        } else {
            r.bottom() - 84.0
        };
        for line in &dlg.lines {
            for wrapped in wrap_line(line, 92) {
                if y > body_bottom {
                    break;
                }
                text.draw(
                    p,
                    &text.fit(&wrapped, 13.0, r.width() - 48.0),
                    r.left() + 24.0,
                    y,
                    13.0,
                    t.text,
                );
                y += 21.0;
            }
        }
        // Progress bar + label while a worker job runs.
        if let Some(worker) = &dlg.worker {
            let bar = Rect::new(r.left() + 24.0, r.bottom() - 104.0, r.width() - 48.0, 10.0);
            let fill_color = if worker.tab == FileToolsTab::Erase {
                Color::rgb(220, 38, 38)
            } else {
                t.accent
            };
            draw_job_progress(
                p,
                text,
                t,
                bar,
                worker.job.done,
                worker.job.total,
                worker.unit,
                worker.job.started,
                worker.job.cancelling,
                fill_color,
            );
        }
        // Buttons.
        let action_label = if let Some(worker) = &dlg.worker {
            if worker.job.cancelling {
                i18n::t("tools.cancelling_plain")
            } else {
                match progress_fraction(worker.job.done, worker.job.total) {
                    Some(frac) => format!("{}%", (frac * 100.0).round() as u32),
                    None => "…".to_string(),
                }
            }
        } else {
            i18n::t(match dlg.tab {
                FileToolsTab::Split => "tools.split_action",
                FileToolsTab::Join => "tools.join_action",
                FileToolsTab::Erase => {
                    if dlg.erase_armed {
                        "tools.erase_confirm"
                    } else {
                        "tools.erase_action"
                    }
                }
                FileToolsTab::Attrs => "tools.stamp",
            })
        };
        let action = FileToolsDlg::action_rect(r);
        let danger = dlg.tab == FileToolsTab::Erase && dlg.erase_armed && !running;
        p.rounded_rect(
            action,
            6.0,
            if running {
                t.control
            } else if danger {
                Color::rgb(220, 38, 38)
            } else {
                t.accent
            },
        );
        if running {
            p.border(action, 6.0, 1.0, t.border);
        }
        text.draw(
            p,
            &text.fit(&action_label, 13.5, action.width() - 16.0),
            action.center().x
                - text.width(&text.fit(&action_label, 13.5, action.width() - 16.0), 13.5) / 2.0,
            action.center().y + 5.0,
            13.5,
            if running { t.text_muted } else { t.accent_text },
        );
        let close = FileToolsDlg::close_rect(r);
        p.rounded_rect(close, 6.0, t.control);
        p.border(close, 6.0, 1.0, t.border);
        // While running, Close becomes Cancel (the dialog cannot
        // close out from under its worker).
        let close_label = i18n::t(if running {
            "common.cancel"
        } else {
            "common.close"
        });
        text.draw(
            p,
            &close_label,
            close.center().x - text.width(&close_label, 13.5) / 2.0,
            close.center().y + 5.0,
            13.5,
            t.text,
        );
        if dlg.tab == FileToolsTab::Attrs && !running {
            let secondary = FileToolsDlg::secondary_rect(r);
            p.rounded_rect(secondary, 6.0, t.control);
            p.border(secondary, 6.0, 1.0, t.border);
            let label = i18n::t("tools.write_tags");
            text.draw(
                p,
                &text.fit(&label, 13.0, secondary.width() - 16.0),
                secondary.center().x
                    - text.width(&text.fit(&label, 13.0, secondary.width() - 16.0), 13.0) / 2.0,
                secondary.center().y + 5.0,
                13.0,
                t.text,
            );
        }
    }

    pub(crate) fn file_tools_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.file_tools.is_none() {
            return false;
        }
        let r = FileToolsDlg::rect(w, h);
        let pt = Point::new(x, y);
        if self
            .file_tools
            .as_ref()
            .map(|d| d.running())
            .unwrap_or(false)
        {
            // Only cancellation is accepted while a job runs;
            // clicks elsewhere (incl. outside) never close it.
            if FileToolsDlg::close_rect(r).contains(pt) {
                self.cancel_file_tools();
            }
            return true;
        }
        if FileToolsDlg::action_rect(r).contains(pt) {
            self.file_tools_action();
            return true;
        }
        if FileToolsDlg::close_rect(r).contains(pt) || !r.contains(pt) {
            self.file_tools = None;
            return true;
        }
        if FileToolsDlg::secondary_rect(r).contains(pt) {
            self.file_tools_secondary();
            return true;
        }
        for (i, (tab, _)) in FileToolsDlg::tabs().iter().enumerate() {
            if FileToolsDlg::tab_rect(r, i).contains(pt) {
                if let Some(dlg) = &mut self.file_tools {
                    dlg.tab = *tab;
                    dlg.erase_armed = false;
                }
                self.refresh_file_tools_lines();
                return true;
            }
        }
        let chip_count = match self.file_tools.as_ref().map(|d| d.tab) {
            Some(FileToolsTab::Split) => SPLIT_SIZES.len(),
            Some(FileToolsTab::Erase) => ERASE_PRESETS.len(),
            _ => 0,
        };
        for i in 0..chip_count {
            if FileToolsDlg::chip_rect(r, i, chip_count).contains(pt) {
                if let Some(dlg) = &mut self.file_tools {
                    match dlg.tab {
                        FileToolsTab::Split => dlg.split_size = i,
                        FileToolsTab::Erase => {
                            dlg.erase_preset = i;
                            dlg.erase_armed = false;
                        }
                        _ => {}
                    }
                }
                self.refresh_file_tools_lines();
                return true;
            }
        }
        true
    }

    pub(crate) fn file_tools_key(&mut self, key: Key) -> bool {
        if self.file_tools.is_none() {
            return false;
        }
        if self
            .file_tools
            .as_ref()
            .map(|d| d.running())
            .unwrap_or(false)
        {
            if key == Key::Escape {
                self.cancel_file_tools();
            }
            return true;
        }
        match key {
            Key::Escape => self.file_tools = None,
            Key::Enter => self.file_tools_action(),
            Key::Tab => {
                if let Some(dlg) = &mut self.file_tools {
                    dlg.tab = match dlg.tab {
                        FileToolsTab::Split => FileToolsTab::Join,
                        FileToolsTab::Join => FileToolsTab::Erase,
                        FileToolsTab::Erase => FileToolsTab::Attrs,
                        FileToolsTab::Attrs => FileToolsTab::Split,
                    };
                    dlg.erase_armed = false;
                }
                self.refresh_file_tools_lines();
            }
            Key::Char(c @ '1'..='4') => {
                let tab = FileToolsDlg::tabs()[(c as u8 - b'1') as usize].0;
                if let Some(dlg) = &mut self.file_tools {
                    dlg.tab = tab;
                    dlg.erase_armed = false;
                }
                self.refresh_file_tools_lines();
            }
            _ => {}
        }
        true
    }

    /// Open a Windows/macOS saved search or library file as a
    /// CrabbyFiles collection view. Returns true when handled.
    pub(crate) fn try_open_saved_search(&mut self, path: &Path) -> bool {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        let is_library = lower.ends_with(".library-ms");
        if !is_library && !lower.ends_with(".search-ms") && !lower.ends_with(".savedsearch") {
            return false;
        }
        let Ok(data) = std::fs::read(path) else {
            return false;
        };
        if is_library {
            match crabby_core::saved_search::parse_library_ms(&name, &data) {
                Ok(lib) => {
                    let search = crabby_core::saved_search::library_to_saved_search(&lib);
                    self.library.upsert_collection(search.to_collection());
                    self.save_library();
                    self.tab().status = i18n::tf(
                        "tools.library",
                        &[
                            ("name", &lib.name),
                            ("count", &i18n::fmt_int(lib.locations.len() as i64)),
                        ],
                    );
                    self.open_collection(&search.name, &search.query);
                }
                Err(e) => {
                    self.tab().status = i18n::tf("tools.failed", &[("error", &e)]);
                }
            }
            return true;
        }
        match crabby_core::saved_search::parse_saved_search(&name, &data) {
            Ok(search) => {
                let unsupported = search.unsupported.len();
                self.library.upsert_collection(search.to_collection());
                self.save_library();
                self.tab().status = if unsupported > 0 {
                    format!(
                        "{} {}",
                        i18n::tf("tools.imported", &[("name", &search.name)]),
                        i18n::tf(
                            "tools.import_unsupported",
                            &[("count", &i18n::fmt_int(unsupported as i64))]
                        )
                    )
                } else {
                    i18n::tf("tools.imported", &[("name", &search.name)])
                };
                self.open_collection(&search.name, &search.query);
            }
            Err(e) => {
                self.tab().status = i18n::tf("tools.failed", &[("error", &e)]);
            }
        }
        true
    }
}

// ---- details columns (choose / resize / fit / reset) ----------
//
// Chrome over core `detail_columns`: right-clicking the list
// header opens the choose-columns menu (checked items, Name
// locked on), dragging a header separator resizes that column,
// and every change is remembered per folder through the same
// folder-view sidecar as sort/group. Header labels, row cells,
// sort zones, separators, and a11y focus rects all read the
// one `ColumnLayout::spans` geometry.

/// Space kept clear at the header's trailing edge for the
/// Hidden pill (84px pill + gaps), mirrored in RTL.
pub(crate) const COLUMN_PILL_RESERVE: f32 = 108.0;

impl App {
    /// Pixel spans for the visible details columns.
    pub(crate) fn column_spans(
        &self,
        list_x: f32,
        right: f32,
        rtl: bool,
    ) -> Vec<crabby_core::detail_columns::ColumnSpan> {
        self.detail_columns
            .spans(list_x, right, COLUMN_PILL_RESERVE, rtl)
    }

    /// Localized header label for a details column.
    pub(crate) fn column_label(column: crabby_core::detail_columns::DetailColumn) -> String {
        use crabby_core::detail_columns::DetailColumn as C;
        i18n::t(match column {
            C::Name => "col.name",
            C::Type => "col.type",
            C::Size => "col.size",
            C::Modified => "col.modified",
            C::Extension => "col.extension",
            C::Rating => "col.rating",
            C::Tags => "col.tags",
        })
    }

    /// Right-click on the list header: choose-columns menu.
    pub(crate) fn open_columns_menu(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        text: &TextRenderer,
    ) {
        use crabby_core::detail_columns::DetailColumn;
        let mut entries = vec![MenuEntry::header(i18n::t("col.menu_title"))];
        for column in DetailColumn::ALL {
            let mut item = MenuItem::new(
                match column {
                    DetailColumn::Name => "col-toggle-name",
                    DetailColumn::Type => "col-toggle-type",
                    DetailColumn::Size => "col-toggle-size",
                    DetailColumn::Modified => "col-toggle-modified",
                    DetailColumn::Extension => "col-toggle-extension",
                    DetailColumn::Rating => "col-toggle-rating",
                    DetailColumn::Tags => "col-toggle-tags",
                },
                Self::column_label(column),
            )
            .checked(self.detail_columns.is_visible(column));
            if column == DetailColumn::Name {
                item.enabled = false;
            }
            entries.push(MenuEntry::Item(item));
        }
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::Item(MenuItem::new(
            "col-fit",
            i18n::t("col.fit"),
        )));
        entries.push(MenuEntry::Item(MenuItem::new(
            "col-reset",
            i18n::t("col.reset"),
        )));
        let mut menu = ContextMenu::new(entries);
        menu.set_reduced_motion(self.settings.reduce_motion);
        menu.open_at(
            Point::new(x, y),
            Rect::new(0.0, 0.0, w, h),
            text,
            self.theme.font_size,
        );
        self.menu = Some(menu);
    }

    /// Menu action for the choose-columns menu. Returns true
    /// when `id` was a column action.
    pub(crate) fn columns_menu_action(&mut self, id: &str) -> bool {
        use crabby_core::detail_columns::DetailColumn;
        let column = match id {
            "col-toggle-type" => Some(DetailColumn::Type),
            "col-toggle-size" => Some(DetailColumn::Size),
            "col-toggle-modified" => Some(DetailColumn::Modified),
            "col-toggle-extension" => Some(DetailColumn::Extension),
            "col-toggle-rating" => Some(DetailColumn::Rating),
            "col-toggle-tags" => Some(DetailColumn::Tags),
            _ => None,
        };
        if let Some(column) = column {
            if self.detail_columns.toggle(column) {
                self.note_folder_view_changed();
                let shown = self.detail_columns.is_visible(column);
                self.tab().status = i18n::tf(
                    if shown { "col.shown" } else { "col.hidden" },
                    &[("name", &Self::column_label(column))],
                );
            }
            return true;
        }
        match id {
            "col-reset" => {
                self.detail_columns.reset();
                self.note_folder_view_changed();
                self.tab().status = i18n::t("col.reset_done");
                true
            }
            "col-fit" => {
                self.fit_detail_columns();
                true
            }
            _ => false,
        }
    }

    /// Size each visible column to its widest sampled content
    /// (header label included), clamped to the column range.
    /// Character-count estimate at the list font size; sampled
    /// over at most 1000 visible entries so huge folders stay
    /// instant.
    fn fit_detail_columns(&mut self) {
        use crabby_core::detail_columns::DetailColumn as C;
        let mut widest: Vec<(C, usize)> = self
            .detail_columns
            .columns()
            .iter()
            .map(|(c, _)| (*c, Self::column_label(*c).chars().count() + 2))
            .collect();
        let entries: Vec<Entry> = self
            .tab_ref()
            .visible
            .iter()
            .take(1000)
            .filter_map(|&i| self.tab_ref().entries.get(i).cloned())
            .collect();
        for entry in &entries {
            for (column, chars) in &mut widest {
                let len = match column {
                    C::Name => entry.name.chars().count() + 8,
                    C::Type => i18n::kind_label(entry.kind).chars().count(),
                    C::Size => i18n::fmt_size(entry.size).chars().count(),
                    C::Modified => i18n::fmt_date(entry.modified_unix).chars().count(),
                    C::Extension => entry.extension.chars().count() + 1,
                    C::Rating => 5,
                    C::Tags => self
                        .library
                        .meta(&entry.path)
                        .map(|m| m.tags.join(", ").chars().count())
                        .unwrap_or(0),
                };
                *chars = (*chars).max(len);
            }
        }
        for (column, chars) in widest {
            let width = (chars as f32 * 7.2 + 20.0).round() as u16;
            self.detail_columns.set_width(column, width);
        }
        self.note_folder_view_changed();
        self.tab().status = i18n::t("col.fit_done");
    }

    /// Header separator drag: live width update; persisted on
    /// release by `column_drag_up`.
    pub(crate) fn column_drag_move(&mut self, x: f32) {
        let Some((column, start_x, start_width)) = self.column_drag else {
            return;
        };
        let delta = if i18n::is_rtl() {
            start_x - x
        } else {
            x - start_x
        };
        let width = (start_width as f32 + delta).round().clamp(0.0, 2000.0) as u16;
        self.detail_columns.set_width(column, width);
    }

    pub(crate) fn column_drag_up(&mut self) {
        if self.column_drag.take().is_some() {
            self.note_folder_view_changed();
        }
    }
}

/// Greedy word wrap by character budget (dialog body text).
fn wrap_line(line: &str, budget: usize) -> Vec<String> {
    if line.chars().count() <= budget {
        return vec![line.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in line.split_whitespace() {
        if !cur.is_empty() && cur.chars().count() + 1 + word.chars().count() > budget {
            out.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breadcrumb_layout_keeps_root_and_trailing() {
        // All fit.
        let l = breadcrumb_layout(&[60.0, 80.0, 90.0], 10.0, 300.0);
        assert_eq!(l.visible, [0, 1, 2]);
        assert!(l.elided.is_empty());
        // Middle elided: root + last two.
        let l = breadcrumb_layout(&[50.0, 90.0, 90.0, 90.0, 90.0], 10.0, 320.0);
        assert_eq!(l.visible, [0, 3, 4]);
        assert_eq!(l.elided, [1, 2]);
        // Very narrow: only current, everything else elided.
        let l = breadcrumb_layout(&[80.0, 90.0, 90.0], 10.0, 120.0);
        assert_eq!(l.visible, [2]);
        assert_eq!(l.elided, [0, 1]);
        // Single segment wider than the bar still shows (truncated
        // by the caller), nothing elided.
        let l = breadcrumb_layout(&[400.0], 10.0, 200.0);
        assert_eq!(l.visible, [0]);
        assert!(l.elided.is_empty());
        assert!(breadcrumb_layout(&[], 10.0, 200.0).visible.is_empty());
    }

    #[test]
    fn filter_bar_layout_fits_dialog_and_toggles() {
        let r = Rect::new(100.0, 50.0, 880.0, 600.0);
        let mut filters = SearchFilters {
            kind: KindFilter::Files,
            file_type: TypeFilter::Documents,
            ..Default::default()
        };
        let (chips, labels) = filter_bar_layout(r, &filters);
        assert_eq!(labels.len(), 4);
        // Every chip inside the dialog with padding to spare.
        for chip in &chips {
            assert!(chip.rect.left() >= r.left() + 16.0, "{chip:?}");
            assert!(chip.rect.right() <= r.right() - 16.0, "{chip:?}");
            assert!(chip.rect.height() >= 28.0);
        }
        // No two chips overlap (Clear-all included).
        for (i, a) in chips.iter().enumerate() {
            for b in &chips[i + 1..] {
                let overlap = a.rect.left() < b.rect.right()
                    && b.rect.left() < a.rect.right()
                    && a.rect.top() < b.rect.bottom()
                    && b.rect.top() < a.rect.bottom();
                assert!(!overlap, "{a:?} vs {b:?}");
            }
        }
        assert!(chips.iter().any(|c| c.action == FilterAction::Clear));
        // Clicking the active facet toggles it off; Clear resets.
        apply_filter_action(&mut filters, FilterAction::Kind(KindFilter::Files));
        assert_eq!(filters.kind, KindFilter::Any);
        apply_filter_action(&mut filters, FilterAction::Clear);
        assert!(!filters.is_active());
        let (chips, _) = filter_bar_layout(r, &filters);
        assert!(!chips.iter().any(|c| c.action == FilterAction::Clear));
    }

    #[test]
    fn typeahead_prefix_and_cycle() {
        let names = ["Archive", "Budget.xlsx", "design", "Documents", "Downloads"];
        // Multi-char prefix: first match, case-insensitive.
        assert_eq!(typeahead_match(&names, "do", None), Some(3));
        assert_eq!(typeahead_match(&names, "DOWN", Some(3)), Some(4));
        // Single char cycles after current, wrapping.
        assert_eq!(typeahead_match(&names, "d", Some(2)), Some(3));
        assert_eq!(typeahead_match(&names, "d", Some(4)), Some(2));
        // Repeated same char also cycles (Explorer behavior).
        assert_eq!(typeahead_match(&names, "dd", Some(3)), Some(4));
        // No match / empty: selection stays put.
        assert_eq!(typeahead_match(&names, "zz", Some(0)), None);
        assert_eq!(typeahead_match(&names, "", Some(0)), None);
        assert_eq!(typeahead_match(&[], "a", None), None);
    }

    #[test]
    fn file_tools_progress_math() {
        assert_eq!(progress_fraction(0, 0), None);
        assert_eq!(progress_fraction(50, 100), Some(0.5));
        assert_eq!(
            progress_fraction(150, 100),
            Some(1.0),
            "grew mid-job clamps"
        );
        assert_eq!(progress_eta_secs(0, 100, 10.0), None);
        assert_eq!(progress_eta_secs(1, 100, 10.0), None, "too little signal");
        assert_eq!(progress_eta_secs(50, 100, 10.0), Some(10));
        assert_eq!(progress_eta_secs(100, 100, 10.0), None);
        assert_eq!(fmt_clock(0), "0:00");
        assert_eq!(fmt_clock(75), "1:15");
        assert_eq!(fmt_clock(3725), "1:02:05");
    }

    #[test]
    fn file_tools_job_cancel_semantics() {
        // Split cancelled via progress callback: typed cancelled
        // outcome and core cleanup leaves no parts behind.
        let dir =
            std::env::temp_dir().join(format!("crabby-tools-job-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("big.bin");
        std::fs::write(&src, vec![9u8; 2 * 1024 * 1024]).unwrap();
        let job = FileToolsJob::Split {
            path: src.clone(),
            part_size: 256 * 1024,
        };
        let outcome = job.run(&mut |_, _| false);
        assert!(outcome.cancelled);
        assert!(outcome.result.is_err());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "big.bin")
            .collect();
        assert!(leftovers.is_empty(), "cancelled split left {leftovers:?}");
        // Stamp cancelled: no stamp written (verify says NoStamp
        // where xattrs exist; on unsupported backends the stamp
        // itself errors before hashing, which is also honest).
        let job = FileToolsJob::Stamp { path: src.clone() };
        let outcome = job.run(&mut |_, _| false);
        if crabby_core::xattr::os_backend_support().is_ok() {
            assert!(outcome.cancelled, "{:?}", outcome.result);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_tools_worker_runs_off_thread_and_polls_to_done() {
        // End to end through the dialog: start a split job, the
        // dialog reports running and refuses tab switches, poll
        // lands the outcome and clears the worker.
        let dir = std::env::temp_dir().join(format!("crabby-tools-worker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("movie.bin");
        std::fs::write(&src, vec![5u8; 1024 * 1024]).unwrap();
        let mut app = App::new();
        app.file_tools = Some(FileToolsDlg {
            paths: vec![src.clone()],
            tab: FileToolsTab::Split,
            split_size: 0,
            erase_preset: 0,
            erase_armed: false,
            lines: Vec::new(),
            worker: None,
        });
        app.start_file_tools_job(FileToolsJob::Split {
            path: src.clone(),
            part_size: 256 * 1024,
        });
        assert!(app.file_tools.as_ref().unwrap().running());
        // While running: keys other than Esc are inert, clicks do
        // not close, and a second job cannot start.
        assert!(app.file_tools_key(Key::Tab));
        assert_eq!(app.file_tools.as_ref().unwrap().tab, FileToolsTab::Split);
        assert!(app.file_tools_click(2.0, 2.0, 1280.0, 820.0));
        assert!(app.file_tools.is_some(), "outside click must not close");
        let started = Instant::now();
        while app
            .file_tools
            .as_ref()
            .map(|d| d.running())
            .unwrap_or(false)
        {
            app.poll_file_tools();
            assert!(started.elapsed() < Duration::from_secs(30), "worker hung");
            std::thread::sleep(Duration::from_millis(5));
        }
        let dlg = app.file_tools.as_ref().expect("dialog stays open");
        assert!(
            dlg.lines.iter().any(|l| l.contains("Split into 4 part")),
            "{:?}",
            dlg.lines
        );
        let parts = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                crabby_core::file_tools::parse_part_name(&e.file_name().to_string_lossy()).is_some()
            })
            .count();
        assert_eq!(parts, 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detail_columns_menu_drag_and_persist() {
        use crabby_core::detail_columns::DetailColumn;
        let dir = std::env::temp_dir().join(format!("crabby-columns-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = App::new();
        app.folder_views_path = dir.join("folder-views.toml");
        app.navigate(dir.clone());
        app.wait_for_load(Duration::from_secs(5));
        // Toggle Tags on, Type off; Name refuses.
        assert!(app.columns_menu_action("col-toggle-tags"));
        assert!(app.detail_columns.is_visible(DetailColumn::Tags));
        assert!(app.columns_menu_action("col-toggle-type"));
        assert!(!app.detail_columns.is_visible(DetailColumn::Type));
        assert!(!app.columns_menu_action("col-toggle-name"));
        assert!(app.detail_columns.is_visible(DetailColumn::Name));
        // Separator drag resizes and persists per folder.
        app.column_drag = Some((DetailColumn::Size, 500.0, 96));
        app.column_drag_move(560.0);
        assert_eq!(app.detail_columns.width(DetailColumn::Size), Some(156));
        app.column_drag_up();
        let saved = crabby_core::FolderViewStore::load(&app.folder_views_path).unwrap();
        let state = saved.get(&dir).expect("folder view recorded");
        assert_eq!(state.columns, app.detail_columns);
        // Reset returns to the classic four.
        assert!(app.columns_menu_action("col-reset"));
        assert!(app.detail_columns.is_default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dual_split_clamps() {
        assert_eq!(dual_split_from_x(500.0, 0.0, 1000.0), 0.5);
        assert_eq!(dual_split_from_x(0.0, 0.0, 1000.0), 0.25);
        assert_eq!(dual_split_from_x(1000.0, 0.0, 1000.0), 0.75);
        assert_eq!(dual_split_from_x(10.0, 100.0, 100.0), 0.5);
    }
    #[test]
    fn crumb_overflow_window_and_keyboard_selection() {
        let items: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("/p{i}"))).collect();
        let mut o = CrumbOverflow::new(items, Rect::new(100.0, 50.0, 40.0, 30.0));
        assert_eq!(o.window_start(), 0);
        o.move_selection(19);
        assert_eq!(o.selected, 19);
        assert_eq!(o.window_start(), 20 - CRUMB_MAX_ROWS);
        o.move_selection(5);
        assert_eq!(o.selected, 19, "clamped at end");
        o.move_selection(-100);
        assert_eq!(o.selected, 0);
        // Rect height is capped at CRUMB_MAX_ROWS rows.
        assert!(o.rect(1280.0).height() <= 44.0 + CRUMB_MAX_ROWS as f32 * 40.0 + 10.0);
        assert_eq!(
            o.row_at(Point::new(150.0, o.rect(1280.0).top() + 50.0), 1280.0),
            Some(0)
        );
    }

    #[test]
    fn content_state_titles_are_localized_keys() {
        for state in [
            ContentState::Loading,
            ContentState::Empty,
            ContentState::NoMatch("report".into()),
            ContentState::HiddenOnly(3),
            ContentState::TagOnly,
            ContentState::Error("denied".into()),
        ] {
            let (title, _) = state.title_hint();
            assert!(
                !title.is_empty() && !title.contains('.'),
                "{state:?} -> {title}"
            );
        }
    }
}

/// Headless screenshot render (`CRABBY_RENDER=<path.ppm>
/// CRABBY_RENDER_SCENE=<scene> CRABBY_THEME=light|dark|glass`),
/// following the other Crabby apps' `--render` convention. Seeds a
/// deterministic explorer state over `EXPLORER_START_DIR` (a demo
/// tree) and paints one real frame through the CPU rasterizer.
/// Returns false when the scene name is unknown.
pub(crate) fn render_scene(out: &Path, scene: &str, theme_name: &str) -> bool {
    let mut app = App::new();
    app.wizard = None;
    app.preview_open = false;
    // Deterministic start regardless of persisted settings: the
    // dual-pane scene opts back in explicitly.
    app.dual = false;
    app.pane_b = None;
    app.active_pane = 0;
    app.settings.dual = false;
    app.view = ViewMode::List;
    app.settings.theme_pref = match theme_name {
        "dark" | "high-contrast" => crate::settings::ThemePref::Dark,
        "glass" => crate::settings::ThemePref::Glass,
        _ => crate::settings::ThemePref::Light,
    };
    // Accessibility screenshot variants: deterministic settings
    // regardless of the persisted record.
    app.settings.high_contrast = theme_name == "high-contrast";
    app.settings.focus_highlight = theme_name == "high-contrast";
    app.settings.reduce_motion = true;
    if theme_name == "large-text" {
        app.settings.text_scale_pct = 150;
    }
    app.theme = app.settings.theme();
    app.sync_a11y_surface();
    app.apply_reduce_motion();
    // Reload the main pane after the dual reset above (a persisted
    // dual setting may have loaded pane B instead) and clear the
    // stale "dual pane on" status.
    app.reload();
    app.wait_for_load(Duration::from_secs(5));
    app.tab().status.clear();
    // Let the background index settle so status text is stable.
    let started = Instant::now();
    while app.index.is_none() && started.elapsed() < Duration::from_secs(10) {
        app.poll_index();
        std::thread::sleep(Duration::from_millis(10));
    }
    let root = app.tab_ref().current.clone();
    let text = TextRenderer {
        font: load_font(),
        mono: load_mono_font(),
        cache: RefCell::new(HashMap::new()),
        mono_cache: RefCell::new(HashMap::new()),
        width_cache: RefCell::new(HashMap::new()),
        ascii_ok: RefCell::new(None),
        fallback: RefCell::new(None),
        glyph_cache: RefCell::new(HashMap::new()),
    };
    let (w, h) = (1280.0f32, 820.0f32);
    app.win_w = w;
    match scene {
        "explorer-home" => {
            // The everyday list view: preview pane open, one file
            // selected so the selected row + preview card show.
            // Prefer an image entry (richer preview) when present.
            app.preview_open = true;
            let pick = (0..app.tab_ref().visible.len())
                .filter_map(|vi| app.visible_entry(vi).cloned())
                .filter(|e| !e.is_dir)
                .max_by_key(|e| e.name.to_lowercase().contains("mockup"));
            if let Some(entry) = pick {
                app.tab().selected = HashSet::from([entry.path]);
                app.ensure_preview();
                let started = Instant::now();
                while app.preview_cache.borrow().is_none()
                    && started.elapsed() < Duration::from_secs(5)
                {
                    app.poll_thumbs();
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        "search-filters" => {
            // Wait for the background index (CRABBY_INDEX_ROOT).
            let started = Instant::now();
            while app.index.is_none() && started.elapsed() < Duration::from_secs(10) {
                app.poll_index();
                std::thread::sleep(Duration::from_millis(10));
            }
            let filters = SearchFilters {
                kind: KindFilter::Files,
                file_type: TypeFilter::Documents,
                size: SizeBucket::Any,
                modified: ModifiedBucket::Week,
            };
            app.open_global_search(Some(filters.apply_to_query("report")));
        }
        "batch-rename" => {
            app.navigate(root.join("batch-demo"));
            app.wait_for_load(Duration::from_secs(5));
            let paths: Vec<PathBuf> = app
                .tab_ref()
                .visible
                .iter()
                .filter_map(|&i| app.tab_ref().entries.get(i))
                .map(|e| e.path.clone())
                .collect();
            app.tab().selected = paths.into_iter().collect();
            app.open_batch();
            if let Some(batch) = &mut app.batch {
                batch.field.set_text("{name}.{ext}");
                batch.find.set_text("draft");
                batch.replace.set_text("final");
                batch.case = crabby_core::RenameCase::Title;
            }
        }
        "breadcrumb-overflow" => {
            app.navigate(
                root.join("Projects")
                    .join("CrabbyFiles")
                    .join("Design")
                    .join("Explorer")
                    .join("Screenshots")
                    .join("2026")
                    .join("December"),
            );
            app.wait_for_load(Duration::from_secs(5));
            let items = app.breadcrumb_elided(&text, w);
            if let Some((anchor, _, _)) = app
                .breadcrumb_rects(&text, w)
                .into_iter()
                .find(|(_, _, label)| label == "…")
            {
                app.crumb_overflow = Some(CrumbOverflow::new(items, anchor));
            }
        }
        "dual-pane" => {
            if !app.dual {
                app.toggle_dual();
            }
            app.dual_split = 0.58;
            app.pane_b = Some(TabState::new(root.join("Archive")));
            app.active_pane = 1;
            app.reload();
            app.wait_for_load(Duration::from_secs(5));
            app.active_pane = 0;
            app.reload();
            app.wait_for_load(Duration::from_secs(5));
            if let Some(first) = app.visible_entry(0).cloned() {
                app.tab().selected = HashSet::from([first.path]);
            }
        }
        "columns" => {
            app.navigate(root.join("Projects").join("CrabbyFiles").join("Design"));
            app.wait_for_load(Duration::from_secs(5));
            app.apply_view(ViewMode::Columns, false);
            app.sync_columns();
        }
        "session-restore" => {
            let mut session = crabby_core::Session::default();
            for (name, pinned) in [
                ("Projects", true),
                ("Documents", false),
                ("Downloads", false),
                ("Pictures", false),
            ] {
                let mut tab = crabby_core::TabState::new(root.join(name));
                tab.title = Some(name.into());
                tab.pinned = pinned;
                session.tabs.push(tab);
            }
            session.closed_tabs = vec![
                crabby_core::TabState::new(root.join("Archive")),
                crabby_core::TabState::new(root.join("Music")),
            ];
            app.crash_prompt = Some(crate::crash::CrashPrompt {
                session,
                crash_log: None,
            });
        }

        "type-ahead" => {
            // Type-ahead select mid-flight: prefix typed, match
            // selected, chip floating over the list.
            app.preview_open = true;
            let prefix = app
                .tab_ref()
                .visible
                .iter()
                .filter_map(|&i| app.visible_entry(i).cloned())
                .find(|e| !e.is_dir && e.name.chars().count() > 3)
                .map(|e| e.name.chars().take(3).collect::<String>().to_lowercase())
                .unwrap_or_else(|| "doc".into());
            app.typeahead_input(&prefix);
            app.ensure_preview();
            let started = Instant::now();
            while app.preview_cache.borrow().is_none() && started.elapsed() < Duration::from_secs(5)
            {
                app.poll_thumbs();
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        "file-tools" | "file-tools-attrs" | "file-tools-running" => {
            // File Tools dialog over the listing: Split tab (or
            // Attributes) for the first file, seeded with native
            // Finder/xdg tags + a checksum stamp when the
            // filesystem supports xattrs, so the Attributes tab
            // shows real decoded metadata in every theme.
            if let Some(entry) = (0..app.tab_ref().visible.len())
                .filter_map(|vi| app.visible_entry(vi).cloned())
                .find(|e| !e.is_dir)
            {
                app.tab().selected = HashSet::from([entry.path.clone()]);
                let backend = crabby_core::xattr::OsBackend;
                let opts = crabby_core::xattr::XattrWriteOptions {
                    allow_quarantine_removal: false,
                    allow_foreign_apple: true,
                };
                let _ = crabby_core::xattr::batch_edit_tags(
                    &backend,
                    std::slice::from_ref(&entry.path),
                    &[
                        crabby_core::xattr::FinderTag {
                            name: "Work".into(),
                            color: crabby_core::xattr::TagColor::Blue,
                        },
                        crabby_core::xattr::FinderTag {
                            name: "Urgent".into(),
                            color: crabby_core::xattr::TagColor::Red,
                        },
                    ],
                    &[],
                    &opts,
                );
                let _ = crabby_core::xattr::stamp_checksum(&backend, &entry.path, &opts);
                app.open_file_tools();
                if scene == "file-tools-running" {
                    // Mid-split worker state: real progress bar,
                    // percent action, Cancel instead of Close.
                    // Seeded directly (no thread) so the shot is
                    // deterministic in every theme.
                    if let Some(dlg) = &mut app.file_tools {
                        dlg.lines = vec![
                            "Splitting the selected file into numbered parts with a hash manifest."
                                .to_string(),
                        ];
                        dlg.worker = Some(FileToolsWorker {
                            job: JobWorker::seeded(
                                62 * 1024 * 1024,
                                100 * 1024 * 1024,
                                Instant::now()
                                    .checked_sub(Duration::from_secs(12))
                                    .unwrap_or_else(Instant::now),
                            ),
                            unit: ProgressUnit::Bytes,
                            tab: FileToolsTab::Split,
                        });
                    }
                }
                if scene == "file-tools-attrs" {
                    if let Some(dlg) = &mut app.file_tools {
                        dlg.tab = FileToolsTab::Attrs;
                    }
                    app.refresh_file_tools_lines();
                }
            }
        }
        "properties-permissions" => {
            // Properties dialog on the Permissions tab for the
            // first file: rwx grid, special bits, octal field.
            if let Some(entry) = (0..app.tab_ref().visible.len())
                .filter_map(|vi| app.visible_entry(vi).cloned())
                .find(|e| !e.is_dir)
            {
                app.tab().selected = HashSet::from([entry.path]);
                app.show_properties();
                if let Some(dlg) = &mut app.properties {
                    dlg.tab = 1;
                }
            }
        }
        "properties-permissions-multi" => {
            // Properties Permissions tab for a multi-selection
            // with genuinely different modes on real temp files:
            // aggregate tri-state checkboxes (all/some/none),
            // mixed octal placeholder, selection summary.
            let dir = std::env::temp_dir()
                .join(format!("crabby-render-multi-perm-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let shared = dir.join("shared");
            if std::fs::create_dir_all(&shared).is_ok() {
                let mut paths: Vec<PathBuf> = Vec::new();
                for (name, mode) in [
                    ("report.txt", 0o644u32),
                    ("deploy.sh", 0o755),
                    ("private.key", 0o600),
                ] {
                    let path = dir.join(name);
                    if std::fs::write(&path, b"crabby").is_ok() {
                        let _ = crabby_core::set_unix_mode(&path, mode);
                        paths.push(path);
                    }
                }
                let _ = crabby_core::set_unix_mode(&shared, 0o2775);
                paths.push(shared);
                app.open_properties(paths, 1);
                // Let the background size totals land so the
                // subtitle is stable.
                let started = Instant::now();
                while started.elapsed() < Duration::from_secs(5) {
                    app.poll_properties();
                    if app
                        .properties
                        .as_ref()
                        .map(|d| d.stats.is_some())
                        .unwrap_or(true)
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        "properties-ntfs-acl" | "properties-ntfs-acl-special" => {
            // Properties Permissions tab with the NTFS DACL editor
            // surface. On Windows this is the live editor over the
            // item's real DACL; on this Linux VM it renders the
            // explained disabled state over clearly-labelled
            // sample entries (allow/deny, presets, inheritance,
            // an inherited row), never as the item's real ACL.
            let dir =
                std::env::temp_dir().join(format!("crabby-render-ntfs-acl-{}", std::process::id()));
            let shared = dir.join("Shared");
            let _ = std::fs::create_dir_all(&shared);
            app.open_properties(vec![shared], 1);
            if let Some(dlg) = &mut app.properties {
                if !crabby_core::acl_supported() {
                    dlg.acl = crabby_core::Dacl::from_sddl(concat!(
                        "D:(D;;FW;;;WD)(A;OICI;FA;;;BA)(A;OICINP;0x001301bf;;;AU)",
                        "(A;OICI;0x001200a9;;;BU)(A;OICIID;FR;;;S-1-5-21-100-200-300-1001)"
                    ))
                    .ok();
                    dlg.orig_acl = dlg.acl.clone();
                    dlg.acl_preview = true;
                    dlg.acl_selected = 1;
                    if scene == "properties-ntfs-acl-special" {
                        // Special-permissions panel over the
                        // Authenticated Users Modify entry (custom
                        // checkboxes, generic covered GR/GW/GX),
                        // still the labelled disabled sample.
                        dlg.acl_selected = 2;
                        dlg.acl_special_open = true;
                        dlg.acl_special_focus = 11;
                    }
                }
            }
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(5) {
                app.poll_properties();
                if app
                    .properties
                    .as_ref()
                    .map(|d| d.stats.is_some())
                    .unwrap_or(true)
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        "a11y-focus" => {
            // Keyboard focus on the search field via its Alt+E
            // access key, first row selected: the focus ring,
            // selection and status bar are the shot.
            if let Some(first) = app.visible_entry(0).cloned() {
                app.tab().selected = HashSet::from([first.path]);
            }
            app.handle_access_key('e', w, h);
            app.tab().status = "Keyboard focus: Search (Alt+E)".to_string();
        }
        "archive-job" => {
            // Compress progress dialog mid-job: seeded worker
            // state (no thread) so the shot is deterministic in
            // every theme, like file-tools-running.
            app.archive.job = Some(crate::archive_ui::ArchiveJobDlg {
                title: i18n::t("archive.compressing_title"),
                detail: i18n::tf(
                    "archive.compress_detail",
                    &[("count", "128"), ("name", "Projects.zip")],
                ),
                worker: JobWorker::seeded(
                    62 * 1024 * 1024,
                    100 * 1024 * 1024,
                    Instant::now()
                        .checked_sub(Duration::from_secs(12))
                        .unwrap_or_else(Instant::now),
                ),
                kind: crate::archive_ui::ArchiveJobKind::Compress,
                pending: None,
                prompt: None,
            });
        }
        "archive-opening" => {
            // Archive-open progress dialog mid-decode: seeded
            // worker state (no thread), deterministic per theme.
            app.archive.job = Some(crate::archive_ui::ArchiveJobDlg {
                title: i18n::t("archive.opening_title"),
                detail: "Projects.7z".to_string(),
                worker: JobWorker::seeded(
                    38 * 1024 * 1024,
                    96 * 1024 * 1024,
                    Instant::now()
                        .checked_sub(Duration::from_secs(4))
                        .unwrap_or_else(Instant::now),
                ),
                kind: crate::archive_ui::ArchiveJobKind::Open,
                pending: None,
                prompt: None,
            });
        }
        "archive-search" => {
            // Whole-archive search results over a seeded
            // listing: ranked hits with full in-archive paths,
            // the folder underneath untouched.
            let entry = |name: &str, size: u64| crabby_core::archive::ArchiveEntry {
                name: name.to_string(),
                size,
                is_dir: false,
                modified_unix: Some(1_700_000_000),
                mode: None,
                encrypted: false,
                decryptable: true,
            };
            app.open_archive_session(
                root.join("Projects.zip"),
                "Projects.zip".to_string(),
                "ZIP",
                std::sync::Arc::from(&[][..]),
                vec![
                    entry("docs/2026-report.pdf", 48_000),
                    entry("docs/2025-report.pdf", 39_000),
                    entry("reports/summary.txt", 2_400),
                    entry("img/report-cover.png", 812_000),
                    entry("src/main.rs", 12_000),
                ],
                None,
                false,
            );
            app.archive_search_start();
            app.archive_search_text("report");
            app.archive_key(Key::Enter, Modifiers::NONE);
        }
        "network-job" => {
            // Network download progress dialog over the FTP
            // listing snapshot: seeded worker state (no thread)
            // over the live mock session's listing.
            app.seed_network_ftp_scene();
            if let Some(session) = app.network.session.take() {
                let snapshot = crate::network::RemoteListingSnapshot::of(&session);
                app.network.job = Some(crate::network::NetworkJobDlg {
                    title: i18n::t("net.downloading_title"),
                    detail: "Photos".to_string(),
                    hint: i18n::t("net.job_hint"),
                    worker: JobWorker::seeded(
                        37,
                        0,
                        Instant::now()
                            .checked_sub(Duration::from_secs(9))
                            .unwrap_or_else(Instant::now),
                    ),
                    unit: ProgressUnit::Files,
                    snapshot: Some(snapshot),
                    abandoned: false,
                });
            }
        }
        "network-delete-confirm" => {
            // Remote-delete confirmation over the FTP listing
            // (folder selected, permanent-delete warning).
            app.seed_network_ftp_scene();
            app.network.confirm_delete = Some(crate::network::PendingRemoteDelete {
                rel: "pub/Photos".to_string(),
                name: "Photos".to_string(),
                is_dir: true,
                is_symlink: false,
            });
        }
        "details-columns" => {
            // Details columns beyond the classic four, with the
            // choose-columns menu open over the header: Extension,
            // Rating, and Tags visible, real sidecar metadata on
            // the first rows.
            use crabby_core::detail_columns::DetailColumn;
            for column in [
                DetailColumn::Extension,
                DetailColumn::Rating,
                DetailColumn::Tags,
            ] {
                app.detail_columns.set_visible(column, true);
            }
            let paths: Vec<PathBuf> = (0..app.tab_ref().visible.len())
                .filter_map(|vi| app.visible_entry(vi).cloned())
                .filter(|e| !e.is_dir)
                .take(4)
                .map(|e| e.path)
                .collect();
            for (i, path) in paths.iter().enumerate() {
                app.library.set_rating(path, [5, 4, 3, 5][i]);
                app.library
                    .set_tags(path, &[["Work", "Urgent", "Draft", "Work"][i]]);
            }
            if let Some(first) = paths.first() {
                app.tab().selected = HashSet::from([first.clone()]);
            }
            app.open_columns_menu(560.0, content_top() - 6.0, w, h, &text);
        }
        "archive-password" | "archive-password-error" => {
            // Encrypted ZIP browsing: opening secret.txt raises
            // the masked password prompt over the virtual
            // listing; the error variant submits a wrong
            // password first (retry state, empty field).
            // Fixture: Info-ZIP `zip -X -P 'correct horse'`
            // over readme.txt + secret.txt (stored, data
            // descriptors), embedded so the scene is
            // deterministic without a writer in the binary.
            const DEMO_ZIP_HEX: &str = "504b03040a00090000000048905d5ff2796924000000180000000a000000726561646d652e7478747d9d2c159f49b52d01c12afdb116d283e521432386b710de83c1d088d8e56fc033a18df3504b07085ff279692400000018000000504b03040a00090000000048905dc8f7bb0120000000140000000a0000007365637265742e747874c0a4a7d2b8eee18a16221f886c0f9cbf7b04d23bbbdeff1130cd955e55ffe8f4504b0708c8f7bb012000000014000000504b01021e030a00090000000048905d5ff2796924000000180000000a0000000000000001000000b08100000000726561646d652e747874504b01021e030a00090000000048905dc8f7bb0120000000140000000a0000000000000001000000b0815c0000007365637265742e747874504b0506000000000200020070000000b40000000000";
            let bytes: Vec<u8> = DEMO_ZIP_HEX
                .as_bytes()
                .chunks(2)
                .filter_map(|c| {
                    std::str::from_utf8(c)
                        .ok()
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                })
                .collect();
            let dir = std::env::temp_dir()
                .join(format!("crabby-render-archive-pw-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let zip_path = dir.join("demo.zip");
            let _ = std::fs::write(&zip_path, &bytes);
            app.try_open_archive(&zip_path);
            app.wait_archive_job();
            if let Some(idx) = app
                .archive
                .session
                .as_ref()
                .and_then(|s| s.rows.iter().position(|r| r.name == "secret.txt"))
            {
                if let Some(session) = &mut app.archive.session {
                    session.selected = HashSet::from(["secret.txt".to_string()]);
                    session.anchor = Some(idx);
                }
                app.archive_open_row(idx);
                app.wait_archive_job();
            }
            if scene == "archive-password-error" {
                app.archive_prompt_text("wrong-password");
                app.submit_archive_prompt();
                app.wait_archive_job();
            }
        }
        "cleanup" => {
            // Cleanup recommendations over a seeded fixture:
            // temp + cache + old log preselected, installer and
            // old-large review-first (unticked).
            let dir =
                std::env::temp_dir().join(format!("crabby-render-cleanup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let write = |rel: &str, bytes: usize| {
                let path = dir.join(rel);
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(&path, vec![b'x'; bytes]);
                path
            };
            write("partial-download.crdownload", 48 * 1024 * 1024);
            write("scratch.tmp", 2 * 1024 * 1024);
            write(".cache/thumbnails/blob.bin", 120 * 1024 * 1024);
            let log = write("app-old.log", 8 * 1024 * 1024);
            write("Downloads/setup.msi", 64 * 1024 * 1024);
            write("empty.txt", 0);
            let _ = std::fs::create_dir_all(dir.join("hollow"));
            // Age the log past the 30-day horizon.
            if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&log) {
                let when = std::time::SystemTime::now() - Duration::from_secs(90 * 86_400);
                let _ = file.set_times(std::fs::FileTimes::new().set_modified(when));
            }
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.tab().status.clear();
            app.open_cleanup();
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(10) {
                if app.poll_cleanup() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        "empty-folder" => {
            let dir =
                std::env::temp_dir().join(format!("crabby-render-empty-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(&dir);
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.tab().status.clear();
        }
        "search-no-match" => {
            app.search.set_text("zzzz-no-such-item");
            app.refilter();
            app.tab().status.clear();
        }
        "folder-error" => {
            app.tab().entries.clear();
            app.tab().visible.clear();
            app.tab().load_error = Some(crate::i18n::tf(
                "common.cannot_open",
                &[
                    ("name", &root.join("Locked").display().to_string()),
                    ("error", "Permission denied (os error 13)"),
                ],
            ));
            app.load_done = true;
            app.tab().status = app.tab().load_error.clone().unwrap_or_default();
        }
        "settings-about" => {
            // Settings > About (section 5): update controls +
            // identity/license card, Leap-1 finalization scene.
            app.open_settings(5);
        }
        "network-ftp" => {
            // Live FTP listing over a loopback mock server: the
            // header shows the Ctrl+D download / Del recursive
            // delete hints with a folder selected.
            app.seed_network_ftp_scene();
        }
        "drag-drop" => {
            // Internal drag mid-flight: two files dragged onto the
            // Documents folder row — drop highlight, effect ghost
            // ("Move 2 items to Documents"), selection retained.
            let dir =
                std::env::temp_dir().join(format!("crabby-render-drag-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let docs = dir.join("Documents");
            let _ = std::fs::create_dir_all(&docs);
            let _ = std::fs::create_dir_all(dir.join("Pictures"));
            for name in ["report.pdf", "budget.xlsx", "notes.txt"] {
                let _ = std::fs::write(dir.join(name), b"crabby");
            }
            app.navigate(dir.clone());
            app.wait_for_load(Duration::from_secs(5));
            let sources: Vec<PathBuf> = ["report.pdf", "budget.xlsx"]
                .iter()
                .map(|n| dir.join(n))
                .collect();
            app.tab().selected = sources.iter().cloned().collect();
            let docs_vi = (0..app.tab_ref().visible.len())
                .filter_map(|vi| app.visible_entry(vi).map(|e| (vi, e.path.clone())))
                .find(|(_, path)| *path == docs)
                .map(|(vi, _)| vi)
                .unwrap_or(0);
            let hover = Point::new(
                520.0,
                content_top() + docs_vi as f32 * app.row_h() + app.row_h() / 2.0,
            );
            app.hover = hover;
            let mut drag = crate::organize::DragState::new(sources, hover, false);
            drag.active = true;
            drag.hover_dest = Some(docs);
            app.drag = Some(drag);
            app.tab().status = "Drag: Move 2 items to Documents".to_string();
        }
        "preview-email" => {
            // Email preview handler: headers, attachment count and
            // plain-text body in the preview pane (no MIME payload).
            let dir =
                std::env::temp_dir().join(format!("crabby-render-email-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(&dir);
            let eml = dir.join("quarterly-report.eml");
            let _ = std::fs::write(
                &eml,
                "From: Ada Lovelace <ada@example.com>\r\n\
                 To: team@example.com\r\n\
                 Subject: Quarterly report - final\r\n\
                 Date: Fri, 18 Dec 2026 10:00:00 -0500\r\n\
                 Content-Type: multipart/mixed; boundary=\"BB\"\r\n\
                 \r\n\
                 --BB\r\n\
                 Content-Type: text/plain\r\n\
                 \r\n\
                 Hi team,\r\n\
                 The quarterly report is attached.\r\n\
                 --BB\r\n\
                 Content-Disposition: attachment; filename=\"report.pdf\"\r\n\
                 \r\n\
                 JVBERi0=\r\n\
                 --BB--\r\n",
            );
            let _ = std::fs::write(dir.join("notes.txt"), b"notes");
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.preview_open = true;
            app.tab().selected = HashSet::from([eml]);
            app.ensure_preview();
            let started = Instant::now();
            while app.preview_cache.borrow().is_none() && started.elapsed() < Duration::from_secs(5)
            {
                app.poll_thumbs();
                std::thread::sleep(Duration::from_millis(10));
            }
            app.tab().status.clear();
        }
        "open-with" => {
            // Chooser with a masquerade warning and ranked
            // candidates, seeded directly (no filesystem or
            // handler discovery in the render harness).
            let ident = crabby_core::identify("invoice.pdf", Some(b"MZ\x90\x00\x03\x00"));
            let candidate = |id: &str, name: &str, reason, score| crabby_core::RankedHandler {
                handler: crabby_core::HandlerApp {
                    id: id.to_string(),
                    name: name.to_string(),
                    exec: format!("{id} %f"),
                    icon: None,
                    mime_types: vec!["application/pdf".to_string()],
                    terminal: false,
                    try_exec: None,
                    source: crabby_core::HandlerSource::DesktopFile,
                    desktop_path: None,
                },
                reason,
                score,
            };
            app.open_with_dlg = Some(crate::open_with_ui::OpenWithDlg {
                path: root.join("invoice.pdf"),
                name: "invoice.pdf".to_string(),
                ident,
                candidates: vec![
                    candidate(
                        "pdf-viewer",
                        "PDF Viewer",
                        crabby_core::HandlerRankReason::MimeAppsDefault,
                        800,
                    ),
                    candidate(
                        "doc-reader",
                        "Document Reader",
                        crabby_core::HandlerRankReason::DeclaredMimeType,
                        200,
                    ),
                ],
                selected: 0,
                scroll: 0,
                always: true,
            });
        }
        "trash" => {
            // Trash browser seeded directly (no filesystem in
            // the render harness): two items, one whose
            // original spot is occupied again.
            let entry = |name: &str, original: &str, bytes: u64, date: &str, occupied: bool| {
                crabby_core::RootedTrashEntry {
                    root: crabby_core::TrashRootRef::home(root.join("Trash")),
                    entry: crabby_core::TrashEntry {
                        item: crabby_core::TrashItem {
                            name: name.to_string(),
                            name_os: std::ffi::OsString::from(name),
                            trashed_path: root.join("Trash/files").join(name),
                            original_path: PathBuf::from(original),
                            deletion_date: date.to_string(),
                            is_dir: false,
                        },
                        size: crabby_core::TrashSize {
                            bytes,
                            files: 1,
                            dirs: 0,
                            truncated: false,
                        },
                        deleted_unix: crabby_core::parse_deletion_date(date),
                        original_occupied: occupied,
                    },
                }
            };
            app.trash_dlg = Some(crate::trash_ui::TrashDlg::new(vec![
                entry(
                    "report.pdf",
                    "/home/user/Documents/report.pdf",
                    2_400_000,
                    "2026-12-18T09:15:00",
                    true,
                ),
                entry(
                    "notes.txt.2",
                    "/home/user/notes.txt",
                    3_120,
                    "2026-12-17T21:40:00",
                    false,
                ),
            ]));
            if let Some(dlg) = &mut app.trash_dlg {
                dlg.checked.insert(crabby_core::TrashEntryKey {
                    root: root.join("Trash"),
                    name: "report.pdf".to_string(),
                    name_os: std::ffi::OsString::from("report.pdf"),
                });
            }
        }
        "properties-metadata" => {
            // Metadata tab over a seeded PNG with text chunks
            // (core tag editor format), fields loaded for real.
            let dir =
                std::env::temp_dir().join(format!("crabby-render-meta-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(&dir);
            // Minimal PNG: signature + IHDR + tEXt Title/Author + IEND.
            fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
                let mut out = Vec::new();
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(kind);
                out.extend_from_slice(data);
                let mut crc_data = kind.to_vec();
                crc_data.extend_from_slice(data);
                out.extend_from_slice(&crabby_core::crc32(&crc_data).to_be_bytes());
                out
            }
            let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
            png.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
            png.extend(chunk(b"tEXt", b"Title\0Harbour at dusk"));
            png.extend(chunk(b"tEXt", b"Author\0Ada Lovelace"));
            png.extend(chunk(b"tEXt", b"Comment\0Shot on the pier"));
            png.extend(chunk(b"IEND", &[]));
            let photo = dir.join("harbour.png");
            let _ = std::fs::write(&photo, &png);
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.open_properties(vec![photo], 4);
            app.tab().status.clear();
        }
        "properties-customize" => {
            // Customize tab over a seeded folder carrying a real
            // desktop.ini (display name, info tip, icon, type).
            let dir =
                std::env::temp_dir().join(format!("crabby-render-cust-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let folder = dir.join("IMG_2026");
            let _ = std::fs::create_dir_all(&folder);
            let _ = std::fs::write(
                folder.join("desktop.ini"),
                "[.ShellClassInfo]\nLocalizedResourceName=Summer 2026\nInfoTip=Family trip photos\nIconResource=icons\\trip.ico,0\n[ViewState]\nFolderType=Pictures\n",
            );
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.open_properties(vec![folder], 5);
            app.tab().status.clear();
        }
        "clipboard-inspector" => {
            let dir =
                std::env::temp_dir().join(format!("crabby-render-clip-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("report.pdf"), b"%PDF demo");
            let _ = std::fs::write(dir.join("notes.txt"), b"notes");
            app.navigate(dir.clone());
            app.wait_for_load(Duration::from_secs(5));
            app.last_clipboard = Some((
                vec![
                    dir.join("report.pdf"),
                    dir.join("notes.txt"),
                    dir.join("gone.txt"),
                ],
                crabby_core::ClipboardEffect::Move,
            ));
            app.open_clipboard_inspector();
            app.tab().status.clear();
        }
        "keyboard-drag" => {
            let dir =
                std::env::temp_dir().join(format!("crabby-render-kbdrag-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(dir.join("Documents"));
            let _ = std::fs::create_dir_all(dir.join("Pictures"));
            let _ = std::fs::write(dir.join("report.pdf"), b"%PDF demo");
            let _ = std::fs::write(dir.join("budget.xlsx"), b"sheet");
            app.navigate(dir.clone());
            app.wait_for_load(Duration::from_secs(5));
            app.tab().selected = [dir.join("report.pdf"), dir.join("budget.xlsx")]
                .into_iter()
                .collect();
            app.open_keyboard_drag();
            app.tab().status.clear();
        }
        "transfer-queue" => {
            // Queue with a real copy job (preflight line) plus
            // the empty-state chrome; job may finish during
            // render, either state shows the depth surface.
            let dir =
                std::env::temp_dir().join(format!("crabby-render-queue-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let dest = dir.join("Archive");
            let _ = std::fs::create_dir_all(&dest);
            let _ = std::fs::write(dir.join("report.pdf"), vec![7u8; 4096]);
            let _ = std::fs::write(dest.join("report.pdf"), vec![7u8; 4096]);
            app.navigate(dir.clone());
            app.wait_for_load(Duration::from_secs(5));
            app.submit_op(crabby_core::OpJob::new(
                crabby_core::JobKind::Copy,
                vec![dir.join("report.pdf")],
                dest,
            ));
            app.tab().status.clear();
        }
        "index-cache" => {
            // Index/cache manager over the seeded index (the
            // harness waits for it above), with a few decoded +
            // negative thumbnails so occupancy/stats are real.
            for i in 0..24u64 {
                let key = crabby_core::thumb_cache::ThumbKey::new(
                    root.join(format!("Pictures/photo-{i}.jpg")),
                    100_000 + i,
                    1_766_000_000,
                    180,
                    140,
                );
                if i % 8 == 7 {
                    app.film_thumbs.borrow_mut().insert_negative(key);
                } else {
                    let img = render::Image {
                        width: 180,
                        height: 140,
                        pixels: vec![0xFF80_8080; 180 * 140],
                    };
                    app.film_thumbs.borrow_mut().insert(key, img, 180 * 140 * 4);
                }
            }
            app.open_index_dialog();
        }
        "saved-searches" => {
            // Saved-search manager seeded with three collections
            // (result counts read the seeded index).
            app.library.collections = vec![
                crabby_core::Collection::new("Quarterly reports", "ext:pdf size:>10kb", Vec::new()),
                crabby_core::Collection::new("Photos", "ext:jpg;png", Vec::new()),
                crabby_core::Collection::new(
                    "Recent documents",
                    "ext:docx;md dm:week",
                    vec![root.join("Documents")],
                ),
            ];
            app.open_saved_search_manager();
        }
        "compare-sync" => {
            // Compare/sync dialog over two seeded trees with a
            // real worker comparison + mirror plan (delete badge,
            // type conflict, case collision).
            let dir =
                std::env::temp_dir().join(format!("crabby-render-compare-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let left = dir.join("Left");
            let right = dir.join("Right");
            let _ = std::fs::create_dir_all(left.join("Photos"));
            let _ = std::fs::create_dir_all(&right);
            let _ = std::fs::write(left.join("report.pdf"), vec![7u8; 4096]);
            let _ = std::fs::write(right.join("report.pdf"), vec![7u8; 4096]);
            let _ = std::fs::write(left.join("budget.xlsx"), vec![3u8; 2048]);
            let _ = std::fs::write(right.join("budget.xlsx"), vec![9u8; 1024]);
            let _ = std::fs::write(left.join("Photos/harbour.jpg"), vec![5u8; 8192]);
            let _ = std::fs::write(right.join("old-notes.txt"), b"extra on right");
            let _ = std::fs::write(left.join("Readme.md"), b"left readme");
            let _ = std::fs::write(left.join("README.md"), b"colliding readme");
            let _ = std::fs::create_dir_all(right.join("conflict"));
            let _ = std::fs::write(left.join("conflict"), b"file on left");
            app.navigate(left.clone());
            app.wait_for_load(Duration::from_secs(5));
            std::env::set_var(
                "CRABBY_COMPARE",
                format!("{}|{}", left.display(), right.display()),
            );
            app.open_compare();
            std::env::remove_var("CRABBY_COMPARE");
            if let Some(dlg) = &mut app.compare {
                dlg.mode = crabby_core::folder_compare::FolderSyncMode::MirrorLeftToRight;
            }
            app.compare_run();
            for _ in 0..500 {
                app.poll_compare();
                if app.compare.as_ref().is_some_and(|d| d.job.is_none()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            app.tab().status.clear();
        }
        "name-audit" => {
            // Filename portability dialog over seeded problem
            // names (reserved, invalid char, trailing, collision).
            let dir = std::env::temp_dir()
                .join(format!("crabby-render-nameaudit-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(dir.join("Exports"));
            let _ = std::fs::write(dir.join("CON.txt"), b"x");
            let _ = std::fs::write(dir.join("Exports/invoice:2026.pdf"), b"x");
            let _ = std::fs::write(dir.join("notes. "), b"x");
            let _ = std::fs::write(dir.join("Readme.md"), b"x");
            let _ = std::fs::write(dir.join("README.md"), b"x");
            let _ = std::fs::write(dir.join("fine.txt"), b"x");
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.open_name_audit();
            for _ in 0..500 {
                app.poll_compare();
                if app.name_audit.as_ref().is_some_and(|d| d.job.is_none()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            app.tab().status.clear();
        }
        "storage-analyzer" => {
            // Storage analyzer over a seeded tree with a real
            // worker scan (categories tab).
            let dir =
                std::env::temp_dir().join(format!("crabby-render-storage-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(dir.join("Photos"));
            let _ = std::fs::create_dir_all(dir.join("Videos"));
            let _ = std::fs::create_dir_all(dir.join("Documents"));
            let _ = std::fs::write(dir.join("Photos/harbour.jpg"), vec![5u8; 240_000]);
            let _ = std::fs::write(dir.join("Photos/peak.png"), vec![6u8; 120_000]);
            let _ = std::fs::write(dir.join("Videos/trip.mp4"), vec![7u8; 900_000]);
            let _ = std::fs::write(dir.join("Documents/report.pdf"), vec![3u8; 80_000]);
            let _ = std::fs::write(dir.join("Documents/budget.xlsx"), vec![4u8; 40_000]);
            let _ = std::fs::write(dir.join("backup.zip"), vec![8u8; 300_000]);
            let _ = std::fs::write(dir.join("notes.txt"), vec![9u8; 2_000]);
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.open_storage();
            app.storage_scan();
            for _ in 0..500 {
                app.poll_tools();
                if app.storage_dlg.as_ref().is_some_and(|d| d.job.is_none()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            app.tab().status.clear();
        }
        "links" => {
            // Links dialog, broken-link scan over a seeded tree.
            let dir =
                std::env::temp_dir().join(format!("crabby-render-links-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(dir.join("Docs"));
            let _ = std::fs::write(dir.join("Docs/report.pdf"), vec![3u8; 4096]);
            #[cfg(unix)]
            {
                let _ = std::os::unix::fs::symlink(
                    dir.join("Docs/report.pdf"),
                    dir.join("report-link.pdf"),
                );
                let _ = std::os::unix::fs::symlink(
                    dir.join("Docs/missing.pdf"),
                    dir.join("old-report.pdf"),
                );
                let _ = std::os::unix::fs::symlink(dir.join("loop-b"), dir.join("loop-a"));
                let _ = std::os::unix::fs::symlink(dir.join("loop-a"), dir.join("loop-b"));
            }
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            std::env::set_var("CRABBY_LINKS_MODE", "scan");
            app.open_links();
            std::env::remove_var("CRABBY_LINKS_MODE");
            app.links_primary();
            for _ in 0..500 {
                app.poll_tools();
                if app.links_dlg.as_ref().is_some_and(|d| d.job.is_none()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            app.tab().status.clear();
        }
        "organize-rules" => {
            // Organize rules dialog with a real planner preview.
            let dir =
                std::env::temp_dir().join(format!("crabby-render-organize-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("harbour.jpg"), vec![5u8; 8192]);
            let _ = std::fs::write(dir.join("report.pdf"), vec![3u8; 4096]);
            let _ = std::fs::write(dir.join("song.mp3"), vec![4u8; 2048]);
            let _ = std::fs::write(dir.join("clip.mp4"), vec![7u8; 16384]);
            let _ = std::fs::write(dir.join("backup.zip"), vec![8u8; 1024]);
            let _ = std::fs::write(dir.join("Screenshot 2026.png"), vec![6u8; 512]);
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.open_organize();
            // Preview through the same path the button uses.
            if let Some(dlg) = &mut app.organize {
                dlg.status.clear();
            }
            app.organize_preview();
            for _ in 0..500 {
                app.poll_organize();
                if app.organize.as_ref().is_some_and(|d| d.job.is_none()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            app.tab().status.clear();
        }
        "operation-journal" => {
            // Journal browser over seeded transactions: committed
            // rename batch + transfer + trash, one interrupted
            // batch awaiting recovery (accent state + verdicts).
            let dir =
                std::env::temp_dir().join(format!("crabby-render-journal-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(dir.join("Documents"));
            let _ = std::fs::write(dir.join("Documents/report-2026.pdf"), vec![3u8; 4096]);
            let _ = std::fs::write(dir.join("Documents/budget-2026.xlsx"), vec![4u8; 2048]);
            let _ = std::fs::write(dir.join("harbour.jpg"), vec![5u8; 8192]);
            // Interrupted batch state: first rename landed,
            // second never ran.
            let _ = std::fs::write(dir.join("notes-2026.txt"), b"notes");
            let _ = std::fs::write(dir.join("todo.txt"), b"todo");
            app.navigate(dir.clone());
            app.wait_for_load(Duration::from_secs(5));
            app.journal =
                crate::journal_depth::JournalService::at(dir.join("operation-journal.txt"));
            use crabby_core::opjournal::{JournalStep, JournalStepKind, TransactionState};
            let now = 1_797_728_400;
            let _ = app.journal.journal.record_committed_steps(
                "Batch rename 2 items",
                vec![
                    JournalStep::done(JournalStepKind::Rename {
                        from: dir.join("Documents/report.pdf"),
                        to: dir.join("Documents/report-2026.pdf"),
                    }),
                    JournalStep::done(JournalStepKind::Rename {
                        from: dir.join("Documents/budget.xlsx"),
                        to: dir.join("Documents/budget-2026.xlsx"),
                    }),
                ],
                now - 3600,
            );
            let _ = app.journal.journal.record_committed_steps(
                "Copy harbour.jpg to Pictures",
                vec![JournalStep::done(JournalStepKind::Copy {
                    from: dir.join("harbour.jpg"),
                    to: dir.join("Pictures/harbour.jpg"),
                })],
                now - 1800,
            );
            let _ = app.journal.journal.record_committed_steps(
                "Move invoice.pdf to Documents",
                vec![JournalStep::done(JournalStepKind::Move {
                    from: dir.join("invoice.pdf"),
                    to: dir.join("Documents/invoice.pdf"),
                })],
                now - 1500,
            );
            let _ = app.journal.journal.record_committed_steps(
                "Duplicate cleanup 2 items",
                vec![
                    JournalStep::done(JournalStepKind::Trash {
                        original: dir.join("Copies/report.pdf"),
                        trashed: dir.join(".trash/report.pdf"),
                    }),
                    JournalStep::done(JournalStepKind::Trash {
                        original: dir.join("Copies/photo.jpg"),
                        trashed: dir.join(".trash/photo.jpg"),
                    }),
                ],
                now - 1200,
            );
            let _ = app.journal.journal.record_committed_steps(
                "Create folder Documents",
                vec![JournalStep::done(JournalStepKind::CreateDir {
                    path: dir.join("Documents"),
                })],
                now - 900,
            );
            if let Ok(id) = app.journal.journal.begin(
                "Batch rename 2 items",
                vec![
                    JournalStep::done(JournalStepKind::Rename {
                        from: dir.join("notes.txt"),
                        to: dir.join("notes-2026.txt"),
                    }),
                    JournalStep::new(JournalStepKind::Rename {
                        from: dir.join("todo.txt"),
                        to: dir.join("todo-2026.txt"),
                    }),
                ],
                now - 600,
            ) {
                let _ = app
                    .journal
                    .journal
                    .transition(id, TransactionState::InProgress);
            }
            app.journal.save();
            app.open_journal();
            app.tab().status.clear();
        }
        "duplicate-finder" => {
            // Duplicate finder with confirmed groups + detection
            // plan header.
            let dir =
                std::env::temp_dir().join(format!("crabby-render-dup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::create_dir_all(dir.join("Copies"));
            let _ = std::fs::write(dir.join("report.pdf"), vec![7u8; 8192]);
            let _ = std::fs::write(dir.join("Copies/report.pdf"), vec![7u8; 8192]);
            let _ = std::fs::write(dir.join("report (1).pdf"), vec![7u8; 8192]);
            let _ = std::fs::write(dir.join("photo.jpg"), vec![5u8; 4096]);
            let _ = std::fs::write(dir.join("Copies/photo.jpg"), vec![5u8; 4096]);
            let _ = std::fs::write(dir.join("unique.txt"), b"only one");
            app.navigate(dir);
            app.wait_for_load(Duration::from_secs(5));
            app.open_duplicates();
            for _ in 0..500 {
                app.poll_duplicates();
                if app.dup_job.is_none() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            app.tab().status.clear();
        }
        _ => return false,
    }
    let mut fb = Framebuffer::new(w as u32, h as u32);
    {
        let mut painter = Painter::new(&mut fb);
        app.draw(&mut painter, w, h, &text);
    }
    let mut ppm = format!("P6\n{} {}\n255\n", w as u32, h as u32).into_bytes();
    for px in fb.pixels() {
        ppm.push((px >> 16) as u8);
        ppm.push((px >> 8) as u8);
        ppm.push(*px as u8);
    }
    std::fs::write(out, ppm).is_ok()
}
