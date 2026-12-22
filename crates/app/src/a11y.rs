//! Accessibility tree built from live app state, AT-SPI payload dump,
//! and keyboard focus traversal (Tab / Shift+Tab) with a visible ring.
//!
//! The tree uses `ui::accessibility` types; the dump runs every node
//! through the `ui::atspi` payload builders so what we print is what a
//! D-Bus bridge would serve. Set `CRABBY_A11Y_DUMP=1` to print the tree
//! at startup and after each focus move.

use crate::*;
use ui::accessibility::{
    A11yCommand, A11yNode, A11yState, A11yTreeBuilder, LiveRegion, RangeValue, Role, SelectMode,
};
use ui::atspi;
use ui::{
    FocusEntry, FocusModality, GroupId, NavDirection, NavKey, NavResult, SemanticIssue,
    SemanticNode, WidgetId,
};

/// One keyboard-focusable control, in traversal order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FocusTarget {
    Tab(u64),
    NewTab,
    TopButton(&'static str),
    Nav(usize),
    Address,
    Search,
    Place(usize),
    Sort(SortKey),
    ToggleHidden,
    Row(usize),
}

const NAV_NAMES: [&str; 4] = [
    "a11y.nav_back",
    "a11y.nav_forward",
    "a11y.nav_up",
    "a11y.nav_refresh",
];

/// Character-offset selection of a text field (AT-SPI/UIA/NS
/// offsets count characters, our fields count bytes).
fn field_selection(field: &TextField) -> (usize, usize) {
    let text = field.text();
    let to_chars = |byte: usize| text[..byte.min(text.len())].chars().count();
    match field.selection() {
        Some((start, end)) => (to_chars(start), to_chars(end)),
        None => {
            let caret = to_chars(field.cursor());
            (caret, caret)
        }
    }
}

/// Byte offset for a character offset in `text` (clamped).
fn char_to_byte(text: &str, chars: usize) -> usize {
    text.char_indices()
        .nth(chars)
        .map(|(byte, _)| byte)
        .unwrap_or(text.len())
}

impl App {
    fn nav_enabled(&self, i: usize) -> bool {
        let tab = self.tab_ref();
        match i {
            0 => tab.hist_idx > 0,
            1 => tab.hist_idx + 1 < tab.history.len(),
            2 => tab.current.parent().is_some(),
            _ => true,
        }
    }

    /// Traversal order: tabs, window toggles, toolbar, sidebar places,
    /// column header, then file rows.
    pub(crate) fn focus_targets(&self) -> Vec<FocusTarget> {
        let mut out: Vec<FocusTarget> = self
            .tabs
            .tabs()
            .iter()
            .map(|t| FocusTarget::Tab(t.id))
            .collect();
        out.push(FocusTarget::NewTab);
        for (id, _) in Self::top_buttons(0.0) {
            out.push(FocusTarget::TopButton(id));
        }
        for i in 0..4 {
            if self.nav_enabled(i) {
                out.push(FocusTarget::Nav(i));
            }
        }
        out.push(FocusTarget::Address);
        out.push(FocusTarget::Search);
        for i in 0..self.places.len() {
            out.push(FocusTarget::Place(i));
        }
        if self.view == ViewMode::List && !self.dual {
            // One Tab stop per visible sortable details column,
            // in display order (rating/tags are display-only).
            for (column, _) in self.detail_columns.columns() {
                if let Some(key) = column.sort_key() {
                    out.push(FocusTarget::Sort(key));
                }
            }
        }
        out.push(FocusTarget::ToggleHidden);
        // Roving tabindex: the file list is ONE Tab stop (the
        // roving row); arrow keys move within it. Tabbing through
        // every row made large folders keyboard-hostile.
        if let Some(vi) = self.roving_row() {
            out.push(FocusTarget::Row(vi));
        }
        out
    }

    /// The row that represents the file list in Tab order: the
    /// keyboard-focused row if any, else the selection anchor,
    /// else the first selected row, else the first row.
    pub(crate) fn roving_row(&self) -> Option<usize> {
        let tab = self.tab_ref();
        let kb = match self.kb_focus {
            Some(FocusTarget::Row(vi)) => Some(vi),
            _ => None,
        };
        let selected_pos = tab.visible.iter().position(|&i| {
            tab.entries
                .get(i)
                .map(|e| tab.selected.contains(&e.path))
                .unwrap_or(false)
        });
        roving_row_index(kb, tab.anchor, selected_pos, tab.visible.len())
    }

    /// Keep the focus ring / AT focus on the row arrow-key
    /// navigation just selected. Without this the ring stayed on
    /// the row Tab landed on while selection moved away.
    pub(crate) fn sync_kb_focus_row(&mut self, vi: usize) {
        if vi < self.tab_ref().visible.len() {
            self.kb_focus = Some(FocusTarget::Row(vi));
        }
    }

    /// Stable action id for a focus target (shared with the
    /// accessibility tree, so keyboard focus, AT focus and the
    /// focus registry always name the same control).
    pub(crate) fn focus_action_id(&self, target: FocusTarget) -> String {
        match target {
            FocusTarget::Tab(id) => format!("tab:{id}"),
            FocusTarget::NewTab => "tab.new".to_string(),
            FocusTarget::TopButton(id) => format!("top:{id}"),
            FocusTarget::Nav(i) => {
                ["nav.back", "nav.forward", "nav.up", "nav.refresh"][i.min(3)].to_string()
            }
            FocusTarget::Address => "field.address".to_string(),
            FocusTarget::Search => "field.search".to_string(),
            FocusTarget::Place(i) => self
                .places
                .get(i)
                .map(|place| format!("place:{}", place.path.display()))
                .unwrap_or_else(|| format!("place:{i}")),
            FocusTarget::Sort(key) => format!(
                "sort:{}",
                match key {
                    SortKey::Name => "name",
                    SortKey::Type => "type",
                    SortKey::Size => "size",
                    SortKey::Modified => "modified",
                    SortKey::Extension => "extension",
                }
            ),
            FocusTarget::ToggleHidden => "toggle.hidden".to_string(),
            FocusTarget::Row(vi) => self
                .visible_entry(vi)
                .map(|e| format!("row:{}", e.path.display()))
                .unwrap_or_else(|| format!("row:{vi}")),
        }
    }

    /// Alt+letter mnemonic for a target, when it has one.
    /// Documented in docs/ACCESSIBILITY.md; letters avoid the
    /// Ctrl shortcuts and Alt+Enter (Properties).
    fn access_key_for(target: FocusTarget) -> Option<char> {
        match target {
            FocusTarget::NewTab => Some('n'),
            FocusTarget::Nav(0) => Some('b'),
            FocusTarget::Nav(1) => Some('f'),
            FocusTarget::Nav(2) => Some('u'),
            FocusTarget::Nav(3) => Some('r'),
            FocusTarget::Address => Some('d'),
            FocusTarget::Search => Some('e'),
            FocusTarget::ToggleHidden => Some('h'),
            FocusTarget::TopButton("settings") => Some('s'),
            _ => None,
        }
    }

    /// Push the current settings into the shared a11y surface
    /// (high contrast, focus indicator, reduced motion, text
    /// scale). Called on startup and whenever Settings changes
    /// an accessibility preference.
    pub(crate) fn sync_a11y_surface(&mut self) {
        let system = ui::SystemPreferences {
            reduced_motion: settings::system_reduce_motion(),
            ..Default::default()
        };
        self.a11y_surface
            .update_settings(self.settings.a11y_settings(), system);
    }

    /// Rebuild the focus registry from the current layout and
    /// point it at `kb_focus`. Tabs and sidebar places are
    /// roving groups (one Tab stop each, arrows move inside —
    /// Windows/ARIA practice); everything else is its own stop.
    /// The file list stays one stop via `roving_row`.
    pub(crate) fn sync_focus_registry(&mut self, w: f32, h: f32) {
        let targets = self.focus_targets();
        let entries: Vec<FocusEntry> = targets
            .iter()
            .enumerate()
            .map(|(i, &target)| {
                let bounds = self.focus_rect(target, w, h).unwrap_or(Rect::ZERO);
                let mut entry = FocusEntry::new(WidgetId(i as u32 + 1), bounds)
                    .action_id(self.focus_action_id(target));
                if let Some(key) = Self::access_key_for(target) {
                    entry = entry.access_key(key);
                }
                entry = match target {
                    FocusTarget::Tab(_) | FocusTarget::NewTab => entry.group(GroupId(1)),
                    FocusTarget::Place(_) => entry.group(GroupId(2)),
                    _ => entry,
                };
                entry
            })
            .collect();
        let modality = self.a11y_surface.modality();
        self.a11y_surface.sync_entries(entries);
        match self.kb_focus {
            Some(target) => {
                let action = self.focus_action_id(target);
                self.a11y_surface.focus_action(&action, modality);
            }
            None => self.a11y_surface.blur(),
        }
    }

    /// Move keyboard focus (Tab / Shift+Tab) through the shared
    /// focus registry; returns the new target. Modal overlays
    /// own Tab: never move focus underneath one.
    pub(crate) fn cycle_focus(&mut self, forward: bool, w: f32, h: f32) -> Option<FocusTarget> {
        if self.modal_open() {
            return None;
        }
        if self.kb_focus.is_none() {
            self.kb_focus = match self.focus {
                Focus::Address => Some(FocusTarget::Address),
                Focus::Search => Some(FocusTarget::Search),
                _ => None,
            };
        }
        self.sync_focus_registry(w, h);
        let key = if forward {
            NavKey::Tab
        } else {
            NavKey::ShiftTab
        };
        match self.a11y_surface.handle_nav_key(key, i18n::is_rtl()) {
            NavResult::Focused(action) => {
                let target = self.focus_target_for(&action)?;
                self.set_kb_focus(target, w, h);
                Some(target)
            }
            _ => None,
        }
    }

    /// Alt+letter access key: focus the matching control.
    /// Returns true when a control claimed the letter.
    pub(crate) fn handle_access_key(&mut self, ch: char, w: f32, h: f32) -> bool {
        if self.modal_open() {
            return false;
        }
        self.sync_focus_registry(w, h);
        match self
            .a11y_surface
            .handle_nav_key(NavKey::AccessKey(ch), i18n::is_rtl())
        {
            NavResult::Focused(action) => match self.focus_target_for(&action) {
                Some(target) => {
                    self.set_kb_focus(target, w, h);
                    true
                }
                None => false,
            },
            _ => false,
        }
    }

    /// Arrow-key focus movement for non-list controls: roving
    /// groups (tabs Left/Right, places Up/Down) move inside the
    /// group; other controls move spatially. Returns true when
    /// focus moved. File-row arrows keep their list semantics in
    /// `on_key` and never reach here.
    pub(crate) fn handle_focus_arrow(&mut self, dir: NavDirection, w: f32, h: f32) -> bool {
        let Some(current) = self.kb_focus else {
            return false;
        };
        if matches!(current, FocusTarget::Row(_)) || self.modal_open() {
            return false;
        }
        // Axis discipline: horizontal arrows leave the vertical
        // places group spatially instead of cycling inside it,
        // and vertical arrows leave the horizontal tab group.
        let spatial_only = match current {
            FocusTarget::Place(_) => {
                matches!(dir, NavDirection::Left | NavDirection::Right)
            }
            FocusTarget::Tab(_) | FocusTarget::NewTab => {
                matches!(dir, NavDirection::Up | NavDirection::Down)
            }
            _ => true,
        };
        self.sync_focus_registry(w, h);
        match self
            .a11y_surface
            .handle_arrow(dir, i18n::is_rtl(), spatial_only)
        {
            NavResult::Focused(action) => match self.focus_target_for(&action) {
                Some(target) if target != current => {
                    self.set_kb_focus(target, w, h);
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }

    pub(crate) fn set_kb_focus(&mut self, target: FocusTarget, w: f32, h: f32) {
        self.set_kb_focus_modality(target, w, h, FocusModality::Keyboard);
    }

    pub(crate) fn set_kb_focus_modality(
        &mut self,
        target: FocusTarget,
        w: f32,
        h: f32,
        modality: FocusModality,
    ) {
        self.kb_focus = Some(target);
        self.sync_focus_registry(w, h);
        let action = self.focus_action_id(target);
        self.a11y_surface.focus_action(&action, modality);
        match target {
            FocusTarget::Address => {
                self.focus = Focus::Address;
                self.sync_address();
                self.address.select_all();
            }
            FocusTarget::Search => {
                self.focus = Focus::Search;
                self.search.select_all();
            }
            FocusTarget::Row(vi) => {
                self.focus = Focus::None;
                self.select_click(vi, Modifiers::NONE);
                self.scroll_row_into_view(vi, w, h);
            }
            _ => {
                if matches!(self.focus, Focus::Address | Focus::Search) {
                    self.focus = Focus::None;
                    self.sync_address();
                }
            }
        }
        if std::env::var_os("CRABBY_A11Y_DUMP").is_some() {
            print!("{}", format_a11y_dump(&self.build_a11y_tree(w, h)));
        }
    }

    /// A pointer click landed on `target`: focus follows the
    /// pointer (ring suppressed unless the user enabled the
    /// persistent focus highlight), so the next Tab continues
    /// from the clicked control instead of the top.
    pub(crate) fn note_pointer_focus(&mut self, target: FocusTarget, w: f32, h: f32) {
        self.kb_focus = Some(target);
        self.sync_focus_registry(w, h);
        let action = self.focus_action_id(target);
        self.a11y_surface
            .focus_action(&action, FocusModality::Pointer);
    }

    /// Queue a live-region announcement (status changes screen
    /// readers should speak). The status-bar node is also marked
    /// polite in the published tree, which is what the bridges
    /// diff into Announcement events today.
    pub(crate) fn announce(&mut self, text: impl Into<String>, assertive: bool) {
        let at_ms = self.a11y_clock_ms();
        self.a11y_surface.announce(
            text,
            if assertive {
                LiveRegion::Assertive
            } else {
                LiveRegion::Polite
            },
            at_ms,
        );
    }

    fn a11y_clock_ms(&self) -> u64 {
        self.a11y_started.elapsed().as_millis() as u64
    }

    // ---------- keyboard input aids (sticky / slow / bounce) ----------

    fn modifier_label(m: ui::Modifier) -> &'static str {
        match m {
            ui::Modifier::Shift => "Shift",
            ui::Modifier::Control => "Ctrl",
            ui::Modifier::Alt => "Alt",
            ui::Modifier::Super => "Super",
        }
    }

    /// Arm the companion-text gate for a delivered key: sticky
    /// Ctrl/Alt/Super is a shortcut (drop the text the OS still
    /// emits), sticky Shift alone uppercases it.
    fn arm_text_gate(&mut self, d: &ui::DeliveredKey) {
        if d.sticky_shortcut() {
            self.a11y_drop_text = true;
        } else if d.sticky_applied[0] {
            self.a11y_upper_text = true;
        }
    }

    /// Every platform key-down goes through the aids first.
    /// Returns true to quit (same contract as `on_key`).
    pub(crate) fn on_key_input(
        &mut self,
        key: Key,
        mods: Modifiers,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        let now = self.a11y_clock_ms();
        match self.a11y_surface.process_key_down(key, mods, now) {
            ui::KeyDownOutcome::Deliver(d) => {
                self.arm_text_gate(&d);
                self.on_key(d.key, d.modifiers, w, h, window)
            }
            ui::KeyDownOutcome::Pending => {
                // Slow keys: buffer companion text until the
                // press matures or is cancelled on release.
                self.a11y_buffered_text = Some(Vec::new());
                false
            }
            ui::KeyDownOutcome::Suppressed => {
                if matches!(key, Key::Char(_)) {
                    self.a11y_drop_text = true;
                }
                false
            }
            ui::KeyDownOutcome::ModifierDown(_) => false,
        }
    }

    /// Key release: completes sticky taps, cancels pending slow
    /// keys. Returns true when the UI changed (indicator/text).
    pub(crate) fn on_key_release(&mut self, key: Key) -> bool {
        let now = self.a11y_clock_ms();
        match self.a11y_surface.process_key_up(key, now) {
            ui::KeyUpOutcome::StickyTap(m, state) => {
                let what = match state {
                    ui::StickyState::Latched => "latched for the next key",
                    ui::StickyState::Locked => "locked on",
                    ui::StickyState::Off => "off",
                };
                self.announce(format!("{} {}", Self::modifier_label(m), what), false);
                true
            }
            ui::KeyUpOutcome::PendingCancelled(_) => {
                self.a11y_buffered_text = None;
                true
            }
            ui::KeyUpOutcome::None => false,
        }
    }

    /// Deliver a matured slow key. `Some(quit)` when one fired.
    pub(crate) fn poll_a11y_input(
        &mut self,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> Option<bool> {
        let now = self.a11y_clock_ms();
        let d = self.a11y_surface.poll_input(now)?;
        let buffered = self.a11y_buffered_text.take().unwrap_or_default();
        let quit = self.on_key(d.key, d.modifiers, w, h, window);
        if !d.sticky_shortcut() && !buffered.is_empty() {
            let text: String = buffered.concat();
            let text = if d.sticky_applied[0] {
                text.to_uppercase()
            } else {
                text
            };
            self.on_text(&text);
        }
        Some(quit)
    }

    /// Companion-text gate (see field docs in main.rs).
    pub(crate) fn gate_text(&mut self, s: String) -> Option<String> {
        if let Some(buf) = &mut self.a11y_buffered_text {
            buf.push(s);
            return None;
        }
        if self.a11y_drop_text {
            self.a11y_drop_text = false;
            return None;
        }
        if self.a11y_upper_text {
            self.a11y_upper_text = false;
            return Some(s.to_uppercase());
        }
        Some(s)
    }

    /// Latched/locked modifier pills at the right end of the
    /// status bar (left end in RTL): outlined = latched for the
    /// next key, filled = locked on.
    pub(crate) fn draw_sticky_indicator(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        w: f32,
        sy: f32,
        rtl: bool,
    ) {
        let t = &self.theme;
        let mut labels: Vec<(String, bool)> = Vec::new();
        for m in ui::Modifier::ALL {
            match self.a11y_surface.sticky_state(m) {
                ui::StickyState::Latched => {
                    labels.push((format!("{} latched", Self::modifier_label(m)), false))
                }
                ui::StickyState::Locked => {
                    labels.push((format!("{} locked", Self::modifier_label(m)), true))
                }
                ui::StickyState::Off => {}
            }
        }
        let widths: Vec<f32> = labels
            .iter()
            .map(|(label, _)| text.width(label, 12.0) + 24.0)
            .collect();
        let total: f32 = widths.iter().sum::<f32>() + 8.0 * labels.len().saturating_sub(1) as f32;
        let mut x = if rtl { 16.0 } else { w - 16.0 - total };
        for ((label, locked), pw) in labels.iter().zip(widths) {
            let r = Rect::new(x, sy + 6.0, pw, 22.0);
            if *locked {
                p.rounded_rect(r, 11.0, t.accent);
                text.draw(p, label, x + 12.0, sy + 21.0, 12.0, t.accent_text);
            } else {
                p.rounded_rect(r, 11.0, t.control);
                p.border(r, 11.0, 1.5, t.accent);
                text.draw(p, label, x + 12.0, sy + 21.0, 12.0, t.text);
            }
            x += pw + 8.0;
        }
    }

    pub(crate) fn scroll_row_into_view(&mut self, vi: usize, w: f32, h: f32) {
        let content_h = (h - content_top() - STATUS_H).max(self.row_h());
        let (cols, row_h) = if self.is_grid() && !self.dual {
            (
                grid_cols(self.content_right(w) - self.content_left(w)).max(1),
                self.cell_h(),
            )
        } else {
            (1, self.row_h())
        };
        if !self.dual && !self.tab_ref().group_headers.is_empty() {
            // Grouped list/grid: row tops include header bands.
            let tab = self.tab_ref();
            let (row_top, max_scroll) = if cols > 1 {
                (
                    10.0 + crabby_core::grouped_grid_cell_top(
                        vi,
                        tab.visible.len(),
                        &tab.group_headers,
                        cols,
                        row_h,
                        crate::GROUP_BAND_H,
                    ),
                    (10.0
                        + crabby_core::grouped_grid_content_height(
                            tab.visible.len(),
                            &tab.group_headers,
                            cols,
                            row_h,
                            crate::GROUP_BAND_H,
                        )
                        - content_h)
                        .max(0.0),
                )
            } else {
                (
                    crabby_core::grouped_row_top(
                        vi,
                        &tab.group_headers,
                        row_h,
                        crate::GROUP_BAND_H,
                    ),
                    (crabby_core::grouped_content_height(
                        tab.visible.len(),
                        tab.group_headers.len(),
                        row_h,
                        crate::GROUP_BAND_H,
                    ) - content_h)
                        .max(0.0),
                )
            };
            let mut scroll = tab.scroll.clamp(0.0, max_scroll);
            if row_top < scroll {
                scroll = row_top;
            } else if row_top + row_h > scroll + content_h {
                scroll = row_top + row_h - content_h;
            }
            self.tab().scroll = scroll.clamp(0.0, max_scroll);
            return;
        }
        let vp = Viewport::new(self.tab_ref().visible.len(), cols, row_h, content_h);
        let scroll = vp.ensure_visible(self.tab_ref().scroll, vi);
        self.tab().scroll = scroll;
    }

    /// Activate the keyboard-focused control (Enter / Space).
    /// Returns true when handled.
    pub(crate) fn activate_kb_focus(&mut self, window: &mut dyn Window) -> bool {
        let Some(target) = self.kb_focus else {
            return false;
        };
        match target {
            FocusTarget::Tab(id) => self.activate_tab(id),
            FocusTarget::NewTab => self.new_tab(),
            FocusTarget::TopButton(id) => match id {
                "theme" => self.toggle_theme(),
                "preview" => self.toggle_preview(),
                "dual" => self.toggle_dual(),
                "terminal" => self.toggle_terminal(),
                "settings" => self.open_settings(0),
                "view-list" => self.set_view(ViewMode::List),
                "view-grid" => self.set_view(ViewMode::Grid),
                "view-columns" => self.set_view(ViewMode::Columns),
                "view-gallery" => self.set_view(ViewMode::Gallery),
                _ => {}
            },
            FocusTarget::Nav(i) => match i {
                0 => self.go_history(-1),
                1 => self.go_history(1),
                2 => {
                    if let Some(parent) = self.tab_ref().current.parent().map(|p| p.to_path_buf()) {
                        self.navigate(parent);
                    }
                }
                _ => self.reload(),
            },
            FocusTarget::Address => {
                self.focus = Focus::Address;
                self.sync_address();
                self.address.select_all();
            }
            FocusTarget::Search => {
                self.focus = Focus::Search;
                self.search.select_all();
            }
            FocusTarget::Place(i) => {
                if let Some(place) = self.places.get(i) {
                    let path = place.path.clone();
                    self.navigate(path);
                }
            }
            FocusTarget::Sort(key) => {
                self.click_sort_column(key);
            }
            FocusTarget::ToggleHidden => self.toggle_show_hidden(),
            FocusTarget::Row(_) => return false, // Enter/Space keep list meanings
        }
        let _ = window;
        true
    }

    pub(crate) fn focus_rect(&self, target: FocusTarget, w: f32, h: f32) -> Option<Rect> {
        let rect = match target {
            FocusTarget::Tab(id) => tab_rects(self, w)
                .into_iter()
                .find(|(tid, _, _)| *tid == id)
                .map(|(_, r, _)| r)?,
            FocusTarget::NewTab => new_tab_rect(self, w),
            FocusTarget::TopButton(id) => Self::top_buttons(w)
                .into_iter()
                .find(|(bid, _)| *bid == id)
                .map(|(_, r)| r)?,
            FocusTarget::Nav(i) => nav_rect(i, w),
            FocusTarget::Address => address_rect(w),
            FocusTarget::Search => search_rect(w),
            FocusTarget::Place(i) => {
                let side_top = toolbar_y() + TOOLBAR_H;
                Rect::new(
                    sidebar_x(w) + 10.0,
                    side_top + 48.0 + i as f32 * 42.0,
                    SIDEBAR_W - 20.0,
                    36.0,
                )
            }
            FocusTarget::Sort(key) => {
                let right = self.content_right(w);
                let list_x = self.content_left(w);
                let header_y = toolbar_y() + TOOLBAR_H;
                let span = self
                    .column_spans(list_x, right, i18n::is_rtl())
                    .into_iter()
                    .find(|s| s.column.sort_key() == Some(key))?;
                Rect::new(
                    span.x + 4.0,
                    header_y + 4.0,
                    (span.width - 8.0).max(40.0),
                    HEADER_H - 8.0,
                )
            }
            FocusTarget::ToggleHidden => hidden_rect(self.content_right(w), self.content_left(w)),
            FocusTarget::Row(vi) => return self.row_rect(vi, w, h),
        };
        Some(rect)
    }

    fn row_rect(&self, vi: usize, w: f32, h: f32) -> Option<Rect> {
        let tab = self.tab_ref();
        if vi >= tab.visible.len() {
            return None;
        }
        let top = content_top();
        if self.dual {
            let (a, b) = self.pane_rects(w, h);
            let pane = if self.active_pane == 0 { a } else { b };
            let y = pane.top() + vi as f32 * self.row_h() - tab.scroll;
            Some(Rect::new(
                pane.left() + 4.0,
                y + 2.0,
                pane.width() - 8.0,
                self.row_h() - 4.0,
            ))
        } else if self.view == ViewMode::Gallery {
            return self.gallery_tile_rect(vi, w, h);
        } else if self.is_grid() {
            let cols = grid_cols(self.content_right(w) - self.content_left(w)).max(1);
            let (row, col) = (vi / cols, vi % cols);
            let vis_col = if i18n::is_rtl() { cols - 1 - col } else { col };
            let x = self.content_left(w) + 12.0 + vis_col as f32 * CELL_W;
            let y = top + 10.0 + row as f32 * self.cell_h() - tab.scroll;
            Some(Rect::new(x, y, CELL_W - 10.0, self.cell_h() - 10.0))
        } else {
            let y = top + vi as f32 * self.row_h() - tab.scroll;
            Some(Rect::new(
                self.content_left(w) + 4.0,
                y + 2.0,
                self.content_right(w) - self.content_left(w) - 8.0,
                self.row_h() - 4.0,
            ))
        }
    }

    /// Draw the visible keyboard focus ring (on top of content,
    /// under menus/dialogs which draw after this in `draw`).
    /// Honours focus modality (suppressed after pointer focus,
    /// Windows `:focus-visible` behaviour) and the user's focus
    /// indicator preference (thickness/offset/always-visible
    /// from Settings > Accessibility > Focus highlight).
    pub(crate) fn draw_focus_ring(&self, p: &mut Painter, w: f32, h: f32) {
        let Some(target) = self.kb_focus else { return };
        if self.modal_open() {
            return;
        }
        let indicator = self.a11y_surface.settings.focus_indicator;
        if !indicator.always_visible && self.a11y_surface.modality() == FocusModality::Pointer {
            return;
        }
        let Some(r) = self.focus_rect(target, w, h) else {
            return;
        };
        let ring = indicator.ring_rect(r);
        let radius = indicator.ring_radius(8.0);
        // Clip row rings to the content area so a partially
        // scrolled row does not paint over the header/status bar.
        if matches!(target, FocusTarget::Row(_)) {
            p.push_clip(Rect::new(
                self.content_left(w),
                content_top(),
                self.content_right(w) - self.content_left(w),
                h - content_top() - STATUS_H,
            ));
            p.border(ring, radius, indicator.thickness, self.theme.accent);
            p.pop_clip();
        } else {
            p.border(ring, radius, indicator.thickness, self.theme.accent);
        }
    }

    fn focused(&self, target: FocusTarget) -> bool {
        self.kb_focus == Some(target)
    }

    /// True while a modal overlay owns the keyboard. Tab
    /// traversal and the focus ring must not operate on the
    /// controls underneath it (keyboard audit fix: the ring
    /// painted under dialogs and Tab could move focus behind
    /// them when an overlay did not consume the key).
    pub(crate) fn modal_open(&self) -> bool {
        self.menu.is_some()
            || self.palette.is_some()
            || self.nearby.is_some()
            || self.settings_dlg.is_some()
            || self.properties.is_some()
            || self.confirm_delete.is_some()
            || self.archive.prompt.is_some()
            || self.wizard.is_some()
            || self.compare.is_some()
            || self.name_audit.is_some()
            || self.organize.is_some()
            || self.storage_dlg.is_some()
            || self.links_dlg.is_some()
            || self.journal_dlg.is_some()
            || self.global.is_some()
            || self.tag_dlg.is_some()
            || self.batch.is_some()
            || self.network.dialog.is_some()
            || self.nearby_net.incoming.is_some()
            || self.speed.is_some()
            || self.quicklook
    }

    /// Focus target for a stable action id, when the node is one
    /// of the keyboard-traversable controls.
    fn focus_target_for(&self, action_id: &str) -> Option<FocusTarget> {
        match action_id {
            "tab.new" => Some(FocusTarget::NewTab),
            "nav.back" => Some(FocusTarget::Nav(0)),
            "nav.forward" => Some(FocusTarget::Nav(1)),
            "nav.up" => Some(FocusTarget::Nav(2)),
            "nav.refresh" => Some(FocusTarget::Nav(3)),
            "field.address" => Some(FocusTarget::Address),
            "field.search" => Some(FocusTarget::Search),
            "toggle.hidden" => Some(FocusTarget::ToggleHidden),
            _ => {
                if let Some(id) = action_id.strip_prefix("tab:") {
                    id.parse::<u64>().ok().map(FocusTarget::Tab)
                } else if let Some(id) = action_id.strip_prefix("top:") {
                    Self::top_buttons(0.0)
                        .into_iter()
                        .find(|(bid, _)| *bid == id)
                        .map(|(bid, _)| FocusTarget::TopButton(bid))
                } else if let Some(path) = action_id.strip_prefix("place:") {
                    self.places
                        .iter()
                        .position(|place| place.path.display().to_string() == path)
                        .map(FocusTarget::Place)
                } else if let Some(key) = action_id.strip_prefix("sort:") {
                    SortKey::from_str(key).map(FocusTarget::Sort)
                } else if let Some(path) = action_id.strip_prefix("row:") {
                    let tab = self.tab_ref();
                    tab.visible
                        .iter()
                        .position(|&i| {
                            tab.entries
                                .get(i)
                                .map(|e| e.path.display().to_string() == path)
                                .unwrap_or(false)
                        })
                        .map(FocusTarget::Row)
                } else {
                    None
                }
            }
        }
    }

    /// Apply one assistive-technology command on the UI thread,
    /// routed through the same paths keyboard input uses
    /// (`activate_kb_focus`, `menu_action`, field editing).
    /// Returns true when the command changed something visible.
    pub(crate) fn apply_a11y_command(
        &mut self,
        command: &A11yCommand,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        match command {
            A11yCommand::Activate { action_id } => self.a11y_activate(action_id, w, h, window),
            A11yCommand::Focus { action_id } => match self.focus_target_for(action_id) {
                Some(target) => {
                    self.set_kb_focus_modality(target, w, h, FocusModality::Programmatic);
                    true
                }
                None => false,
            },
            A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                "field.address" => {
                    self.focus = Focus::Address;
                    self.address.set_text(text.clone());
                    true
                }
                "field.search" => {
                    self.focus = Focus::Search;
                    self.search.set_text(text.clone());
                    self.refilter();
                    self.tab().scroll = 0.0;
                    true
                }
                "field.palette" => match &mut self.palette {
                    Some(palette) => {
                        palette.field.set_text(text.clone());
                        palette.sel = 0;
                        true
                    }
                    None => false,
                },
                "field.rename" => match &mut self.rename {
                    Some((_, field)) => {
                        field.set_text(text.clone());
                        true
                    }
                    None => false,
                },
                // The masked prompt buffer: replacement is
                // scrubbed-in like typing and never echoed back
                // (the tree publishes bullets only).
                "field.archive-password" => match &mut self.archive.prompt {
                    Some(prompt) => {
                        prompt.replace(text);
                        true
                    }
                    None => false,
                },
                _ => false,
            },
            A11yCommand::SetTextSelection {
                action_id,
                start,
                end,
            } => {
                let field = match action_id.as_str() {
                    "field.address" => Some(&mut self.address),
                    "field.search" => Some(&mut self.search),
                    "field.palette" => self.palette.as_mut().map(|p| &mut p.field),
                    "field.rename" => self.rename.as_mut().map(|(_, f)| f),
                    _ => None,
                };
                match field {
                    Some(field) => {
                        let text = field.text().to_string();
                        let start_byte = char_to_byte(&text, *start);
                        let end_byte = char_to_byte(&text, *end);
                        field.set_cursor(start_byte, false);
                        field.set_cursor(end_byte, true);
                        true
                    }
                    None => false,
                }
            }
            A11yCommand::SetValue { action_id, value } => {
                if action_id != "list.scroll" {
                    return false;
                }
                let content_h = (h - content_top() - STATUS_H - self.terminal.height()).max(0.0);
                let total = if self.is_grid() && !self.dual {
                    let cols = grid_cols(self.content_right(w) - self.content_left(w)).max(1);
                    (self.tab_ref().visible.len().div_ceil(cols)) as f32 * self.cell_h()
                } else {
                    self.tab_ref().visible.len() as f32 * self.row_h()
                };
                let max_scroll = (total - content_h).max(0.0);
                self.tab().scroll = (value.clamp(0.0, 1.0) as f32) * max_scroll;
                true
            }
            A11yCommand::SelectChild {
                action_id,
                index,
                mode,
            } => {
                // The index addresses the container's children in
                // the published tree (viewport rows for the file
                // list), so resolve it through a fresh tree to the
                // child's stable id, then act on that.
                let tree = self.build_a11y_tree(w, h);
                let child_id = tree
                    .find_by_action_id(action_id)
                    .and_then(|container| container.children.get(*index))
                    .and_then(|child| child.action_id.clone());
                match child_id {
                    Some(child_id) => self.a11y_select_child(&child_id, *mode, w, h, window),
                    None => false,
                }
            }
            A11yCommand::SelectAll { action_id } => {
                if action_id != "list.files" {
                    return false;
                }
                let paths: Vec<PathBuf> = self
                    .tab_ref()
                    .visible
                    .iter()
                    .filter_map(|&i| self.tab_ref().entries.get(i))
                    .map(|e| e.path.clone())
                    .collect();
                self.tab().selected = paths.into_iter().collect();
                true
            }
            A11yCommand::ClearSelection { action_id } => {
                if action_id != "list.files" {
                    return false;
                }
                self.tab().selected.clear();
                self.tab().anchor = None;
                true
            }
        }
    }

    fn a11y_select_child(
        &mut self,
        child_id: &str,
        mode: SelectMode,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        if let Some(path) = child_id.strip_prefix("row:") {
            let vi = match self.focus_target_for(child_id) {
                Some(FocusTarget::Row(vi)) => vi,
                _ => return false,
            };
            let _ = path;
            match mode {
                SelectMode::Replace => {
                    self.select_click(vi, Modifiers::NONE);
                    self.sync_kb_focus_row(vi);
                    self.scroll_row_into_view(vi, w, h);
                }
                SelectMode::Add => {
                    let already = self
                        .visible_entry(vi)
                        .map(|e| self.tab_ref().selected.contains(&e.path))
                        .unwrap_or(false);
                    if !already {
                        self.select_click(
                            vi,
                            Modifiers {
                                ctrl: true,
                                ..Default::default()
                            },
                        );
                    }
                    self.sync_kb_focus_row(vi);
                }
                SelectMode::Remove => {
                    let selected = self
                        .visible_entry(vi)
                        .map(|e| self.tab_ref().selected.contains(&e.path))
                        .unwrap_or(false);
                    if selected {
                        self.select_click(
                            vi,
                            Modifiers {
                                ctrl: true,
                                ..Default::default()
                            },
                        );
                    }
                }
            }
            true
        } else {
            // Tabs/places: selecting is activating.
            self.a11y_activate(child_id, w, h, window)
        }
    }

    fn a11y_activate(&mut self, action_id: &str, w: f32, h: f32, window: &mut dyn Window) -> bool {
        if let Some(id) = action_id.strip_prefix("menu:") {
            if self.menu.is_none() {
                return false;
            }
            self.menu = None;
            self.menu_action(id, window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("idx:") {
            if self.index_dlg.is_none() {
                return false;
            }
            self.index_action(id);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("saved:") {
            if self.saved_dlg.is_none() {
                return false;
            }
            self.saved_action(id);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("clip:") {
            if self.clip_dlg.is_none() {
                return false;
            }
            self.clip_action(id, window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("kbdrag:") {
            if self.kb_drag.is_none() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("dest:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if let Some(dlg) = &mut self.kb_drag {
                    if index < dlg.dests.len() {
                        dlg.selected = index;
                    }
                }
                return true;
            }
            self.kb_drag_action(id);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("cmp:") {
            if self.compare.is_none() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("row:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if let Some(dlg) = &mut self.compare {
                    if index < dlg.visible().len() {
                        dlg.selected = index;
                        dlg.clamp();
                    }
                }
                return true;
            }
            self.compare_action(id, window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("na:") {
            if self.name_audit.is_none() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("row:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if let Some(dlg) = &mut self.name_audit {
                    if index < dlg.rows().len() {
                        dlg.selected = index;
                        dlg.clamp();
                    }
                }
                return true;
            }
            self.name_audit_action(id, window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("sto:") {
            if self.storage_dlg.is_none() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("row:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if let Some(dlg) = &mut self.storage_dlg {
                    if index < dlg.rows.len() {
                        dlg.selected = index;
                    }
                }
                return true;
            }
            self.storage_action(id, window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("lnk:") {
            if self.links_dlg.is_none() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("row:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if let Some(dlg) = &mut self.links_dlg {
                    if index < dlg.rows.len() {
                        dlg.selected = index;
                        dlg.confirm_repoint = false;
                    }
                }
                return true;
            }
            self.links_action(id, window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("jrnl:") {
            if self.journal_dlg.is_none() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("row:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if let Some(dlg) = &mut self.journal_dlg {
                    if index < dlg.rows.len() {
                        dlg.selected = index;
                        dlg.detail_scroll = 0;
                    }
                }
                return true;
            }
            self.journal_action(id, window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("trash:") {
            if self.trash_dlg.is_none() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("row:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if let Some(dlg) = &mut self.trash_dlg {
                    if index < dlg.entries.len() {
                        dlg.selected = index;
                    }
                }
                return true;
            }
            self.trash_action(id);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("ops:") {
            if !self.ops.visible() {
                return false;
            }
            if let Some(index) = id
                .strip_prefix("row:")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if index < self.ops.job_count() {
                    self.ops.select_job(index);
                }
                return true;
            }
            self.ops_action(id);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("prop:") {
            if self.properties.is_none() {
                return false;
            }
            match id {
                "apply" => {
                    // Same path as Enter/Apply button.
                    self.properties_key(Key::Enter, Modifiers::NONE);
                }
                "close" => {
                    self.properties_key(Key::Escape, Modifiers::NONE);
                }
                "copy" => self.copy_properties_text(window),
                "strip" => self.strip_properties_metadata(),
                "preserve" => {
                    if let Some(dlg) = &mut self.properties {
                        dlg.tag_preserve_modified = !dlg.tag_preserve_modified;
                    }
                }
                "cust-restore" => {
                    if let Some(dlg) = &mut self.properties {
                        dlg.cust_restore_defaults();
                    }
                }
                _ => {
                    if let Some(tab) = id
                        .strip_prefix("tab:")
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        if let Some(dlg) = &mut self.properties {
                            if tab < crate::properties::PROP_TABS.len() {
                                dlg.tab = tab;
                            }
                        }
                    } else if let Some(field) = id
                        .strip_prefix("tag:")
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        if let Some(dlg) = &mut self.properties {
                            if field < 8 {
                                dlg.tab = 4;
                                dlg.tag_focus = field;
                            }
                        }
                    } else if let Some(field) = id
                        .strip_prefix("cust:")
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        if let Some(dlg) = &mut self.properties {
                            if field < crate::properties::PROP_CUST_FIELDS.len() {
                                dlg.tab = 5;
                                dlg.cust_focus = field;
                            }
                        }
                    } else {
                        return false;
                    }
                }
            }
            return true;
        }
        if action_id == "preview:copy" {
            self.copy_preview_text(window);
            return true;
        }
        if let Some(id) = action_id.strip_prefix("palette:") {
            if self.palette.is_none() {
                return false;
            }
            self.palette = None;
            self.run_command(id, window);
            return true;
        }
        match action_id {
            "dialog.confirm.confirm" => {
                self.confirm_delete_key(Key::Enter);
                return true;
            }
            "dialog.confirm.cancel" => {
                self.confirm_delete_key(Key::Escape);
                return true;
            }
            "dialog.archive-password.unlock" => {
                self.submit_archive_prompt();
                return true;
            }
            "dialog.archive-password.cancel" => {
                self.cancel_archive_prompt();
                return true;
            }
            _ => {}
        }
        if let Some(path) = action_id.strip_prefix("row:") {
            let entry = self
                .tab_ref()
                .entries
                .iter()
                .find(|e| e.path.display().to_string() == path)
                .cloned();
            return match entry {
                Some(entry) => {
                    if let Some(FocusTarget::Row(vi)) = self.focus_target_for(action_id) {
                        self.select_click(vi, Modifiers::NONE);
                        self.sync_kb_focus_row(vi);
                    }
                    self.open_entry(&entry);
                    true
                }
                None => false,
            };
        }
        if let Some(full) = action_id.strip_prefix("archive-row:") {
            if let Some(session) = &mut self.archive.session {
                if session.selected.contains(full) {
                    session.selected.remove(full);
                } else {
                    session.selected.insert(full.to_string());
                }
                return true;
            }
            return false;
        }
        // Everything else is a keyboard-focusable control:
        // focus it, then activate exactly as Enter/Space would.
        match self.focus_target_for(action_id) {
            Some(target) => {
                self.set_kb_focus(target, w, h);
                if matches!(target, FocusTarget::Row(_)) {
                    true // focusing a row selects it; Enter opens
                } else {
                    self.activate_kb_focus(window)
                }
            }
            None => false,
        }
    }

    /// Rich semantics tree for the current UI state: the bridge
    /// snapshot lifted into `SemanticNode`, enriched with set
    /// position / current markers, keyboard shortcuts and a
    /// polite live region on the status bar. This is what
    /// `build_a11y_tree` publishes and what the audit lints.
    pub(crate) fn build_semantic_tree(&self, w: f32, h: f32) -> SemanticNode {
        let mut root = SemanticNode::from_a11y_node(&self.build_a11y_tree_raw(w, h));
        fn enrich(node: &mut SemanticNode) {
            if node.role == Role::StatusBar {
                node.live = LiveRegion::Polite;
            }
            let shortcut = match node.action_id.as_deref() {
                Some("tab.new") => Some("Ctrl+T"),
                Some("field.address") => Some("Ctrl+L"),
                Some("field.search") => Some("Ctrl+F"),
                Some("nav.refresh") => Some("F5"),
                Some("toggle.hidden") => Some("Ctrl+H"),
                _ => None,
            };
            if let Some(shortcut) = shortcut {
                node.shortcut = Some(shortcut.to_string());
            }
            for child in node.children.iter_mut() {
                enrich(child);
            }
        }
        enrich(&mut root);
        ui::enrich_semantics(&mut root);
        root
    }

    /// Audit the semantics tree (unnamed controls, duplicate
    /// ids, dangling relations). Used by tests and the a11y
    /// dump; production publishing does not pay for it per frame.
    pub(crate) fn audit_a11y_tree(&self, w: f32, h: f32) -> Vec<SemanticIssue> {
        ui::audit_tree(&self.build_semantic_tree(w, h))
    }

    /// Build the accessibility tree from current UI state,
    /// published through the semantics layer so set position,
    /// current markers and shortcuts reach the bridges.
    pub(crate) fn build_a11y_tree(&self, w: f32, h: f32) -> A11yNode {
        let root = self.build_semantic_tree(w, h);
        let mut next_id = 0u64;
        root.to_a11y_node(&mut next_id)
            .unwrap_or_else(|| self.build_a11y_tree_raw(w, h))
    }

    fn build_a11y_tree_raw(&self, w: f32, h: f32) -> A11yNode {
        let mut b = A11yTreeBuilder::new();
        let tab = self.tab_ref();
        let title = format!("CrabbyFiles — {}", tab.current.display());

        // Tabs
        let mut tab_children: Vec<A11yNode> = Vec::new();
        for (id, r, _close) in tab_rects(self, w) {
            let t = self.tabs.tabs().iter().find(|t| t.id == id);
            let name = t.map(|t| t.title.clone()).unwrap_or_default();
            let mut node = b
                .node(Role::Tab, name, r)
                .action_id(format!("tab:{id}"))
                .state(A11yState {
                    selected: self.tabs.active_id() == Some(id),
                    focused: self.focused(FocusTarget::Tab(id)),
                    ..Default::default()
                });
            if t.map(|t| t.pinned).unwrap_or(false) {
                node = node.value(i18n::t("mig.already_pinned"));
            }
            tab_children.push(node);
        }
        tab_children.push(
            b.node(Role::Button, i18n::t("a11y.new_tab"), new_tab_rect(self, w))
                .action_id("tab.new")
                .state(A11yState {
                    focused: self.focused(FocusTarget::NewTab),
                    ..Default::default()
                }),
        );
        let tab_list = b
            .node(
                Role::TabList,
                i18n::t("a11y.tabs"),
                Rect::new(0.0, 0.0, w, TABS_H),
            )
            .action_id("list.tabs")
            .children(tab_children);

        // Toolbar: nav buttons, address, search, window toggles.
        let mut toolbar_children: Vec<A11yNode> = Vec::new();
        for i in 0..4 {
            toolbar_children.push(
                b.node(Role::Button, i18n::t(NAV_NAMES[i]), nav_rect(i, w))
                    .action_id(["nav.back", "nav.forward", "nav.up", "nav.refresh"][i])
                    .state(A11yState {
                        disabled: !self.nav_enabled(i),
                        focused: self.focused(FocusTarget::Nav(i)),
                        ..Default::default()
                    }),
            );
        }
        toolbar_children.push(
            b.node(Role::TextField, i18n::t("a11y.address"), address_rect(w))
                .value(if self.focus == Focus::Address {
                    self.address.text().to_string()
                } else {
                    tab.current.display().to_string()
                })
                .action_id("field.address")
                .text_selection(
                    field_selection(&self.address).0,
                    field_selection(&self.address).1,
                )
                .state(A11yState {
                    focused: self.focus == Focus::Address || self.focused(FocusTarget::Address),
                    ..Default::default()
                }),
        );
        toolbar_children.push(
            b.node(
                Role::TextField,
                i18n::t("a11y.search_folder"),
                search_rect(w),
            )
            .value(self.search.text().to_string())
            .action_id("field.search")
            .text_selection(
                field_selection(&self.search).0,
                field_selection(&self.search).1,
            )
            .state(A11yState {
                focused: self.focus == Focus::Search || self.focused(FocusTarget::Search),
                ..Default::default()
            }),
        );
        for (id, r) in Self::top_buttons(w) {
            // Toggle buttons for on/off panes, radio buttons for the
            // mutually exclusive view modes, plain button for Settings
            // (it opens a dialog; it is not a checked state). These
            // were all announced as check boxes before.
            let role = match id {
                "settings" => Role::Button,
                "view-list" | "view-grid" | "view-columns" | "view-gallery" => Role::RadioButton,
                _ => Role::ToggleButton,
            };
            let (name, checked) = match id {
                "theme" => (i18n::t("a11y.dark_theme"), self.theme.is_dark()),
                "preview" => (i18n::t("a11y.preview_pane"), self.preview_open),
                "dual" => (i18n::t("a11y.dual_pane"), self.dual),
                "terminal" => (i18n::t("term.title"), self.terminal.open),
                "settings" => (i18n::t("settings.title"), self.settings_dlg.is_some()),
                "view-list" => (i18n::t("menu.list_view"), self.view == ViewMode::List),
                "view-grid" => (i18n::t("menu.grid_view"), self.view == ViewMode::Grid),
                "view-columns" => (i18n::t("menu.column_view"), self.view == ViewMode::Columns),
                _ => (i18n::t("menu.gallery_view"), self.view == ViewMode::Gallery),
            };
            toolbar_children.push(b.node(role, name, r).action_id(format!("top:{id}")).state(
                A11yState {
                    checked: role != Role::Button && checked,
                    focused: self.focused(FocusTarget::TopButton(id)),
                    ..Default::default()
                },
            ));
        }
        let toolbar = b
            .node(
                Role::Toolbar,
                i18n::t("a11y.toolbar"),
                Rect::new(0.0, toolbar_y(), w, TOOLBAR_H),
            )
            .children(toolbar_children);

        // Sidebar places
        let side_top = toolbar_y() + TOOLBAR_H;
        let place_children: Vec<A11yNode> = self
            .places
            .iter()
            .enumerate()
            .map(|(i, place)| {
                let r = self
                    .focus_rect(FocusTarget::Place(i), w, h)
                    .unwrap_or(Rect::ZERO);
                b.node(Role::ListItem, place.label.clone(), r)
                    .action_id(format!("place:{}", place.path.display()))
                    .value(place.path.display().to_string())
                    .state(A11yState {
                        selected: place.path == tab.current,
                        focused: self.focused(FocusTarget::Place(i)),
                        ..Default::default()
                    })
            })
            .collect();
        let sidebar = b
            .node(
                Role::List,
                i18n::t("sidebar.quick_access"),
                Rect::new(sidebar_x(w), side_top, SIDEBAR_W, h - side_top - STATUS_H),
            )
            .action_id("list.places")
            .children(place_children);

        // Column header + view toggles
        let mut header_children: Vec<A11yNode> = Vec::new();
        if self.view == ViewMode::List && !self.dual {
            for (column, _) in self.detail_columns.columns().to_vec() {
                let Some(key) = column.sort_key() else {
                    continue;
                };
                let label = Self::column_label(column);
                let name = if self.primary_sort().0 == key {
                    i18n::tf(
                        "a11y.sort_by_dir",
                        &[
                            ("label", &label),
                            (
                                "direction",
                                &i18n::t(if self.primary_sort().1 {
                                    "a11y.ascending"
                                } else {
                                    "a11y.descending"
                                }),
                            ),
                        ],
                    )
                } else {
                    i18n::tf("a11y.sort_by", &[("label", &label)])
                };
                let r = self
                    .focus_rect(FocusTarget::Sort(key), w, h)
                    .unwrap_or(Rect::ZERO);
                header_children.push(
                    b.node(Role::Button, name, r)
                        .action_id(format!(
                            "sort:{}",
                            match key {
                                SortKey::Name => "name",
                                SortKey::Type => "type",
                                SortKey::Size => "size",
                                SortKey::Modified => "modified",
                                SortKey::Extension => "extension",
                            }
                        ))
                        .state(A11yState {
                            selected: self.primary_sort().0 == key,
                            focused: self.focused(FocusTarget::Sort(key)),
                            ..Default::default()
                        }),
                );
            }
        }
        let hidden_btn = hidden_rect(self.content_right(w), self.content_left(w));
        header_children.push(
            b.node(Role::CheckBox, i18n::t("a11y.show_hidden"), hidden_btn)
                .action_id("toggle.hidden")
                .state(A11yState {
                    checked: self.show_hidden,
                    focused: self.focused(FocusTarget::ToggleHidden),
                    ..Default::default()
                }),
        );
        let header = b
            .node(
                Role::Group,
                i18n::t("a11y.column_header"),
                Rect::new(
                    self.content_left(w),
                    side_top,
                    self.content_right(w) - self.content_left(w),
                    HEADER_H,
                ),
            )
            .children(header_children);

        // File rows: viewport rows (virtualized), plus the focused row
        // if it is scrolled out of view.
        let content_h = (h - content_top() - STATUS_H - self.terminal.height()).max(0.0);
        let mut row_indices: Vec<usize> = Vec::new();
        if self.is_grid() && !self.dual {
            let cols = grid_cols(self.content_right(w) - self.content_left(w)).max(1);
            let first_row = (tab.scroll / self.cell_h()).floor().max(0.0) as usize;
            let rows = (content_h / self.cell_h()).ceil() as usize + 1;
            for vi in first_row * cols..((first_row + rows) * cols).min(tab.visible.len()) {
                row_indices.push(vi);
            }
        } else {
            let first = (tab.scroll / self.row_h()).floor().max(0.0) as usize;
            let count = (content_h / self.row_h()).ceil() as usize + 1;
            for vi in first..(first + count).min(tab.visible.len()) {
                row_indices.push(vi);
            }
        }
        if let Some(FocusTarget::Row(vi)) = self.kb_focus {
            if vi < tab.visible.len() && !row_indices.contains(&vi) {
                row_indices.push(vi);
                row_indices.sort_unstable();
            }
        }
        let row_children: Vec<A11yNode> = row_indices
            .iter()
            .filter_map(|&vi| {
                let entry = self.visible_entry(vi)?;
                let value = if entry.is_dir {
                    i18n::t("kind.folder")
                } else {
                    format!(
                        "{}, {}",
                        i18n::kind_label(entry.kind),
                        i18n::fmt_size(entry.size)
                    )
                };
                let r = self.row_rect(vi, w, h).unwrap_or(Rect::ZERO);
                Some(
                    b.node(Role::ListItem, entry.name.clone(), r)
                        .action_id(format!("row:{}", entry.path.display()))
                        .value(value)
                        .state(A11yState {
                            selected: tab.selected.contains(&entry.path),
                            focused: self.focused(FocusTarget::Row(vi)),
                            ..Default::default()
                        }),
                )
            })
            .collect();
        // Archive virtual folder replaces the file list when open.
        let (row_children, list_label) = if let Some(session) = &self.archive.session {
            let first = (session.scroll / self.row_h()).floor().max(0.0) as usize;
            let count = (content_h / self.row_h()).ceil() as usize + 1;
            let children: Vec<A11yNode> = (first..(first + count).min(session.rows.len()))
                .map(|i| {
                    let row = &session.rows[i];
                    let value = if row.is_dir {
                        i18n::tf(
                            "a11y.folder_items",
                            &[("count", &i18n::fmt_int(row.count as i64))],
                        )
                    } else {
                        i18n::fmt_size(row.size)
                    };
                    let r = Rect::new(
                        self.content_left(w),
                        content_top() + i as f32 * self.row_h() - session.scroll,
                        self.content_right(w) - self.content_left(w),
                        self.row_h(),
                    );
                    b.node(
                        Role::ListItem,
                        if session.search.is_some() {
                            row.full.clone()
                        } else {
                            row.name.clone()
                        },
                        r,
                    )
                    .action_id(format!("archive-row:{}", row.full))
                    .value(value)
                    .state(A11yState {
                        selected: session.selected.contains(&row.full),
                        ..Default::default()
                    })
                })
                .collect();
            (
                children,
                match &session.search {
                    Some(search) => i18n::tf(
                        "archive.search_header",
                        &[
                            ("name", &session.display),
                            ("query", &search.query),
                            ("count", &i18n::fmt_int(search.total as i64)),
                        ],
                    ),
                    None => i18n::tf(
                        "a11y.files_in_archive",
                        &[("name", &session.display), ("dir", &session.dir)],
                    ),
                },
            )
        } else {
            (
                row_children,
                i18n::tf(
                    "a11y.files_in",
                    &[("path", &tab.current.display().to_string())],
                ),
            )
        };
        let list = b
            .node(
                Role::List,
                list_label,
                Rect::new(
                    self.content_left(w),
                    content_top(),
                    self.content_right(w) - self.content_left(w),
                    content_h,
                ),
            )
            .action_id("list.files")
            .state(A11yState {
                multi_selectable: true,
                ..Default::default()
            })
            .children(row_children);

        let status = b
            .node(
                Role::StatusBar,
                format!(
                    "{}{}",
                    i18n::tf(
                        "a11y.shown_status",
                        &[
                            ("count", &i18n::fmt_int(tab.visible.len() as i64)),
                            ("status", &tab.status),
                        ],
                    ),
                    if tab.selected.is_empty() {
                        String::new()
                    } else {
                        i18n::tf(
                            "org.shelf_selected",
                            &[("count", &i18n::fmt_int(tab.selected.len() as i64))],
                        )
                    }
                ),
                Rect::new(0.0, h - STATUS_H, w, STATUS_H),
            )
            .value(tab.current.display().to_string());

        let mut children = vec![tab_list, toolbar, sidebar, header, list];
        if self.preview_open
            && w > 920.0
            && !matches!(self.view, ViewMode::Columns | ViewMode::Gallery)
        {
            let preview_rect = Rect::new(
                w - features::PREVIEW_W,
                side_top,
                features::PREVIEW_W,
                h - side_top - STATUS_H,
            );
            let mut preview_node = b
                .node(Role::Group, i18n::t("a11y.preview"), preview_rect)
                .children(vec![b
                    .node(
                        Role::Button,
                        i18n::t("cmd.copy_preview"),
                        Rect::new(
                            preview_rect.left() + 18.0,
                            preview_rect.bottom() - 64.0,
                            170.0,
                            32.0,
                        ),
                    )
                    .action_id("preview:copy")]);
            if let Some(text) = self.preview_text() {
                // Cap the AT value; handler line first.
                let capped: String = text.chars().take(2000).collect();
                preview_node = preview_node.value(capped);
            }
            children.push(preview_node);
        }
        if let Some(dlg) = &self.settings_dlg {
            children.push(
                b.node(
                    Role::Dialog,
                    i18n::tf(
                        "a11y.settings_section",
                        &[("section", &crate::settings::section_label(dlg.section))],
                    ),
                    Rect::new((w - 880.0) / 2.0, (h - 620.0) / 2.0, 880.0, 620.0),
                )
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                }),
            );
        }
        if let Some(dlg) = &self.wizard {
            children.push(
                b.node(
                    Role::Dialog,
                    i18n::tf(
                        "a11y.migration_step",
                        &[
                            ("step", &i18n::fmt_int((dlg.step + 1) as i64)),
                            (
                                "total",
                                &i18n::fmt_int(crate::migration::WIZARD_STEPS.len() as i64),
                            ),
                            ("name", &i18n::t(crate::migration::WIZARD_STEPS[dlg.step])),
                        ],
                    ),
                    crate::migration::modal_rect(w, h),
                )
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                }),
            );
        }
        if let Some(dlg) = &self.compare {
            let r = Self::cmp_modal_rect(w, h);
            let mut cmp_children: Vec<A11yNode> = Vec::new();
            let visible = dlg.visible();
            for vis in 0..8 {
                let row = dlg.scroll + vis;
                let Some(entry) = visible.get(row) else { break };
                cmp_children.push(
                    b.node(
                        Role::ListItem,
                        format!("{} {}", entry.status.label(), entry.rel),
                        Self::cmp_row_rect(w, h, vis),
                    )
                    .action_id(format!("cmp:row:{row}"))
                    .state(A11yState {
                        selected: row == dlg.selected,
                        focused: row == dlg.selected,
                        ..Default::default()
                    }),
                );
            }
            for id in crate::compare_depth::CMP_BUTTONS
                .iter()
                .chain(["mode", "hash"].iter())
            {
                let label = match *id {
                    "mode" => self.cmp_mode_label(),
                    "hash" => self.cmp_hash_label(),
                    other => self.compare_button_label(other),
                };
                cmp_children.push(
                    b.node(Role::Button, label, self.cmp_button_rect(w, h, id))
                        .action_id(format!("cmp:{id}")),
                );
            }
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.compare"), r)
                    .value(dlg.status.clone())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(cmp_children),
            );
        }
        if let Some(dlg) = &self.name_audit {
            let r = Self::cmp_modal_rect(w, h);
            let mut na_children: Vec<A11yNode> = Vec::new();
            let rows = dlg.rows();
            for vis in 0..10 {
                let row = dlg.scroll + vis;
                let Some(entry) = rows.get(row) else { break };
                na_children.push(
                    b.node(
                        Role::ListItem,
                        format!(
                            "{} {} {}",
                            entry.name,
                            entry.tags.join(", "),
                            entry.suggestion.as_deref().unwrap_or("")
                        ),
                        Self::na_row_rect(w, h, vis),
                    )
                    .action_id(format!("na:row:{row}"))
                    .state(A11yState {
                        selected: row == dlg.selected,
                        focused: row == dlg.selected,
                        ..Default::default()
                    }),
                );
            }
            for id in crate::compare_depth::NA_BUTTONS
                .iter()
                .chain(["filter"].iter())
            {
                na_children.push(
                    b.node(
                        Role::Button,
                        self.name_audit_button_label(id),
                        self.na_button_rect(w, h, id),
                    )
                    .action_id(format!("na:{id}")),
                );
            }
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.name_audit"), r)
                    .value(dlg.status.clone())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(na_children),
            );
        }
        if self.organize.is_some() {
            children.push(
                b.node(
                    Role::Dialog,
                    i18n::t("a11y.organize"),
                    crate::migration::modal_rect(w, h),
                )
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                }),
            );
        }
        if let Some(dlg) = &self.storage_dlg {
            let r = crate::migration::modal_rect(w, h);
            let mut sto_children: Vec<A11yNode> = Vec::new();
            for vis in 0..9 {
                let row = dlg.scroll + vis;
                let Some(entry) = dlg.rows.get(row) else {
                    break;
                };
                sto_children.push(
                    b.node(
                        Role::ListItem,
                        format!("{} {}", entry.label, entry.detail),
                        Self::sto_row_rect(w, h, vis),
                    )
                    .action_id(format!("sto:row:{row}"))
                    .state(A11yState {
                        selected: row == dlg.selected,
                        focused: row == dlg.selected,
                        ..Default::default()
                    }),
                );
            }
            for id in crate::tools_depth::STO_BUTTONS {
                sto_children.push(
                    b.node(
                        Role::Button,
                        self.storage_button_label(id),
                        self.sto_button_rect(w, h, id),
                    )
                    .action_id(format!("sto:{id}")),
                );
            }
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.storage"), r)
                    .value(dlg.status.clone())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(sto_children),
            );
        }
        if let Some(dlg) = &self.links_dlg {
            let r = crate::migration::modal_rect(w, h);
            let mut lnk_children: Vec<A11yNode> = Vec::new();
            for vis in 0..9 {
                let row = dlg.scroll + vis;
                let Some(entry) = dlg.rows.get(row) else {
                    break;
                };
                lnk_children.push(
                    b.node(
                        Role::ListItem,
                        format!("{} {}", entry.label, entry.detail),
                        Self::lnk_row_rect(w, h, vis),
                    )
                    .action_id(format!("lnk:row:{row}"))
                    .state(A11yState {
                        selected: row == dlg.selected,
                        focused: row == dlg.selected,
                        ..Default::default()
                    }),
                );
            }
            for id in crate::tools_depth::LNK_BUTTONS {
                lnk_children.push(
                    b.node(
                        Role::Button,
                        self.links_button_label(id),
                        self.lnk_button_rect(w, h, id),
                    )
                    .action_id(format!("lnk:{id}")),
                );
            }
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.links"), r)
                    .value(dlg.status.clone())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(lnk_children),
            );
        }
        if let Some(dlg) = &self.journal_dlg {
            let r = crate::migration::modal_rect(w, h);
            let mut jrnl_children: Vec<A11yNode> = Vec::new();
            for (vis, (index, label)) in self.journal_a11y_rows().into_iter().enumerate() {
                jrnl_children.push(
                    b.node(Role::ListItem, label, Self::jrnl_row_rect(w, h, vis))
                        .action_id(format!("jrnl:row:{index}"))
                        .state(A11yState {
                            selected: index == dlg.selected,
                            focused: index == dlg.selected,
                            ..Default::default()
                        }),
                );
            }
            for id in crate::journal_depth::JRNL_BUTTONS {
                jrnl_children.push(
                    b.node(
                        Role::Button,
                        self.journal_button_label(id),
                        self.jrnl_button_rect(w, h, id),
                    )
                    .action_id(format!("jrnl:{id}")),
                );
            }
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.journal"), r)
                    .value(dlg.status.clone())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(jrnl_children),
            );
        }
        if let Some(dlg) = &self.properties {
            let r = crate::properties::prop_rect(w, h);
            let mut prop_children: Vec<A11yNode> = Vec::new();
            for (i, label) in crate::properties::PROP_TABS.iter().enumerate() {
                prop_children.push(
                    b.node(
                        Role::Tab,
                        i18n::t(label),
                        crate::properties::prop_tab_rect(r, i),
                    )
                    .action_id(format!("prop:tab:{i}"))
                    .state(A11yState {
                        selected: dlg.tab == i,
                        focused: dlg.tab == i,
                        ..Default::default()
                    }),
                );
            }
            if dlg.tab == 4 {
                for (i, field) in crate::properties::PROP_TAG_FIELDS.iter().enumerate() {
                    let value = dlg
                        .tag_fields
                        .get(i)
                        .map(|f| f.text().to_string())
                        .unwrap_or_default();
                    prop_children.push(
                        b.node(
                            Role::TextField,
                            crate::properties::prop_tag_label(*field),
                            crate::properties::prop_tag_rect(r, i),
                        )
                        .value(value)
                        .action_id(format!("prop:tag:{i}"))
                        .state(A11yState {
                            focused: dlg.tag_focus == i,
                            ..Default::default()
                        }),
                    );
                }
                prop_children.push(
                    b.node(
                        Role::CheckBox,
                        i18n::t("prop.meta_preserve"),
                        crate::properties::prop_meta_preserve_rect(r),
                    )
                    .action_id("prop:preserve")
                    .state(A11yState {
                        checked: dlg.tag_preserve_modified,
                        ..Default::default()
                    }),
                );
                prop_children.push(
                    b.node(
                        Role::Button,
                        i18n::t("prop.meta_copy"),
                        crate::properties::prop_meta_copy_rect(r),
                    )
                    .action_id("prop:copy"),
                );
                prop_children.push(
                    b.node(
                        Role::Button,
                        i18n::t("prop.meta_strip"),
                        crate::properties::prop_meta_strip_rect(r),
                    )
                    .action_id("prop:strip")
                    .state(A11yState {
                        checked: dlg.tag_strip_confirm,
                        ..Default::default()
                    }),
                );
            }
            if dlg.tab == 5 && dlg.cust_editable() {
                for (i, label) in crate::properties::PROP_CUST_FIELDS.iter().enumerate() {
                    let value = dlg
                        .cust_fields
                        .get(i)
                        .map(|f| f.text().to_string())
                        .unwrap_or_default();
                    prop_children.push(
                        b.node(
                            Role::TextField,
                            i18n::t(label),
                            crate::properties::prop_cust_rect(r, i),
                        )
                        .value(value)
                        .action_id(format!("prop:cust:{i}"))
                        .state(A11yState {
                            focused: dlg.cust_focus == i,
                            ..Default::default()
                        }),
                    );
                }
                prop_children.push(
                    b.node(
                        Role::Button,
                        i18n::t("prop.cust_restore"),
                        crate::properties::prop_cust_restore_rect(r),
                    )
                    .action_id("prop:cust-restore"),
                );
            }
            prop_children.push(
                b.node(
                    Role::Button,
                    i18n::t("common.apply"),
                    crate::properties::prop_apply_rect(r),
                )
                .action_id("prop:apply")
                .state(A11yState {
                    disabled: !dlg.dirty(),
                    ..Default::default()
                }),
            );
            prop_children.push(
                b.node(
                    Role::Button,
                    i18n::t("common.close"),
                    crate::properties::prop_close_rect(r),
                )
                .action_id("prop:close"),
            );
            let mut node = b
                .node(
                    Role::Dialog,
                    i18n::tf(
                        "a11y.properties_tab",
                        &[
                            ("tab", &i18n::t(crate::properties::PROP_TABS[dlg.tab])),
                            ("name", &dlg.orig_name),
                        ],
                    ),
                    r,
                )
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                })
                .children(prop_children);
            if !dlg.status.is_empty() {
                node = node.value(dlg.status.clone());
            }
            children.push(node);
        }
        if let Some(paths) = &self.confirm_delete {
            let (bw, bh) = (460.0f32.min(w - 32.0), 210.0);
            let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
            let (cancel, confirm) = Self::confirm_rects(r);
            let title = if paths.len() == 1 {
                i18n::tf(
                    "dialog.trash_one",
                    &[(
                        "name",
                        &paths[0]
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    )],
                )
            } else {
                i18n::tf(
                    "dialog.trash_many",
                    &[("count", &i18n::fmt_int(paths.len() as i64))],
                )
            };
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.confirm_trash"), r)
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(vec![
                        b.node(
                            Role::Label,
                            title,
                            Rect::new(r.left() + 24.0, r.top() + 24.0, bw - 48.0, 24.0),
                        ),
                        b.node(
                            Role::Label,
                            i18n::t("dialog.trash_restore"),
                            Rect::new(r.left() + 24.0, r.top() + 56.0, bw - 48.0, 20.0),
                        ),
                        b.node(Role::Button, i18n::t("dialog.cancel"), cancel)
                            .action_id("dialog.confirm.cancel"),
                        // Enter confirms, Esc cancels (confirm_delete_key),
                        // so the confirm button is the default/focused one.
                        b.node(Role::Button, i18n::t("dialog.move_to_trash"), confirm)
                            .action_id("dialog.confirm.confirm")
                            .state(A11yState {
                                focused: true,
                                ..Default::default()
                            }),
                    ]),
            );
        }
        if let Some(prompt) = &self.archive.prompt {
            let (r, field, unlock, cancel) =
                Self::archive_prompt_rects(w, h, prompt.error().is_some());
            let mut dialog_children = vec![
                b.node(
                    Role::Label,
                    prompt.detail.clone(),
                    Rect::new(r.left() + 24.0, r.top() + 52.0, r.width() - 48.0, 20.0),
                ),
                b.node(Role::TextField, i18n::t("common.password"), field)
                    .action_id("field.archive-password")
                    .value(prompt.masked())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    }),
                b.node(Role::Button, i18n::t("dialog.cancel"), cancel)
                    .action_id("dialog.archive-password.cancel"),
                b.node(Role::Button, i18n::t("archive.password_unlock"), unlock)
                    .action_id("dialog.archive-password.unlock"),
            ];
            if let Some(error) = prompt.error() {
                dialog_children.insert(
                    2,
                    b.node(
                        Role::Label,
                        error.to_string(),
                        Rect::new(
                            r.left() + 24.0,
                            field.bottom() + 8.0,
                            r.width() - 48.0,
                            20.0,
                        ),
                    ),
                );
            }
            children.push(
                b.node(Role::Dialog, prompt.title.clone(), r)
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(dialog_children),
            );
        }
        if self.nearby.is_some() {
            children.push(
                b.node(
                    Role::Dialog,
                    i18n::t("a11y.share_nearby"),
                    Rect::new((w - 560.0) / 2.0, (h - 380.0) / 2.0, 560.0, 380.0),
                )
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                }),
            );
        }
        if self.global.is_some() {
            children.push(
                b.node(
                    Role::Dialog,
                    i18n::t("a11y.search_everywhere"),
                    Rect::new((w - 880.0) / 2.0, (h - 600.0) / 2.0, 880.0, 600.0),
                )
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                }),
            );
        }
        if self.nearby_net.incoming.is_some() {
            children.push(
                b.node(
                    Role::Dialog,
                    i18n::t("a11y.incoming"),
                    Rect::new((w - 520.0) / 2.0, (h - 340.0) / 2.0, 520.0, 340.0),
                )
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                }),
            );
        }
        if self.terminal.open {
            children.push(
                b.node(
                    Role::TextField,
                    i18n::t("term.title"),
                    self.terminal_rect(w, h),
                )
                .value(self.terminal.status.clone())
                .state(A11yState {
                    focused: self.terminal.focused,
                    ..Default::default()
                }),
            );
        }
        // Breadcrumb-overflow dropdown: dialog + selectable
        // parent-folder rows, mirroring the keyboard selection.
        if let Some(overflow) = &self.crumb_overflow {
            let r = overflow.rect(w);
            let start = overflow.window_start();
            let rows: Vec<_> = overflow
                .items
                .iter()
                .enumerate()
                .skip(start)
                .take(crate::explorer_depth::CRUMB_MAX_ROWS)
                .map(|(i, path)| {
                    b.node(
                        Role::ListItem,
                        path.display().to_string(),
                        Rect::new(
                            r.left() + 8.0,
                            r.top() + 46.0 + (i - start) as f32 * 40.0,
                            r.width() - 16.0,
                            38.0,
                        ),
                    )
                    .action_id(format!("crumb:{i}"))
                    .state(A11yState {
                        selected: i == overflow.selected,
                        focused: i == overflow.selected,
                        ..Default::default()
                    })
                })
                .collect();
            children.push(
                b.node(Role::Dialog, i18n::t("crumb.parent_folders"), r)
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(rows),
            );
        }
        // Context menu: previously absent from the tree entirely,
        // so AT users got no announcement when it opened.
        if let Some(menu) = &self.menu {
            children.push(menu_a11y_node(&mut b, menu));
        }
        // Index/cache manager: dialog + action buttons.
        if self.index_dlg.is_some() {
            let r = Self::index_rect(w, h);
            let buttons: Vec<_> = crate::index_ui::BUTTONS
                .iter()
                .enumerate()
                .map(|(i, id)| {
                    b.node(
                        Role::Button,
                        self.index_button_label(id),
                        Self::index_button_rect(r, i),
                    )
                    .action_id(format!("idx:{id}"))
                })
                .collect();
            children.push(
                b.node(Role::Dialog, i18n::t("idx.title"), r)
                    .value(self.index_status.clone())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(buttons),
            );
        }
        // Saved-search manager: dialog + collection rows + buttons.
        if self.saved_dlg.is_some() {
            let r = Self::saved_rect(w, h);
            let mut saved_children: Vec<_> = self
                .library
                .collections
                .iter()
                .take(6)
                .enumerate()
                .map(|(i, c)| {
                    b.node(
                        Role::ListItem,
                        c.name.clone(),
                        Rect::new(
                            r.left() + 16.0,
                            r.top() + 96.0 + i as f32 * 52.0,
                            r.width() - 32.0,
                            48.0,
                        ),
                    )
                    .value(c.query.clone())
                })
                .collect();
            for (i, id) in crate::saved_search_ui::BUTTONS.iter().enumerate() {
                saved_children.push(
                    b.node(
                        Role::Button,
                        Self::saved_button_label(id),
                        Self::saved_button_rect(r, i),
                    )
                    .action_id(format!("saved:{id}")),
                );
            }
            children.push(
                b.node(Role::Dialog, i18n::t("saved.title"), r)
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(saved_children),
            );
        }

        // Trash browser: filter field + rows + action buttons.
        if let Some(dlg) = &self.trash_dlg {
            let r = Self::trash_rect(dlg, w, h);
            let mut trash_children: Vec<A11yNode> = vec![b
                .node(
                    Role::TextField,
                    i18n::t("trashui.search_ph"),
                    Self::trash_search_rect(r),
                )
                .value(dlg.query.text().to_string())
                .action_id("trash:search")
                .state(A11yState {
                    focused: dlg.search_focus,
                    ..Default::default()
                })];
            for visible in 0..6 {
                let row = dlg.scroll + visible;
                let Some(entry) = dlg.entries.get(row) else {
                    break;
                };
                trash_children.push(
                    b.node(
                        Role::ListItem,
                        entry.item.original_name(),
                        Self::trash_row_rect(r, visible),
                    )
                    .value(format!(
                        "{} \u{00b7} {}",
                        entry.item.original_path.display(),
                        i18n::fmt_size(entry.size.bytes)
                    ))
                    .action_id(format!("trash:row:{row}"))
                    .state(A11yState {
                        selected: row == dlg.selected,
                        focused: row == dlg.selected && !dlg.search_focus,
                        ..Default::default()
                    }),
                );
            }
            for (i, id) in crate::trash_ui::TRASH_BUTTONS.iter().enumerate() {
                trash_children.push(
                    b.node(
                        Role::Button,
                        self.trash_button_label(id),
                        Self::trash_button_rect(r, i),
                    )
                    .action_id(format!("trash:{id}")),
                );
            }
            trash_children.push(
                b.node(
                    Role::Button,
                    i18n::t("trashui.health"),
                    Rect::new(r.left() + 24.0, r.bottom() - 40.0, 160.0, 28.0),
                )
                .action_id("trash:health"),
            );
            let mut node = b
                .node(Role::Dialog, i18n::t("a11y.trash"), r)
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                })
                .children(trash_children);
            if !dlg.note.is_empty() {
                node = node.value(dlg.note.clone());
            }
            children.push(node);
        }
        // Transfer queue: job rows + footer actions.
        if self.ops.visible() {
            let r = self.ops_dialog_rect(w, h);
            let mut ops_children: Vec<A11yNode> = Vec::new();
            for (i, (desc, value, selected)) in self.ops_job_rows().into_iter().enumerate() {
                ops_children.push(
                    b.node(
                        Role::ListItem,
                        desc,
                        Rect::new(
                            r.left() + 14.0,
                            r.top() + 78.0 + i as f32 * 92.0,
                            r.width() - 28.0,
                            88.0,
                        ),
                    )
                    .value(value)
                    .action_id(format!("ops:row:{i}"))
                    .state(A11yState {
                        selected,
                        focused: selected,
                        ..Default::default()
                    }),
                );
            }
            let (retry, clear, close) = Self::ops_footer_rects(r);
            for (id, label, rect) in [
                ("pause", i18n::t("common.pause"), retry),
                ("retry", i18n::t("ops.retry"), retry),
                ("clear", i18n::t("ops.clear_finished"), clear),
                ("close", i18n::t("common.close"), close),
            ] {
                // Pause shares the retry rect slot in the tree only
                // as an action; geometry duplicates are avoided by
                // giving pause the selected row's button area.
                let rect = if id == "pause" {
                    Rect::new(r.right() - 220.0, r.top() + 84.0, 92.0, 32.0)
                } else {
                    rect
                };
                ops_children.push(
                    b.node(Role::Button, label, rect)
                        .action_id(format!("ops:{id}")),
                );
            }
            ops_children.push(
                b.node(
                    Role::Button,
                    i18n::t("common.cancel"),
                    Rect::new(r.right() - 120.0, r.top() + 84.0, 92.0, 32.0),
                )
                .action_id("ops:cancel"),
            );
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.ops"), r)
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(ops_children),
            );
        }
        // Clipboard inspector.
        if self.clip_dlg.is_some() {
            let r = Self::clip_rect(w, h);
            let buttons: Vec<_> = crate::depth_ui::CLIP_BUTTONS
                .iter()
                .enumerate()
                .map(|(i, id)| {
                    b.node(
                        Role::Button,
                        Self::clip_button_label(id),
                        Self::clip_button_rect(r, i),
                    )
                    .action_id(format!("clip:{id}"))
                })
                .collect();
            let mut node = b
                .node(Role::Dialog, i18n::t("a11y.clipboard"), r)
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                })
                .children(buttons);
            if let Some((paths, effect)) = &self.last_clipboard {
                node = node.value(format!(
                    "{effect:?} \u{00b7} {}",
                    paths
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            children.push(node);
        }
        // Keyboard drag: destination rows + effect/drop/close.
        if let Some(dlg) = &self.kb_drag {
            let r = Self::kb_drag_rect(w, h);
            let mut drag_children: Vec<A11yNode> = Vec::new();
            for visible in 0..7 {
                let row = dlg.scroll + visible;
                let Some(dest) = dlg.dests.get(row) else {
                    break;
                };
                drag_children.push(
                    b.node(
                        Role::ListItem,
                        dest.display().to_string(),
                        Self::kb_drag_row_rect(r, visible),
                    )
                    .action_id(format!("kbdrag:dest:{row}"))
                    .state(A11yState {
                        selected: row == dlg.selected,
                        focused: row == dlg.selected,
                        ..Default::default()
                    }),
                );
            }
            for (i, id) in crate::depth_ui::KBDRAG_BUTTONS.iter().enumerate() {
                drag_children.push(
                    b.node(
                        Role::Button,
                        self.kb_drag_button_label(id),
                        Self::kb_drag_button_rect(r, i),
                    )
                    .action_id(format!("kbdrag:{id}")),
                );
            }
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.keyboard_drag"), r)
                    .value(self.kb_drag_effect_label())
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(drag_children),
            );
        }
        // Command palette: dialog + query field + matched commands
        // (geometry mirrors features::draw_palette).
        if let Some(pal) = &self.palette {
            let matches = self.palette_matches();
            let items = self.palette_items();
            let bw = 560.0f32.min(w - 40.0);
            let rows = matches.len().min(10);
            let bh = 76.0 + rows as f32 * 38.0 + 14.0;
            let r = Rect::new((w - bw) / 2.0, (h * 0.16).min(h - bh - 20.0), bw, bh);
            let mut pal_children = vec![b
                .node(
                    Role::TextField,
                    i18n::t("palette.type_command"),
                    Rect::new(r.left() + 16.0, r.top() + 14.0, bw - 32.0, 40.0),
                )
                .value(pal.field.text().to_string())
                .action_id("field.palette")
                .text_selection(field_selection(&pal.field).0, field_selection(&pal.field).1)
                .state(A11yState {
                    focused: true,
                    ..Default::default()
                })];
            let sel = pal.sel.min(matches.len().saturating_sub(1));
            for (row, &ci) in matches.iter().take(10).enumerate() {
                let item = &items[ci];
                let y = r.top() + 66.0 + row as f32 * 38.0;
                let mut node = b
                    .node(
                        Role::ListItem,
                        item.label.clone(),
                        Rect::new(r.left() + 10.0, y, bw - 20.0, 34.0),
                    )
                    .action_id(format!("palette:{}", item.id))
                    .state(A11yState {
                        selected: row == sel,
                        focused: row == sel,
                        ..Default::default()
                    });
                if !item.shortcut.is_empty() {
                    node = node.value(item.shortcut.clone());
                }
                pal_children.push(node);
            }
            children.push(
                b.node(Role::Dialog, i18n::t("a11y.command_palette"), r)
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    })
                    .children(pal_children),
            );
        }
        // Scroll bar for the file list when it overflows: the
        // Value/RangeValue target AT uses to scroll. Value is the
        // scroll fraction (0..1), step is one row.
        {
            let total = if self.is_grid() && !self.dual {
                let cols = grid_cols(self.content_right(w) - self.content_left(w)).max(1);
                (tab.visible.len().div_ceil(cols)) as f32 * self.cell_h()
            } else {
                tab.visible.len() as f32 * self.row_h()
            };
            let max_scroll = (total - content_h).max(0.0);
            if max_scroll > 0.0 && self.archive.session.is_none() {
                let mut range =
                    RangeValue::new((tab.scroll / max_scroll).clamp(0.0, 1.0) as f64, 0.0, 1.0);
                range.step = (self.row_h() / max_scroll) as f64;
                children.push(
                    b.node(
                        Role::ScrollBar,
                        i18n::t("a11y.scrollbar"),
                        Rect::new(self.content_right(w) - 14.0, content_top(), 14.0, content_h),
                    )
                    .action_id("list.scroll")
                    .range(range),
                );
            }
        }
        // Inline rename field: previously absent, so AT users
        // could not read or edit the new name.
        if let Some((path, field)) = &self.rename {
            let vi = tab
                .visible
                .iter()
                .position(|&i| tab.entries.get(i).map(|e| &e.path) == Some(path));
            let r = vi
                .and_then(|vi| self.row_rect(vi, w, h))
                .unwrap_or(Rect::new((w - 320.0) / 2.0, (h - 40.0) / 2.0, 320.0, 40.0));
            children.push(
                b.node(Role::TextField, i18n::t("a11y.rename"), r)
                    .value(field.text().to_string())
                    .action_id("field.rename")
                    .text_selection(field_selection(field).0, field_selection(field).1)
                    .state(A11yState {
                        focused: true,
                        ..Default::default()
                    }),
            );
        }
        children.push(status);

        b.node(Role::Window, title, Rect::new(0.0, 0.0, w, h))
            .state(A11yState {
                focused: true,
                ..Default::default()
            })
            .children(children)
    }
}

/// Roving-tabindex row choice, pure for testing. Stale indices
/// (list shrank under the focus) fall through to the next source.
pub(crate) fn roving_row_index(
    kb_row: Option<usize>,
    anchor: Option<usize>,
    selected_pos: Option<usize>,
    len: usize,
) -> Option<usize> {
    if len == 0 {
        return None;
    }
    [kb_row, anchor, selected_pos]
        .into_iter()
        .flatten()
        .find(|&vi| vi < len)
        .or(Some(0))
}

/// Accessibility subtree for an open context menu: highlighted
/// item is focused, headers are labels, separators are omitted.
pub(crate) fn menu_a11y_node(b: &mut A11yTreeBuilder, menu: &ContextMenu) -> A11yNode {
    let mut children = Vec::new();
    for (i, entry) in menu.entries().iter().enumerate() {
        let r = menu.item_rect(i).unwrap_or(Rect::ZERO);
        match entry {
            MenuEntry::Item(item) => {
                let mut node = b
                    .node(Role::MenuItem, item.label.clone(), r)
                    .action_id(format!("menu:{}", item.id))
                    .state(A11yState {
                        focused: menu.highlighted() == Some(i),
                        selected: menu.highlighted() == Some(i),
                        checked: item.checked,
                        disabled: !item.enabled,
                        ..Default::default()
                    });
                if let Some(shortcut) = &item.shortcut {
                    node = node.value(shortcut.clone());
                }
                children.push(node);
            }
            MenuEntry::Header(label) => {
                children.push(b.node(Role::Label, label.clone(), r));
            }
            MenuEntry::Separator => {}
        }
    }
    b.node(Role::Menu, i18n::t("a11y.context_menu"), menu.bounds())
        .state(A11yState {
            focused: true,
            ..Default::default()
        })
        .children(children)
}

/// Indented dump of the tree with AT-SPI payload summaries per node.
pub(crate) fn format_a11y_dump(root: &A11yNode) -> String {
    let mut out = i18n::t("a11y.dump_header");
    fn walk(node: &A11yNode, depth: usize, out: &mut String) {
        let indent = "  ".repeat(depth);
        let role = atspi::get_role_reply(node);
        let role_name = atspi::get_role_name_reply(node);
        let states: Vec<String> = atspi::states_for(node)
            .iter()
            .map(|s| format!("{:?}", s))
            .collect();
        let extents = atspi::get_extents_reply(node);
        let interfaces = atspi::served_interfaces_for(node).join(",");
        out.push_str(&format!(
            "{indent}#{} {:?} atspi-role={:?} ({:?}) name={:?}",
            node.id,
            node.role,
            role,
            role_name,
            atspi::get_name_reply(node),
        ));
        if let Some(value) = &node.value {
            out.push_str(&format!(" value={value:?}"));
        }
        out.push_str(&format!(
            " states=[{}] extents={:?} children={:?} interfaces=[{interfaces}]\n",
            states.join(","),
            extents,
            atspi::get_child_count_reply(node),
        ));
        for child in &node.children {
            walk(child, depth + 1, out);
        }
    }
    walk(root, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_uses_atspi_payloads() {
        let mut b = A11yTreeBuilder::new();
        let item = b
            .node(
                Role::ListItem,
                "file.txt",
                Rect::new(240.0, 96.0, 600.0, 36.0),
            )
            .value("Text, 12 B")
            .state(A11yState {
                selected: true,
                focused: true,
                ..Default::default()
            });
        let root = b
            .node(
                Role::Window,
                "CrabbyFiles",
                Rect::new(0.0, 0.0, 1180.0, 760.0),
            )
            .children(vec![item]);
        let dump = format_a11y_dump(&root);
        assert!(dump.contains("ListItem"), "{dump}");
        assert!(dump.contains("file.txt"), "{dump}");
        assert!(dump.contains("Selected"), "{dump}");
        assert!(dump.contains("Focused"), "{dump}");
        assert!(dump.contains("org.a11y.atspi.Accessible"), "{dump}");
        // No silent advertising: Action is planned, not served, so the
        // dump (like GetInterfaces) must not claim it.
        assert!(!dump.contains("org.a11y.atspi.Action"), "{dump}");
    }

    #[test]
    fn roving_row_prefers_focus_then_anchor_then_selection() {
        assert_eq!(roving_row_index(None, None, None, 0), None);
        assert_eq!(roving_row_index(None, None, None, 5), Some(0));
        assert_eq!(roving_row_index(None, None, Some(3), 5), Some(3));
        assert_eq!(roving_row_index(None, Some(2), Some(3), 5), Some(2));
        assert_eq!(roving_row_index(Some(4), Some(2), Some(3), 5), Some(4));
        // Stale focus/anchor after the list shrank fall through.
        assert_eq!(roving_row_index(Some(9), Some(2), None, 5), Some(2));
        assert_eq!(roving_row_index(Some(9), Some(9), None, 5), Some(0));
    }

    #[test]
    fn menu_node_exposes_items_highlight_and_states() {
        let menu = ContextMenu::new(vec![
            MenuEntry::header("Clipboard"),
            MenuEntry::Item(MenuItem::new("copy", "Copy").shortcut("Ctrl+C")),
            MenuEntry::Separator,
            MenuEntry::Item(MenuItem::new("paste", "Paste").disabled()),
            MenuEntry::Item(MenuItem::new("hidden", "Show hidden").checked(true)),
        ]);
        let mut b = A11yTreeBuilder::new();
        let node = menu_a11y_node(&mut b, &menu);
        assert_eq!(node.role, Role::Menu);
        // Header label + 3 items; separator omitted.
        assert_eq!(node.children.len(), 4);
        assert_eq!(node.children[0].role, Role::Label);
        let copy = &node.children[1];
        assert_eq!(copy.role, Role::MenuItem);
        assert_eq!(copy.name, "Copy");
        assert_eq!(copy.value.as_deref(), Some("Ctrl+C"));
        assert!(copy.state.focused && copy.state.selected);
        assert!(node.children[2].state.disabled);
        assert!(node.children[3].state.checked);
        let dump = format_a11y_dump(&node);
        assert!(dump.contains("MenuItem"), "{dump}");
    }
}
