//! Retained widget tree + core widget state logic (Button, Label, TextField).
//! Painting is done by the app/engine walking the tree with `render`;
//! this module owns state and behavior so it is fully unit-testable.

use crate::density::UiScaleSettings;
use crate::focus::WidgetId;
use crate::layout::LayoutNode;
use crate::theme::Theme;
use foundation::Size;
use render::Framebuffer;

pub trait Widget {
    fn id(&self) -> WidgetId;
    fn layout(&mut self) -> &mut LayoutNode;
    fn focusable(&self) -> bool {
        false
    }
    /// Paint background/foreground into the framebuffer at the laid-out rect.
    fn paint(&self, fb: &mut Framebuffer, theme: &Theme);
}

fn clean_label(s: String, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !crate::accessibility::is_format_char(*c))
        .take(max_chars)
        .collect()
}

// ---------------------------------------------------------------- Button

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonState {
    Normal,
    Hover,
    Pressed,
    Disabled,
}

pub struct Button {
    pub id: WidgetId,
    pub label: String,
    pub state: ButtonState,
    pub layout: LayoutNode,
}

impl Button {
    pub fn new(id: WidgetId, label: impl Into<String>) -> Self {
        Self::with_density(id, label, UiScaleSettings::default())
    }

    /// Sized from the shared density model: label estimate plus
    /// `button_pad_x` on both sides (16px default, up from the
    /// old fixed 12px), `control_height` tall (36px default).
    pub fn with_density(id: WidgetId, label: impl Into<String>, settings: UiScaleSettings) -> Self {
        let label = clean_label(label.into(), 256);
        let m = settings.metrics();
        let text_w = label.chars().count() as f32 * settings.body_font_size() * 0.57;
        let w = (text_w + m.button_pad_x * 2.0).clamp(48.0, 4096.0);
        Self {
            id,
            label,
            state: ButtonState::Normal,
            layout: LayoutNode::leaf(Size::new(w, m.control_height)),
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.state = if enabled {
            ButtonState::Normal
        } else {
            ButtonState::Disabled
        };
    }

    /// Returns true when a press completes (down then up inside) = click.
    pub fn mouse_down(&mut self) -> bool {
        if self.state == ButtonState::Disabled {
            return false;
        }
        self.state = ButtonState::Pressed;
        false
    }

    pub fn mouse_up(&mut self, inside: bool) -> bool {
        let clicked = self.state == ButtonState::Pressed && inside;
        if self.state != ButtonState::Disabled {
            self.state = if inside {
                ButtonState::Hover
            } else {
                ButtonState::Normal
            };
        }
        clicked
    }

    pub fn hover(&mut self, inside: bool) {
        if matches!(self.state, ButtonState::Normal | ButtonState::Hover) {
            self.state = if inside {
                ButtonState::Hover
            } else {
                ButtonState::Normal
            };
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.state != ButtonState::Disabled
    }

    /// Keyboard activation (Enter/Space on the focused button):
    /// true when the press should fire. Disabled never fires.
    pub fn key_activate(&mut self) -> bool {
        if !self.is_enabled() {
            return false;
        }
        self.state = ButtonState::Pressed;
        true
    }
    pub fn key_release(&mut self) {
        if self.state == ButtonState::Pressed {
            self.state = ButtonState::Hover;
        }
    }
}

impl Widget for Button {
    fn id(&self) -> WidgetId {
        self.id
    }
    fn layout(&mut self) -> &mut LayoutNode {
        &mut self.layout
    }
    fn focusable(&self) -> bool {
        self.state != ButtonState::Disabled
    }
    fn paint(&self, fb: &mut Framebuffer, theme: &Theme) {
        // Same flat control material as suite chrome: rounded
        // fill per state + hairline stroke (stronger bottom
        // edge at rest). Label glyphs are the text pass's job.
        let (fill, border) = match self.state {
            ButtonState::Normal => (theme.control, theme.border),
            ButtonState::Hover => (theme.control_hover, theme.border),
            ButtonState::Pressed => (theme.control_pressed, theme.border),
            ButtonState::Disabled => (theme.background, theme.divider),
        };
        let r = self.layout.rect;
        if !(r.x().is_finite()
            && r.y().is_finite()
            && r.width().is_finite()
            && r.height().is_finite())
        {
            return;
        }
        let mut p = render::Painter::new(fb);
        p.rounded_rect(r, theme.radius_md, fill);
        p.border(r, theme.radius_md, 1.0, border);
        if matches!(self.state, ButtonState::Normal | ButtonState::Hover) {
            p.fill_rect(
                foundation::Rect::new(
                    r.x() + theme.radius_md,
                    r.bottom() - 1.0,
                    (r.width() - theme.radius_md * 2.0).max(0.0),
                    1.0,
                ),
                theme.border,
            );
        }
    }
}

// ----------------------------------------------------------------- Label

pub struct Label {
    pub id: WidgetId,
    pub text: String,
    pub muted: bool,
    pub layout: LayoutNode,
}

impl Label {
    pub fn new(id: WidgetId, text: impl Into<String>) -> Self {
        let text = clean_label(text.into(), 4096);
        let w = (text.chars().count() as f32 * 8.0).clamp(0.0, 8192.0);
        Self {
            id,
            text,
            muted: false,
            layout: LayoutNode::leaf(Size::new(w, 20.0)),
        }
    }
}

impl Widget for Label {
    fn id(&self) -> WidgetId {
        self.id
    }
    fn layout(&mut self) -> &mut LayoutNode {
        &mut self.layout
    }
    fn paint(&self, _fb: &mut Framebuffer, _theme: &Theme) {
        // Text glyphs are painted by the text engine pass.
    }
}

// ------------------------------------------------------------- TextField

/// Single-line text editing state: cursor/selection in byte offsets snapped
/// to grapheme boundaries (via crabby-text), undo/redo snapshots.
#[derive(Clone, Debug)]
pub struct TextField {
    pub id: WidgetId,
    pub placeholder: String,
    text: String,
    cursor: usize,
    anchor: Option<usize>,
    undo: Vec<(String, usize)>,
    redo: Vec<(String, usize)>,
    pub layout: LayoutNode,
}

impl TextField {
    pub fn new(id: WidgetId, placeholder: impl Into<String>) -> Self {
        Self {
            id,
            placeholder: clean_label(placeholder.into(), 256),
            text: String::new(),
            cursor: 0,
            anchor: None,
            undo: Vec::new(),
            redo: Vec::new(),
            layout: LayoutNode::leaf(Size::new(
                240.0,
                UiScaleSettings::default().metrics().control_height,
            )),
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn cursor(&self) -> usize {
        self.cursor
    }
    pub fn selection(&self) -> Option<(usize, usize)> {
        self.anchor
            .map(|a| (a.min(self.cursor), a.max(self.cursor)))
    }
    pub fn selected_text(&self) -> &str {
        match self.selection() {
            Some((s, e)) => &self.text[s..e],
            None => "",
        }
    }

    fn boundaries(&self) -> Vec<usize> {
        crabby_text::grapheme_boundaries(&self.text)
    }

    fn snap(&self, pos: usize) -> usize {
        let b = self.boundaries();
        b.iter().copied().filter(|&x| x <= pos).last().unwrap_or(0)
    }

    fn snapshot(&mut self) {
        self.undo.push((self.text.clone(), self.cursor));
        // Bounded by count AND total bytes: 100 snapshots of a
        // 1 MiB field would otherwise pin 100 MiB.
        while self.undo.len() > 100
            || self.undo.iter().map(|(t, _)| t.len()).sum::<usize>() > 4 * 1024 * 1024
        {
            if self.undo.len() <= 1 {
                break;
            }
            self.undo.remove(0);
        }
        self.redo.clear();
    }

    fn delete_selection(&mut self) -> bool {
        if let Some((s, e)) = self.selection() {
            if s != e {
                self.text.replace_range(s..e, "");
                self.cursor = s;
                self.anchor = None;
                return true;
            }
        }
        self.anchor = None;
        false
    }

    /// Maximum field content (bytes). Single-line fields hold
    /// names/paths/queries, not documents.
    pub const MAX_TEXT_BYTES: usize = 1024 * 1024;

    pub fn insert(&mut self, s: &str) {
        let selected = self.selection().map(|(a, b)| b - a).unwrap_or(0);
        let room = Self::MAX_TEXT_BYTES.saturating_sub(self.text.len().saturating_sub(selected));
        // Single-line: strip all control chars. Bounded collect:
        // a hostile multi-MB paste is never copied whole.
        let mut clean = String::new();
        for c in s
            .chars()
            .filter(|c| !c.is_control() && !crate::accessibility::is_format_char(*c))
        {
            if clean.len() + c.len_utf8() > room {
                break;
            }
            clean.push(c);
        }
        if clean.is_empty() {
            return;
        }
        self.snapshot();
        self.delete_selection();
        let cursor = self.cursor.min(self.text.len());
        self.cursor = cursor;
        self.text.insert_str(cursor, &clean);
        self.cursor += clean.len();
    }

    /// Cut: return the selection and delete it (one undo step).
    pub fn cut(&mut self) -> String {
        let selected = self.selected_text().to_string();
        if !selected.is_empty() {
            self.snapshot();
            self.delete_selection();
        }
        selected
    }

    /// Word-wise caret motion (Ctrl+Left/Right): skip spaces,
    /// then the word. Selection extension honoured.
    pub fn move_word_left(&mut self, extend: bool) {
        if extend && self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        if !extend {
            self.anchor = None;
        }
        let before = &self.text[..self.cursor.min(self.text.len())];
        let trimmed = before.trim_end();
        let mut start = trimmed.len();
        for (i, c) in trimmed.char_indices().rev() {
            if c.is_alphanumeric() || c == '_' {
                start = i;
            } else {
                break;
            }
        }
        if start == trimmed.len() && !trimmed.is_empty() {
            // Caret after punctuation: step over one grapheme.
            start = self.snap(trimmed.len().saturating_sub(1));
        }
        self.cursor = start;
    }

    pub fn move_word_right(&mut self, extend: bool) {
        if extend && self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        if !extend {
            self.anchor = None;
        }
        let after = &self.text[self.cursor.min(self.text.len())..];
        let skipped = after.len() - after.trim_start().len();
        let rest = &after[skipped..];
        let mut end = 0usize;
        for (i, c) in rest.char_indices() {
            if c.is_alphanumeric() || c == '_' {
                end = i + c.len_utf8();
            } else {
                break;
            }
        }
        if end == 0 && !rest.is_empty() {
            end = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(0);
        }
        self.cursor = (self.cursor + skipped + end).min(self.text.len());
    }

    /// Delete the word before the caret (Ctrl+Backspace).
    pub fn delete_word_left(&mut self) {
        if self.selection().is_some_and(|(a, b)| a != b) {
            self.snapshot();
            self.delete_selection();
            return;
        }
        let end = self.cursor;
        self.move_word_left(false);
        let start = self.cursor;
        if start < end {
            self.snapshot();
            self.text.replace_range(start..end, "");
            self.cursor = start;
        }
    }

    pub fn backspace(&mut self) {
        if self.selection().map(|(s, e)| s != e).unwrap_or(false) {
            self.snapshot();
            self.delete_selection();
            return;
        }
        let prev = self
            .boundaries()
            .iter()
            .copied()
            .filter(|&x| x < self.cursor)
            .last();
        if let Some(prev) = prev {
            self.snapshot();
            self.text.replace_range(prev..self.cursor, "");
            self.cursor = prev;
        }
    }

    pub fn delete(&mut self) {
        if self.selection().map(|(s, e)| s != e).unwrap_or(false) {
            self.snapshot();
            self.delete_selection();
            return;
        }
        let next = self.boundaries().iter().copied().find(|&x| x > self.cursor);
        if let Some(next) = next {
            self.snapshot();
            self.text.replace_range(self.cursor..next, "");
        }
    }

    /// Delete `before` bytes before and `after` bytes after the
    /// cursor (IME delete-surrounding-text), snapped to grapheme
    /// boundaries. One undo snapshot for the whole deletion.
    pub fn delete_surrounding(&mut self, before: usize, after: usize) {
        if before == 0 && after == 0 {
            return;
        }
        let start = self.snap(self.cursor.saturating_sub(before));
        let end = {
            let target = self.cursor.saturating_add(after).min(self.text.len());
            // Snap forward so a partial grapheme is fully removed.
            self.boundaries()
                .iter()
                .copied()
                .find(|&b| b >= target)
                .unwrap_or(self.text.len())
        };
        if end <= start {
            // Nothing to delete (e.g. IME asks to delete before
            // the caret at offset 0): no undo snapshot, so
            // can_undo() never claims a phantom edit.
            return;
        }
        self.snapshot();
        self.anchor = None;
        self.text.replace_range(start..end, "");
        self.cursor = start;
    }

    pub fn move_left(&mut self, extend: bool) {
        if !extend {
            if let Some((s, _)) = self.selection() {
                self.cursor = s;
                self.anchor = None;
                return;
            }
        } else if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        if let Some(prev) = self
            .boundaries()
            .iter()
            .copied()
            .filter(|&x| x < self.cursor)
            .last()
        {
            self.cursor = prev;
        }
    }

    pub fn move_right(&mut self, extend: bool) {
        if !extend {
            if let Some((_, e)) = self.selection() {
                self.cursor = e;
                self.anchor = None;
                return;
            }
        } else if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        if let Some(next) = self.boundaries().iter().copied().find(|&x| x > self.cursor) {
            self.cursor = next;
        }
    }

    pub fn home(&mut self, extend: bool) {
        if extend && self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        if !extend {
            self.anchor = None;
        }
        self.cursor = 0;
    }

    pub fn end(&mut self, extend: bool) {
        if extend && self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        if !extend {
            self.anchor = None;
        }
        self.cursor = self.text.len();
    }

    pub fn select_all(&mut self) {
        self.anchor = Some(0);
        self.cursor = self.text.len();
    }

    pub fn set_cursor(&mut self, pos: usize, extend: bool) {
        if extend && self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        if !extend {
            self.anchor = None;
        }
        self.cursor = self.snap(pos.min(self.text.len()));
    }

    pub fn set_text(&mut self, s: impl Into<String>) {
        // Bounded collect, as in insert().
        let raw = s.into();
        let mut text = String::new();
        for c in raw
            .chars()
            .filter(|c| !c.is_control() && !crate::accessibility::is_format_char(*c))
        {
            if text.len() + c.len_utf8() > Self::MAX_TEXT_BYTES {
                break;
            }
            text.push(c);
        }
        self.text = text;
        self.cursor = self.text.len();
        self.anchor = None;
        self.undo.clear();
        self.redo.clear();
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn undo(&mut self) {
        if let Some((text, cursor)) = self.undo.pop() {
            self.redo.push((self.text.clone(), self.cursor));
            self.text = text;
            self.cursor = cursor.min(self.text.len());
            self.anchor = None;
        }
    }

    pub fn redo(&mut self) {
        if let Some((text, cursor)) = self.redo.pop() {
            self.undo.push((self.text.clone(), self.cursor));
            self.text = text;
            self.cursor = cursor.min(self.text.len());
            self.anchor = None;
        }
    }
}

impl Widget for TextField {
    fn id(&self) -> WidgetId {
        self.id
    }
    fn layout(&mut self) -> &mut LayoutNode {
        &mut self.layout
    }
    fn focusable(&self) -> bool {
        true
    }
    fn paint(&self, fb: &mut Framebuffer, theme: &Theme) {
        // Flat field: content fill + hairline stroke; focus
        // underline is drawn by the focus pass.
        let r = self.layout.rect;
        if !(r.x().is_finite()
            && r.y().is_finite()
            && r.width().is_finite()
            && r.height().is_finite())
        {
            return;
        }
        let mut p = render::Painter::new(fb);
        p.rounded_rect(r, theme.radius_md, theme.content);
        p.border(r, theme.radius_md, 1.0, theme.border);
    }
}

// ------------------------------------------------------------ Node tree

/// Retained node tree: a widget plus children, laid out as one tree.
pub struct Node {
    pub widget: Box<dyn Widget>,
    pub children: Vec<Node>,
}

impl Node {
    pub fn new(widget: Box<dyn Widget>) -> Self {
        Self {
            widget,
            children: Vec::new(),
        }
    }
    pub fn with_children(mut self, children: Vec<Node>) -> Self {
        self.children = children;
        self
    }
    /// Paint in document order. Iterative + depth-capped so a
    /// pathological tree cannot overflow the stack.
    pub fn paint_tree(&self, fb: &mut Framebuffer, theme: &Theme) {
        const MAX_DEPTH: usize = 128;
        let mut stack: Vec<(&Node, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            node.widget.paint(fb, theme);
            if depth < MAX_DEPTH {
                stack.extend(node.children.iter().rev().map(|c| (c, depth + 1)));
            }
        }
    }
    pub fn focusable_ids(&self, out: &mut Vec<WidgetId>) {
        const MAX_DEPTH: usize = 128;
        let mut stack: Vec<(&Node, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            if node.widget.focusable() {
                out.push(node.widget.id());
            }
            if depth < MAX_DEPTH {
                stack.extend(node.children.iter().rev().map(|c| (c, depth + 1)));
            }
        }
    }
    pub fn node_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack: Vec<(&Node, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            count += 1;
            if depth < 128 {
                stack.extend(node.children.iter().map(|c| (c, depth + 1)));
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn button_click_lifecycle() {
        let mut b = Button::new(WidgetId(1), "Open");
        b.hover(true);
        assert_eq!(b.state, ButtonState::Hover);
        assert!(!b.mouse_down());
        assert!(b.mouse_up(true));
        b.mouse_down();
        assert!(!b.mouse_up(false));
        b.set_enabled(false);
        assert!(!b.mouse_down());
        assert!(!b.focusable());
    }

    #[test]
    fn button_size_follows_density_padding() {
        let d = Button::new(WidgetId(9), "Open");
        let c = Button::with_density(
            WidgetId(9),
            "Open",
            UiScaleSettings::new(crate::Density::Compact, 100, 100),
        );
        let l = Button::with_density(
            WidgetId(9),
            "Open",
            UiScaleSettings::new(crate::Density::Spacious, 150, 100),
        );
        assert_eq!(d.layout.intrinsic.height, 36.0);
        assert!(c.layout.intrinsic.width < d.layout.intrinsic.width);
        assert!(l.layout.intrinsic.width > d.layout.intrinsic.width);
        assert!(l.layout.intrinsic.height > d.layout.intrinsic.height);
    }

    #[test]
    fn textfield_edit_select_undo() {
        let mut f = TextField::new(WidgetId(2), "Search");
        f.insert("hello");
        f.insert(" world");
        assert_eq!(f.text(), "hello world");
        f.move_left(true);
        f.move_left(true);
        assert_eq!(f.selected_text(), "ld");
        f.backspace();
        assert_eq!(f.text(), "hello wor");
        f.undo();
        assert_eq!(f.text(), "hello world");
        f.redo();
        assert_eq!(f.text(), "hello wor");
        f.select_all();
        assert_eq!(f.selected_text(), "hello wor");
        f.insert("x\ny");
        assert_eq!(f.text(), "xy");
        f.home(false);
        f.delete();
        assert_eq!(f.text(), "y");
    }

    #[test]
    fn textfield_cursor_snaps_to_grapheme() {
        let mut f = TextField::new(WidgetId(3), "");
        f.set_text("aé"); // é may be 2 bytes
        f.set_cursor(2, false);
        assert!(f.text().is_char_boundary(f.cursor()));
    }
    #[test]
    fn textfield_delete_surrounding() {
        let mut f = TextField::new(WidgetId(4), "");
        f.set_text("hello world");
        f.set_cursor(5, false);
        f.delete_surrounding(2, 3); // removes "lo wo"
        assert_eq!(f.text(), "helrld");
        assert_eq!(f.cursor(), 3);
        f.undo();
        assert_eq!(f.text(), "hello world");
        // Byte counts landing inside a grapheme snap outward.
        let mut g = TextField::new(WidgetId(5), "");
        g.set_text("aé b"); // é = 2 bytes
        g.set_cursor(3, false); // after é
        g.delete_surrounding(1, 1); // 1 byte into é + the space
        assert_eq!(g.text(), "ab");
        assert_eq!(g.cursor(), 1);
        // Clamped at the ends.
        g.delete_surrounding(99, 99);
        assert_eq!(g.text(), "");
    }
    #[test]
    fn text_field_word_ops_cut_and_bounds() {
        let mut f = TextField::new(WidgetId(1), "Search");
        f.set_text("hello brave new world");
        f.move_word_left(false);
        assert_eq!(&f.text()[f.cursor()..], "world");
        f.move_word_left(false);
        assert_eq!(&f.text()[f.cursor()..], "new world");
        f.move_word_right(false);
        assert_eq!(&f.text()[f.cursor()..], " world");
        f.end(false);
        f.delete_word_left();
        assert_eq!(f.text(), "hello brave new ");
        assert!(f.can_undo());
        f.undo();
        assert_eq!(f.text(), "hello brave new world");
        f.select_all();
        assert_eq!(f.cut(), "hello brave new world");
        assert!(f.is_empty());
        // Controls stripped, content bounded.
        f.insert("a\nb\u{0}c\td");
        assert_eq!(f.text(), "abcd");
        f.set_text("x".repeat(TextField::MAX_TEXT_BYTES + 100));
        assert!(f.text().len() <= TextField::MAX_TEXT_BYTES);
        let before = f.text().len();
        f.insert("more");
        assert_eq!(f.text().len(), before);
        // delete_surrounding overflow-safe.
        f.set_text("abcdef");
        f.set_cursor(3, false);
        f.delete_surrounding(usize::MAX, usize::MAX);
        assert!(f.is_empty());
    }

    #[test]
    fn button_keyboard_activation_and_label_bounds() {
        let mut b = Button::new(WidgetId(1), "x".repeat(5000));
        assert_eq!(b.label.chars().count(), 256);
        assert!(b.is_enabled());
        assert!(b.key_activate());
        assert_eq!(b.state, ButtonState::Pressed);
        b.key_release();
        b.set_enabled(false);
        assert!(!b.key_activate());
        assert!(!b.focusable());
    }
    #[test]
    fn proof62_textfield_noop_delete_and_format_chars() {
        let mut f = TextField::new(WidgetId(1), "hint\u{202e}");
        assert_eq!(f.placeholder, "hint");
        f.insert("a\u{202e}b\u{200b}");
        assert_eq!(f.text(), "ab");
        // delete_surrounding that deletes nothing must not create undo history.
        let mut g = TextField::new(WidgetId(2), "");
        g.delete_surrounding(5, 5);
        assert!(!g.can_undo());
        g.set_text("hi");
        g.home(false);
        g.delete_surrounding(3, 0);
        assert!(!g.can_undo());
        assert_eq!(g.text(), "hi");
    }
}
