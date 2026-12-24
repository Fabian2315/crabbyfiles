//! Modal dialog logic: stack, buttons, keyboard focus. Rendering is host-side.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialogButton {
    pub id: &'static str,
    pub label: String,
    pub is_default: bool,
    pub is_cancel: bool,
    pub destructive: bool,
}

impl DialogButton {
    pub fn new(id: &'static str, label: impl Into<String>) -> Self {
        Self {
            id,
            label: label.into(),
            is_default: false,
            is_cancel: false,
            destructive: false,
        }
    }
    pub fn default(mut self) -> Self {
        self.is_default = true;
        self
    }
    pub fn cancel(mut self) -> Self {
        self.is_cancel = true;
        self
    }
    pub fn destructive(mut self) -> Self {
        self.destructive = true;
        self
    }
}

#[derive(Clone, Debug)]
pub struct Dialog {
    pub id: &'static str,
    pub title: String,
    pub message: String,
    pub buttons: Vec<DialogButton>,
    focused: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogKey {
    Enter,
    Escape,
    Tab,
    ShiftTab,
    Left,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogOutcome {
    None,
    Chosen(&'static str),
}

impl Dialog {
    pub fn new(
        id: &'static str,
        title: impl Into<String>,
        message: impl Into<String>,
        buttons: Vec<DialogButton>,
    ) -> Self {
        // Normalise hostile/degenerate button sets: bounded
        // count, unique ids (first wins), at most one default
        // and one cancel (first wins), bounded label/title/
        // message text. A dialog with no buttons gets a single
        // OK so it can always be dismissed by keyboard.
        const MAX_BUTTONS: usize = 8;
        let bound = |s: String, max: usize| -> String {
            s.chars()
                .filter(|c| {
                    (!c.is_control() || *c == '\n') && !crate::accessibility::is_format_char(*c)
                })
                .take(max)
                .collect()
        };
        let mut seen = std::collections::HashSet::new();
        let mut buttons: Vec<DialogButton> = buttons
            .into_iter()
            .filter(|b| !b.id.is_empty() && seen.insert(b.id))
            .take(MAX_BUTTONS)
            .collect();
        if buttons.is_empty() {
            buttons.push(DialogButton::new("ok", "OK").default().cancel());
        }
        let mut have_default = false;
        let mut have_cancel = false;
        for b in &mut buttons {
            b.label = bound(std::mem::take(&mut b.label), 128);
            if b.label.trim().is_empty() {
                b.label = b.id.to_string();
            }
            if b.is_default {
                if have_default {
                    b.is_default = false;
                } else {
                    have_default = true;
                }
            }
            if b.is_cancel {
                if have_cancel {
                    b.is_cancel = false;
                } else {
                    have_cancel = true;
                }
            }
        }
        // Safe default focus: never land Enter on a destructive
        // button unless the caller explicitly marked it default.
        let focused = buttons
            .iter()
            .position(|b| b.is_default)
            .or_else(|| buttons.iter().position(|b| !b.destructive))
            .unwrap_or(0);
        Self {
            id,
            title: bound(title.into(), 256),
            message: bound(message.into(), 4096),
            buttons,
            focused,
        }
    }

    pub fn default_button(&self) -> Option<&DialogButton> {
        self.buttons.iter().find(|b| b.is_default)
    }
    pub fn cancel_button(&self) -> Option<&DialogButton> {
        self.buttons.iter().find(|b| b.is_cancel)
    }
    /// True when Enter would trigger a destructive action: the
    /// host should render the focused button in danger styling
    /// and screen readers should announce the risk.
    pub fn focused_is_destructive(&self) -> bool {
        self.focused_button().is_some_and(|b| b.destructive)
    }
    pub fn focus_button(&mut self, id: &str) -> bool {
        match self.buttons.iter().position(|b| b.id == id) {
            Some(i) => {
                self.focused = i;
                true
            }
            None => false,
        }
    }
    /// One-line screen-reader summary: "Title. Message. Buttons: A, B."
    /// Pub fields can be mutated past `new` normalisation; a
    /// buttonless dialog must never become undismissable.
    fn repair(&mut self) {
        if self.buttons.is_empty() {
            self.buttons
                .push(DialogButton::new("ok", "OK").default().cancel());
            self.focused = 0;
        }
        if self.focused >= self.buttons.len() {
            self.focused = 0;
        }
    }

    pub fn accessible_summary(&self) -> String {
        let clean = |s: &str, max: usize| -> String {
            s.chars()
                .filter(|c| {
                    (!c.is_control() || *c == '\n') && !crate::accessibility::is_format_char(*c)
                })
                .take(max)
                .collect()
        };
        let title = clean(&self.title, 256);
        let message = clean(&self.message, 4096);
        let labels: Vec<String> = self
            .buttons
            .iter()
            .take(8)
            .map(|b| clean(&b.label, 128))
            .collect();
        format!(
            "{}. {}. Buttons: {}.",
            title.trim_end_matches('.'),
            message.trim_end_matches('.'),
            labels.join(", ")
        )
    }
    pub fn focused_button(&self) -> Option<&DialogButton> {
        self.buttons.get(self.focused)
    }

    pub fn handle_key(&mut self, key: DialogKey) -> DialogOutcome {
        self.repair();
        match key {
            DialogKey::Enter => self
                .focused_button()
                .map(|b| DialogOutcome::Chosen(b.id))
                .unwrap_or(DialogOutcome::None),
            DialogKey::Escape => self
                .buttons
                .iter()
                .find(|b| b.is_cancel)
                .map(|b| DialogOutcome::Chosen(b.id))
                .unwrap_or(DialogOutcome::None),
            DialogKey::Tab | DialogKey::Right => {
                self.step(1);
                DialogOutcome::None
            }
            DialogKey::ShiftTab | DialogKey::Left => {
                self.step(-1);
                DialogOutcome::None
            }
        }
    }

    fn step(&mut self, dir: isize) {
        if self.buttons.is_empty() {
            return;
        }
        let n = self.buttons.len() as isize;
        self.focused = (self.focused as isize + dir).rem_euclid(n) as usize;
    }

    pub fn click_button(&mut self, index: usize) -> DialogOutcome {
        self.repair();
        match self.buttons.get(index) {
            Some(b) => {
                self.focused = index;
                DialogOutcome::Chosen(b.id)
            }
            None => DialogOutcome::None,
        }
    }
}

/// Modal stack: only the top dialog receives input; choosing pops it.
#[derive(Default)]
pub struct DialogStack {
    stack: Vec<Dialog>,
}

impl DialogStack {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(&mut self, d: Dialog) {
        // Bounded modal depth: a runaway error cascade must not
        // bury the user under hundreds of dialogs. The oldest
        // (bottom) dialog is dropped past the cap; the newest,
        // most relevant one always shows.
        const MAX_DIALOG_DEPTH: usize = 16;
        self.stack.push(d);
        if self.stack.len() > MAX_DIALOG_DEPTH {
            self.stack.remove(0);
        }
    }
    /// Dismiss the top dialog as if its cancel button (or the
    /// first button) was chosen. Returns (dialog, button).
    pub fn dismiss_top(&mut self) -> Option<(&'static str, &'static str)> {
        self.stack.last_mut()?.repair();
        let top = self.stack.last()?;
        let btn = top
            .cancel_button()
            .or_else(|| top.buttons.first())
            .map(|b| b.id)?;
        let d = self.stack.pop().unwrap();
        Some((d.id, btn))
    }
    pub fn clear(&mut self) {
        self.stack.clear();
    }
    pub fn top(&self) -> Option<&Dialog> {
        self.stack.last()
    }
    pub fn depth(&self) -> usize {
        self.stack.len()
    }
    pub fn is_modal(&self) -> bool {
        !self.stack.is_empty()
    }

    /// Route a key to the top dialog; pops it when a button is chosen.
    /// Returns (dialog id, button id) on choice.
    pub fn handle_key(&mut self, key: DialogKey) -> Option<(&'static str, &'static str)> {
        let top = self.stack.last_mut()?;
        match top.handle_key(key) {
            DialogOutcome::Chosen(btn) => {
                let d = self.stack.pop().unwrap();
                Some((d.id, btn))
            }
            DialogOutcome::None => None,
        }
    }

    pub fn click_button(&mut self, index: usize) -> Option<(&'static str, &'static str)> {
        let top = self.stack.last_mut()?;
        match top.click_button(index) {
            DialogOutcome::Chosen(btn) => {
                let d = self.stack.pop().unwrap();
                Some((d.id, btn))
            }
            DialogOutcome::None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn confirm() -> Dialog {
        Dialog::new(
            "delete",
            "Delete?",
            "3 items",
            vec![
                DialogButton::new("cancel", "Cancel").cancel(),
                DialogButton::new("delete", "Delete")
                    .default()
                    .destructive(),
            ],
        )
    }

    #[test]
    fn default_focus_enter_escape_tab() {
        let mut d = confirm();
        assert_eq!(d.focused_button().unwrap().id, "delete");
        assert_eq!(d.handle_key(DialogKey::Tab), DialogOutcome::None);
        assert_eq!(d.focused_button().unwrap().id, "cancel");
        assert_eq!(
            d.handle_key(DialogKey::Enter),
            DialogOutcome::Chosen("cancel")
        );
        assert_eq!(
            d.handle_key(DialogKey::Escape),
            DialogOutcome::Chosen("cancel")
        );
    }

    #[test]
    fn stack_modal_routing() {
        let mut s = DialogStack::new();
        assert!(!s.is_modal());
        s.push(confirm());
        s.push(Dialog::new(
            "error",
            "Error",
            "x",
            vec![DialogButton::new("ok", "OK").default()],
        ));
        assert_eq!(s.depth(), 2);
        assert_eq!(s.handle_key(DialogKey::Enter), Some(("error", "ok")));
        assert_eq!(s.top().unwrap().id, "delete");
        assert_eq!(s.click_button(1), Some(("delete", "delete")));
        assert!(!s.is_modal());
        assert_eq!(s.handle_key(DialogKey::Enter), None);
    }
    #[test]
    fn degenerate_dialogs_are_normalized() {
        // No buttons: gets a dismissible OK.
        let mut d = Dialog::new("info", "Hi", "msg", vec![]);
        assert_eq!(d.buttons.len(), 1);
        assert_eq!(d.handle_key(DialogKey::Enter), DialogOutcome::Chosen("ok"));
        assert_eq!(d.handle_key(DialogKey::Escape), DialogOutcome::Chosen("ok"));
        // Duplicate ids / multiple defaults+cancels: first wins.
        let d = Dialog::new(
            "x",
            "T",
            "M",
            vec![
                DialogButton::new("a", "A").default().cancel(),
                DialogButton::new("a", "A2").default(),
                DialogButton::new("b", "B").default().cancel(),
            ],
        );
        assert_eq!(d.buttons.len(), 2);
        assert_eq!(d.default_button().unwrap().id, "a");
        assert_eq!(d.cancel_button().unwrap().id, "a");
        // Destructive is never the implicit focus.
        let d = Dialog::new(
            "del",
            "Delete?",
            "sure",
            vec![
                DialogButton::new("delete", "Delete").destructive(),
                DialogButton::new("keep", "Keep").cancel(),
            ],
        );
        assert_eq!(d.focused_button().unwrap().id, "keep");
        assert!(!d.focused_is_destructive());
        // Explicit destructive default is honoured but flagged.
        let mut d = Dialog::new(
            "del",
            "Delete?",
            "sure",
            vec![
                DialogButton::new("cancel", "Cancel").cancel(),
                DialogButton::new("delete", "Delete")
                    .default()
                    .destructive(),
            ],
        );
        assert!(d.focused_is_destructive());
        assert!(d.focus_button("cancel"));
        assert!(!d.focus_button("nope"));
        assert!(d.accessible_summary().contains("Buttons: Cancel, Delete."));
        // Oversized text is bounded.
        let d = Dialog::new(
            "big",
            "t".repeat(5000),
            "m".repeat(5000),
            vec![DialogButton::new("ok", "l".repeat(5000))],
        );
        assert!(d.title.chars().count() <= 256);
        assert!(d.message.chars().count() <= 4096);
        assert!(d.buttons[0].label.chars().count() <= 128);
    }

    #[test]
    fn dialog_stack_is_bounded_and_dismissible() {
        let mut s = DialogStack::new();
        for _ in 0..100 {
            s.push(Dialog::new(
                "d",
                "T",
                "M",
                vec![DialogButton::new("ok", "OK")],
            ));
        }
        assert_eq!(s.depth(), 16);
        assert_eq!(s.dismiss_top(), Some(("d", "ok")));
        s.clear();
        assert!(!s.is_modal());
        assert_eq!(s.dismiss_top(), None);
    }
    #[test]
    fn proof62_dialog_format_chars_stripped() {
        let d = Dialog::new(
            "x",
            "Safe\u{202e}title",
            "msg\u{200b}!",
            vec![DialogButton::new("ok", "O\u{2066}K").default()],
        );
        assert_eq!(d.title, "Safetitle");
        assert_eq!(d.message, "msg!");
        assert_eq!(d.buttons[0].label, "OK");
        assert!(!d.accessible_summary().contains('\u{202e}'));
    }
    #[test]
    fn proof85_pub_mutation_cannot_brick_dialog() {
        let mut d = Dialog::new(
            "x",
            "T\u{202e}itle",
            "msg",
            vec![DialogButton::new("ok", "OK")],
        );
        d.buttons.clear();
        d.title = format!("bad\u{202e}{}", "x".repeat(5000));
        assert_eq!(d.handle_key(DialogKey::Enter), DialogOutcome::Chosen("ok"));
        let s = d.accessible_summary();
        assert!(!s.contains('\u{202e}') && s.len() <= 6000);
        let mut stack = DialogStack::new();
        let mut d2 = Dialog::new("y", "T", "m", vec![DialogButton::new("ok", "OK")]);
        d2.buttons.clear();
        stack.push(d2);
        assert_eq!(stack.dismiss_top(), Some(("y", "ok")));
    }
}
