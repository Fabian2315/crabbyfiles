//! Accessibility tree types: roles, names, states, bounds, tree builder.
//! Platform bridges (AT-SPI / UIA / NSAccessibility) consume this tree;
//! it is UI-framework pure.
//!
//! Two-way model: bridges read snapshots from [`A11yShared`] and push
//! [`A11yCommand`]s back; the app drains commands on its UI thread and
//! routes them through the same paths keyboard input uses, so AT-driven
//! activation cannot diverge from keyboard behavior. Commands address
//! nodes by their stable `action_id` (semantic identity such as
//! `nav.back` or `row:/home/user/file.txt`), never by the positional
//! numeric id, which renumbers when the tree shape changes.

use foundation::Rect;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Window,
    Button,
    /// Toolbar-style on/off button without a separate check indicator
    /// (AT-SPI toggle button / UIA Toggle pattern), unlike CheckBox.
    ToggleButton,
    CheckBox,
    RadioButton,
    TextField,
    Label,
    List,
    ListItem,
    Tree,
    TreeItem,
    Tab,
    TabList,
    Menu,
    MenuItem,
    Dialog,
    ProgressBar,
    ScrollBar,
    Toolbar,
    StatusBar,
    Image,
    Link,
    Group,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct A11yState {
    pub focused: bool,
    pub selected: bool,
    pub checked: bool,
    pub expanded: bool,
    pub disabled: bool,
    pub read_only: bool,
    /// Container allows several children selected at once (file list),
    /// as opposed to single-select lists/tab lists.
    pub multi_selectable: bool,
}

/// Numeric range for progress bars / scroll bars / sliders
/// (AT-SPI Value, UIA RangeValue, NSAccessibility value/min/max).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RangeValue {
    pub value: f64,
    pub min: f64,
    pub max: f64,
    /// Smallest meaningful increment (AT-SPI MinimumIncrement,
    /// UIA SmallChange); 0 when unknown.
    pub step: f64,
}

impl RangeValue {
    pub fn new(value: f64, min: f64, max: f64) -> Self {
        Self {
            value,
            min,
            max,
            step: 0.0,
        }
    }
    pub fn clamped_value(&self) -> f64 {
        // Non-finite payloads (a bridge or app bug) must not leak
        // NaN/inf to AT: fall back to the nearest finite bound,
        // else 0. An inverted range reports its min.
        let (min, max) = if self.min.is_finite() && self.max.is_finite() {
            if self.max >= self.min {
                (self.min, self.max)
            } else {
                (self.max, self.min)
            }
        } else if self.min.is_finite() {
            (self.min, self.min)
        } else if self.max.is_finite() {
            (self.max, self.max)
        } else {
            (0.0, 0.0)
        };
        if self.value.is_finite() {
            self.value.clamp(min, max)
        } else if self.value == f64::INFINITY {
            max
        } else if self.value == f64::NEG_INFINITY {
            min
        } else {
            min
        }
    }

    /// Ordered, finite envelope safe to hand to AT bridges:
    /// non-finite bounds collapse to the finite bound (or 0),
    /// an inverted range is ordered, a bad step becomes 0.
    pub fn sanitized(&self) -> RangeValue {
        let (min, max) = if self.min.is_finite() && self.max.is_finite() {
            if self.max >= self.min {
                (self.min, self.max)
            } else {
                (self.max, self.min)
            }
        } else if self.min.is_finite() {
            (self.min, self.min)
        } else if self.max.is_finite() {
            (self.max, self.max)
        } else {
            (0.0, 0.0)
        };
        RangeValue {
            value: self.clamped_value(),
            min,
            max,
            step: if self.step.is_finite() {
                self.step.max(0.0)
            } else {
                0.0
            },
        }
    }

    /// True when every field is finite, ordered, and the step is
    /// not negative — the shape bridges assume.
    pub fn is_sane(&self) -> bool {
        self.value.is_finite()
            && self.min.is_finite()
            && self.max.is_finite()
            && self.step.is_finite()
            && self.max >= self.min
            && self.step >= 0.0
    }
}

/// How a Selection-interface request changes a container's selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectMode {
    /// Replace the selection with just this child.
    Replace,
    /// Add this child, keeping the rest (multi-select containers).
    Add,
    /// Remove this child from the selection.
    Remove,
}

/// A request from assistive technology, delivered to the app's UI
/// thread. `action_id` is the target node's stable semantic id;
/// nodes without one cannot be operated on (bridges must not
/// advertise actions for them).
#[derive(Clone, Debug, PartialEq)]
pub enum A11yCommand {
    /// Invoke/toggle/activate the node (button press, menu item,
    /// tab switch, open file row, place navigation...).
    Activate {
        action_id: String,
    },
    /// Move keyboard focus to the node without activating it
    /// (AT-SPI GrabFocus, UIA SetFocus, NSAccessibility focused).
    Focus {
        action_id: String,
    },
    /// Replace a text field's contents (EditableText.SetTextContents,
    /// UIA Value.SetValue on an edit, NSAccessibility setValue).
    SetText {
        action_id: String,
        text: String,
    },
    /// Move the caret / set the text selection, in character offsets.
    SetTextSelection {
        action_id: String,
        start: usize,
        end: usize,
    },
    /// Set a range value (AT-SPI Value.CurrentValue write,
    /// UIA RangeValue.SetValue).
    SetValue {
        action_id: String,
        value: f64,
    },
    /// Select/deselect child `index` of a selection container.
    SelectChild {
        action_id: String,
        index: usize,
        mode: SelectMode,
    },
    SelectAll {
        action_id: String,
    },
    ClearSelection {
        action_id: String,
    },
}

impl A11yCommand {
    pub fn action_id(&self) -> &str {
        match self {
            A11yCommand::Activate { action_id }
            | A11yCommand::Focus { action_id }
            | A11yCommand::SetText { action_id, .. }
            | A11yCommand::SetTextSelection { action_id, .. }
            | A11yCommand::SetValue { action_id, .. }
            | A11yCommand::SelectChild { action_id, .. }
            | A11yCommand::SelectAll { action_id }
            | A11yCommand::ClearSelection { action_id } => action_id,
        }
    }
}

/// Live-region politeness for status announcements (AT-SPI
/// `Announcement`, UIA live region, NSAccessibility announcement).
/// `None` for ordinary nodes: only nodes the app explicitly marks
/// announce, so a constantly-changing status bar does not spam a
/// screen reader on every navigation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LiveRegion {
    #[default]
    None,
    Polite,
    Assertive,
}

/// Invisible format / bidi-control characters that can make a
/// name or identity display as something it is not. ZWJ/ZWNJ are
/// kept in display text (legitimate in emoji and several scripts)
/// but never in identities (see [`valid_action_id`]).
pub(crate) fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d182}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

/// Strip display forgery from bridge-facing text: format/bidi
/// chars are removed, control chars become a space (or are
/// removed when `multiline` keeps `\n`/`\t`).
pub(crate) fn clean_display_text(s: &str, multiline: bool) -> String {
    s.chars()
        .filter_map(|c| {
            if is_format_char(c) {
                None
            } else if c.is_control() {
                if multiline && (c == '\n' || c == '\t') {
                    Some(c)
                } else if multiline {
                    None
                } else {
                    Some(' ')
                }
            } else {
                Some(c)
            }
        })
        .collect()
}

fn display_text_is_clean(s: &str, multiline: bool) -> bool {
    s.chars()
        .all(|c| !is_format_char(c) && (!c.is_control() || (multiline && (c == '\n' || c == '\t'))))
}

/// A stable AT identity: non-empty, no surrounding whitespace,
/// no format/control/invisible chars, bounded length. Identities
/// are never rewritten to fit; an invalid one is dropped.
pub(crate) fn valid_action_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 512
        && id.trim() == id
        && id
            .chars()
            .all(|c| !c.is_control() && !is_format_char(c) && !matches!(c, '\u{200c}' | '\u{200d}'))
}

#[derive(Clone, Debug, PartialEq)]
pub struct A11yNode {
    pub id: u64,
    pub role: Role,
    pub name: String,
    pub value: Option<String>,
    pub bounds: Rect,
    pub state: A11yState,
    pub children: Vec<A11yNode>,
    /// Stable semantic identity for AT commands and automation ids
    /// (AT-SPI AccessibleId, UIA AutomationId, NSAccessibility
    /// identifier). `None` for purely structural nodes.
    pub action_id: Option<String>,
    /// Range payload for ProgressBar/ScrollBar nodes.
    pub range: Option<RangeValue>,
    /// Text selection as character offsets `(start, end)`; equal
    /// values are a bare caret. TextField nodes only.
    pub text_selection: Option<(usize, usize)>,
    pub live: LiveRegion,
}

impl A11yNode {
    pub fn new(id: u64, role: Role, name: impl Into<String>, bounds: Rect) -> Self {
        Self {
            id,
            role,
            name: name.into(),
            value: None,
            bounds,
            state: A11yState::default(),
            children: Vec::new(),
            action_id: None,
            range: None,
            text_selection: None,
            live: LiveRegion::None,
        }
    }
    pub fn value(mut self, v: impl Into<String>) -> Self {
        self.value = Some(v.into());
        self
    }
    pub fn state(mut self, s: A11yState) -> Self {
        self.state = s;
        self
    }
    pub fn child(mut self, c: A11yNode) -> Self {
        self.children.push(c);
        self
    }
    pub fn children(mut self, cs: Vec<A11yNode>) -> Self {
        self.children = cs;
        self
    }
    pub fn action_id(mut self, id: impl Into<String>) -> Self {
        self.action_id = Some(id.into());
        self
    }
    pub fn range(mut self, range: RangeValue) -> Self {
        self.range = Some(range);
        self
    }
    pub fn text_selection(mut self, start: usize, end: usize) -> Self {
        self.text_selection = Some((start, end));
        self
    }
    pub fn live(mut self, live: LiveRegion) -> Self {
        self.live = live;
        self
    }

    /// True when AT can operate this node: it has a stable id and
    /// is not disabled. Bridges gate Action/Invoke advertisement
    /// on this (no silent advertising).
    /// True when this node carries a usable AT identity (see
    /// [`valid_action_id`]); bridges gate pattern/interface
    /// advertisement on this, not on `action_id.is_some()`.
    pub fn has_valid_action_id(&self) -> bool {
        self.action_id.as_deref().is_some_and(valid_action_id)
    }

    pub fn is_actionable(&self) -> bool {
        // An empty/whitespace/invisible id is not a stable
        // identity: every such node would collide on the same
        // AT command target.
        self.has_valid_action_id() && !self.state.disabled
    }

    // Traversals are iterative: tree shape comes from app code
    // (and, via bridges, partly from AT clients), and a deeply
    // nested tree must not stack-overflow the bridge thread.
    pub fn find_by_action_id(&self, action_id: &str) -> Option<&A11yNode> {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if node.action_id.as_deref() == Some(action_id) {
                return Some(node);
            }
            stack.extend(node.children.iter().rev());
        }
        None
    }

    /// Parent of the node with numeric `id`, if present.
    pub fn parent_of(&self, id: u64) -> Option<&A11yNode> {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if node.children.iter().any(|c| c.id == id) {
                return Some(node);
            }
            stack.extend(node.children.iter().rev());
        }
        None
    }

    pub fn find(&self, id: u64) -> Option<&A11yNode> {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if node.id == id {
                return Some(node);
            }
            stack.extend(node.children.iter().rev());
        }
        None
    }

    /// Depth-first flattening (pre-order), as platform bridges walk it.
    pub fn flatten<'a>(&'a self, out: &mut Vec<&'a A11yNode>) {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            out.push(node);
            stack.extend(node.children.iter().rev());
        }
    }

    /// Bounded structural validation of the whole tree, iterative
    /// so hostile depth is reported instead of crashing. Codes
    /// are stable strings for tests/allowlists, mirroring the
    /// semantics audit. At most `MAX_ISSUES` are collected.
    pub fn diagnose(&self) -> Vec<&'static str> {
        const MAX_ISSUES: usize = 64;
        const MAX_DEPTH: usize = 128;
        let mut issues = Vec::new();
        let mut ids = std::collections::HashSet::new();
        let mut action_ids = std::collections::HashSet::new();
        let mut stack: Vec<(&A11yNode, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            if issues.len() >= MAX_ISSUES {
                break;
            }
            if depth > MAX_DEPTH {
                issues.push("tree-too-deep");
                continue;
            }
            if !ids.insert(node.id) {
                issues.push("duplicate-node-id");
            }
            if !display_text_is_clean(&node.name, false) {
                issues.push("name-format-chars");
            }
            if let Some(action_id) = &node.action_id {
                if action_id.trim().is_empty() {
                    issues.push("empty-action-id");
                } else if !valid_action_id(action_id) {
                    issues.push("action-id-format-chars");
                } else if !action_ids.insert(action_id.as_str()) {
                    issues.push("duplicate-action-id");
                }
            }
            if let Some(range) = node.range {
                if !range.is_sane() {
                    issues.push("range-not-sane");
                }
            }
            if let Some((start, end)) = node.text_selection {
                if start > end {
                    issues.push("text-selection-inverted");
                }
            }
            let b = node.bounds;
            if !(b.x().is_finite()
                && b.y().is_finite()
                && b.width().is_finite()
                && b.height().is_finite())
            {
                issues.push("bounds-not-finite");
            }
            stack.extend(node.children.iter().rev().map(|c| (c, depth + 1)));
        }
        issues
    }

    pub fn is_focusable(&self) -> bool {
        !self.state.disabled
            && matches!(
                self.role,
                Role::Button
                    | Role::ToggleButton
                    | Role::CheckBox
                    | Role::RadioButton
                    | Role::TextField
                    | Role::ListItem
                    | Role::TreeItem
                    | Role::Tab
                    | Role::MenuItem
                    | Role::Link
            )
    }

    pub fn focusable_ids(&self, out: &mut Vec<u64>) {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if node.is_focusable() {
                out.push(node.id);
            }
            stack.extend(node.children.iter().rev());
        }
    }

    /// (node_count, max_depth), iterative and bounded.
    pub fn shape(&self) -> (usize, usize) {
        let mut count = 0usize;
        let mut max_depth = 0usize;
        let mut stack = vec![(self, 0usize)];
        while let Some((node, depth)) = stack.pop() {
            count += 1;
            max_depth = max_depth.max(depth);
            if depth < 512 {
                stack.extend(node.children.iter().map(|c| (c, depth + 1)));
            }
        }
        (count, max_depth)
    }

    /// True when `sanitized()` would return this tree unchanged
    /// (lets `A11yShared::set` skip the clone on the hot path).
    pub fn is_sanitized(&self) -> bool {
        let mut count = 0usize;
        let mut action_ids = std::collections::HashSet::new();
        let mut stack = vec![(self, 0usize)];
        while let Some((node, depth)) = stack.pop() {
            count += 1;
            if count > 50_000 || depth > 128 {
                return false;
            }
            let b = node.bounds;
            if !(b.x().is_finite()
                && b.y().is_finite()
                && b.width().is_finite()
                && b.height().is_finite()
                && b.width() >= 0.0
                && b.height() >= 0.0)
                || node.name.len() > 1024
                || !display_text_is_clean(&node.name, false)
                || node
                    .value
                    .as_deref()
                    .is_some_and(|v| v.len() > 4096 || !display_text_is_clean(v, true))
                || node
                    .action_id
                    .as_deref()
                    .is_some_and(|v| !valid_action_id(v) || !action_ids.insert(v))
                || node
                    .range
                    .is_some_and(|r| !r.is_sane() || r.value != r.clamped_value())
                || node.text_selection.is_some_and(|(a, b)| {
                    a > b || node.value.as_deref().is_some_and(|v| b > v.chars().count())
                })
            {
                return false;
            }
            stack.extend(node.children.iter().map(|c| (c, depth + 1)));
        }
        true
    }

    /// Bounded copy safe to hand to platform bridges: depth and
    /// node-count caps, text fields truncated on char
    /// boundaries, non-finite bounds zeroed, range values
    /// clamped to their sane envelope. Iterative construction
    /// (explicit stack) so hostile depth cannot overflow.
    pub fn sanitized(&self) -> A11yNode {
        const MAX_DEPTH: usize = 128;
        const MAX_NODES: usize = 50_000;
        fn trunc(s: &str, max: usize) -> String {
            if s.len() <= max {
                return s.to_string();
            }
            // Signal truncation with an ellipsis inside the cap:
            // a silently cut name impersonates a shorter one.
            let mut cut = max.saturating_sub('\u{2026}'.len_utf8());
            while cut > 0 && !s.is_char_boundary(cut) {
                cut -= 1;
            }
            format!("{}\u{2026}", &s[..cut])
        }
        fn clean(
            node: &A11yNode,
            seen_action_ids: &mut std::collections::HashSet<String>,
        ) -> A11yNode {
            let b = node.bounds;
            let bounds = if b.x().is_finite()
                && b.y().is_finite()
                && b.width().is_finite()
                && b.height().is_finite()
            {
                Rect::new(b.x(), b.y(), b.width().max(0.0), b.height().max(0.0))
            } else {
                Rect::ZERO
            };
            let mut out = A11yNode::new(
                node.id,
                node.role,
                trunc(&clean_display_text(&node.name, false), 1024),
                bounds,
            )
            .state(node.state)
            .live(node.live);
            out.value = node
                .value
                .as_deref()
                .map(|v| trunc(&clean_display_text(v, true), 4096));
            // Identities are kept verbatim or dropped (invalid,
            // over-long, or a duplicate of an earlier node):
            // truncating/rewriting one creates collisions.
            out.action_id = node.action_id.as_deref().and_then(|v| {
                if valid_action_id(v) && seen_action_ids.insert(v.to_string()) {
                    Some(v.to_string())
                } else {
                    None
                }
            });
            out.range = node.range.map(|r| r.sanitized());
            out.text_selection = node.text_selection.map(|(a, b)| {
                let (a, b) = (a.min(b), a.max(b));
                match &out.value {
                    Some(v) => {
                        let n = v.chars().count();
                        (a.min(n), b.min(n))
                    }
                    None => (a, b),
                }
            });
            out
        }
        // Build bottom-up via an explicit work stack of frames.
        struct Frame<'a> {
            src: &'a A11yNode,
            depth: usize,
            next_child: usize,
            built: A11yNode,
        }
        let mut budget = MAX_NODES;
        let mut seen_action_ids = std::collections::HashSet::new();
        let root = clean(self, &mut seen_action_ids);
        let mut stack = vec![Frame {
            src: self,
            depth: 0,
            next_child: 0,
            built: root,
        }];
        budget -= 1;
        loop {
            let frame = stack.last_mut().unwrap();
            if frame.depth < MAX_DEPTH && frame.next_child < frame.src.children.len() && budget > 0
            {
                let child = &frame.src.children[frame.next_child];
                frame.next_child += 1;
                budget -= 1;
                let depth = frame.depth + 1;
                let built = clean(child, &mut seen_action_ids);
                stack.push(Frame {
                    src: child,
                    depth,
                    next_child: 0,
                    built,
                });
            } else {
                let done = stack.pop().unwrap().built;
                match stack.last_mut() {
                    Some(parent) => parent.built.children.push(done),
                    None => return done,
                }
            }
        }
    }
}

/// Incremental builder with auto-assigned ids.
#[derive(Default)]
pub struct A11yTreeBuilder {
    next_id: u64,
    root: Option<A11yNode>,
}

impl A11yTreeBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn next_id(&mut self) -> u64 {
        self.next_id = self.next_id.saturating_add(1);
        self.next_id
    }
    pub fn node(&mut self, role: Role, name: impl Into<String>, bounds: Rect) -> A11yNode {
        let id = self.next_id();
        A11yNode::new(id, role, name, bounds)
    }
    pub fn set_root(&mut self, root: A11yNode) {
        self.root = Some(root);
    }
    pub fn build(self) -> Option<A11yNode> {
        self.root
    }
}

/// The bridge/app rendezvous: latest tree snapshot (app writes,
/// bridges read) plus the AT command queue (bridges write, app
/// drains on the UI thread). Clone-cheap handle.
#[derive(Clone, Default)]
pub struct A11yShared {
    tree: Arc<RwLock<(Option<A11yNode>, u64)>>,
    commands: Arc<Mutex<VecDeque<A11yCommand>>>,
}

impl A11yShared {
    pub fn new() -> A11yShared {
        A11yShared::default()
    }

    /// Publish a fresh snapshot. Cheap enough per redraw (tens of
    /// nodes); bumps the generation so bridges can tell a stale
    /// provider/element from a current one.
    pub fn set(&self, tree: A11yNode) {
        // Bridges consume this snapshot: store only the bounded,
        // sanitized form so one bad surface cannot hand AT a
        // 10k-deep tree or megabyte names.
        let tree = if tree.is_sanitized() {
            tree
        } else {
            tree.sanitized()
        };
        let mut guard = self.tree.write().unwrap_or_else(|e| e.into_inner());
        guard.0 = Some(tree);
        guard.1 = guard.1.wrapping_add(1);
    }

    /// Latest snapshot and its generation.
    pub fn snapshot(&self) -> (Option<A11yNode>, u64) {
        let guard = self.tree.read().unwrap_or_else(|e| e.into_inner());
        (guard.0.clone(), guard.1)
    }

    /// Queue an AT command for the app. Bounded: a misbehaving or
    /// racing AT client cannot grow this without limit; excess
    /// commands are dropped (the newest state is in the snapshot).
    pub fn push_command(&self, command: A11yCommand) {
        const MAX_PENDING: usize = 256;
        // AT clients are external input: reject commands that can
        // never be honoured (empty target, non-finite value)
        // instead of queueing them for the app to trip over, and
        // normalise an inverted text selection. SetText payloads
        // are bounded on a char boundary so one client cannot
        // queue megabytes of text.
        const MAX_TEXT_BYTES: usize = 64 * 1024;
        if command.action_id().trim().is_empty() {
            return;
        }
        let command = match command {
            A11yCommand::SetValue { value, .. } if !value.is_finite() => return,
            A11yCommand::SetTextSelection {
                action_id,
                start,
                end,
            } => A11yCommand::SetTextSelection {
                action_id,
                start: start.min(end),
                end: start.max(end),
            },
            A11yCommand::SetText {
                action_id,
                mut text,
            } => {
                if text.len() > MAX_TEXT_BYTES {
                    let mut cut = MAX_TEXT_BYTES;
                    while !text.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    text.truncate(cut);
                }
                A11yCommand::SetText { action_id, text }
            }
            other => other,
        };
        let mut guard = self.commands.lock().unwrap_or_else(|e| e.into_inner());
        // Coalesce a queued Focus for the same target: only the
        // latest focus request matters, and a client repeating it
        // must not evict real activations from the bounded queue.
        if let A11yCommand::Focus { action_id } = &command {
            if guard
                .iter()
                .any(|c| matches!(c, A11yCommand::Focus { action_id: a } if a == action_id))
            {
                return;
            }
        }
        if guard.len() < MAX_PENDING {
            guard.push_back(command);
        }
    }

    /// Take all pending commands (app UI thread, once per frame).
    pub fn drain_commands(&self) -> Vec<A11yCommand> {
        let mut guard = self.commands.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain(..).collect()
    }

    pub fn pending_commands(&self) -> usize {
        self.commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_find_flatten_focusable() {
        let mut b = A11yTreeBuilder::new();
        let item = b
            .node(Role::ListItem, "file.txt", Rect::new(0.0, 0.0, 100.0, 30.0))
            .state(A11yState {
                selected: true,
                ..Default::default()
            });
        let item_id = item.id;
        let btn = b.node(Role::Button, "Open", Rect::new(0.0, 40.0, 80.0, 30.0));
        let disabled = b
            .node(Role::Button, "Delete", Rect::new(0.0, 80.0, 80.0, 30.0))
            .state(A11yState {
                disabled: true,
                ..Default::default()
            });
        let root = b
            .node(
                Role::Window,
                "CrabbyFiles",
                Rect::new(0.0, 0.0, 800.0, 600.0),
            )
            .children(vec![item, btn, disabled]);
        b.set_root(root);
        let tree = b.build().unwrap();
        assert_eq!(tree.find(item_id).unwrap().name, "file.txt");
        assert!(tree.find(9999).is_none());
        let mut flat = Vec::new();
        tree.flatten(&mut flat);
        assert_eq!(flat.len(), 4);
        let mut focusable = Vec::new();
        tree.focusable_ids(&mut focusable);
        assert_eq!(focusable.len(), 2); // list item + enabled button
    }

    #[test]
    fn shared_snapshot_and_command_queue() {
        let shared = A11yShared::new();
        assert_eq!(shared.snapshot(), (None, 0));
        let node = A11yNode::new(1, Role::Button, "Open", Rect::ZERO).action_id("nav.open");
        assert!(node.is_actionable());
        let disabled = A11yNode::new(2, Role::Button, "Back", Rect::ZERO)
            .action_id("nav.back")
            .state(A11yState {
                disabled: true,
                ..Default::default()
            });
        assert!(!disabled.is_actionable());
        let root = A11yNode::new(0, Role::Window, "W", Rect::ZERO).children(vec![node, disabled]);
        assert_eq!(root.find_by_action_id("nav.back").unwrap().id, 2);
        assert_eq!(root.parent_of(2).unwrap().id, 0);
        shared.set(root);
        let (snap, gen) = shared.snapshot();
        assert_eq!(gen, 1);
        assert!(snap.is_some());
        shared.push_command(A11yCommand::Activate {
            action_id: "nav.open".into(),
        });
        shared.push_command(A11yCommand::SetValue {
            action_id: "list.scroll".into(),
            value: 0.5,
        });
        assert_eq!(shared.pending_commands(), 2);
        let drained = shared.drain_commands();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].action_id(), "nav.open");
        assert!(shared.drain_commands().is_empty());
        // Queue is bounded (distinct targets; repeats of one
        // Focus target coalesce instead of filling the queue).
        for i in 0..300 {
            shared.push_command(A11yCommand::Focus {
                action_id: format!("x{i}"),
            });
        }
        assert_eq!(shared.pending_commands(), 256);
    }

    #[test]
    fn range_clamps() {
        let r = RangeValue::new(150.0, 0.0, 100.0);
        assert_eq!(r.clamped_value(), 100.0);
    }

    #[test]
    fn range_value_never_leaks_non_finite() {
        assert_eq!(RangeValue::new(f64::NAN, 0.0, 100.0).clamped_value(), 0.0);
        assert_eq!(
            RangeValue::new(f64::INFINITY, 0.0, 100.0).clamped_value(),
            100.0
        );
        assert_eq!(
            RangeValue::new(50.0, f64::NAN, f64::NAN).clamped_value(),
            0.0
        );
        assert_eq!(RangeValue::new(50.0, 100.0, 0.0).clamped_value(), 50.0);
        assert!(!RangeValue::new(f64::NAN, 0.0, 1.0).is_sane());
        assert!(RangeValue::new(0.5, 0.0, 1.0).is_sane());
    }

    #[test]
    fn diagnose_catches_duplicates_empty_ids_and_bad_payloads() {
        let root = A11yNode::new(1, Role::Window, "W", Rect::ZERO).children(vec![
            A11yNode::new(2, Role::Button, "A", Rect::ZERO).action_id("dup"),
            A11yNode::new(2, Role::Button, "B", Rect::ZERO).action_id("dup"),
            A11yNode::new(3, Role::Button, "C", Rect::ZERO).action_id("  "),
            A11yNode::new(4, Role::TextField, "D", Rect::ZERO).text_selection(9, 2),
            A11yNode::new(5, Role::ProgressBar, "E", Rect::ZERO).range(RangeValue::new(
                f64::NAN,
                0.0,
                1.0,
            )),
            A11yNode::new(6, Role::Label, "F", Rect::new(f32::NAN, 0.0, 10.0, 10.0)),
        ]);
        let codes = root.diagnose();
        for want in [
            "duplicate-node-id",
            "duplicate-action-id",
            "empty-action-id",
            "text-selection-inverted",
            "range-not-sane",
            "bounds-not-finite",
        ] {
            assert!(codes.contains(&want), "missing {want} in {codes:?}");
        }
        // Empty id is not actionable.
        assert!(!root.children[2].is_actionable());
    }

    #[test]
    fn deep_tree_traversals_do_not_overflow_the_stack() {
        // Depth is 2_000 here, not larger: Clone/Drop on A11yNode
        // are still derived-recursive (an iterative Drop breaks
        // partial moves of node fields in the bridge modules),
        // so extreme depth remains a known limit — diagnose()
        // flags trees past 128 levels long before that.
        let mut node = A11yNode::new(0, Role::Label, "leaf", Rect::ZERO).action_id("deep.leaf");
        for i in 1..2_000u64 {
            node = A11yNode::new(i, Role::Group, "g", Rect::ZERO).child(node);
        }
        assert!(node.find_by_action_id("deep.leaf").is_some());
        assert!(node.find(0).is_some());
        let mut flat = Vec::new();
        node.flatten(&mut flat);
        assert_eq!(flat.len(), 2_000);
        assert!(node.diagnose().contains(&"tree-too-deep"));
    }

    #[test]
    fn command_queue_rejects_and_coalesces_hostile_input() {
        let shared = A11yShared::new();
        shared.push_command(A11yCommand::Activate {
            action_id: "  ".into(),
        });
        shared.push_command(A11yCommand::SetValue {
            action_id: "slider".into(),
            value: f64::NAN,
        });
        assert_eq!(shared.pending_commands(), 0);
        shared.push_command(A11yCommand::SetTextSelection {
            action_id: "field".into(),
            start: 9,
            end: 2,
        });
        for _ in 0..50 {
            shared.push_command(A11yCommand::Focus {
                action_id: "nav.back".into(),
            });
        }
        let drained = shared.drain_commands();
        assert_eq!(drained.len(), 2, "focus repeats coalesced: {drained:?}");
        assert!(matches!(
            drained[0],
            A11yCommand::SetTextSelection {
                start: 2,
                end: 9,
                ..
            }
        ));
        // Oversized text is truncated on a char boundary.
        shared.push_command(A11yCommand::SetText {
            action_id: "field".into(),
            text: "\u{1f600}".repeat(40_000),
        });
        let drained = shared.drain_commands();
        match &drained[0] {
            A11yCommand::SetText { text, .. } => {
                assert!(text.len() <= 64 * 1024);
                assert!(text.chars().all(|c| c == '\u{1f600}'));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    #[test]
    fn sanitized_bounds_hostile_trees() {
        let mut node = A11yNode::new(
            1,
            Role::Button,
            "x".repeat(5000),
            Rect::new(f32::NAN, 0.0, -5.0, 10.0),
        )
        .range(RangeValue::new(f64::NAN, 0.0, 100.0));
        node.text_selection = Some((9, 2));
        for i in 0..300u64 {
            node = A11yNode::new(100 + i, Role::Group, "g", Rect::ZERO).child(node);
        }
        let clean = node.sanitized();
        let (count, depth) = clean.shape();
        assert!(depth <= 128, "depth {depth}");
        assert!(count <= 129);
        // Shared store only ever holds the sanitized form.
        let shared = A11yShared::new();
        shared.set(node);
        let (snapshot, generation) = shared.snapshot();
        assert_eq!(generation, 1);
        assert!(snapshot.unwrap().shape().1 <= 128);
        // Range envelope: finite min + infinite max stays ordered.
        let r = A11yNode::new(1, Role::ProgressBar, "p", Rect::ZERO)
            .range(RangeValue::new(50.0, 10.0, f64::INFINITY))
            .sanitized()
            .range
            .unwrap();
        assert!(r.is_sane() && r.min <= r.value && r.value <= r.max, "{r:?}");
        assert!(!A11yNode::new(1, Role::Button, "x".repeat(5000), Rect::ZERO).is_sanitized());
        assert!(A11yNode::new(1, Role::Button, "ok", Rect::ZERO).is_sanitized());
    }

    #[test]
    fn proof43_sanitized_format_chars_and_identity_truncation() {
        // Bidi/format chars are stripped from display text; an
        // action id carrying them is dropped, never rewritten
        // into a different identity.
        let node = A11yNode::new(1, Role::Button, "Safe\u{202e}evil\u{200b}", Rect::ZERO)
            .value("a\u{2066}b")
            .action_id("nav\u{200b}.open");
        assert!(!node.is_sanitized());
        assert!(!node.is_actionable());
        let clean = node.sanitized();
        assert_eq!(clean.name, "Safeevil");
        assert_eq!(clean.value.as_deref(), Some("ab"));
        assert_eq!(clean.action_id, None);
        // An id of only invisible chars is not an identity.
        let ghost = A11yNode::new(2, Role::Button, "B", Rect::ZERO).action_id("\u{200b}\u{feff}");
        assert!(!ghost.is_actionable());
        // Over-long ids are dropped instead of truncated into a
        // collision with a sibling sharing the prefix.
        let long = format!("row:/{}", "a".repeat(600));
        let node = A11yNode::new(3, Role::ListItem, "f", Rect::ZERO).action_id(long);
        assert_eq!(node.sanitized().action_id, None);
        // Duplicate action ids: only the first stays actionable.
        let tree = A11yNode::new(4, Role::Window, "W", Rect::ZERO).children(vec![
            A11yNode::new(5, Role::Button, "A", Rect::ZERO).action_id("dup"),
            A11yNode::new(6, Role::Button, "B", Rect::ZERO).action_id("dup"),
        ]);
        let clean = tree.sanitized();
        assert_eq!(clean.children[0].action_id.as_deref(), Some("dup"));
        assert_eq!(clean.children[1].action_id, None);
        // Truncated names signal truncation instead of silently
        // impersonating a shorter name.
        let node = A11yNode::new(7, Role::Label, "x".repeat(2000), Rect::ZERO).sanitized();
        assert!(node.name.ends_with('\u{2026}'), "{}", node.name.len());
        assert!(node.name.len() <= 1024);
        // Selection is clamped to the value it indexes.
        let field = A11yNode::new(8, Role::TextField, "F", Rect::ZERO)
            .value("abc")
            .text_selection(2, 999);
        assert_eq!(field.sanitized().text_selection, Some((2, 3)));
    }
    #[test]
    fn proof85_extended_format_set_is_stripped() {
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{2028}',
            '\u{2029}',
            '\u{206a}',
            '\u{fe0f}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0100}',
        ] {
            assert!(is_format_char(c), "{c:?}");
            assert_eq!(clean_display_text(&format!("a{c}b"), false), "ab");
        }
    }

    #[test]
    fn proof97_canonical_extended_format_set_stripped_zwj_kept() {
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2800}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
        ] {
            assert!(is_format_char(c), "{c:?}");
            assert_eq!(clean_display_text(&format!("a{c}b"), false), "ab");
            assert!(!valid_action_id(&format!("nav{c}.open")), "{c:?}");
        }
        // ZWJ/ZWNJ deliberately kept in display, never in identities.
        assert_eq!(
            clean_display_text("a\u{200d}b\u{200c}c", false),
            "a\u{200d}b\u{200c}c"
        );
        assert!(!valid_action_id("nav\u{200d}.open"));
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_char('a')));
    }
}
