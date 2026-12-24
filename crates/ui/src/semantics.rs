//! Semantics model: the rich accessibility-tree layer above
//! [`crate::accessibility::A11yNode`].
//!
//! `A11yNode` is the wire-facing snapshot the AT-SPI / UIA /
//! NSAccessibility bridges consume: role, name, value, state,
//! bounds, stable `action_id`. It deliberately has no help text,
//! heading levels, labelled-by relations, set position, validity,
//! or table structure (see `docs/ACCESSIBILITY.md`, "Model gaps").
//! [`SemanticNode`] carries those, converts down to `A11yNode` for
//! today's bridges (folding description into the value channel the
//! bridges already expose as Description), and — more importantly
//! — can be **audited**: [`audit_tree`] lints a tree the way
//! Accessibility Insights / axe lint a DOM, so a surface that
//! ships an unnamed button or a dangling labelled-by fails a unit
//! test instead of failing a screen-reader user.
//!
//! Also here: accessible name/description computation
//! (labelled-by > name > value, per ARIA accname), reading order
//! (document order and visual row order, RTL-aware), and the
//! live-region announcement queue (polite/assertive, coalescing,
//! expiry) the bridges' `Announcement` events should be fed from.

use std::collections::{HashMap, HashSet};

use foundation::Rect;

use crate::accessibility::{A11yNode, A11yState, LiveRegion, RangeValue, Role};

/// `aria-current` token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Current {
    #[default]
    None,
    Page,
    Step,
    Location,
    Date,
    Time,
    /// Generic current item (selected nav entry, current folder).
    True,
}

/// Orientation for sliders, scroll bars, tab lists, toolbars.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Orientation {
    #[default]
    Horizontal,
    Vertical,
}

/// One node of the rich semantics tree. Builder-style, mirroring
/// `A11yNode`, so app code can migrate field by field.
#[derive(Clone, Debug, PartialEq)]
pub struct SemanticNode {
    pub role: Role,
    /// Accessible name. Empty means "compute from labelled_by /
    /// contents"; interactive nodes must end up with a name.
    pub name: String,
    /// Help / description text, distinct from `value`
    /// (AT-SPI Description, UIA HelpText, NSAccessibility help).
    pub description: Option<String>,
    /// Current value as text (field contents, selected option...).
    pub value: Option<String>,
    pub bounds: Rect,
    pub state: A11yState,
    pub children: Vec<SemanticNode>,
    /// Stable semantic identity (`nav.back`, `row:/path`).
    pub action_id: Option<String>,
    pub range: Option<RangeValue>,
    pub text_selection: Option<(usize, usize)>,
    pub live: LiveRegion,
    /// Heading level 1..=6 for heading-like labels/groups.
    pub heading_level: Option<u8>,
    /// action_ids of nodes that label this one (accname step 2).
    pub labelled_by: Vec<String>,
    /// action_ids of nodes that describe this one.
    pub described_by: Vec<String>,
    /// 1-based position within a set (list item, tab, radio) and
    /// the set size: "3 of 12" announcements.
    pub pos_in_set: Option<u32>,
    pub set_size: Option<u32>,
    /// Tree depth level (1-based) for tree items.
    pub level: Option<u32>,
    pub orientation: Orientation,
    /// Form-field validity: required, invalid + error text.
    pub required: bool,
    pub invalid: bool,
    pub error_text: Option<String>,
    /// Content is loading/updating; AT should wait.
    pub busy: bool,
    pub current: Current,
    /// Presentational / decorative: pruned from reading order and
    /// name computation (aria-hidden / role=presentation).
    pub hidden: bool,
    /// Keyboard shortcut that activates this node, for
    /// aria-keyshortcuts / AT-SPI attributes ("Ctrl+Shift+N").
    pub shortcut: Option<String>,
    /// Placeholder text for fields. Never a substitute for a name;
    /// the audit flags fields that try.
    pub placeholder: Option<String>,
}

impl SemanticNode {
    pub fn new(role: Role, name: impl Into<String>, bounds: Rect) -> Self {
        Self {
            role,
            name: name.into(),
            description: None,
            value: None,
            bounds,
            state: A11yState::default(),
            children: Vec::new(),
            action_id: None,
            range: None,
            text_selection: None,
            live: LiveRegion::None,
            heading_level: None,
            labelled_by: Vec::new(),
            described_by: Vec::new(),
            pos_in_set: None,
            set_size: None,
            level: None,
            orientation: Orientation::default(),
            required: false,
            invalid: false,
            error_text: None,
            busy: false,
            current: Current::None,
            hidden: false,
            shortcut: None,
            placeholder: None,
        }
    }

    pub fn description(mut self, d: impl Into<String>) -> Self {
        self.description = Some(d.into());
        self
    }
    pub fn value(mut self, v: impl Into<String>) -> Self {
        self.value = Some(v.into());
        self
    }
    pub fn state(mut self, s: A11yState) -> Self {
        self.state = s;
        self
    }
    pub fn child(mut self, c: SemanticNode) -> Self {
        self.children.push(c);
        self
    }
    pub fn children(mut self, cs: Vec<SemanticNode>) -> Self {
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
    pub fn live(mut self, live: LiveRegion) -> Self {
        self.live = live;
        self
    }
    pub fn heading(mut self, level: u8) -> Self {
        self.heading_level = Some(level.clamp(1, 6));
        self
    }
    pub fn labelled_by(mut self, ids: &[&str]) -> Self {
        self.labelled_by = ids.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn described_by(mut self, ids: &[&str]) -> Self {
        self.described_by = ids.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn set_position(mut self, pos: u32, size: u32) -> Self {
        self.pos_in_set = Some(pos);
        self.set_size = Some(size);
        self
    }
    pub fn level(mut self, level: u32) -> Self {
        self.level = Some(level.max(1));
        self
    }
    pub fn orientation(mut self, o: Orientation) -> Self {
        self.orientation = o;
        self
    }
    pub fn required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }
    pub fn invalid(mut self, error: impl Into<String>) -> Self {
        self.invalid = true;
        self.error_text = Some(error.into());
        self
    }
    pub fn busy(mut self, busy: bool) -> Self {
        self.busy = busy;
        self
    }
    pub fn current(mut self, current: Current) -> Self {
        self.current = current;
        self
    }
    pub fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }
    pub fn shortcut(mut self, shortcut: impl Into<String>) -> Self {
        self.shortcut = Some(shortcut.into());
        self
    }
    pub fn placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = Some(placeholder.into());
        self
    }

    pub fn is_interactive(&self) -> bool {
        matches!(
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
                | Role::ScrollBar
        )
    }

    pub fn find_by_action_id(&self, action_id: &str) -> Option<&SemanticNode> {
        // Iterative: tree shape is app/plugin-influenced and a
        // deep tree must not overflow the bridge thread.
        let mut stack: Vec<(&SemanticNode, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            if node.action_id.as_deref() == Some(action_id) {
                return Some(node);
            }
            if depth < 256 {
                stack.extend(node.children.iter().rev().map(|c| (c, depth + 1)));
            }
        }
        None
    }

    /// (node_count, max_depth), iterative and bounded.
    pub fn shape(&self) -> (usize, usize) {
        let mut count = 0usize;
        let mut max_depth = 0usize;
        let mut stack: Vec<(&SemanticNode, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            count += 1;
            max_depth = max_depth.max(depth);
            if depth < 512 {
                stack.extend(node.children.iter().map(|c| (c, depth + 1)));
            }
        }
        (count, max_depth)
    }

    /// Text alternative of this subtree: own name plus visible
    /// descendant label text, space-joined (accname "name from
    /// contents" for buttons/links/headings).
    fn text_alternative(&self) -> String {
        // Iterative, depth- and length-bounded: a name-from-
        // contents computation must not recurse or concatenate
        // an unbounded subtree into one announcement.
        const MAX_NAME_CHARS: usize = 1024;
        let mut out = String::new();
        let mut stack: Vec<(&SemanticNode, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            if node.hidden || out.chars().count() >= MAX_NAME_CHARS {
                continue;
            }
            if !node.name.trim().is_empty() {
                if !out.is_empty() {
                    out.push(' ');
                }
                // Cap the push itself: one huge name must not be
                // copied whole only to be truncated afterwards.
                let room = MAX_NAME_CHARS.saturating_sub(out.chars().count());
                out.extend(node.name.trim().chars().take(room));
            }
            if depth < 64 {
                stack.extend(
                    node.children
                        .iter()
                        .rev()
                        .filter(|c| matches!(c.role, Role::Label | Role::Image))
                        .map(|c| (c, depth + 1)),
                );
            }
        }
        out.chars().take(MAX_NAME_CHARS).collect()
    }

    /// Convert to the bridge-facing snapshot node, assigning
    /// positional ids depth-first from `next_id`. Description and
    /// error text fold into the value channel when no value is
    /// set, because that is what today's bridges expose as
    /// Description/HelpText; when both exist the value wins and
    /// the description is appended after an em-dash-free
    /// separator. Hidden subtrees are pruned.
    pub fn to_a11y_node(&self, next_id: &mut u64) -> Option<A11yNode> {
        // Depth AND total-node budget (breadth is bounded too,
        // matching A11yNode::sanitized).
        let mut budget = 50_000usize;
        self.to_a11y_at(next_id, 0, &mut budget)
    }

    fn to_a11y_at(&self, next_id: &mut u64, depth: usize, budget: &mut usize) -> Option<A11yNode> {
        if self.hidden || depth > 128 || *budget == 0 {
            return None;
        }
        *budget -= 1;
        *next_id = next_id.saturating_add(1);
        let id = *next_id;
        let mut node = A11yNode::new(id, self.role, self.name.clone(), self.bounds)
            .state(self.state)
            .live(self.live);
        if let Some(action_id) = &self.action_id {
            node = node.action_id(action_id.clone());
        }
        if let Some(range) = self.range {
            node = node.range(range);
        }
        if let Some((start, end)) = self.text_selection {
            node = node.text_selection(start, end);
        }
        // Rich facts the bridge snapshot has no field for yet
        // (set position, current, shortcut, heading level, tree
        // level, required) fold into the description channel in
        // screen-reader phrasing, so they reach AT today instead
        // of being silently dropped. When bridges grow native
        // fields (AT-SPI attributes / UIA properties), these move
        // there and this folding shrinks.
        let mut extras: Vec<String> = Vec::new();
        if self.invalid {
            if let Some(e) = &self.error_text {
                extras.push(e.clone());
            }
        } else if let Some(d) = &self.description {
            if !d.is_empty() {
                extras.push(d.clone());
            }
        }
        if let (Some(pos), Some(size)) = (self.pos_in_set, self.set_size) {
            // Only announce a coherent position; audit_tree flags
            // the bogus pair, the bridge must not speak it.
            if size > 1 && pos >= 1 && pos <= size {
                extras.push(format!("{pos} of {size}"));
            }
        }
        if self.current != Current::None {
            extras.push("current".to_string());
        }
        if let Some(level) = self.level {
            if (2..=128).contains(&level) {
                extras.push(format!("level {level}"));
            }
        }
        if let Some(heading) = self.heading_level {
            if (1..=6).contains(&heading) {
                extras.push(format!("heading level {heading}"));
            }
        }
        if self.required {
            extras.push("required".to_string());
        }
        if let Some(shortcut) = &self.shortcut {
            if !shortcut.is_empty() {
                extras.push(shortcut.clone());
            }
        }
        let extra = if extras.is_empty() {
            None
        } else {
            Some(extras.join(", "))
        };
        node.value = match (&self.value, &extra) {
            (Some(v), Some(d)) if !d.is_empty() => Some(format!("{v} - {d}")),
            (Some(v), _) => Some(v.clone()),
            (None, Some(d)) => Some(d.clone()),
            (None, None) => None,
        };
        node.children = self
            .children
            .iter()
            .filter_map(|c| c.to_a11y_at(next_id, depth + 1, budget))
            .collect();
        Some(node)
    }

    /// Lift an existing bridge snapshot into the rich model
    /// (fields the snapshot lacks take defaults).
    pub fn from_a11y_node(node: &A11yNode) -> SemanticNode {
        let mut budget = 50_000usize;
        Self::from_a11y_at(node, 0, &mut budget)
    }

    fn from_a11y_at(node: &A11yNode, depth: usize, budget: &mut usize) -> SemanticNode {
        *budget = budget.saturating_sub(1);
        let mut out = SemanticNode::new(node.role, node.name.clone(), node.bounds)
            .state(node.state)
            .live(node.live);
        out.value = node.value.clone();
        out.action_id = node.action_id.clone();
        out.range = node.range;
        out.text_selection = node.text_selection;
        if depth < 128 {
            // Check the budget before each child (a take() count
            // snapshotted up front would let nested breadth
            // multiply past the cap).
            for c in &node.children {
                if *budget == 0 {
                    break;
                }
                out.children
                    .push(SemanticNode::from_a11y_at(c, depth + 1, budget));
            }
        }
        out
    }
}

/// Accessible name computation (ARIA accname, simplified):
/// labelled-by targets' text alternatives, else own name / name
/// from contents, else value for value-bearing roles. Placeholder
/// is *not* a name source.
pub fn accessible_name(root: &SemanticNode, node: &SemanticNode) -> String {
    if !node.labelled_by.is_empty() {
        let mut parts = Vec::new();
        // A repeated (or self) reference must not repeat the
        // label text in the computed name.
        let mut seen = std::collections::HashSet::new();
        for id in node.labelled_by.iter().filter(|id| seen.insert(*id)) {
            if let Some(target) = root.find_by_action_id(id) {
                let text = target.text_alternative();
                if !text.is_empty() {
                    parts.push(text);
                }
            }
        }
        if !parts.is_empty() {
            return parts.join(" ");
        }
    }
    let own = node.text_alternative();
    if !own.is_empty() {
        return own;
    }
    match node.role {
        Role::TextField | Role::ProgressBar | Role::ScrollBar => {
            node.value.clone().unwrap_or_default()
        }
        _ => String::new(),
    }
}

/// Accessible description: described-by targets, else the
/// description field, else (when invalid) the error text.
pub fn accessible_description(root: &SemanticNode, node: &SemanticNode) -> String {
    if !node.described_by.is_empty() {
        let mut parts = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for id in node.described_by.iter().filter(|id| seen.insert(*id)) {
            if let Some(target) = root.find_by_action_id(id) {
                let text = target.text_alternative();
                if !text.is_empty() {
                    parts.push(text);
                }
            }
        }
        if !parts.is_empty() {
            return parts.join(" ");
        }
    }
    if node.invalid {
        if let Some(error) = &node.error_text {
            return error.clone();
        }
    }
    node.description.clone().unwrap_or_default()
}

/// Reading order: depth-first document order, hidden subtrees
/// pruned. This is the order a screen reader's browse mode walks.
pub fn reading_order(root: &SemanticNode) -> Vec<&SemanticNode> {
    let mut out = Vec::new();
    let mut stack: Vec<(&SemanticNode, usize)> = vec![(root, 0)];
    while let Some((node, depth)) = stack.pop() {
        if node.hidden {
            continue;
        }
        out.push(node);
        if depth < 256 {
            stack.extend(node.children.iter().rev().map(|c| (c, depth + 1)));
        }
    }
    out
}

/// Visual reading order of a flat set of siblings: group into
/// rows by vertical overlap (a node joins the current row when
/// its centre is within the row's span), then sort each row by x
/// (mirrored for RTL). Used to check that document order and
/// visual order agree, and for spatial "next" in card grids.
pub fn visual_order<'a>(nodes: &[&'a SemanticNode], rtl: bool) -> Vec<&'a SemanticNode> {
    let mut sorted: Vec<&SemanticNode> = nodes.iter().copied().filter(|n| !n.hidden).collect();
    sorted.sort_by(|a, b| {
        a.bounds
            .center()
            .y
            .partial_cmp(&b.bounds.center().y)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut rows: Vec<Vec<&SemanticNode>> = Vec::new();
    for node in sorted {
        let cy = node.bounds.center().y;
        match rows.last_mut() {
            Some(row)
                if row
                    .iter()
                    .any(|n| cy >= n.bounds.top() && cy <= n.bounds.bottom()) =>
            {
                row.push(node);
            }
            _ => rows.push(vec![node]),
        }
    }
    let mut out = Vec::new();
    for mut row in rows {
        row.sort_by(|a, b| {
            let ord = a
                .bounds
                .left()
                .partial_cmp(&b.bounds.left())
                .unwrap_or(std::cmp::Ordering::Equal);
            if rtl {
                ord.reverse()
            } else {
                ord
            }
        });
        out.extend(row);
    }
    out
}

// ---------- audit ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SemanticIssue {
    pub severity: Severity,
    /// Stable rule code (`unnamed-interactive`, ...) for tests
    /// and allowlists.
    pub code: &'static str,
    /// action_id of the offending node, when it has one.
    pub action_id: Option<String>,
    /// Human-readable path: `Window > Toolbar > Button`.
    pub path: String,
    pub message: String,
}

/// Lint a semantics tree. Errors are things that break AT users
/// (unnamed control, dangling relation, duplicate stable id);
/// warnings are quality issues (heading skip, live region on a
/// control, placeholder-as-label). Hidden subtrees are skipped,
/// except that relations pointing *into* them still resolve.
pub fn audit_tree(root: &SemanticNode) -> Vec<SemanticIssue> {
    let mut issues = Vec::new();
    // Index every action_id in the whole tree (including hidden)
    // for relation resolution and duplicate detection.
    let mut ids: HashMap<&str, usize> = HashMap::new();
    {
        let mut stack: Vec<(&SemanticNode, usize)> = vec![(root, 0)];
        while let Some((node, depth)) = stack.pop() {
            if let Some(id) = &node.action_id {
                *ids.entry(id.as_str()).or_default() += 1;
            }
            if depth < 256 {
                stack.extend(node.children.iter().map(|c| (c, depth + 1)));
            }
        }
    }

    struct Ctx<'a> {
        root: &'a SemanticNode,
        ids: &'a HashMap<&'a str, usize>,
        last_heading: Option<u8>,
        seen_ids: HashSet<String>,
    }
    fn walk(
        node: &SemanticNode,
        parent: Option<&SemanticNode>,
        path: &str,
        ctx: &mut Ctx,
        issues: &mut Vec<SemanticIssue>,
    ) {
        walk_at(node, parent, path, ctx, issues, 0);
    }

    fn walk_at(
        node: &SemanticNode,
        parent: Option<&SemanticNode>,
        path: &str,
        ctx: &mut Ctx,
        issues: &mut Vec<SemanticIssue>,
        depth: usize,
    ) {
        if node.hidden || depth > 256 || issues.len() > 10_000 {
            return;
        }
        let here = if path.is_empty() {
            format!("{:?}", node.role)
        } else {
            format!("{path} > {:?}", node.role)
        };
        let mut push = |severity: Severity, code: &'static str, message: String| {
            issues.push(SemanticIssue {
                severity,
                code,
                action_id: node.action_id.clone(),
                path: here.clone(),
                message,
            });
        };

        if let Some(id) = &node.action_id {
            if id.trim().is_empty() {
                push(
                    Severity::Error,
                    "empty-action-id",
                    "action_id is empty; AT commands cannot target this node distinctly".into(),
                );
            }
            if ctx.ids.get(id.as_str()).copied().unwrap_or(0) > 1
                && !ctx.seen_ids.insert(id.clone())
            {
                push(
                    Severity::Error,
                    "duplicate-action-id",
                    format!("action_id {id:?} is used by more than one node; AT commands would be ambiguous"),
                );
            }
        }

        let name = accessible_name(ctx.root, node);
        if node.is_interactive() && name.trim().is_empty() {
            if node.placeholder.is_some() {
                push(
                    Severity::Error,
                    "placeholder-as-label",
                    "field relies on its placeholder as its only label; placeholders vanish on input and are not an accessible name".into(),
                );
            } else {
                push(
                    Severity::Error,
                    "unnamed-interactive",
                    format!("{:?} has no accessible name", node.role),
                );
            }
        }
        if node.role == Role::Image && name.trim().is_empty() {
            push(
                Severity::Warning,
                "unnamed-image",
                "image has no name; mark it hidden if decorative".into(),
            );
        }
        if node.is_interactive() && node.bounds.is_empty() {
            push(
                Severity::Warning,
                "zero-bounds-interactive",
                "interactive node has empty bounds; magnifiers and touch exploration cannot find it".into(),
            );
        }
        // Nested interactive: a button inside a button (or link in
        // link) cannot be operated distinctly by AT.
        if node.is_interactive() {
            if let Some(p) = parent {
                if p.is_interactive()
                    && !matches!(
                        p.role,
                        Role::ListItem | Role::TreeItem | Role::Tab | Role::MenuItem
                    )
                {
                    push(
                        Severity::Error,
                        "nested-interactive",
                        format!("{:?} is nested inside interactive {:?}", node.role, p.role),
                    );
                }
            }
        }
        // Structural parent rules.
        let parent_role = parent.map(|p| p.role);
        let structural = match node.role {
            Role::ListItem => Some((Role::List, "listitem-outside-list")),
            Role::TreeItem => Some((Role::Tree, "treeitem-outside-tree")),
            Role::Tab => Some((Role::TabList, "tab-outside-tablist")),
            Role::MenuItem => Some((Role::Menu, "menuitem-outside-menu")),
            _ => None,
        };
        if let Some((want, code)) = structural {
            if parent_role != Some(want) {
                push(
                    Severity::Warning,
                    code,
                    format!("{:?} should be a direct child of {:?}", node.role, want),
                );
            }
        }
        // Relations must resolve.
        for (kind, refs) in [
            ("labelled-by", &node.labelled_by),
            ("described-by", &node.described_by),
        ] {
            let mut seen_refs = std::collections::HashSet::new();
            for r in refs {
                if !seen_refs.insert(r.as_str()) {
                    push(
                        Severity::Warning,
                        "duplicate-relation",
                        format!("{kind} references {r:?} more than once"),
                    );
                }
                if node.action_id.as_deref() == Some(r.as_str()) {
                    push(
                        Severity::Error,
                        "self-relation",
                        format!("{kind} references the node itself"),
                    );
                } else if !ctx.ids.contains_key(r.as_str()) {
                    push(
                        Severity::Error,
                        "dangling-relation",
                        format!("{kind} references missing action_id {r:?}"),
                    );
                }
            }
        }
        // Headings: non-empty, levels do not skip.
        if let Some(level) = node.heading_level {
            // heading_level is a pub field; the builder clamps to
            // 1..=6 but direct assignment can exceed it (and 255
            // used to overflow `prev + 1` below).
            if !(1..=6).contains(&level) {
                push(
                    Severity::Error,
                    "heading-level-out-of-range",
                    format!("heading level {level} is outside 1..=6"),
                );
            }
            if name.trim().is_empty() {
                push(
                    Severity::Error,
                    "empty-heading",
                    "heading has no text".into(),
                );
            }
            if let Some(prev) = ctx.last_heading {
                if level > prev.saturating_add(1) {
                    push(
                        Severity::Warning,
                        "heading-level-skip",
                        format!("heading level jumps from {prev} to {level}"),
                    );
                }
            }
            ctx.last_heading = Some(level);
        }
        // Range sanity.
        if let Some(range) = node.range {
            if !range.is_sane() {
                // NaN comparisons are all false, so a NaN range
                // previously sailed through every check below.
                push(
                    Severity::Error,
                    "range-not-sane",
                    format!(
                        "range value/min/max/step must be finite and ordered, got {}/{}/{}/{}",
                        range.value, range.min, range.max, range.step
                    ),
                );
            } else if range.max < range.min {
                push(
                    Severity::Error,
                    "range-inverted",
                    format!("range max {} is below min {}", range.max, range.min),
                );
            } else if range.value < range.min || range.value > range.max {
                push(
                    Severity::Warning,
                    "range-value-out-of-bounds",
                    format!(
                        "range value {} outside {}..={}",
                        range.value, range.min, range.max
                    ),
                );
            }
        }
        if matches!(node.role, Role::ProgressBar | Role::ScrollBar) && node.range.is_none() {
            push(
                Severity::Warning,
                "range-missing",
                format!("{:?} carries no range value", node.role),
            );
        }
        // Set position sanity.
        match (node.pos_in_set, node.set_size) {
            (Some(pos), Some(size)) => {
                if pos == 0 || pos > size {
                    push(
                        Severity::Error,
                        "set-position-invalid",
                        format!("pos_in_set {pos} is outside 1..={size}"),
                    );
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                push(
                    Severity::Warning,
                    "set-position-incomplete",
                    "pos_in_set and set_size must be set together for 'n of m' announcements"
                        .into(),
                );
            }
            (None, None) => {}
        }
        if let Some((start, end)) = node.text_selection {
            if start > end {
                push(
                    Severity::Error,
                    "text-selection-inverted",
                    format!("text selection start {start} is after end {end}"),
                );
            }
        }
        if let Some(level) = node.level {
            if level == 0 {
                push(
                    Severity::Warning,
                    "tree-level-zero",
                    "tree level is 1-based; 0 announces a bogus depth".into(),
                );
            }
        }
        // Form validity must be explainable.
        if node.invalid && node.error_text.is_none() && node.described_by.is_empty() {
            push(
                Severity::Error,
                "invalid-without-error",
                "field is invalid but carries no error text or description".into(),
            );
        }
        if node.required && name.trim().is_empty() {
            push(
                Severity::Error,
                "required-unnamed",
                "required field has no accessible name".into(),
            );
        }
        // Live regions belong on status text, not controls.
        if node.live != LiveRegion::None && node.is_interactive() {
            push(
                Severity::Warning,
                "live-region-on-control",
                "live region on an interactive node; announce from a status node instead".into(),
            );
        }
        // Checked state only makes sense on checkable roles.
        if node.state.checked
            && !matches!(
                node.role,
                Role::CheckBox | Role::RadioButton | Role::ToggleButton | Role::MenuItem
            )
        {
            push(
                Severity::Warning,
                "checked-on-non-checkable",
                format!("checked state on {:?}", node.role),
            );
        }

        // Bounds sanity + minimum target size (WCAG 2.5.8: 24px).
        let b = node.bounds;
        if !(b.x().is_finite()
            && b.y().is_finite()
            && b.width().is_finite()
            && b.height().is_finite())
        {
            push(
                Severity::Error,
                "bounds-not-finite",
                "bounds contain NaN/inf; magnifiers and hit-testing cannot place this node".into(),
            );
        } else if node.is_interactive() && !b.is_empty() && (b.width() < 24.0 || b.height() < 24.0)
        {
            push(
                Severity::Warning,
                "target-too-small",
                format!(
                    "interactive target is {:.0}x{:.0}px, below the 24px WCAG minimum",
                    b.width(),
                    b.height()
                ),
            );
        }
        if node.busy && node.is_interactive() && !node.state.disabled {
            push(
                Severity::Warning,
                "busy-interactive-enabled",
                "busy control is still enabled; disable it or AT users can activate mid-update"
                    .into(),
            );
        }

        for child in &node.children {
            walk_at(child, Some(node), &here, ctx, issues, depth + 1);
        }
    }

    let mut ctx = Ctx {
        root,
        ids: &ids,
        last_heading: None,
        seen_ids: HashSet::new(),
    };
    walk(root, None, "", &mut ctx, &mut issues);
    issues
}

// ---------- announcements ----------

/// One live-region announcement waiting for the bridges.
#[derive(Clone, Debug, PartialEq)]
pub struct Announcement {
    pub text: String,
    pub politeness: LiveRegion,
    /// Logical millisecond timestamp supplied by the caller.
    pub at_ms: u64,
}

/// Live-region announcement queue with the rules that keep a
/// screen reader usable: identical consecutive polite messages
/// coalesce, an assertive message pre-empts pending polite ones,
/// stale polite messages expire instead of being read out late,
/// and the queue is bounded. Time is a caller-supplied logical
/// clock so the model is testable without sleeping.
#[derive(Clone, Debug)]
pub struct AnnouncementQueue {
    pending: Vec<Announcement>,
    last_spoken: Option<String>,
    pub max_pending: usize,
    /// Polite announcements older than this are dropped on drain.
    pub polite_ttl_ms: u64,
}

impl Default for AnnouncementQueue {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            last_spoken: None,
            max_pending: 8,
            polite_ttl_ms: 10_000,
        }
    }
}

impl AnnouncementQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn announce(&mut self, text: impl Into<String>, politeness: LiveRegion, at_ms: u64) {
        // Normalise once: " Fresh " and "Fresh" are the same
        // announcement, and unbounded text must not be queued
        // verbatim for a screen reader to read for minutes.
        const MAX_ANNOUNCEMENT_CHARS: usize = 500;
        let raw = text.into();
        // Bounded build: collecting every word of a hostile
        // multi-MB announcement before truncating copied it whole.
        // Format/bidi chars are stripped, as in other AT text.
        let mut text = String::new();
        for word in raw.split_whitespace() {
            let word: String = word
                .chars()
                .filter(|c| !crate::accessibility::is_format_char(*c))
                .take(MAX_ANNOUNCEMENT_CHARS + 1)
                .collect();
            if word.is_empty() {
                continue;
            }
            let sep = usize::from(!text.is_empty());
            if text.chars().count() + sep + word.chars().count() > MAX_ANNOUNCEMENT_CHARS {
                let room = MAX_ANNOUNCEMENT_CHARS.saturating_sub(text.chars().count() + sep);
                if room > 0 {
                    if sep == 1 {
                        text.push(' ');
                    }
                    text.extend(word.chars().take(room));
                }
                break;
            }
            if sep == 1 {
                text.push(' ');
            }
            text.push_str(&word);
        }
        if text.trim().is_empty() || politeness == LiveRegion::None {
            return;
        }
        text = text.trim_end().to_string();
        match politeness {
            LiveRegion::Assertive => {
                // Assertive pre-empts: pending polite chatter is
                // stale the moment an error needs speaking. The
                // same assertive message already pending (or just
                // spoken) coalesces instead of flooding.
                self.pending
                    .retain(|a| a.politeness == LiveRegion::Assertive);
                if self.pending.iter().any(|a| a.text == text) {
                    return;
                }
            }
            LiveRegion::Polite => {
                // Coalesce against *any* pending polite copy, not
                // just the last: A/B/A/B alternation (two status
                // sources fighting) previously queued every copy.
                if self
                    .pending
                    .iter()
                    .any(|a| a.text == text && a.politeness == LiveRegion::Polite)
                {
                    return;
                }
            }
            LiveRegion::None => unreachable!(),
        }
        self.pending.push(Announcement {
            text,
            politeness,
            at_ms,
        });
        // max_pending is a pub field: 0 means "keep 1" rather
        // than silently swallowing every announcement, and a
        // huge value is capped so the queue stays bounded.
        let cap = self.max_pending.clamp(1, 1024);
        while self.pending.len() > cap {
            // Drop the oldest polite first; assertive is precious.
            let idx = self
                .pending
                .iter()
                .position(|a| a.politeness == LiveRegion::Polite)
                .unwrap_or(0);
            self.pending.remove(idx);
        }
    }

    /// Take the next announcement to speak at `now_ms`, skipping
    /// expired polite messages and repeats of what was just said.
    pub fn next(&mut self, now_ms: u64) -> Option<Announcement> {
        while !self.pending.is_empty() {
            let head = self.pending.remove(0);
            if head.politeness == LiveRegion::Polite
                && now_ms.saturating_sub(head.at_ms) > self.polite_ttl_ms
            {
                continue;
            }
            if head.politeness == LiveRegion::Polite
                && self.last_spoken.as_deref() == Some(head.text.as_str())
            {
                continue;
            }
            self.last_spoken = Some(head.text.clone());
            return Some(head);
        }
        None
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Pending counts by politeness, for debug UI.
    pub fn diagnose(&self) -> (usize, usize) {
        let assertive = self
            .pending
            .iter()
            .filter(|a| a.politeness == LiveRegion::Assertive)
            .count();
        (self.pending.len() - assertive, assertive)
    }

    pub fn clear(&mut self) {
        self.pending.clear();
        // A cleared queue is a fresh context: the same polite
        // message must not stay suppressed as a "repeat".
        self.last_spoken = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: f32, y: f32) -> Rect {
        Rect::new(x, y, 120.0, 32.0)
    }

    fn clean_tree() -> SemanticNode {
        SemanticNode::new(Role::Window, "Settings", Rect::new(0.0, 0.0, 900.0, 640.0)).children(
            vec![
                SemanticNode::new(Role::Label, "Accessibility", rect(24.0, 24.0)).heading(1),
                SemanticNode::new(Role::Label, "Vision", rect(24.0, 80.0)).heading(2),
                SemanticNode::new(Role::Label, "Text size", rect(24.0, 120.0))
                    .action_id("label.text-size"),
                SemanticNode::new(Role::ScrollBar, "", rect(24.0, 156.0))
                    .action_id("settings.text-size")
                    .labelled_by(&["label.text-size"])
                    .range(RangeValue::new(125.0, 80.0, 225.0))
                    .description("125 percent"),
                SemanticNode::new(Role::CheckBox, "High contrast", rect(24.0, 210.0))
                    .action_id("settings.high-contrast")
                    .shortcut("Alt+H"),
                SemanticNode::new(Role::List, "Files", rect(24.0, 260.0)).children(vec![
                    SemanticNode::new(Role::ListItem, "a.txt", rect(24.0, 260.0))
                        .set_position(1, 2),
                    SemanticNode::new(Role::ListItem, "b.txt", rect(24.0, 296.0))
                        .set_position(2, 2),
                ]),
                SemanticNode::new(Role::StatusBar, "3 items selected", rect(0.0, 600.0))
                    .live(LiveRegion::Polite),
            ],
        )
    }

    #[test]
    fn clean_tree_audits_clean_and_names_compute() {
        let tree = clean_tree();
        let issues = audit_tree(&tree);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
        let slider = tree.find_by_action_id("settings.text-size").unwrap();
        assert_eq!(accessible_name(&tree, slider), "Text size");
        assert_eq!(accessible_description(&tree, slider), "125 percent");
        // Reading order is document order.
        let order = reading_order(&tree);
        assert_eq!(order[1].name, "Accessibility");
        assert_eq!(order.len(), 10);
    }

    #[test]
    fn audit_catches_the_classic_failures() {
        let tree = SemanticNode::new(Role::Window, "W", Rect::new(0.0, 0.0, 800.0, 600.0))
            .children(vec![
                SemanticNode::new(Role::Button, "", rect(0.0, 0.0)).action_id("dup"),
                SemanticNode::new(Role::Button, "OK", rect(0.0, 40.0)).action_id("dup"),
                SemanticNode::new(Role::TextField, "", rect(0.0, 80.0))
                    .placeholder("Search files")
                    .required(true),
                SemanticNode::new(Role::TextField, "Name", rect(0.0, 120.0))
                    .labelled_by(&["missing.label"]),
                SemanticNode::new(Role::Label, "Deep", rect(0.0, 160.0)).heading(3),
                SemanticNode::new(Role::ListItem, "orphan", rect(0.0, 200.0)).set_position(5, 3),
                SemanticNode::new(Role::Button, "Outer", rect(0.0, 240.0))
                    .child(SemanticNode::new(Role::Button, "Inner", rect(0.0, 240.0))),
                SemanticNode::new(Role::TextField, "Email", rect(0.0, 280.0)).invalid(""),
            ]);
        // The invalid field above has error text (empty) via the
        // builder; clear it to exercise the rule properly.
        let mut tree = tree;
        tree.children.last_mut().unwrap().error_text = None;
        let issues = audit_tree(&tree);
        let codes: Vec<&str> = issues.iter().map(|i| i.code).collect();
        for want in [
            "unnamed-interactive",
            "duplicate-action-id",
            "placeholder-as-label",
            "required-unnamed",
            "dangling-relation",
            "listitem-outside-list",
            "set-position-invalid",
            "nested-interactive",
            "invalid-without-error",
        ] {
            assert!(codes.contains(&want), "missing {want} in {codes:?}");
        }
        // Errors vs warnings are distinguished.
        assert!(issues
            .iter()
            .any(|i| i.code == "unnamed-interactive" && i.severity == Severity::Error));
        assert!(issues
            .iter()
            .any(|i| i.code == "listitem-outside-list" && i.severity == Severity::Warning));
        // Hidden subtrees are not audited.
        let hidden = SemanticNode::new(Role::Window, "W", Rect::ZERO)
            .child(SemanticNode::new(Role::Button, "", Rect::ZERO).hidden(true));
        assert!(audit_tree(&hidden).is_empty());
    }

    #[test]
    fn conversion_to_a11y_prunes_hidden_and_folds_description() {
        let tree = clean_tree()
            .child(SemanticNode::new(Role::Button, "Ghost", rect(0.0, 0.0)).hidden(true));
        let mut next = 0;
        let a11y = tree.to_a11y_node(&mut next).unwrap();
        let mut flat = Vec::new();
        a11y.flatten(&mut flat);
        assert!(flat.iter().all(|n| n.name != "Ghost"));
        let slider = a11y.find_by_action_id("settings.text-size").unwrap();
        assert_eq!(slider.value.as_deref(), Some("125 percent"));
        assert_eq!(slider.range.unwrap().value, 125.0);
        // Round-trip back up.
        let lifted = SemanticNode::from_a11y_node(&a11y);
        assert!(lifted.find_by_action_id("settings.high-contrast").is_some());
    }

    #[test]
    fn visual_order_groups_rows_and_mirrors_rtl() {
        let mk = |name: &str, x: f32, y: f32| {
            SemanticNode::new(Role::Button, name, Rect::new(x, y, 100.0, 40.0))
        };
        let nodes = [
            mk("b", 140.0, 0.0),
            mk("a", 0.0, 4.0),
            mk("d", 140.0, 80.0),
            mk("c", 0.0, 84.0),
        ];
        let refs: Vec<&SemanticNode> = nodes.iter().collect();
        let names: Vec<&str> = visual_order(&refs, false)
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(names, vec!["a", "b", "c", "d"]);
        let names_rtl: Vec<&str> = visual_order(&refs, true)
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(names_rtl, vec!["b", "a", "d", "c"]);
    }

    #[test]
    fn announcements_coalesce_preempt_and_expire() {
        let mut q = AnnouncementQueue::new();
        q.announce("3 items selected", LiveRegion::Polite, 0);
        q.announce("3 items selected", LiveRegion::Polite, 100); // coalesced
        q.announce("Copying 12 files", LiveRegion::Polite, 200);
        assert_eq!(q.pending_len(), 2);
        // Assertive pre-empts pending polite.
        q.announce("Disk full", LiveRegion::Assertive, 300);
        assert_eq!(q.pending_len(), 1);
        assert_eq!(q.next(300).unwrap().text, "Disk full");
        // Expired polite is dropped, fresh one spoken.
        q.announce("Old news", LiveRegion::Polite, 1_000);
        q.announce("Fresh", LiveRegion::Polite, 20_000);
        assert_eq!(q.next(20_000).unwrap().text, "Fresh");
        // Repeat of just-spoken polite is suppressed.
        q.announce("Fresh", LiveRegion::Polite, 20_100);
        assert!(q.next(20_100).is_none());
        // Empty / None announcements are ignored.
        q.announce("  ", LiveRegion::Polite, 0);
        q.announce("hello", LiveRegion::None, 0);
        assert_eq!(q.pending_len(), 0);
        // Bounded: oldest polite dropped first.
        q.max_pending = 3;
        for i in 0..6 {
            q.announce(format!("m{i}"), LiveRegion::Polite, i);
        }
        assert_eq!(q.pending_len(), 3);
        assert_eq!(q.next(10).unwrap().text, "m3");
    }

    #[test]
    fn audit_catches_non_finite_range_and_bogus_heading() {
        let mut deep = SemanticNode::new(Role::Label, "Deep", rect(0.0, 0.0));
        deep.heading_level = Some(255);
        let tree = SemanticNode::new(Role::Window, "W", Rect::new(0.0, 0.0, 800.0, 600.0))
            .children(vec![
                SemanticNode::new(Role::ScrollBar, "Volume", rect(0.0, 0.0))
                    .range(RangeValue::new(f64::NAN, 0.0, 100.0)),
                deep,
                // A heading after level 255 must not overflow.
                SemanticNode::new(Role::Label, "Next", rect(0.0, 40.0)).heading(2),
                SemanticNode::new(Role::Button, "Self", rect(0.0, 80.0))
                    .action_id("self")
                    .labelled_by(&["self", "self"]),
                SemanticNode::new(Role::Button, "Empty", rect(0.0, 120.0)).action_id(" "),
            ]);
        let codes: Vec<&str> = audit_tree(&tree).iter().map(|i| i.code).collect();
        for want in [
            "range-not-sane",
            "heading-level-out-of-range",
            "self-relation",
            "duplicate-relation",
            "empty-action-id",
        ] {
            assert!(codes.contains(&want), "missing {want} in {codes:?}");
        }
    }

    #[test]
    fn audit_catches_partial_set_position_and_inverted_selection() {
        let mut item = SemanticNode::new(Role::ListItem, "a", rect(0.0, 0.0));
        item.pos_in_set = Some(1);
        let mut field = SemanticNode::new(Role::TextField, "Name", rect(0.0, 40.0));
        field.text_selection = Some((9, 2));
        field.level = Some(0);
        let tree = SemanticNode::new(Role::Window, "W", Rect::ZERO).children(vec![
            SemanticNode::new(Role::List, "L", rect(0.0, 0.0)).child(item),
            field,
        ]);
        let codes: Vec<&str> = audit_tree(&tree).iter().map(|i| i.code).collect();
        for want in [
            "set-position-incomplete",
            "text-selection-inverted",
            "tree-level-zero",
        ] {
            assert!(codes.contains(&want), "missing {want} in {codes:?}");
        }
    }

    #[test]
    fn announcements_do_not_flood_on_alternation_or_whitespace() {
        let mut q = AnnouncementQueue::new();
        // A/B/A/B alternation coalesces to one copy each.
        for i in 0..10 {
            q.announce(if i % 2 == 0 { "A" } else { "B" }, LiveRegion::Polite, i);
        }
        assert_eq!(q.pending_len(), 2);
        assert_eq!(q.diagnose(), (2, 0));
        // Whitespace variants are the same announcement, and the
        // spoken text is normalised.
        let mut q = AnnouncementQueue::new();
        q.announce("  3   items\nselected ", LiveRegion::Polite, 0);
        q.announce("3 items selected", LiveRegion::Polite, 10);
        assert_eq!(q.pending_len(), 1);
        assert_eq!(q.next(20).unwrap().text, "3 items selected");
        // Assertive repeats coalesce while pending.
        let mut q = AnnouncementQueue::new();
        for i in 0..5 {
            q.announce("Disk full", LiveRegion::Assertive, i);
        }
        assert_eq!(q.pending_len(), 1);
        assert_eq!(q.diagnose(), (0, 1));
        // Oversized text is bounded.
        q.announce("x".repeat(5000), LiveRegion::Polite, 100);
        let _ = q.next(100);
        assert!(q.next(100).unwrap().text.chars().count() <= 500);
    }

    #[test]
    fn repeated_labelled_by_does_not_repeat_the_name() {
        let tree = SemanticNode::new(Role::Window, "W", Rect::ZERO).children(vec![
            SemanticNode::new(Role::Label, "Volume", rect(0.0, 0.0)).action_id("lbl"),
            SemanticNode::new(Role::ScrollBar, "", rect(0.0, 40.0))
                .action_id("vol")
                .labelled_by(&["lbl", "lbl"]),
        ]);
        let slider = tree.find_by_action_id("vol").unwrap();
        assert_eq!(accessible_name(&tree, slider), "Volume");
    }
    #[test]
    fn audit_catches_bounds_target_and_busy_rules() {
        let tree = SemanticNode::new(Role::Window, "W", Rect::new(0.0, 0.0, 800.0, 600.0))
            .children(vec![
                SemanticNode::new(Role::Button, "Tiny", Rect::new(0.0, 0.0, 16.0, 16.0)),
                SemanticNode::new(Role::Button, "Nan", Rect::new(f32::NAN, 0.0, 100.0, 32.0)),
                SemanticNode::new(Role::Button, "Busy", rect(0.0, 80.0)).busy(true),
            ]);
        let codes: Vec<&str> = audit_tree(&tree).iter().map(|i| i.code).collect();
        for want in [
            "target-too-small",
            "bounds-not-finite",
            "busy-interactive-enabled",
        ] {
            assert!(codes.contains(&want), "missing {want} in {codes:?}");
        }
    }

    #[test]
    fn deep_semantics_tree_traversals_are_bounded() {
        let mut node = SemanticNode::new(Role::Button, "leaf", rect(0.0, 0.0)).action_id("leaf");
        for _ in 0..400 {
            node = SemanticNode::new(Role::Group, "g", Rect::ZERO).child(node);
        }
        assert!(node.shape().1 <= 512);
        assert!(!reading_order(&node).is_empty());
        let mut next = u64::MAX - 1;
        let a11y = node.to_a11y_node(&mut next).unwrap();
        assert!(a11y.shape().1 <= 128);
        let _ = audit_tree(&node);
        std::mem::forget(node);
    }
    #[test]
    fn proof62_a11y_extras_and_announcement_honesty() {
        // Bogus set-position / heading / level must not be announced via bridge.
        let mut n = SemanticNode::new(Role::ListItem, "row", rect(0.0, 0.0)).set_position(9, 5);
        n.heading_level = Some(99);
        n.level = Some(u32::MAX);
        let mut next = 0;
        let a = n.to_a11y_node(&mut next).unwrap();
        let v = a.value.unwrap_or_default();
        assert!(!v.contains("9 of 5"), "{v}");
        assert!(!v.contains("heading level 99"), "{v}");
        assert!(!v.contains("4294967295"), "{v}");
        // Announcement: format chars stripped; clear() resets repeat suppression.
        let mut q = AnnouncementQueue::new();
        q.announce("Safe\u{202e} now", LiveRegion::Polite, 0);
        assert_eq!(q.next(0).unwrap().text, "Safe now");
        q.clear();
        q.announce("Safe now", LiveRegion::Polite, 1);
        assert_eq!(q.next(1).map(|a| a.text), Some("Safe now".to_string()));
    }
}
