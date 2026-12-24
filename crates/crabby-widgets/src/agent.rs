//! Semantic agent API: a UI-free facade over the widget board
//! for agents and automation, following the suite pattern
//! (crabby-clock / crabby-services): deny-by-default
//! permissions, explicit confirmation for state-changing
//! actions, and an audit entry for every attempt, allowed or
//! refused — reads included, since the default here is no
//! access at all.
//!
//! Library facade only, not a network service; see README.
//! A future suite agent bus must authenticate callers before
//! granting any permission bit.

use crate::model::{
    sanitised_todo_text, Board, Placement, TodoItem, WidgetConfig, WidgetInstance, WidgetKind,
    WidgetSize, BOARD_COLUMNS,
};
use crate::shell::{
    access_descriptors, board_health, focus_order, layout_report, BoardHealth, LayoutReport,
    WidgetAccess,
};

/// Audit entries kept in memory. The log is evidence, not a
/// growth vector: a caller looping refused actions must not
/// be able to grow the host process without bound. Oldest
/// entries drop first; the drop count stays visible.
pub const MAX_AUDIT_ENTRIES: usize = 512;
/// Longest audit detail kept (titles are already capped).
const MAX_AUDIT_DETAIL_CHARS: usize = 300;

/// Deny-by-default: a fresh `AgentPermissions::default()`
/// grants nothing. The host application opts a caller in
/// explicitly, bit by bit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: false,
            can_control: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// A partial configuration update for `configure_widget`:
/// `None` fields are left unchanged.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConfigPatch {
    pub title: Option<String>,
    pub hour12: Option<bool>,
    pub show_seconds: Option<bool>,
    pub location: Option<String>,
    pub units_celsius: Option<bool>,
    pub note: Option<String>,
    /// Replace the whole to-do list when present.
    pub todos: Option<Vec<TodoItem>>,
}

impl ConfigPatch {
    fn apply(&self, cfg: &mut WidgetConfig) {
        if let Some(v) = &self.title {
            cfg.title = v.clone();
        }
        if let Some(v) = self.hour12 {
            cfg.hour12 = v;
        }
        if let Some(v) = self.show_seconds {
            cfg.show_seconds = v;
        }
        if let Some(v) = &self.location {
            cfg.location = v.clone();
        }
        if let Some(v) = self.units_celsius {
            cfg.units_celsius = v;
        }
        if let Some(v) = &self.note {
            cfg.note = v.clone();
        }
        if let Some(v) = &self.todos {
            cfg.todos = v.clone();
        }
    }

    fn describe(&self) -> String {
        let mut fields = Vec::new();
        if self.title.is_some() {
            fields.push("title");
        }
        if self.hour12.is_some() {
            fields.push("hour12");
        }
        if self.show_seconds.is_some() {
            fields.push("show_seconds");
        }
        if self.location.is_some() {
            fields.push("location");
        }
        if self.units_celsius.is_some() {
            fields.push("units_celsius");
        }
        if self.note.is_some() {
            fields.push("note");
        }
        if self.todos.is_some() {
            fields.push("todos");
        }
        if fields.is_empty() {
            "no fields".into()
        } else {
            fields.join(", ")
        }
    }
}

pub struct AgentApi {
    pub board: Board,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    dropped_audit: usize,
}

impl AgentApi {
    pub fn new(board: Board, permissions: AgentPermissions) -> Self {
        Self {
            board,
            permissions,
            audit: Vec::new(),
            dropped_audit: 0,
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Detail can embed a widget title: strip spoof/control
        // kit like every other display surface (proof23).
        let detail: String = detail
            .chars()
            .filter(|c| !crate::media::is_format_spoof(*c))
            .take(MAX_AUDIT_DETAIL_CHARS)
            .collect();
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
        if self.audit.len() > MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
            self.dropped_audit += excess;
        }
    }

    /// Audit entries dropped to keep the log bounded.
    pub fn dropped_audit_entries(&self) -> usize {
        // Audit is a read like any other (proof23).
        if self.permissions.can_read {
            self.dropped_audit
        } else {
            0
        }
    }

    /// Discoverability: what this caller may do, and why not.
    /// Listing actions itself needs no permission (it reveals
    /// only the caller's own grants).
    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read (deny by default)".to_string()
        };
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent may not control (deny by default)".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let read = |name, description| ActionInfo {
            name,
            description,
            allowed: self.permissions.can_read,
            requires_confirmation: false,
            reason: read_reason.clone(),
        };
        let control = |name, description| ActionInfo {
            name,
            description,
            allowed: self.permissions.can_control,
            requires_confirmation: self.permissions.require_confirmation,
            reason: control_reason.clone(),
        };
        vec![
            read(
                "list_widgets",
                "List board widgets in order with kind, size and title",
            ),
            read("get_widget", "Read one widget's full configuration by id"),
            read(
                "list_catalog",
                "List widget kinds that can be added, with data sources",
            ),
            read(
                "board_summary",
                "Board health and layout diagnostics (holes, overflow, provider-less widgets)",
            ),
            read(
                "get_layout",
                "Grid placements and reading/focus order for the board",
            ),
            read(
                "get_accessibility",
                "Screen-reader descriptors for every card in reading order",
            ),
            control("add_widget", "Add a widget of a catalog kind to the board"),
            control("remove_widget", "Remove a widget from the board by id"),
            control("move_widget", "Move a widget to a new board-order index"),
            control("resize_widget", "Resize a widget (small/medium/large/wide)"),
            control("configure_widget", "Patch a widget's configuration fields"),
            control("duplicate_widget", "Duplicate a widget beside the original"),
            control("add_todo", "Append a to-do to a notes widget"),
            control("toggle_todo", "Flip a to-do's done flag by index"),
            control(
                "clear_done_todos",
                "Remove completed to-dos from a notes widget",
            ),
        ]
    }

    fn gate_read(&mut self, action: &str, now: i64) -> Result<(), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                action,
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the board".into());
        }
        Ok(())
    }

    fn gate_control(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: no control permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not control the board".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    pub fn list_widgets(&mut self, now: i64) -> Result<&[WidgetInstance], String> {
        self.gate_read("list_widgets", now)?;
        self.log(
            now,
            "list_widgets",
            format!("{} widgets listed", self.board.widgets.len()),
            true,
            "read only",
        );
        Ok(&self.board.widgets)
    }

    pub fn get_widget(&mut self, id: u64, now: i64) -> Result<WidgetInstance, String> {
        self.gate_read("get_widget", now)?;
        match self.board.get(id) {
            Some(w) => {
                let w = w.clone();
                self.log(
                    now,
                    "get_widget",
                    format!("widget {id} read"),
                    true,
                    "read only",
                );
                Ok(w)
            }
            None => {
                self.log(
                    now,
                    "get_widget",
                    format!("no widget {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no widget with id {id}"))
            }
        }
    }

    /// Catalog kinds with their honest data-source labels.
    pub fn list_catalog(
        &mut self,
        now: i64,
    ) -> Result<Vec<(WidgetKind, &'static str, &'static str)>, String> {
        self.gate_read("list_catalog", now)?;
        self.log(
            now,
            "list_catalog",
            "catalog listed".into(),
            true,
            "read only",
        );
        Ok(WidgetKind::ALL
            .iter()
            .map(|k| (*k, k.description(), k.data_source()))
            .collect())
    }

    pub fn add_widget(
        &mut self,
        kind: WidgetKind,
        confirmed: bool,
        now: i64,
    ) -> Result<u64, String> {
        self.gate_control("add_widget", confirmed, now)?;
        match self.board.add(kind) {
            Ok(id) => {
                self.log(
                    now,
                    "add_widget",
                    format!("added {} widget {id}", kind.id()),
                    true,
                    &format!("remove widget {id} to undo"),
                );
                Ok(id)
            }
            Err(e) => {
                self.log(now, "add_widget", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn remove_widget(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate_control("remove_widget", confirmed, now)?;
        match self.board.remove(id) {
            Ok(removed) => {
                self.log(
                    now,
                    "remove_widget",
                    format!(
                        "removed {} widget {id} {:?}",
                        removed.kind.id(),
                        removed.display_title()
                    ),
                    true,
                    &format!(
                        "add a {} widget and reconfigure it to undo",
                        removed.kind.id()
                    ),
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "remove_widget", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn move_widget(
        &mut self,
        id: u64,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate_control("move_widget", confirmed, now)?;
        let before = self.board.index_of(id);
        match self.board.move_to(id, index) {
            Ok(to) => {
                self.log(
                    now,
                    "move_widget",
                    format!("widget {id} moved {:?} -> {to}", before),
                    true,
                    &format!("move widget {id} back to index {:?} to undo", before),
                );
                Ok(to)
            }
            Err(e) => {
                self.log(now, "move_widget", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn resize_widget(
        &mut self,
        id: u64,
        size: WidgetSize,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate_control("resize_widget", confirmed, now)?;
        match self.board.resize(id, size) {
            Ok(before) => {
                self.log(
                    now,
                    "resize_widget",
                    format!("widget {id} resized {} -> {}", before.id(), size.id()),
                    true,
                    &format!("resize widget {id} to {} to undo", before.id()),
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "resize_widget", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn configure_widget(
        &mut self,
        id: u64,
        patch: ConfigPatch,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate_control("configure_widget", confirmed, now)?;
        let Some((kind, current)) = self.board.get(id).map(|w| (w.kind, w.config.clone())) else {
            let e = format!("no widget with id {id}");
            self.log(
                now,
                "configure_widget",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        };
        let mut next = current;
        patch.apply(&mut next);
        let fields = patch.describe();
        // Refuse rather than silently drop/truncate
        // (proof16): an empty patch, a field this kind
        // cannot display, or text sanitisation would alter
        // must not report "configured" while applying
        // something else (or nothing).
        if fields == "no fields" || next.clone().sanitised_for_kind(kind) != next {
            let e = format!(
                "configure patch for widget {id} ({fields}) would not apply verbatim; refused"
            );
            self.log(
                now,
                "configure_widget",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        match self.board.configure(id, next) {
            Ok(_) => {
                self.log(
                    now,
                    "configure_widget",
                    format!("widget {id} configured: {fields}"),
                    true,
                    "re-apply the previous configuration to undo",
                );
                Ok(())
            }
            Err(e) => {
                self.log(
                    now,
                    "configure_widget",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Health + layout diagnostics in one read, so an agent
    /// can decide what to fix without scraping every card.
    pub fn board_summary(&mut self, now: i64) -> Result<(BoardHealth, LayoutReport), String> {
        self.gate_read("board_summary", now)?;
        let health = board_health(&self.board);
        let layout = layout_report(&self.board, BOARD_COLUMNS, None);
        self.log(
            now,
            "board_summary",
            format!(
                "{} widgets, {} rows, {} holes, {} provider-less",
                health.widget_count,
                layout.rows,
                layout.holes.len(),
                health.providerless_ids.len()
            ),
            true,
            "read only",
        );
        Ok((health, layout))
    }

    /// Placements (board order) plus reading/focus order.
    pub fn get_layout(&mut self, now: i64) -> Result<(Vec<Placement>, Vec<u64>), String> {
        self.gate_read("get_layout", now)?;
        let placements = self.board.layout(BOARD_COLUMNS);
        let order = focus_order(&self.board, BOARD_COLUMNS);
        self.log(
            now,
            "get_layout",
            format!("layout for {} widgets read", placements.len()),
            true,
            "read only",
        );
        Ok((placements, order))
    }

    /// Accessibility descriptors in reading order.
    pub fn get_accessibility(&mut self, now: i64) -> Result<Vec<WidgetAccess>, String> {
        self.gate_read("get_accessibility", now)?;
        let descriptors = access_descriptors(&self.board, BOARD_COLUMNS);
        self.log(
            now,
            "get_accessibility",
            format!("{} descriptors read", descriptors.len()),
            true,
            "read only",
        );
        Ok(descriptors)
    }

    pub fn duplicate_widget(&mut self, id: u64, confirmed: bool, now: i64) -> Result<u64, String> {
        self.gate_control("duplicate_widget", confirmed, now)?;
        match self.board.duplicate(id) {
            Ok(new_id) => {
                self.log(
                    now,
                    "duplicate_widget",
                    format!("widget {id} duplicated as {new_id}"),
                    true,
                    &format!("remove widget {new_id} to undo"),
                );
                Ok(new_id)
            }
            Err(e) => {
                self.log(
                    now,
                    "duplicate_widget",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn add_todo(
        &mut self,
        id: u64,
        text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate_control("add_todo", confirmed, now)?;
        // Verbatim-or-refuse (proof17, like configure_widget):
        // overlong or spoof-bearing text must not report
        // applied while a truncated/stripped version lands.
        // Surrounding whitespace is the one accepted
        // normalisation (the board trims user-typed text).
        if sanitised_todo_text(text) != text.trim() {
            let e = format!(
                "to-do for widget {id} would not apply verbatim (overlong or unclean text); refused"
            );
            self.log(now, "add_todo", e.clone(), false, "no state changed");
            return Err(e);
        }
        match self.board.add_todo(id, text) {
            Ok(len) => {
                self.log(
                    now,
                    "add_todo",
                    format!("to-do added to widget {id} ({len} items)"),
                    true,
                    &format!("remove to-do {} from widget {id} to undo", len - 1),
                );
                Ok(len)
            }
            Err(e) => {
                self.log(now, "add_todo", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn toggle_todo(
        &mut self,
        id: u64,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate_control("toggle_todo", confirmed, now)?;
        match self.board.toggle_todo(id, index) {
            Ok(done) => {
                self.log(
                    now,
                    "toggle_todo",
                    format!("widget {id} to-do {index} done={done}"),
                    true,
                    &format!("toggle widget {id} to-do {index} again to undo"),
                );
                Ok(done)
            }
            Err(e) => {
                self.log(now, "toggle_todo", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn clear_done_todos(
        &mut self,
        id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate_control("clear_done_todos", confirmed, now)?;
        match self.board.clear_done_todos(id) {
            Ok(removed) => {
                self.log(
                    now,
                    "clear_done_todos",
                    format!("{removed} completed to-dos cleared from widget {id}"),
                    true,
                    "re-add the completed to-dos to undo",
                );
                Ok(removed)
            }
            Err(e) => {
                self.log(
                    now,
                    "clear_done_todos",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn deny_by_default_grants_nothing() {
        let mut api = AgentApi::new(Board::starter(), AgentPermissions::default());
        assert!(api.list_widgets(NOW).is_err());
        assert!(api.get_widget(1, NOW).is_err());
        assert!(api.list_catalog(NOW).is_err());
        assert!(api.add_widget(WidgetKind::Clock, true, NOW).is_err());
        assert!(api.remove_widget(1, true, NOW).is_err());
        assert!(api.move_widget(1, 0, true, NOW).is_err());
        assert!(api.resize_widget(1, WidgetSize::Small, true, NOW).is_err());
        assert!(api
            .configure_widget(1, ConfigPatch::default(), true, NOW)
            .is_err());
        // Board untouched, every refusal audited (audit read
        // itself needs can_read, proof23).
        assert_eq!(api.board.widgets.len(), 8);
        assert!(api.audit().is_empty());
        // Discoverability still works and explains the denial.
        let actions = api.actions();
        assert_eq!(actions.len(), 15);
        assert!(actions.iter().all(|a| !a.allowed));
        assert!(actions[0].reason.contains("deny by default"));
        api.permissions.can_read = true;
        assert_eq!(api.audit().len(), 8);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn read_only_can_list_but_not_control() {
        let perms = AgentPermissions {
            can_read: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Board::starter(), perms);
        assert_eq!(api.list_widgets(NOW).unwrap().len(), 8);
        assert_eq!(api.get_widget(1, NOW).unwrap().kind, WidgetKind::Clock);
        assert_eq!(api.list_catalog(NOW).unwrap().len(), 8);
        assert!(api.get_widget(999, NOW).is_err());
        assert!(api.add_widget(WidgetKind::Notes, true, NOW).is_err());
        assert_eq!(api.board.widgets.len(), 8);
    }

    #[test]
    fn control_flow_with_confirmation_and_audit() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Board::starter(), perms);
        // Unconfirmed control is refused and changes nothing.
        assert!(api.add_widget(WidgetKind::Notes, false, NOW).is_err());
        assert_eq!(api.board.widgets.len(), 8);
        let id = api.add_widget(WidgetKind::Notes, true, NOW).unwrap();
        assert_eq!(api.board.widgets.len(), 9);
        api.configure_widget(
            id,
            ConfigPatch {
                title: Some("Shopping".into()),
                todos: Some(vec![TodoItem {
                    text: "Coffee".into(),
                    done: false,
                }]),
                ..ConfigPatch::default()
            },
            true,
            NOW,
        )
        .unwrap();
        let w = api.get_widget(id, NOW).unwrap();
        assert_eq!(w.display_title(), "Shopping");
        assert_eq!(w.config.todos.len(), 1);
        // Patch leaves other fields alone.
        api.configure_widget(
            id,
            ConfigPatch {
                note: Some("Weekly".into()),
                ..ConfigPatch::default()
            },
            true,
            NOW,
        )
        .unwrap();
        let w = api.get_widget(id, NOW).unwrap();
        assert_eq!(w.display_title(), "Shopping");
        assert_eq!(w.config.note, "Weekly");
        api.resize_widget(id, WidgetSize::Wide, true, NOW).unwrap();
        assert_eq!(api.board.get(id).unwrap().size, WidgetSize::Wide);
        assert_eq!(api.move_widget(id, 0, true, NOW).unwrap(), 0);
        assert_eq!(api.board.widgets[0].id, id);
        api.remove_widget(id, true, NOW).unwrap();
        assert_eq!(api.board.widgets.len(), 8);
        assert!(api.remove_widget(id, true, NOW).is_err());
        assert!(api
            .configure_widget(999, ConfigPatch::default(), true, NOW)
            .is_err());
        // Every attempt audited with an undo note.
        assert!(api.audit().iter().all(|e| !e.undo_note.is_empty()));
        assert!(api.audit().iter().filter(|e| e.ok).count() >= 7);
        assert!(api.audit().iter().any(|e| !e.ok));
    }
    #[test]
    fn new_verbs_are_gated_like_the_rest() {
        let mut api = AgentApi::new(Board::starter(), AgentPermissions::default());
        assert!(api.board_summary(NOW).is_err());
        assert!(api.get_layout(NOW).is_err());
        assert!(api.get_accessibility(NOW).is_err());
        assert!(api.duplicate_widget(1, true, NOW).is_err());
        assert!(api.add_todo(1, "x", true, NOW).is_err());
        assert!(api.toggle_todo(1, 0, true, NOW).is_err());
        assert!(api.clear_done_todos(1, true, NOW).is_err());
        assert_eq!(api.board.widgets.len(), 8);
        assert!(api.audit().is_empty());
        api.permissions.can_read = true;
        assert_eq!(api.audit().len(), 7);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn summary_layout_accessibility_and_todo_flow() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Board::starter(), perms);
        let (health, layout) = api.board_summary(NOW).unwrap();
        assert_eq!(health.widget_count, 8);
        assert!(health.providerless_ids.is_empty());
        assert_eq!(layout.rows, 4);
        let (placements, order) = api.get_layout(NOW).unwrap();
        assert_eq!(placements.len(), 8);
        assert_eq!(order.len(), 8);
        let descriptors = api.get_accessibility(NOW).unwrap();
        assert_eq!(descriptors[0].position, 1);
        // Duplicate + to-do verbs, confirmation enforced.
        let clock = api.board.widgets[0].id;
        assert!(api.duplicate_widget(clock, false, NOW).is_err());
        let copy = api.duplicate_widget(clock, true, NOW).unwrap();
        assert_eq!(api.board.count_kind(WidgetKind::Clock), 2);
        api.remove_widget(copy, true, NOW).unwrap();
        let notes = api
            .board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Notes)
            .unwrap()
            .id;
        assert_eq!(
            api.add_todo(notes, "  write tests  ", true, NOW).unwrap(),
            1
        );
        assert!(api.add_todo(notes, "   ", true, NOW).is_err());
        assert!(api.toggle_todo(notes, 0, true, NOW).unwrap());
        assert!(api.toggle_todo(notes, 9, true, NOW).is_err());
        assert_eq!(api.clear_done_todos(notes, true, NOW).unwrap(), 1);
        assert_eq!(api.board.get(notes).unwrap().config.todos.len(), 0);
    }

    #[test]
    fn audit_log_is_bounded_under_refusal_flood() {
        let mut api = AgentApi::new(Board::starter(), AgentPermissions::default());
        for i in 0..(MAX_AUDIT_ENTRIES + 100) {
            let _ = api.list_widgets(NOW + i as i64);
        }
        assert!(api.audit().is_empty());
        assert_eq!(api.dropped_audit_entries(), 0);
        api.permissions.can_read = true;
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.dropped_audit_entries(), 100);
        // Newest entries survive.
        assert_eq!(
            api.audit().last().unwrap().at_unix,
            NOW + (MAX_AUDIT_ENTRIES + 99) as i64
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn control_api() -> AgentApi {
        AgentApi::new(
            Board::starter(),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
    }

    #[test]
    fn proof16_configure_irrelevant_or_empty_patch_refused_not_applied() {
        let mut api = control_api();
        // Widget 1 is a Clock: location/todos cannot apply to
        // it, so reporting "configured: location, todos" is
        // false success.
        let patch = ConfigPatch {
            location: Some("Paris".into()),
            todos: Some(vec![TodoItem {
                text: "x".into(),
                done: false,
            }]),
            ..ConfigPatch::default()
        };
        assert!(
            api.configure_widget(1, patch, true, NOW).is_err(),
            "kind-irrelevant patch reported applied"
        );
        assert!(!api.audit().last().unwrap().ok, "refusal audited as ok");
        assert!(
            api.configure_widget(1, ConfigPatch::default(), true, NOW)
                .is_err(),
            "empty patch reported applied"
        );
        // Oversized title: refused, not truncated-and-applied.
        assert!(api
            .configure_widget(
                1,
                ConfigPatch {
                    title: Some("x".repeat(500)),
                    ..ConfigPatch::default()
                },
                true,
                NOW
            )
            .is_err());
        // A relevant patch still applies.
        assert!(api
            .configure_widget(
                1,
                ConfigPatch {
                    title: Some("Desk".into()),
                    ..ConfigPatch::default()
                },
                true,
                NOW
            )
            .is_ok());
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn proof17_add_todo_overlong_or_spoof_refused_not_applied() {
        let mut api = AgentApi::new(
            Board::starter(),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        let notes = api
            .board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Notes)
            .unwrap()
            .id;
        let before = api.board.get(notes).unwrap().config.todos.len();
        // Overlong text: refused, not truncated-and-applied.
        assert!(
            api.add_todo(notes, &"x".repeat(500), true, NOW).is_err(),
            "500-char to-do reported applied"
        );
        assert_eq!(
            api.board.get(notes).unwrap().config.todos.len(),
            before,
            "overlong to-do changed the list"
        );
        // Spoof-bearing text: refused, not stripped-and-applied.
        assert!(
            api.add_todo(notes, "pay\u{202e}rent", true, NOW).is_err(),
            "spoof to-do reported applied"
        );
        assert_eq!(
            api.board.get(notes).unwrap().config.todos.len(),
            before,
            "spoof to-do changed the list"
        );
        // A normal to-do still applies.
        assert_eq!(
            api.add_todo(notes, "pay rent", true, NOW).unwrap(),
            before + 1
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(Board::starter(), AgentPermissions::default());
        let _ = api.list_widgets(1_797_372_330);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.dropped_audit_entries(), 0);
    }
}
