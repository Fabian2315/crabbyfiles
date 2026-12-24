//! Shell core: the shared state machines every shell surface
//! (desktop, taskbar, Start, search, quick settings,
//! notifications, Alt-Tab, workspaces, login/lock entry points,
//! agent approvals) agrees on, so the surfaces cannot drift.
//!
//! Before this module each surface kept its own ad-hoc rules in
//! the GUI binary: flyouts were a single `View` enum with no
//! exclusivity/modal precedence model, taskbar overflow and
//! keyboard focus had no model at all, desktop icons had no
//! persisted positions, agent approval requests had no inbox
//! (the agent host could park a plan but the shell had nowhere
//! to show it), shell chrome had no locale table, and there was
//! no accessibility tree for the shell surfaces. This module is
//! that missing layer: pure std, unit-tested, no I/O except the
//! explicitly named persistence helpers.
//!
//! Honest limits: this is the model layer. Approving a request
//! here records the human decision and returns it to the host;
//! it does not itself execute the agent action (the agent host
//! owns execution, tokens and undo). Power/session actions are
//! plans with honest backend labels, never executed here.
//! Desktop layout positions are grid cells, not free pixels, so
//! they survive resolution and density changes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ---------- panels / flyouts ----------

/// A shell surface that can be open over the desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Panel {
    Start,
    Search,
    QuickSettings,
    Notifications,
    Calendar,
    Widgets,
    TaskView,
    AltTab,
    ContextMenu,
    ConfirmDialog,
    ApprovalInbox,
}

impl Panel {
    pub fn id(self) -> &'static str {
        match self {
            Panel::Start => "start",
            Panel::Search => "search",
            Panel::QuickSettings => "quick-settings",
            Panel::Notifications => "notifications",
            Panel::Calendar => "calendar",
            Panel::Widgets => "widgets",
            Panel::TaskView => "task-view",
            Panel::AltTab => "alt-tab",
            Panel::ContextMenu => "context-menu",
            Panel::ConfirmDialog => "confirm",
            Panel::ApprovalInbox => "approvals",
        }
    }
    pub fn from_id(id: &str) -> Option<Panel> {
        [
            Panel::Start,
            Panel::Search,
            Panel::QuickSettings,
            Panel::Notifications,
            Panel::Calendar,
            Panel::Widgets,
            Panel::TaskView,
            Panel::AltTab,
            Panel::ContextMenu,
            Panel::ConfirmDialog,
            Panel::ApprovalInbox,
        ]
        .into_iter()
        .find(|p| p.id() == id)
    }
    /// Flyouts are mutually exclusive: opening one closes the
    /// previous flyout (Start vs Quick Settings vs Calendar...).
    pub fn is_flyout(self) -> bool {
        matches!(
            self,
            Panel::Start
                | Panel::Search
                | Panel::QuickSettings
                | Panel::Notifications
                | Panel::Calendar
                | Panel::Widgets
                | Panel::TaskView
                | Panel::ApprovalInbox
        )
    }
    /// Modal panels block opening anything else until resolved.
    pub fn is_modal(self) -> bool {
        matches!(self, Panel::ConfirmDialog)
    }
    /// Transient panels stack over a flyout and dismiss first.
    pub fn is_transient(self) -> bool {
        matches!(self, Panel::AltTab | Panel::ContextMenu)
    }
}

/// What an Escape press did, so the GUI can restore focus to
/// the right place instead of guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeOutcome {
    /// Nothing was open; Escape belongs to the focused app.
    NothingOpen,
    /// A panel closed; focus returns to this panel (or desktop).
    Closed(Panel, Option<Panel>),
    /// A modal is open; Escape is its cancel, handled by it.
    ModalCancel(Panel),
}

/// Open-panel stack with flyout exclusivity and modal gating.
///
/// Invariants: at most one flyout; transients only above the
/// flyout (or desktop); a modal, when present, is on top and
/// nothing else opens until it closes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PanelState {
    stack: Vec<Panel>,
}

impl PanelState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn stack(&self) -> &[Panel] {
        &self.stack
    }
    pub fn top(&self) -> Option<Panel> {
        self.stack.last().copied()
    }
    pub fn is_open(&self, panel: Panel) -> bool {
        self.stack.contains(&panel)
    }
    pub fn modal(&self) -> Option<Panel> {
        self.stack.iter().copied().find(|p| p.is_modal())
    }

    /// Open a panel. Returns false when a modal blocks it.
    /// Opening a flyout replaces any open flyout (and drops
    /// transients that belonged to it).
    pub fn open(&mut self, panel: Panel) -> bool {
        if self.modal().is_some() && !panel.is_modal() {
            return false;
        }
        if self.is_open(panel) {
            return true;
        }
        if panel.is_flyout() {
            self.stack.retain(|p| !p.is_flyout() && !p.is_transient());
        }
        if panel.is_modal() {
            self.stack.retain(|p| !p.is_transient());
        }
        self.stack.push(panel);
        true
    }

    /// Toggle a flyout from its taskbar button: open if closed,
    /// close if it is the open flyout. Returns the new state.
    pub fn toggle(&mut self, panel: Panel) -> bool {
        if self.is_open(panel) && !panel.is_modal() {
            self.close(panel);
            false
        } else {
            self.open(panel)
        }
    }

    pub fn close(&mut self, panel: Panel) -> bool {
        let before = self.stack.len();
        self.stack.retain(|p| *p != panel);
        self.stack.len() != before
    }

    pub fn close_all(&mut self) {
        self.stack.clear();
    }

    /// Escape closes the topmost non-modal panel; a modal
    /// reports `ModalCancel` and stays until its owner resolves
    /// it (so a confirmation can never be silently dropped).
    pub fn escape(&mut self) -> EscapeOutcome {
        match self.top() {
            None => EscapeOutcome::NothingOpen,
            Some(p) if p.is_modal() => EscapeOutcome::ModalCancel(p),
            Some(p) => {
                self.stack.pop();
                EscapeOutcome::Closed(p, self.top())
            }
        }
    }

    /// Click on the desktop / another app: flyouts and
    /// transients dismiss, modals do not.
    pub fn outside_click(&mut self) -> Vec<Panel> {
        if self.modal().is_some() {
            return Vec::new();
        }
        std::mem::take(&mut self.stack)
    }

    /// Keyboard focus owner label for a11y / focus restore.
    pub fn focus_owner(&self) -> &'static str {
        match self.top() {
            None => "desktop",
            Some(p) => p.id(),
        }
    }
}

// ---------- taskbar model ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskbarItem {
    pub id: String,
    pub label: String,
    pub pinned: bool,
    pub running: bool,
    pub focused: bool,
    pub urgent: bool,
    /// Unread/activity count; 0 = no badge.
    pub badge: u32,
}

impl TaskbarItem {
    pub fn new(id: &str, label: &str) -> Self {
        TaskbarItem {
            id: id.to_string(),
            label: label.to_string(),
            pinned: false,
            running: false,
            focused: false,
            urgent: false,
            badge: 0,
        }
    }
}

/// Merge pinned and running lists into taskbar order: pinned
/// order first (running state folded in), then unpinned
/// running apps in the order given. Ids canonicalize by
/// trimming (matching the pin store), so a padded running
/// report folds into its pin instead of a second button;
/// items with no id are dropped rather than merging every
/// orphan into one button. Duplicate ids fold into the
/// first occurrence (its label wins unless empty);
/// urgent/badge take the
/// max. Exactly one button can be focused: the first
/// focused report wins, and the focused button is never
/// also urgent.
pub fn merge_taskbar(pinned: &[TaskbarItem], running: &[TaskbarItem]) -> Vec<TaskbarItem> {
    let mut out: Vec<TaskbarItem> = Vec::new();
    let mut focused_claimed = false;
    for item in pinned.iter().chain(running.iter()) {
        let id = item.id.trim();
        if id.is_empty() || id.chars().any(|c| c.is_control()) {
            continue;
        }
        let focused = item.focused && !focused_claimed;
        if focused {
            focused_claimed = true;
        }
        if let Some(existing) = out.iter_mut().find(|e| e.id == id) {
            existing.pinned |= item.pinned;
            existing.running |= item.running;
            existing.focused |= focused;
            existing.urgent |= item.urgent && !item.focused;
            existing.badge = existing.badge.max(item.badge);
            if existing.label.trim().is_empty() && !item.label.trim().is_empty() {
                existing.label = item.label.clone();
            }
        } else {
            let mut item = item.clone();
            item.id = id.to_string();
            item.focused = focused;
            if focused {
                item.urgent = false;
            }
            out.push(item);
        }
    }
    for item in &mut out {
        if item.focused {
            item.urgent = false;
        }
    }
    out
}

/// Split into (visible, overflow) for a bar that fits
/// `capacity` buttons. Focused and urgent items are always
/// kept visible, displacing the last non-priority items into
/// overflow; relative order is preserved in both lists.
pub fn taskbar_overflow(
    items: &[TaskbarItem],
    capacity: usize,
) -> (Vec<TaskbarItem>, Vec<TaskbarItem>) {
    if capacity == 0 {
        return (Vec::new(), items.to_vec());
    }
    if items.len() <= capacity {
        return (items.to_vec(), Vec::new());
    }
    let mut visible_idx: Vec<usize> = (0..capacity).collect();
    for (i, item) in items.iter().enumerate().skip(capacity) {
        if item.focused || item.urgent {
            // Displace the last visible item that is neither
            // focused nor urgent.
            if let Some(pos) = visible_idx
                .iter()
                .rposition(|&j| !items[j].focused && !items[j].urgent)
            {
                visible_idx[pos] = i;
            }
        }
    }
    visible_idx.sort_unstable();
    let mut visible = Vec::new();
    let mut overflow = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if visible_idx.contains(&i) {
            visible.push(item.clone());
        } else {
            overflow.push(item.clone());
        }
    }
    (visible, overflow)
}

/// How many taskbar buttons fit between `x0` and `x_limit`
/// (button width `btn`, `gap` between buttons). When
/// `reserve_overflow` is set and not everything fits, one slot
/// is held back for the overflow chevron so the chevron itself
/// never pushes into the tray. Pure geometry: the GUI passes
/// its real rects, tests pin the arithmetic.
pub fn taskbar_capacity(
    x0: f32,
    x_limit: f32,
    btn: f32,
    gap: f32,
    total: usize,
    reserve_overflow: bool,
) -> usize {
    if btn <= 0.0 || x_limit <= x0 || total == 0 {
        return 0;
    }
    let step = btn + gap.max(0.0);
    // n buttons occupy n*btn + (n-1)*gap.
    let fits = ((x_limit - x0 + gap.max(0.0)) / step).floor().max(0.0) as usize;
    let fits = fits.min(total);
    if reserve_overflow && fits < total && fits > 0 {
        fits - 1
    } else {
        fits
    }
}

/// Badge text: empty for 0, the number up to 99, then "99+".
pub fn badge_label(count: u32) -> String {
    match count {
        0 => String::new(),
        1..=99 => count.to_string(),
        _ => "99+".to_string(),
    }
}

/// Roving keyboard focus over a row/grid of labelled items
/// (taskbar buttons, Start grid, Alt-Tab strip). Wraps at the
/// ends for rows; grids clamp vertically like Windows Start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusRing {
    pub len: usize,
    pub index: usize,
    /// 1 = single row; >1 = grid with this many columns.
    pub cols: usize,
}

impl FocusRing {
    pub fn new(len: usize, cols: usize) -> Self {
        FocusRing {
            len,
            index: 0,
            cols: cols.max(1),
        }
    }
    fn clamp(&mut self) {
        if self.len == 0 {
            self.index = 0;
        } else if self.index >= self.len {
            self.index = self.len - 1;
        }
    }
    pub fn set_len(&mut self, len: usize) {
        self.len = len;
        self.clamp();
    }
    pub fn next(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        self.index = (self.index + 1) % self.len;
        Some(self.index)
    }
    pub fn prev(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        self.index = (self.index + self.len - 1) % self.len;
        Some(self.index)
    }
    pub fn home(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        self.index = 0;
        Some(0)
    }
    pub fn end(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        self.index = self.len - 1;
        Some(self.index)
    }
    /// Grid Down: same column, next row; clamps at the last
    /// row (no wrap, matching Start/Explorer icon grids).
    pub fn down(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let target = self.index + self.cols;
        if target < self.len {
            self.index = target;
        }
        Some(self.index)
    }
    pub fn up(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        if self.index >= self.cols {
            self.index -= self.cols;
        }
        Some(self.index)
    }
    pub fn page_down(&mut self, rows: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let step = self.cols.saturating_mul(rows.max(1));
        self.index = (self.index + step).min(self.len - 1);
        Some(self.index)
    }
    pub fn page_up(&mut self, rows: usize) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let step = self.cols.saturating_mul(rows.max(1));
        self.index = self.index.saturating_sub(step);
        Some(self.index)
    }
    /// Typeahead: jump to the next label starting with
    /// `prefix` (case-insensitive), searching from just after
    /// the current index and wrapping once.
    pub fn typeahead(&mut self, labels: &[&str], prefix: &str) -> Option<usize> {
        if labels.is_empty() || prefix.is_empty() {
            return None;
        }
        let needle = prefix.to_lowercase();
        for step in 1..=labels.len() {
            let i = (self.index + step) % labels.len();
            if labels[i].to_lowercase().starts_with(&needle) {
                self.len = labels.len();
                self.index = i;
                return Some(i);
            }
        }
        None
    }
}

// ---------- desktop icon layout persistence ----------

fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            // Only the escapes `escape_field` emits. Decoding
            // arbitrary %XX would let a planted file inject NUL /
            // control / Latin-1 mojibake into ids and summaries
            // the human is asked to approve.
            // Match on bytes: slicing `s[i+1..i+3]` panics when
            // the bytes after `%` end inside a multi-byte char
            // (e.g. "%a\u{e9}" in a planted layout file).
            let decoded = match &bytes[i + 1..i + 3] {
                b"25" => Some('%'),
                b"09" => Some('\t'),
                b"0A" | b"0a" => Some('\n'),
                b"0D" | b"0d" => Some('\r'),
                _ => None,
            };
            if let Some(c) = decoded {
                out.push(c);
                i += 3;
                continue;
            }
        }
        // Copy one UTF-8 char.
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Caps for persisted shell-core files. Both files are small by
/// construction; anything larger is planted or corrupt and must
/// not be slurped or parsed unbounded at shell startup.
pub const MAX_DESKTOP_LAYOUT_ENTRIES: usize = 4096;
pub const MAX_PERSISTED_BYTES: u64 = 1024 * 1024;
const MAX_FIELD_CHARS: usize = 512;

fn spoof_char(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{061c}'
            | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
    )
}

fn field_ok(s: &str) -> bool {
    !s.trim().is_empty()
        && s.chars().count() <= MAX_FIELD_CHARS
        && s.chars()
            .all(|c| (!c.is_control() || matches!(c, '\t' | '\n')) && !spoof_char(c))
}

/// Approval fields are rendered to a human deciding whether
/// to approve: no controls at all (tab/newline included, so
/// a summary cannot forge an extra approval line) and no
/// bidi/format spoofing kit (identity confusion).
fn approval_field_ok(s: &str) -> bool {
    !s.trim().is_empty()
        && s.chars().count() <= MAX_FIELD_CHARS
        && s.chars().all(|c| !c.is_control() && !spoof_char(c))
}

/// Bounded read: oversized/non-UTF8/missing all read as empty
/// (callers fall back to defaults; never a startup failure).
/// The cap is enforced while reading, so a hostile huge file
/// (or /dev/zero symlink) is never slurped whole first.
pub(crate) fn read_text_bounded(path: &Path, max_bytes: u64) -> String {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    if f.by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > max_bytes
    {
        return String::new();
    }
    String::from_utf8(buf).unwrap_or_default()
}

fn read_persisted_bounded(path: &Path) -> String {
    read_text_bounded(path, MAX_PERSISTED_BYTES)
}

/// Atomic owner-only write via a unique `create_new` temp beside
/// the target. A predictable temp name would let a pre-planted
/// symlink redirect the write onto another file before rename
/// (the settings writer already learned this; match it here).
fn write_persisted_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp-{}-{nonce}", std::process::id()));
    let write_tmp = |tmp: &Path| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Persisted desktop icon positions as grid cells (column,
/// row), keyed by entry id (file name or suite app id).
/// Column-major like Windows/Linux desktops.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopLayout {
    pub positions: BTreeMap<String, (u16, u16)>,
}

pub const DESKTOP_LAYOUT_HEADER: &str = "crabby-desktop-layout\t1";

impl DesktopLayout {
    pub fn new() -> Self {
        Self::default()
    }

    fn occupied(&self, cell: (u16, u16), except: Option<&str>) -> bool {
        self.positions
            .iter()
            .any(|(id, pos)| *pos == cell && Some(id.as_str()) != except)
    }

    /// Place `id` at (col,row) inside a cols x rows grid. On
    /// collision (or out of bounds) the nearest free cell in
    /// column-major order from the requested cell is used, so
    /// a drop never stacks two icons. Returns the final cell,
    /// or None when the grid is completely full.
    pub fn place(
        &mut self,
        id: &str,
        col: u16,
        row: u16,
        cols: u16,
        rows: u16,
    ) -> Option<(u16, u16)> {
        if cols == 0 || rows == 0 || id.is_empty() {
            return None;
        }
        let start = (col.min(cols - 1), row.min(rows - 1));
        let total = cols as usize * rows as usize;
        let start_idx = start.0 as usize * rows as usize + start.1 as usize;
        for step in 0..total {
            let idx = (start_idx + step) % total;
            let cell = ((idx / rows as usize) as u16, (idx % rows as usize) as u16);
            if !self.occupied(cell, Some(id)) {
                self.positions.insert(id.to_string(), cell);
                return Some(cell);
            }
        }
        None
    }

    /// Give every id without a position the next free cell in
    /// column-major order; existing positions are untouched.
    /// Returns how many were newly placed.
    pub fn assign_missing(&mut self, ids: &[&str], cols: u16, rows: u16) -> usize {
        let mut placed = 0;
        for id in ids {
            if !self.positions.contains_key(*id) && self.place(id, 0, 0, cols, rows).is_some() {
                placed += 1;
            }
        }
        placed
    }

    /// Drop positions for ids that no longer exist. Returns
    /// how many were pruned.
    pub fn prune(&mut self, existing: &[&str]) -> usize {
        let before = self.positions.len();
        self.positions
            .retain(|id, _| existing.contains(&id.as_str()));
        before - self.positions.len()
    }

    /// Resolve a saved layout against the current grid: cells
    /// outside the grid or colliding after a shrink are
    /// re-placed to the nearest free cell. Returns moved count.
    pub fn fit_to_grid(&mut self, cols: u16, rows: u16) -> usize {
        if cols == 0 || rows == 0 {
            return 0;
        }
        let ids: Vec<String> = self.positions.keys().cloned().collect();
        let mut seen: Vec<(u16, u16)> = Vec::new();
        let mut moved = 0;
        for id in ids {
            let (col, row) = self.positions[&id];
            if col < cols && row < rows && !seen.contains(&(col, row)) {
                seen.push((col, row));
            } else {
                // Temporarily remove so place() can search.
                self.positions.remove(&id);
                if let Some(cell) =
                    self.place(&id, col.min(cols - 1), row.min(rows - 1), cols, rows)
                {
                    seen.push(cell);
                    moved += 1;
                }
            }
        }
        moved
    }

    /// Resolve display cells for `ids` (in display order)
    /// against a cols x rows grid without mutating the saved
    /// layout: saved in-bounds positions win (first id wins a
    /// contested cell), then unsaved / out-of-bounds ids take
    /// the first free cell in column-major order. `None` only
    /// when the grid is completely full. This is what the GUI
    /// draws and hit-tests, so a saved layout survives a
    /// smaller screen without stacking icons.
    pub fn resolve_cells(&self, ids: &[&str], cols: u16, rows: u16) -> Vec<Option<(u16, u16)>> {
        let mut taken: Vec<(u16, u16)> = Vec::new();
        let mut out: Vec<Option<(u16, u16)>> = vec![None; ids.len()];
        if cols == 0 || rows == 0 {
            return out;
        }
        for (i, id) in ids.iter().enumerate() {
            if let Some(&(col, row)) = self.positions.get(*id) {
                if col < cols && row < rows && !taken.contains(&(col, row)) {
                    taken.push((col, row));
                    out[i] = Some((col, row));
                }
            }
        }
        for cell in out.iter_mut() {
            if cell.is_none() {
                let mut found = None;
                'scan: for col in 0..cols {
                    for row in 0..rows {
                        if !taken.contains(&(col, row)) {
                            found = Some((col, row));
                            break 'scan;
                        }
                    }
                }
                if let Some(c) = found {
                    taken.push(c);
                    *cell = Some(c);
                }
            }
        }
        out
    }

    /// Drop `id` on (col,row) with desktop drag semantics:
    /// dropping on another icon swaps the two positions
    /// (familiar Windows/Linux behaviour) instead of
    /// displacing it to a random free cell; dropping on a
    /// free cell just moves. Out-of-bounds drops clamp to
    /// the grid edge. Returns the final cell.
    pub fn drop_swap(
        &mut self,
        id: &str,
        col: u16,
        row: u16,
        cols: u16,
        rows: u16,
    ) -> Option<(u16, u16)> {
        if cols == 0 || rows == 0 || id.is_empty() {
            return None;
        }
        let target = (col.min(cols - 1), row.min(rows - 1));
        let origin = self.positions.get(id).copied();
        if origin == Some(target) {
            return Some(target);
        }
        let occupant = self
            .positions
            .iter()
            .find(|(other, pos)| **pos == target && other.as_str() != id)
            .map(|(other, _)| other.clone());
        match (occupant, origin) {
            (Some(other), Some(origin)) => {
                self.positions.insert(other, origin);
                self.positions.insert(id.to_string(), target);
                Some(target)
            }
            (Some(_), None) => self.place(id, target.0, target.1, cols, rows),
            (None, _) => {
                self.positions.insert(id.to_string(), target);
                Some(target)
            }
        }
    }

    /// Reconcile against the live entry set: prune ids that no
    /// longer exist, then fit saved cells into the current
    /// grid. Unsaved ids are NOT assigned here (their display
    /// cell comes from `resolve_cells`, so the saved file only
    /// ever records positions the user actually chose).
    /// Returns (pruned, moved).
    pub fn reconcile(&mut self, existing: &[&str], cols: u16, rows: u16) -> (usize, usize) {
        let pruned = self.prune(existing);
        let moved = self.fit_to_grid(cols, rows);
        (pruned, moved)
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(DESKTOP_LAYOUT_HEADER);
        out.push('\n');
        for (id, (col, row)) in &self.positions {
            out.push_str(&format!("{}\t{}\t{}\n", escape_field(id), col, row));
        }
        out
    }

    /// Tolerant parse: unknown/garbled lines are skipped, a
    /// missing header yields an empty layout (never a panic,
    /// never a half-applied file).
    pub fn deserialize(text: &str) -> DesktopLayout {
        let mut layout = DesktopLayout::new();
        let mut lines = text.lines();
        match lines.next() {
            Some(h) if h == DESKTOP_LAYOUT_HEADER => {}
            _ => return layout,
        }
        for line in lines.take(MAX_DESKTOP_LAYOUT_ENTRIES * 2) {
            if layout.positions.len() >= MAX_DESKTOP_LAYOUT_ENTRIES {
                break;
            }
            let mut parts = line.split('\t');
            let (Some(id), Some(col), Some(row), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if let (Ok(col), Ok(row)) = (col.parse::<u16>(), row.parse::<u16>()) {
                let id = unescape_field(id);
                // First writer wins per id and per cell: a corrupt
                // file must not stack two icons or silently move
                // one by repeating its id later in the file.
                if field_ok(&id)
                    && !layout.positions.contains_key(&id)
                    && !layout.positions.values().any(|pos| *pos == (col, row))
                {
                    layout.positions.insert(id, (col, row));
                }
            }
        }
        layout
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_persisted_atomic(path, &self.serialize())
    }

    pub fn load_from(path: &Path) -> DesktopLayout {
        DesktopLayout::deserialize(&read_persisted_bounded(path))
    }
}

pub fn desktop_layout_path(data_dir: &Path) -> PathBuf {
    data_dir.join("desktop-layout.tsv")
}

/// Spatial keyboard navigation over resolved desktop cells:
/// the nearest cell strictly in direction (dx, dy) from
/// `current`, preferring alignment on the cross axis (the
/// way arrow keys move on a real desktop, where index order
/// no longer matches visual order once icons are dragged).
/// `None` when nothing lies that way (focus stays put).
pub fn spatial_next(
    cells: &[Option<(u16, u16)>],
    current: usize,
    dx: i32,
    dy: i32,
) -> Option<usize> {
    let (cx, cy) = cells.get(current).copied().flatten()?;
    let mut best: Option<(i32, usize)> = None;
    for (i, cell) in cells.iter().enumerate() {
        if i == current {
            continue;
        }
        let Some((x, y)) = *cell else { continue };
        let (vx, vy) = (x as i32 - cx as i32, y as i32 - cy as i32);
        let along = vx * dx + vy * dy;
        if along <= 0 {
            continue;
        }
        // Cross-axis drift penalized double so Up/Down stays in
        // the same column when a same-column icon exists.
        let cross = (vx * dy - vy * dx).abs();
        let score = along * 2 + cross * 3;
        if best.is_none_or(|(b, _)| score < b) {
            best = Some((score, i));
        }
    }
    best.map(|(_, i)| i)
}

// ---------- agent approval inbox ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalRisk {
    Low,
    Normal,
    High,
    Critical,
}

impl ApprovalRisk {
    pub fn label(self) -> &'static str {
        match self {
            ApprovalRisk::Low => "Low",
            ApprovalRisk::Normal => "Normal",
            ApprovalRisk::High => "High",
            ApprovalRisk::Critical => "Critical",
        }
    }
    pub fn parse(s: &str) -> Option<ApprovalRisk> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Some(ApprovalRisk::Low),
            "normal" => Some(ApprovalRisk::Normal),
            "high" => Some(ApprovalRisk::High),
            "critical" => Some(ApprovalRisk::Critical),
            _ => None,
        }
    }
}

/// One agent action parked for human approval. Carries no
/// credentials and no raw arguments: `summary` is the
/// host-written, human-readable description of exactly what
/// will happen, which is what the person approves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub id: String,
    pub actor: String,
    pub action: String,
    pub summary: String,
    pub risk: ApprovalRisk,
    pub requested_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approved,
    Denied,
    Expired,
}

impl ApprovalDecision {
    pub fn label(self) -> &'static str {
        match self {
            ApprovalDecision::Approved => "Approved",
            ApprovalDecision::Denied => "Denied",
            ApprovalDecision::Expired => "Expired",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalAuditEntry {
    pub request_id: String,
    pub actor: String,
    pub action: String,
    pub decision: ApprovalDecision,
    pub decided_at: i64,
}

pub const MAX_PENDING_APPROVALS: usize = 64;
pub const MAX_APPROVAL_AUDIT: usize = 256;

/// The shell-side inbox for agent approvals. Deny-by-default
/// in the strongest sense: nothing here can auto-approve,
/// expiry is a denial, and every decision is audited. The
/// host executes (or not) based on the returned decision;
/// this inbox never runs the action itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApprovalInbox {
    pending: Vec<ApprovalRequest>,
    audit: Vec<ApprovalAuditEntry>,
}

impl ApprovalInbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(&mut self, req: ApprovalRequest, now: i64) -> Result<(), String> {
        if req.id.trim().is_empty() {
            return Err("approval request has no id".into());
        }
        if req.actor.trim().is_empty() || req.action.trim().is_empty() {
            return Err("approval request needs an actor and an action".into());
        }
        if req.summary.trim().is_empty() {
            return Err(
                "approval request needs a human-readable summary of what will happen".into(),
            );
        }
        if ![&req.id, &req.actor, &req.action, &req.summary]
            .iter()
            .all(|f| approval_field_ok(f))
        {
            return Err(
                "approval request fields must be non-empty, bounded, and control-free".into(),
            );
        }
        if req.expires_at <= now {
            return Err("approval request is already expired".into());
        }
        // An approval parked for days is a stale-approval hazard:
        // cap the window at 24h from request time.
        if req.requested_at > now.saturating_add(300)
            || req.expires_at > req.requested_at.saturating_add(24 * 3600)
        {
            return Err("approval request window is implausible (max 24h)".into());
        }
        if self.pending.iter().any(|p| p.id == req.id) {
            return Err(format!("approval request {} is already pending", req.id));
        }
        if self.pending.len() >= MAX_PENDING_APPROVALS {
            return Err(format!(
                "approval inbox is full ({MAX_PENDING_APPROVALS} pending); decide or let some expire first"
            ));
        }
        self.pending.push(req);
        Ok(())
    }

    /// Pending requests, highest risk first, then soonest to
    /// expire: the order the inbox surface presents them.
    pub fn pending_sorted(&self) -> Vec<&ApprovalRequest> {
        let mut out: Vec<&ApprovalRequest> = self.pending.iter().collect();
        out.sort_by(|a, b| {
            b.risk
                .cmp(&a.risk)
                .then(a.expires_at.cmp(&b.expires_at))
                .then(a.requested_at.cmp(&b.requested_at))
        });
        out
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn audit(&self) -> &[ApprovalAuditEntry] {
        &self.audit
    }

    fn record(&mut self, req: &ApprovalRequest, decision: ApprovalDecision, now: i64) {
        self.audit.push(ApprovalAuditEntry {
            request_id: req.id.clone(),
            actor: req.actor.clone(),
            action: req.action.clone(),
            decision,
            decided_at: now,
        });
        if self.audit.len() > MAX_APPROVAL_AUDIT {
            let excess = self.audit.len() - MAX_APPROVAL_AUDIT;
            self.audit.drain(..excess);
        }
    }

    /// Human decision. Approving after expiry is refused and
    /// recorded as expired: a stale approval must never run.
    pub fn decide(
        &mut self,
        id: &str,
        approve: bool,
        now: i64,
    ) -> Result<ApprovalDecision, String> {
        let pos = self
            .pending
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| format!("no pending approval request {id}"))?;
        let req = self.pending.remove(pos);
        let decision = if now >= req.expires_at {
            ApprovalDecision::Expired
        } else if approve {
            ApprovalDecision::Approved
        } else {
            ApprovalDecision::Denied
        };
        self.record(&req, decision, now);
        Ok(decision)
    }

    /// Expire everything due; returns the expired ids.
    pub fn expire_due(&mut self, now: i64) -> Vec<String> {
        let mut expired = Vec::new();
        let mut i = 0;
        while i < self.pending.len() {
            if now >= self.pending[i].expires_at {
                let req = self.pending.remove(i);
                expired.push(req.id.clone());
                self.record(&req, ApprovalDecision::Expired, now);
            } else {
                i += 1;
            }
        }
        expired
    }

    pub fn summary_line(&self) -> String {
        match self.pending.len() {
            0 => "No agent actions waiting for approval".to_string(),
            1 => "1 agent action waiting for approval".to_string(),
            n => format!("{n} agent actions waiting for approval"),
        }
    }

    /// Serialize pending + audit (tab-separated, escaped).
    /// Pending requests survive a shell restart; expiry still
    /// applies on load via `expire_due`.
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-approvals\t1\n");
        for r in &self.pending {
            out.push_str(&format!(
                "pending\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                escape_field(&r.id),
                escape_field(&r.actor),
                escape_field(&r.action),
                escape_field(&r.summary),
                r.risk.label().to_ascii_lowercase(),
                r.requested_at,
                r.expires_at
            ));
        }
        for a in &self.audit {
            out.push_str(&format!(
                "audit\t{}\t{}\t{}\t{}\t{}\n",
                escape_field(&a.request_id),
                escape_field(&a.actor),
                escape_field(&a.action),
                a.decision.label().to_ascii_lowercase(),
                a.decided_at
            ));
        }
        out
    }

    pub fn deserialize(text: &str) -> ApprovalInbox {
        let mut inbox = ApprovalInbox::new();
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-approvals\t1") => {}
            _ => return inbox,
        }
        for line in lines.take((MAX_PENDING_APPROVALS + MAX_APPROVAL_AUDIT) * 4) {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                Some("pending") if parts.len() == 8 => {
                    let (Ok(requested), Ok(expires)) =
                        (parts[6].parse::<i64>(), parts[7].parse::<i64>())
                    else {
                        continue;
                    };
                    let Some(risk) = ApprovalRisk::parse(parts[5]) else {
                        continue;
                    };
                    let req = ApprovalRequest {
                        id: unescape_field(parts[1]),
                        actor: unescape_field(parts[2]),
                        action: unescape_field(parts[3]),
                        summary: unescape_field(parts[4]),
                        risk,
                        requested_at: requested,
                        expires_at: expires,
                    };
                    // Same invariants as `enqueue`, minus `now`:
                    // a planted file cannot resurrect empty,
                    // duplicate, or never-expiring approvals.
                    if inbox.pending.len() < MAX_PENDING_APPROVALS
                        && [&req.id, &req.actor, &req.action, &req.summary]
                            .iter()
                            .all(|f| approval_field_ok(f))
                        && req.expires_at > req.requested_at
                        && req.expires_at <= req.requested_at.saturating_add(24 * 3600)
                        && !inbox.pending.iter().any(|p| p.id == req.id)
                    {
                        inbox.pending.push(req);
                    }
                }
                Some("audit") if parts.len() == 6 => {
                    let decision = match parts[4] {
                        "approved" => ApprovalDecision::Approved,
                        "denied" => ApprovalDecision::Denied,
                        "expired" => ApprovalDecision::Expired,
                        _ => continue,
                    };
                    let Ok(decided_at) = parts[5].parse::<i64>() else {
                        continue;
                    };
                    let entry = ApprovalAuditEntry {
                        request_id: unescape_field(parts[1]),
                        actor: unescape_field(parts[2]),
                        action: unescape_field(parts[3]),
                        decision,
                        decided_at,
                    };
                    if [&entry.request_id, &entry.actor, &entry.action]
                        .iter()
                        .all(|f| approval_field_ok(f))
                    {
                        inbox.audit.push(entry);
                        // Trim during parse, not only after: the
                        // in-memory vec stays bounded throughout.
                        if inbox.audit.len() > MAX_APPROVAL_AUDIT {
                            inbox.audit.remove(0);
                        }
                    }
                }
                _ => continue,
            }
        }
        if inbox.audit.len() > MAX_APPROVAL_AUDIT {
            let excess = inbox.audit.len() - MAX_APPROVAL_AUDIT;
            inbox.audit.drain(..excess);
        }
        inbox
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_persisted_atomic(path, &self.serialize())
    }

    pub fn load_from(path: &Path) -> ApprovalInbox {
        ApprovalInbox::deserialize(&read_persisted_bounded(path))
    }
}

pub fn approvals_path(data_dir: &Path) -> PathBuf {
    data_dir.join("agent-approvals.tsv")
}

// ---------- session / power menu model ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAction {
    Lock,
    SwitchUser,
    SignOut,
    Sleep,
    Restart,
    ShutDown,
}

impl SessionAction {
    pub const ALL: [SessionAction; 6] = [
        SessionAction::Lock,
        SessionAction::SwitchUser,
        SessionAction::SignOut,
        SessionAction::Sleep,
        SessionAction::Restart,
        SessionAction::ShutDown,
    ];
    pub fn id(self) -> &'static str {
        match self {
            SessionAction::Lock => "lock",
            SessionAction::SwitchUser => "switch-user",
            SessionAction::SignOut => "sign-out",
            SessionAction::Sleep => "sleep",
            SessionAction::Restart => "restart",
            SessionAction::ShutDown => "shut-down",
        }
    }
    /// Actions that end the session or the machine always
    /// confirm; lock/sleep/switch are reversible and do not.
    pub fn requires_confirm(self) -> bool {
        matches!(
            self,
            SessionAction::SignOut | SessionAction::Restart | SessionAction::ShutDown
        )
    }
    pub fn destructive(self) -> bool {
        matches!(self, SessionAction::Restart | SessionAction::ShutDown)
    }
    /// Honest backend plan: what a wired backend would call.
    /// This module never executes any of it.
    pub fn plan(self) -> &'static str {
        match self {
            SessionAction::Lock => {
                "Ask the compositor/session to lock (ext-session-lock on Wayland, \
                 LockWorkStation on Windows, CGSession on macOS); Crabby Lock is the surface"
            }
            SessionAction::SwitchUser => {
                "Hand off to the display manager / fast user switching; the current \
                 session keeps running"
            }
            SessionAction::SignOut => {
                "End the user session via logind TerminateSession / ExitWindowsEx logoff; \
                 unsaved work in apps is their own prompt"
            }
            SessionAction::Sleep => "logind Suspend / SetSuspendState; wake returns to lock",
            SessionAction::Restart => "logind Reboot / ExitWindowsEx restart, after confirm",
            SessionAction::ShutDown => "logind PowerOff / ExitWindowsEx shutdown, after confirm",
        }
    }
}

// ---------- shell chrome i18n ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellLocale {
    En,
    Fr,
    Es,
    De,
    Ar,
}

impl ShellLocale {
    pub const ALL: [ShellLocale; 5] = [
        ShellLocale::En,
        ShellLocale::Fr,
        ShellLocale::Es,
        ShellLocale::De,
        ShellLocale::Ar,
    ];
    pub fn tag(self) -> &'static str {
        match self {
            ShellLocale::En => "en",
            ShellLocale::Fr => "fr",
            ShellLocale::Es => "es",
            ShellLocale::De => "de",
            ShellLocale::Ar => "ar",
        }
    }
    pub fn is_rtl(self) -> bool {
        matches!(self, ShellLocale::Ar)
    }
    /// Parse a BCP-47 / POSIX locale tag ("fr_FR.UTF-8",
    /// "es-419", "ar_EG"); unknown falls back to English.
    pub fn parse(tag: &str) -> ShellLocale {
        let lang = tag
            .split(['_', '-', '.', '@'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match lang.as_str() {
            "fr" => ShellLocale::Fr,
            "es" => ShellLocale::Es,
            "de" => ShellLocale::De,
            "ar" => ShellLocale::Ar,
            _ => ShellLocale::En,
        }
    }
    pub fn from_env() -> ShellLocale {
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(v) = std::env::var(key) {
                if !v.trim().is_empty() {
                    return ShellLocale::parse(&v);
                }
            }
        }
        ShellLocale::En
    }
    /// Chrome string by key; unknown keys return "?" so a
    /// missing string is visible, never blank.
    pub fn t(self, key: &str) -> &'static str {
        let table: &[(&str, &str)] = match self {
            ShellLocale::En => EN,
            ShellLocale::Fr => FR,
            ShellLocale::Es => ES,
            ShellLocale::De => DE,
            ShellLocale::Ar => AR,
        };
        table
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
            .or_else(|| EN.iter().find(|(k, _)| *k == key).map(|(_, v)| *v))
            .unwrap_or_else(|| {
                // Leak-free fallback: keys are &'static in
                // practice (CHROME_KEYS); unknown dynamic keys
                // get a visible marker instead of a blank.
                "?"
            })
    }
}

/// Every chrome key the shell surfaces use. Tests assert each
/// locale covers all of them.
pub const CHROME_KEYS: &[&str] = &[
    "start",
    "search",
    "search.placeholder",
    "pinned",
    "recommended",
    "all_apps",
    "quick_settings",
    "notifications",
    "calendar",
    "widgets",
    "task_view",
    "approvals",
    "approve",
    "deny",
    "no_approvals",
    "lock",
    "switch_user",
    "sign_out",
    "sleep",
    "restart",
    "shut_down",
    "settings",
    "power",
    "workspace",
    "desktop",
    "overflow",
    "unread",
    "clear_all",
    "empty_desktop",
    "type_to_search",
    "recent",
    "no_recent_apps",
    "shortcuts",
    "shortcut_conflict",
    "did_you_mean",
    "back",
    "forward",
    "settings_history",
    "undo",
    "redo",
    "no_changes",
    "workspace_layouts",
    "session_restore",
    "capture_layout",
    "restore",
    "duplicate",
    "delete",
    "rename",
    "no_layouts",
    "save_snapshot",
    "clear_snapshot",
    "window_switcher",
    "idle_timeouts",
    "policy_audit",
    "family_safety",
    "group_policy",
    "search_privacy",
    "applet_plans",
    "sound_mic",
    "power_battery",
    "notifications_focus",
    "devices_autoplay",
    "update_recovery",
    "apps_defaults",
    "display_graphics",
    "accounts_signin",
    "personalization_theme",
    "network_internet",
    "time_language",
    "privacy_security",
    "gaming_captures",
    "accessibility_vision",
    "multitasking_windows",
    "input_devices",
    "fonts_text",
    "colour_effects",
    "speech_typing",
    "remote_casting",
    "storage_maintenance",
    "advanced_system",
    "widgets_board",
    "clipboard_history",
    "emoji_picker",
    "snipping_tool",
    "task_view_overview",
    "quick_tile_edit",
    "share_sheet",
    "lock_greeter",
    "print_queue_depth",
    "flyout_depth",
    "desktop_menu_depth",
    "oobe_depth",
    "start_recommendations_depth",
    "taskbar_overflow_depth",
    "notification_grouping_depth",
    "search_provider_depth",
    "session_power_depth",
    "window_rules_depth",
    "input_method_depth",
    "shell_layout_backup",
    "kiosk_assigned_access",
    "shell_diagnostics_depth",
    "accessibility_shortcuts_depth",
    "shell_extension_host",
    "host_leg_executor",
    "shell_state_repair",
    "shell_consistency_audit",
    "shell_perf_budget",
    "guest_session_depth",
    "host_executor",
    "run_scan",
    "run_probes",
    "measure_perf",
    "verify_extension",
    "layout_diff",
    "guest_proof",
    "probe_session",
    "probe_cups",
    "build_index",
    "probe_ime",
    "probe_compositor",
    "kiosk_proof",
    "sandbox_proof",
    "deep_index",
    "probe_dbus",
    "probe_ipp",
    "runtime_gate",
    "deep_compositor",
    "deep_session",
    "deep_a11y",
    "watch_index",
    "props_dbus",
    "proto_wayland",
    "wasm_deep",
    "hardened_ipp",
    "inhibit_session",
    "tree_a11y",
    "inotify_index",
    "signals_dbus",
    "xdg_wayland",
    "wasm_interp",
    "localhost_ipp",
    "lockseat_session",
    "events_a11y",
    "gate_kiosk",
    "recursive_index",
    "live_dbus",
    "live_wayland",
    "control_wasm",
    "attrs_ipp",
    "logind_session",
    "registry_a11y",
    "ime_kiosk",
    "persist_index",
    "introspect_dbus",
    "surface_wayland",
    "bulk_wasm",
    "jobs_ipp",
    "inhibit_logind",
    "component_a11y",
    "policy_kiosk",
    "query_index",
    "signal_dbus",
    "dnd_wayland",
    "simd_wasm",
    "template_ipp",
    "class_logind",
    "hyperlink_a11y",
    "multi_kiosk",
    "scale_index",
    "fd_dbus",
    "output_wayland",
    "vector_wasm",
    "progress_ipp",
    "users_logind",
    "action_a11y",
    "watchdog_kiosk",
    "rank_index",
    "variant_dbus",
    "input_wayland",
    "global_wasm",
    "finish_ipp",
    "schedule_logind",
    "collection_a11y",
    "allowlist_kiosk",
    "add_tile",
    "remove_tile",
    "reset",
    "grouping",
    "scope",
    "order",
    "refresh",
];

const EN: &[(&str, &str)] = &[
    ("start", "Start"),
    ("search", "Search"),
    ("search.placeholder", "Search apps, files and settings"),
    ("pinned", "Pinned"),
    ("recommended", "Recommended"),
    ("all_apps", "All apps"),
    ("quick_settings", "Quick settings"),
    ("notifications", "Notifications"),
    ("calendar", "Calendar"),
    ("widgets", "Widgets"),
    ("task_view", "Task view"),
    ("approvals", "Agent approvals"),
    ("approve", "Approve"),
    ("deny", "Deny"),
    ("no_approvals", "No agent actions waiting for approval"),
    ("lock", "Lock"),
    ("switch_user", "Switch user"),
    ("sign_out", "Sign out"),
    ("sleep", "Sleep"),
    ("restart", "Restart"),
    ("shut_down", "Shut down"),
    ("settings", "Settings"),
    ("power", "Power"),
    ("workspace", "Workspace"),
    ("desktop", "Desktop"),
    ("overflow", "More apps"),
    ("unread", "unread"),
    ("clear_all", "Clear all"),
    ("empty_desktop", "Your desktop is empty"),
    ("type_to_search", "Type to search"),
    ("recent", "Recent"),
    ("no_recent_apps", "Apps you open will appear here"),
    ("shortcuts", "Keyboard shortcuts"),
    ("shortcut_conflict", "Shortcut already in use"),
    ("did_you_mean", "Did you mean"),
    ("back", "Back"),
    ("forward", "Forward"),
    ("settings_history", "Settings change history"),
    ("undo", "Undo"),
    ("redo", "Redo"),
    ("no_changes", "No settings changes recorded yet"),
    ("workspace_layouts", "Workspace layouts"),
    ("session_restore", "Session restore"),
    ("capture_layout", "Capture current"),
    ("restore", "Restore"),
    ("duplicate", "Duplicate"),
    ("delete", "Delete"),
    ("rename", "Rename"),
    ("no_layouts", "No workspace layouts yet"),
    ("save_snapshot", "Save snapshot now"),
    ("clear_snapshot", "Clear snapshot"),
    ("window_switcher", "Window switcher"),
    ("idle_timeouts", "Idle timeouts"),
    ("policy_audit", "Policy audit"),
    ("family_safety", "Family safety"),
    ("group_policy", "Group policy"),
    ("search_privacy", "Search privacy"),
    ("applet_plans", "Applet plans"),
    ("sound_mic", "Sound & microphone"),
    ("power_battery", "Power & battery"),
    ("notifications_focus", "Notifications & focus"),
    ("devices_autoplay", "Devices & autoplay"),
    ("update_recovery", "Update & recovery"),
    ("apps_defaults", "Apps & default apps"),
    ("display_graphics", "Display & graphics"),
    ("accounts_signin", "Accounts & sign-in"),
    ("personalization_theme", "Personalization & theme"),
    ("network_internet", "Network & internet"),
    ("time_language", "Time & language"),
    ("privacy_security", "Privacy & security"),
    ("gaming_captures", "Gaming & captures"),
    ("accessibility_vision", "Accessibility & vision"),
    ("multitasking_windows", "Multitasking & windows"),
    ("input_devices", "Input & devices"),
    ("fonts_text", "Fonts & text"),
    ("colour_effects", "Colour & effects"),
    ("speech_typing", "Speech & typing"),
    ("remote_casting", "Remote & casting"),
    ("storage_maintenance", "Storage & maintenance"),
    ("advanced_system", "Advanced & system"),
    ("widgets_board", "Widgets board"),
    ("clipboard_history", "Clipboard history"),
    ("emoji_picker", "Emoji picker"),
    ("snipping_tool", "Snipping tool"),
    ("task_view_overview", "Task view overview"),
    ("quick_tile_edit", "Quick settings tiles"),
    ("share_sheet", "Share sheet"),
    ("lock_greeter", "Lock screen"),
    ("print_queue_depth", "Print queue"),
    ("flyout_depth", "Battery, network and volume"),
    ("desktop_menu_depth", "Desktop icons and menu"),
    ("oobe_depth", "First-run setup"),
    ("start_recommendations_depth", "Start recommendations"),
    ("taskbar_overflow_depth", "Taskbar overflow"),
    ("notification_grouping_depth", "Notification grouping"),
    ("search_provider_depth", "Search providers"),
    ("session_power_depth", "Session and power"),
    ("window_rules_depth", "Window rules"),
    ("input_method_depth", "Input methods"),
    ("shell_layout_backup", "Shell layout backup"),
    ("kiosk_assigned_access", "Kiosk and assigned access"),
    ("shell_diagnostics_depth", "Shell diagnostics"),
    ("accessibility_shortcuts_depth", "Accessibility shortcuts"),
    ("shell_extension_host", "Extension host"),
    ("host_leg_executor", "Host-leg executor"),
    ("shell_state_repair", "State repair"),
    ("shell_consistency_audit", "Consistency audit"),
    ("shell_perf_budget", "Performance budgets"),
    ("guest_session_depth", "Guest and multi-user"),
    ("host_executor", "Host executor"),
    ("run_scan", "Run scan"),
    ("run_probes", "Run probes"),
    ("measure_perf", "Measure"),
    ("verify_extension", "Verify"),
    ("layout_diff", "Layout diff"),
    ("guest_proof", "Isolation proof"),
    ("add_tile", "Add tile"),
    ("remove_tile", "Remove tile"),
    ("reset", "Reset"),
    ("grouping", "Grouping"),
    ("scope", "Scope"),
    ("order", "Order"),
    ("refresh", "Refresh"),
    ("probe_session", "Probe session"),
    ("probe_cups", "Probe CUPS"),
    ("build_index", "Build index"),
    ("probe_ime", "Probe IME"),
    ("probe_compositor", "Probe display"),
    ("kiosk_proof", "Kiosk proof"),
    ("sandbox_proof", "Sandbox proof"),
    ("deep_index", "Deep index"),
    ("probe_dbus", "Probe D-Bus"),
    ("probe_ipp", "Probe IPP"),
    ("runtime_gate", "Runtime gate"),
    ("deep_compositor", "Deep compositor"),
    ("deep_session", "Deep session"),
    ("deep_a11y", "Deep access"),
    ("watch_index", "Watch index"),
    ("props_dbus", "D-Bus props"),
    ("proto_wayland", "Wayland proto"),
    ("wasm_deep", "WASM deep"),
    ("hardened_ipp", "IPP hardened"),
    ("inhibit_session", "Inhibitors"),
    ("tree_a11y", "A11y tree"),
    ("inotify_index", "Inotify watch"),
    ("signals_dbus", "D-Bus signals"),
    ("xdg_wayland", "Wayland xdg"),
    ("wasm_interp", "WASM interp"),
    ("localhost_ipp", "IPP localhost"),
    ("lockseat_session", "Lock + seats"),
    ("events_a11y", "A11y events"),
    ("gate_kiosk", "Kiosk gate"),
    ("recursive_index", "Recursive"),
    ("live_dbus", "D-Bus live"),
    ("live_wayland", "Wayland live"),
    ("control_wasm", "WASM control"),
    ("attrs_ipp", "IPP attrs"),
    ("logind_session", "Logind"),
    ("registry_a11y", "A11y registry"),
    ("ime_kiosk", "Kiosk IME"),
    ("persist_index", "Persist"),
    ("introspect_dbus", "D-Bus introspect"),
    ("surface_wayland", "Wayland surface"),
    ("bulk_wasm", "WASM bulk"),
    ("jobs_ipp", "IPP jobs"),
    ("inhibit_logind", "Inhibitors"),
    ("component_a11y", "A11y component"),
    ("policy_kiosk", "Kiosk policy"),
    ("query_index", "Query"),
    ("signal_dbus", "D-Bus signal"),
    ("dnd_wayland", "Wayland DnD"),
    ("simd_wasm", "WASM SIMD"),
    ("template_ipp", "IPP template"),
    ("class_logind", "Session class"),
    ("hyperlink_a11y", "A11y links"),
    ("multi_kiosk", "Kiosk multi"),
    ("scale_index", "Scale"),
    ("fd_dbus", "D-Bus FD"),
    ("output_wayland", "Wayland output"),
    ("vector_wasm", "WASM vector"),
    ("progress_ipp", "IPP progress"),
    ("users_logind", "Users/seat"),
    ("action_a11y", "A11y actions"),
    ("watchdog_kiosk", "Kiosk watchdog"),
    ("rank_index", "Rank"),
    ("variant_dbus", "D-Bus variant"),
    ("input_wayland", "Wayland input"),
    ("global_wasm", "WASM globals"),
    ("finish_ipp", "IPP finishing"),
    ("schedule_logind", "Inhibit/schedule"),
    ("collection_a11y", "A11y collection"),
    ("allowlist_kiosk", "Kiosk allowlist"),
];

const FR: &[(&str, &str)] = &[
    ("start", "Démarrer"),
    ("search", "Rechercher"),
    (
        "search.placeholder",
        "Rechercher des applications, fichiers et paramètres",
    ),
    ("pinned", "Épinglé"),
    ("recommended", "Recommandé"),
    ("all_apps", "Toutes les applications"),
    ("quick_settings", "Paramètres rapides"),
    ("notifications", "Notifications"),
    ("calendar", "Calendrier"),
    ("widgets", "Widgets"),
    ("task_view", "Affichage des tâches"),
    ("approvals", "Approbations d'agent"),
    ("approve", "Approuver"),
    ("deny", "Refuser"),
    (
        "no_approvals",
        "Aucune action d'agent en attente d'approbation",
    ),
    ("lock", "Verrouiller"),
    ("switch_user", "Changer d'utilisateur"),
    ("sign_out", "Se déconnecter"),
    ("sleep", "Veille"),
    ("restart", "Redémarrer"),
    ("shut_down", "Arrêter"),
    ("settings", "Paramètres"),
    ("power", "Alimentation"),
    ("workspace", "Espace de travail"),
    ("desktop", "Bureau"),
    ("overflow", "Plus d'applications"),
    ("unread", "non lues"),
    ("clear_all", "Tout effacer"),
    ("empty_desktop", "Votre bureau est vide"),
    ("type_to_search", "Tapez pour rechercher"),
    ("recent", "Récents"),
    (
        "no_recent_apps",
        "Les applications ouvertes apparaîtront ici",
    ),
    ("shortcuts", "Raccourcis clavier"),
    ("shortcut_conflict", "Raccourci déjà utilisé"),
    ("did_you_mean", "Vouliez-vous dire"),
    ("back", "Retour"),
    ("forward", "Suivant"),
    ("settings_history", "Historique des paramètres"),
    ("undo", "Annuler"),
    ("redo", "Rétablir"),
    ("no_changes", "Aucun changement de paramètres enregistré"),
    ("workspace_layouts", "Dispositions d'espace de travail"),
    ("session_restore", "Restauration de session"),
    ("capture_layout", "Capturer l'actuelle"),
    ("restore", "Restaurer"),
    ("duplicate", "Dupliquer"),
    ("delete", "Supprimer"),
    ("rename", "Renommer"),
    ("no_layouts", "Aucune disposition pour le moment"),
    ("save_snapshot", "Enregistrer un instantané"),
    ("clear_snapshot", "Effacer l'instantané"),
    ("window_switcher", "Sélecteur de fenêtres"),
    ("idle_timeouts", "Délais d'inactivité"),
    ("policy_audit", "Audit des politiques"),
    ("family_safety", "Sécurité familiale"),
    ("group_policy", "Stratégie de groupe"),
    ("search_privacy", "Confidentialité de recherche"),
    ("applet_plans", "Plans d'applets"),
    ("sound_mic", "Son et microphone"),
    ("power_battery", "Alimentation et batterie"),
    ("notifications_focus", "Notifications et concentration"),
    ("devices_autoplay", "Appareils et lecture automatique"),
    ("update_recovery", "Mises à jour et récupération"),
    ("apps_defaults", "Applications et applications par défaut"),
    ("display_graphics", "Affichage et graphiques"),
    ("accounts_signin", "Comptes et connexion"),
    ("personalization_theme", "Personnalisation et thème"),
    ("network_internet", "Réseau et Internet"),
    ("time_language", "Heure et langue"),
    ("privacy_security", "Confidentialité et sécurité"),
    ("gaming_captures", "Jeux et captures"),
    ("accessibility_vision", "Accessibilité et vision"),
    ("multitasking_windows", "Multitâche et fenêtres"),
    ("input_devices", "Saisie et périphériques"),
    ("fonts_text", "Polices et texte"),
    ("colour_effects", "Couleur et effets"),
    ("speech_typing", "Voix et saisie"),
    ("remote_casting", "Accès distant et diffusion"),
    ("storage_maintenance", "Stockage et maintenance"),
    ("advanced_system", "Avancé et système"),
    ("widgets_board", "Panneau de widgets"),
    ("clipboard_history", "Historique du presse-papiers"),
    ("emoji_picker", "Sélecteur d’émojis"),
    ("snipping_tool", "Outil Capture"),
    ("task_view_overview", "Vue des tâches"),
    ("quick_tile_edit", "Tuiles des paramètres rapides"),
    ("share_sheet", "Feuille de partage"),
    ("lock_greeter", "Écran de verrouillage"),
    ("print_queue_depth", "File d’impression"),
    ("flyout_depth", "Batterie, réseau et volume"),
    ("desktop_menu_depth", "Icônes et menu du bureau"),
    ("oobe_depth", "Configuration initiale"),
    (
        "start_recommendations_depth",
        "Recommandations du menu Démarrer",
    ),
    (
        "taskbar_overflow_depth",
        "Débordement de la barre des tâches",
    ),
    (
        "notification_grouping_depth",
        "Regroupement des notifications",
    ),
    ("search_provider_depth", "Fournisseurs de recherche"),
    ("session_power_depth", "Session et alimentation"),
    ("window_rules_depth", "Règles de fenêtres"),
    ("input_method_depth", "Méthodes de saisie"),
    ("shell_layout_backup", "Sauvegarde de disposition"),
    ("kiosk_assigned_access", "Kiosque et accès attribué"),
    ("shell_diagnostics_depth", "Diagnostic du shell"),
    (
        "accessibility_shortcuts_depth",
        "Raccourcis d'accessibilité",
    ),
    ("shell_extension_host", "Extensions du shell"),
    ("host_leg_executor", "Exécuteur système"),
    ("shell_state_repair", "Réparation d'état"),
    ("shell_consistency_audit", "Audit de cohérence"),
    ("shell_perf_budget", "Budgets de performance"),
    ("guest_session_depth", "Invité et multi-utilisateur"),
    ("host_executor", "Exécuteur hôte"),
    ("run_scan", "Analyser"),
    ("run_probes", "Sonder"),
    ("measure_perf", "Mesurer"),
    ("verify_extension", "Vérifier"),
    ("layout_diff", "Diff. disposition"),
    ("guest_proof", "Preuve d'isolation"),
    ("add_tile", "Ajouter"),
    ("remove_tile", "Retirer"),
    ("reset", "Réinitialiser"),
    ("grouping", "Regroupement"),
    ("scope", "Portée"),
    ("order", "Ordre"),
    ("refresh", "Actualiser"),
    ("probe_session", "Sonder session"),
    ("probe_cups", "Sonder CUPS"),
    ("build_index", "Indexer"),
    ("probe_ime", "Sonder IME"),
    ("probe_compositor", "Sonder écran"),
    ("kiosk_proof", "Preuve kiosque"),
    ("sandbox_proof", "Preuve bac à sable"),
    ("deep_index", "Index profond"),
    ("probe_dbus", "Sonder D-Bus"),
    ("probe_ipp", "Sonder IPP"),
    ("runtime_gate", "Porte runtime"),
    ("deep_compositor", "Compositeur profond"),
    ("deep_session", "Session profonde"),
    ("deep_a11y", "Accès profond"),
    ("watch_index", "Index surveillé"),
    ("props_dbus", "Props D-Bus"),
    ("proto_wayland", "Proto Wayland"),
    ("wasm_deep", "WASM profond"),
    ("hardened_ipp", "IPP durci"),
    ("inhibit_session", "Inhibiteurs"),
    ("tree_a11y", "Arbre accès"),
    ("inotify_index", "Veille inotify"),
    ("signals_dbus", "Signaux D-Bus"),
    ("xdg_wayland", "Wayland xdg"),
    ("wasm_interp", "Interp WASM"),
    ("localhost_ipp", "IPP local"),
    ("lockseat_session", "Verrou + sièges"),
    ("events_a11y", "Évén. accès"),
    ("gate_kiosk", "Porte kiosque"),
    ("recursive_index", "Récursive"),
    ("live_dbus", "D-Bus direct"),
    ("live_wayland", "Wayland direct"),
    ("control_wasm", "WASM contrôle"),
    ("attrs_ipp", "IPP attributs"),
    ("logind_session", "Logind"),
    ("registry_a11y", "Registre accès"),
    ("ime_kiosk", "Kiosque IME"),
    ("persist_index", "Persistance"),
    ("introspect_dbus", "D-Bus introspection"),
    ("surface_wayland", "Wayland surface"),
    ("bulk_wasm", "WASM masse"),
    ("jobs_ipp", "IPP tâches"),
    ("inhibit_logind", "Inhibiteurs"),
    ("component_a11y", "Composant accès"),
    ("policy_kiosk", "Politique kiosque"),
    ("query_index", "Requête"),
    ("signal_dbus", "D-Bus signal"),
    ("dnd_wayland", "Wayland DnD"),
    ("simd_wasm", "WASM SIMD"),
    ("template_ipp", "IPP modèle"),
    ("class_logind", "Classe session"),
    ("hyperlink_a11y", "Liens accès"),
    ("multi_kiosk", "Kiosque multi"),
    ("scale_index", "Échelle"),
    ("fd_dbus", "D-Bus FD"),
    ("output_wayland", "Wayland sortie"),
    ("vector_wasm", "WASM vecteur"),
    ("progress_ipp", "IPP progression"),
    ("users_logind", "Utilisateurs"),
    ("action_a11y", "Actions accès"),
    ("watchdog_kiosk", "Kiosque surveillance"),
    ("rank_index", "Classement"),
    ("variant_dbus", "D-Bus variante"),
    ("input_wayland", "Wayland entrée"),
    ("global_wasm", "WASM globales"),
    ("finish_ipp", "IPP finition"),
    ("schedule_logind", "Inhibition/planif."),
    ("collection_a11y", "Collection accès"),
    ("allowlist_kiosk", "Kiosque liste"),
];

const ES: &[(&str, &str)] = &[
    ("start", "Inicio"),
    ("search", "Buscar"),
    (
        "search.placeholder",
        "Buscar aplicaciones, archivos y configuración",
    ),
    ("pinned", "Anclado"),
    ("recommended", "Recomendado"),
    ("all_apps", "Todas las aplicaciones"),
    ("quick_settings", "Configuración rápida"),
    ("notifications", "Notificaciones"),
    ("calendar", "Calendario"),
    ("widgets", "Widgets"),
    ("task_view", "Vista de tareas"),
    ("approvals", "Aprobaciones del agente"),
    ("approve", "Aprobar"),
    ("deny", "Denegar"),
    (
        "no_approvals",
        "Ninguna acción del agente espera aprobación",
    ),
    ("lock", "Bloquear"),
    ("switch_user", "Cambiar de usuario"),
    ("sign_out", "Cerrar sesión"),
    ("sleep", "Suspender"),
    ("restart", "Reiniciar"),
    ("shut_down", "Apagar"),
    ("settings", "Configuración"),
    ("power", "Energía"),
    ("workspace", "Espacio de trabajo"),
    ("desktop", "Escritorio"),
    ("overflow", "Más aplicaciones"),
    ("unread", "sin leer"),
    ("clear_all", "Borrar todo"),
    ("empty_desktop", "Tu escritorio está vacío"),
    ("type_to_search", "Escribe para buscar"),
    ("recent", "Recientes"),
    (
        "no_recent_apps",
        "Las aplicaciones que abras aparecerán aquí",
    ),
    ("shortcuts", "Atajos de teclado"),
    ("shortcut_conflict", "Atajo ya en uso"),
    ("did_you_mean", "Quisiste decir"),
    ("back", "Atrás"),
    ("forward", "Adelante"),
    ("settings_history", "Historial de configuración"),
    ("undo", "Deshacer"),
    ("redo", "Rehacer"),
    ("no_changes", "Aún no hay cambios de configuración"),
    ("workspace_layouts", "Diseños de espacio de trabajo"),
    ("session_restore", "Restauración de sesión"),
    ("capture_layout", "Capturar actual"),
    ("restore", "Restaurar"),
    ("duplicate", "Duplicar"),
    ("delete", "Eliminar"),
    ("rename", "Renombrar"),
    ("no_layouts", "Aún no hay diseños"),
    ("save_snapshot", "Guardar instantánea"),
    ("clear_snapshot", "Borrar instantánea"),
    ("window_switcher", "Selector de ventanas"),
    ("idle_timeouts", "Tiempos de inactividad"),
    ("policy_audit", "Auditoría de políticas"),
    ("family_safety", "Seguridad familiar"),
    ("group_policy", "Directiva de grupo"),
    ("search_privacy", "Privacidad de búsqueda"),
    ("applet_plans", "Planes de applets"),
    ("sound_mic", "Sonido y micrófono"),
    ("power_battery", "Energía y batería"),
    ("notifications_focus", "Notificaciones y concentración"),
    ("devices_autoplay", "Dispositivos y reproducción automática"),
    ("update_recovery", "Actualización y recuperación"),
    (
        "apps_defaults",
        "Aplicaciones y aplicaciones predeterminadas",
    ),
    ("display_graphics", "Pantalla y gráficos"),
    ("accounts_signin", "Cuentas e inicio de sesión"),
    ("personalization_theme", "Personalización y tema"),
    ("network_internet", "Red e Internet"),
    ("time_language", "Hora e idioma"),
    ("privacy_security", "Privacidad y seguridad"),
    ("gaming_captures", "Juegos y capturas"),
    ("accessibility_vision", "Accesibilidad y visión"),
    ("multitasking_windows", "Multitarea y ventanas"),
    ("input_devices", "Entrada y dispositivos"),
    ("fonts_text", "Fuentes y texto"),
    ("colour_effects", "Color y efectos"),
    ("speech_typing", "Voz y escritura"),
    ("remote_casting", "Remoto y transmisión"),
    ("storage_maintenance", "Almacenamiento y mantenimiento"),
    ("advanced_system", "Avanzado y sistema"),
    ("widgets_board", "Panel de widgets"),
    ("clipboard_history", "Historial del portapapeles"),
    ("emoji_picker", "Selector de emojis"),
    ("snipping_tool", "Herramienta Recortes"),
    ("task_view_overview", "Vista de tareas"),
    ("quick_tile_edit", "Mosaicos de ajustes rápidos"),
    ("share_sheet", "Hoja para compartir"),
    ("lock_greeter", "Pantalla de bloqueo"),
    ("print_queue_depth", "Cola de impresión"),
    ("flyout_depth", "Batería, red y volumen"),
    ("desktop_menu_depth", "Iconos y menú del escritorio"),
    ("oobe_depth", "Configuración inicial"),
    ("start_recommendations_depth", "Recomendaciones de Inicio"),
    (
        "taskbar_overflow_depth",
        "Desbordamiento de la barra de tareas",
    ),
    (
        "notification_grouping_depth",
        "Agrupación de notificaciones",
    ),
    ("search_provider_depth", "Proveedores de búsqueda"),
    ("session_power_depth", "Sesión y energía"),
    ("window_rules_depth", "Reglas de ventana"),
    ("input_method_depth", "Métodos de entrada"),
    ("shell_layout_backup", "Copia de disposición"),
    ("kiosk_assigned_access", "Quiosco y acceso asignado"),
    ("shell_diagnostics_depth", "Diagnóstico del shell"),
    ("accessibility_shortcuts_depth", "Atajos de accesibilidad"),
    ("shell_extension_host", "Extensiones del shell"),
    ("host_leg_executor", "Ejecutor del sistema"),
    ("shell_state_repair", "Reparación de estado"),
    ("shell_consistency_audit", "Auditoría de coherencia"),
    ("shell_perf_budget", "Presupuestos de rendimiento"),
    ("guest_session_depth", "Invitado y multiusuario"),
    ("host_executor", "Ejecutor anfitrión"),
    ("run_scan", "Escanear"),
    ("run_probes", "Sondear"),
    ("measure_perf", "Medir"),
    ("verify_extension", "Verificar"),
    ("layout_diff", "Dif. disposición"),
    ("guest_proof", "Prueba de aislamiento"),
    ("add_tile", "Añadir"),
    ("remove_tile", "Quitar"),
    ("reset", "Restablecer"),
    ("grouping", "Agrupación"),
    ("scope", "Alcance"),
    ("order", "Orden"),
    ("refresh", "Actualizar"),
    ("probe_session", "Sondear sesión"),
    ("probe_cups", "Sondear CUPS"),
    ("build_index", "Indexar"),
    ("probe_ime", "Sondear IME"),
    ("probe_compositor", "Sondear pantalla"),
    ("kiosk_proof", "Prueba kiosco"),
    ("sandbox_proof", "Prueba sandbox"),
    ("deep_index", "Índice profundo"),
    ("probe_dbus", "Sondear D-Bus"),
    ("probe_ipp", "Sondear IPP"),
    ("runtime_gate", "Puerta runtime"),
    ("deep_compositor", "Compositor profundo"),
    ("deep_session", "Sesión profunda"),
    ("deep_a11y", "Acceso profundo"),
    ("watch_index", "Índice vigilado"),
    ("props_dbus", "Props D-Bus"),
    ("proto_wayland", "Proto Wayland"),
    ("wasm_deep", "WASM profundo"),
    ("hardened_ipp", "IPP reforzado"),
    ("inhibit_session", "Inhibidores"),
    ("tree_a11y", "Árbol acceso"),
    ("inotify_index", "Vigía inotify"),
    ("signals_dbus", "Señales D-Bus"),
    ("xdg_wayland", "Wayland xdg"),
    ("wasm_interp", "Interp WASM"),
    ("localhost_ipp", "IPP local"),
    ("lockseat_session", "Bloqueo + asientos"),
    ("events_a11y", "Eventos acceso"),
    ("gate_kiosk", "Puerta quiosco"),
    ("recursive_index", "Recursivo"),
    ("live_dbus", "D-Bus en vivo"),
    ("live_wayland", "Wayland en vivo"),
    ("control_wasm", "WASM control"),
    ("attrs_ipp", "IPP atributos"),
    ("logind_session", "Logind"),
    ("registry_a11y", "Registro acceso"),
    ("ime_kiosk", "Quiosco IME"),
    ("persist_index", "Persistencia"),
    ("introspect_dbus", "D-Bus introspección"),
    ("surface_wayland", "Wayland superficie"),
    ("bulk_wasm", "WASM masivo"),
    ("jobs_ipp", "IPP trabajos"),
    ("inhibit_logind", "Inhibidores"),
    ("component_a11y", "Componente acceso"),
    ("policy_kiosk", "Política quiosco"),
    ("query_index", "Consulta"),
    ("signal_dbus", "D-Bus señal"),
    ("dnd_wayland", "Wayland DnD"),
    ("simd_wasm", "WASM SIMD"),
    ("template_ipp", "IPP plantilla"),
    ("class_logind", "Clase sesión"),
    ("hyperlink_a11y", "Enlaces acceso"),
    ("multi_kiosk", "Quiosco multi"),
    ("scale_index", "Escala"),
    ("fd_dbus", "D-Bus FD"),
    ("output_wayland", "Wayland salida"),
    ("vector_wasm", "WASM vector"),
    ("progress_ipp", "IPP progreso"),
    ("users_logind", "Usuarios"),
    ("action_a11y", "Acciones acceso"),
    ("watchdog_kiosk", "Quiosco vigilancia"),
    ("rank_index", "Clasificación"),
    ("variant_dbus", "D-Bus variante"),
    ("input_wayland", "Wayland entrada"),
    ("global_wasm", "WASM globales"),
    ("finish_ipp", "IPP acabado"),
    ("schedule_logind", "Inhibir/programar"),
    ("collection_a11y", "Colección acceso"),
    ("allowlist_kiosk", "Quiosco lista"),
];

const DE: &[(&str, &str)] = &[
    ("start", "Start"),
    ("search", "Suchen"),
    (
        "search.placeholder",
        "Apps, Dateien und Einstellungen suchen",
    ),
    ("pinned", "Angeheftet"),
    ("recommended", "Empfohlen"),
    ("all_apps", "Alle Apps"),
    ("quick_settings", "Schnelleinstellungen"),
    ("notifications", "Benachrichtigungen"),
    ("calendar", "Kalender"),
    ("widgets", "Widgets"),
    ("task_view", "Aufgabenansicht"),
    ("approvals", "Agenten-Genehmigungen"),
    ("approve", "Genehmigen"),
    ("deny", "Ablehnen"),
    (
        "no_approvals",
        "Keine Agentenaktionen warten auf Genehmigung",
    ),
    ("lock", "Sperren"),
    ("switch_user", "Benutzer wechseln"),
    ("sign_out", "Abmelden"),
    ("sleep", "Energie sparen"),
    ("restart", "Neu starten"),
    ("shut_down", "Herunterfahren"),
    ("settings", "Einstellungen"),
    ("power", "Energie"),
    ("workspace", "Arbeitsbereich"),
    ("desktop", "Desktop"),
    ("overflow", "Weitere Apps"),
    ("unread", "ungelesen"),
    ("clear_all", "Alle löschen"),
    ("empty_desktop", "Ihr Desktop ist leer"),
    ("type_to_search", "Zum Suchen tippen"),
    ("recent", "Zuletzt verwendet"),
    ("no_recent_apps", "Geöffnete Apps erscheinen hier"),
    ("shortcuts", "Tastaturkürzel"),
    ("shortcut_conflict", "Kürzel bereits verwendet"),
    ("did_you_mean", "Meinten Sie"),
    ("back", "Zurück"),
    ("forward", "Vorwärts"),
    ("settings_history", "Einstellungsverlauf"),
    ("undo", "Rückgängig"),
    ("redo", "Wiederholen"),
    ("no_changes", "Noch keine Einstellungsänderungen"),
    ("workspace_layouts", "Arbeitsbereich-Layouts"),
    ("session_restore", "Sitzungswiederherstellung"),
    ("capture_layout", "Aktuelles erfassen"),
    ("restore", "Wiederherstellen"),
    ("duplicate", "Duplizieren"),
    ("delete", "Löschen"),
    ("rename", "Umbenennen"),
    ("no_layouts", "Noch keine Layouts"),
    ("save_snapshot", "Momentaufnahme speichern"),
    ("clear_snapshot", "Momentaufnahme löschen"),
    ("window_switcher", "Fensterwechsler"),
    ("idle_timeouts", "Leerlaufzeiten"),
    ("policy_audit", "Richtlinienprüfung"),
    ("family_safety", "Familiensicherheit"),
    ("group_policy", "Gruppenrichtlinie"),
    ("search_privacy", "Suchdatenschutz"),
    ("applet_plans", "Applet-Pläne"),
    ("sound_mic", "Sound & Mikrofon"),
    ("power_battery", "Energie & Akku"),
    ("notifications_focus", "Benachrichtigungen & Fokus"),
    ("devices_autoplay", "Geräte & Autoplay"),
    ("update_recovery", "Update & Wiederherstellung"),
    ("apps_defaults", "Apps & Standard-Apps"),
    ("display_graphics", "Anzeige & Grafik"),
    ("accounts_signin", "Konten & Anmeldung"),
    ("personalization_theme", "Personalisierung & Design"),
    ("network_internet", "Netzwerk & Internet"),
    ("time_language", "Zeit & Sprache"),
    ("privacy_security", "Datenschutz & Sicherheit"),
    ("gaming_captures", "Gaming & Aufnahmen"),
    ("accessibility_vision", "Barrierefreiheit & Sehen"),
    ("multitasking_windows", "Multitasking & Fenster"),
    ("input_devices", "Eingabe & Geräte"),
    ("fonts_text", "Schriftarten & Text"),
    ("colour_effects", "Farbe & Effekte"),
    ("speech_typing", "Sprache & Tippen"),
    ("remote_casting", "Remote & Casting"),
    ("storage_maintenance", "Speicher & Wartung"),
    ("advanced_system", "Erweitert & System"),
    ("widgets_board", "Widget-Board"),
    ("clipboard_history", "Zwischenablageverlauf"),
    ("emoji_picker", "Emoji-Auswahl"),
    ("snipping_tool", "Snipping-Tool"),
    ("task_view_overview", "Aufgabenansicht"),
    ("quick_tile_edit", "Schnelleinstellungs-Kacheln"),
    ("share_sheet", "Freigabeblatt"),
    ("lock_greeter", "Sperrbildschirm"),
    ("print_queue_depth", "Druckwarteschlange"),
    ("flyout_depth", "Akku, Netzwerk und Lautstärke"),
    ("desktop_menu_depth", "Desktopsymbole und Menü"),
    ("oobe_depth", "Ersteinrichtung"),
    ("start_recommendations_depth", "Startempfehlungen"),
    ("taskbar_overflow_depth", "Taskleisten-Überlauf"),
    (
        "notification_grouping_depth",
        "Benachrichtigungsgruppierung",
    ),
    ("search_provider_depth", "Suchanbieter"),
    ("session_power_depth", "Sitzung und Energie"),
    ("window_rules_depth", "Fensterregeln"),
    ("input_method_depth", "Eingabemethoden"),
    ("shell_layout_backup", "Layout-Sicherung"),
    ("kiosk_assigned_access", "Kiosk und zugewiesener Zugriff"),
    ("shell_diagnostics_depth", "Shell-Diagnose"),
    (
        "accessibility_shortcuts_depth",
        "Barrierefreiheit-Kurzbefehle",
    ),
    ("shell_extension_host", "مضيف الإضافات"),
    ("host_leg_executor", "منفذ النظام"),
    ("shell_state_repair", "إصلاح الحالة"),
    ("shell_consistency_audit", "تدقيق الاتساق"),
    ("shell_perf_budget", "ميزانيات الأداء"),
    ("guest_session_depth", "الضيف وتعدد المستخدمين"),
    ("host_executor", "منفذ المضيف"),
    ("run_scan", "تشغيل الفحص"),
    ("run_probes", "تشغيل المجسات"),
    ("measure_perf", "قياس"),
    ("verify_extension", "تحقق"),
    ("layout_diff", "فرق التخطيط"),
    ("guest_proof", "إثبات العزل"),
    ("host_executor", "Host-Executor"),
    ("run_scan", "Scan ausführen"),
    ("run_probes", "Sonden ausführen"),
    ("measure_perf", "Messen"),
    ("verify_extension", "Prüfen"),
    ("layout_diff", "Layout-Diff"),
    ("guest_proof", "Isolationsnachweis"),
    ("add_tile", "Kachel hinzufügen"),
    ("remove_tile", "Kachel entfernen"),
    ("reset", "Zurücksetzen"),
    ("grouping", "Gruppierung"),
    ("scope", "Bereich"),
    ("order", "Reihenfolge"),
    ("refresh", "Aktualisieren"),
    ("probe_session", "Sitzung prüfen"),
    ("probe_cups", "CUPS prüfen"),
    ("build_index", "Index bauen"),
    ("probe_ime", "IME prüfen"),
    ("probe_compositor", "Anzeige prüfen"),
    ("kiosk_proof", "Kiosk-Nachweis"),
    ("sandbox_proof", "Sandbox-Nachweis"),
    ("deep_index", "Tiefer Index"),
    ("probe_dbus", "D-Bus prüfen"),
    ("probe_ipp", "IPP prüfen"),
    ("runtime_gate", "Runtime-Gate"),
    ("deep_compositor", "Tiefer Compositor"),
    ("deep_session", "Tiefe Sitzung"),
    ("deep_a11y", "Tiefer Zugang"),
    ("watch_index", "Index-Wache"),
    ("props_dbus", "D-Bus-Props"),
    ("proto_wayland", "Wayland-Protokoll"),
    ("wasm_deep", "WASM tief"),
    ("hardened_ipp", "IPP gehärtet"),
    ("inhibit_session", "Inhibitoren"),
    ("tree_a11y", "A11y-Baum"),
    ("inotify_index", "Inotify-Wache"),
    ("signals_dbus", "D-Bus-Signale"),
    ("xdg_wayland", "Wayland xdg"),
    ("wasm_interp", "WASM-Interp"),
    ("localhost_ipp", "IPP lokal"),
    ("lockseat_session", "Sperre + Sitze"),
    ("events_a11y", "A11y-Ereignisse"),
    ("gate_kiosk", "Kiosk-Gate"),
    ("recursive_index", "Rekursiv"),
    ("live_dbus", "D-Bus live"),
    ("live_wayland", "Wayland live"),
    ("control_wasm", "WASM-Steuerung"),
    ("attrs_ipp", "IPP-Attribute"),
    ("logind_session", "Logind"),
    ("registry_a11y", "A11y-Register"),
    ("ime_kiosk", "Kiosk-IME"),
    ("persist_index", "Persistenz"),
    ("introspect_dbus", "D-Bus-Introspektion"),
    ("surface_wayland", "Wayland-Oberfläche"),
    ("bulk_wasm", "WASM-Bulk"),
    ("jobs_ipp", "IPP-Aufträge"),
    ("inhibit_logind", "Inhibitoren"),
    ("component_a11y", "A11y-Komponente"),
    ("policy_kiosk", "Kiosk-Richtlinie"),
    ("query_index", "Abfrage"),
    ("signal_dbus", "D-Bus-Signal"),
    ("dnd_wayland", "Wayland-DnD"),
    ("simd_wasm", "WASM-SIMD"),
    ("template_ipp", "IPP-Vorlage"),
    ("class_logind", "Sitzungsklasse"),
    ("hyperlink_a11y", "A11y-Links"),
    ("multi_kiosk", "Kiosk-Multi"),
    ("scale_index", "Skalierung"),
    ("fd_dbus", "D-Bus-FD"),
    ("output_wayland", "Wayland-Ausgabe"),
    ("vector_wasm", "WASM-Vektor"),
    ("progress_ipp", "IPP-Fortschritt"),
    ("users_logind", "Benutzer/Sitz"),
    ("action_a11y", "A11y-Aktionen"),
    ("watchdog_kiosk", "Kiosk-Watchdog"),
    ("rank_index", "Rangfolge"),
    ("variant_dbus", "D-Bus-Variante"),
    ("input_wayland", "Wayland-Eingabe"),
    ("global_wasm", "WASM-Globale"),
    ("finish_ipp", "IPP-Finishing"),
    ("schedule_logind", "Inhibit/Zeitplan"),
    ("collection_a11y", "A11y-Sammlung"),
    ("allowlist_kiosk", "Kiosk-Allowlist"),
];

const AR: &[(&str, &str)] = &[
    ("start", "ابدأ"),
    ("search", "بحث"),
    ("search.placeholder", "ابحث في التطبيقات والملفات والإعدادات"),
    ("pinned", "المثبتة"),
    ("recommended", "الموصى بها"),
    ("all_apps", "كل التطبيقات"),
    ("quick_settings", "الإعدادات السريعة"),
    ("notifications", "الإشعارات"),
    ("calendar", "التقويم"),
    ("widgets", "الأدوات"),
    ("task_view", "عرض المهام"),
    ("approvals", "موافقات الوكيل"),
    ("approve", "موافقة"),
    ("deny", "رفض"),
    ("no_approvals", "لا توجد إجراءات وكيل بانتظار الموافقة"),
    ("lock", "قفل"),
    ("switch_user", "تبديل المستخدم"),
    ("sign_out", "تسجيل الخروج"),
    ("sleep", "سكون"),
    ("restart", "إعادة التشغيل"),
    ("shut_down", "إيقاف التشغيل"),
    ("settings", "الإعدادات"),
    ("power", "الطاقة"),
    ("workspace", "مساحة العمل"),
    ("desktop", "سطح المكتب"),
    ("overflow", "مزيد من التطبيقات"),
    ("unread", "غير مقروءة"),
    ("clear_all", "مسح الكل"),
    ("empty_desktop", "سطح المكتب فارغ"),
    ("type_to_search", "اكتب للبحث"),
    ("recent", "الأخيرة"),
    ("no_recent_apps", "ستظهر التطبيقات التي تفتحها هنا"),
    ("shortcuts", "اختصارات لوحة المفاتيح"),
    ("shortcut_conflict", "الاختصار مستخدم بالفعل"),
    ("did_you_mean", "هل تقصد"),
    ("back", "رجوع"),
    ("forward", "تقدم"),
    ("settings_history", "سجل تغييرات الإعدادات"),
    ("undo", "تراجع"),
    ("redo", "إعادة"),
    ("no_changes", "لا تغييرات إعدادات مسجلة بعد"),
    ("workspace_layouts", "تخطيطات مساحة العمل"),
    ("session_restore", "استعادة الجلسة"),
    ("capture_layout", "التقاط الحالي"),
    ("restore", "استعادة"),
    ("duplicate", "تكرار"),
    ("delete", "حذف"),
    ("rename", "إعادة تسمية"),
    ("no_layouts", "لا تخطيطات بعد"),
    ("save_snapshot", "حفظ لقطة الآن"),
    ("clear_snapshot", "مسح اللقطة"),
    ("window_switcher", "مبدّل النوافذ"),
    ("idle_timeouts", "مهلات الخمول"),
    ("policy_audit", "تدقيق السياسات"),
    ("family_safety", "سلامة العائلة"),
    ("group_policy", "نهج المجموعة"),
    ("search_privacy", "خصوصية البحث"),
    ("applet_plans", "خطط التطبيقات المصغرة"),
    ("sound_mic", "الصوت والميكروفون"),
    ("power_battery", "الطاقة والبطارية"),
    ("notifications_focus", "الإشعارات والتركيز"),
    ("devices_autoplay", "الأجهزة والتشغيل التلقائي"),
    ("update_recovery", "التحديث والاسترداد"),
    ("apps_defaults", "التطبيقات والتطبيقات الافتراضية"),
    ("display_graphics", "العرض والرسومات"),
    ("accounts_signin", "الحسابات وتسجيل الدخول"),
    ("personalization_theme", "التخصيص والمظهر"),
    ("network_internet", "الشبكة والإنترنت"),
    ("time_language", "الوقت واللغة"),
    ("privacy_security", "الخصوصية والأمان"),
    ("gaming_captures", "الألعاب والالتقاط"),
    ("accessibility_vision", "إمكانية الوصول والرؤية"),
    ("multitasking_windows", "تعدد المهام والنوافذ"),
    ("input_devices", "الإدخال والأجهزة"),
    ("fonts_text", "الخطوط والنص"),
    ("colour_effects", "اللون والتأثيرات"),
    ("speech_typing", "الكلام والكتابة"),
    ("remote_casting", "البعيد والبث"),
    ("storage_maintenance", "التخزين والصيانة"),
    ("advanced_system", "المتقدم والنظام"),
    ("widgets_board", "لوحة الأدوات"),
    ("clipboard_history", "سجل الحافظة"),
    ("emoji_picker", "منتقي الرموز التعبيرية"),
    ("snipping_tool", "أداة القصاصة"),
    ("task_view_overview", "نظرة عامة على المهام"),
    ("quick_tile_edit", "مربعات الإعدادات السريعة"),
    ("share_sheet", "ورقة المشاركة"),
    ("lock_greeter", "شاشة القفل"),
    ("print_queue_depth", "قائمة انتظار الطباعة"),
    ("flyout_depth", "البطارية والشبكة ومستوى الصوت"),
    ("desktop_menu_depth", "أيقونات سطح المكتب والقائمة"),
    ("oobe_depth", "الإعداد الأول"),
    ("start_recommendations_depth", "توصيات البدء"),
    ("taskbar_overflow_depth", "تجاوز شريط المهام"),
    ("notification_grouping_depth", "تجميع الإشعارات"),
    ("search_provider_depth", "موفرو البحث"),
    ("session_power_depth", "الجلسة والطاقة"),
    ("window_rules_depth", "قواعد النوافذ"),
    ("input_method_depth", "طرق الإدخال"),
    ("shell_layout_backup", "نسخ التخطيط احتياطيًا"),
    ("kiosk_assigned_access", "الكشك والوصول المخصص"),
    ("shell_diagnostics_depth", "تشخيصات الواجهة"),
    ("accessibility_shortcuts_depth", "اختصارات إمكانية الوصول"),
    ("shell_extension_host", "Shell-Erweiterungen"),
    ("host_leg_executor", "Host-Ausführung"),
    ("shell_state_repair", "Zustandsreparatur"),
    ("shell_consistency_audit", "Konsistenzprüfung"),
    ("shell_perf_budget", "Leistungsbudgets"),
    ("guest_session_depth", "Gast und Mehrbenutzer"),
    ("add_tile", "إضافة مربع"),
    ("remove_tile", "إزالة مربع"),
    ("reset", "إعادة تعيين"),
    ("grouping", "التجميع"),
    ("scope", "النطاق"),
    ("order", "الترتيب"),
    ("refresh", "تحديث"),
    ("probe_session", "فحص الجلسة"),
    ("probe_cups", "فحص CUPS"),
    ("build_index", "بناء الفهرس"),
    ("probe_ime", "فحص الإدخال"),
    ("probe_compositor", "فحص الشاشة"),
    ("kiosk_proof", "إثبات الكشك"),
    ("sandbox_proof", "إثبات العزل"),
    ("deep_index", "فهرس عميق"),
    ("probe_dbus", "فحص D-Bus"),
    ("probe_ipp", "فحص IPP"),
    ("runtime_gate", "بوابة التشغيل"),
    ("deep_compositor", "مؤلف عميق"),
    ("deep_session", "جلسة عميقة"),
    ("deep_a11y", "وصول عميق"),
    ("watch_index", "مراقبة الفهرس"),
    ("props_dbus", "خصائص D-Bus"),
    ("proto_wayland", "بروتوكول Wayland"),
    ("wasm_deep", "WASM عميق"),
    ("hardened_ipp", "IPP محصّن"),
    ("inhibit_session", "المثبطات"),
    ("tree_a11y", "شجرة الوصول"),
    ("inotify_index", "مراقبة inotify"),
    ("signals_dbus", "إشارات D-Bus"),
    ("xdg_wayland", "Wayland xdg"),
    ("wasm_interp", "مفسر WASM"),
    ("localhost_ipp", "IPP محلي"),
    ("lockseat_session", "قفل ومقاعد"),
    ("events_a11y", "أحداث الوصول"),
    ("gate_kiosk", "بوابة الكشك"),
    ("recursive_index", "مراقبة متكررة"),
    ("live_dbus", "D-Bus مباشر"),
    ("live_wayland", "Wayland مباشر"),
    ("control_wasm", "تحكم WASM"),
    ("attrs_ipp", "سمات IPP"),
    ("logind_session", "Logind"),
    ("registry_a11y", "سجل الوصول"),
    ("ime_kiosk", "كشك IME"),
    ("persist_index", "الثبات"),
    ("introspect_dbus", "استبطان D-Bus"),
    ("surface_wayland", "سطح Wayland"),
    ("bulk_wasm", "WASM الجماعي"),
    ("jobs_ipp", "مهام IPP"),
    ("inhibit_logind", "المثبطات العميقة"),
    ("component_a11y", "مكون الوصول"),
    ("policy_kiosk", "سياسة الكشك"),
    ("query_index", "استعلام"),
    ("signal_dbus", "إشارة D-Bus"),
    ("dnd_wayland", "سحب Wayland"),
    ("simd_wasm", "WASM SIMD"),
    ("template_ipp", "قالب IPP"),
    ("class_logind", "فئة الجلسة"),
    ("hyperlink_a11y", "روابط الوصول"),
    ("multi_kiosk", "كشك متعدد"),
    ("scale_index", "المقياس"),
    ("fd_dbus", "واصفات D-Bus"),
    ("output_wayland", "إخراج Wayland"),
    ("vector_wasm", "متجه WASM"),
    ("progress_ipp", "تقدم IPP"),
    ("users_logind", "المستخدمون"),
    ("action_a11y", "إجراءات الوصول"),
    ("watchdog_kiosk", "مراقبة الكشك"),
    ("rank_index", "الترتيب"),
    ("variant_dbus", "متغير D-Bus"),
    ("input_wayland", "إدخال Wayland"),
    ("global_wasm", "عموميات WASM"),
    ("finish_ipp", "إنهاء IPP"),
    ("schedule_logind", "المنع/الجدولة"),
    ("collection_a11y", "مجموعة الوصول"),
    ("allowlist_kiosk", "قائمة الكشك"),
];

// ---------- shell accessibility tree ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellA11yNode {
    pub role: &'static str,
    pub label: String,
    pub state: String,
    pub children: Vec<ShellA11yNode>,
}

impl ShellA11yNode {
    pub fn new(role: &'static str, label: impl Into<String>) -> Self {
        ShellA11yNode {
            role,
            label: label.into(),
            state: String::new(),
            children: Vec::new(),
        }
    }
    pub fn state(mut self, state: impl Into<String>) -> Self {
        self.state = state.into();
        self
    }
    pub fn child(mut self, child: ShellA11yNode) -> Self {
        self.children.push(child);
        self
    }
    /// Flatten to indented lines (screen-reader bridge input
    /// and test evidence): "role: label [state]".
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.write_lines(0, &mut out);
        out
    }
    fn write_lines(&self, depth: usize, out: &mut Vec<String>) {
        let indent = "  ".repeat(depth);
        if self.state.is_empty() {
            out.push(format!("{indent}{}: {}", self.role, self.label));
        } else {
            out.push(format!(
                "{indent}{}: {} [{}]",
                self.role, self.label, self.state
            ));
        }
        for child in &self.children {
            child.write_lines(depth + 1, out);
        }
    }
}

/// Build the accessibility tree for the shell chrome: taskbar
/// (Start, search, app buttons with running/focused/badge
/// state, tray flyout buttons), the open panel, workspace
/// indicator and pending-approval count. Labels come from the
/// locale table so the tree is localized with the chrome.
pub fn shell_a11y_tree(
    locale: ShellLocale,
    panels: &PanelState,
    taskbar: &[TaskbarItem],
    unread_notifications: usize,
    pending_approvals: usize,
    workspace_current: usize,
    workspace_count: usize,
) -> ShellA11yNode {
    let mut bar = ShellA11yNode::new("toolbar", "Taskbar");
    bar = bar.child(ShellA11yNode::new("button", locale.t("start")).state(
        if panels.is_open(Panel::Start) {
            "expanded"
        } else {
            "collapsed"
        },
    ));
    bar = bar.child(ShellA11yNode::new("searchbox", locale.t("search")));
    for item in taskbar {
        let mut states: Vec<&str> = Vec::new();
        if item.pinned {
            states.push("pinned");
        }
        if item.running {
            states.push("running");
        }
        if item.focused {
            states.push("focused");
        }
        if item.urgent {
            states.push("urgent");
        }
        let mut node = ShellA11yNode::new("button", item.label.clone());
        if item.badge > 0 {
            node = node.state(format!(
                "{}; {} {}",
                states.join(", "),
                item.badge,
                locale.t("unread")
            ));
        } else if !states.is_empty() {
            node = node.state(states.join(", "));
        }
        bar = bar.child(node);
    }
    bar = bar.child(
        ShellA11yNode::new("button", locale.t("quick_settings")).state(
            if panels.is_open(Panel::QuickSettings) {
                "expanded"
            } else {
                "collapsed"
            },
        ),
    );
    bar = bar.child(
        ShellA11yNode::new("button", locale.t("notifications")).state(format!(
            "{} {}",
            unread_notifications,
            locale.t("unread")
        )),
    );
    if pending_approvals > 0 {
        bar = bar.child(
            ShellA11yNode::new("button", locale.t("approvals"))
                .state(format!("{pending_approvals} pending")),
        );
    }
    bar = bar.child(
        ShellA11yNode::new(
            "button",
            format!(
                "{} {} {} {}",
                locale.t("workspace"),
                workspace_current + 1,
                "/",
                workspace_count.max(1)
            ),
        )
        .state(if panels.is_open(Panel::TaskView) {
            "expanded"
        } else {
            "collapsed"
        }),
    );

    let mut root = ShellA11yNode::new("application", "Crabby Shell").child(bar);
    if let Some(top) = panels.top() {
        let label = match top {
            Panel::Start => locale.t("start"),
            Panel::Search => locale.t("search"),
            Panel::QuickSettings => locale.t("quick_settings"),
            Panel::Notifications => locale.t("notifications"),
            Panel::Calendar => locale.t("calendar"),
            Panel::Widgets => locale.t("widgets"),
            Panel::TaskView => locale.t("task_view"),
            Panel::ApprovalInbox => locale.t("approvals"),
            Panel::AltTab => "Alt-Tab",
            Panel::ContextMenu => "Menu",
            Panel::ConfirmDialog => "Confirm",
        };
        root = root.child(
            ShellA11yNode::new(
                if top.is_modal() {
                    "alertdialog"
                } else {
                    "dialog"
                },
                label,
            )
            .state("open"),
        );
    }
    root
}

// ---------- launch history (Start Recommended frecency) ----------

/// Bounded launch history keyed by exec string (stable across
/// renames/locales, unlike the display name the shell used to
/// keep session-only). Start's Recommended pane ranks by
/// frecency: launch count weighted by how recent the last
/// launch was, so an app used daily last month does not outrank
/// the one opened an hour ago forever, and a one-off launch
/// yesterday does not outrank a daily driver.
pub const MAX_LAUNCH_HISTORY: usize = 64;
pub const MAX_LAUNCH_COUNT: u32 = 100_000;
pub const LAUNCH_HISTORY_HEADER: &str = "crabby-launch-history\t1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchRecord {
    pub exec: String,
    pub count: u32,
    pub last_unix: i64,
}

impl LaunchRecord {
    /// Deterministic frecency score at `now` (unix seconds).
    /// Clock skew (last launch in the future) counts as "just
    /// now" rather than exploding the score.
    pub fn score(&self, now: i64) -> u64 {
        let age = now.saturating_sub(self.last_unix).max(0);
        let weight: u64 = if age <= 3_600 {
            100
        } else if age <= 86_400 {
            70
        } else if age <= 7 * 86_400 {
            40
        } else if age <= 30 * 86_400 {
            20
        } else {
            8
        };
        // Diminishing returns past ~50 launches: count is
        // compressed so recency still matters for heavy apps.
        let count = self.count.min(MAX_LAUNCH_COUNT) as u64;
        let compressed = count.min(50) + (count.saturating_sub(50) / 10).min(50);
        compressed * weight
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchHistory {
    records: Vec<LaunchRecord>,
}

impl LaunchHistory {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    pub fn records(&self) -> &[LaunchRecord] {
        &self.records
    }
    pub fn get(&self, exec: &str) -> Option<&LaunchRecord> {
        self.records.iter().find(|r| r.exec == exec)
    }

    /// Record one launch. Returns false for an unusable exec
    /// string (empty/control/over-long) so callers never persist
    /// junk. When full, the lowest-frecency record (never the
    /// one just launched) is evicted.
    pub fn record(&mut self, exec: &str, now: i64) -> bool {
        let exec = exec.trim();
        if !field_ok(exec) || exec.chars().any(|c| c.is_control()) || now < 0 {
            return false;
        }
        if let Some(r) = self.records.iter_mut().find(|r| r.exec == exec) {
            r.count = r.count.saturating_add(1).min(MAX_LAUNCH_COUNT);
            r.last_unix = r.last_unix.max(now);
            return true;
        }
        if self.records.len() >= MAX_LAUNCH_HISTORY {
            let victim = self
                .records
                .iter()
                .enumerate()
                .min_by_key(|(_, r)| (r.score(now), r.last_unix))
                .map(|(i, _)| i);
            if let Some(i) = victim {
                self.records.remove(i);
            }
        }
        self.records.push(LaunchRecord {
            exec: exec.to_string(),
            count: 1,
            last_unix: now,
        });
        true
    }

    /// Records ranked for Recommended: frecency desc, then most
    /// recent, then exec for a stable order. `exclude` drops
    /// already-pinned execs so Recommended never repeats Pinned.
    pub fn ranked(&self, now: i64, limit: usize, exclude: &[&str]) -> Vec<&LaunchRecord> {
        let mut out: Vec<&LaunchRecord> = self
            .records
            .iter()
            .filter(|r| !exclude.contains(&r.exec.as_str()))
            .collect();
        out.sort_by(|a, b| {
            b.score(now)
                .cmp(&a.score(now))
                .then(b.last_unix.cmp(&a.last_unix))
                .then(a.exec.cmp(&b.exec))
        });
        out.truncate(limit);
        out
    }

    pub fn forget(&mut self, exec: &str) -> bool {
        let before = self.records.len();
        self.records.retain(|r| r.exec != exec);
        self.records.len() != before
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }
    /// Drop records whose exec is no longer installed; returns
    /// how many were pruned. An empty installed list prunes
    /// nothing (discovery failure must not wipe history).
    pub fn prune(&mut self, installed_execs: &[&str]) -> usize {
        if installed_execs.is_empty() {
            return 0;
        }
        let before = self.records.len();
        self.records
            .retain(|r| installed_execs.contains(&r.exec.as_str()));
        before - self.records.len()
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(LAUNCH_HISTORY_HEADER);
        out.push('\n');
        for r in &self.records {
            out.push_str(&format!(
                "{}\t{}\t{}\n",
                escape_field(&r.exec),
                r.count,
                r.last_unix
            ));
        }
        out
    }

    /// Tolerant, bounded parse (same rules as the other shell
    /// persistence): header required, garbled/duplicate/extra-
    /// column lines skipped, counts and timestamps range-checked
    /// so a planted file cannot resurrect absurd frecency.
    pub fn deserialize(text: &str) -> LaunchHistory {
        let mut history = LaunchHistory::new();
        let mut lines = text.lines();
        match lines.next() {
            Some(h) if h == LAUNCH_HISTORY_HEADER => {}
            _ => return history,
        }
        for line in lines.take(MAX_LAUNCH_HISTORY * 4) {
            if history.records.len() >= MAX_LAUNCH_HISTORY {
                break;
            }
            let mut parts = line.split('\t');
            let (Some(exec), Some(count), Some(last), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let exec = unescape_field(exec);
            let (Ok(count), Ok(last)) = (count.parse::<u32>(), last.parse::<i64>()) else {
                continue;
            };
            // 2100-01-01 cap: beyond that is corruption, not a launch.
            if !field_ok(&exec)
                || exec.chars().any(|c| c.is_control())
                || count == 0
                || count > MAX_LAUNCH_COUNT
                || !(0..=4_102_444_800).contains(&last)
                || history.get(&exec).is_some()
            {
                continue;
            }
            history.records.push(LaunchRecord {
                exec,
                count,
                last_unix: last,
            });
        }
        history
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_persisted_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> LaunchHistory {
        LaunchHistory::deserialize(&read_persisted_bounded(path))
    }
}

pub fn launch_history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("launch-history.tsv")
}

// ---------- shell keyboard shortcuts ----------

/// One normalized key chord: modifiers plus a lowercase key name
/// ("tab", "left", "f5", "e", "1", "super"). Parsing accepts the
/// spellings settings UIs and config files actually produce
/// (Control/Win/Cmd/Meta, Esc, PgUp, Del) and canonicalizes, so
/// conflict detection compares meaning, not spelling.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Chord {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub super_key: bool,
    pub key: String,
}

impl Chord {
    pub fn new(ctrl: bool, alt: bool, shift: bool, super_key: bool, key: &str) -> Option<Chord> {
        let key = normalize_key_name(key)?;
        Some(Chord {
            ctrl,
            alt,
            shift,
            super_key,
            key,
        })
    }
    pub fn parse(text: &str) -> Option<Chord> {
        let (mut ctrl, mut alt, mut shift, mut super_key) = (false, false, false, false);
        let mut key: Option<String> = None;
        for part in text.split('+') {
            let part = part.trim().to_ascii_lowercase();
            match part.as_str() {
                "" => return None,
                "ctrl" | "control" => ctrl = true,
                "alt" | "option" => alt = true,
                "shift" => shift = true,
                "super" | "win" | "windows" | "cmd" | "command" | "meta" => {
                    // "Super" alone is the Start key itself; as a
                    // modifier it needs a following key part.
                    if key.is_some() {
                        return None;
                    }
                    super_key = true;
                }
                other => {
                    if key.is_some() {
                        return None;
                    }
                    key = Some(normalize_key_name(other)?);
                }
            }
        }
        match key {
            Some(key) => Some(Chord {
                ctrl,
                alt,
                shift,
                super_key,
                key,
            }),
            // Bare Super (Start) key.
            None if super_key && !ctrl && !alt && !shift => Some(Chord {
                ctrl: false,
                alt: false,
                shift: false,
                super_key: false,
                key: "super".to_string(),
            }),
            None => None,
        }
    }
    pub fn has_modifier(&self) -> bool {
        self.ctrl || self.alt || self.shift || self.super_key
    }
    /// Chords the OS/session owns; the shell must never claim
    /// them (secure-attention, lock, plain Escape cancel).
    pub fn is_reserved(&self) -> bool {
        (self.key == "escape" && !self.has_modifier())
            || (self.ctrl && self.alt && self.key == "delete")
            || (self.super_key && self.key == "l" && !self.ctrl && !self.alt && !self.shift)
    }
    /// A shell-global chord needs a modifier, except function
    /// keys and the bare Super key; otherwise it would swallow
    /// ordinary typing in apps.
    pub fn is_bindable(&self) -> bool {
        !self.is_reserved()
            && (self.has_modifier()
                || self.key == "super"
                || (self.key.starts_with('f')
                    && self.key[1..]
                        .parse::<u32>()
                        .is_ok_and(|n| (1..=24).contains(&n))))
    }
    /// Canonical display: "Ctrl+Alt+Left", "Alt+Shift+Tab", "F5".
    pub fn display(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.ctrl {
            parts.push("Ctrl".into());
        }
        if self.alt {
            parts.push("Alt".into());
        }
        if self.shift {
            parts.push("Shift".into());
        }
        if self.super_key {
            parts.push("Super".into());
        }
        parts.push(display_key_name(&self.key));
        parts.join("+")
    }
}

fn normalize_key_name(raw: &str) -> Option<String> {
    let k = raw.trim().to_ascii_lowercase();
    let k = match k.as_str() {
        "esc" => "escape",
        "del" => "delete",
        "pgup" | "page_up" => "pageup",
        "pgdn" | "pgdown" | "page_down" => "pagedown",
        "return" => "enter",
        "spacebar" => "space",
        "arrowleft" => "left",
        "arrowright" => "right",
        "arrowup" => "up",
        "arrowdown" => "down",
        other => other,
    };
    let ok = !k.is_empty()
        && k.chars().count() <= 16
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then(|| k.to_string())
}

fn display_key_name(key: &str) -> String {
    match key {
        "super" => "Super".into(),
        "escape" => "Esc".into(),
        "pageup" => "PageUp".into(),
        "pagedown" => "PageDown".into(),
        k if k.len() == 1 => k.to_ascii_uppercase(),
        k if k.starts_with('f') && k[1..].chars().all(|c| c.is_ascii_digit()) => {
            k.to_ascii_uppercase()
        }
        k => {
            let mut chars = k.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        }
    }
}

/// Shell actions a chord can trigger. Only actions the shell
/// actually implements get defaults; the rest exist so Settings
/// can list/rebind them as they land, never as fake bindings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShellAction {
    ToggleStart,
    AltTab,
    AltTabReverse,
    WorkspacePrev,
    WorkspaceNext,
    Workspace(u8),
    RefreshDesktop,
}

impl ShellAction {
    pub fn id(self) -> String {
        match self {
            ShellAction::ToggleStart => "toggle-start".into(),
            ShellAction::AltTab => "alt-tab".into(),
            ShellAction::AltTabReverse => "alt-tab-reverse".into(),
            ShellAction::WorkspacePrev => "workspace-prev".into(),
            ShellAction::WorkspaceNext => "workspace-next".into(),
            ShellAction::Workspace(n) => format!("workspace-{n}"),
            ShellAction::RefreshDesktop => "refresh-desktop".into(),
        }
    }
    /// Human label for Settings shortcut rows.
    pub fn label(self) -> String {
        match self {
            ShellAction::ToggleStart => "Open / close Start".into(),
            ShellAction::AltTab => "Switch windows".into(),
            ShellAction::AltTabReverse => "Switch windows (reverse)".into(),
            ShellAction::WorkspacePrev => "Previous workspace".into(),
            ShellAction::WorkspaceNext => "Next workspace".into(),
            ShellAction::Workspace(n) => format!("Go to workspace {n}"),
            ShellAction::RefreshDesktop => "Refresh desktop".into(),
        }
    }
    /// Every bindable action, in Settings display order.
    pub fn all() -> Vec<ShellAction> {
        let mut out = vec![
            ShellAction::ToggleStart,
            ShellAction::AltTab,
            ShellAction::AltTabReverse,
            ShellAction::WorkspacePrev,
            ShellAction::WorkspaceNext,
        ];
        out.extend((1..=9u8).map(ShellAction::Workspace));
        out.push(ShellAction::RefreshDesktop);
        out
    }
    pub fn from_id(id: &str) -> Option<ShellAction> {
        match id {
            "toggle-start" => Some(ShellAction::ToggleStart),
            "alt-tab" => Some(ShellAction::AltTab),
            "alt-tab-reverse" => Some(ShellAction::AltTabReverse),
            "workspace-prev" => Some(ShellAction::WorkspacePrev),
            "workspace-next" => Some(ShellAction::WorkspaceNext),
            "refresh-desktop" => Some(ShellAction::RefreshDesktop),
            other => other
                .strip_prefix("workspace-")
                .and_then(|n| n.parse::<u8>().ok())
                .filter(|n| (1..=9).contains(n))
                .map(ShellAction::Workspace),
        }
    }
}

pub const MAX_SHORTCUT_BINDINGS: usize = 128;
pub const SHORTCUTS_HEADER: &str = "crabby-shortcuts\t1";

/// Chord -> action map with conflict detection and validated
/// rebinding. Defaults mirror the shell's real key handling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutRegistry {
    bindings: Vec<(Chord, ShellAction)>,
}

impl Default for ShortcutRegistry {
    fn default() -> Self {
        Self::defaults()
    }
}

impl ShortcutRegistry {
    pub fn defaults() -> ShortcutRegistry {
        let mut bindings = vec![
            (Chord::parse("Alt+Tab").unwrap(), ShellAction::AltTab),
            (
                Chord::parse("Alt+Shift+Tab").unwrap(),
                ShellAction::AltTabReverse,
            ),
            (
                Chord::parse("Ctrl+Alt+Left").unwrap(),
                ShellAction::WorkspacePrev,
            ),
            (
                Chord::parse("Ctrl+Alt+Right").unwrap(),
                ShellAction::WorkspaceNext,
            ),
            (Chord::parse("F5").unwrap(), ShellAction::RefreshDesktop),
        ];
        for n in 1..=9u8 {
            bindings.push((
                Chord::parse(&format!("Ctrl+Alt+{n}")).unwrap(),
                ShellAction::Workspace(n),
            ));
        }
        ShortcutRegistry { bindings }
    }
    pub fn bindings(&self) -> &[(Chord, ShellAction)] {
        &self.bindings
    }
    pub fn action_for(&self, chord: &Chord) -> Option<ShellAction> {
        self.bindings
            .iter()
            .find(|(c, _)| c == chord)
            .map(|(_, a)| *a)
    }
    pub fn chord_for(&self, action: ShellAction) -> Option<&Chord> {
        self.bindings
            .iter()
            .find(|(_, a)| *a == action)
            .map(|(c, _)| c)
    }
    /// Chords claimed by more than one action (empty when the
    /// registry was built through `rebind`; possible only from a
    /// hand-edited file, which deserialize already de-dupes).
    pub fn conflicts(&self) -> Vec<(Chord, Vec<ShellAction>)> {
        let mut out: Vec<(Chord, Vec<ShellAction>)> = Vec::new();
        for (chord, action) in &self.bindings {
            match out.iter_mut().find(|(c, _)| c == chord) {
                Some((_, actions)) => {
                    if !actions.contains(action) {
                        actions.push(*action);
                    }
                }
                None => out.push((chord.clone(), vec![*action])),
            }
        }
        out.retain(|(_, actions)| actions.len() > 1);
        out
    }
    /// Rebind one action, refusing reserved/unbindable chords
    /// and chords another action already owns. On refusal the
    /// registry is unchanged and the error names the owner.
    pub fn rebind(&mut self, action: ShellAction, chord: Chord) -> Result<(), String> {
        if chord.is_reserved() {
            return Err(format!("{} is reserved by the system", chord.display()));
        }
        if !chord.is_bindable() {
            return Err(format!(
                "{} needs a modifier (Ctrl, Alt, Shift or Super)",
                chord.display()
            ));
        }
        if let Some(owner) = self.action_for(&chord) {
            if owner != action {
                return Err(format!(
                    "{} is already used by {}",
                    chord.display(),
                    owner.id()
                ));
            }
            return Ok(());
        }
        self.bindings.retain(|(_, a)| *a != action);
        if self.bindings.len() >= MAX_SHORTCUT_BINDINGS {
            return Err("too many shortcut bindings".into());
        }
        self.bindings.push((chord, action));
        Ok(())
    }
    pub fn unbind(&mut self, action: ShellAction) -> bool {
        let before = self.bindings.len();
        self.bindings.retain(|(_, a)| *a != action);
        self.bindings.len() != before
    }

    /// Restore one action to its default chord (or unbound if
    /// the action has no default). Refuses, leaving the
    /// registry unchanged, when another action now owns the
    /// default chord — the caller surfaces that conflict
    /// instead of silently stealing the chord back.
    pub fn reset_action(&mut self, action: ShellAction) -> Result<(), String> {
        let defaults = ShortcutRegistry::defaults();
        match defaults.chord_for(action) {
            Some(chord) => self.rebind(action, chord.clone()),
            None => {
                self.unbind(action);
                Ok(())
            }
        }
    }

    /// Restore every default binding, dropping user overrides.
    pub fn reset_all(&mut self) {
        *self = ShortcutRegistry::defaults();
    }

    /// True when `action` differs from its default (rebound or
    /// unbound), for Settings "modified" markers.
    pub fn is_modified(&self, action: ShellAction) -> bool {
        let defaults = ShortcutRegistry::defaults();
        self.chord_for(action) != defaults.chord_for(action)
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(SHORTCUTS_HEADER);
        out.push('\n');
        for (chord, action) in &self.bindings {
            out.push_str(&format!("{}\t{}\n", action.id(), chord.display()));
        }
        out
    }
    /// Tolerant bounded parse over the defaults: a valid file
    /// replaces defaults wholesale (so unbinding sticks), but a
    /// missing/garbled header falls back to defaults rather than
    /// leaving the shell with no shortcuts at all. Unknown
    /// actions, unbindable/reserved chords and duplicates
    /// (first wins per chord and per action) are skipped.
    pub fn deserialize(text: &str) -> ShortcutRegistry {
        let mut lines = text.lines();
        match lines.next() {
            Some(h) if h == SHORTCUTS_HEADER => {}
            _ => return ShortcutRegistry::defaults(),
        }
        let mut bindings: Vec<(Chord, ShellAction)> = Vec::new();
        for line in lines.take(MAX_SHORTCUT_BINDINGS * 4) {
            if bindings.len() >= MAX_SHORTCUT_BINDINGS {
                break;
            }
            let mut parts = line.split('\t');
            let (Some(action), Some(chord), None) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Some(action), Some(chord)) =
                (ShellAction::from_id(action.trim()), Chord::parse(chord))
            else {
                continue;
            };
            if !chord.is_bindable() || bindings.iter().any(|(c, a)| *c == chord || *a == action) {
                continue;
            }
            bindings.push((chord, action));
        }
        ShortcutRegistry { bindings }
    }
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_persisted_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> ShortcutRegistry {
        ShortcutRegistry::deserialize(&read_persisted_bounded(path))
    }
}

pub fn shortcuts_path(data_dir: &Path) -> PathBuf {
    data_dir.join("shortcuts.tsv")
}

/// One Settings shortcut-editing session: the user picks an
/// action, presses a chord (captured), sees validation /
/// conflict feedback, then confirms or cancels. Nothing is
/// written to the registry until `confirm`, so Escape-cancel
/// and conflict refusal both leave bindings untouched. The
/// GUI capture surface and the `settings shortcuts` CLI share
/// this model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutEditSession {
    pub action: ShellAction,
    captured: Option<Chord>,
}

impl ShortcutEditSession {
    pub fn new(action: ShellAction) -> Self {
        ShortcutEditSession {
            action,
            captured: None,
        }
    }
    pub fn captured(&self) -> Option<&Chord> {
        self.captured.as_ref()
    }
    /// Record a pressed chord. Returns the validation problem
    /// to show inline (reserved / needs modifier / owned by
    /// another action), or `None` when confirmable. The chord
    /// is kept either way so the UI can show what was pressed.
    pub fn capture(&mut self, registry: &ShortcutRegistry, chord: Chord) -> Option<String> {
        let problem = if chord.is_reserved() {
            Some(format!("{} is reserved by the system", chord.display()))
        } else if !chord.is_bindable() {
            Some(format!(
                "{} needs a modifier (Ctrl, Alt, Shift or Super)",
                chord.display()
            ))
        } else if let Some(owner) = registry.action_for(&chord) {
            (owner != self.action)
                .then(|| format!("{} is already used by {}", chord.display(), owner.label()))
        } else {
            None
        };
        self.captured = Some(chord);
        problem
    }
    pub fn can_confirm(&self, registry: &ShortcutRegistry) -> bool {
        match &self.captured {
            Some(chord) => {
                chord.is_bindable()
                    && registry
                        .action_for(chord)
                        .is_none_or(|owner| owner == self.action)
            }
            None => false,
        }
    }
    /// Apply the captured chord. On refusal the registry is
    /// unchanged and the error is the inline problem text.
    pub fn confirm(&self, registry: &mut ShortcutRegistry) -> Result<Chord, String> {
        let chord = self
            .captured
            .clone()
            .ok_or_else(|| "press a key combination first".to_string())?;
        registry.rebind(self.action, chord.clone())?;
        Ok(chord)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flyouts_are_exclusive_and_toggle() {
        let mut p = PanelState::new();
        assert!(p.open(Panel::Start));
        assert!(p.open(Panel::QuickSettings));
        assert!(!p.is_open(Panel::Start));
        assert!(p.is_open(Panel::QuickSettings));
        assert!(!p.toggle(Panel::QuickSettings));
        assert_eq!(p.top(), None);
        assert!(p.toggle(Panel::Calendar));
        assert_eq!(p.focus_owner(), "calendar");
    }

    #[test]
    fn transient_stacks_and_escape_unwinds_in_order() {
        let mut p = PanelState::new();
        p.open(Panel::Start);
        p.open(Panel::ContextMenu);
        assert_eq!(
            p.escape(),
            EscapeOutcome::Closed(Panel::ContextMenu, Some(Panel::Start))
        );
        assert_eq!(p.escape(), EscapeOutcome::Closed(Panel::Start, None));
        assert_eq!(p.escape(), EscapeOutcome::NothingOpen);
    }

    #[test]
    fn modal_blocks_and_escape_is_cancel_not_close() {
        let mut p = PanelState::new();
        p.open(Panel::Start);
        p.open(Panel::ConfirmDialog);
        assert!(!p.open(Panel::Notifications));
        assert_eq!(p.escape(), EscapeOutcome::ModalCancel(Panel::ConfirmDialog));
        assert!(p.is_open(Panel::ConfirmDialog));
        assert!(p.outside_click().is_empty());
        assert!(p.close(Panel::ConfirmDialog));
        assert!(p.open(Panel::Notifications));
    }

    #[test]
    fn outside_click_dismisses_flyout() {
        let mut p = PanelState::new();
        p.open(Panel::Widgets);
        assert_eq!(p.outside_click(), vec![Panel::Widgets]);
        assert_eq!(p.top(), None);
    }

    #[test]
    fn panel_ids_round_trip() {
        for panel in [
            Panel::Start,
            Panel::Search,
            Panel::QuickSettings,
            Panel::Notifications,
            Panel::Calendar,
            Panel::Widgets,
            Panel::TaskView,
            Panel::AltTab,
            Panel::ContextMenu,
            Panel::ConfirmDialog,
            Panel::ApprovalInbox,
        ] {
            assert_eq!(Panel::from_id(panel.id()), Some(panel));
        }
        assert_eq!(Panel::from_id("nope"), None);
    }

    fn item(id: &str) -> TaskbarItem {
        TaskbarItem::new(id, id)
    }

    #[test]
    fn taskbar_merge_folds_pinned_and_running() {
        let mut pin = item("files");
        pin.pinned = true;
        let mut run = item("files");
        run.running = true;
        run.focused = true;
        run.badge = 3;
        let merged = merge_taskbar(&[pin, item("mail")], &[run, item("term")]);
        assert_eq!(merged.len(), 3);
        assert!(merged[0].pinned && merged[0].running && merged[0].focused);
        assert_eq!(merged[0].badge, 3);
        assert_eq!(merged[2].id, "term");
    }

    #[test]
    fn lane5_taskbar_merge_hostile_ids_single_focus() {
        let mut pin = item("files");
        pin.pinned = true;
        pin.label = String::new();
        let mut run = item(" files ");
        run.label = "Files".into();
        run.running = true;
        run.focused = true;
        run.urgent = true;
        let mut other = item("mail");
        other.focused = true;
        let merged = merge_taskbar(&[pin, item(""), item("  ")], &[run, other]);
        assert_eq!(merged.len(), 2, "padded folds, id-less dropped");
        assert_eq!(merged[0].id, "files");
        assert_eq!(
            merged[0].label, "Files",
            "empty pin label fills from running"
        );
        assert!(merged[0].focused && !merged[0].urgent);
        assert!(!merged[1].focused, "exactly one focused button");
    }

    #[test]
    fn overflow_keeps_focused_and_urgent_visible() {
        let mut items: Vec<TaskbarItem> = (0..6).map(|i| item(&format!("app{i}"))).collect();
        items[5].focused = true;
        items[4].urgent = true;
        let (visible, overflow) = taskbar_overflow(&items, 3);
        let ids: Vec<&str> = visible.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["app0", "app4", "app5"]);
        assert_eq!(overflow.len(), 3);
        let (v, o) = taskbar_overflow(&items, 0);
        assert!(v.is_empty() && o.len() == 6);
        let (v, o) = taskbar_overflow(&items[..2], 5);
        assert_eq!(v.len(), 2);
        assert!(o.is_empty());
    }

    #[test]
    fn badge_labels() {
        assert_eq!(badge_label(0), "");
        assert_eq!(badge_label(7), "7");
        assert_eq!(badge_label(99), "99");
        assert_eq!(badge_label(100), "99+");
    }

    #[test]
    fn focus_ring_row_and_grid() {
        let mut r = FocusRing::new(3, 1);
        assert_eq!(r.next(), Some(1));
        assert_eq!(r.next(), Some(2));
        assert_eq!(r.next(), Some(0));
        assert_eq!(r.prev(), Some(2));
        assert_eq!(r.home(), Some(0));
        assert_eq!(r.end(), Some(2));
        let mut g = FocusRing::new(10, 4);
        assert_eq!(g.down(), Some(4));
        assert_eq!(g.down(), Some(8));
        assert_eq!(g.down(), Some(8)); // clamp, no wrap
        assert_eq!(g.up(), Some(4));
        assert_eq!(g.page_down(2), Some(9));
        assert_eq!(g.page_up(2), Some(1));
        let mut empty = FocusRing::new(0, 4);
        assert_eq!(empty.next(), None);
        assert_eq!(empty.down(), None);
    }

    #[test]
    fn focus_ring_typeahead_wraps() {
        let labels = ["Files", "Mail", "Media", "Terminal"];
        let mut r = FocusRing::new(4, 1);
        assert_eq!(r.typeahead(&labels, "m"), Some(1));
        assert_eq!(r.typeahead(&labels, "m"), Some(2));
        assert_eq!(r.typeahead(&labels, "m"), Some(1));
        assert_eq!(r.typeahead(&labels, "z"), None);
        assert_eq!(r.typeahead(&labels, ""), None);
    }

    #[test]
    fn desktop_layout_place_collision_and_assign() {
        let mut l = DesktopLayout::new();
        assert_eq!(l.place("a.txt", 0, 0, 4, 3), Some((0, 0)));
        // Same cell: next free in column-major order.
        assert_eq!(l.place("b.txt", 0, 0, 4, 3), Some((0, 1)));
        // Out of bounds clamps then searches.
        assert_eq!(l.place("c.txt", 99, 99, 4, 3), Some((3, 2)));
        assert_eq!(l.assign_missing(&["a.txt", "d.txt"], 4, 3), 1);
        assert_eq!(l.positions["d.txt"], (0, 2));
        assert_eq!(l.prune(&["a.txt", "d.txt"]), 2);
        assert_eq!(l.positions.len(), 2);
    }

    #[test]
    fn desktop_layout_full_grid_and_fit() {
        let mut l = DesktopLayout::new();
        assert_eq!(l.assign_missing(&["a", "b", "c"], 1, 2), 2);
        assert_eq!(l.place("c", 0, 0, 1, 2), None);
        let mut big = DesktopLayout::new();
        big.place("x", 5, 5, 8, 8);
        big.place("y", 0, 0, 8, 8);
        assert_eq!(big.fit_to_grid(2, 2), 1);
        assert!(big.positions.values().all(|(c, r)| *c < 2 && *r < 2));
        assert_ne!(big.positions["x"], big.positions["y"]);
    }

    #[test]
    fn desktop_layout_serialize_round_trip_with_escapes() {
        let mut l = DesktopLayout::new();
        l.place("weird\tname%.txt", 1, 2, 4, 4);
        l.place("plain", 0, 0, 4, 4);
        let back = DesktopLayout::deserialize(&l.serialize());
        assert_eq!(back, l);
        assert!(DesktopLayout::deserialize("garbage").positions.is_empty());
        assert!(DesktopLayout::deserialize("").positions.is_empty());
    }

    fn req(id: &str, risk: ApprovalRisk, expires: i64) -> ApprovalRequest {
        ApprovalRequest {
            id: id.into(),
            actor: "agent".into(),
            action: "files.delete".into(),
            summary: "Delete 3 files in Downloads".into(),
            risk,
            requested_at: 100,
            expires_at: expires,
        }
    }

    #[test]
    fn approval_inbox_decide_and_audit() {
        let mut inbox = ApprovalInbox::new();
        inbox
            .enqueue(req("r1", ApprovalRisk::High, 500), 100)
            .unwrap();
        inbox
            .enqueue(req("r2", ApprovalRisk::Low, 200), 100)
            .unwrap();
        // Highest risk first regardless of expiry.
        assert_eq!(inbox.pending_sorted()[0].id, "r1");
        assert_eq!(
            inbox.decide("r1", true, 150).unwrap(),
            ApprovalDecision::Approved
        );
        assert_eq!(
            inbox.decide("r2", false, 150).unwrap(),
            ApprovalDecision::Denied
        );
        assert_eq!(inbox.audit().len(), 2);
        assert!(inbox.decide("r1", true, 150).is_err());
        assert_eq!(
            inbox.summary_line(),
            "No agent actions waiting for approval"
        );
    }

    #[test]
    fn approval_expiry_is_denial_never_approval() {
        let mut inbox = ApprovalInbox::new();
        inbox
            .enqueue(req("r1", ApprovalRisk::Critical, 200), 100)
            .unwrap();
        // Approving after expiry records Expired, not Approved.
        assert_eq!(
            inbox.decide("r1", true, 250).unwrap(),
            ApprovalDecision::Expired
        );
        inbox
            .enqueue(req("r2", ApprovalRisk::Normal, 200), 100)
            .unwrap();
        assert_eq!(inbox.expire_due(200), vec!["r2".to_string()]);
        assert_eq!(inbox.pending_count(), 0);
    }

    #[test]
    fn approval_enqueue_validation() {
        let mut inbox = ApprovalInbox::new();
        let mut bad = req("r1", ApprovalRisk::Low, 500);
        bad.summary = "  ".into();
        assert!(inbox.enqueue(bad, 100).is_err());
        assert!(inbox
            .enqueue(req("r1", ApprovalRisk::Low, 50), 100)
            .is_err());
        inbox
            .enqueue(req("r1", ApprovalRisk::Low, 500), 100)
            .unwrap();
        assert!(inbox
            .enqueue(req("r1", ApprovalRisk::Low, 500), 100)
            .is_err());
    }

    #[test]
    fn approval_serialize_round_trip() {
        let mut inbox = ApprovalInbox::new();
        inbox
            .enqueue(req("r-1", ApprovalRisk::High, 500), 100)
            .unwrap();
        inbox
            .enqueue(req("r2", ApprovalRisk::Low, 500), 100)
            .unwrap();
        inbox.decide("r2", false, 120).unwrap();
        let back = ApprovalInbox::deserialize(&inbox.serialize());
        assert_eq!(back, inbox);
        assert_eq!(ApprovalInbox::deserialize("junk"), ApprovalInbox::new());
    }

    #[test]
    fn session_actions_confirm_rules_and_plans() {
        assert!(SessionAction::ShutDown.requires_confirm());
        assert!(SessionAction::Restart.destructive());
        assert!(!SessionAction::Lock.requires_confirm());
        assert!(!SessionAction::Sleep.destructive());
        for action in SessionAction::ALL {
            assert!(!action.plan().is_empty());
            assert!(!action.id().is_empty());
        }
    }

    #[test]
    fn chrome_locales_cover_all_keys() {
        for locale in ShellLocale::ALL {
            for key in CHROME_KEYS {
                let s = locale.t(key);
                assert!(!s.is_empty() && s != "?", "{} missing {key}", locale.tag());
            }
        }
        assert_eq!(ShellLocale::parse("fr_FR.UTF-8"), ShellLocale::Fr);
        assert_eq!(ShellLocale::parse("es-419"), ShellLocale::Es);
        assert_eq!(ShellLocale::parse("ar_EG"), ShellLocale::Ar);
        assert_eq!(ShellLocale::parse("xx_YY"), ShellLocale::En);
        assert!(ShellLocale::Ar.is_rtl());
        assert!(!ShellLocale::En.is_rtl());
        assert_eq!(ShellLocale::Fr.t("start"), "Démarrer");
    }

    #[test]
    fn a11y_tree_labels_states_and_localization() {
        let mut panels = PanelState::new();
        panels.open(Panel::Start);
        let mut files = item("files");
        files.label = "Files".into();
        files.pinned = true;
        files.running = true;
        files.focused = true;
        files.badge = 2;
        let tree = shell_a11y_tree(ShellLocale::Fr, &panels, &[files], 3, 1, 1, 4);
        let lines = tree.lines();
        assert!(lines
            .iter()
            .any(|l| l.contains("Démarrer") && l.contains("expanded")));
        assert!(lines
            .iter()
            .any(|l| l.contains("Files") && l.contains("focused") && l.contains("2 non lues")));
        assert!(lines.iter().any(|l| l.contains("Approbations")));
        assert!(lines.iter().any(|l| l.contains("Espace de travail 2 / 4")));
        assert!(lines.iter().any(|l| l.starts_with("  dialog:")));
    }

    #[test]
    fn leap2_persisted_files_are_bounded_and_validated() {
        // Desktop layout: duplicate id/cell, extra column, and
        // control-injection escapes are all refused; first wins.
        let text = format!(
            "{DESKTOP_LAYOUT_HEADER}\n\
             files\t0\t0\n\
             files\t5\t5\n\
             term\t0\t0\n\
             bad\t1\t1\textra\n\
             evil%00id\t2\t2\n\
             ok%25name\t3\t3\n"
        );
        let layout = DesktopLayout::deserialize(&text);
        assert_eq!(layout.positions.get("files"), Some(&(0, 0)));
        assert!(!layout.positions.contains_key("term"));
        assert!(!layout.positions.contains_key("bad"));
        assert!(layout.positions.contains_key("evil%00id"));
        assert_eq!(layout.positions.get("ok%name"), Some(&(3, 3)));
        // Entry cap holds against a planted huge file.
        let mut big = String::from(DESKTOP_LAYOUT_HEADER);
        big.push('\n');
        for i in 0..(MAX_DESKTOP_LAYOUT_ENTRIES + 500) {
            big.push_str(&format!("app{i}\t{}\t{}\n", i % 200, i / 200));
        }
        assert!(DesktopLayout::deserialize(&big).positions.len() <= MAX_DESKTOP_LAYOUT_ENTRIES);

        // Approvals: duplicate ids, empty summary, never-expiring
        // and over-long windows cannot be resurrected from disk.
        let text = "crabby-approvals\t1\n\
            pending\ta1\tagent\tset\tDo the thing\thigh\t100\t200\n\
            pending\ta1\tagent\tset\tDuplicate\thigh\t100\t200\n\
            pending\ta2\tagent\tset\t\thigh\t100\t200\n\
            pending\ta3\tagent\tset\tForever\thigh\t100\t999999999\n\
            audit\ta0\tagent\tset\tapproved\t50\n";
        let inbox = ApprovalInbox::deserialize(text);
        assert_eq!(inbox.pending_count(), 1);
        assert_eq!(inbox.audit().len(), 1);
        // Enqueue enforces the same window/field rules live.
        let mut inbox = ApprovalInbox::new();
        let req = |expires: i64, summary: &str| ApprovalRequest {
            id: "x1".into(),
            actor: "agent".into(),
            action: "set".into(),
            summary: summary.into(),
            risk: ApprovalRisk::Normal,
            requested_at: 100,
            expires_at: expires,
        };
        assert!(inbox.enqueue(req(100 + 25 * 3600, "ok"), 100).is_err());
        assert!(inbox.enqueue(req(200, "  "), 100).is_err());
        assert!(inbox.enqueue(req(200, &"y".repeat(600)), 100).is_err());
        assert!(inbox.enqueue(req(200, "ok"), 100).is_ok());
        // Atomic save/load round-trip in a temp dir; no temp left.
        let dir = std::env::temp_dir().join(format!("crabby-core-test-{}", std::process::id()));
        let path = dir.join("approvals.tsv");
        inbox.save_to(&path).unwrap();
        assert_eq!(ApprovalInbox::load_from(&path).pending_count(), 1);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod leap3_tests {
    use super::*;

    #[test]
    fn leap3_launch_history_frecency_and_bounds() {
        let now = 1_800_000_000;
        let mut h = LaunchHistory::new();
        // Daily driver six weeks ago vs one-off an hour ago vs
        // regular this week: frecency orders regular > daily >
        // one-off (count compressed, recency weighted).
        for _ in 0..30 {
            h.record("daily", now - 40 * 86_400);
        }
        h.record("oneoff", now - 3_600);
        for _ in 0..5 {
            h.record("regular", now - 86_400);
        }
        let ranked: Vec<&str> = h
            .ranked(now, 6, &[])
            .iter()
            .map(|r| r.exec.as_str())
            .collect();
        assert_eq!(ranked, ["regular", "daily", "oneoff"]);
        // Pinned execs are excluded from Recommended.
        let ranked: Vec<&str> = h
            .ranked(now, 6, &["regular"])
            .iter()
            .map(|r| r.exec.as_str())
            .collect();
        assert_eq!(ranked, ["daily", "oneoff"]);
        // Junk execs refused; future timestamps do not explode.
        assert!(!h.record("  ", now));
        assert!(!h.record("bad\texec", now));
        assert!(!h.record("ok", -1));
        h.record("skewed", now + 999_999);
        assert!(h.get("skewed").unwrap().score(now) <= 100);
        // Cap evicts lowest frecency, never the just-launched.
        let mut full = LaunchHistory::new();
        for i in 0..MAX_LAUNCH_HISTORY {
            full.record(&format!("app{i}"), now - 40 * 86_400);
        }
        full.record("brand-new", now);
        assert_eq!(full.len(), MAX_LAUNCH_HISTORY);
        assert!(full.get("brand-new").is_some());
        // Prune: empty installed list is a no-op, real list prunes.
        assert_eq!(h.prune(&[]), 0);
        assert_eq!(h.prune(&["daily", "regular", "oneoff", "skewed"]), 0);
        assert!(h.forget("skewed"));
        assert_eq!(h.prune(&["daily"]), 2);
    }

    #[test]
    fn leap3_launch_history_persistence_is_bounded() {
        let text = format!(
            "{LAUNCH_HISTORY_HEADER}\n\
             files\t12\t1700000000\n\
             files\t99\t1700000001\n\
             zero\t0\t1700000000\n\
             huge\t999999999\t1700000000\n\
             future\t1\t99999999999\n\
             extra\t1\t1700000000\tnope\n\
             bad%09exec\t1\t1700000000\n"
        );
        let h = LaunchHistory::deserialize(&text);
        assert_eq!(h.len(), 1);
        assert_eq!(h.get("files").unwrap().count, 12);
        assert!(LaunchHistory::deserialize("garbage").is_empty());
        // Round-trip, including an exec needing escapes.
        let mut h = LaunchHistory::new();
        h.record("my app --flag=100%", 1_700_000_000);
        let back = LaunchHistory::deserialize(&h.serialize());
        assert_eq!(back.get("my app --flag=100%").unwrap().count, 1);
    }

    #[test]
    fn leap3_shortcut_chords_parse_conflict_and_rebind() {
        // Spelling variants canonicalize to the same chord.
        assert_eq!(
            Chord::parse("control+option+ArrowLeft"),
            Chord::parse("Ctrl+Alt+Left")
        );
        assert_eq!(Chord::parse("Win+E").unwrap().display(), "Super+E");
        assert_eq!(Chord::parse("Super").unwrap().key, "super");
        assert!(Chord::parse("Ctrl+").is_none());
        assert!(Chord::parse("Ctrl+Alt").is_none());
        assert!(Chord::parse("a+b").is_none());

        let mut reg = ShortcutRegistry::defaults();
        assert!(reg.conflicts().is_empty());
        assert_eq!(
            reg.action_for(&Chord::parse("Ctrl+Alt+3").unwrap()),
            Some(ShellAction::Workspace(3))
        );
        // Reserved and unmodified chords are refused, unchanged.
        assert!(reg
            .rebind(
                ShellAction::ToggleStart,
                Chord::parse("Ctrl+Alt+Delete").unwrap()
            )
            .is_err());
        assert!(reg
            .rebind(ShellAction::ToggleStart, Chord::parse("e").unwrap())
            .is_err());
        assert!(reg
            .rebind(ShellAction::ToggleStart, Chord::parse("Escape").unwrap())
            .is_err());
        // Conflict names the owner; free chord rebinds and the
        // old chord is released.
        let err = reg
            .rebind(ShellAction::ToggleStart, Chord::parse("Alt+Tab").unwrap())
            .unwrap_err();
        assert!(err.contains("alt-tab"), "{err}");
        reg.rebind(
            ShellAction::WorkspacePrev,
            Chord::parse("Super+Left").unwrap(),
        )
        .unwrap();
        assert_eq!(
            reg.action_for(&Chord::parse("Ctrl+Alt+Left").unwrap()),
            None
        );
        assert_eq!(
            reg.chord_for(ShellAction::WorkspacePrev).unwrap().display(),
            "Super+Left"
        );
        // Persistence: unbind sticks, garbled file -> defaults,
        // planted reserved/duplicate rows are skipped.
        assert!(reg.unbind(ShellAction::RefreshDesktop));
        let back = ShortcutRegistry::deserialize(&reg.serialize());
        assert_eq!(back, reg);
        assert_eq!(
            ShortcutRegistry::deserialize("nope"),
            ShortcutRegistry::defaults()
        );
        let planted = format!(
            "{SHORTCUTS_HEADER}\n\
             toggle-start\tCtrl+Alt+Delete\n\
             alt-tab\tAlt+Tab\n\
             workspace-prev\tAlt+Tab\n\
             bogus-action\tCtrl+Q\n"
        );
        let reg = ShortcutRegistry::deserialize(&planted);
        assert_eq!(reg.bindings().len(), 1);
        assert_eq!(
            reg.action_for(&Chord::parse("Alt+Tab").unwrap()),
            Some(ShellAction::AltTab)
        );
    }

    #[test]
    fn leap3_chrome_keys_cover_new_surfaces() {
        for key in ["recent", "shortcuts", "did_you_mean", "back", "forward"] {
            assert!(CHROME_KEYS.contains(&key), "{key}");
            for locale in ShellLocale::ALL {
                assert_ne!(locale.t(key), "?", "{key} missing in {}", locale.tag());
            }
        }
    }
    #[test]
    fn leap6_taskbar_capacity_reserves_overflow_slot() {
        // 6 buttons of 54 step from x=300: limit 300+6*54-6.
        assert_eq!(taskbar_capacity(300.0, 618.0, 48.0, 6.0, 6, true), 6);
        // 10 pins, same space: one slot held for the chevron.
        assert_eq!(taskbar_capacity(300.0, 618.0, 48.0, 6.0, 10, true), 5);
        assert_eq!(taskbar_capacity(300.0, 618.0, 48.0, 6.0, 10, false), 6);
        assert_eq!(taskbar_capacity(300.0, 300.0, 48.0, 6.0, 10, true), 0);
        assert_eq!(taskbar_capacity(0.0, 1000.0, 48.0, 6.0, 0, true), 0);
        // Visible+overflow split keeps focused visible.
        let mut items: Vec<TaskbarItem> = (0..10)
            .map(|i| TaskbarItem::new(&format!("app{i}"), "App"))
            .collect();
        items[9].focused = true;
        let cap = taskbar_capacity(300.0, 618.0, 48.0, 6.0, items.len(), true);
        let (visible, overflow) = taskbar_overflow(&items, cap);
        assert_eq!(visible.len(), 5);
        assert!(visible.iter().any(|i| i.id == "app9"));
        assert_eq!(overflow.len(), 5);
    }

    #[test]
    fn leap6_desktop_resolve_drop_swap_and_spatial() {
        let mut layout = DesktopLayout::new();
        layout.place("b", 2, 1, 4, 3);
        layout.place("gone", 0, 0, 4, 3);
        let ids = ["a", "b", "c"];
        // Saved b keeps (2,1); unsaved fill column-major around it.
        let cells = layout.resolve_cells(&ids, 4, 3);
        assert_eq!(cells[1], Some((2, 1)));
        assert_eq!(cells[0], Some((0, 0)));
        assert_eq!(cells[2], Some((0, 1)));
        // Smaller grid: b out of bounds -> first free, no stack.
        let small = layout.resolve_cells(&ids, 1, 3);
        assert_eq!(small, vec![Some((0, 0)), Some((0, 1)), Some((0, 2))]);
        // Full grid -> None, never a panic or stack.
        assert_eq!(layout.resolve_cells(&ids, 1, 2)[2], None);
        // Reconcile prunes stale ids.
        let (pruned, _) = layout.reconcile(&ids, 4, 3);
        assert_eq!(pruned, 1);
        // Drop a onto b swaps once both are materialized.
        layout.place("a", 0, 0, 4, 3);
        assert_eq!(layout.drop_swap("a", 2, 1, 4, 3), Some((2, 1)));
        assert_eq!(layout.positions["b"], (0, 0));
        // Drop on free cell moves; out-of-bounds clamps.
        assert_eq!(layout.drop_swap("a", 99, 99, 4, 3), Some((3, 2)));
        // Spatial nav follows visual cells, not index order.
        let cells = layout.resolve_cells(&ids, 4, 3);
        let a = cells.iter().position(|c| *c == Some((3, 2))).unwrap();
        assert_eq!(spatial_next(&cells, a, 1, 0), None);
        assert!(spatial_next(&cells, a, -1, 0).is_some());
        assert_eq!(spatial_next(&cells, 99, 0, 1), None);
    }

    #[test]
    fn leap6_shortcut_edit_session_and_history_clear() {
        let mut reg = ShortcutRegistry::defaults();
        let mut edit = ShortcutEditSession::new(ShellAction::RefreshDesktop);
        assert!(!edit.can_confirm(&reg));
        assert!(edit.confirm(&mut reg).is_err());
        // Conflict: Alt+Tab owned by switch-windows.
        let problem = edit.capture(&reg, Chord::parse("Alt+Tab").unwrap());
        assert!(problem.unwrap().contains("Switch windows"));
        assert!(!edit.can_confirm(&reg));
        assert!(edit.confirm(&mut reg).is_err());
        // Reserved + unbindable feedback.
        assert!(edit
            .capture(&reg, Chord::parse("Escape").unwrap())
            .unwrap()
            .contains("reserved"));
        assert!(edit
            .capture(&reg, Chord::parse("R").unwrap())
            .unwrap()
            .contains("modifier"));
        // Valid capture confirms and marks modified; reset restores.
        assert_eq!(edit.capture(&reg, Chord::parse("Ctrl+R").unwrap()), None);
        assert!(edit.can_confirm(&reg));
        edit.confirm(&mut reg).unwrap();
        assert!(reg.is_modified(ShellAction::RefreshDesktop));
        reg.reset_action(ShellAction::RefreshDesktop).unwrap();
        assert!(!reg.is_modified(ShellAction::RefreshDesktop));
        // Reset refuses when the default chord was taken.
        reg.rebind(ShellAction::RefreshDesktop, Chord::parse("Ctrl+R").unwrap())
            .unwrap();
        reg.rebind(ShellAction::ToggleStart, Chord::parse("F5").unwrap())
            .unwrap();
        assert!(reg.reset_action(ShellAction::RefreshDesktop).is_err());
        reg.reset_all();
        assert_eq!(reg, ShortcutRegistry::defaults());
        assert_eq!(ShellAction::all().len(), 15);
        // Launch history clear.
        let mut h = LaunchHistory::new();
        h.record("crabby-browser", 100);
        h.record("crabby-mail", 200);
        h.clear();
        assert!(h.is_empty());
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn unescape_percent_before_multibyte_never_panics() {
        // "%a\u{e9}": the two bytes after % end inside the
        // multi-byte char; slicing there panicked.
        assert_eq!(unescape_field("%a\u{e9}"), "%a\u{e9}");
        assert_eq!(unescape_field("%2\u{e9}x"), "%2\u{e9}x");
        assert_eq!(unescape_field("a%09b%25c"), "a\tb%c");
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;

    fn req(summary: &str, actor: &str) -> ApprovalRequest {
        ApprovalRequest {
            id: "r1".into(),
            actor: actor.into(),
            action: "delete".into(),
            summary: summary.into(),
            risk: ApprovalRisk::High,
            requested_at: 1000,
            expires_at: 2000,
        }
    }

    #[test]
    fn proof6_approval_text_cannot_forge_lines_or_identity() {
        for (summary, actor) in [
            ("Read files\nAPPROVED BY ADMIN: delete everything", "agent"),
            ("Read\tfiles", "agent"),
            ("Read files", "agent\u{202e}nimda"),
            ("Read\u{200b}files", "agent"),
        ] {
            let mut inbox = ApprovalInbox::new();
            assert!(
                inbox.enqueue(req(summary, actor), 1000).is_err(),
                "spoof accepted: {summary:?} {actor:?}"
            );
        }
        let mut inbox = ApprovalInbox::new();
        assert!(inbox
            .enqueue(req("Read project files", "agent"), 1000)
            .is_ok());
    }
}
