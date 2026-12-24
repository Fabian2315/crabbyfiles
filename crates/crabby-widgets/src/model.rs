//! Widget board model: the catalog of widget kinds, placed
//! widget instances with per-kind configuration, add / remove /
//! reorder / resize operations, and the grid packing that turns
//! board order + sizes into non-overlapping placements.
//!
//! The board is plain data. Rendering (main.rs / view.rs), the
//! agent API (agent.rs) and persistence (persist.rs) all operate
//! on this model, so every mutation path shares one validation
//! story.

/// The eight widget kinds shipped in the catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WidgetKind {
    Clock,
    Calendar,
    Weather,
    System,
    Notes,
    Media,
    Battery,
    Network,
}

impl WidgetKind {
    pub const ALL: [WidgetKind; 8] = [
        WidgetKind::Clock,
        WidgetKind::Calendar,
        WidgetKind::Weather,
        WidgetKind::System,
        WidgetKind::Notes,
        WidgetKind::Media,
        WidgetKind::Battery,
        WidgetKind::Network,
    ];

    /// Stable machine name used in persistence and the agent API.
    pub fn id(self) -> &'static str {
        match self {
            WidgetKind::Clock => "clock",
            WidgetKind::Calendar => "calendar",
            WidgetKind::Weather => "weather",
            WidgetKind::System => "system",
            WidgetKind::Notes => "notes",
            WidgetKind::Media => "media",
            WidgetKind::Battery => "battery",
            WidgetKind::Network => "network",
        }
    }

    pub fn from_id(s: &str) -> Option<WidgetKind> {
        WidgetKind::ALL.iter().copied().find(|k| k.id() == s)
    }

    pub fn title(self) -> &'static str {
        match self {
            WidgetKind::Clock => "Clock",
            WidgetKind::Calendar => "Calendar",
            WidgetKind::Weather => "Weather",
            WidgetKind::System => "System",
            WidgetKind::Notes => "Notes and to-do",
            WidgetKind::Media => "Media",
            WidgetKind::Battery => "Battery",
            WidgetKind::Network => "Network",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            WidgetKind::Clock => "Analog and digital local time with the UTC offset labelled",
            WidgetKind::Calendar => "Mini month grid with today highlighted",
            WidgetKind::Weather => "Current conditions for a configured place from Open-Meteo",
            WidgetKind::System => "CPU, memory, load and uptime from the operating system",
            WidgetKind::Notes => "A short note plus a checkable to-do list",
            WidgetKind::Media => "Now playing from MPRIS players on the D-Bus session bus",
            WidgetKind::Battery => "Charge level and state from the power supply",
            WidgetKind::Network => "Interface traffic totals from the operating system",
        }
    }

    /// Where the data really comes from today. Shown in the
    /// add-widget picker and on the card, so a source can
    /// never pass as something it is not.
    pub fn data_source(self) -> &'static str {
        match self {
            WidgetKind::Clock => "Live local time, fixed UTC offset",
            WidgetKind::Calendar => "Live local date",
            WidgetKind::Weather => "Open-Meteo current conditions (no API key)",
            WidgetKind::System => "Live readout: /proc on Linux",
            WidgetKind::Notes => "Stored on this board only",
            WidgetKind::Media => "MPRIS via D-Bus session bus (Linux)",
            WidgetKind::Battery => "Live readout: /sys on Linux",
            WidgetKind::Network => "Live readout: /proc/net/dev",
        }
    }

    /// How often this widget's data is re-read, in seconds.
    /// Every kind has a real source now: weather polls
    /// Open-Meteo every 30 minutes (its data cadence), media
    /// polls MPRIS every 2 seconds so track/position stay
    /// current. `None` remains possible in the type for a
    /// future provider-less kind; the scheduler treats it as
    /// static and the card must say so.
    pub fn refresh_interval_secs(self) -> Option<u64> {
        match self {
            WidgetKind::Clock | WidgetKind::System => Some(1),
            WidgetKind::Media => Some(2),
            WidgetKind::Battery | WidgetKind::Network => Some(5),
            WidgetKind::Calendar | WidgetKind::Notes => Some(30),
            WidgetKind::Weather => Some(1800),
        }
    }

    pub fn default_size(self) -> WidgetSize {
        match self {
            WidgetKind::Clock => WidgetSize::Large,
            WidgetKind::Battery | WidgetKind::Network => WidgetSize::Small,
            _ => WidgetSize::Medium,
        }
    }
}

/// Grid footprint of a widget. The board is a fixed-column grid;
/// a size is a (columns, rows) span.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WidgetSize {
    /// 1 x 1
    Small,
    /// 2 x 1
    Medium,
    /// 2 x 2
    Large,
    /// 4 x 1 (full board width)
    Wide,
}

impl WidgetSize {
    pub const ALL: [WidgetSize; 4] = [
        WidgetSize::Small,
        WidgetSize::Medium,
        WidgetSize::Large,
        WidgetSize::Wide,
    ];

    pub fn id(self) -> &'static str {
        match self {
            WidgetSize::Small => "small",
            WidgetSize::Medium => "medium",
            WidgetSize::Large => "large",
            WidgetSize::Wide => "wide",
        }
    }

    pub fn from_id(s: &str) -> Option<WidgetSize> {
        WidgetSize::ALL.iter().copied().find(|k| k.id() == s)
    }

    pub fn label(self) -> &'static str {
        match self {
            WidgetSize::Small => "Small",
            WidgetSize::Medium => "Medium",
            WidgetSize::Large => "Large",
            WidgetSize::Wide => "Wide",
        }
    }

    /// (column span, row span) on the board grid.
    pub fn span(self) -> (usize, usize) {
        match self {
            WidgetSize::Small => (1, 1),
            WidgetSize::Medium => (2, 1),
            WidgetSize::Large => (2, 2),
            WidgetSize::Wide => (4, 1),
        }
    }

    /// Next size in the cycle the GUI's Size button walks.
    pub fn next(self) -> WidgetSize {
        match self {
            WidgetSize::Small => WidgetSize::Medium,
            WidgetSize::Medium => WidgetSize::Large,
            WidgetSize::Large => WidgetSize::Wide,
            WidgetSize::Wide => WidgetSize::Small,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TodoItem {
    pub text: String,
    pub done: bool,
}

/// Per-widget configuration. One struct with kind-relevant
/// fields (unused fields stay at defaults) keeps persistence
/// and the agent API simple and forward-compatible: unknown
/// fields in a store file are ignored, missing fields default.
#[derive(Clone, Debug, PartialEq)]
pub struct WidgetConfig {
    /// Custom card title; empty means the kind's default title.
    pub title: String,
    /// Clock: 12-hour display when true, 24-hour when false.
    pub hour12: bool,
    /// Clock: show seconds.
    pub show_seconds: bool,
    /// Weather: place name geocoded via Open-Meteo.
    pub location: String,
    /// Weather: Celsius when true, Fahrenheit when false.
    pub units_celsius: bool,
    /// Notes: free-text note shown above the to-do list.
    pub note: String,
    /// Notes: the to-do list.
    pub todos: Vec<TodoItem>,
}

impl Default for WidgetConfig {
    fn default() -> Self {
        Self {
            title: String::new(),
            hour12: true,
            show_seconds: false,
            location: String::new(),
            units_celsius: true,
            note: String::new(),
            todos: Vec::new(),
        }
    }
}

impl WidgetConfig {
    pub fn for_kind(kind: WidgetKind) -> Self {
        let mut cfg = WidgetConfig::default();
        if kind == WidgetKind::Clock {
            cfg.show_seconds = true;
        }
        cfg
    }

    /// Trim and cap free-text fields so a store file or an agent
    /// call cannot grow the board without bound. Control and
    /// bidi-override characters are stripped (the note keeps
    /// newlines/tabs): a hostile store or agent patch must not
    /// smuggle terminal escapes or direction-spoofing text onto
    /// a card, into the audit log, or back into the store.
    pub fn sanitised(mut self) -> Self {
        self.title = cap(&clean_line(self.title.trim()), MAX_TITLE_CHARS);
        self.location = cap(&clean_line(self.location.trim()), MAX_LOCATION_CHARS);
        self.note = cap(&clean_note(self.note.trim()), MAX_NOTE_CHARS);
        // Filter junk before capping (proof17): empty/spoof
        // to-dos must not consume the budget and hide real
        // ones, however many precede them. Stops once the
        // cap fills with kept to-dos.
        let mut kept: Vec<TodoItem> = Vec::new();
        for mut t in std::mem::take(&mut self.todos) {
            t.text = sanitised_todo_text(&t.text);
            if !t.text.is_empty() {
                kept.push(t);
                if kept.len() >= MAX_TODOS {
                    break;
                }
            }
        }
        self.todos = kept;
        self
    }

    /// Sanitised with kind relevance: fields a kind cannot
    /// display (to-dos on a Clock, location on Notes) are
    /// reset to defaults instead of being planted invisibly.
    pub fn sanitised_for_kind(self, kind: WidgetKind) -> Self {
        let mut cfg = self.sanitised();
        let defaults = WidgetConfig::for_kind(kind);
        if kind != WidgetKind::Clock {
            cfg.hour12 = defaults.hour12;
            cfg.show_seconds = defaults.show_seconds;
        }
        if kind != WidgetKind::Weather {
            cfg.location = defaults.location;
            cfg.units_celsius = defaults.units_celsius;
        }
        if kind != WidgetKind::Notes {
            cfg.note = defaults.note;
            cfg.todos = defaults.todos;
        }
        cfg
    }
}

/// Sanitise a (possibly forged pub-field) title for display
/// or agent/screen-reader labels: same cleaning and cap the
/// store/agent paths apply via `WidgetConfig::sanitised`.
pub fn sanitise_title(title: &str) -> String {
    cap(&clean_line(title.trim()), MAX_TITLE_CHARS)
}

/// Cleaned/capped form of one to-do's text: the single
/// definition persistence, the board and the agent API's
/// verbatim-or-refuse check all share.
pub(crate) fn sanitised_todo_text(text: &str) -> String {
    cap(&clean_line(text.trim()), MAX_TODO_CHARS)
}

fn cap(s: &str, max_chars: usize) -> String {
    // Trim trailing whitespace the cut may expose, so
    // sanitising is idempotent: a capped title ending in a
    // space failed validate() as "not sanitised" (proof20).
    s.chars()
        .take(max_chars)
        .collect::<String>()
        .trim_end()
        .to_string()
}

/// Field caps, shared by persistence and the agent API.
pub const MAX_TITLE_CHARS: usize = 48;
pub const MAX_LOCATION_CHARS: usize = 64;
pub const MAX_NOTE_CHARS: usize = 280;
pub const MAX_TODO_CHARS: usize = 96;
pub const MAX_TODOS: usize = 24;

/// Characters that must never reach a card or a log line:
/// C0/C1 controls, DEL, zero-width and bidi controls.
fn is_forbidden_text_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}'
        | '\u{2028}' | '\u{2029}' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{061c}' | '\u{00ad}'
        | '\u{034f}' | '\u{180b}'..='\u{180e}' | '\u{fe00}'..='\u{fe0f}'
        | '\u{e0000}'..='\u{e00ff}' | '\u{2800}' | '\u{3164}'
        // Hangul/Khmer fillers, interlinear anchors and
        // supplementary variation selectors (proof16);
        // proof22 tag/format holes (proof23); main's
        // shorthand/musical/Egyptian/noncharacter ranges.
        | '\u{115f}' | '\u{1160}' | '\u{ffa0}'
        | '\u{17b4}' | '\u{17b5}' | '\u{fff0}'..='\u{fffb}' | '\u{fffc}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}'
        | '\u{e0100}'..='\u{e01ef}')
}

fn clean_line(s: &str) -> String {
    // Invisible format payload is stripped (joining the word it
    // split); real separators (controls, line/paragraph breaks)
    // become a word break.
    s.chars()
        .filter_map(|c| {
            if matches!(c, '\u{2028}' | '\u{2029}') || c.is_control() {
                Some(' ')
            } else if is_forbidden_text_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn clean_note(s: &str) -> String {
    s.chars()
        .filter(|c| *c == '\n' || *c == '\t' || !is_forbidden_text_char(*c))
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct WidgetInstance {
    pub id: u64,
    pub kind: WidgetKind,
    pub size: WidgetSize,
    pub config: WidgetConfig,
}

impl WidgetInstance {
    pub fn new(id: u64, kind: WidgetKind) -> Self {
        Self {
            id,
            kind,
            size: kind.default_size(),
            config: WidgetConfig::for_kind(kind),
        }
    }

    pub fn display_title(&self) -> &str {
        if self.config.title.trim().is_empty() {
            self.kind.title()
        } else {
            self.config.title.trim()
        }
    }
}

/// One placed widget on the grid, in cell coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub id: u64,
    pub col: usize,
    pub row: usize,
    pub col_span: usize,
    pub row_span: usize,
}

/// The board: an ordered list of widgets. Order is the packing
/// order (first-fit, row-major), so reordering is the layout
/// control; there are no free-floating positions to overlap.
#[derive(Clone, Debug, PartialEq)]
pub struct Board {
    pub widgets: Vec<WidgetInstance>,
    pub next_id: u64,
}

/// Board grid width in columns.
pub const BOARD_COLUMNS: usize = 4;
/// Widest grid layout will ever allocate occupancy for. A
/// hostile or buggy caller asking for `usize::MAX` columns
/// gets clamped here instead of an allocation failure.
pub const MAX_BOARD_COLUMNS: usize = 64;
/// Hard cap so the board (and its store file) stays bounded.
pub const MAX_WIDGETS: usize = 24;
/// Largest widget id. Ids round-trip through JSON numbers in
/// the store file, so they stay inside the exactly-representable
/// integer range (2^53 - 1) instead of silently rounding.
pub const MAX_WIDGET_ID: u64 = (1 << 53) - 1;

impl Default for Board {
    fn default() -> Self {
        Self::new()
    }
}

impl Board {
    pub fn new() -> Self {
        Self {
            widgets: Vec::new(),
            next_id: 1,
        }
    }

    /// The board a fresh install starts with: one of every kind,
    /// arranged to fill a 4 x 4 grid exactly. Notes start empty;
    /// nothing here is sample data presented as the user's own.
    pub fn starter() -> Self {
        let mut board = Board::new();
        for kind in WidgetKind::ALL {
            // Starter order packs to: clock 2x2, weather + system
            // stacked right, calendar + notes, media + battery +
            // network on the last row.
            let _ = board.add(kind);
        }
        board
    }

    pub fn get(&self, id: u64) -> Option<&WidgetInstance> {
        self.widgets.iter().find(|w| w.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut WidgetInstance> {
        self.widgets.iter_mut().find(|w| w.id == id)
    }

    pub fn index_of(&self, id: u64) -> Option<usize> {
        self.widgets.iter().position(|w| w.id == id)
    }

    /// Append a widget of `kind` at its default size. Multiple
    /// widgets of one kind are allowed (two clocks, two note
    /// boards); ids stay unique.
    /// Allocate a fresh id, skipping any id already on the
    /// board (a hand-edited store can leave `next_id` pointing
    /// at a live widget) and failing cleanly at exhaustion
    /// instead of wrapping into reuse.
    fn alloc_id(&mut self) -> Result<u64, String> {
        let mut id = self.next_id.max(1);
        loop {
            if id > MAX_WIDGET_ID {
                return Err("widget id space exhausted".into());
            }
            if self.get(id).is_none() {
                self.next_id = id + 1;
                return Ok(id);
            }
            id += 1;
        }
    }

    pub fn add(&mut self, kind: WidgetKind) -> Result<u64, String> {
        if self.widgets.len() >= MAX_WIDGETS {
            return Err(format!("board is full ({MAX_WIDGETS} widgets)"));
        }
        let id = self.alloc_id()?;
        self.widgets.push(WidgetInstance::new(id, kind));
        Ok(id)
    }

    pub fn remove(&mut self, id: u64) -> Result<WidgetInstance, String> {
        match self.index_of(id) {
            Some(pos) => {
                let removed = self.widgets.remove(pos);
                // Consume forged duplicate twins too
                // (proof24): success must mean the id is gone.
                self.widgets.retain(|w| w.id != id);
                Ok(removed)
            }
            None => Err(format!("no widget with id {id}")),
        }
    }

    /// Duplicate ids are ambiguous: id-addressed mutations
    /// other than remove refuse rather than acting on the
    /// first twin and reporting success (proof24).
    fn unique_index(&self, id: u64) -> Result<usize, String> {
        let mut found = self.widgets.iter().enumerate().filter(|(_, w)| w.id == id);
        match (found.next(), found.next()) {
            (Some((pos, _)), None) => Ok(pos),
            (Some(_), Some(_)) => Err(format!("duplicate widget id {id}")),
            _ => Err(format!("no widget with id {id}")),
        }
    }

    /// Move a widget `delta` places in board order (negative =
    /// earlier). Clamped at both ends; returns the new index.
    pub fn move_by(&mut self, id: u64, delta: i64) -> Result<usize, String> {
        let from = self.unique_index(id)?;
        // Saturating: delta may be i64::MIN/MAX from an agent.
        let to = (from as i64)
            .saturating_add(delta)
            .clamp(0, self.widgets.len() as i64 - 1) as usize;
        let w = self.widgets.remove(from);
        self.widgets.insert(to, w);
        Ok(to)
    }

    /// Move a widget to an absolute board-order index (clamped).
    pub fn move_to(&mut self, id: u64, index: usize) -> Result<usize, String> {
        let from = self.unique_index(id)?;
        let to = index.min(self.widgets.len() - 1);
        let w = self.widgets.remove(from);
        self.widgets.insert(to, w);
        Ok(to)
    }

    pub fn resize(&mut self, id: u64, size: WidgetSize) -> Result<WidgetSize, String> {
        let pos = self.unique_index(id)?;
        let w = &mut self.widgets[pos];
        let before = w.size;
        w.size = size;
        Ok(before)
    }

    /// Replace a widget's configuration (sanitised on the way
    /// in). Returns the previous configuration for undo notes.
    pub fn configure(&mut self, id: u64, config: WidgetConfig) -> Result<WidgetConfig, String> {
        let pos = self.unique_index(id)?;
        let w = &mut self.widgets[pos];
        let kind = w.kind;
        let before = std::mem::replace(&mut w.config, config.sanitised_for_kind(kind));
        Ok(before)
    }

    /// Duplicate a widget directly after the original: same
    /// kind, size and per-widget settings, fresh id, and a
    /// " copy" title suffix (capped like any title) so the two
    /// cards are distinguishable on the board and in the store.
    pub fn duplicate(&mut self, id: u64) -> Result<u64, String> {
        if self.widgets.len() >= MAX_WIDGETS {
            return Err(format!("board is full ({MAX_WIDGETS} widgets)"));
        }
        let pos = self.unique_index(id)?;
        let mut copy = self.widgets[pos].clone();
        copy.id = self.alloc_id()?;
        // Sanitise the copy (proof17): a forged spoof title
        // (or note/to-dos) on the original must not be
        // propagated into a fresh widget that then fails
        // validate() on its own.
        copy.config = copy.config.sanitised_for_kind(copy.kind);
        let base = copy.display_title().to_string();
        // Keep the whole " copy" suffix inside the title cap
        // so long titles stay distinguishable (and valid:
        // no trailing-space truncation).
        let base = cap(&base, MAX_TITLE_CHARS - " copy".len());
        copy.config.title = format!("{} copy", base.trim_end());
        let new_id = copy.id;
        self.widgets.insert(pos + 1, copy);
        Ok(new_id)
    }

    /// Structural invariants every mutation path relies on:
    /// bounded count, unique non-zero ids, `next_id` ahead of
    /// every live id (or saturated at exhaustion), and every
    /// config already sanitised. Persistence checks this
    /// before writing so a save can never produce a store
    /// the loader would reject — or silently change: the
    /// loader caps/sanitises config text and range-checks
    /// `next_id`, so an unsanitised config or an out-of-range
    /// `next_id` (even on an empty board, where no live id
    /// bounds it) must refuse here instead of round-tripping
    /// into a different board.
    pub fn validate(&self) -> Result<(), String> {
        if self.widgets.len() > MAX_WIDGETS {
            return Err(format!(
                "board has {} widgets, over the {MAX_WIDGETS} cap",
                self.widgets.len()
            ));
        }
        if self.next_id == 0 || self.next_id > MAX_WIDGET_ID + 1 {
            return Err(format!("next_id {} is out of range", self.next_id));
        }
        let mut seen: Vec<u64> = Vec::new();
        for w in &self.widgets {
            // A config sanitised() would rewrite must not pass:
            // saving it would silently change the board, and an
            // over-cap todo list would not round-trip.
            if w.config.clone().sanitised() != w.config {
                return Err(format!("widget {} config is not sanitised", w.id));
            }
            if w.id == 0 || w.id > MAX_WIDGET_ID {
                return Err(format!("widget id {} is out of range", w.id));
            }
            if seen.contains(&w.id) {
                return Err(format!("duplicate widget id {}", w.id));
            }
            seen.push(w.id);
            if self.next_id <= w.id {
                return Err(format!(
                    "next_id {} is not ahead of widget id {}",
                    self.next_id, w.id
                ));
            }
            if w.config.clone().sanitised_for_kind(w.kind) != w.config {
                return Err(format!(
                    "widget {} config is not sanitised (oversized or unclean text)",
                    w.id
                ));
            }
        }
        Ok(())
    }

    fn notes_mut(&mut self, id: u64) -> Result<&mut WidgetInstance, String> {
        let pos = self.unique_index(id)?;
        let w = &mut self.widgets[pos];
        if w.kind != WidgetKind::Notes {
            return Err(format!("widget {id} is not a notes widget"));
        }
        Ok(w)
    }

    /// Append a to-do to a notes widget (sanitised, capped).
    /// Returns the new list length.
    pub fn add_todo(&mut self, id: u64, text: &str) -> Result<usize, String> {
        let w = self.notes_mut(id)?;
        if w.config.todos.len() >= MAX_TODOS {
            return Err(format!("to-do list is full ({MAX_TODOS} items)"));
        }
        let text = sanitised_todo_text(text);
        if text.is_empty() {
            return Err("to-do text is empty".into());
        }
        w.config.todos.push(TodoItem { text, done: false });
        Ok(w.config.todos.len())
    }

    /// Flip one to-do's done flag; returns the new flag.
    pub fn toggle_todo(&mut self, id: u64, index: usize) -> Result<bool, String> {
        let w = self.notes_mut(id)?;
        let item = w
            .config
            .todos
            .get_mut(index)
            .ok_or_else(|| format!("widget {id} has no to-do {index}"))?;
        item.done = !item.done;
        Ok(item.done)
    }

    /// Remove one to-do; returns the removed item.
    pub fn remove_todo(&mut self, id: u64, index: usize) -> Result<TodoItem, String> {
        let w = self.notes_mut(id)?;
        if index >= w.config.todos.len() {
            return Err(format!("widget {id} has no to-do {index}"));
        }
        Ok(w.config.todos.remove(index))
    }

    /// Drop completed to-dos; returns how many were removed.
    pub fn clear_done_todos(&mut self, id: u64) -> Result<usize, String> {
        let w = self.notes_mut(id)?;
        let before = w.config.todos.len();
        w.config.todos.retain(|t| !t.done);
        Ok(before - w.config.todos.len())
    }

    /// How many widgets of `kind` are on the board.
    pub fn count_kind(&self, kind: WidgetKind) -> usize {
        self.widgets.iter().filter(|w| w.kind == kind).count()
    }

    /// First-fit row-major packing into `columns` columns.
    /// Placements never overlap and never exceed the column
    /// count (a Wide widget on a narrower grid is clamped).
    pub fn layout(&self, columns: usize) -> Vec<Placement> {
        let columns = columns.clamp(1, MAX_BOARD_COLUMNS);
        // Occupancy rows, grown on demand.
        let mut occupied: Vec<Vec<bool>> = Vec::new();
        // `widgets` is a public field: a directly-constructed
        // over-cap board must not make layout pack unbounded
        // widgets. The cap `add` enforces applies here too.
        let mut out = Vec::with_capacity(self.widgets.len().min(MAX_WIDGETS));
        // Dedupe before cap (proof18): duplicate ids must
        // not crowd distinct widgets out of the layout or
        // be placed repeatedly.
        let mut seen: Vec<u64> = Vec::new();
        for w in self
            .widgets
            .iter()
            .filter(|w| {
                let first = !seen.contains(&w.id);
                if first {
                    seen.push(w.id);
                }
                first
            })
            .take(MAX_WIDGETS)
        {
            let (cs, rs) = w.size.span();
            let cs = cs.min(columns);
            let placed: Option<(usize, usize)>;
            let mut row = 0usize;
            'search: loop {
                while occupied.len() < row + rs {
                    occupied.push(vec![false; columns]);
                }
                for col in 0..=columns - cs {
                    let free = (0..rs).all(|dr| (0..cs).all(|dc| !occupied[row + dr][col + dc]));
                    if free {
                        placed = Some((col, row));
                        break 'search;
                    }
                }
                row += 1;
            }
            let (col, row) = placed.expect("packing search always terminates");
            for dr in 0..rs {
                for dc in 0..cs {
                    occupied[row + dr][col + dc] = true;
                }
            }
            out.push(Placement {
                id: w.id,
                col,
                row,
                col_span: cs,
                row_span: rs,
            });
        }
        out
    }

    /// Grid rows the current layout needs.
    pub fn layout_rows(&self, columns: usize) -> usize {
        self.layout(columns)
            .iter()
            .map(|p| p.row + p.row_span)
            .max()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_kind_irrelevant_config_stripped_and_todos_filter_first() {
        let mut board = Board::new();
        let id = board.add(WidgetKind::Clock).unwrap();
        let cfg = WidgetConfig {
            todos: vec![TodoItem {
                text: "planted".into(),
                done: false,
            }],
            note: "planted".into(),
            location: "planted".into(),
            ..WidgetConfig::default()
        };
        board.configure(id, cfg).unwrap();
        let w = board.get(id).unwrap();
        assert!(
            w.config.todos.is_empty() && w.config.note.is_empty() && w.config.location.is_empty()
        );
        assert!(board.validate().is_ok());
        // Forged board with planted config does not validate.
        let mut forged = Board::new();
        let fid = forged.add(WidgetKind::Clock).unwrap();
        forged.get_mut(fid).unwrap().config.todos = vec![TodoItem {
            text: "planted".into(),
            done: false,
        }];
        assert!(forged.validate().is_err());
        // Junk to-dos do not consume the cap.
        let mut cfg = WidgetConfig::default();
        cfg.todos = (0..MAX_TODOS)
            .map(|_| TodoItem {
                text: "\u{200b}".into(),
                done: false,
            })
            .collect();
        cfg.todos.push(TodoItem {
            text: "real".into(),
            done: false,
        });
        let clean = cfg.sanitised();
        assert_eq!(clean.todos.len(), 1);
        assert_eq!(clean.todos[0].text, "real");
    }
    use super::*;

    #[test]
    fn starter_board_has_every_kind_and_packs_4x4() {
        let board = Board::starter();
        assert_eq!(board.widgets.len(), 8);
        for kind in WidgetKind::ALL {
            assert_eq!(board.widgets.iter().filter(|w| w.kind == kind).count(), 1);
        }
        let layout = board.layout(BOARD_COLUMNS);
        assert_eq!(board.layout_rows(BOARD_COLUMNS), 4);
        // No overlaps, everything inside the grid.
        let mut cells = std::collections::HashSet::new();
        for p in &layout {
            assert!(p.col + p.col_span <= BOARD_COLUMNS);
            for r in p.row..p.row + p.row_span {
                for c in p.col..p.col + p.col_span {
                    assert!(cells.insert((c, r)), "overlap at {c},{r}");
                }
            }
        }
        // Clock anchors the top-left at 2x2.
        let clock = &layout[0];
        assert_eq!(
            (clock.col, clock.row, clock.col_span, clock.row_span),
            (0, 0, 2, 2)
        );
    }

    #[test]
    fn add_remove_move_resize() {
        let mut board = Board::new();
        let a = board.add(WidgetKind::Clock).unwrap();
        let b = board.add(WidgetKind::Notes).unwrap();
        let c = board.add(WidgetKind::Clock).unwrap(); // duplicates allowed
        assert_ne!(a, c);
        assert_eq!(board.move_by(c, -2).unwrap(), 0);
        assert_eq!(board.widgets[0].id, c);
        // Clamped at the end.
        assert_eq!(board.move_by(c, 99).unwrap(), 2);
        assert_eq!(board.move_to(c, 1).unwrap(), 1);
        assert_eq!(board.widgets[1].id, c);
        let before = board.resize(b, WidgetSize::Wide).unwrap();
        assert_eq!(before, WidgetSize::Medium);
        assert_eq!(board.get(b).unwrap().size, WidgetSize::Wide);
        let removed = board.remove(a).unwrap();
        assert_eq!(removed.kind, WidgetKind::Clock);
        assert!(board.remove(a).is_err());
        assert!(board.move_by(999, 1).is_err());
        assert!(board.resize(999, WidgetSize::Small).is_err());
        // Ids are never reused after removal.
        let d = board.add(WidgetKind::Media).unwrap();
        assert!(d > c);
    }

    #[test]
    fn board_cap_and_config_sanitising() {
        let mut board = Board::new();
        for _ in 0..MAX_WIDGETS {
            board.add(WidgetKind::Battery).unwrap();
        }
        assert!(board.add(WidgetKind::Battery).is_err());

        let mut board = Board::new();
        let id = board.add(WidgetKind::Notes).unwrap();
        let cfg = WidgetConfig {
            title: "  My board  ".into(),
            note: "x".repeat(500),
            todos: (0..40)
                .map(|i| TodoItem {
                    text: format!(" task {i} "),
                    done: i % 2 == 0,
                })
                .collect(),
            ..WidgetConfig::default()
        };
        board.configure(id, cfg).unwrap();
        let w = board.get(id).unwrap();
        assert_eq!(w.display_title(), "My board");
        assert_eq!(w.config.note.chars().count(), 280);
        assert_eq!(w.config.todos.len(), 24);
        assert_eq!(w.config.todos[0].text, "task 0");
        assert!(board.configure(999, WidgetConfig::default()).is_err());
    }

    #[test]
    fn layout_clamps_wide_and_handles_empty() {
        let empty = Board::new();
        assert!(empty.layout(4).is_empty());
        assert_eq!(empty.layout_rows(4), 0);
        let mut board = Board::new();
        let id = board.add(WidgetKind::System).unwrap();
        board.resize(id, WidgetSize::Wide).unwrap();
        let layout = board.layout(2);
        assert_eq!(layout[0].col_span, 2);
        // Kind/size id roundtrips.
        for k in WidgetKind::ALL {
            assert_eq!(WidgetKind::from_id(k.id()), Some(k));
        }
        for s in WidgetSize::ALL {
            assert_eq!(WidgetSize::from_id(s.id()), Some(s));
        }
        assert_eq!(WidgetKind::from_id("nope"), None);
        assert_eq!(WidgetSize::Wide.next(), WidgetSize::Small);
    }
}

/// Refresh/staleness state for one widget's data source.
/// Pure time arithmetic (caller supplies `now_unix`) so the
/// board, tests and frozen screenshots agree. A widget with
/// no provider connected never claims to be live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshState {
    pub interval_secs: Option<u64>,
    pub last_refresh_unix: Option<i64>,
}

impl RefreshState {
    pub fn for_kind(kind: WidgetKind) -> Self {
        Self {
            interval_secs: kind.refresh_interval_secs(),
            last_refresh_unix: None,
        }
    }

    pub fn mark_refreshed(&mut self, now_unix: i64) {
        self.last_refresh_unix = Some(now_unix);
    }

    /// True when a re-read is due (or has never happened).
    /// Provider-less widgets (`None` interval) are never
    /// "due": there is nothing to re-read.
    pub fn is_due(&self, now_unix: i64) -> bool {
        match (self.interval_secs, self.last_refresh_unix) {
            (None, _) => false,
            (Some(_), None) => true,
            // Future-dated refresh (clock step/forged): age is
            // unknowable, so it is due — never "live" until
            // wall time catches up.
            (Some(_), Some(last)) if last.saturating_sub(now_unix) > 300 => true,
            (Some(interval), Some(last)) => {
                last > now_unix.saturating_add(300)
                    || now_unix.saturating_sub(last) >= i64::try_from(interval).unwrap_or(i64::MAX)
            }
        }
    }

    /// Seconds until the next refresh is due (0 = due now),
    /// `None` for provider-less widgets. Saturating, so clock
    /// skew and extreme timestamps cannot overflow.
    pub fn next_due_in(&self, now_unix: i64) -> Option<i64> {
        let interval = i64::try_from(self.interval_secs?).unwrap_or(i64::MAX);
        match self.last_refresh_unix {
            None => Some(0),
            Some(last) if last.saturating_sub(now_unix) > 300 => Some(0),
            Some(last) => Some(
                last.saturating_add(interval)
                    .saturating_sub(now_unix)
                    .max(0),
            ),
        }
    }

    /// True when data is older than two intervals (a missed
    /// refresh), as opposed to merely due. Provider-less and
    /// never-read widgets are not "stale": they have their own
    /// honest labels.
    pub fn is_stale(&self, now_unix: i64) -> bool {
        match (self.interval_secs, self.last_refresh_unix) {
            (Some(_), Some(last)) if last.saturating_sub(now_unix) > 300 => true,
            (Some(interval), Some(last)) => {
                last > now_unix.saturating_add(300)
                    || now_unix.saturating_sub(last)
                        > i64::try_from(interval)
                            .unwrap_or(i64::MAX)
                            .saturating_mul(2)
            }
            _ => false,
        }
    }

    /// Honest freshness label for the card footer.
    pub fn staleness_label(&self, now_unix: i64) -> String {
        match (self.interval_secs, self.last_refresh_unix) {
            (None, _) => "No provider connected".to_string(),
            (Some(_), None) => "Not read yet".to_string(),
            (Some(_), Some(last)) if last.saturating_sub(now_unix) > 300 => {
                "Stale (clock changed)".to_string()
            }
            (Some(_), Some(last)) => {
                if last > now_unix.saturating_add(300) {
                    return "Stale \u{b7} timestamp in future".to_string();
                }
                let age = now_unix.saturating_sub(last).max(0);
                if age <= 1 {
                    "Live".to_string()
                } else if age < 60 {
                    format!("Updated {age}s ago")
                } else if age < 3600 {
                    format!("Updated {}m ago", age / 60)
                } else if age < 86_400 {
                    format!("Updated {}h ago", age / 3600)
                } else {
                    format!("Updated {}d ago", age / 86_400)
                }
            }
        }
    }
}

#[cfg(test)]
mod refresh_duplicate_tests {
    use super::*;

    #[test]
    fn duplicate_copies_settings_after_original_with_fresh_id() {
        let mut board = Board::starter();
        let clock = board.widgets[0].id;
        board.widgets[0].config.title = "Studio clock".into();
        board.widgets[0].size = WidgetSize::Large;
        let copy_id = board.duplicate(clock).expect("duplicate");
        assert_ne!(copy_id, clock);
        assert_eq!(board.index_of(copy_id), Some(1));
        let copy = board.get(copy_id).expect("copy present");
        assert_eq!(copy.kind, WidgetKind::Clock);
        assert_eq!(copy.size, WidgetSize::Large);
        assert_eq!(copy.display_title(), "Studio clock copy");
        assert_eq!(board.count_kind(WidgetKind::Clock), 2);
        assert!(board.duplicate(999_999).is_err());
    }

    #[test]
    fn duplicate_respects_board_cap() {
        let mut board = Board::new();
        for _ in 0..MAX_WIDGETS {
            board.add(WidgetKind::Notes).expect("add");
        }
        let first = board.widgets[0].id;
        assert!(board.duplicate(first).is_err());
        assert_eq!(board.widgets.len(), MAX_WIDGETS);
    }

    #[test]
    fn refresh_state_is_honest_about_providers_and_staleness() {
        // Weather polls Open-Meteo every 30 minutes.
        let mut weather = RefreshState::for_kind(WidgetKind::Weather);
        assert!(weather.is_due(10_000));
        assert_eq!(weather.staleness_label(10_000), "Not read yet");
        weather.mark_refreshed(10_000);
        assert!(!weather.is_due(10_000 + 1799));
        assert!(weather.is_due(10_000 + 1800));
        // Media polls MPRIS every 2 seconds.
        let media = RefreshState::for_kind(WidgetKind::Media);
        assert_eq!(media.interval_secs, Some(2));

        let mut system = RefreshState::for_kind(WidgetKind::System);
        assert!(system.is_due(100));
        assert_eq!(system.staleness_label(100), "Not read yet");
        system.mark_refreshed(100);
        assert!(!system.is_due(100));
        assert!(system.is_due(101));
        assert_eq!(system.staleness_label(101), "Live");
        assert_eq!(system.staleness_label(130), "Updated 30s ago");
        assert_eq!(system.staleness_label(100 + 180), "Updated 3m ago");
        // Clock skew backwards never shows a negative age.
        assert_eq!(system.staleness_label(50), "Live");
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn move_by_extreme_delta_saturates() {
        let mut board = Board::starter();
        let id = board.widgets[2].id;
        assert_eq!(board.move_by(id, i64::MAX).unwrap(), 7);
        assert_eq!(board.move_by(id, i64::MIN).unwrap(), 0);
    }

    #[test]
    fn id_allocation_skips_live_ids_and_never_wraps() {
        let mut board = Board::new();
        board.add(WidgetKind::Clock).unwrap();
        board.next_id = 1; // hand-edited store pointing at a live id
        let id = board.add(WidgetKind::Notes).unwrap();
        assert_eq!(id, 2);
        board.validate().unwrap();
        // Exhaustion is an error, not a wrap into reuse.
        let mut board = Board::new();
        board
            .widgets
            .push(WidgetInstance::new(u64::MAX, WidgetKind::Clock));
        board.next_id = u64::MAX;
        assert!(board.add(WidgetKind::Notes).is_err());
        assert!(board.duplicate(u64::MAX).is_err());
        assert_eq!(board.widgets.len(), 1);
    }

    #[test]
    fn layout_clamps_hostile_column_counts() {
        let board = Board::starter();
        let layout = board.layout(usize::MAX);
        assert!(layout
            .iter()
            .all(|p| p.col + p.col_span <= MAX_BOARD_COLUMNS));
        assert_eq!(board.layout(0), board.layout(1));
    }

    #[test]
    fn sanitised_strips_control_and_bidi_characters() {
        let cfg = WidgetConfig {
            title: "Hi\u{1b}[31m\u{202e}there\u{200b}".into(),
            note: "line one\nline\u{7} two".into(),
            todos: vec![TodoItem {
                text: "a\u{0}b".into(),
                done: false,
            }],
            ..WidgetConfig::default()
        }
        .sanitised();
        assert!(!cfg.title.contains('\u{1b}') && !cfg.title.contains('\u{202e}'));
        assert!(cfg.note.contains('\n') && !cfg.note.contains('\u{7}'));
        assert_eq!(cfg.todos[0].text, "a b");
    }

    #[test]
    fn todo_ops_are_bounded_and_checked() {
        let mut board = Board::new();
        let id = board.add(WidgetKind::Notes).unwrap();
        assert_eq!(board.add_todo(id, "  ship it  ").unwrap(), 1);
        assert!(board.add_todo(id, "   ").is_err());
        assert!(board.add_todo(999, "x").is_err());
        assert!(board.toggle_todo(id, 0).unwrap());
        assert!(!board.toggle_todo(id, 0).unwrap());
        assert!(board.toggle_todo(id, 5).is_err());
        board.toggle_todo(id, 0).unwrap();
        board.add_todo(id, "keep").unwrap();
        assert_eq!(board.clear_done_todos(id).unwrap(), 1);
        assert_eq!(board.remove_todo(id, 0).unwrap().text, "keep");
        assert!(board.remove_todo(id, 0).is_err());
        for i in 0..MAX_TODOS {
            board.add_todo(id, &format!("t{i}")).unwrap();
        }
        assert!(board.add_todo(id, "overflow").is_err());
    }

    #[test]
    fn validate_catches_structural_damage() {
        let mut board = Board::starter();
        board.validate().unwrap();
        board.widgets[1].id = board.widgets[0].id;
        assert!(board.validate().unwrap_err().contains("duplicate"));
        let mut board = Board::starter();
        board.next_id = 1;
        assert!(board.validate().is_err());
        let mut board = Board::new();
        board
            .widgets
            .push(WidgetInstance::new(0, WidgetKind::Clock));
        assert!(board.validate().is_err());
    }

    #[test]
    fn refresh_state_hours_days_stale_and_next_due() {
        let mut state = RefreshState::for_kind(WidgetKind::Battery); // 5s
        assert_eq!(state.next_due_in(100), Some(0));
        assert!(!state.is_stale(100));
        state.mark_refreshed(0);
        assert_eq!(state.next_due_in(3), Some(2));
        assert_eq!(state.next_due_in(99), Some(0));
        assert!(!state.is_stale(10));
        assert!(state.is_stale(11));
        assert_eq!(state.staleness_label(7200), "Updated 2h ago");
        assert_eq!(state.staleness_label(86_400 * 3), "Updated 3d ago");
        let mut weather = RefreshState::for_kind(WidgetKind::Weather);
        assert_eq!(weather.next_due_in(0), Some(0));
        weather.mark_refreshed(0);
        assert_eq!(weather.next_due_in(0), Some(1800));
        assert!(!weather.is_stale(3600));
        assert!(weather.is_stale(3601));
        // Extreme timestamps saturate instead of overflowing.
        state.mark_refreshed(i64::MAX - 1);
        // Future-dated refresh is due now (proof22), even
        // under a negative/hostile clock.
        assert_eq!(state.next_due_in(i64::MIN), Some(0));
    }
    #[test]
    fn proof75_config_invisible_and_board_validate_coherence() {
        let cfg = WidgetConfig {
            title: "A\u{00ad}B\u{2065}C\u{2028}D\u{e0041}E".into(),
            location: "Os\u{180b}lo\u{2800}".into(),
            note: "x\u{3164}y\u{ffa0}z".into(),
            todos: vec![
                TodoItem {
                    text: "\u{200b}\u{2060}".into(),
                    done: false,
                },
                TodoItem {
                    text: "real\u{17b4}".into(),
                    done: false,
                },
            ],
            ..WidgetConfig::default()
        }
        .sanitised();
        assert_eq!(cfg.title, "ABC DE");
        assert!(!cfg
            .title
            .chars()
            .any(|c| matches!(c, '\u{00ad}' | '\u{2065}' | '\u{2028}' | '\u{e0041}')));
        assert_eq!(cfg.location, "Oslo");
        assert!(!cfg
            .note
            .chars()
            .any(|c| matches!(c, '\u{3164}' | '\u{ffa0}')));
        assert_eq!(
            cfg.todos.len(),
            1,
            "invisible-only todo kept: {:?}",
            cfg.todos
        );
        assert_eq!(cfg.todos[0].text, "real");
        // validate(): next_id the loader would refuse, and
        // unsanitised config the serializer would rewrite.
        let mut board = Board::new();
        board.next_id = 0;
        assert!(board.validate().is_err(), "next_id 0 validates");
        board.next_id = MAX_WIDGET_ID + 2;
        assert!(
            board.validate().is_err(),
            "next_id past loader ceiling validates"
        );
        board.next_id = 1;
        let id = board.add(WidgetKind::Notes).unwrap();
        board.widgets[0].config.title = "x".repeat(500);
        assert!(board.validate().is_err(), "oversized config validates");
        board.widgets[0].config = WidgetConfig::default();
        board.widgets[0].config.todos = (0..40)
            .map(|i| TodoItem {
                text: format!("t{i}"),
                done: false,
            })
            .collect();
        assert!(board.validate().is_err(), "over-cap todos validate");
        let _ = id;
    }

    #[test]
    fn proof63_refresh_future_timestamp_not_live() {
        let mut state = RefreshState::for_kind(WidgetKind::Battery);
        state.mark_refreshed(10_000);
        assert!(state.is_stale(0), "future refresh is not fresh");
        assert_ne!(state.staleness_label(0), "Live");
        assert!(state.is_due(0), "future refresh must not suppress re-read");
        state.mark_refreshed(100);
        assert!(!state.is_stale(100));
        assert_eq!(state.staleness_label(100), "Live");
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn layout_caps_directly_constructed_overfull_board() {
        // Bypass add()'s cap the way a direct field write can,
        // with distinct ids (duplicates dedupe, proof18).
        let board = Board {
            widgets: (0..(MAX_WIDGETS + 40) as u64)
                .map(|id| WidgetInstance::new(id + 1, WidgetKind::Clock))
                .collect(),
            next_id: (MAX_WIDGETS + 41) as u64,
        };
        assert!(board.widgets.len() > MAX_WIDGETS);
        assert_eq!(board.layout(4).len(), MAX_WIDGETS);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_future_refresh_does_not_claim_live_forever() {
        let mut s = RefreshState {
            interval_secs: Some(60),
            last_refresh_unix: None,
        };
        s.mark_refreshed(1_000_000);
        // Clock corrected to 2000: data is not "Live", it is due/stale.
        assert!(s.is_due(2_000));
        assert!(s.is_stale(2_000));
        assert_ne!(s.staleness_label(2_000), "Live");
        assert_eq!(s.next_due_in(2_000), Some(0));
    }
    #[test]
    fn proof7_todos_only_on_notes_widgets() {
        let mut b = Board::new();
        let clock = b.add(WidgetKind::Clock).unwrap();
        assert!(
            b.add_todo(clock, "task").is_err(),
            "todo planted on clock widget"
        );
        let notes = b.add(WidgetKind::Notes).unwrap();
        assert!(b.add_todo(notes, "task").is_ok());
    }
    #[test]
    fn proof7_sanitised_strips_remaining_spoof_chars() {
        let cfg = WidgetConfig {
            title: "a\u{206a}b\u{61c}c\u{fe0f}d\u{e0065}e".into(),
            ..WidgetConfig::default()
        }
        .sanitised();
        assert!(
            !cfg.title
                .chars()
                .any(|c| matches!(c, '\u{206a}' | '\u{61c}' | '\u{fe0f}' | '\u{e0065}')),
            "spoof chars survived: {:?}",
            cfg.title
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_sanitise_title_strips_invisible_spoof_chars() {
        assert_eq!(sanitise_title("Re\u{115f}al"), "Real");
        assert_eq!(sanitise_title("A\u{17b4}B\u{fff9}C\u{e0100}D"), "ABCD");
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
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
            assert!(is_forbidden_text_char(c), "{c:?} allowed");
        }
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_duplicate_of_spoof_titled_widget_sanitises_copy() {
        let mut board = Board::starter();
        let original = board.widgets[0].id;
        board.widgets[0].config.title = "Evil\u{202e}Title".into();
        let copy_id = board.duplicate(original).expect("duplicate");
        let copy = board.get(copy_id).expect("copy present");
        assert!(
            !copy.config.title.contains('\u{202e}'),
            "spoof char copied into duplicate title: {:?}",
            copy.config.title
        );
        assert_eq!(copy.config.title, "EvilTitle copy");
        // With the forged original gone, the copy alone must
        // leave a board that validates.
        board.remove(original).expect("remove original");
        assert!(
            board.validate().is_ok(),
            "board with sanitised copy does not validate: {:?}",
            board.validate()
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_layout_duplicate_ids_do_not_crowd_out_distinct_widgets() {
        let mut widgets: Vec<_> = (0..MAX_WIDGETS)
            .map(|_| WidgetInstance::new(1, WidgetKind::Weather))
            .collect();
        widgets.push(WidgetInstance::new(2, WidgetKind::Clock));
        let board = Board {
            widgets,
            next_id: 3,
        };
        let placements = board.layout(4);
        assert!(
            placements.iter().any(|p| p.id == 2),
            "distinct widget crowded out by duplicate ids: {placements:?}"
        );
        assert_eq!(
            placements.iter().filter(|p| p.id == 1).count(),
            1,
            "duplicate id placed repeatedly"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_sanitised_title_cap_idempotent_board_validates() {
        let mut b = Board::new();
        let id = b.add(WidgetKind::Notes).unwrap();
        b.configure(
            id,
            WidgetConfig {
                title: format!("{} x", "a".repeat(47)),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(b.validate().is_ok(), "configured board does not validate");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_refresh_future_under_negative_clock_not_live() {
        let r = RefreshState {
            interval_secs: Some(5),
            last_refresh_unix: Some(1000),
        };
        assert!(r.is_due(-100_000));
        assert!(r.is_stale(-100_000));
        assert_eq!(r.next_due_in(-100_000), Some(0));
        assert_ne!(r.staleness_label(-100_000), "Live");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_title_spoof_ranges_stripped() {
        assert_eq!(sanitise_title("a\u{fff0}b\u{e0000}c\u{e0080}d"), "abcd");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_remove_consumes_duplicate_id_twins() {
        let mut board = Board::starter();
        let id = board.widgets[0].id;
        board.widgets[1].id = id;
        board.remove(id).unwrap();
        assert!(
            board.widgets.iter().all(|w| w.id != id),
            "duplicate twin survived remove"
        );
        // Other id mutations refuse ambiguous twins instead of
        // acting on the first and reporting success.
        let mut board = Board::starter();
        let id = board.widgets[0].id;
        board.widgets[1].id = id;
        assert!(
            board.move_by(id, 1).is_err(),
            "move_by acted on ambiguous twin"
        );
    }
}
