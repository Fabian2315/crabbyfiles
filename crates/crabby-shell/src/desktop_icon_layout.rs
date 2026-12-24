//! Desktop icon layout model: where icons live on the desktop
//! surface, how they move, and how the layout survives display
//! changes.
//!
//! What existed before: `~/Desktop` entry enumeration plus two
//! grid helpers (`grid_rows`/`grid_pos` in [`crate::desktop`]).
//! What was missing is the layout state every desktop shell
//! owns: free vs snapped positioning, auto-arrange, sort keys,
//! collision-free placement for new icons, rubber-band
//! selection, keyboard navigation, multi-display remapping when
//! a monitor is unplugged, and persistence that tolerates a
//! hand-edited or corrupt file.
//!
//! Identity is the entry name (the desktop folder is flat), so
//! a rename is a remove+add and the shell can carry the old
//! cell over explicitly with [`DesktopLayout::rename`].
//! Positions are grid cells, not pixels: the renderer owns cell
//! size (icon size setting, display scale), the model owns
//! which cell each icon occupies. That split is what makes
//! remapping across resolutions lossless.
//!
//! No telemetry, no filesystem access: the caller supplies the
//! entry list and persists [`DesktopLayout::serialize`] wherever
//! shell state lives.

use std::collections::{BTreeMap, BTreeSet};

/// Hard cap on placed icons; a desktop folder with more entries
/// than this still lists in Explorer, the surface just stops
/// tracking cells beyond the cap (reported, not silent).
pub const MAX_ICONS: usize = 2_048;
/// Largest grid dimension accepted from a persisted file.
pub const MAX_GRID_DIM: u32 = 256;

/// How icons are arranged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrangeMode {
    /// User-placed cells, snap to grid on drop.
    SnapToGrid,
    /// Always packed column-major in sort order; manual moves
    /// are refused (the mode owns placement).
    AutoArrange,
    /// Free pixel-ish placement stored as fractional cells is
    /// deliberately not supported: cells keep remapping and
    /// collision rules exact. This mode is snap-to-grid without
    /// the alignment pass on load.
    FreeCells,
}

impl ArrangeMode {
    pub fn token(self) -> &'static str {
        match self {
            ArrangeMode::SnapToGrid => "snap",
            ArrangeMode::AutoArrange => "auto",
            ArrangeMode::FreeCells => "free",
        }
    }
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "snap" => Some(ArrangeMode::SnapToGrid),
            "auto" => Some(ArrangeMode::AutoArrange),
            "free" => Some(ArrangeMode::FreeCells),
            _ => None,
        }
    }
}

/// Sort keys for auto-arrange and "sort by" context actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Name,
    KindThenName,
    ModifiedDesc,
    SizeDesc,
}

impl SortKey {
    pub fn token(self) -> &'static str {
        match self {
            SortKey::Name => "name",
            SortKey::KindThenName => "kind",
            SortKey::ModifiedDesc => "modified",
            SortKey::SizeDesc => "size",
        }
    }
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "name" => Some(SortKey::Name),
            "kind" => Some(SortKey::KindThenName),
            "modified" => Some(SortKey::ModifiedDesc),
            "size" => Some(SortKey::SizeDesc),
            _ => None,
        }
    }
}

/// Metadata the layout needs to sort; the caller fills it from
/// the real entry (kind rank mirrors `desktop::EntryKind`
/// ordering loosely: folders first).
#[derive(Clone, Debug, PartialEq)]
pub struct IconMeta {
    pub name: String,
    /// Lower sorts earlier under KindThenName (0 = folder).
    pub kind_rank: u8,
    pub modified_unix: i64,
    pub size_bytes: u64,
}

/// One grid cell. Column-major desktop convention: icons fill
/// top-to-bottom, then the next column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cell {
    pub col: u32,
    pub row: u32,
}

/// Why a placement/move was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    UnknownIcon,
    DuplicateIcon,
    CellOccupied,
    OutOfBounds,
    AutoArrangeOwnsPlacement,
    CapacityFull,
    InvalidName,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 255
        && !name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\t')
}

/// The layout state for one display's desktop surface.
#[derive(Clone, Debug, PartialEq)]
pub struct DesktopLayout {
    pub cols: u32,
    pub rows: u32,
    pub mode: ArrangeMode,
    pub sort: SortKey,
    pub show_icons: bool,
    cells: BTreeMap<String, Cell>,
    meta: BTreeMap<String, IconMeta>,
}

impl DesktopLayout {
    pub fn new(cols: u32, rows: u32) -> Self {
        DesktopLayout {
            cols: cols.clamp(1, MAX_GRID_DIM),
            rows: rows.clamp(1, MAX_GRID_DIM),
            mode: ArrangeMode::SnapToGrid,
            sort: SortKey::Name,
            show_icons: true,
            cells: BTreeMap::new(),
            meta: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    pub fn cell_of(&self, name: &str) -> Option<Cell> {
        self.cells.get(name).copied()
    }

    pub fn icon_at(&self, cell: Cell) -> Option<&str> {
        self.cells
            .iter()
            .find(|(_, c)| **c == cell)
            .map(|(n, _)| n.as_str())
    }

    fn in_bounds(&self, cell: Cell) -> bool {
        // Clamped dims, like the search helpers: forged pub
        // cols/rows must not make far-offscreen cells "in
        // bounds" for move_to/overflow_count.
        let (cols, rows) = self.search_dims();
        cell.col < cols && cell.row < rows
    }

    /// Grid dimensions as the search helpers may trust them.
    /// `cols`/`rows` are pub, so a forged `u32::MAX` must not
    /// turn a cell search into a near-endless loop; the
    /// constructor and the parser both clamp to
    /// `MAX_GRID_DIM`, and searches honour the same bound.
    fn search_dims(&self) -> (u32, u32) {
        (self.cols.min(MAX_GRID_DIM), self.rows.min(MAX_GRID_DIM))
    }

    /// First free cell in column-major order.
    pub fn first_free_cell(&self) -> Option<Cell> {
        let occupied: BTreeSet<Cell> = self.cells.values().copied().collect();
        let (cols, rows) = self.search_dims();
        for col in 0..cols {
            for row in 0..rows {
                let cell = Cell { col, row };
                if !occupied.contains(&cell) {
                    return Some(cell);
                }
            }
        }
        None
    }

    /// Nearest free cell to `want` (Manhattan distance, ties
    /// broken column-major) for drop-onto-occupied behaviour:
    /// the icon lands beside the target instead of swapping
    /// unexpectedly.
    pub fn nearest_free_cell(&self, want: Cell) -> Option<Cell> {
        let occupied: BTreeSet<Cell> = self.cells.values().copied().collect();
        // u64 distance: a forged `want` at u32::MAX on both
        // axes would overflow a u32 Manhattan sum.
        let mut best: Option<(u64, Cell)> = None;
        let (cols, rows) = self.search_dims();
        for col in 0..cols {
            for row in 0..rows {
                let cell = Cell { col, row };
                if occupied.contains(&cell) {
                    continue;
                }
                let dist = u64::from(col.abs_diff(want.col)) + u64::from(row.abs_diff(want.row));
                if best.map_or(true, |(d, _)| dist < d) {
                    best = Some((dist, cell));
                }
            }
        }
        best.map(|(_, c)| c)
    }

    /// Add an icon at the first free cell (or, in auto-arrange,
    /// re-pack everything in sort order). Returns the cell.
    pub fn add(&mut self, meta: IconMeta) -> Result<Cell, LayoutError> {
        if !valid_name(&meta.name) {
            return Err(LayoutError::InvalidName);
        }
        if self.cells.contains_key(&meta.name) {
            return Err(LayoutError::DuplicateIcon);
        }
        if self.cells.len() >= MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        // Auto-arrange owns placement and repacks into
        // overflow columns past the visible grid (reported by
        // `overflow_count`), so a full visible grid is not a
        // refusal there — only the MAX_ICONS cap above is.
        // Snap/free modes still need a real free cell.
        let cell = if self.mode == ArrangeMode::AutoArrange {
            Cell { col: 0, row: 0 } // placeholder; repack assigns the real cell
        } else {
            self.first_free_cell().ok_or(LayoutError::CapacityFull)?
        };
        self.meta.insert(meta.name.clone(), meta.clone());
        self.cells.insert(meta.name.clone(), cell);
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        Ok(self.cells[&meta.name])
    }

    pub fn remove(&mut self, name: &str) -> bool {
        self.meta.remove(name);
        let removed = self.cells.remove(name).is_some();
        if removed && self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        removed
    }

    /// Carry a cell (and metadata identity) across a rename.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<(), LayoutError> {
        if !valid_name(new) {
            return Err(LayoutError::InvalidName);
        }
        if self.cells.contains_key(new) {
            return Err(LayoutError::DuplicateIcon);
        }
        let cell = self.cells.remove(old).ok_or(LayoutError::UnknownIcon)?;
        self.cells.insert(new.to_string(), cell);
        if let Some(mut m) = self.meta.remove(old) {
            m.name = new.to_string();
            self.meta.insert(new.to_string(), m);
        }
        // Auto-arrange owns placement (proof20): a rename
        // changes sort order, so repack like add/remove.
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        Ok(())
    }

    /// Move an icon to a cell. Occupied target is refused;
    /// callers wanting forgiving drops use
    /// [`DesktopLayout::nearest_free_cell`] first. In
    /// auto-arrange the mode owns placement and moves refuse.
    pub fn move_to(&mut self, name: &str, cell: Cell) -> Result<(), LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if !self.cells.contains_key(name) {
            return Err(LayoutError::UnknownIcon);
        }
        if !self.in_bounds(cell) {
            return Err(LayoutError::OutOfBounds);
        }
        if let Some(other) = self.icon_at(cell) {
            if other != name {
                return Err(LayoutError::CellOccupied);
            }
        }
        self.cells.insert(name.to_string(), cell);
        Ok(())
    }

    /// Swap two icons' cells (drag-onto-icon with modifier).
    pub fn swap(&mut self, a: &str, b: &str) -> Result<(), LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        let ca = self.cell_of(a).ok_or(LayoutError::UnknownIcon)?;
        let cb = self.cell_of(b).ok_or(LayoutError::UnknownIcon)?;
        self.cells.insert(a.to_string(), cb);
        self.cells.insert(b.to_string(), ca);
        Ok(())
    }

    /// Sorted icon names under the current sort key. Name sort
    /// is case-insensitive with a case-sensitive tiebreak so the
    /// order is total and stable.
    pub fn sorted_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.cells.keys().cloned().collect();
        let meta = &self.meta;
        names.sort_by(|a, b| {
            let (ma, mb) = (meta.get(a), meta.get(b));
            let by_name = a
                .to_lowercase()
                .cmp(&b.to_lowercase())
                .then_with(|| a.cmp(b));
            match self.sort {
                SortKey::Name => by_name,
                SortKey::KindThenName => ma
                    .map(|m| m.kind_rank)
                    .unwrap_or(255)
                    .cmp(&mb.map(|m| m.kind_rank).unwrap_or(255))
                    .then(by_name),
                SortKey::ModifiedDesc => mb
                    .map(|m| m.modified_unix)
                    .unwrap_or(0)
                    .cmp(&ma.map(|m| m.modified_unix).unwrap_or(0))
                    .then(by_name),
                SortKey::SizeDesc => mb
                    .map(|m| m.size_bytes)
                    .unwrap_or(0)
                    .cmp(&ma.map(|m| m.size_bytes).unwrap_or(0))
                    .then(by_name),
            }
        });
        names
    }

    /// Pack all icons column-major in sort order. Used by
    /// auto-arrange and by the explicit "sort by" action in
    /// snap mode. Icons beyond grid capacity keep a cell in the
    /// last column stacked by row overflow order — no: they are
    /// placed in overflow columns beyond `cols` so nothing is
    /// lost, and `resize`/`first_free_cell` treat only the
    /// visible grid; overflow is reported by
    /// [`DesktopLayout::overflow_count`].
    pub fn repack(&mut self) {
        let names = self.sorted_names();
        for (i, name) in names.iter().enumerate() {
            let col = (i as u32) / self.rows.max(1);
            let row = (i as u32) % self.rows.max(1);
            self.cells.insert(name.clone(), Cell { col, row });
        }
    }

    pub fn overflow_count(&self) -> usize {
        self.cells.values().filter(|c| !self.in_bounds(**c)).count()
    }

    /// Set arrange mode; switching to auto-arrange repacks
    /// immediately so the surface never shows a stale mix.
    pub fn set_mode(&mut self, mode: ArrangeMode) {
        self.mode = mode;
        if mode == ArrangeMode::AutoArrange {
            self.repack();
        }
    }

    /// Resize the grid (display change, icon-size change, dock
    /// appearing). Icons that fall outside are relocated to the
    /// nearest free in-bounds cell in name order; if the new
    /// grid cannot hold everything, the remainder overflow in
    /// deterministic order instead of vanishing. Returns how
    /// many icons were relocated.
    pub fn resize(&mut self, cols: u32, rows: u32) -> usize {
        self.cols = cols.clamp(1, MAX_GRID_DIM);
        self.rows = rows.clamp(1, MAX_GRID_DIM);
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
            return 0;
        }
        let displaced: Vec<String> = self
            .cells
            .iter()
            .filter(|(_, c)| !self.in_bounds(**c))
            .map(|(n, _)| n.clone())
            .collect();
        let mut moved = 0;
        for name in displaced {
            let old = self.cells.remove(&name).unwrap_or(Cell { col: 0, row: 0 });
            let clamped = Cell {
                col: old.col.min(self.cols - 1),
                row: old.row.min(self.rows - 1),
            };
            let target = self.nearest_free_cell(clamped).unwrap_or(Cell {
                // Grid full: deterministic overflow column.
                col: self.cols + (moved as u32) / self.rows.max(1),
                row: (moved as u32) % self.rows.max(1),
            });
            self.cells.insert(name, target);
            moved += 1;
        }
        moved
    }

    /// Reconcile with the real desktop folder: add new entries,
    /// drop vanished ones, refresh metadata. Returns
    /// (added, removed). Existing cells never move in snap/free
    /// modes, so creating a file does not shuffle the desktop.
    pub fn reconcile(&mut self, entries: &[IconMeta]) -> (usize, usize) {
        let want: BTreeSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        let gone: Vec<String> = self
            .cells
            .keys()
            .filter(|n| !want.contains(n.as_str()))
            .cloned()
            .collect();
        let removed = gone.len();
        for name in gone {
            self.cells.remove(&name);
            self.meta.remove(&name);
        }
        let mut added = 0;
        for entry in entries {
            if self.cells.contains_key(&entry.name) {
                self.meta.insert(entry.name.clone(), entry.clone());
            } else if self.add(entry.clone()).is_ok() {
                added += 1;
            }
        }
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        (added, removed)
    }

    /// Icons inside a rubber-band rectangle (inclusive cells,
    /// any corner order), name-sorted.
    pub fn select_rect(&self, a: Cell, b: Cell) -> Vec<String> {
        let (c0, c1) = (a.col.min(b.col), a.col.max(b.col));
        let (r0, r1) = (a.row.min(b.row), a.row.max(b.row));
        let mut out: Vec<String> = self
            .cells
            .iter()
            .filter(|(_, c)| (c0..=c1).contains(&c.col) && (r0..=r1).contains(&c.row))
            .map(|(n, _)| n.clone())
            .collect();
        out.sort();
        out
    }

    /// Keyboard navigation: from `from`, step in a direction to
    /// the nearest icon roughly that way (exact row/column
    /// preferred, then smallest perpendicular offset). Returns
    /// the icon name, or `None` at the edge (focus stays).
    pub fn navigate(&self, from: &str, dir: NavDir) -> Option<String> {
        let origin = self.cell_of(from)?;
        // u64 score: forged pub dims can place cells near
        // u32::MAX, where primary + perp * 4 overflows u32.
        let mut best: Option<(u64, u32, String)> = None;
        for (name, cell) in &self.cells {
            if name == from {
                continue;
            }
            let (primary, perp) = match dir {
                NavDir::Right if cell.col > origin.col => {
                    (cell.col - origin.col, cell.row.abs_diff(origin.row))
                }
                NavDir::Left if cell.col < origin.col => {
                    (origin.col - cell.col, cell.row.abs_diff(origin.row))
                }
                NavDir::Down if cell.row > origin.row => {
                    (cell.row - origin.row, cell.col.abs_diff(origin.col))
                }
                NavDir::Up if cell.row < origin.row => {
                    (origin.row - cell.row, cell.col.abs_diff(origin.col))
                }
                _ => continue,
            };
            // Weight perpendicular drift heavily so Right stays
            // on the row when anything is there.
            let score = u64::from(primary) + u64::from(perp) * 4;
            if best.as_ref().map_or(true, |(s, _, _)| score < *s) {
                best = Some((score, primary, name.clone()));
            }
        }
        best.map(|(_, _, n)| n)
    }

    /// Line format, versioned, name-sorted, tab-separated:
    /// header lines then `name<TAB>col<TAB>row`.
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-desktop-layout v1\n");
        out.push_str(&format!("grid\t{}\t{}\n", self.cols, self.rows));
        out.push_str(&format!("mode\t{}\n", self.mode.token()));
        out.push_str(&format!("sort\t{}\n", self.sort.token()));
        out.push_str(&format!(
            "show_icons\t{}\n",
            if self.show_icons { 1 } else { 0 }
        ));
        for (name, cell) in &self.cells {
            out.push_str(&format!("icon\t{name}\t{}\t{}\n", cell.col, cell.row));
        }
        out
    }

    /// Parse the line format tolerantly: unknown lines skipped,
    /// bad cells/names/duplicates skipped, grid clamped, cell
    /// collisions resolved by relocating the later icon to the
    /// nearest free cell (a hand-edited file must not lose
    /// icons or overlap them). Metadata is not persisted; the
    /// caller reconciles with the folder afterwards.
    pub fn deserialize(text: &str) -> DesktopLayout {
        let mut layout = DesktopLayout::new(8, 6);
        let mut pending: Vec<(String, Cell)> = Vec::new();
        // Scan the whole text (linear in input the caller already
        // holds) but cap icon lines processed: a junk-line prefix
        // must not push real icons past a line-count cap and hide
        // them, while icon-line work stays bounded.
        let mut icon_lines = 0usize;
        for line in text.lines() {
            let mut parts = line.split('\t');
            match parts.next() {
                Some("grid") => {
                    if let (Some(c), Some(r)) = (parts.next(), parts.next()) {
                        if let (Ok(c), Ok(r)) = (c.parse::<u32>(), r.parse::<u32>()) {
                            layout.cols = c.clamp(1, MAX_GRID_DIM);
                            layout.rows = r.clamp(1, MAX_GRID_DIM);
                        }
                    }
                }
                Some("mode") => {
                    if let Some(m) = parts.next().and_then(ArrangeMode::from_token) {
                        layout.mode = m;
                    }
                }
                Some("sort") => {
                    if let Some(s) = parts.next().and_then(SortKey::from_token) {
                        layout.sort = s;
                    }
                }
                Some("show_icons") => {
                    // Only an explicit 0/1 counts; garbage or a
                    // missing value must not flip icons back on.
                    match parts.next() {
                        Some("0") => layout.show_icons = false,
                        Some("1") => layout.show_icons = true,
                        _ => {}
                    }
                }
                Some("icon") => {
                    icon_lines += 1;
                    if icon_lines > MAX_ICONS * 2 {
                        continue;
                    }
                    if let (Some(name), Some(c), Some(r)) =
                        (parts.next(), parts.next(), parts.next())
                    {
                        if valid_name(name) {
                            if let (Ok(col), Ok(row)) = (c.parse::<u32>(), r.parse::<u32>()) {
                                pending.push((name.to_string(), Cell { col, row }));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        for (name, cell) in pending {
            if layout.cells.contains_key(&name) || layout.cells.len() >= MAX_ICONS {
                continue;
            }
            let target = if layout.in_bounds(cell) && layout.icon_at(cell).is_none() {
                cell
            } else {
                let clamped = Cell {
                    col: cell.col.min(layout.cols - 1),
                    row: cell.row.min(layout.rows - 1),
                };
                match layout.nearest_free_cell(clamped) {
                    Some(c) => c,
                    None => continue,
                }
            };
            layout.meta.insert(
                name.clone(),
                IconMeta {
                    name: name.clone(),
                    kind_rank: 255,
                    modified_unix: 0,
                    size_bytes: 0,
                },
            );
            layout.cells.insert(name, target);
        }
        if layout.mode == ArrangeMode::AutoArrange {
            // The mode owns placement: a persisted scattered
            // layout must come back packed, not stale.
            layout.repack();
        }
        layout
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavDir {
    Left,
    Right,
    Up,
    Down,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }

    #[test]
    fn add_fills_column_major_and_refuses_duplicates() {
        let mut l = DesktopLayout::new(4, 2);
        assert_eq!(l.add(meta("a")).unwrap(), Cell { col: 0, row: 0 });
        assert_eq!(l.add(meta("b")).unwrap(), Cell { col: 0, row: 1 });
        assert_eq!(l.add(meta("c")).unwrap(), Cell { col: 1, row: 0 });
        assert_eq!(l.add(meta("a")), Err(LayoutError::DuplicateIcon));
        assert_eq!(l.add(meta("bad/name")), Err(LayoutError::InvalidName));
    }

    #[test]
    fn move_swap_and_occupied_rules() {
        let mut l = DesktopLayout::new(4, 2);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        assert_eq!(
            l.move_to("a", Cell { col: 0, row: 1 }),
            Err(LayoutError::CellOccupied)
        );
        assert_eq!(
            l.move_to("a", Cell { col: 9, row: 0 }),
            Err(LayoutError::OutOfBounds)
        );
        assert_eq!(
            l.move_to("ghost", Cell { col: 1, row: 0 }),
            Err(LayoutError::UnknownIcon)
        );
        l.move_to("a", Cell { col: 3, row: 1 }).unwrap();
        l.swap("a", "b").unwrap();
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 1 }));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 3, row: 1 }));
        // Nearest free to an occupied drop target lands beside it.
        assert_eq!(
            l.nearest_free_cell(Cell { col: 0, row: 1 }),
            Some(Cell { col: 0, row: 0 })
        );
    }

    #[test]
    fn auto_arrange_packs_sorted_and_refuses_moves() {
        let mut l = DesktopLayout::new(4, 2);
        let mut folder = meta("zeta-folder");
        folder.kind_rank = 0;
        l.add(meta("beta.txt")).unwrap();
        l.add(folder).unwrap();
        l.add(meta("Alpha.txt")).unwrap();
        l.sort = SortKey::KindThenName;
        l.set_mode(ArrangeMode::AutoArrange);
        // Folder first, then case-insensitive name order.
        assert_eq!(l.cell_of("zeta-folder"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(l.cell_of("Alpha.txt"), Some(Cell { col: 0, row: 1 }));
        assert_eq!(l.cell_of("beta.txt"), Some(Cell { col: 1, row: 0 }));
        assert_eq!(
            l.move_to("beta.txt", Cell { col: 3, row: 0 }),
            Err(LayoutError::AutoArrangeOwnsPlacement)
        );
        // Adding in auto mode re-packs, never appends unsorted.
        l.add(meta("aardvark.txt")).unwrap();
        assert_eq!(l.cell_of("aardvark.txt"), Some(Cell { col: 0, row: 1 }));
        l.remove("zeta-folder");
        assert_eq!(l.cell_of("aardvark.txt"), Some(Cell { col: 0, row: 0 }));
    }

    #[test]
    fn sort_keys_order() {
        let mut l = DesktopLayout::new(4, 4);
        let mut a = meta("a");
        a.modified_unix = 10;
        a.size_bytes = 100;
        let mut b = meta("b");
        b.modified_unix = 30;
        b.size_bytes = 50;
        let mut c = meta("c");
        c.modified_unix = 20;
        c.size_bytes = 200;
        l.add(a).unwrap();
        l.add(b).unwrap();
        l.add(c).unwrap();
        l.sort = SortKey::ModifiedDesc;
        assert_eq!(l.sorted_names(), vec!["b", "c", "a"]);
        l.sort = SortKey::SizeDesc;
        assert_eq!(l.sorted_names(), vec!["c", "a", "b"]);
    }

    #[test]
    fn resize_relocates_displaced_without_losing_icons() {
        let mut l = DesktopLayout::new(4, 2);
        for n in ["a", "b", "c", "d"] {
            l.add(meta(n)).unwrap();
        }
        l.move_to("d", Cell { col: 3, row: 1 }).unwrap();
        let moved = l.resize(2, 2);
        assert_eq!(moved, 1);
        assert_eq!(l.len(), 4);
        assert_eq!(l.overflow_count(), 0);
        // Shrink below capacity: overflow, never loss.
        l.resize(1, 2);
        assert_eq!(l.len(), 4);
        assert_eq!(l.overflow_count(), 2);
        // Grow back: displaced overflow icons relocate in.
        l.resize(4, 2);
        assert_eq!(l.overflow_count(), 0);
        assert_eq!(l.len(), 4);
    }

    #[test]
    fn reconcile_adds_removes_and_keeps_cells() {
        let mut l = DesktopLayout::new(4, 2);
        l.add(meta("keep.txt")).unwrap();
        l.add(meta("gone.txt")).unwrap();
        l.move_to("keep.txt", Cell { col: 3, row: 1 }).unwrap();
        let (added, removed) = l.reconcile(&[meta("keep.txt"), meta("new.txt")]);
        assert_eq!((added, removed), (1, 1));
        assert_eq!(l.cell_of("keep.txt"), Some(Cell { col: 3, row: 1 }));
        assert!(l.cell_of("gone.txt").is_none());
        assert!(l.cell_of("new.txt").is_some());
    }

    #[test]
    fn rename_carries_cell() {
        let mut l = DesktopLayout::new(4, 2);
        l.add(meta("old.txt")).unwrap();
        l.move_to("old.txt", Cell { col: 2, row: 1 }).unwrap();
        l.rename("old.txt", "new.txt").unwrap();
        assert_eq!(l.cell_of("new.txt"), Some(Cell { col: 2, row: 1 }));
        assert_eq!(
            l.rename("new.txt", "new.txt"),
            Err(LayoutError::DuplicateIcon)
        );
        assert_eq!(l.rename("ghost", "x"), Err(LayoutError::UnknownIcon));
    }

    #[test]
    fn select_rect_and_keyboard_navigation() {
        let mut l = DesktopLayout::new(4, 3);
        for n in ["a", "b", "c", "d", "e", "f"] {
            l.add(meta(n)).unwrap();
        }
        // a(0,0) b(0,1) c(0,2) d(1,0) e(1,1) f(1,2)
        assert_eq!(
            l.select_rect(Cell { col: 1, row: 1 }, Cell { col: 0, row: 0 }),
            vec!["a", "b", "d", "e"]
        );
        assert_eq!(l.navigate("a", NavDir::Right).as_deref(), Some("d"));
        assert_eq!(l.navigate("a", NavDir::Down).as_deref(), Some("b"));
        assert_eq!(l.navigate("a", NavDir::Left), None);
        assert_eq!(l.navigate("a", NavDir::Up), None);
        assert_eq!(l.navigate("f", NavDir::Up).as_deref(), Some("e"));
        assert_eq!(l.navigate("ghost", NavDir::Right), None);
    }

    #[test]
    fn serialize_round_trip_and_corrupt_input() {
        let mut l = DesktopLayout::new(6, 4);
        l.add(meta("a.txt")).unwrap();
        l.add(meta("b.txt")).unwrap();
        l.move_to("b.txt", Cell { col: 5, row: 3 }).unwrap();
        l.sort = SortKey::SizeDesc;
        l.show_icons = false;
        let back = DesktopLayout::deserialize(&l.serialize());
        assert_eq!(back.cols, 6);
        assert_eq!(back.rows, 4);
        assert_eq!(back.sort, SortKey::SizeDesc);
        assert!(!back.show_icons);
        assert_eq!(back.cell_of("a.txt"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(back.cell_of("b.txt"), Some(Cell { col: 5, row: 3 }));

        // Corrupt: collisions relocate, bad lines/names skipped,
        // out-of-bounds clamped into the grid.
        let corrupt = "# x\ngrid\t2\t2\nicon\ta\t0\t0\nicon\tb\t0\t0\n\
                       icon\tbad/name\t1\t1\nicon\tc\t99\t99\ngarbage\n\
                       icon\ta\t1\t0\n";
        let l2 = DesktopLayout::deserialize(corrupt);
        assert_eq!(l2.len(), 3);
        assert_eq!(l2.overflow_count(), 0);
        let cells: BTreeSet<Cell> = ["a", "b", "c"]
            .iter()
            .filter_map(|n| l2.cell_of(n))
            .collect();
        assert_eq!(cells.len(), 3, "no overlaps after repair");
    }

    #[test]
    fn capacity_and_grid_clamps() {
        let l = DesktopLayout::new(0, 9999);
        assert_eq!(l.cols, 1);
        assert_eq!(l.rows, MAX_GRID_DIM);
        let mut small = DesktopLayout::new(1, 1);
        small.add(meta("only")).unwrap();
        assert_eq!(small.add(meta("extra")), Err(LayoutError::CapacityFull));
        assert_eq!(small.first_free_cell(), None);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }
    #[test]
    fn proof5_auto_arrange_overflow_and_forged_dims() {
        // Auto-arrange repacks into overflow columns, so a 1x1
        // grid still accepts a second icon (reported overflow).
        let mut l = DesktopLayout::new(1, 1);
        l.set_mode(ArrangeMode::AutoArrange);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l.overflow_count(), 1);
        // Forged pub dimensions must not overflow distance math.
        let mut l = DesktopLayout::new(2, 2);
        l.cols = u32::MAX;
        l.rows = u32::MAX;
        let cell = l.nearest_free_cell(Cell {
            col: u32::MAX,
            row: u32::MAX,
        });
        assert!(cell.is_some());
        assert!(l.first_free_cell().is_some());
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }
    #[test]
    fn proof7_navigate_forged_dims_no_overflow() {
        let mut l = DesktopLayout::new(2, 2);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        // Forged pub dims must not let move_to place an icon at
        // the far corner (where navigate's score overflowed).
        l.cols = u32::MAX;
        l.rows = u32::MAX;
        assert!(l
            .move_to(
                "b",
                Cell {
                    col: u32::MAX - 1,
                    row: u32::MAX - 1
                }
            )
            .is_err());
        assert_eq!(l.navigate("a", NavDir::Down).as_deref(), Some("b"));
    }
    #[test]
    fn proof7_deserialize_auto_arrange_repacks_and_show_icons_strict() {
        // Persisted auto-arrange layout with scattered cells must
        // come back packed (mode owns placement), not stale.
        let text = "# crabby-desktop-layout v1\ngrid\t4\t2\nmode\tauto\nsort\tname\nshow_icons\t0\nicon\tb\t3\t1\nicon\ta\t2\t0\n";
        let l = DesktopLayout::deserialize(text);
        assert_eq!(l.mode, ArrangeMode::AutoArrange);
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 0, row: 1 }));
        assert!(!l.show_icons);
        // Garbage/missing show_icons value must not turn icons ON
        // when the file said off earlier / said nothing valid:
        // last valid value wins, invalid lines are ignored.
        let text2 = "show_icons\t0\nshow_icons\tgarbage\nshow_icons\nicon\ta\t0\t0\n";
        let l2 = DesktopLayout::deserialize(text2);
        assert!(!l2.show_icons, "garbage show_icons flipped icons on");
    }
    #[test]
    fn proof7_deserialize_junk_prefix_does_not_hide_icons() {
        let mut text = String::new();
        for _ in 0..(MAX_ICONS * 2 + 100) {
            text.push_str("junk line\n");
        }
        text.push_str("icon\treal\t0\t0\n");
        let l = DesktopLayout::deserialize(&text);
        assert_eq!(l.cell_of("real"), Some(Cell { col: 0, row: 0 }));
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_forged_dims_do_not_bypass_placement_bounds() {
        let mut l = DesktopLayout::new(4, 4);
        l.add(IconMeta {
            name: "a".into(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        })
        .unwrap();
        l.cols = u32::MAX;
        l.rows = u32::MAX;
        assert!(l
            .move_to(
                "a",
                Cell {
                    col: 1_000_000,
                    row: 1_000_000
                }
            )
            .is_err());
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }
    #[test]
    fn proof20_desktop_rename_repacks_auto_arrange() {
        let mut l = DesktopLayout::new(2, 2);
        l.set_mode(ArrangeMode::AutoArrange);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        l.rename("a", "z").unwrap();
        assert_eq!(l.cell_of("b"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(l.cell_of("z"), Some(Cell { col: 0, row: 1 }));
    }
}
