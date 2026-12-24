//! Multiplexer session / window / pane layout model with
//! tmux layout-string compatibility (Leap-9).
//!
//! `panes.rs` models exactly two panes with a draggable
//! divider — right for a first split, wrong for anyone who
//! lives in tmux/screen. This module is the general model
//! underneath a real multiplexer surface:
//!
//! - A pane tree (leaves and horizontal/vertical containers)
//!   with cell geometry, 1-cell borders, and proportional
//!   re-layout on resize.
//! - tmux layout strings (`<checksum>,80x24,0,0{40x24,0,0,1,
//!   39x24,41,0,2}`) parsed, checksum-verified, validated
//!   for tiling, and serialised back — so a layout can be
//!   imported from / exported to tmux verbatim.
//! - The five tmux preset layouts (even-horizontal,
//!   even-vertical, main-horizontal, main-vertical, tiled)
//!   solved for an arbitrary pane count and area, with
//!   honest refusal when the area cannot give every pane
//!   its minimum size.
//! - Structural operations as pure tree transforms: split,
//!   kill (with container collapse), swap, rotate, border
//!   resize, directional focus by geometry, hit-testing.
//! - A session model (named windows, active window/pane,
//!   zoom) with bounded counts and validated names.
//!
//! Everything is bounded (panes, depth, windows, name
//! length, input bytes) and nothing here spawns a shell: a
//! layout describes rectangles, the session layer owns PTYs.

/// Most panes in one window layout.
pub const MAX_PANES: usize = 64;
/// Deepest container nesting accepted.
pub const MAX_DEPTH: usize = 16;
/// Longest layout string accepted.
pub const MAX_LAYOUT_BYTES: usize = 16 * 1024;
/// Most windows in one session.
pub const MAX_WINDOWS: usize = 64;
/// Longest session/window name.
pub const MAX_NAME_CHARS: usize = 64;
/// Smallest pane dimension the solver will produce.
pub const MIN_PANE_CELLS: u16 = 2;
/// Largest grid dimension accepted (cells).
pub const MAX_CELLS: u16 = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub w: u16,
    pub h: u16,
    pub x: u16,
    pub y: u16,
}

impl Rect {
    pub fn new(w: u16, h: u16, x: u16, y: u16) -> Self {
        Self { w, h, x, y }
    }
    pub fn area(&self) -> u32 {
        self.w as u32 * self.h as u32
    }
    pub fn contains(&self, x: u16, y: u16) -> bool {
        x >= self.x
            && x < self.x.saturating_add(self.w)
            && y >= self.y
            && y < self.y.saturating_add(self.h)
    }
    fn right(&self) -> u32 {
        self.x as u32 + self.w as u32
    }
    fn bottom(&self) -> u32 {
        self.y as u32 + self.h as u32
    }
}

/// Container direction: `Horizontal` lays children side by
/// side (tmux `{…}`, a vertical divider); `Vertical` stacks
/// them (tmux `[…]`, a horizontal divider).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Horizontal,
    Vertical,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Node {
    Leaf {
        id: u32,
        rect: Rect,
    },
    Split {
        dir: Dir,
        rect: Rect,
        children: Vec<Node>,
    },
}

// Debug is counts/geometry only and iterative: derived
// Debug recursed on a forged deep tree (proof 17).
impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let rect = self.rect();
        f.debug_struct("Node")
            .field("panes", &self.leaf_count())
            .field("w", &rect.w)
            .field("h", &rect.h)
            .finish()
    }
}

impl Node {
    pub fn rect(&self) -> Rect {
        match self {
            Node::Leaf { rect, .. } => *rect,
            Node::Split { rect, .. } => *rect,
        }
    }

    fn rect_mut(&mut self) -> &mut Rect {
        match self {
            Node::Leaf { rect, .. } => rect,
            Node::Split { rect, .. } => rect,
        }
    }

    /// Leaf pane ids in layout order. A forged tree past
    /// the parser's pane/depth/children caps yields no
    /// ids (proof 16): collecting them recursed on
    /// nesting the parser would never emit, up to a
    /// stack-overflow abort.
    pub fn leaf_ids(&self) -> Vec<u32> {
        if !shape_ok(self) {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.collect_ids(&mut out);
        out
    }

    fn collect_ids(&self, out: &mut Vec<u32>) {
        match self {
            Node::Leaf { id, .. } => out.push(*id),
            Node::Split { children, .. } => {
                for child in children {
                    child.collect_ids(out);
                }
            }
        }
    }

    /// Leaf count, capped at `MAX_PANES + 1` as an
    /// over-cap sentinel. Iterative, so forged nesting
    /// cannot overflow the stack (proof 16).
    pub fn leaf_count(&self) -> usize {
        // Depth-bounded as well as count-bounded: a deep
        // single-child chain was traversed whole (twice per
        // summary) despite the depth cap (proof 17).
        let mut count = 0usize;
        let mut stack: Vec<(&Node, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                return MAX_PANES + 1;
            }
            match node {
                Node::Leaf { .. } => {
                    count += 1;
                    if count > MAX_PANES {
                        return MAX_PANES + 1;
                    }
                }
                Node::Split { children, .. } => {
                    if children.len() > MAX_PANES {
                        return MAX_PANES + 1;
                    }
                    stack.extend(children.iter().map(|c| (c, depth + 1)));
                }
            }
        }
        count
    }

    pub fn find(&self, id: u32) -> Option<Rect> {
        if !shape_ok(self) {
            return None;
        }
        match self {
            Node::Leaf { id: leaf, rect } => (*leaf == id).then_some(*rect),
            Node::Split { children, .. } => children.iter().find_map(|c| c.find(id)),
        }
    }

    /// Pane id at a cell, if any (borders hit nothing).
    pub fn pane_at(&self, x: u16, y: u16) -> Option<u32> {
        if !shape_ok(self) {
            return None;
        }
        match self {
            Node::Leaf { id, rect } => rect.contains(x, y).then_some(*id),
            Node::Split { children, .. } => children.iter().find_map(|c| c.pane_at(x, y)),
        }
    }
}

/// Parser shape invariants a forged tree bypasses: depth,
/// pane count, and split arity within caps. Iterative
/// with early refusal, so checking a hostile tree is
/// bounded work even when the tree is not (proof 16).
fn shape_ok(root: &Node) -> bool {
    let mut leaves = 0usize;
    let mut stack: Vec<(&Node, usize)> = vec![(root, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return false;
        }
        match node {
            Node::Leaf { .. } => {
                leaves += 1;
                if leaves > MAX_PANES {
                    return false;
                }
            }
            Node::Split { children, .. } => {
                if children.len() < 2 || children.len() > MAX_PANES {
                    return false;
                }
                stack.extend(children.iter().map(|c| (c, depth + 1)));
            }
        }
    }
    true
}

/// tmux layout checksum (layout-custom.c): rotate-right by
/// one through the carry, add each byte.
pub fn layout_checksum(body: &str) -> u16 {
    let mut csum: u16 = 0;
    for byte in body.bytes() {
        csum = (csum >> 1) + ((csum & 1) << 15);
        csum = csum.wrapping_add(byte as u16);
    }
    csum
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    panes: usize,
    next_auto_id: u32,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn eat(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!(
                "expected '{}' at offset {}",
                byte as char, self.pos
            ))
        }
    }
    fn number(&mut self) -> Result<u32, String> {
        let start = self.pos;
        // Canonical decimal only: tmux never emits leading
        // zeros, and alternate spellings smuggle geometry
        // past stricter readers (proof 12).
        if self.peek() == Some(b'0')
            && self
                .bytes
                .get(self.pos + 1)
                .is_some_and(|b| b.is_ascii_digit())
        {
            return Err(format!("non-canonical number at offset {start}"));
        }
        let mut value: u32 = 0;
        while let Some(b) = self.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as u32))
                .ok_or_else(|| "number overflow in layout".to_string())?;
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected number at offset {start}"));
        }
        Ok(value)
    }
    fn cells(&mut self) -> Result<u16, String> {
        let value = self.number()?;
        if value == 0 || value > MAX_CELLS as u32 {
            return Err(format!("cell dimension {value} out of range"));
        }
        Ok(value as u16)
    }
    fn coord(&mut self) -> Result<u16, String> {
        let value = self.number()?;
        if value > MAX_CELLS as u32 {
            return Err(format!("coordinate {value} out of range"));
        }
        Ok(value as u16)
    }

    fn node(&mut self, depth: usize) -> Result<Node, String> {
        if depth > MAX_DEPTH {
            return Err(format!("layout nesting deeper than {MAX_DEPTH}"));
        }
        let w = self.cells()?;
        self.eat(b'x')?;
        let h = self.cells()?;
        self.eat(b',')?;
        let x = self.coord()?;
        self.eat(b',')?;
        let y = self.coord()?;
        let rect = Rect::new(w, h, x, y);
        match self.peek() {
            Some(b'{') | Some(b'[') => {
                let open = self.peek().unwrap_or(b'{');
                let dir = if open == b'{' {
                    Dir::Horizontal
                } else {
                    Dir::Vertical
                };
                let close = if open == b'{' { b'}' } else { b']' };
                self.pos += 1;
                let mut children = Vec::new();
                loop {
                    children.push(self.node(depth + 1)?);
                    if self.peek() == Some(b',') {
                        // Ambiguity: a comma separates children,
                        // but a leaf's pane id also follows a
                        // comma — that was consumed inside the
                        // child parse, so here it is a separator.
                        self.pos += 1;
                        continue;
                    }
                    break;
                }
                self.eat(close)?;
                if children.len() < 2 {
                    return Err("container with fewer than two children".into());
                }
                Ok(Node::Split {
                    dir,
                    rect,
                    children,
                })
            }
            _ => {
                self.panes += 1;
                if self.panes > MAX_PANES {
                    return Err(format!("more than {MAX_PANES} panes"));
                }
                // Optional `,pane_id`: present when a comma is
                // followed by digits and then a separator/end.
                // Look ahead without consuming on failure.
                let id = if self.peek() == Some(b',') {
                    let save = self.pos;
                    self.pos += 1;
                    match self.number() {
                        Ok(id)
                            if matches!(
                                self.peek(),
                                None | Some(b',') | Some(b'}') | Some(b']')
                            ) =>
                        {
                            id
                        }
                        _ => {
                            self.pos = save;
                            self.auto_id()
                        }
                    }
                } else {
                    self.auto_id()
                };
                Ok(Node::Leaf { id, rect })
            }
        }
    }

    fn auto_id(&mut self) -> u32 {
        let id = self.next_auto_id;
        self.next_auto_id += 1;
        id
    }
}

/// Parse a tmux layout string, with or without the leading
/// `checksum,`. A present-but-wrong checksum is an error:
/// the string was truncated or hand-edited, and guessing at
/// geometry is how panes overlap.
pub fn parse_layout(text: &str) -> Result<Node, String> {
    // No trimming: surrounding whitespace is not a layout
    // tmux emitted (proof 12).
    let text = text;
    if text.len() > MAX_LAYOUT_BYTES {
        return Err(format!("layout string over {MAX_LAYOUT_BYTES} bytes"));
    }
    let body = match text.split_once(',') {
        Some((head, rest))
            if head.len() == 4
                && head
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)) =>
        {
            let claimed =
                u16::from_str_radix(head, 16).map_err(|_| "bad layout checksum".to_string())?;
            let actual = layout_checksum(rest);
            if claimed != actual {
                return Err(format!(
                    "layout checksum mismatch: claimed {claimed:04x}, computed {actual:04x}"
                ));
            }
            rest
        }
        _ => text,
    };
    let mut parser = Parser {
        bytes: body.as_bytes(),
        pos: 0,
        panes: 0,
        next_auto_id: 0,
    };
    let node = parser.node(0)?;
    if parser.pos != body.len() {
        return Err(format!("trailing bytes at offset {}", parser.pos));
    }
    // Duplicate pane ids would make every later operation
    // ambiguous.
    let mut ids = node.leaf_ids();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err("duplicate pane id in layout".into());
    }
    validate_tiling(&node)?;
    Ok(node)
}

/// Children must tile their container exactly: same cross
/// size, 1-cell borders, no gaps, no overlaps, in order.
pub fn validate_tiling(node: &Node) -> Result<(), String> {
    validate_tiling_at(node, 0)?;
    // Parser invariants a forged tree bypasses: pane cap
    // and unique ids (proof 14). Depth is already bounded
    // by validate_tiling_at, so collecting ids is safe.
    if node.leaf_count() > MAX_PANES {
        return Err(format!("more than {MAX_PANES} panes"));
    }
    let mut ids = node.leaf_ids();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err("duplicate pane id in layout".into());
    }
    Ok(())
}

fn validate_tiling_at(node: &Node, depth: usize) -> Result<(), String> {
    // Forged trees bypass the parser's depth/children caps:
    // refuse empty/single-child splits (which underflowed
    // the cursor arithmetic) and unbounded nesting.
    if depth > MAX_DEPTH {
        return Err("layout nested too deeply".into());
    }
    // Every rect (leaf or container) is inside the
    // parser's domain: non-zero, capped dimensions and
    // origin (proof 14).
    let rect = node.rect();
    if rect.w == 0
        || rect.h == 0
        || rect.w > MAX_CELLS
        || rect.h > MAX_CELLS
        || rect.x > MAX_CELLS
        || rect.y > MAX_CELLS
    {
        return Err("pane rect out of range".into());
    }
    if let Node::Split { children, .. } = node {
        if children.len() < 2 {
            return Err("split must have at least two children".into());
        }
        if children.len() > MAX_PANES {
            return Err(format!("more than {MAX_PANES} panes"));
        }
    }
    if let Node::Split {
        dir,
        rect,
        children,
    } = node
    {
        let mut cursor = match dir {
            Dir::Horizontal => rect.x as u32,
            Dir::Vertical => rect.y as u32,
        };
        for (i, child) in children.iter().enumerate() {
            let cr = child.rect();
            match dir {
                Dir::Horizontal => {
                    if cr.y != rect.y || cr.h != rect.h {
                        return Err(format!("child {i} does not span container height"));
                    }
                    if cr.x as u32 != cursor {
                        return Err(format!("child {i} starts at x={} expected {cursor}", cr.x));
                    }
                    cursor = cr.right() + 1; // border
                }
                Dir::Vertical => {
                    if cr.x != rect.x || cr.w != rect.w {
                        return Err(format!("child {i} does not span container width"));
                    }
                    if cr.y as u32 != cursor {
                        return Err(format!("child {i} starts at y={} expected {cursor}", cr.y));
                    }
                    cursor = cr.bottom() + 1;
                }
            }
            validate_tiling_at(child, depth + 1)?;
        }
        let end = cursor - 1;
        let expected = match dir {
            Dir::Horizontal => rect.right(),
            Dir::Vertical => rect.bottom(),
        };
        if end != expected {
            return Err(format!(
                "children end at {end}, container ends at {expected}"
            ));
        }
    }
    Ok(())
}

fn write_node(node: &Node, out: &mut String) {
    let r = node.rect();
    out.push_str(&format!("{}x{},{},{}", r.w, r.h, r.x, r.y));
    match node {
        Node::Leaf { id, .. } => out.push_str(&format!(",{id}")),
        Node::Split { dir, children, .. } => {
            out.push(match dir {
                Dir::Horizontal => '{',
                Dir::Vertical => '[',
            });
            for (i, child) in children.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_node(child, out);
            }
            out.push(match dir {
                Dir::Horizontal => '}',
                Dir::Vertical => ']',
            });
        }
    }
}

/// Serialise with tmux checksum prefix. A tree that
/// fails tiling/shape validation serialises to empty
/// (proof 16): writing it recursed on forged nesting
/// and minted a layout string no parser would accept
/// back.
pub fn serialize_layout(node: &Node) -> String {
    if validate_tiling(node).is_err() {
        return String::new();
    }
    let mut body = String::new();
    write_node(node, &mut body);
    format!("{:04x},{}", layout_checksum(&body), body)
}

/// Distribute `available` cells among `weights` (each at
/// least 1), remainder to the earliest children. Returns
/// `None` when there is not even one cell per child.
fn distribute(available: u32, weights: &[u32]) -> Option<Vec<u16>> {
    let n = weights.len() as u32;
    if available < n || n == 0 {
        return None;
    }
    let total: u32 = weights.iter().map(|w| (*w).max(1)).sum();
    let mut sizes: Vec<u32> = weights
        .iter()
        .map(|w| (available * (*w).max(1) / total).max(1))
        .collect();
    // Fix rounding drift against the largest child so the
    // sum is exact and no child drops below one cell.
    loop {
        let sum: u32 = sizes.iter().sum();
        if sum == available {
            break;
        }
        // First-largest, so remainder cells land on the
        // earliest panes the way tmux distributes them
        // (max_by_key would pick the last of equals).
        let mut idx = 0;
        for (i, size) in sizes.iter().enumerate() {
            if *size > sizes[idx] {
                idx = i;
            }
        }
        if sum < available {
            sizes[idx] += available - sum;
        } else {
            let excess = sum - available;
            if sizes[idx] > excess && sizes[idx] - excess >= 1 {
                sizes[idx] -= excess;
            } else {
                // Shave one cell from the largest >1 child.
                match sizes.iter().rposition(|s| *s > 1) {
                    Some(i) => sizes[i] -= 1,
                    None => return None,
                }
            }
        }
    }
    Some(sizes.iter().map(|s| *s as u16).collect())
}

/// Re-assign geometry inside `rect`, keeping each child's
/// proportional share along its container axis. This is the
/// resize path: structure and ratios survive, cells change.
pub fn relayout(node: &mut Node, rect: Rect) -> Result<(), String> {
    // A shallow non-tiling forged tree (gap/overlap) was
    // relaid out into a plausible layout; refuse the
    // shape the parser would reject (proof16 supplement).
    validate_tiling(node)?;
    // Origin is part of the parser domain too: a target at
    // x=60000 produced a tree validate_tiling itself
    // rejects, reported Ok (proof 18).
    if rect.w == 0
        || rect.h == 0
        || rect.w > MAX_CELLS
        || rect.h > MAX_CELLS
        || rect.x > MAX_CELLS
        || rect.y > MAX_CELLS
    {
        return Err("layout area out of range".into());
    }
    // Atomic: a failed relayout left the tree half-moved.
    let mut next = node.clone();
    relayout_inner(&mut next, rect)?;
    validate_tiling(&next)?;
    *node = next;
    Ok(())
}

fn relayout_inner(node: &mut Node, rect: Rect) -> Result<(), String> {
    match node {
        Node::Leaf { rect: r, .. } => {
            *r = rect;
            Ok(())
        }
        Node::Split {
            dir,
            rect: r,
            children,
        } => {
            *r = rect;
            let borders = children.len().saturating_sub(1) as u32;
            let (axis_total, weights): (u32, Vec<u32>) = match dir {
                Dir::Horizontal => (
                    rect.w as u32,
                    children.iter().map(|c| c.rect().w as u32).collect(),
                ),
                Dir::Vertical => (
                    rect.h as u32,
                    children.iter().map(|c| c.rect().h as u32).collect(),
                ),
            };
            let available = axis_total
                .checked_sub(borders)
                .ok_or_else(|| "area too small for borders".to_string())?;
            let sizes = distribute(available, &weights)
                .ok_or_else(|| "area too small for pane count".to_string())?;
            let mut cursor = match dir {
                Dir::Horizontal => rect.x,
                Dir::Vertical => rect.y,
            };
            for (child, size) in children.iter_mut().zip(sizes) {
                let child_rect = match dir {
                    Dir::Horizontal => Rect::new(size, rect.h, cursor, rect.y),
                    Dir::Vertical => Rect::new(rect.w, size, rect.x, cursor),
                };
                cursor = cursor.saturating_add(size).saturating_add(1);
                relayout_inner(child, child_rect)?;
            }
            Ok(())
        }
    }
}

/// The five tmux preset layouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    EvenHorizontal,
    EvenVertical,
    MainHorizontal,
    MainVertical,
    Tiled,
}

impl Preset {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "even-horizontal" => Some(Self::EvenHorizontal),
            "even-vertical" => Some(Self::EvenVertical),
            "main-horizontal" => Some(Self::MainHorizontal),
            "main-vertical" => Some(Self::MainVertical),
            "tiled" => Some(Self::Tiled),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Self::EvenHorizontal => "even-horizontal",
            Self::EvenVertical => "even-vertical",
            Self::MainHorizontal => "main-horizontal",
            Self::MainVertical => "main-vertical",
            Self::Tiled => "tiled",
        }
    }
}

fn leaf(id: u32) -> Node {
    Node::Leaf {
        id,
        rect: Rect::new(1, 1, 0, 0),
    }
}

fn split(dir: Dir, children: Vec<Node>) -> Node {
    Node::Split {
        dir,
        rect: Rect::new(1, 1, 0, 0),
        children,
    }
}

/// Build a preset layout for `ids` inside `area`.
/// `main_cells` sizes the main pane for main-* presets
/// (0 = tmux-ish default of ~60% of the axis).
pub fn preset_layout(
    preset: Preset,
    ids: &[u32],
    area: Rect,
    main_cells: u16,
) -> Result<Node, String> {
    if ids.is_empty() {
        return Err("preset layout needs at least one pane".into());
    }
    if ids.len() > MAX_PANES {
        return Err(format!("more than {MAX_PANES} panes"));
    }
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err("duplicate pane id".into());
    }
    if area.w < MIN_PANE_CELLS || area.h < MIN_PANE_CELLS {
        return Err("area smaller than one minimum pane".into());
    }
    // Area past the parser's cell/coordinate domain planned
    // a layout no parser would accept back (proof 18).
    // Edge sums, not just fields (proof24): x=4096 with
    // w=4096 passed field checks and children landed past
    // MAX_CELLS in a tree validate_tiling rejects.
    if area.w > MAX_CELLS
        || area.h > MAX_CELLS
        || u32::from(area.x) + u32::from(area.w) > u32::from(MAX_CELLS)
        || u32::from(area.y) + u32::from(area.h) > u32::from(MAX_CELLS)
    {
        return Err("layout area out of range".into());
    }
    // main_cells is honoured exactly or refused: past the
    // axis it silently became "almost everything", and on
    // non-main presets it was silently ignored (proof 18).
    let main_axis = match preset {
        Preset::MainHorizontal => Some(area.h),
        Preset::MainVertical => Some(area.w),
        _ => None,
    };
    match main_axis {
        Some(axis) if main_cells != 0 => {
            if main_cells < MIN_PANE_CELLS
                || u32::from(main_cells) + 1 + u32::from(MIN_PANE_CELLS) > u32::from(axis)
            {
                return Err("main pane size out of range for the area".into());
            }
        }
        None if main_cells != 0 => {
            return Err("main_cells only applies to main-* presets".into());
        }
        _ => {}
    }
    let n = ids.len();
    let tree = if n == 1 {
        leaf(ids[0])
    } else {
        match preset {
            Preset::EvenHorizontal => {
                split(Dir::Horizontal, ids.iter().map(|i| leaf(*i)).collect())
            }
            Preset::EvenVertical => split(Dir::Vertical, ids.iter().map(|i| leaf(*i)).collect()),
            // n == 2: the secondary container is one pane;
            // a single-child split fails validate_tiling
            // and serialises to "" (proof23).
            Preset::MainHorizontal if n == 2 => {
                split(Dir::Vertical, vec![leaf(ids[0]), leaf(ids[1])])
            }
            Preset::MainVertical if n == 2 => {
                split(Dir::Horizontal, vec![leaf(ids[0]), leaf(ids[1])])
            }
            Preset::MainHorizontal => split(
                Dir::Vertical,
                vec![
                    leaf(ids[0]),
                    split(Dir::Horizontal, ids[1..].iter().map(|i| leaf(*i)).collect()),
                ],
            ),
            Preset::MainVertical => split(
                Dir::Horizontal,
                vec![
                    leaf(ids[0]),
                    split(Dir::Vertical, ids[1..].iter().map(|i| leaf(*i)).collect()),
                ],
            ),
            Preset::Tiled => {
                // As square as possible: cols = ceil(sqrt(n)),
                // rows filled left-to-right, last row may be
                // short (its panes stretch via relayout).
                let cols = (n as f64).sqrt().ceil() as usize;
                let rows: Vec<Node> = ids
                    .chunks(cols)
                    .map(|chunk| {
                        if chunk.len() == 1 {
                            leaf(chunk[0])
                        } else {
                            split(Dir::Horizontal, chunk.iter().map(|i| leaf(*i)).collect())
                        }
                    })
                    .collect();
                if rows.len() == 1 {
                    rows.into_iter().next().unwrap_or_else(|| leaf(ids[0]))
                } else {
                    split(Dir::Vertical, rows)
                }
            }
        }
    };
    // Seed weights: equal, except main pane gets main_cells
    // share so relayout's proportional pass honours it.
    let mut tree = tree;
    seed_weights(&mut tree, preset, area, main_cells);
    relayout_inner(&mut tree, area)?;
    // Minimum-size honesty: a solved layout where some pane
    // is a sliver is a refusal, not a surprise.
    for id in ids {
        if let Some(r) = tree.find(*id) {
            if r.w < MIN_PANE_CELLS || r.h < MIN_PANE_CELLS {
                return Err(format!(
                    "{} layout in {}x{} leaves pane {id} at {}x{} (minimum {MIN_PANE_CELLS})",
                    preset.name(),
                    area.w,
                    area.h,
                    r.w,
                    r.h
                ));
            }
        }
    }
    Ok(tree)
}

fn seed_weights(node: &mut Node, preset: Preset, area: Rect, main_cells: u16) {
    // Give every leaf a 10x10 weight, then inflate the main
    // pane along the main axis so proportional distribution
    // lands near the requested main size.
    fn seed(node: &mut Node) {
        match node {
            Node::Leaf { rect, .. } => *rect = Rect::new(10, 10, 0, 0),
            Node::Split { rect, children, .. } => {
                *rect = Rect::new(10, 10, 0, 0);
                for child in children {
                    seed(child);
                }
            }
        }
    }
    seed(node);
    let main = match preset {
        Preset::MainHorizontal => Some((Dir::Vertical, area.h)),
        Preset::MainVertical => Some((Dir::Horizontal, area.w)),
        _ => None,
    };
    if let (Some((axis, total)), Node::Split { children, .. }) = (main, node) {
        if children.len() == 2 {
            let want = if main_cells == 0 {
                (total as u32 * 3 / 5).max(1)
            } else {
                main_cells as u32
            };
            let rest = (total as u32).saturating_sub(want).saturating_sub(1).max(1);
            // Weights are relative: main=want, rest=rest.
            for (child, weight) in children.iter_mut().zip([want, rest]) {
                let r = child.rect_mut();
                match axis {
                    Dir::Vertical => r.h = weight.min(u16::MAX as u32) as u16,
                    Dir::Horizontal => r.w = weight.min(u16::MAX as u32) as u16,
                }
            }
        }
    }
}

/// Split pane `target` in `dir`, giving the new pane
/// `percent` (5..=95) of the target's axis. Same-direction
/// parents absorb the new child (tmux flattening) instead of
/// nesting a redundant container.
pub fn split_pane(
    root: &mut Node,
    target: u32,
    dir: Dir,
    new_id: u32,
    percent: u16,
) -> Result<(), String> {
    validate_tiling(root)?;
    if root.leaf_count() >= MAX_PANES {
        return Err(format!("pane cap ({MAX_PANES}) reached"));
    }
    if root.find(new_id).is_some() {
        return Err(format!("pane id {new_id} already exists"));
    }
    if !(5..=95).contains(&percent) {
        return Err("split percent must be 5..=95".into());
    }
    let area = root.rect();
    // Atomic, and minimum-size honest (proof 18): splitting
    // a 3-cell pane minted 1-cell panes as Ok, and a failed
    // relayout left the split half-applied.
    let mut next = root.clone();
    if !split_in(&mut next, target, dir, new_id, percent, None) {
        return Err(format!("no pane {target}"));
    }
    relayout_inner(&mut next, area)?;
    validate_tiling(&next)?;
    for id in [target, new_id] {
        let r = next.find(id).ok_or("split lost a pane")?;
        let axis = match dir {
            Dir::Horizontal => r.w,
            Dir::Vertical => r.h,
        };
        if axis < MIN_PANE_CELLS {
            return Err(format!(
                "split leaves pane {id} at {axis} cells (minimum {MIN_PANE_CELLS})"
            ));
        }
    }
    *root = next;
    Ok(())
}

fn split_in(
    node: &mut Node,
    target: u32,
    dir: Dir,
    new_id: u32,
    percent: u16,
    parent_dir: Option<Dir>,
) -> bool {
    match node {
        Node::Leaf { id, rect } if *id == target => {
            let old = *rect;
            let (keep, fresh) = match dir {
                Dir::Horizontal => {
                    let fresh_w = ((old.w as u32 * percent as u32) / 100).max(1) as u16;
                    (
                        Rect::new(old.w.saturating_sub(fresh_w).max(1), old.h, old.x, old.y),
                        Rect::new(fresh_w, old.h, 0, 0),
                    )
                }
                Dir::Vertical => {
                    let fresh_h = ((old.h as u32 * percent as u32) / 100).max(1) as u16;
                    (
                        Rect::new(old.w, old.h.saturating_sub(fresh_h).max(1), old.x, old.y),
                        Rect::new(old.w, fresh_h, 0, 0),
                    )
                }
            };
            let _ = parent_dir;
            *node = Node::Split {
                dir,
                rect: old,
                children: vec![
                    Node::Leaf {
                        id: target,
                        rect: keep,
                    },
                    Node::Leaf {
                        id: new_id,
                        rect: fresh,
                    },
                ],
            };
            true
        }
        Node::Split {
            dir: node_dir,
            children,
            ..
        } => {
            // Flatten: splitting a direct leaf child along the
            // container's own axis inserts a sibling.
            if *node_dir == dir {
                if let Some(pos) = children
                    .iter()
                    .position(|c| matches!(c, Node::Leaf { id, .. } if *id == target))
                {
                    let old = children[pos].rect();
                    let fresh_size = match dir {
                        Dir::Horizontal => ((old.w as u32 * percent as u32) / 100).max(1) as u16,
                        Dir::Vertical => ((old.h as u32 * percent as u32) / 100).max(1) as u16,
                    };
                    {
                        let r = children[pos].rect_mut();
                        match dir {
                            Dir::Horizontal => r.w = r.w.saturating_sub(fresh_size).max(1),
                            Dir::Vertical => r.h = r.h.saturating_sub(fresh_size).max(1),
                        }
                    }
                    let fresh_rect = match dir {
                        Dir::Horizontal => Rect::new(fresh_size, old.h, 0, 0),
                        Dir::Vertical => Rect::new(old.w, fresh_size, 0, 0),
                    };
                    children.insert(
                        pos + 1,
                        Node::Leaf {
                            id: new_id,
                            rect: fresh_rect,
                        },
                    );
                    return true;
                }
            }
            let nd = *node_dir;
            children
                .iter_mut()
                .any(|c| split_in(c, target, dir, new_id, percent, Some(nd)))
        }
        _ => false,
    }
}

/// Remove a pane; containers left with one child collapse.
/// Killing the last pane is refused (a window with no panes
/// is a closed window — the session layer decides that).
pub fn kill_pane(root: &mut Node, target: u32) -> Result<(), String> {
    validate_tiling(root)?;
    if root.leaf_count() <= 1 {
        return Err("cannot kill the last pane".into());
    }
    if root.find(target).is_none() {
        return Err(format!("no pane {target}"));
    }
    let area = root.rect();
    fn remove(node: &mut Node, target: u32) -> bool {
        if let Node::Split { children, .. } = node {
            if let Some(pos) = children
                .iter()
                .position(|c| matches!(c, Node::Leaf { id, .. } if *id == target))
            {
                children.remove(pos);
                return true;
            }
            return children.iter_mut().any(|c| remove(c, target));
        }
        false
    }
    fn collapse(node: &mut Node) {
        if let Node::Split { children, .. } = node {
            for child in children.iter_mut() {
                collapse(child);
            }
        }
        let single = match node {
            Node::Split { children, .. } if children.len() == 1 => Some(children.remove(0)),
            _ => None,
        };
        if let Some(child) = single {
            *node = child;
        }
    }
    let mut next = root.clone();
    remove(&mut next, target);
    collapse(&mut next);
    relayout_inner(&mut next, area)?;
    validate_tiling(&next)?;
    // Minimum-aware relayout (proof 19): distribute()
    // floors at 1 cell, so a kill could certify a
    // sub-minimum layout split/preset/resize would never
    // mint. Redistribute once with minimums enforced by
    // refusing if any leaf is still sub-minimum after a
    // minimum-aware pass.
    if !leaves_meet_minimum(&next) {
        relayout_minimum(&mut next, area)?;
        validate_tiling(&next)?;
        if !leaves_meet_minimum(&next) {
            return Err("kill would leave a sub-minimum pane".into());
        }
    }
    *root = next;
    Ok(())
}

fn leaves_meet_minimum(node: &Node) -> bool {
    match node {
        Node::Leaf { rect, .. } => rect.w >= MIN_PANE_CELLS && rect.h >= MIN_PANE_CELLS,
        Node::Split { children, .. } => children.iter().all(leaves_meet_minimum),
    }
}

/// Relayout distributing each axis with a MIN_PANE_CELLS
/// floor per child (proportional above the floor).
fn relayout_minimum(node: &mut Node, rect: Rect) -> Result<(), String> {
    match node {
        Node::Leaf { rect: r, .. } => {
            *r = rect;
            Ok(())
        }
        Node::Split {
            dir,
            rect: container,
            children,
        } => {
            *container = rect;
            let n = children.len() as u32;
            let axis = match dir {
                Dir::Horizontal => rect.w as u32,
                Dir::Vertical => rect.h as u32,
            };
            let borders = n.saturating_sub(1);
            let available = axis.checked_sub(borders).ok_or("area too small")?;
            if available < n * MIN_PANE_CELLS as u32 {
                return Err("area too small for minimum panes".into());
            }
            let weights: Vec<u32> = children
                .iter()
                .map(|c| match dir {
                    Dir::Horizontal => c.rect().w as u32,
                    Dir::Vertical => c.rect().h as u32,
                })
                .collect();
            // Floor first, distribute the remainder by weight.
            let extra = available - n * MIN_PANE_CELLS as u32;
            let total: u32 = weights.iter().sum::<u32>().max(1);
            let mut sizes: Vec<u32> = weights
                .iter()
                .map(|w| MIN_PANE_CELLS as u32 + extra * w / total)
                .collect();
            let mut drift = available as i64 - sizes.iter().sum::<u32>() as i64;
            let mut idx = 0usize;
            while drift != 0 {
                let slot = idx % sizes.len();
                if drift > 0 {
                    sizes[slot] += 1;
                    drift -= 1;
                } else if sizes[slot] > MIN_PANE_CELLS as u32 {
                    sizes[slot] -= 1;
                    drift += 1;
                }
                idx += 1;
                if idx > 100_000 {
                    return Err("relayout did not converge".into());
                }
            }
            let mut cursor = match dir {
                Dir::Horizontal => rect.x as u32,
                Dir::Vertical => rect.y as u32,
            };
            for (child, size) in children.iter_mut().zip(sizes) {
                let child_rect = match dir {
                    Dir::Horizontal => Rect::new(size as u16, rect.h, cursor as u16, rect.y),
                    Dir::Vertical => Rect::new(rect.w, size as u16, rect.x, cursor as u16),
                };
                relayout_minimum(child, child_rect)?;
                cursor += size + 1;
            }
            Ok(())
        }
    }
}

/// Swap two panes' positions (ids move, geometry stays).
pub fn swap_panes(root: &mut Node, a: u32, b: u32) -> Result<(), String> {
    validate_tiling(root)?;
    // Swapping into a sub-minimum slot certifies a layout
    // the other ops refuse to mint (proof 19).
    if let (Some(ra), Some(rb)) = (root.find(a), root.find(b)) {
        if ra.w < MIN_PANE_CELLS
            || ra.h < MIN_PANE_CELLS
            || rb.w < MIN_PANE_CELLS
            || rb.h < MIN_PANE_CELLS
        {
            return Err("swap involves a sub-minimum pane".into());
        }
    }
    if root.find(a).is_none() || root.find(b).is_none() {
        return Err("swap needs two existing panes".into());
    }
    if a == b {
        return Ok(());
    }
    fn rename(node: &mut Node, from: u32, to: u32) {
        match node {
            Node::Leaf { id, .. } if *id == from => *id = to,
            Node::Split { children, .. } => {
                for child in children {
                    rename(child, from, to);
                }
            }
            _ => {}
        }
    }
    // u32::MAX sentinel: ids are bounded by MAX_PANES count
    // but values are caller-chosen; ensure sentinel is free.
    if root.find(u32::MAX).is_some() {
        return Err("pane id space exhausted".into());
    }
    rename(root, a, u32::MAX);
    rename(root, b, a);
    rename(root, u32::MAX, b);
    Ok(())
}

/// Rotate pane ids one position through layout order
/// (tmux `rotate-window`): geometry fixed, contents move.
pub fn rotate_panes(root: &mut Node, forward: bool) {
    if validate_tiling(root).is_err() {
        return;
    }
    let ids = root.leaf_ids();
    if ids.len() < 2 {
        return;
    }
    let mut rotated = ids.clone();
    if forward {
        rotated.rotate_right(1);
    } else {
        rotated.rotate_left(1);
    }
    fn assign(node: &mut Node, ids: &[u32], idx: &mut usize) {
        match node {
            Node::Leaf { id, .. } => {
                *id = ids[*idx];
                *idx += 1;
            }
            Node::Split { children, .. } => {
                for child in children {
                    assign(child, ids, idx);
                }
            }
        }
    }
    assign(root, &rotated, &mut 0);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusDir {
    Left,
    Right,
    Up,
    Down,
}

/// Directional focus: the neighbouring pane whose edge faces
/// `from` with the best overlap, then shortest gap. Pure
/// geometry, so it behaves the same however the tree was
/// built.
pub fn focus_neighbour(root: &Node, from: u32, dir: FocusDir) -> Option<u32> {
    if validate_tiling(root).is_err() {
        return None;
    }
    let origin = root.find(from)?;
    let mut best: Option<(i64, u32)> = None;
    for id in root.leaf_ids() {
        if id == from {
            continue;
        }
        let r = root.find(id)?;
        let (gap, overlap) = match dir {
            FocusDir::Right => (
                r.x as i64 - origin.right() as i64,
                overlap(origin.y, origin.h, r.y, r.h),
            ),
            FocusDir::Left => (
                origin.x as i64 - r.right() as i64,
                overlap(origin.y, origin.h, r.y, r.h),
            ),
            FocusDir::Down => (
                r.y as i64 - origin.bottom() as i64,
                overlap(origin.x, origin.w, r.x, r.w),
            ),
            FocusDir::Up => (
                origin.y as i64 - r.bottom() as i64,
                overlap(origin.x, origin.w, r.x, r.w),
            ),
        };
        if gap < 0 || overlap <= 0 {
            continue;
        }
        // Prefer more overlap, then smaller gap.
        let score = gap * 4096 - overlap;
        if best.map(|(s, _)| score < s).unwrap_or(true) {
            best = Some((score, id));
        }
    }
    best.map(|(_, id)| id)
}

fn overlap(a_start: u16, a_len: u16, b_start: u16, b_len: u16) -> i64 {
    let start = (a_start as i64).max(b_start as i64);
    let end = (a_start as i64 + a_len as i64).min(b_start as i64 + b_len as i64);
    (end - start).max(0)
}

/// Move the border beside `target` by `delta` cells
/// (positive grows the pane toward `dir`). Walks ancestors
/// for the first container on that axis with a neighbour.
pub fn resize_pane(root: &mut Node, target: u32, dir: FocusDir, delta: i32) -> Result<(), String> {
    validate_tiling(root)?;
    if delta == 0 {
        return Ok(());
    }
    if root.find(target).is_none() {
        return Err(format!("no pane {target}"));
    }
    let area = root.rect();
    let axis_size = |rect: Rect| match dir {
        FocusDir::Left | FocusDir::Right => rect.w as i32,
        FocusDir::Up | FocusDir::Down => rect.h as i32,
    };
    let before = axis_size(root.find(target).unwrap());
    let before_leaves: Vec<(u32, Rect)> = root
        .leaf_ids()
        .into_iter()
        .filter_map(|id| root.find(id).map(|r| (id, r)))
        .collect();
    // proof21: try each ancestor border on the path, deepest
    // first. The deepest border may only move partially
    // (neighbour slack) while an ancestor border moves the
    // target by exactly delta; proof20 refused outright
    // instead of falling back.
    fn collect_depths(node: &Node, target: u32, depth: usize, out: &mut Vec<usize>) {
        if let Node::Split { children, .. } = node {
            if node.find(target).is_some() {
                out.push(depth);
                for child in children {
                    collect_depths(child, target, depth + 1, out);
                }
            }
        }
    }
    let mut depths = Vec::new();
    collect_depths(root, target, 0, &mut depths);
    let mut last_error = "no border to move in that direction".to_string();
    for handle_depth in depths.iter().rev() {
        let mut next = root.clone();
        if !resize_in(&mut next, target, dir, delta, 0, *handle_depth) {
            continue;
        }
        if let Err(e) = relayout_inner(&mut next, area) {
            last_error = e;
            continue;
        }
        if let Err(e) = validate_tiling(&next) {
            last_error = e;
            continue;
        }
        // Partial-delta honesty (proof 20): refuse unless the
        // target leaf moved by exactly `delta`, and no leaf
        // that met the minimum fell below it.
        let after = next.find(target).map(axis_size).unwrap_or(before);
        if after - before != delta {
            last_error = format!("border can move {} cells, not {delta}", after - before);
            continue;
        }
        let mut below_min = None;
        for (id, rect) in &before_leaves {
            if rect.w >= MIN_PANE_CELLS && rect.h >= MIN_PANE_CELLS {
                if let Some(now) = next.find(*id) {
                    if now.w < MIN_PANE_CELLS || now.h < MIN_PANE_CELLS {
                        below_min = Some(*id);
                        break;
                    }
                }
            }
        }
        if let Some(id) = below_min {
            last_error =
                format!("resize would leave pane {id} below the {MIN_PANE_CELLS}-cell minimum");
            continue;
        }
        *root = next;
        return Ok(());
    }
    Err(last_error)
}

fn resize_in(
    node: &mut Node,
    target: u32,
    dir: FocusDir,
    delta: i32,
    depth: usize,
    handle_depth: usize,
) -> bool {
    let Node::Split {
        dir: node_dir,
        children,
        ..
    } = node
    else {
        return false;
    };
    let node_dir = *node_dir;
    if depth != handle_depth {
        for child in children.iter_mut() {
            if child.find(target).is_some()
                && resize_in(child, target, dir, delta, depth + 1, handle_depth)
            {
                return true;
            }
        }
        return false;
    }
    let axis_matches = matches!(
        (node_dir, dir),
        (Dir::Horizontal, FocusDir::Left | FocusDir::Right)
            | (Dir::Vertical, FocusDir::Up | FocusDir::Down)
    );
    if !axis_matches {
        return false;
    }
    let Some(pos) = children.iter().position(|c| c.find(target).is_some()) else {
        return false;
    };
    let neighbour = match dir {
        FocusDir::Right | FocusDir::Down => pos + 1,
        FocusDir::Left | FocusDir::Up => match pos.checked_sub(1) {
            Some(p) => p,
            None => return false,
        },
    };
    if neighbour >= children.len() {
        return false;
    }
    // Grow target's child by delta, shrink the neighbour,
    // both floored at MIN_PANE_CELLS along the axis.
    let size_of = |n: &Node| match node_dir {
        Dir::Horizontal => n.rect().w as i32,
        Dir::Vertical => n.rect().h as i32,
    };
    let mine = size_of(&children[pos]);
    let theirs = size_of(&children[neighbour]);
    let applied = delta
        .min(theirs - MIN_PANE_CELLS as i32)
        .max(-(mine - MIN_PANE_CELLS as i32));
    if applied == 0 {
        return false;
    }
    for (idx, change) in [(pos, applied), (neighbour, -applied)] {
        let r = children[idx].rect_mut();
        match node_dir {
            Dir::Horizontal => r.w = (r.w as i32 + change).max(1) as u16,
            Dir::Vertical => r.h = (r.h as i32 + change).max(1) as u16,
        }
    }
    true
}

/// Validate a session/window name: printable, bounded, no
/// leading dash (it would read as a flag in tmux commands).
pub fn valid_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("name is empty".into());
    }
    if name.chars().take(MAX_NAME_CHARS + 1).count() > MAX_NAME_CHARS {
        return Err(format!("name over {MAX_NAME_CHARS} chars"));
    }
    if name.starts_with('-') {
        return Err("name must not start with '-'".into());
    }
    if name
        .chars()
        .any(|c| c.is_control() || c == ':' || c == '.' || crate::proof3::is_spoof_format(c))
    {
        return Err("name must not contain control characters, ':' or '.'".into());
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
pub struct Window {
    pub name: String,
    pub layout: Node,
    pub active_pane: u32,
    pub zoomed_pane: Option<u32>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    pub name: String,
    pub windows: Vec<Window>,
    pub active_window: usize,
}

// Debug carries counts only: names are user text and a
// forged windows vec is unbounded (proof 17).
impl std::fmt::Debug for Window {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Window")
            .field("name_chars", &self.name.chars().take(65).count())
            .field("panes", &self.layout.leaf_count())
            .field("active_pane", &self.active_pane)
            .field("zoomed", &self.zoomed_pane.is_some())
            .finish()
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("name_chars", &self.name.chars().take(65).count())
            .field("windows", &self.windows.len().min(MAX_WINDOWS + 1))
            .field("active_window", &self.active_window)
            .finish()
    }
}

fn valid_area(area: Rect) -> Result<(), String> {
    // A session/window area is one pane: floor it at the
    // minimum pane size like preset_layout (proof 19).
    if area.w < MIN_PANE_CELLS
        || area.h < MIN_PANE_CELLS
        || area.w > MAX_CELLS
        || area.h > MAX_CELLS
        || area.x > MAX_CELLS
        || area.y > MAX_CELLS
    {
        return Err("window area out of range".into());
    }
    Ok(())
}

impl Session {
    pub fn new(name: &str, area: Rect) -> Result<Self, String> {
        valid_name(name)?;
        valid_area(area)?;
        Ok(Self {
            name: name.to_string(),
            windows: vec![Window {
                name: "shell".into(),
                layout: Node::Leaf { id: 0, rect: area },
                active_pane: 0,
                zoomed_pane: None,
            }],
            active_window: 0,
        })
    }

    pub fn new_window(&mut self, name: &str, area: Rect) -> Result<usize, String> {
        valid_name(name)?;
        valid_area(area)?;
        // Cap first: validating tiling across a forged
        // million-window vec before the cap check was
        // unbounded work (proof 17).
        if self.windows.len() >= MAX_WINDOWS {
            return Err(format!("window cap ({MAX_WINDOWS}) reached"));
        }
        // A forged over-cap/non-tiling layout makes the
        // id scan below unreliable (leaf_ids refuses it);
        // refuse instead of minting a duplicate id.
        if self
            .windows
            .iter()
            .any(|w| validate_tiling(&w.layout).is_err())
        {
            return Err("existing window layout is invalid".into());
        }
        // A forged layout already holding u32::MAX leaves
        // no id space: refuse instead of overflowing /
        // wrapping to a duplicate id 0 (proof15).
        let next_id = match self.windows.iter().flat_map(|w| w.layout.leaf_ids()).max() {
            Some(m) => m
                .checked_add(1)
                .ok_or_else(|| "pane id space exhausted".to_string())?,
            None => 0,
        };
        self.windows.push(Window {
            name: name.to_string(),
            layout: Node::Leaf {
                id: next_id,
                rect: area,
            },
            active_pane: next_id,
            zoomed_pane: None,
        });
        self.active_window = self.windows.len() - 1;
        Ok(self.active_window)
    }

    pub fn kill_window(&mut self, index: usize) -> Result<(), String> {
        if index >= self.windows.len() {
            return Err(format!("no window {index}"));
        }
        if self.windows.len() == 1 {
            return Err("cannot kill the last window of a session".into());
        }
        self.windows.remove(index);
        // proof21: killing a window left of the active one
        // must shift the index with it, not silently activate
        // the next window.
        if index < self.active_window {
            self.active_window -= 1;
        }
        if self.active_window >= self.windows.len() {
            self.active_window = self.windows.len() - 1;
        }
        Ok(())
    }

    pub fn select_window(&mut self, index: usize) -> Result<(), String> {
        if index >= self.windows.len() {
            return Err(format!("no window {index}"));
        }
        self.active_window = index;
        Ok(())
    }

    pub fn cycle_window(&mut self, forward: bool) {
        if self.windows.is_empty() {
            return;
        }
        let n = self.windows.len();
        // Normalise a forged index first: usize::MAX + 1
        // overflowed instead of cycling (proof15).
        let current = self.active_window % n;
        self.active_window = if forward {
            (current + 1) % n
        } else {
            (current + n - 1) % n
        };
    }

    pub fn rename_window(&mut self, index: usize, name: &str) -> Result<(), String> {
        valid_name(name)?;
        let window = self
            .windows
            .get_mut(index)
            .ok_or_else(|| format!("no window {index}"))?;
        window.name = name.to_string();
        Ok(())
    }

    /// Toggle zoom on the active window's active pane.
    /// Zoom is a view state: geometry is untouched, the
    /// renderer draws the zoomed pane full-area.
    pub fn toggle_zoom(&mut self) {
        if let Some(window) = self.windows.get_mut(self.active_window) {
            // A forged active pane that is not in the layout
            // must not become a zoom target (proof 17).
            if window.layout.find(window.active_pane).is_none() {
                window.zoomed_pane = None;
                return;
            }
            window.zoomed_pane = match window.zoomed_pane {
                Some(id) if id == window.active_pane => None,
                _ => Some(window.active_pane),
            };
        }
    }

    pub fn pane_count(&self) -> usize {
        // Bounded like a parsed session; each window's
        // count is itself capped (proof 16).
        self.windows
            .iter()
            .take(MAX_WINDOWS)
            .fold(0usize, |acc, w| acc.saturating_add(w.layout.leaf_count()))
    }

    /// Counts-and-names summary; no pane content exists at
    /// this layer to leak.
    /// Whether this session could have been built through
    /// the validated constructors: 1..=MAX_WINDOWS windows,
    /// active window in range, every layout tiling with its
    /// active/zoomed panes present (proof 17).
    fn is_valid(&self) -> bool {
        !self.windows.is_empty()
            && self.windows.len() <= MAX_WINDOWS
            && self.active_window < self.windows.len()
            && valid_name(&self.name).is_ok()
            && self.windows.iter().all(|w| {
                valid_name(&w.name).is_ok()
                    && validate_tiling(&w.layout).is_ok()
                    && w.layout.find(w.active_pane).is_some()
                    && w.zoomed_pane.is_none_or(|id| w.layout.find(id).is_some())
            })
    }

    pub fn summary(&self) -> String {
        // Forged names/windows are sanitised and bounded
        // (proof15): the summary is an agent/UI surface,
        // not an escape echo, and a forged 10k-window
        // session must not mint an unbounded string.
        const MAX_SUMMARY_WINDOWS: usize = 64;
        let windows: Vec<String> = self
            .windows
            .iter()
            .take(MAX_SUMMARY_WINDOWS)
            .enumerate()
            .map(|(i, w)| {
                format!(
                    "{}{}:{}({} pane(s){})",
                    if i == self.active_window { "*" } else { "" },
                    i,
                    crate::host_osc::sanitize_host_text(&w.name, MAX_NAME_CHARS),
                    w.layout.leaf_count(),
                    if w.zoomed_pane.is_some() {
                        ", zoomed"
                    } else {
                        ""
                    }
                )
            })
            .collect();
        format!(
            "session {}{}: {}{} window(s), {} pane(s) [{}{}]",
            if self.is_valid() { "" } else { "invalid " },
            crate::host_osc::sanitize_host_text(&self.name, MAX_NAME_CHARS),
            self.windows.len().min(MAX_SUMMARY_WINDOWS),
            if self.windows.len() > MAX_SUMMARY_WINDOWS {
                "+"
            } else {
                ""
            },
            self.pane_count(),
            windows.join(" "),
            if self.windows.len() > MAX_SUMMARY_WINDOWS {
                " ..."
            } else {
                ""
            }
        )
    }
}

/// One-line description of a layout for agent/UI summaries.
pub fn describe(node: &Node) -> String {
    if !shape_ok(node) {
        return "invalid layout (past pane/depth caps); ids []".to_string();
    }
    let r = node.rect();
    format!(
        "{} pane(s) in {}x{} at {},{}; ids {:?}",
        node.leaf_count(),
        r.w,
        r.h,
        r.x,
        r.y,
        node.leaf_ids()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area() -> Rect {
        Rect::new(80, 24, 0, 0)
    }

    #[test]
    fn parses_and_round_trips_tmux_layout() {
        let node = parse_layout("80x24,0,0{40x24,0,0,1,39x24,41,0,2}").unwrap();
        assert_eq!(node.leaf_ids(), vec![1, 2]);
        let text = serialize_layout(&node);
        let reparsed = parse_layout(&text).unwrap();
        assert_eq!(node, reparsed);
        // Checksum prefix is 4 hex digits and verifies.
        assert!(text[..4].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn nested_layout_and_checksum_tamper() {
        let node =
            parse_layout("80x24,0,0[80x12,0,0,1,80x11,0,13{40x11,0,13,2,39x11,41,13,3}]").unwrap();
        assert_eq!(node.leaf_ids(), vec![1, 2, 3]);
        let text = serialize_layout(&node);
        let tampered = format!("0000,{}", &text[5..]);
        assert!(parse_layout(&tampered).is_err());
    }

    #[test]
    fn tiling_validation_catches_gaps() {
        // 40 + border + 38 = 79, not 80: a one-cell gap.
        assert!(parse_layout("80x24,0,0{40x24,0,0,1,38x24,41,0,2}").is_err());
        // Overlap: second pane starts inside the first.
        assert!(parse_layout("80x24,0,0{40x24,0,0,1,39x24,40,0,2}").is_err());
        // Duplicate ids.
        assert!(parse_layout("80x24,0,0{40x24,0,0,1,39x24,41,0,1}").is_err());
        // Trailing junk.
        assert!(parse_layout("80x24,0,0,1junk").is_err());
    }

    #[test]
    fn presets_solve_and_tile() {
        for preset in [
            Preset::EvenHorizontal,
            Preset::EvenVertical,
            Preset::MainHorizontal,
            Preset::MainVertical,
            Preset::Tiled,
        ] {
            let node = preset_layout(preset, &[0, 1, 2, 3], area(), 0).unwrap();
            validate_tiling(&node).unwrap();
            assert_eq!(node.leaf_count(), 4);
            // Round-trips through tmux text form.
            assert_eq!(parse_layout(&serialize_layout(&node)).unwrap(), node);
        }
        let main = preset_layout(Preset::MainVertical, &[0, 1, 2], area(), 50).unwrap();
        assert_eq!(main.find(0).unwrap().w, 50);
        let even = preset_layout(Preset::EvenHorizontal, &[0, 1], area(), 0).unwrap();
        assert_eq!(even.find(0).unwrap().w, 40);
        assert_eq!(even.find(1).unwrap().w, 39);
    }

    #[test]
    fn preset_refuses_slivers() {
        let tiny = Rect::new(10, 4, 0, 0);
        assert!(preset_layout(Preset::EvenHorizontal, &[0, 1, 2, 3, 4, 5], tiny, 0).is_err());
        assert!(preset_layout(Preset::Tiled, &[], area(), 0).is_err());
        assert!(preset_layout(Preset::Tiled, &[1, 1], area(), 0).is_err());
    }

    #[test]
    fn split_kill_collapse_and_flatten() {
        let mut root = Node::Leaf {
            id: 0,
            rect: area(),
        };
        split_pane(&mut root, 0, Dir::Horizontal, 1, 50).unwrap();
        assert_eq!(root.leaf_ids(), vec![0, 1]);
        // Same-axis split of a child flattens into the parent.
        split_pane(&mut root, 1, Dir::Horizontal, 2, 50).unwrap();
        match &root {
            Node::Split { children, .. } => assert_eq!(children.len(), 3),
            _ => panic!("expected split"),
        }
        validate_tiling(&root).unwrap();
        kill_pane(&mut root, 1).unwrap();
        assert_eq!(root.leaf_ids(), vec![0, 2]);
        kill_pane(&mut root, 2).unwrap();
        assert!(matches!(root, Node::Leaf { id: 0, .. }));
        assert!(kill_pane(&mut root, 0).is_err());
    }

    #[test]
    fn swap_rotate_focus_resize() {
        let mut root = preset_layout(Preset::Tiled, &[0, 1, 2, 3], area(), 0).unwrap();
        assert_eq!(focus_neighbour(&root, 0, FocusDir::Right), Some(1));
        assert_eq!(focus_neighbour(&root, 0, FocusDir::Down), Some(2));
        assert_eq!(focus_neighbour(&root, 0, FocusDir::Left), None);
        swap_panes(&mut root, 0, 3).unwrap();
        assert_eq!(root.leaf_ids(), vec![3, 1, 2, 0]);
        rotate_panes(&mut root, true);
        assert_eq!(root.leaf_ids(), vec![0, 3, 1, 2]);
        let before = root.find(0).unwrap().w;
        resize_pane(&mut root, 0, FocusDir::Right, 5).unwrap();
        assert_eq!(root.find(0).unwrap().w, before + 5);
        validate_tiling(&root).unwrap();
        assert!(resize_pane(&mut root, 0, FocusDir::Left, 5).is_err());
    }

    #[test]
    fn relayout_preserves_ratios() {
        let mut root = parse_layout("80x24,0,0{60x24,0,0,1,19x24,61,0,2}").unwrap();
        relayout(&mut root, Rect::new(40, 12, 0, 0)).unwrap();
        validate_tiling(&root).unwrap();
        let w1 = root.find(1).unwrap().w;
        let w2 = root.find(2).unwrap().w;
        assert!(w1 > w2 * 2, "ratio roughly kept: {w1} vs {w2}");
        assert_eq!(w1 + 1 + w2, 40);
    }

    #[test]
    fn pane_at_hit_testing() {
        let root = preset_layout(Preset::EvenHorizontal, &[0, 1], area(), 0).unwrap();
        assert_eq!(root.pane_at(0, 0), Some(0));
        assert_eq!(root.pane_at(79, 23), Some(1));
        assert_eq!(root.pane_at(40, 0), None); // the border
    }

    #[test]
    fn session_model() {
        let mut session = Session::new("work", area()).unwrap();
        session.new_window("logs", area()).unwrap();
        assert_eq!(session.active_window, 1);
        session.cycle_window(true);
        assert_eq!(session.active_window, 0);
        session.toggle_zoom();
        assert_eq!(session.windows[0].zoomed_pane, Some(0));
        session.toggle_zoom();
        assert_eq!(session.windows[0].zoomed_pane, None);
        assert!(session.rename_window(0, "bad:name").is_err());
        assert!(Session::new("-evil", area()).is_err());
        session.kill_window(1).unwrap();
        assert!(session.kill_window(0).is_err());
        assert!(session.summary().contains("work"));
    }

    #[test]
    fn bounds_enforced() {
        assert!(parse_layout(&"8".repeat(MAX_LAYOUT_BYTES + 1)).is_err());
        let deep = format!("{}80x24,0,0,1{}", "80x24,0,0{".repeat(20), "}".repeat(20));
        assert!(parse_layout(&deep).is_err());
        let mut root = Node::Leaf {
            id: 0,
            rect: area(),
        };
        assert!(split_pane(&mut root, 0, Dir::Horizontal, 0, 50).is_err()); // dup id
        assert!(split_pane(&mut root, 0, Dir::Horizontal, 1, 1).is_err()); // percent
        assert!(split_pane(&mut root, 9, Dir::Horizontal, 1, 50).is_err()); // no pane
    }
}
