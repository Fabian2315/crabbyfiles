//! Piece-table text core + branching undo tree (Leap-6).
//!
//! The document model in `lib.rs` is one `String` with linear
//! snapshot undo: every edit memmoves the tail of the buffer, and
//! typing after an undo destroys the redo branch forever. This
//! module is the scalable core those limits call for, as pure
//! logic the view can adopt incrementally:
//!
//! - [`PieceTable`]: the classic piece table (immutable original
//!   buffer + append-only add buffer + a list of pieces pointing
//!   into either). Insert/delete touch only the piece list, never
//!   copy document text, and consecutive inserts at the caret
//!   coalesce into the previous add piece, so typing stays one
//!   piece. Adjacent pieces into the same buffer merge on
//!   [`PieceTable::compact`]; if fragmentation ever exceeds
//!   [`MAX_PIECES`] the table materialises into a fresh original
//!   buffer instead of growing without bound.
//! - [`UndoTree`]: branching undo. Recording an edit after
//!   undoing forks a new branch instead of discarding the old
//!   future (the Vim/Emacs model): every recorded state stays
//!   reachable until the node/byte caps prune the oldest leaves.
//!   `redo` follows the most recently visited child, and
//!   `redo_to` / `goto` jump to any surviving node.
//!
//! Hostile-input rules, matching the rest of the crate:
//! - All offsets are byte offsets, clamped into range and snapped
//!   down to a char boundary; no operation can split a scalar or
//!   panic on a stale/hostile offset.
//! - Total text, single inserts, piece count, undo nodes and
//!   retained undo bytes are all capped; refusals are `Err` /
//!   `false`, never truncation of the user's text.
//! - Materialising (`to_string`, `slice`) is caller-bounded via
//!   explicit caps where the size is not already known.

/// Cap on total bytes held by one piece table.
pub const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;
/// Cap on bytes in one insert.
pub const MAX_INSERT_BYTES: usize = 16 * 1024 * 1024;
/// Fragmentation cap: past this many pieces the table compacts
/// into a single original buffer on the next mutation.
pub const MAX_PIECES: usize = 4096;
/// Cap on undo-tree nodes retained.
pub const MAX_UNDO_NODES: usize = 512;
/// Cap on total snapshot bytes retained by an undo tree.
pub const MAX_UNDO_BYTES: usize = 64 * 1024 * 1024;
/// Cap on an undo node label, in chars.
pub const MAX_LABEL_CHARS: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Original,
    Add,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    source: Source,
    /// Byte offset into the source buffer.
    start: usize,
    /// Byte length.
    len: usize,
}

/// Piece-table text buffer. See module docs.
#[derive(Clone, Debug)]
pub struct PieceTable {
    original: String,
    add: String,
    pieces: Vec<Piece>,
    len: usize,
    /// Newline count, maintained incrementally so `line_count`
    /// is O(1) even on a huge table.
    newlines: usize,
}

impl Default for PieceTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PieceTable {
    pub fn new() -> PieceTable {
        PieceTable {
            original: String::new(),
            add: String::new(),
            pieces: Vec::new(),
            len: 0,
            newlines: 0,
        }
    }

    /// Table holding `text` as the original buffer. Refuses
    /// (never truncates) text over [`MAX_TABLE_BYTES`].
    pub fn from_text(text: &str) -> Result<PieceTable, String> {
        if text.len() > MAX_TABLE_BYTES {
            return Err(format!(
                "text too large for piece table (max {MAX_TABLE_BYTES} bytes)"
            ));
        }
        let mut table = PieceTable::new();
        if !text.is_empty() {
            table.newlines = count_newlines(text);
            table.len = text.len();
            table.original = text.to_string();
            table.pieces.push(Piece {
                source: Source::Original,
                start: 0,
                len: text.len(),
            });
        }
        Ok(table)
    }

    pub fn len_bytes(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 1 + newline count, matching `Document::line_count`.
    pub fn line_count(&self) -> usize {
        self.newlines.saturating_add(1)
    }

    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    fn buffer(&self, source: Source) -> &str {
        match source {
            Source::Original => &self.original,
            Source::Add => &self.add,
        }
    }

    fn piece_text(&self, piece: &Piece) -> &str {
        &self.buffer(piece.source)[piece.start..piece.start + piece.len]
    }

    /// Byte at document offset `at`, if in range.
    fn byte_at(&self, at: usize) -> Option<u8> {
        if at >= self.len {
            return None;
        }
        let mut pos = 0usize;
        for piece in &self.pieces {
            if at < pos + piece.len {
                return Some(self.buffer(piece.source).as_bytes()[piece.start + (at - pos)]);
            }
            pos += piece.len;
        }
        None
    }

    /// Clamp `at` into range and snap down to a char boundary.
    /// A boundary is any offset whose byte is not a UTF-8
    /// continuation byte (or the end of the text); because every
    /// piece references whole scalars from a `&str`, snapping by
    /// continuation bytes is exact even across piece seams.
    pub fn clamp_boundary(&self, at: usize) -> usize {
        let mut at = at.min(self.len);
        while at > 0 && at < self.len {
            match self.byte_at(at) {
                Some(b) if (0x80..0xc0).contains(&b) => at -= 1,
                _ => break,
            }
        }
        at
    }

    /// (piece index, offset within piece) for a clamped offset.
    /// An offset at the very end resolves to the last piece's end
    /// (or piece 0 for an empty table).
    fn locate(&self, at: usize) -> (usize, usize) {
        let mut pos = 0usize;
        for (i, piece) in self.pieces.iter().enumerate() {
            if at < pos + piece.len {
                return (i, at - pos);
            }
            pos += piece.len;
        }
        match self.pieces.last() {
            Some(last) => (self.pieces.len() - 1, last.len),
            None => (0, 0),
        }
    }

    /// Split the piece list at document offset `at` so a piece
    /// boundary exists there; returns the index of the piece
    /// starting at `at` (== piece count at end of text).
    fn split_at(&mut self, at: usize) -> usize {
        if at == 0 {
            return 0;
        }
        if at >= self.len {
            return self.pieces.len();
        }
        let (idx, within) = self.locate(at);
        if within == 0 {
            return idx;
        }
        let piece = self.pieces[idx];
        let left = Piece {
            len: within,
            ..piece
        };
        let right = Piece {
            start: piece.start + within,
            len: piece.len - within,
            ..piece
        };
        self.pieces.splice(idx..=idx, [left, right]);
        idx + 1
    }

    /// Insert `text` at byte offset `at` (clamped/snapped).
    /// Returns the offset just past the inserted text (the new
    /// caret), or `Err` if a cap refuses the insert whole.
    pub fn insert(&mut self, at: usize, text: &str) -> Result<usize, String> {
        if text.is_empty() {
            return Ok(self.clamp_boundary(at));
        }
        if text.len() > MAX_INSERT_BYTES {
            return Err(format!("insert too large (max {MAX_INSERT_BYTES} bytes)"));
        }
        if self.len.saturating_add(text.len()) > MAX_TABLE_BYTES {
            return Err(format!("document too large (max {MAX_TABLE_BYTES} bytes)"));
        }
        self.maybe_compact();
        let at = self.clamp_boundary(at);
        // Typing fast path: inserting exactly where the add
        // buffer's tail piece ends just extends that piece, so a
        // typing run stays a single piece.
        let add_start = self.add.len();
        self.add.push_str(text);
        let idx = self.split_at(at);
        let extends_prev = idx > 0 && {
            let prev = self.pieces[idx - 1];
            prev.source == Source::Add && prev.start + prev.len == add_start
        };
        if extends_prev {
            self.pieces[idx - 1].len += text.len();
        } else {
            self.pieces.insert(
                idx,
                Piece {
                    source: Source::Add,
                    start: add_start,
                    len: text.len(),
                },
            );
        }
        self.len += text.len();
        self.newlines += count_newlines(text);
        Ok(at + text.len())
    }

    /// Newlines in byte range `start..end` (already clamped
    /// and ordered), counted in place over the pieces.
    fn newlines_in(&self, start: usize, end: usize) -> usize {
        let mut pos = 0usize;
        let mut count = 0usize;
        for piece in &self.pieces {
            let piece_end = pos + piece.len;
            if piece_end > start && pos < end {
                let from = start.max(pos) - pos;
                let to = end.min(piece_end) - pos;
                count += count_newlines(&self.piece_text(piece)[from..to]);
            }
            pos = piece_end;
            if pos >= end {
                break;
            }
        }
        count
    }

    /// Delete byte range `start..end` (clamped/snapped, order
    /// normalised). Returns the number of bytes deleted.
    pub fn delete(&mut self, start: usize, end: usize) -> usize {
        let (start, end) = ordered(self.clamp_boundary(start), self.clamp_boundary(end));
        if start >= end {
            return 0;
        }
        self.maybe_compact();
        // Count newlines in the doomed range chunk-wise:
        // materialising it first allocated a second copy of
        // up to MAX_TABLE_BYTES just to count '\n's.
        let removed_newlines = self.newlines_in(start, end);
        let first = self.split_at(start);
        let last = self.split_at(end);
        self.pieces.drain(first..last);
        self.len -= end - start;
        self.newlines = self.newlines.saturating_sub(removed_newlines);
        end - start
    }

    /// Replace `start..end` with `text` as one operation.
    /// Returns the caret offset past the replacement.
    pub fn replace(&mut self, start: usize, end: usize, text: &str) -> Result<usize, String> {
        let (start, end) = ordered(self.clamp_boundary(start), self.clamp_boundary(end));
        // Refuse before mutating if the result would bust a cap,
        // so a failed replace never leaves the range deleted.
        if text.len() > MAX_INSERT_BYTES
            || self
                .len
                .saturating_sub(end - start)
                .saturating_add(text.len())
                > MAX_TABLE_BYTES
        {
            return Err("replace would exceed piece-table caps".into());
        }
        self.delete(start, end);
        self.insert(start, text)
    }

    /// Materialise the whole text. Bounded by [`MAX_TABLE_BYTES`]
    /// by construction.
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(self.len);
        for piece in &self.pieces {
            out.push_str(self.piece_text(piece));
        }
        out
    }

    /// Materialise `start..end` (clamped/snapped), refusing if
    /// the range exceeds `cap` bytes so a caller can bound the
    /// allocation before it happens.
    pub fn slice_capped(&self, start: usize, end: usize, cap: usize) -> Result<String, String> {
        let (start, end) = ordered(self.clamp_boundary(start), self.clamp_boundary(end));
        if end - start > cap {
            return Err(format!("slice too large (max {cap} bytes)"));
        }
        let mut out = String::with_capacity(end - start);
        let mut pos = 0usize;
        for piece in &self.pieces {
            let piece_end = pos + piece.len;
            if piece_end > start && pos < end {
                let from = start.max(pos) - pos;
                let to = end.min(piece_end) - pos;
                out.push_str(&self.piece_text(piece)[from..to]);
            }
            pos = piece_end;
            if pos >= end {
                break;
            }
        }
        Ok(out)
    }

    /// Char starting at byte offset `at` (clamped/snapped).
    pub fn char_at(&self, at: usize) -> Option<char> {
        let at = self.clamp_boundary(at);
        if at >= self.len {
            return None;
        }
        let (idx, within) = self.locate(at);
        self.piece_text(&self.pieces[idx])[within..].chars().next()
    }

    /// (start, end) byte range of 0-based line `line`, excluding
    /// the newline; past-the-end lines clamp to the last line.
    pub fn line_range(&self, line: usize) -> (usize, usize) {
        let line = line.min(self.newlines);
        let mut pos = 0usize;
        let mut seen = 0usize;
        let mut start = 0usize;
        for piece in &self.pieces {
            let text = self.piece_text(piece);
            if seen < line {
                // Skip whole pieces until the target line starts.
                let in_piece = count_newlines(text);
                if seen + in_piece < line {
                    seen += in_piece;
                    pos += piece.len;
                    continue;
                }
            }
            for (off, b) in text.bytes().enumerate() {
                if b == b'\n' {
                    if seen == line {
                        return (start, pos + off);
                    }
                    seen += 1;
                    if seen == line {
                        start = pos + off + 1;
                    }
                }
            }
            pos += piece.len;
        }
        (start, self.len)
    }

    pub fn line_text(&self, line: usize) -> String {
        let (start, end) = self.line_range(line);
        self.slice_capped(start, end, MAX_TABLE_BYTES)
            .unwrap_or_default()
    }

    /// Merge adjacent pieces that reference contiguous spans of
    /// the same buffer and drop empty pieces. Cheap; safe to
    /// call after any batch of edits.
    pub fn compact(&mut self) {
        let mut out: Vec<Piece> = Vec::with_capacity(self.pieces.len());
        for piece in self.pieces.drain(..) {
            if piece.len == 0 {
                continue;
            }
            match out.last_mut() {
                Some(last)
                    if last.source == piece.source && last.start + last.len == piece.start =>
                {
                    last.len += piece.len;
                }
                _ => out.push(piece),
            }
        }
        self.pieces = out;
    }

    /// Fragmentation guard run before mutations: merge what can
    /// merge, and if the list is still over [`MAX_PIECES`],
    /// materialise into a fresh original buffer (one piece).
    /// Text and offsets are unchanged either way.
    fn maybe_compact(&mut self) {
        // Add-buffer reclaim: insert/delete churn kept pieces
        // few while the append-only add buffer (retained
        // deleted text) grew without bound. Materialise when
        // *dead* add bytes (no longer referenced by any
        // piece) pass a fixed slack (proof16: the old
        // `add > 4 * len` rule retained toward 4x the
        // document — ~252 MiB at the table cap). Live add
        // bytes from typing never trigger this.
        // Gate the scan (proof20: summing live add bytes
        // over every piece on every keystroke made typing
        // O(pieces) even when add-bloat was arithmetically
        // impossible because the add buffer itself is
        // within the slack).
        let add_bloat = self.add.len() > 2 * 1024 * 1024 && {
            let live_add: usize = self
                .pieces
                .iter()
                .filter(|p| p.source == Source::Add)
                .map(|p| p.len)
                .sum();
            self.add.len().saturating_sub(live_add) > 2 * 1024 * 1024
        };
        if self.pieces.len() <= MAX_PIECES && !add_bloat {
            return;
        }
        self.compact();
        if self.pieces.len() > MAX_PIECES || add_bloat {
            self.original = self.to_text();
            self.add.clear();
            self.add.shrink_to_fit();
            self.pieces.clear();
            if !self.original.is_empty() {
                self.pieces.push(Piece {
                    source: Source::Original,
                    start: 0,
                    len: self.original.len(),
                });
            }
        }
    }

    /// Structural self-check for tests/hosts: piece lengths sum
    /// to the table length, every piece lies inside its buffer
    /// on char boundaries, and the newline count agrees with a
    /// recount. O(text); not for per-frame use.
    pub fn validate(&self) -> Result<(), String> {
        let mut total = 0usize;
        for piece in &self.pieces {
            let buf = self.buffer(piece.source);
            if piece.start + piece.len > buf.len() {
                return Err("piece escapes its buffer".into());
            }
            if !buf.is_char_boundary(piece.start) || !buf.is_char_boundary(piece.start + piece.len)
            {
                return Err("piece splits a scalar".into());
            }
            total += piece.len;
        }
        if total != self.len {
            return Err("piece lengths do not sum to table length".into());
        }
        if count_newlines(&self.to_text()) != self.newlines {
            return Err("newline count drifted".into());
        }
        Ok(())
    }

    /// Storage statistics: how much the piece representation is
    /// actually saving versus the buffers it retains.
    pub fn stats(&self) -> TableStats {
        TableStats {
            len_bytes: self.len,
            line_count: self.line_count(),
            pieces: self.pieces.len(),
            original_bytes: self.original.len(),
            add_bytes: self.add.len(),
            retained_bytes: self.original.len().saturating_add(self.add.len()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableStats {
    pub len_bytes: usize,
    pub line_count: usize,
    pub pieces: usize,
    pub original_bytes: usize,
    pub add_bytes: usize,
    /// Bytes held in both buffers, including deleted text the
    /// pieces no longer reference.
    pub retained_bytes: usize,
}

fn count_newlines(text: &str) -> usize {
    text.bytes().filter(|&b| b == b'\n').count()
}

fn ordered(a: usize, b: usize) -> (usize, usize) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

// ---------------------------------------------------------------------------
// Branching undo tree
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct UndoNode {
    parent: Option<usize>,
    children: Vec<usize>,
    /// Child most recently visited from here; `redo` follows it.
    last_child: Option<usize>,
    text: String,
    cursor: usize,
    anchor: usize,
    label: String,
    at_unix: i64,
    /// False once pruned; indices stay stable for callers.
    alive: bool,
}

/// One node's public summary (no body text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoNodeInfo {
    pub id: usize,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub depth: usize,
    pub label: String,
    pub at_unix: i64,
    pub bytes: usize,
    pub is_current: bool,
    pub is_leaf: bool,
}

/// Branching undo history over `(text, cursor, anchor)`
/// snapshots. See module docs. Node ids are stable for the life
/// of the tree; pruned nodes report `None` from every lookup.
#[derive(Clone, Debug)]
pub struct UndoTree {
    nodes: Vec<UndoNode>,
    current: usize,
    retained_bytes: usize,
    /// Live node count, maintained incrementally: recounting
    /// by scanning every node ever recorded (dead included)
    /// made each prune past the cap quadratic in total edits.
    alive: usize,
    /// First index not known dead; prune's victim search
    /// starts here instead of rescanning history from 0.
    prune_hint: usize,
}

/// Clamp a caret offset into `text` and snap it down to a
/// char boundary, so a hostile/stale cursor or anchor can
/// never be handed back to a host that slices with it.
fn clamp_caret(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

impl UndoTree {
    /// Tree rooted at the initial document state.
    pub fn new(text: &str, cursor: usize, anchor: usize, at_unix: i64) -> UndoTree {
        let root = UndoNode {
            parent: None,
            children: Vec::new(),
            last_child: None,
            text: text.to_string(),
            cursor: clamp_caret(text, cursor),
            anchor: clamp_caret(text, anchor),
            label: "open".to_string(),
            at_unix,
            alive: true,
        };
        UndoTree {
            retained_bytes: root.text.len(),
            nodes: vec![root],
            current: 0,
            alive: 1,
            prune_hint: 0,
        }
    }

    pub fn current_id(&self) -> usize {
        self.current
    }

    pub fn current(&self) -> (&str, usize, usize) {
        let node = &self.nodes[self.current];
        (&node.text, node.cursor, node.anchor)
    }

    pub fn node_count(&self) -> usize {
        self.alive
    }

    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    pub fn can_undo(&self) -> bool {
        self.nodes[self.current].parent.is_some()
    }

    pub fn can_redo(&self) -> bool {
        self.redo_target().is_some()
    }

    fn redo_target(&self) -> Option<usize> {
        let node = &self.nodes[self.current];
        if let Some(child) = node.last_child {
            if self.nodes.get(child).is_some_and(|n| n.alive) {
                return Some(child);
            }
        }
        node.children.iter().copied().find(|&c| self.nodes[c].alive)
    }

    /// Record a new state as a child of the current node and
    /// move to it. Recording after an undo forks a branch; the
    /// abandoned future stays reachable. A state identical to
    /// the current one is not recorded (returns current id).
    /// Prunes oldest non-current leaves until both caps hold;
    /// if the single new state alone busts the byte cap it is
    /// still recorded (the present is never refused) and older
    /// history is pruned around it.
    pub fn record(
        &mut self,
        text: &str,
        cursor: usize,
        anchor: usize,
        label: &str,
        at_unix: i64,
    ) -> usize {
        let cursor = clamp_caret(text, cursor);
        let anchor = clamp_caret(text, anchor);
        let cur = &self.nodes[self.current];
        if cur.text == text && cur.cursor == cursor && cur.anchor == anchor {
            return self.current;
        }
        let id = self.nodes.len();
        self.nodes.push(UndoNode {
            parent: Some(self.current),
            children: Vec::new(),
            last_child: None,
            text: text.to_string(),
            cursor,
            anchor,
            label: label.chars().take(MAX_LABEL_CHARS).collect(),
            at_unix,
            alive: true,
        });
        self.retained_bytes = self.retained_bytes.saturating_add(text.len());
        self.alive += 1;
        let parent = self.current;
        self.nodes[parent].children.push(id);
        self.nodes[parent].last_child = Some(id);
        self.current = id;
        self.prune();
        id
    }

    /// Move to the parent state. Returns the restored
    /// `(text, cursor, anchor)`, or `None` at the root.
    pub fn undo(&mut self) -> Option<(&str, usize, usize)> {
        let parent = self.nodes[self.current].parent?;
        self.nodes[parent].last_child = Some(self.current);
        self.current = parent;
        Some(self.current())
    }

    /// Move to the most recently visited child (the branch you
    /// came from), falling back to the first surviving child.
    pub fn redo(&mut self) -> Option<(&str, usize, usize)> {
        let target = self.redo_target()?;
        self.current = target;
        Some(self.current())
    }

    /// Redo into a specific child branch (when several futures
    /// exist). Refuses ids that are not live children.
    pub fn redo_to(&mut self, child: usize) -> Option<(&str, usize, usize)> {
        if !self.nodes[self.current].children.contains(&child)
            || !self.nodes.get(child).is_some_and(|n| n.alive)
        {
            return None;
        }
        self.nodes[self.current].last_child = Some(child);
        self.current = child;
        Some(self.current())
    }

    /// Jump to any surviving node, updating `last_child` along
    /// the path so a later undo/redo retraces this route.
    pub fn goto(&mut self, id: usize) -> Option<(&str, usize, usize)> {
        if !self.nodes.get(id).is_some_and(|n| n.alive) {
            return None;
        }
        // Mark the route from the root down to `id`.
        let mut path = vec![id];
        let mut at = id;
        while let Some(parent) = self.nodes[at].parent {
            path.push(parent);
            at = parent;
        }
        path.reverse();
        for pair in path.windows(2) {
            self.nodes[pair[0]].last_child = Some(pair[1]);
        }
        self.current = id;
        Some(self.current())
    }

    /// Live children of the current node (its possible futures).
    pub fn branches(&self) -> Vec<usize> {
        self.nodes[self.current]
            .children
            .iter()
            .copied()
            .filter(|&c| self.nodes[c].alive)
            .collect()
    }

    /// All surviving leaf ids (branch tips), oldest first.
    pub fn leaves(&self) -> Vec<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.alive && !n.children.iter().any(|&c| self.nodes[c].alive))
            .map(|(i, _)| i)
            .collect()
    }

    pub fn info(&self, id: usize) -> Option<UndoNodeInfo> {
        let node = self.nodes.get(id)?;
        if !node.alive {
            return None;
        }
        let mut depth = 0usize;
        let mut at = id;
        while let Some(parent) = self.nodes[at].parent {
            depth += 1;
            at = parent;
        }
        let children: Vec<usize> = node
            .children
            .iter()
            .copied()
            .filter(|&c| self.nodes[c].alive)
            .collect();
        Some(UndoNodeInfo {
            id,
            parent: node.parent,
            is_leaf: children.is_empty(),
            children,
            depth,
            label: node.label.clone(),
            at_unix: node.at_unix,
            bytes: node.text.len(),
            is_current: id == self.current,
        })
    }

    /// Every surviving node, oldest first, capped at
    /// [`MAX_UNDO_NODES`] entries by construction.
    pub fn all_info(&self) -> Vec<UndoNodeInfo> {
        (0..self.nodes.len())
            .filter_map(|id| self.info(id))
            .collect()
    }

    /// Drop the oldest surviving nodes (never the current one)
    /// until node and byte caps hold. A pruned node's children
    /// are spliced onto its parent, so pruning an ancestor of
    /// the current state shortens history instead of orphaning
    /// the present; pruning a leaf just drops that future.
    fn prune(&mut self) {
        loop {
            if self.alive <= MAX_UNDO_NODES && self.retained_bytes <= MAX_UNDO_BYTES {
                return;
            }
            // Oldest live node other than current. The hint
            // only ever advances past dead nodes (and stops
            // at a live current), so total scanning across
            // all prunes is linear in nodes ever recorded.
            let mut victim = None;
            let mut i = self.prune_hint;
            while i < self.nodes.len() {
                if self.nodes[i].alive {
                    if i == self.current {
                        // Oldest live, but untouchable for now;
                        // keep the hint here so it is the first
                        // victim once current moves on.
                        self.prune_hint = i;
                        i += 1;
                        continue;
                    }
                    victim = Some(i);
                    break;
                }
                i += 1;
            }
            let Some(victim) = victim else {
                return;
            };
            if self.prune_hint < victim && self.nodes[self.prune_hint].alive {
                // Hint sits on the (live) current node; leave
                // it there. Otherwise advance past the victim.
            } else {
                self.prune_hint = victim;
            }
            let parent = self.nodes[victim].parent;
            let children: Vec<usize> = self.nodes[victim]
                .children
                .iter()
                .copied()
                .filter(|&c| self.nodes[c].alive)
                .collect();
            for &child in &children {
                self.nodes[child].parent = parent;
            }
            if let Some(parent) = parent {
                let siblings = &mut self.nodes[parent].children;
                if let Some(pos) = siblings.iter().position(|&c| c == victim) {
                    siblings.splice(pos..=pos, children.iter().copied());
                }
                if self.nodes[parent].last_child == Some(victim) {
                    self.nodes[parent].last_child = children.first().copied();
                }
            }
            self.retained_bytes = self
                .retained_bytes
                .saturating_sub(self.nodes[victim].text.len());
            self.nodes[victim].alive = false;
            self.alive -= 1;
            self.nodes[victim].children.clear();
            self.nodes[victim].text.clear();
            self.nodes[victim].text.shrink_to_fit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_delete_replace_round_trip() {
        let mut t = PieceTable::from_text("hello world").unwrap();
        assert_eq!(t.insert(5, ",").unwrap(), 6);
        assert_eq!(t.to_text(), "hello, world");
        assert_eq!(t.delete(5, 6), 1);
        assert_eq!(t.to_text(), "hello world");
        assert_eq!(t.replace(6, 11, "there").unwrap(), 11);
        assert_eq!(t.to_text(), "hello there");
        t.validate().unwrap();
    }

    #[test]
    fn typing_coalesces_into_one_piece() {
        let mut t = PieceTable::new();
        let mut at = 0;
        for ch in "abcdef".chars() {
            at = t.insert(at, &ch.to_string()).unwrap();
        }
        assert_eq!(t.to_text(), "abcdef");
        assert_eq!(t.piece_count(), 1);
    }

    #[test]
    fn multibyte_offsets_snap_down_never_split() {
        let mut t = PieceTable::from_text("aé🎉b").unwrap();
        // Offset 2 is inside 'é' (bytes 1..3): snaps to 1.
        assert_eq!(t.clamp_boundary(2), 1);
        assert_eq!(t.insert(2, "X").unwrap(), 2);
        assert_eq!(t.to_text(), "aXé🎉b");
        // Delete range endpoints inside scalars snap down too:
        // 2 -> 1 (é start), 6 -> 3 (🎉 start), so only é goes.
        let mut t = PieceTable::from_text("aé🎉b").unwrap();
        t.delete(2, 6);
        assert_eq!(t.to_text(), "a🎉b");
        t.delete(1, 5);
        assert_eq!(t.to_text(), "ab");
        t.validate().unwrap();
    }

    #[test]
    fn hostile_offsets_clamp() {
        let mut t = PieceTable::from_text("abc").unwrap();
        assert_eq!(t.insert(usize::MAX, "!").unwrap(), 4);
        assert_eq!(t.to_text(), "abc!");
        assert_eq!(t.delete(100, 200), 0);
        assert_eq!(t.delete(3, 1), 2); // reversed range normalised
        assert_eq!(t.to_text(), "a!");
        assert_eq!(t.char_at(usize::MAX), None);
    }

    #[test]
    fn lines_track_edits() {
        let mut t = PieceTable::from_text("one\ntwo\nthree").unwrap();
        assert_eq!(t.line_count(), 3);
        assert_eq!(t.line_text(1), "two");
        t.insert(3, "\ninserted").unwrap();
        assert_eq!(t.line_count(), 4);
        assert_eq!(t.line_text(1), "inserted");
        assert_eq!(t.line_text(99), "three"); // clamps to last
        t.delete(0, 4); // "one\n"
        assert_eq!(t.line_text(0), "inserted");
        assert_eq!(t.line_count(), 3);
        t.validate().unwrap();
    }

    #[test]
    fn slice_capped_refuses_oversize() {
        let t = PieceTable::from_text("0123456789").unwrap();
        assert_eq!(t.slice_capped(2, 5, 3).unwrap(), "234");
        assert!(t.slice_capped(0, 10, 3).is_err());
        assert_eq!(t.slice_capped(8, 2, 10).unwrap(), "234567");
    }

    #[test]
    fn fragmentation_compacts_and_stays_correct() {
        let mut t = PieceTable::from_text(&"x".repeat(64)).unwrap();
        // Alternating insert/delete at scattered offsets forces
        // many pieces; correctness must survive compaction.
        for i in 0..200 {
            let at = (i * 7) % t.len_bytes().max(1);
            t.insert(at, "y").unwrap();
            t.delete(at, at + 1);
        }
        assert_eq!(t.to_text(), "x".repeat(64));
        t.compact();
        assert!(t.piece_count() <= 2);
        t.validate().unwrap();
    }

    #[test]
    fn caps_refuse_whole() {
        let mut t = PieceTable::new();
        let big = "a".repeat(MAX_INSERT_BYTES + 1);
        assert!(t.insert(0, &big).is_err());
        assert!(t.is_empty());
        assert!(PieceTable::from_text(&"a".repeat(MAX_TABLE_BYTES + 1)).is_err());
    }

    #[test]
    fn replace_refusal_leaves_text_untouched() {
        let mut t = PieceTable::from_text("keep me").unwrap();
        let big = "a".repeat(MAX_INSERT_BYTES + 1);
        assert!(t.replace(0, 4, &big).is_err());
        assert_eq!(t.to_text(), "keep me");
    }

    #[test]
    fn stats_report_retained_buffers() {
        let mut t = PieceTable::from_text("hello").unwrap();
        t.delete(0, 5);
        let s = t.stats();
        assert_eq!(s.len_bytes, 0);
        assert_eq!(s.retained_bytes, 5); // original still held
        assert_eq!(s.line_count, 1);
    }

    #[test]
    fn undo_tree_branches_instead_of_discarding() {
        let mut u = UndoTree::new("a", 1, 1, 0);
        u.record("ab", 2, 2, "type b", 1);
        u.record("abc", 3, 3, "type c", 2);
        assert_eq!(u.undo().unwrap().0, "ab");
        // Typing here forks; "abc" must survive as a branch.
        let fork = u.record("abX", 3, 3, "type X", 3);
        assert_eq!(u.current().0, "abX");
        assert_eq!(u.undo().unwrap().0, "ab");
        assert_eq!(u.branches().len(), 2);
        // Redo follows the branch we came from (the fork).
        assert_eq!(u.redo().unwrap().0, "abX");
        assert_eq!(u.current_id(), fork);
        // The other future is still reachable explicitly.
        u.undo();
        let other = u.branches().into_iter().find(|&c| c != fork).unwrap();
        assert_eq!(u.redo_to(other).unwrap().0, "abc");
        assert_eq!(u.leaves().len(), 2);
    }

    #[test]
    fn undo_tree_goto_and_info() {
        let mut u = UndoTree::new("", 0, 0, 0);
        let a = u.record("a", 1, 1, "a", 1);
        let b = u.record("ab", 2, 2, "b", 2);
        u.undo();
        u.record("aZ", 2, 2, "Z", 3);
        assert_eq!(u.goto(b).unwrap().0, "ab");
        assert_eq!(u.undo().unwrap().0, "a");
        assert_eq!(u.redo().unwrap().0, "ab"); // retraces goto route
        let info = u.info(a).unwrap();
        assert_eq!(info.children.len(), 2);
        assert_eq!(info.depth, 1);
        assert!(!info.is_leaf);
        assert!(u.info(9999).is_none());
        assert!(u.goto(9999).is_none());
    }

    #[test]
    fn undo_tree_noops_and_root() {
        let mut u = UndoTree::new("x", 1, 1, 0);
        assert!(!u.can_undo());
        assert!(u.undo().is_none());
        assert!(!u.can_redo());
        assert!(u.redo().is_none());
        // Identical state is not recorded again.
        assert_eq!(u.record("x", 1, 1, "same", 1), 0);
        assert_eq!(u.node_count(), 1);
    }

    #[test]
    fn undo_tree_prunes_oldest_leaves_over_node_cap() {
        let mut u = UndoTree::new("", 0, 0, 0);
        for i in 1..=(MAX_UNDO_NODES + 50) {
            u.record(&format!("state {i}"), i, i, "edit", i as i64);
        }
        assert!(u.node_count() <= MAX_UNDO_NODES);
        // Current path is intact: undo still works.
        assert!(u.can_undo());
        assert!(u.undo().is_some());
    }

    #[test]
    fn undo_labels_are_capped() {
        let mut u = UndoTree::new("", 0, 0, 0);
        let id = u.record("a", 1, 1, &"L".repeat(500), 1);
        assert_eq!(u.info(id).unwrap().label.chars().count(), MAX_LABEL_CHARS);
    }
    #[test]
    fn proof7_piece_table_add_buffer_reclaimed() {
        // Insert/delete churn grew the append-only add buffer
        // forever: compaction only fired on piece count.
        let mut t = PieceTable::new();
        let chunk = "x".repeat(1024 * 1024);
        for _ in 0..20 {
            t.insert(0, &chunk).unwrap();
            t.delete(0, chunk.len());
        }
        assert_eq!(t.len_bytes(), 0);
        assert!(
            t.stats().retained_bytes < 4 * 1024 * 1024,
            "retained {} bytes",
            t.stats().retained_bytes
        );
    }
}
