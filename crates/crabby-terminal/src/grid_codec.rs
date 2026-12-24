//! Terminal grid frame codec: keyframes and diffs (Leap-13).
//!
//! `damage.rs` plans *which rectangles* to repaint locally; a
//! remote pane, a recording scrubber, or a session-roaming
//! client needs the complementary thing: a compact, verifiable
//! byte encoding of a whole grid, and of the difference between
//! two grids, that a hostile or corrupted stream cannot turn
//! into a huge allocation or a half-applied frame. This is the
//! mosh/tmux-style state-sync problem reduced to a pure codec:
//!
//! - A [`Grid`] is a bounded rectangle of [`Cell`]s (scalar +
//!   opaque style word; SGR semantics live in `sgr_state.rs`)
//!   plus a cursor position.
//! - [`encode_keyframe`] / [`encode_diff`] emit a versioned
//!   frame: magic, kind, dimensions, cursor, base-grid checksum
//!   (diffs only), a run of ops, and a CRC-32 trailer. Ops are
//!   `Skip` (copy from the base grid at the same position),
//!   `Repeat` (one cell N times — blank runs, box borders), and
//!   `Literal` (a run of distinct cells). The encoder merges
//!   short skips into literals when that is cheaper and picks
//!   keyframe vs diff by actual encoded size in [`encode_frame`].
//! - [`decode_frame`] / [`apply_patch`] are total on hostile
//!   input: dimensions, cell counts, op counts, varint widths,
//!   codepoints, and total bytes are all capped *before*
//!   allocating proportionally; the CRC is verified before any
//!   op is interpreted; a diff whose base checksum or dimensions
//!   do not match the supplied grid is refused; and application
//!   is atomic — the result is built on the side and only
//!   returned whole, so a bad frame never mutates the caller's
//!   grid (it cannot: grids are values here).
//!
//! Nothing decoded is ever executed or interpreted as escape
//! sequences; cells are data. All arithmetic is checked.

/// Max grid width/height accepted.
pub const MAX_DIM: usize = 1024;
/// Max cells in one grid (512×512).
pub const MAX_CELLS: usize = 262_144;
/// Max encoded frame bytes accepted by the decoder.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Max ops in one frame.
pub const MAX_OPS: usize = 65_536;
/// Style words are opaque but bounded (flags + colour slots fit).
pub const MAX_STYLE: u32 = 0x00FF_FFFF;

const MAGIC: &[u8; 4] = b"CGF1";
const KIND_KEYFRAME: u8 = 0;
const KIND_DIFF: u8 = 1;
const OP_SKIP: u8 = 0;
const OP_REPEAT: u8 = 1;
const OP_LITERAL: u8 = 2;

/// One grid cell: a Unicode scalar and an opaque style word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cell {
    pub ch: char,
    pub style: u32,
}

impl Cell {
    pub const BLANK: Cell = Cell { ch: ' ', style: 0 };
    pub fn new(ch: char, style: u32) -> Cell {
        Cell {
            ch,
            style: style.min(MAX_STYLE),
        }
    }
    pub fn is_blank(&self) -> bool {
        *self == Cell::BLANK
    }
}

/// A bounded terminal grid snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grid {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<Cell>,
    pub cursor: (usize, usize),
}

impl Grid {
    /// Blank grid; dimensions are clamped into the caps.
    pub fn blank(cols: usize, rows: usize) -> Grid {
        let cols = cols.clamp(1, MAX_DIM);
        let rows = rows.clamp(1, MAX_DIM).min(MAX_CELLS / cols);
        Grid {
            cols,
            rows,
            cells: vec![Cell::BLANK; cols * rows],
            cursor: (0, 0),
        }
    }

    /// Build from rows of text (short rows padded, long rows and
    /// excess rows truncated). Style 0 throughout.
    pub fn from_lines(lines: &[&str], cols: usize) -> Grid {
        let cols = cols.clamp(1, MAX_DIM);
        let rows = lines.len().clamp(1, MAX_DIM).min(MAX_CELLS / cols);
        let mut grid = Grid::blank(cols, rows);
        for (y, line) in lines.iter().take(rows).enumerate() {
            // Strip ANSI escape sequences whole (proof22):
            // from_lines built grids the encoder refuses
            // when a line carried CSI. Other controls stay
            // as cells, so the encoder still refuses them
            // honestly (pinned contract). Chief-call.
            let mut x = 0usize;
            let mut chars = line.chars().peekable();
            'row: while x < cols {
                let Some(ch) = chars.next() else { break };
                if ch == '\x1b' {
                    match chars.peek() {
                        Some('[') => {
                            chars.next();
                            // Bounded examined input, like
                            // the string branch below: an
                            // unterminated CSI parameter
                            // flood was scanned whole and
                            // its tail printed (proof25).
                            // Past the cap the row truncates:
                            // sequence bytes never become
                            // cells.
                            let mut examined = 0usize;
                            let mut terminated = false;
                            for c in chars.by_ref().take(8192) {
                                examined += 1;
                                if ('\x40'..='\x7e').contains(&c) {
                                    terminated = true;
                                    break;
                                }
                            }
                            if !terminated && examined >= 8192 {
                                break 'row;
                            }
                        }
                        Some(']') | Some('P') | Some('X') | Some('^') | Some('_') => {
                            chars.next();
                            let mut prev = '\0';
                            // Bounded examined input (proof23):
                            // an unterminated mega-OSC must not
                            // be scanned whole to fill one row.
                            // Past the cap the row truncates
                            // rather than printing the tail
                            // as cells (proof25).
                            let mut examined = 0usize;
                            let mut terminated = false;
                            for c in chars.by_ref().take(8192) {
                                examined += 1;
                                if c == '\x07' || (prev == '\x1b' && c == '\\') {
                                    terminated = true;
                                    break;
                                }
                                prev = c;
                            }
                            if !terminated && examined >= 8192 {
                                break 'row;
                            }
                        }
                        // ESC ESC: the second ESC starts the
                        // real sequence (proof23).
                        Some('\x1b') => {}
                        Some(_) => {
                            // Intermediates + final whole
                            // (proof23): ESC ( B designation
                            // left B as a cell.
                            let mut c = chars.next().unwrap_or('\0');
                            let mut examined = 0usize;
                            while ('\x20'..='\x2f').contains(&c) && examined < 8192 {
                                examined += 1;
                                match chars.next() {
                                    Some(next) => c = next,
                                    None => break,
                                }
                            }
                            if examined >= 8192 && ('\x20'..='\x2f').contains(&c) {
                                break 'row;
                            }
                        }
                        None => {}
                    }
                    continue;
                }
                grid.cells[y * cols + x] = Cell::new(ch, 0);
                x += 1;
            }
        }
        grid
    }

    pub fn get(&self, x: usize, y: usize) -> Option<Cell> {
        if x >= self.cols || y >= self.rows {
            return None;
        }
        self.cells
            .get(y.checked_mul(self.cols)?.checked_add(x)?)
            .copied()
    }

    /// Set a cell; out-of-bounds writes are ignored (returns false).
    pub fn set(&mut self, x: usize, y: usize, cell: Cell) -> bool {
        if x >= self.cols || y >= self.rows {
            return false;
        }
        match y
            .checked_mul(self.cols)
            .and_then(|i| i.checked_add(x))
            .and_then(|i| self.cells.get_mut(i))
        {
            Some(slot) => {
                *slot = Cell::new(cell.ch, cell.style);
                true
            }
            None => false,
        }
    }

    pub fn cell_count(&self) -> usize {
        self.cells.len()
    }

    pub fn non_blank(&self) -> usize {
        self.cells.iter().filter(|c| !c.is_blank()).count()
    }

    /// FNV-1a checksum over dimensions, cursor, and cells. Used
    /// as the diff base identity: two grids with the same
    /// checksum are treated as the same base (collision would
    /// need a crafted grid; the frame CRC still guards bytes).
    pub fn checksum(&self) -> u32 {
        let mut hash: u32 = 0x811c_9dc5;
        let mut mix = |v: u32| {
            for byte in v.to_le_bytes() {
                hash ^= byte as u32;
                hash = hash.wrapping_mul(0x0100_0193);
            }
        };
        // Mix full usize dimensions (proof22): truncating
        // to u32 made cols differing by 2^32 collide, and
        // a forged oversized cell vec was scanned whole.
        // Chief-call: checksum values change.
        let mut mix_usize = |v: usize| {
            mix(v as u32);
            mix((v >> 32) as u32);
        };
        mix_usize(self.cols);
        mix_usize(self.rows);
        mix_usize(self.cursor.0);
        mix_usize(self.cursor.1);
        mix_usize(self.cells.len());
        for cell in self.cells.iter().take(MAX_CELLS) {
            mix(cell.ch as u32);
            mix(cell.style);
        }
        hash
    }

    fn is_valid(&self) -> bool {
        self.cols >= 1
            && self.rows >= 1
            && self.cols <= MAX_DIM
            && self.rows <= MAX_DIM
            && self
                .cols
                .checked_mul(self.rows)
                .map(|n| n == self.cells.len() && n <= MAX_CELLS)
                .unwrap_or(false)
            && self.cursor.0 < self.cols
            && self.cursor.1 < self.rows
            // Every cell must be one the decoder would accept:
            // fields are public, so a caller can construct cells
            // Cell::new would have clamped (style above MAX_STYLE)
            // or that have no cell representation (control
            // scalars other than tab). Encoding such a grid used
            // to succeed and produce a frame decode then refused.
            && self.cells.iter().all(|cell| cell_is_encodable(*cell))
    }
}

/// The decoder's cell rules, shared with encoder validation so
/// the encoder can never emit a frame the decoder refuses:
/// no control scalars except tab, style within [`MAX_STYLE`].
fn cell_is_encodable(cell: Cell) -> bool {
    let cp = cell.ch as u32;
    cell.style <= MAX_STYLE && (cp >= 0x20 && !(0x7F..=0x9F).contains(&cp) || cell.ch == '\t')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    TooLarge,
    BadMagic,
    BadKind,
    BadCrc,
    Truncated,
    BadVarint,
    BadDimensions,
    BadCodepoint,
    BadStyle,
    TooManyOps,
    /// Ops overrun or underfill the grid.
    CellCountMismatch,
    /// Diff base checksum/dimensions do not match the grid given.
    BaseMismatch,
    /// A diff was handed to the keyframe-only decoder.
    NeedsBase,
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CodecError::TooLarge => "frame too large",
            CodecError::BadMagic => "bad frame magic",
            CodecError::BadKind => "unknown frame kind",
            CodecError::BadCrc => "frame CRC mismatch",
            CodecError::Truncated => "frame truncated",
            CodecError::BadVarint => "bad varint",
            CodecError::BadDimensions => "bad grid dimensions",
            CodecError::BadCodepoint => "bad cell codepoint",
            CodecError::BadStyle => "cell style out of range",
            CodecError::TooManyOps => "too many frame ops",
            CodecError::CellCountMismatch => "frame ops do not fill the grid exactly",
            CodecError::BaseMismatch => "diff base does not match supplied grid",
            CodecError::NeedsBase => "diff frame needs a base grid",
        })
    }
}
impl std::error::Error for CodecError {}

/// CRC-32 (IEEE, reflected) — small bitwise implementation;
/// frames are capped at 4 MiB so a table is unnecessary weight.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn put_varint(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn varint_len(mut value: u32) -> usize {
    let mut n = 1;
    while value >= 0x80 {
        value >>= 7;
        n += 1;
    }
    n
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CodecError> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or(CodecError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }
    fn varint(&mut self) -> Result<u32, CodecError> {
        let mut value: u64 = 0;
        for i in 0..5 {
            let byte = self.byte()?;
            value |= ((byte & 0x7F) as u64) << (7 * i);
            if byte & 0x80 == 0 {
                // Canonical form only: an overlong encoding
                // (leading zero group) is not a frame this
                // encoder emits (proof 12).
                if i > 0 && byte == 0 {
                    return Err(CodecError::BadVarint);
                }
                if value > u32::MAX as u64 {
                    return Err(CodecError::BadVarint);
                }
                return Ok(value as u32);
            }
        }
        Err(CodecError::BadVarint)
    }
    fn cell(&mut self) -> Result<Cell, CodecError> {
        let cp = self.varint()?;
        let ch = char::from_u32(cp).ok_or(CodecError::BadCodepoint)?;
        if ((ch as u32) < 0x20 || (0x7F..=0x9F).contains(&(ch as u32))) && ch != '\t' {
            // Control scalars have no cell representation; a frame
            // carrying one is crafted or corrupt.
            return Err(CodecError::BadCodepoint);
        }
        let style = self.varint()?;
        if style > MAX_STYLE {
            return Err(CodecError::BadStyle);
        }
        Ok(Cell { ch, style })
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
}

fn put_cell(out: &mut Vec<u8>, cell: Cell) {
    put_varint(out, cell.ch as u32);
    put_varint(out, cell.style);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameStats {
    pub bytes: usize,
    pub ops: usize,
    pub skips: usize,
    pub repeats: usize,
    pub literals: usize,
    pub cells: usize,
    pub is_diff: bool,
}

impl FrameStats {
    /// Encoded bytes per mille of a naive 8-bytes-per-cell dump.
    pub fn ratio_permille(&self) -> usize {
        let naive = self.cells.saturating_mul(8).max(1);
        self.bytes.saturating_mul(1000) / naive
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Skip(usize),
    Repeat(Cell, usize),
    Literal(Vec<Cell>),
}

/// Plan ops for `next` against optional `base` (same dimensions).
/// Greedy run detection: unchanged runs become skips (merged
/// into literals when shorter than ~3 cells, since a skip op
/// costs 2+ bytes and breaks a literal run), identical-cell
/// runs of 3+ become repeats, the rest accumulate as literals.
fn plan_ops(base: Option<&Grid>, next: &Grid) -> Vec<Op> {
    let n = next.cells.len();
    let unchanged = |i: usize| base.map(|b| b.cells[i] == next.cells[i]).unwrap_or(false);
    let mut ops: Vec<Op> = Vec::new();
    let mut literal: Vec<Cell> = Vec::new();
    let flush = |ops: &mut Vec<Op>, literal: &mut Vec<Cell>| {
        if !literal.is_empty() {
            ops.push(Op::Literal(std::mem::take(literal)));
        }
    };
    let mut i = 0usize;
    while i < n {
        if unchanged(i) {
            let start = i;
            while i < n && unchanged(i) {
                i += 1;
            }
            let run = i - start;
            // A skip costs 1 + varint(run); folding the run into
            // a literal costs the cells themselves. Short runs
            // between literals are cheaper folded.
            if run >= 3 || (literal.is_empty() && i >= n) || literal.is_empty() && run >= 2 {
                flush(&mut ops, &mut literal);
                ops.push(Op::Skip(run));
            } else {
                literal.extend_from_slice(&next.cells[start..i]);
            }
            continue;
        }
        // Repeat run of the same (changed) cell.
        let cell = next.cells[i];
        let mut j = i + 1;
        while j < n && next.cells[j] == cell && !unchanged(j) {
            j += 1;
        }
        if j - i >= 3 {
            flush(&mut ops, &mut literal);
            ops.push(Op::Repeat(cell, j - i));
            i = j;
        } else {
            literal.push(cell);
            i += 1;
        }
    }
    flush(&mut ops, &mut literal);
    ops
}

fn encode_with(base: Option<&Grid>, next: &Grid) -> (Vec<u8>, FrameStats) {
    let mut ops = plan_ops(base, next);
    if ops.len() > MAX_OPS {
        // Alternating short runs on a max-size grid plan
        // more ops than the decoder accepts; emitting them
        // would produce a frame our own decoder refuses.
        // One literal op always fits (cells are capped).
        ops = vec![Op::Literal(next.cells.clone())];
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(if base.is_some() {
        KIND_DIFF
    } else {
        KIND_KEYFRAME
    });
    put_varint(&mut out, next.cols as u32);
    put_varint(&mut out, next.rows as u32);
    put_varint(&mut out, next.cursor.0 as u32);
    put_varint(&mut out, next.cursor.1 as u32);
    if let Some(b) = base {
        out.extend_from_slice(&b.checksum().to_le_bytes());
    }
    let mut stats = FrameStats {
        cells: next.cells.len(),
        is_diff: base.is_some(),
        ..Default::default()
    };
    for op in &ops {
        stats.ops += 1;
        match op {
            Op::Skip(run) => {
                stats.skips += 1;
                out.push(OP_SKIP);
                put_varint(&mut out, *run as u32);
            }
            Op::Repeat(cell, run) => {
                stats.repeats += 1;
                out.push(OP_REPEAT);
                put_varint(&mut out, *run as u32);
                put_cell(&mut out, *cell);
            }
            Op::Literal(cells) => {
                stats.literals += cells.len();
                out.push(OP_LITERAL);
                put_varint(&mut out, cells.len() as u32);
                for cell in cells {
                    put_cell(&mut out, *cell);
                }
            }
        }
    }
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    stats.bytes = out.len();
    (out, stats)
}

/// Encode a self-contained keyframe. Invalid grids (see caps)
/// are refused rather than encoded into something undecodable.
pub fn encode_keyframe(grid: &Grid) -> Result<(Vec<u8>, FrameStats), CodecError> {
    if !grid.is_valid() {
        return Err(CodecError::BadDimensions);
    }
    Ok(encode_with(None, grid))
}

/// Encode `next` as a diff against `base`. Falls back to a
/// keyframe when dimensions differ (a resize invalidates
/// position-wise copying) — the returned stats say which.
pub fn encode_diff(base: &Grid, next: &Grid) -> Result<(Vec<u8>, FrameStats), CodecError> {
    if !base.is_valid() || !next.is_valid() {
        return Err(CodecError::BadDimensions);
    }
    if base.cols != next.cols || base.rows != next.rows {
        return encode_keyframe(next);
    }
    Ok(encode_with(Some(base), next))
}

/// Encode whichever of keyframe/diff is smaller for this pair.
pub fn encode_frame(base: Option<&Grid>, next: &Grid) -> Result<(Vec<u8>, FrameStats), CodecError> {
    let key = encode_keyframe(next)?;
    match base {
        None => Ok(key),
        Some(b) => {
            // The base is only an optimisation hint: a
            // stale/corrupt base falls back to the keyframe
            // instead of hard-failing a frame that encoded
            // fine (proof 19). Only an invalid `next`
            // refuses (encode_keyframe above).
            let diff = match encode_diff(b, next) {
                Ok(diff) => diff,
                Err(_) => return Ok(key),
            };
            if diff.0.len() < key.0.len() {
                Ok(diff)
            } else {
                Ok(key)
            }
        }
    }
}

struct Header {
    is_diff: bool,
    cols: usize,
    rows: usize,
    cursor: (usize, usize),
    base_checksum: Option<u32>,
}

fn parse_header(bytes: &[u8]) -> Result<(Header, usize), CodecError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(CodecError::TooLarge);
    }
    if bytes.len() >= MAGIC.len() && &bytes[..4] != MAGIC {
        return Err(CodecError::BadMagic);
    }
    if bytes.len() < MAGIC.len() + 1 + 4 {
        return Err(CodecError::Truncated);
    }
    // CRC before interpretation: corrupt bytes never reach ops.
    let (body, trailer) = bytes.split_at(bytes.len() - 4);
    let stored = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if crc32(body) != stored {
        return Err(CodecError::BadCrc);
    }
    let mut reader = Reader {
        bytes: body,
        pos: 4,
    };
    let kind = reader.byte()?;
    let is_diff = match kind {
        KIND_KEYFRAME => false,
        KIND_DIFF => true,
        _ => return Err(CodecError::BadKind),
    };
    let cols = reader.varint()? as usize;
    let rows = reader.varint()? as usize;
    if cols == 0 || rows == 0 || cols > MAX_DIM || rows > MAX_DIM {
        return Err(CodecError::BadDimensions);
    }
    let cells = cols.checked_mul(rows).ok_or(CodecError::BadDimensions)?;
    if cells > MAX_CELLS {
        return Err(CodecError::BadDimensions);
    }
    let cx = reader.varint()? as usize;
    let cy = reader.varint()? as usize;
    if cx >= cols || cy >= rows {
        return Err(CodecError::BadDimensions);
    }
    let base_checksum = if is_diff {
        let mut raw = [0u8; 4];
        for slot in raw.iter_mut() {
            *slot = reader.byte()?;
        }
        Some(u32::from_le_bytes(raw))
    } else {
        None
    };
    Ok((
        Header {
            is_diff,
            cols,
            rows,
            cursor: (cx, cy),
            base_checksum,
        },
        reader.pos,
    ))
}

/// Decode a keyframe. Diff frames are refused with
/// [`CodecError::NeedsBase`] rather than guessed at.
pub fn decode_frame(bytes: &[u8]) -> Result<Grid, CodecError> {
    let (header, _) = parse_header(bytes)?;
    if header.is_diff {
        return Err(CodecError::NeedsBase);
    }
    apply_ops(None, bytes, &header)
}

/// Apply a frame (keyframe or diff) on top of `base`, atomically:
/// either the complete new grid, or an error and no grid.
pub fn apply_patch(base: &Grid, bytes: &[u8]) -> Result<Grid, CodecError> {
    let (header, _) = parse_header(bytes)?;
    if header.is_diff {
        if !base.is_valid()
            || base.cols != header.cols
            || base.rows != header.rows
            || header.base_checksum != Some(base.checksum())
        {
            return Err(CodecError::BaseMismatch);
        }
        apply_ops(Some(base), bytes, &header)
    } else {
        apply_ops(None, bytes, &header)
    }
}

fn apply_ops(base: Option<&Grid>, bytes: &[u8], header: &Header) -> Result<Grid, CodecError> {
    let (_, header_len) = parse_header(bytes)?;
    let body = &bytes[..bytes.len() - 4];
    let mut reader = Reader {
        bytes: body,
        pos: header_len,
    };
    let total = header.cols * header.rows;
    let mut cells: Vec<Cell> = Vec::with_capacity(total);
    let mut ops = 0usize;
    while reader.remaining() > 0 {
        ops += 1;
        if ops > MAX_OPS {
            return Err(CodecError::TooManyOps);
        }
        let op = reader.byte()?;
        match op {
            OP_SKIP => {
                let run = reader.varint()? as usize;
                let base = base.ok_or(CodecError::NeedsBase)?;
                if run == 0
                    || cells
                        .len()
                        .checked_add(run)
                        .map(|n| n > total)
                        .unwrap_or(true)
                {
                    return Err(CodecError::CellCountMismatch);
                }
                cells.extend_from_slice(&base.cells[cells.len()..cells.len() + run]);
            }
            OP_REPEAT => {
                let run = reader.varint()? as usize;
                let cell = reader.cell()?;
                if run == 0
                    || cells
                        .len()
                        .checked_add(run)
                        .map(|n| n > total)
                        .unwrap_or(true)
                {
                    return Err(CodecError::CellCountMismatch);
                }
                cells.resize(cells.len() + run, cell);
            }
            OP_LITERAL => {
                let run = reader.varint()? as usize;
                if run == 0
                    || cells
                        .len()
                        .checked_add(run)
                        .map(|n| n > total)
                        .unwrap_or(true)
                {
                    return Err(CodecError::CellCountMismatch);
                }
                // Each literal cell needs at least 2 bytes; refuse
                // before looping on a crafted count.
                if run > reader.remaining() / 2 + 1 {
                    return Err(CodecError::Truncated);
                }
                for _ in 0..run {
                    cells.push(reader.cell()?);
                }
            }
            _ => return Err(CodecError::BadKind),
        }
    }
    if cells.len() != total {
        return Err(CodecError::CellCountMismatch);
    }
    Ok(Grid {
        cols: header.cols,
        rows: header.rows,
        cells,
        cursor: header.cursor,
    })
}

/// Counts-only summary for agent/audit surfaces.
pub fn summary(stats: &FrameStats) -> String {
    format!(
        "grid frame: {} {} byte(s), {} op(s) ({} skip, {} repeat, {} literal cell(s)), {} cell(s), {} permille of naive",
        if stats.is_diff { "diff" } else { "keyframe" },
        stats.bytes,
        stats.ops,
        stats.skips,
        stats.repeats,
        stats.literals,
        stats.cells,
        stats.ratio_permille()
    )
}

/// Estimated encoded size of a keyframe without building it
/// (planner surface): header + per-run op costs.
pub fn estimate_keyframe_bytes(grid: &Grid) -> usize {
    if !grid.is_valid() {
        return 0;
    }
    let mut ops = plan_ops(None, grid);
    if ops.len() > MAX_OPS {
        // Mirror encode_with's op-cap fallback.
        ops = vec![Op::Literal(grid.cells.clone())];
    }
    let mut bytes = 4
        + 1
        + varint_len(grid.cols as u32)
        + varint_len(grid.rows as u32)
        + varint_len(grid.cursor.0 as u32)
        + varint_len(grid.cursor.1 as u32)
        + 4;
    for op in &ops {
        bytes += match op {
            Op::Skip(run) => 1 + varint_len(*run as u32),
            Op::Repeat(cell, run) => {
                1 + varint_len(*run as u32) + varint_len(cell.ch as u32) + varint_len(cell.style)
            }
            Op::Literal(cells) => {
                1 + varint_len(cells.len() as u32)
                    + cells
                        .iter()
                        .map(|c| varint_len(c.ch as u32) + varint_len(c.style))
                        .sum::<usize>()
            }
        };
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Grid {
        let mut g = Grid::from_lines(&["hello world", "second line", ""], 20);
        g.cursor = (5, 1);
        g.set(0, 0, Cell::new('H', 7));
        g
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn keyframe_round_trip() {
        let g = sample();
        let (bytes, stats) = encode_keyframe(&g).unwrap();
        assert!(!stats.is_diff);
        assert_eq!(decode_frame(&bytes).unwrap(), g);
        assert_eq!(estimate_keyframe_bytes(&g), bytes.len());
    }

    #[test]
    fn diff_round_trip_and_smaller() {
        let base = sample();
        let mut next = base.clone();
        next.set(6, 0, Cell::new('W', 0));
        next.cursor = (7, 0);
        let (bytes, stats) = encode_diff(&base, &next).unwrap();
        assert!(stats.is_diff && stats.skips >= 1);
        assert_eq!(apply_patch(&base, &bytes).unwrap(), next);
        let (key, _) = encode_keyframe(&next).unwrap();
        assert!(bytes.len() < key.len());
        // Diff through the keyframe decoder is refused.
        assert_eq!(decode_frame(&bytes), Err(CodecError::NeedsBase));
    }

    #[test]
    fn blank_and_repeat_compress() {
        let g = Grid::blank(80, 24);
        let (bytes, stats) = encode_keyframe(&g).unwrap();
        assert!(bytes.len() < 40, "blank frame {} bytes", bytes.len());
        assert_eq!(stats.repeats, 1);
        assert_eq!(decode_frame(&bytes).unwrap(), g);
        let border = Grid::from_lines(&["────────────────────"], 20);
        let (bytes, _) = encode_keyframe(&border).unwrap();
        assert_eq!(decode_frame(&bytes).unwrap(), border);
    }

    #[test]
    fn resize_diff_falls_back_to_keyframe() {
        let base = Grid::blank(80, 24);
        let next = Grid::blank(40, 10);
        let (bytes, stats) = encode_diff(&base, &next).unwrap();
        assert!(!stats.is_diff);
        assert_eq!(apply_patch(&base, &bytes).unwrap(), next);
    }

    #[test]
    fn corrupt_and_hostile_frames_refused() {
        let g = sample();
        let (mut bytes, _) = encode_keyframe(&g).unwrap();
        bytes[10] ^= 0xFF;
        assert_eq!(decode_frame(&bytes), Err(CodecError::BadCrc));
        assert_eq!(decode_frame(b"XXXX...."), Err(CodecError::BadMagic));
        assert_eq!(decode_frame(b""), Err(CodecError::Truncated));
        assert_eq!(
            decode_frame(&vec![0u8; MAX_FRAME_BYTES + 1]),
            Err(CodecError::TooLarge)
        );
        // Crafted huge dimensions with a valid CRC still refuse
        // before allocating.
        let mut evil = Vec::new();
        evil.extend_from_slice(MAGIC);
        evil.push(KIND_KEYFRAME);
        put_varint(&mut evil, 100_000);
        put_varint(&mut evil, 100_000);
        put_varint(&mut evil, 0);
        put_varint(&mut evil, 0);
        let crc = crc32(&evil);
        evil.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(decode_frame(&evil), Err(CodecError::BadDimensions));
    }

    #[test]
    fn diff_base_mismatch_refused_atomically() {
        let base = sample();
        let mut next = base.clone();
        next.set(1, 1, Cell::new('X', 0));
        let (bytes, _) = encode_diff(&base, &next).unwrap();
        let other = Grid::blank(20, 3);
        assert_eq!(apply_patch(&other, &bytes), Err(CodecError::BaseMismatch));
        // Base is a value: failed application cannot mutate it.
        assert_eq!(other, Grid::blank(20, 3));
    }

    #[test]
    fn overrun_ops_refused() {
        // Keyframe claiming a repeat longer than the grid.
        let mut evil = Vec::new();
        evil.extend_from_slice(MAGIC);
        evil.push(KIND_KEYFRAME);
        put_varint(&mut evil, 4);
        put_varint(&mut evil, 1);
        put_varint(&mut evil, 0);
        put_varint(&mut evil, 0);
        evil.push(OP_REPEAT);
        put_varint(&mut evil, 9999);
        put_cell(&mut evil, Cell::BLANK);
        let crc = crc32(&evil);
        evil.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(decode_frame(&evil), Err(CodecError::CellCountMismatch));
    }

    #[test]
    fn unicode_and_styles_round_trip() {
        let mut g = Grid::from_lines(&["héllo → 世界 🎉"], 16);
        g.set(0, 0, Cell::new('h', MAX_STYLE));
        let (bytes, _) = encode_keyframe(&g).unwrap();
        assert_eq!(decode_frame(&bytes).unwrap(), g);
    }

    #[test]
    fn encode_frame_picks_smaller() {
        let base = sample();
        let (_, stats) = encode_frame(Some(&base), &base).unwrap();
        assert!(stats.is_diff, "identical grids diff to skips");
        let (_, stats) = encode_frame(None, &base).unwrap();
        assert!(!stats.is_diff);
    }

    #[test]
    fn invalid_grid_refused() {
        let mut g = Grid::blank(10, 2);
        g.cells.pop();
        assert_eq!(encode_keyframe(&g), Err(CodecError::BadDimensions));
        assert_eq!(estimate_keyframe_bytes(&g), 0);
    }

    #[test]
    fn encoder_refuses_cells_decoder_would_refuse() {
        // Regression (Glint #687.6): pub fields let callers build
        // cells Cell::new would clamp; encoding must refuse
        // rather than emit an undecodable frame.
        let mut g = Grid::blank(4, 1);
        g.cells[0] = Cell {
            ch: '\u{1}',
            style: 0,
        };
        assert_eq!(encode_keyframe(&g), Err(CodecError::BadDimensions));
        assert_eq!(estimate_keyframe_bytes(&g), 0);
        let mut g = Grid::blank(4, 1);
        g.cells[0] = Cell {
            ch: 'x',
            style: MAX_STYLE + 1,
        };
        assert_eq!(encode_keyframe(&g), Err(CodecError::BadDimensions));
        // Diff against / from such a grid refuses too.
        let base = Grid::blank(4, 1);
        assert_eq!(encode_diff(&base, &g), Err(CodecError::BadDimensions));
        assert_eq!(encode_diff(&g, &base), Err(CodecError::BadDimensions));
        // Tab is the one encodable control and round-trips.
        let mut g = Grid::blank(4, 1);
        g.cells[0] = Cell {
            ch: '\t',
            style: MAX_STYLE,
        };
        let (bytes, _) = encode_keyframe(&g).unwrap();
        assert_eq!(decode_frame(&bytes).unwrap(), g);
        // Control chars arriving via from_lines are refused at
        // encode time, not silently emitted.
        let g = Grid::from_lines(&["a\u{7}b"], 4);
        assert_eq!(encode_keyframe(&g), Err(CodecError::BadDimensions));
    }

    #[test]
    fn summary_counts_only() {
        let (_, stats) = encode_keyframe(&sample()).unwrap();
        let s = summary(&stats);
        assert!(s.contains("keyframe"));
        assert!(!s.contains("hello"));
    }
}
