//! Chunked rope text core (Leap-12): a balanced-chunk rope as
//! pure logic, complementing the piece table in `piecetable.rs`.
//!
//! The piece table optimises for undo history over an immutable
//! original; a rope optimises for split/merge (two documents
//! joined, a selection lifted out, a buffer forked for a
//! preview) and for metric queries (line of offset, offset of
//! line) without materialising the whole text. This module is
//! that core, headless and GUI-free:
//!
//! - [`Rope`]: an ordered list of bounded chunks, each with
//!   cached byte/char/line metrics. Construction chunks on char
//!   boundaries, preferring to break just after a newline so
//!   most chunks are whole lines. `insert` / `delete` /
//!   `replace` touch only the affected chunk (splitting it when
//!   it outgrows [`MAX_CHUNK_BYTES`]); `split_at` and `concat`
//!   are the rope-defining operations and never copy more than
//!   the boundary chunk.
//! - Metric queries ([`Rope::line_of_offset`],
//!   [`Rope::offset_of_line`], [`Rope::line`],
//!   [`Rope::char_at`]) walk chunk metrics, not text.
//! - [`Rope::rebalance`] merges undersized neighbours and
//!   splits oversized chunks; [`Rope::stats`] reports
//!   fragmentation so a host can decide when to bother.
//! - [`Rope::validate`] re-derives every cached metric from the
//!   chunk text and reports the first inconsistency — the
//!   invariant checker tests (and paranoid hosts) lean on.
//!
//! Hostile-input rules, matching the rest of the crate:
//! - All offsets are byte offsets, clamped into range and
//!   snapped down to a char boundary; no operation can split a
//!   scalar or panic on a stale/hostile offset.
//! - Total bytes, single inserts, chunk count and slice
//!   materialisation are capped; refusals are `Err`/`false`,
//!   never silent truncation of the user's text.
//! - Metric arithmetic is checked/saturating throughout.

/// Cap on total bytes held by one rope.
pub const MAX_ROPE_BYTES: usize = 64 * 1024 * 1024;
/// Cap on bytes in one insert.
pub const MAX_ROPE_INSERT_BYTES: usize = 16 * 1024 * 1024;
/// Target chunk size when chunking fresh text.
pub const TARGET_CHUNK_BYTES: usize = 1024;
/// Hard chunk ceiling; a chunk grown past this by edits splits.
pub const MAX_CHUNK_BYTES: usize = 4096;
/// Chunks smaller than this are merge candidates in rebalance.
pub const MIN_CHUNK_BYTES: usize = 256;
/// Cap on chunk count; past it construction/edits rebalance or
/// refuse rather than growing without bound. Sized against
/// [`MAX_ROPE_BYTES`]: a full 64 MiB rope at the >= 2 KiB
/// effective chunk size `chunk_text` uses for large inputs
/// needs at most 32,768 chunks, so the byte cap — not the
/// chunk cap — is what refuses oversized text.
pub const MAX_CHUNKS: usize = 32_768;
/// Cap on bytes materialised by one `slice` call.
pub const MAX_SLICE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Chunk {
    text: String,
    chars: usize,
    /// Count of `\n` in `text`.
    newlines: usize,
}

impl Chunk {
    fn new(text: String) -> Chunk {
        let chars = text.chars().count();
        let newlines = text.bytes().filter(|b| *b == b'\n').count();
        Chunk {
            text,
            chars,
            newlines,
        }
    }
    fn bytes(&self) -> usize {
        self.text.len()
    }
}

/// Fragmentation/health snapshot of a rope (counts only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RopeStats {
    pub bytes: usize,
    pub chars: usize,
    /// Logical lines: newlines + 1 (empty rope = 1 empty line,
    /// matching the document model), except a trailing newline
    /// still yields a final empty line.
    pub lines: usize,
    pub chunks: usize,
    pub smallest_chunk: usize,
    pub largest_chunk: usize,
    /// Chunks under [`MIN_CHUNK_BYTES`] (merge candidates).
    pub undersized_chunks: usize,
    /// 0 (perfectly even) ..= 100 (maximally fragmented),
    /// derived from undersized share and size spread.
    pub fragmentation: usize,
    /// Estimated tree depth if these chunks were leaves of a
    /// balanced binary tree: ceil(log2(chunks)).
    pub estimated_depth: usize,
}

impl RopeStats {
    pub fn summary(&self) -> String {
        format!(
            "{} bytes, {} chars, {} lines, {} chunks, fragmentation {}",
            self.bytes, self.chars, self.lines, self.chunks, self.fragmentation
        )
    }
}

/// A chunked rope. See module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rope {
    chunks: Vec<Chunk>,
    bytes: usize,
}

impl Default for Rope {
    /// An empty rope with its one empty chunk. The derived
    /// Default gave zero chunks, violating the invariant
    /// every method relies on (`line_of_offset`/`insert`
    /// indexed `chunks[0]` and panicked).
    fn default() -> Rope {
        Rope::new()
    }
}

fn snap_down(text: &str, mut offset: usize) -> usize {
    if offset >= text.len() {
        return text.len();
    }
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

/// Split `text` into chunk strings of at most
/// [`MAX_CHUNK_BYTES`], preferring breaks after a newline once
/// past [`TARGET_CHUNK_BYTES`]. Never splits a scalar.
///
/// For large inputs the newline search starts later — at
/// `ceil(len / MAX_CHUNKS)` — so every non-final chunk is at
/// least that large and the chunk count stays within
/// [`MAX_CHUNKS`] for any text within [`MAX_ROPE_BYTES`].
/// Without this, line-structured text chunked at ~1 KiB hit
/// the chunk cap around 17-32 MiB and `from_str` refused text
/// well under the 64 MiB byte cap. If no newline falls in the
/// window, the cut is hard at [`MAX_CHUNK_BYTES`] (snapped to
/// a char boundary).
/// Cut offsets `chunk_text` would use, without copying.
fn chunk_cuts(text: &str) -> Vec<usize> {
    let mut cuts = Vec::new();
    let min_chunk = text.len().div_ceil(MAX_CHUNKS);
    let search_start = TARGET_CHUNK_BYTES.max(min_chunk).min(MAX_CHUNK_BYTES);
    let mut rest = text;
    let mut base = 0usize;
    while rest.len() > MAX_CHUNK_BYTES {
        let window_end = snap_down(rest, MAX_CHUNK_BYTES);
        let mut cut = None;
        let mut i = search_start.min(window_end);
        while i < window_end {
            if rest.as_bytes()[i] == b'\n' {
                cut = Some(i + 1);
                break;
            }
            i += 1;
        }
        let cut = cut.unwrap_or(window_end).max(1);
        let cut = snap_down(rest, cut);
        let cut = if cut == 0 {
            rest.chars().next().map_or(rest.len(), |c| c.len_utf8())
        } else {
            cut
        };
        base += cut;
        cuts.push(base);
        rest = &rest[cut..];
    }
    if !rest.is_empty() || cuts.is_empty() {
        cuts.push(text.len());
    }
    cuts
}

fn chunk_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut prev = 0usize;
    for cut in chunk_cuts(text) {
        out.push(text[prev..cut].to_string());
        prev = cut;
    }
    out
}

impl Rope {
    pub fn new() -> Rope {
        Rope {
            chunks: vec![Chunk::new(String::new())],
            bytes: 0,
        }
    }

    /// Build from text. Refuses (whole, never truncated) text
    /// over [`MAX_ROPE_BYTES`].
    pub fn from_str(text: &str) -> Result<Rope, String> {
        if text.len() > MAX_ROPE_BYTES {
            return Err(format!(
                "text of {} bytes exceeds rope cap {MAX_ROPE_BYTES}",
                text.len()
            ));
        }
        let chunks: Vec<Chunk> = chunk_text(text).into_iter().map(Chunk::new).collect();
        if chunks.len() > MAX_CHUNKS {
            return Err("text would need too many chunks".into());
        }
        Ok(Rope {
            bytes: text.len(),
            chunks,
        })
    }

    pub fn len_bytes(&self) -> usize {
        self.bytes
    }
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }
    pub fn len_chars(&self) -> usize {
        self.chunks.iter().map(|c| c.chars).sum()
    }
    pub fn len_lines(&self) -> usize {
        self.chunks.iter().map(|c| c.newlines).sum::<usize>() + 1
    }
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Locate (chunk index, byte offset inside chunk) for a
    /// global byte offset already clamped to `0..=bytes`.
    fn locate(&self, offset: usize) -> (usize, usize) {
        let mut acc = 0usize;
        for (i, c) in self.chunks.iter().enumerate() {
            let end = acc + c.bytes();
            if offset < end || i + 1 == self.chunks.len() {
                return (i, offset - acc);
            }
            acc = end;
        }
        (0, 0)
    }

    /// Snap a global offset down to a char boundary.
    fn snap(&self, offset: usize) -> usize {
        let offset = offset.min(self.bytes);
        let (i, inner) = self.locate(offset);
        // An offset exactly at a chunk seam is a boundary by
        // construction (chunks never split scalars).
        if inner == 0 {
            return offset;
        }
        let snapped = snap_down(&self.chunks[i].text, inner);
        offset - (inner - snapped)
    }

    pub fn char_at(&self, offset: usize) -> Option<char> {
        let offset = self.snap(offset);
        if offset >= self.bytes {
            return None;
        }
        let (i, inner) = self.locate(offset);
        self.chunks[i].text[inner..].chars().next()
    }

    /// Materialise the whole text. Caller knows the size via
    /// [`Rope::len_bytes`]; capped by construction.
    pub fn to_string(&self) -> String {
        let mut out = String::with_capacity(self.bytes);
        for c in &self.chunks {
            out.push_str(&c.text);
        }
        out
    }

    /// Materialise `start..end` (clamped, snapped). Refuses
    /// ranges over [`MAX_SLICE_BYTES`].
    pub fn slice(&self, start: usize, end: usize) -> Result<String, String> {
        let start = self.snap(start);
        let end = self.snap(end.max(start));
        let want = end - start;
        if want > MAX_SLICE_BYTES {
            return Err(format!(
                "slice of {want} bytes exceeds cap {MAX_SLICE_BYTES}"
            ));
        }
        Ok(self.materialise(start, end))
    }

    /// Iterate chunk texts in order (no copying).
    pub fn chunks(&self) -> impl Iterator<Item = &str> {
        self.chunks.iter().map(|c| c.text.as_str())
    }

    /// 0-based line containing `offset` (clamped/snapped). An
    /// offset on a `\n` belongs to the line it terminates.
    pub fn line_of_offset(&self, offset: usize) -> usize {
        if self.chunks.is_empty() {
            return 0;
        }
        let offset = self.snap(offset);
        let (idx, inner) = self.locate(offset);
        let before: usize = self.chunks[..idx].iter().map(|c| c.newlines).sum();
        let within = self.chunks[idx].text[..inner]
            .bytes()
            .filter(|b| *b == b'\n')
            .count();
        before + within
    }

    /// Byte offset of the start of 0-based `line`, or `None`
    /// past the last line.
    pub fn offset_of_line(&self, line: usize) -> Option<usize> {
        if line == 0 {
            return Some(0);
        }
        let mut remaining = line;
        let mut acc = 0usize;
        for c in &self.chunks {
            if remaining > c.newlines {
                remaining -= c.newlines;
                acc += c.bytes();
                continue;
            }
            // The `remaining`-th newline in this chunk ends the
            // previous line.
            let mut seen = 0usize;
            for (i, b) in c.text.bytes().enumerate() {
                if b == b'\n' {
                    seen += 1;
                    if seen == remaining {
                        return Some(acc + i + 1);
                    }
                }
            }
            return None;
        }
        None
    }

    /// Text of 0-based `line` without its trailing newline
    /// (a trailing `\r` is kept; line-ending policy is the
    /// caller's). `None` past the last line.
    pub fn line(&self, line: usize) -> Option<String> {
        let start = self.offset_of_line(line)?;
        let end = self
            .offset_of_line(line.saturating_add(1))
            .map(|o| o.saturating_sub(1))
            .unwrap_or(self.bytes);
        // Materialise directly from chunks, not via `slice`:
        // a line longer than MAX_SLICE_BYTES exists and must
        // not report as absent (false-ready `None`).
        Some(self.materialise(start, end))
    }

    /// Copy `start..end` (already snapped, `start <= end`)
    /// out of the chunks with no slice-size cap. Callers
    /// bound the range by construction.
    fn materialise(&self, start: usize, end: usize) -> String {
        let mut out = String::with_capacity(end - start);
        let mut acc = 0usize;
        for c in &self.chunks {
            let c_start = acc;
            let c_end = acc + c.bytes();
            acc = c_end;
            if c_end <= start {
                continue;
            }
            if c_start >= end {
                break;
            }
            let lo = start.saturating_sub(c_start);
            let hi = (end - c_start).min(c.bytes());
            out.push_str(&c.text[lo..hi]);
        }
        out
    }

    /// Column (in chars) of `offset` within its line.
    /// Counts chars chunk-wise so a column past
    /// [`MAX_SLICE_BYTES`] on one huge line is exact, never
    /// a false-ready 0 from a refused slice.
    pub fn column_of_offset(&self, offset: usize) -> usize {
        let offset = self.snap(offset);
        let line = self.line_of_offset(offset);
        let start = self.offset_of_line(line).unwrap_or(0);
        let mut col = 0usize;
        let mut acc = 0usize;
        for c in &self.chunks {
            let c_start = acc;
            let c_end = acc + c.bytes();
            acc = c_end;
            if c_end <= start {
                continue;
            }
            if c_start >= offset {
                break;
            }
            let lo = start.saturating_sub(c_start);
            let hi = (offset - c_start).min(c.bytes());
            col += c.text[lo..hi].chars().count();
        }
        col
    }

    /// Insert `text` at `offset` (clamped/snapped). Refuses
    /// inserts over [`MAX_ROPE_INSERT_BYTES`] or growth past
    /// [`MAX_ROPE_BYTES`]; refusal changes nothing.
    pub fn insert(&mut self, offset: usize, text: &str) -> Result<(), String> {
        if text.is_empty() {
            return Ok(());
        }
        if text.len() > MAX_ROPE_INSERT_BYTES {
            return Err(format!(
                "insert of {} bytes exceeds cap {MAX_ROPE_INSERT_BYTES}",
                text.len()
            ));
        }
        let new_bytes = self
            .bytes
            .checked_add(text.len())
            .ok_or("rope size overflow")?;
        if new_bytes > MAX_ROPE_BYTES {
            return Err("insert would exceed rope byte cap".into());
        }
        if self.chunks.is_empty() {
            self.chunks.push(Chunk::new(String::new()));
        }
        let offset = self.snap(offset);
        let (idx, inner) = self.locate(offset);
        if text.len() > MAX_CHUNK_BYTES {
            // Splice whole chunks in at the seam: split the
            // target chunk, then insert chunked text between.
            let (left, right) = {
                let c = &self.chunks[idx].text;
                (c[..inner].to_string(), c[inner..].to_string())
            };
            let mut fresh: Vec<Chunk> = Vec::new();
            if !left.is_empty() {
                fresh.push(Chunk::new(left));
            }
            fresh.extend(chunk_text(text).into_iter().map(Chunk::new));
            if !right.is_empty() {
                fresh.push(Chunk::new(right));
            }
            // No chunk-cap refusal here: the post-insert
            // rebalance below re-chunks if the splice pushed
            // the count over MAX_CHUNKS (byte cap already
            // checked, so re-chunking always fits).
            self.chunks.splice(idx..=idx, fresh);
        } else {
            self.chunks[idx].text.insert_str(inner, text);
            let rebuilt = Chunk::new(std::mem::take(&mut self.chunks[idx].text));
            self.chunks[idx] = rebuilt;
            if self.chunks[idx].bytes() > MAX_CHUNK_BYTES {
                self.split_chunk(idx);
            }
        }
        self.bytes = new_bytes;
        if self.chunks.len() > MAX_CHUNKS {
            self.rebalance();
        }
        Ok(())
    }

    fn split_chunk(&mut self, idx: usize) {
        if idx >= self.chunks.len() || self.chunks[idx].bytes() <= MAX_CHUNK_BYTES {
            return;
        }
        let text = std::mem::take(&mut self.chunks[idx].text);
        let parts: Vec<Chunk> = chunk_text(&text).into_iter().map(Chunk::new).collect();
        self.chunks.splice(idx..=idx, parts);
    }

    /// Delete `start..end` (clamped/snapped). Returns bytes
    /// removed. Deleting everything leaves one empty chunk.
    pub fn delete(&mut self, start: usize, end: usize) -> usize {
        let start = self.snap(start);
        let end = self.snap(end.max(start));
        if start >= end {
            return 0;
        }
        let removed = end - start;
        // Rebuild only the span's edge chunks; drop whole
        // chunks strictly inside the span.
        let (first, first_inner) = self.locate(start);
        let (last, last_inner) = self.locate(end);
        if first == last {
            self.chunks[first].text.drain(first_inner..last_inner);
            let rebuilt = Chunk::new(std::mem::take(&mut self.chunks[first].text));
            self.chunks[first] = rebuilt;
        } else {
            let head = self.chunks[first].text[..first_inner].to_string();
            let tail = self.chunks[last].text[last_inner..].to_string();
            let merged = format!("{head}{tail}");
            let parts: Vec<Chunk> = if merged.is_empty() {
                vec![Chunk::new(String::new())]
            } else {
                chunk_text(&merged).into_iter().map(Chunk::new).collect()
            };
            self.chunks.splice(first..=last, parts);
        }
        self.bytes -= removed;
        // A span covering a whole chunk (e.g. seam..end) can
        // leave it empty; an empty chunk is legal only as the
        // sole chunk (see `validate`).
        self.chunks.retain(|c| !c.text.is_empty());
        if self.chunks.is_empty() {
            self.chunks.push(Chunk::new(String::new()));
        }
        removed
    }

    /// Replace `start..end` with `text` as one checked step:
    /// if the insert half would be refused, nothing changes.
    pub fn replace(&mut self, start: usize, end: usize, text: &str) -> Result<(), String> {
        if text.len() > MAX_ROPE_INSERT_BYTES {
            return Err("replacement exceeds insert cap".into());
        }
        let start = self.snap(start);
        let end = self.snap(end.max(start));
        let removed = end - start;
        let new_bytes = self
            .bytes
            .checked_sub(removed)
            .and_then(|b| b.checked_add(text.len()))
            .ok_or("rope size overflow")?;
        if new_bytes > MAX_ROPE_BYTES {
            return Err("replace would exceed rope byte cap".into());
        }
        self.delete(start, end);
        self.insert(start, text)
    }

    /// Split into two ropes at `offset` (clamped/snapped),
    /// consuming self. Only the boundary chunk is copied.
    pub fn split_at(mut self, offset: usize) -> (Rope, Rope) {
        let offset = self.snap(offset);
        if offset == 0 {
            return (Rope::new(), self);
        }
        if offset >= self.bytes {
            return (self, Rope::new());
        }
        let (idx, inner) = self.locate(offset);
        let mut right_chunks: Vec<Chunk> = self.chunks.drain(idx + 1..).collect();
        if inner > 0 {
            let tail = self.chunks[idx].text[inner..].to_string();
            self.chunks[idx].text.truncate(inner);
            let rebuilt = Chunk::new(std::mem::take(&mut self.chunks[idx].text));
            self.chunks[idx] = rebuilt;
            if !tail.is_empty() {
                right_chunks.insert(0, Chunk::new(tail));
            }
        }
        // inner == 0: boundary chunk belongs wholly to the right.
        if inner == 0 {
            let boundary = self.chunks.remove(idx);
            right_chunks.insert(0, boundary);
        }
        if self.chunks.is_empty() {
            self.chunks.push(Chunk::new(String::new()));
        }
        if right_chunks.is_empty() {
            right_chunks.push(Chunk::new(String::new()));
        }
        let right_bytes: usize = right_chunks.iter().map(|c| c.bytes()).sum();
        let left_bytes = self.bytes - right_bytes;
        self.bytes = left_bytes;
        (
            self,
            Rope {
                chunks: right_chunks,
                bytes: right_bytes,
            },
        )
    }

    /// Concatenate `other` onto self. Refuses growth past
    /// [`MAX_ROPE_BYTES`]; boundary chunks merge when small.
    pub fn concat(&mut self, other: Rope) -> Result<(), String> {
        let new_bytes = self
            .bytes
            .checked_add(other.bytes)
            .ok_or("rope size overflow")?;
        if new_bytes > MAX_ROPE_BYTES {
            return Err("concat would exceed rope byte cap".into());
        }
        if other.is_empty() {
            return Ok(());
        }
        if self.is_empty() {
            *self = other;
            return Ok(());
        }
        // Merge the boundary chunks when small (proof17:
        // doc claimed this but concat was a bare extend, so
        // repeated small concats fragmented without bound
        // until MAX_CHUNKS).
        let mut other_chunks = other.chunks.into_iter();
        if let Some(first) = other_chunks.next() {
            let last = self.chunks.last_mut().expect("rope has a chunk");
            if last.bytes() + first.bytes() <= MAX_CHUNK_BYTES {
                let mut merged = std::mem::take(&mut last.text);
                merged.push_str(&first.text);
                *last = Chunk::new(merged);
            } else {
                self.chunks.push(first);
            }
            self.chunks.extend(other_chunks);
        }
        self.bytes = new_bytes;
        if self.chunks.len() > MAX_CHUNKS {
            self.rebalance();
        }
        Ok(())
    }

    /// Merge undersized neighbours and split oversized chunks.
    /// Returns chunk count before/after as `(before, after)`.
    pub fn rebalance(&mut self) -> (usize, usize) {
        let before = self.chunks.len();
        if before > MAX_CHUNKS {
            // Merging neighbours cannot guarantee the cap (e.g.
            // concat of two near-cap ropes whose chunks are all
            // already >= TARGET): re-chunk the whole text,
            // which `chunk_text` sizes to fit MAX_CHUNKS for
            // any rope within the byte cap.
            let text = self.to_string();
            self.chunks = chunk_text(&text).into_iter().map(Chunk::new).collect();
            return (before, self.chunks.len());
        }
        // Merge target grows with rope size so a large rope's
        // chunks stay big enough for the chunk cap.
        let merge_limit = TARGET_CHUNK_BYTES
            .max(self.bytes.div_ceil(MAX_CHUNKS))
            .min(MAX_CHUNK_BYTES);
        let mut out: Vec<Chunk> = Vec::with_capacity(before);
        let mut pending = String::new();
        for c in std::mem::take(&mut self.chunks) {
            if c.bytes() > MAX_CHUNK_BYTES {
                if !pending.is_empty() {
                    out.push(Chunk::new(std::mem::take(&mut pending)));
                }
                out.extend(chunk_text(&c.text).into_iter().map(Chunk::new));
            } else if pending.len() + c.bytes() <= merge_limit {
                pending.push_str(&c.text);
            } else {
                if !pending.is_empty() {
                    out.push(Chunk::new(std::mem::take(&mut pending)));
                }
                if c.bytes() < MIN_CHUNK_BYTES {
                    pending.push_str(&c.text);
                } else {
                    out.push(c);
                }
            }
        }
        if !pending.is_empty() || out.is_empty() {
            out.push(Chunk::new(pending));
        }
        self.chunks = out;
        if self.chunks.len() > MAX_CHUNKS {
            // Splitting oversized chunks pushed us over: same
            // re-chunk guarantee as above, never return over cap
            // for a rope within the byte cap.
            let text = self.to_string();
            self.chunks = chunk_text(&text).into_iter().map(Chunk::new).collect();
        }
        (before, self.chunks.len())
    }

    pub fn stats(&self) -> RopeStats {
        let chunks = self.chunks.len();
        let smallest = self.chunks.iter().map(|c| c.bytes()).min().unwrap_or(0);
        let largest = self.chunks.iter().map(|c| c.bytes()).max().unwrap_or(0);
        let undersized = self
            .chunks
            .iter()
            .filter(|c| c.bytes() < MIN_CHUNK_BYTES && c.bytes() > 0)
            .count();
        let fragmentation = if chunks <= 1 {
            0
        } else {
            let under_share = undersized * 70 / chunks;
            let spread = if largest > 0 {
                (largest - smallest) * 30 / largest.max(1)
            } else {
                0
            };
            (under_share + spread).min(100)
        };
        let estimated_depth = if chunks <= 1 {
            0
        } else {
            (usize::BITS - (chunks - 1).leading_zeros()) as usize
        };
        RopeStats {
            bytes: self.bytes,
            chars: self.len_chars(),
            lines: self.len_lines(),
            chunks,
            smallest_chunk: smallest,
            largest_chunk: largest,
            undersized_chunks: undersized,
            fragmentation,
            estimated_depth,
        }
    }

    /// Re-derive every cached metric; `Err` names the first
    /// inconsistency. Also checks chunk size bounds (an empty
    /// chunk is legal only as the sole chunk).
    pub fn validate(&self) -> Result<(), String> {
        if self.chunks.is_empty() {
            return Err("rope has no chunks".into());
        }
        if self.chunks.len() > MAX_CHUNKS {
            return Err(format!("chunk count {} over cap", self.chunks.len()));
        }
        let mut total = 0usize;
        for (i, c) in self.chunks.iter().enumerate() {
            if c.text.is_empty() && self.chunks.len() > 1 {
                return Err(format!("chunk {i} is empty among others"));
            }
            if c.bytes() > MAX_CHUNK_BYTES {
                return Err(format!("chunk {i} over size cap"));
            }
            let fresh = Chunk::new(c.text.clone());
            if fresh.chars != c.chars || fresh.newlines != c.newlines {
                return Err(format!("chunk {i} metric cache stale"));
            }
            total = total.checked_add(c.bytes()).ok_or("byte total overflow")?;
        }
        if total != self.bytes {
            return Err(format!("cached bytes {} != actual {total}", self.bytes));
        }
        Ok(())
    }
}

/// Plan how `text` would chunk without building a rope:
/// `(chunk_count, largest_chunk_bytes)`. For hosts deciding
/// rope-vs-string before committing.
pub fn chunk_plan(text: &str) -> (usize, usize) {
    // Cut offsets only: materialising every chunk string to
    // count them copied the whole (uncapped) input.
    let cuts = chunk_cuts(text);
    let mut prev = 0usize;
    let mut largest = 0usize;
    for cut in &cuts {
        largest = largest.max(cut - prev);
        prev = *cut;
    }
    (cuts.len(), largest)
}

/// Recommend a storage core for a document profile. Honest
/// heuristic, documented as such: tiny documents stay a plain
/// `String`; edit-heavy with undo branching wants the piece
/// table; split/merge-heavy or large wants the rope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreChoice {
    PlainString,
    PieceTable,
    Rope,
}

pub fn recommend_core(bytes: usize, splits_per_session: usize, undo_branching: bool) -> CoreChoice {
    if bytes < 64 * 1024 && splits_per_session < 4 {
        CoreChoice::PlainString
    } else if splits_per_session >= 4 || bytes >= 4 * 1024 * 1024 {
        CoreChoice::Rope
    } else if undo_branching {
        CoreChoice::PieceTable
    } else {
        CoreChoice::PlainString
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big_text(lines: usize) -> String {
        (0..lines)
            .map(|i| format!("line {i} with some text to fill space\n"))
            .collect()
    }

    #[test]
    fn round_trip_and_metrics() {
        let text = big_text(500);
        let rope = Rope::from_str(&text).unwrap();
        assert_eq!(rope.to_string(), text);
        assert_eq!(rope.len_bytes(), text.len());
        assert_eq!(rope.len_lines(), 501);
        assert!(rope.chunk_count() > 1);
        rope.validate().unwrap();
        let stats = rope.stats();
        assert_eq!(stats.bytes, text.len());
        assert!(stats.largest_chunk <= MAX_CHUNK_BYTES);
        assert!(stats.estimated_depth >= 1);
        assert!(stats.summary().contains("chunks"));
    }

    #[test]
    fn empty_and_tiny() {
        let mut rope = Rope::new();
        assert!(rope.is_empty());
        assert_eq!(rope.len_lines(), 1);
        assert_eq!(rope.line(0).as_deref(), Some(""));
        assert_eq!(rope.line(1), None);
        rope.insert(0, "hi").unwrap();
        assert_eq!(rope.to_string(), "hi");
        assert_eq!(rope.delete(0, 99), 2);
        assert_eq!(rope.to_string(), "");
        rope.validate().unwrap();
    }

    #[test]
    fn insert_delete_replace() {
        let mut rope = Rope::from_str("hello world").unwrap();
        rope.insert(5, ",").unwrap();
        assert_eq!(rope.to_string(), "hello, world");
        rope.replace(7, 12, "rope").unwrap();
        assert_eq!(rope.to_string(), "hello, rope");
        assert_eq!(rope.delete(5, 7), 2);
        assert_eq!(rope.to_string(), "hellorope");
        rope.validate().unwrap();
    }

    #[test]
    fn hostile_offsets_clamp_and_snap() {
        let mut rope = Rope::from_str("héllo→world").unwrap();
        // Offset inside 'é' (bytes 1..3) snaps down to 1.
        rope.insert(2, "X").unwrap();
        assert_eq!(rope.to_string(), "hXéllo→world");
        rope.insert(usize::MAX, "!").unwrap();
        assert!(rope.to_string().ends_with('!'));
        assert_eq!(rope.delete(50, 10), 0);
        assert_eq!(rope.char_at(usize::MAX), None);
        rope.validate().unwrap();
    }

    #[test]
    fn line_queries() {
        let rope = Rope::from_str("one\ntwo\nthree").unwrap();
        assert_eq!(rope.line_of_offset(0), 0);
        assert_eq!(rope.line_of_offset(3), 0); // the \n itself
        assert_eq!(rope.line_of_offset(4), 1);
        assert_eq!(rope.offset_of_line(2), Some(8));
        assert_eq!(rope.offset_of_line(3), None);
        assert_eq!(rope.line(1).as_deref(), Some("two"));
        assert_eq!(rope.column_of_offset(6), 2);
        // Multibyte column counts chars, not bytes.
        let rope = Rope::from_str("héllo\nx").unwrap();
        assert_eq!(rope.column_of_offset(3), 2);
    }

    #[test]
    fn split_and_concat() {
        let text = big_text(200);
        let rope = Rope::from_str(&text).unwrap();
        let mid = text.len() / 2;
        let (left, right) = rope.split_at(mid);
        assert_eq!(format!("{}{}", left.to_string(), right.to_string()), text);
        left.validate().unwrap();
        right.validate().unwrap();
        let mut joined = left;
        joined.concat(right).unwrap();
        assert_eq!(joined.to_string(), text);
        joined.validate().unwrap();
        // Split at edges.
        let (a, b) = Rope::from_str("abc").unwrap().split_at(0);
        assert_eq!(a.to_string(), "");
        assert_eq!(b.to_string(), "abc");
        let (a, b) = Rope::from_str("abc").unwrap().split_at(99);
        assert_eq!(a.to_string(), "abc");
        assert_eq!(b.to_string(), "");
    }

    #[test]
    fn large_insert_splices_chunks() {
        let mut rope = Rope::from_str("AB").unwrap();
        let payload = big_text(300);
        rope.insert(1, &payload).unwrap();
        assert_eq!(rope.to_string(), format!("A{payload}B"));
        rope.validate().unwrap();
        // Delete across many chunks.
        rope.delete(1, 1 + payload.len());
        assert_eq!(rope.to_string(), "AB");
        rope.validate().unwrap();
    }

    #[test]
    fn slice_bounds() {
        let rope = Rope::from_str(&big_text(100)).unwrap();
        let s = rope.slice(10, 60).unwrap();
        assert_eq!(s.len(), 50);
        assert_eq!(rope.slice(5, 5).unwrap(), "");
        assert_eq!(rope.slice(usize::MAX, usize::MAX).unwrap(), "");
    }

    #[test]
    fn rebalance_merges_small() {
        let mut rope = Rope::new();
        for i in 0..50 {
            let end = rope.len_bytes();
            rope.insert(end, &format!("x{i}\n")).unwrap();
            // Force fragmentation via concat of tiny ropes.
            let tiny = Rope::from_str("y").unwrap();
            rope.concat(tiny).unwrap();
        }
        let before = rope.chunk_count();
        let (b, a) = rope.rebalance();
        assert_eq!(b, before);
        assert!(a <= b);
        rope.validate().unwrap();
    }

    #[test]
    fn caps_refuse() {
        let huge = "x".repeat(MAX_ROPE_BYTES + 1);
        assert!(Rope::from_str(&huge).is_err());
        let mut rope = Rope::from_str("ok").unwrap();
        let big_insert = "y".repeat(MAX_ROPE_INSERT_BYTES + 1);
        assert!(rope.insert(0, &big_insert).is_err());
        assert_eq!(rope.to_string(), "ok");
        assert!(rope.replace(0, 2, &big_insert).is_err());
        assert_eq!(rope.to_string(), "ok");
    }

    #[test]
    fn line_structured_large_text_within_byte_cap() {
        // Regression: ~20 MiB of short lines used to chunk at
        // ~1 KiB, exceed MAX_CHUNKS and be refused despite the
        // 64 MiB byte cap.
        let line = format!("{}\n", "x".repeat(63));
        let text = line.repeat(320_000);
        assert!(text.len() > 17 * 1024 * 1024 && text.len() < MAX_ROPE_BYTES);
        let rope = Rope::from_str(&text).expect("within byte cap must build");
        assert!(rope.chunk_count() <= MAX_CHUNKS);
        assert_eq!(rope.len_bytes(), text.len());
        assert_eq!(rope.to_string(), text);
        rope.validate().unwrap();
        let (n, largest) = chunk_plan(&text);
        assert!(n <= MAX_CHUNKS && largest <= MAX_CHUNK_BYTES);
    }

    #[test]
    fn insert_concat_rebalance_enforces_chunk_cap() {
        // White-box: ropes already over the chunk cap (as a
        // concat of two near-cap ropes can produce) must come
        // back under it after insert/concat, text intact.
        let mk = |chunks: usize| Rope {
            bytes: chunks * 5,
            chunks: (0..chunks).map(|_| Chunk::new("abcd\n".into())).collect(),
        };
        let mut a = mk(MAX_CHUNKS / 2 + 100);
        let b = mk(MAX_CHUNKS / 2 + 100);
        let want = a.len_bytes() + b.len_bytes();
        a.concat(b).unwrap();
        assert!(a.chunk_count() <= MAX_CHUNKS, "{}", a.chunk_count());
        assert_eq!(a.len_bytes(), want);
        a.validate().unwrap();

        let mut c = mk(MAX_CHUNKS + 500);
        c.insert(0, "z").unwrap();
        assert!(c.chunk_count() <= MAX_CHUNKS, "{}", c.chunk_count());
        assert!(c.to_string().starts_with('z'));
        c.validate().unwrap();
    }

    #[test]
    fn chunk_plan_and_recommend() {
        let (n, largest) = chunk_plan(&big_text(500));
        assert!(n > 1 && largest <= MAX_CHUNK_BYTES);
        assert_eq!(chunk_plan(""), (1, 0));
        assert_eq!(recommend_core(100, 0, false), CoreChoice::PlainString);
        assert_eq!(recommend_core(100, 10, false), CoreChoice::Rope);
        assert_eq!(recommend_core(1024 * 1024, 0, true), CoreChoice::PieceTable);
        assert_eq!(recommend_core(8 * 1024 * 1024, 0, true), CoreChoice::Rope);
    }

    #[test]
    fn random_edits_match_string_model() {
        // Deterministic LCG fuzz against a String oracle.
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        let mut rope = Rope::from_str(&big_text(50)).unwrap();
        let mut model = rope.to_string();
        let pieces = ["a", "héllo\n", "→→", "\n\n", "longer piece of text "];
        for _ in 0..300 {
            let op = next() % 3;
            let at = if model.is_empty() {
                0
            } else {
                next() % (model.len() + 1)
            };
            // Snap model offset to boundary the same way.
            let mut at = at.min(model.len());
            while at > 0 && !model.is_char_boundary(at) {
                at -= 1;
            }
            match op {
                0 => {
                    let p = pieces[next() % pieces.len()];
                    rope.insert(at, p).unwrap();
                    model.insert_str(at, p);
                }
                1 => {
                    let span = next() % 40;
                    let mut end = (at + span).min(model.len());
                    while end > at && !model.is_char_boundary(end) {
                        end -= 1;
                    }
                    rope.delete(at, end);
                    model.drain(at..end);
                }
                _ => {
                    let p = pieces[next() % pieces.len()];
                    let mut end = (at + next() % 20).min(model.len());
                    while end > at && !model.is_char_boundary(end) {
                        end -= 1;
                    }
                    rope.replace(at, end, p).unwrap();
                    model.replace_range(at..end, p);
                }
            }
            assert_eq!(rope.to_string(), model);
        }
        rope.validate().unwrap();
        assert_eq!(rope.len_lines(), model.matches('\n').count() + 1);
    }
    #[test]
    fn proof8_rope_default_is_usable() {
        // Derived Default gave zero chunks, violating the
        // non-empty-chunks invariant: line_of_offset/insert
        // indexed chunks[0] and panicked.
        let mut rope = Rope::default();
        assert!(rope.is_empty());
        assert_eq!(rope.line_of_offset(0), 0);
        assert_eq!(rope.column_of_offset(0), 0);
        assert_eq!(rope.char_at(0), None);
        rope.insert(0, "héllo\nworld").unwrap();
        assert_eq!(rope.to_string(), "héllo\nworld");
        assert_eq!(rope.line_of_offset(rope.len_bytes()), 1);
        rope.validate().unwrap();
        let (left, right) = Rope::default().split_at(0);
        assert!(left.is_empty() && right.is_empty());
        let mut joined = Rope::default();
        joined.concat(Rope::from_str("x").unwrap()).unwrap();
        assert_eq!(joined.to_string(), "x");
    }

    /// SplitMix64: tiny seeded PRNG so the sweep below is
    /// deterministic with no dependency.
    struct SweepRng(u64);

    impl SweepRng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            if n == 0 {
                0
            } else {
                (self.next() % n as u64) as usize
            }
        }
    }

    /// Pieces mixing ASCII, 2/3/4-byte scalars, combining
    /// marks, ZWJ emoji sequences, CRLF, lone CR and empties.
    const SWEEP_PIECES: &[&str] = &[
        "",
        "a",
        "\n",
        "\r\n",
        "\r",
        "é",
        "e\u{301}",
        "→",
        "😀",
        "👩\u{200d}💻",
        "🇹🇷",
        "\r\n\r\n",
        "line one\r\nline two\n",
        "mixed 漢字 and 🦀\n",
        "\n\n\n",
    ];

    /// Model helper: snap a byte offset down to a char boundary
    /// of `s`, clamped to `s.len()` (the rope's documented rule).
    fn model_snap(s: &str, off: usize) -> usize {
        let mut off = off.min(s.len());
        while off > 0 && !s.is_char_boundary(off) {
            off -= 1;
        }
        off
    }

    fn model_offset_of_line(s: &str, line: usize) -> Option<usize> {
        if line == 0 {
            return Some(0);
        }
        s.match_indices('\n').nth(line - 1).map(|(i, _)| i + 1)
    }

    fn model_line(s: &str, line: usize) -> Option<String> {
        s.split('\n').nth(line).map(str::to_string)
    }

    /// Any byte offset, deliberately including mid-scalar and
    /// past-the-end values so the snap/clamp rules are swept too.
    fn sweep_offset(rng: &mut SweepRng, len: usize) -> usize {
        match rng.below(10) {
            0 => usize::MAX,
            1 => len + rng.below(8),
            _ => rng.below(len + 1),
        }
    }

    fn sweep_piece(rng: &mut SweepRng) -> String {
        match rng.below(40) {
            // Rare large insert: exercises the multi-chunk
            // splice path (> MAX_CHUNK_BYTES).
            0 => "ab\r\nçd😀\n".repeat(MAX_CHUNK_BYTES / 6),
            1 => {
                let n = 1 + rng.below(6);
                (0..n)
                    .map(|_| SWEEP_PIECES[rng.below(SWEEP_PIECES.len())])
                    .collect()
            }
            _ => SWEEP_PIECES[rng.below(SWEEP_PIECES.len())].to_string(),
        }
    }

    /// Assert every metric/line query against the String model,
    /// plus byte <-> (line, column) and byte <-> char round-trips.
    fn assert_matches_model(rope: &Rope, model: &str, rng: &mut SweepRng, ctx: &str) {
        assert_eq!(rope.to_string(), model, "{ctx}: text");
        assert_eq!(rope.len_bytes(), model.len(), "{ctx}: bytes");
        assert_eq!(rope.is_empty(), model.is_empty(), "{ctx}: empty");
        assert_eq!(rope.len_chars(), model.chars().count(), "{ctx}: chars");
        let lines = model.matches('\n').count() + 1;
        assert_eq!(rope.len_lines(), lines, "{ctx}: lines");
        assert_eq!(rope.offset_of_line(lines), None, "{ctx}: past last line");
        assert_eq!(rope.line(lines), None, "{ctx}: past last line text");
        for _ in 0..6 {
            let raw = sweep_offset(rng, model.len());
            let off = model_snap(model, raw);
            assert_eq!(
                rope.char_at(raw),
                model[off..].chars().next(),
                "{ctx}: char_at({raw})"
            );
            let line = model[..off].matches('\n').count();
            assert_eq!(rope.line_of_offset(raw), line, "{ctx}: line_of({raw})");
            let start = model_offset_of_line(model, line).unwrap();
            assert_eq!(rope.offset_of_line(line), Some(start), "{ctx}: line {line}");
            let col = model[start..off].chars().count();
            assert_eq!(rope.column_of_offset(raw), col, "{ctx}: col({raw})");
            // (line, column) -> byte lands back on the snapped offset.
            let back: usize = start
                + model[start..]
                    .chars()
                    .take(col)
                    .map(char::len_utf8)
                    .sum::<usize>();
            assert_eq!(back, off, "{ctx}: line/col round-trip");
            // byte -> char index -> byte via the rope's own chars.
            let char_idx = rope.slice(0, raw).unwrap().chars().count();
            assert_eq!(char_idx, model[..off].chars().count(), "{ctx}: char idx");
            let byte_back: usize = rope
                .to_string()
                .chars()
                .take(char_idx)
                .map(char::len_utf8)
                .sum();
            assert_eq!(byte_back, off, "{ctx}: char round-trip");
            let raw_end = sweep_offset(rng, model.len());
            let end = model_snap(model, raw_end.max(off));
            assert_eq!(
                rope.slice(raw, raw_end).unwrap(),
                model[off..end.max(off)],
                "{ctx}: slice({raw},{raw_end})"
            );
            // Every line start maps back to its own line.
            let l = rng.below(lines);
            let ls = model_offset_of_line(model, l).unwrap();
            assert_eq!(rope.offset_of_line(l), Some(ls), "{ctx}: offset_of {l}");
            assert_eq!(
                rope.line_of_offset(ls),
                l,
                "{ctx}: line/offset round-trip {l}"
            );
            assert_eq!(rope.line(l), model_line(model, l), "{ctx}: line {l} text");
        }
        rope.validate()
            .unwrap_or_else(|e| panic!("{ctx}: invalid rope: {e}"));
    }

    fn sweep_seed(seed: u64, ops: usize) {
        let mut rng = SweepRng(seed);
        let mut rope = Rope::new();
        let mut model = String::new();
        assert_matches_model(&rope, &model, &mut rng, "empty");
        for step in 0..ops {
            let ctx = format!("seed {seed:#x} step {step}");
            let len = model.len();
            match rng.below(100) {
                0..=39 => {
                    let raw = sweep_offset(&mut rng, len);
                    let piece = sweep_piece(&mut rng);
                    rope.insert(raw, &piece).unwrap();
                    model.insert_str(model_snap(&model, raw), &piece);
                }
                40..=64 => {
                    let raw_start = sweep_offset(&mut rng, len);
                    let raw_end = match rng.below(4) {
                        // Reversed range: must be a no-op.
                        0 => rng.below(raw_start.min(len) + 1),
                        _ => raw_start.saturating_add(rng.below(64)),
                    };
                    let start = model_snap(&model, raw_start);
                    let end = model_snap(&model, raw_end.max(start));
                    assert_eq!(
                        rope.delete(raw_start, raw_end),
                        end - start,
                        "{ctx}: removed"
                    );
                    model.drain(start..end);
                }
                65..=89 => {
                    let raw_start = sweep_offset(&mut rng, len);
                    let raw_end = raw_start.saturating_add(rng.below(48));
                    let piece = sweep_piece(&mut rng);
                    let start = model_snap(&model, raw_start);
                    let end = model_snap(&model, raw_end.max(start));
                    rope.replace(raw_start, raw_end, &piece).unwrap();
                    model.replace_range(start..end, &piece);
                }
                90..=94 => {
                    // Split then re-join: the rope-defining ops.
                    let raw = sweep_offset(&mut rng, len);
                    let at = model_snap(&model, raw);
                    let (left, right) = std::mem::take(&mut rope).split_at(raw);
                    assert_eq!(left.to_string(), model[..at], "{ctx}: split left");
                    assert_eq!(right.to_string(), model[at..], "{ctx}: split right");
                    left.validate().unwrap();
                    right.validate().unwrap();
                    rope = left;
                    rope.concat(right).unwrap();
                }
                95..=96 => {
                    rope.rebalance();
                }
                _ => {
                    // Delete everything: back to the empty doc.
                    assert_eq!(rope.delete(0, usize::MAX), model.len(), "{ctx}: clear");
                    model.clear();
                }
            }
            // Keep the doc small enough that full-text checks
            // every step stay cheap.
            if model.len() > 48 * 1024 {
                let cut = model_snap(&model, model.len() / 2);
                rope.delete(cut, usize::MAX);
                model.truncate(cut);
            }
            assert_matches_model(&rope, &model, &mut rng, &ctx);
        }
    }

    #[test]
    fn rope_sweep_matches_string_model_across_seeds() {
        // Acceptance (#765): >= 1000 random ops x >= 3 seeds.
        for seed in [0x765, 0xc0ff_ee00_d00d_f00d, 0xdead_beef_0bad_cafe, 1] {
            sweep_seed(seed, 1500);
        }
    }

    #[test]
    fn rope_sweep_from_crlf_multibyte_seed_text() {
        // Same sweep, but starting from a non-empty CRLF and
        // multi-byte document built by `from_str` (multi-chunk).
        let seed_text: String = (0..400)
            .map(|i| format!("r{i} é→😀 👩\u{200d}💻\r\n"))
            .collect();
        let mut rng = SweepRng(0x5eed);
        let mut rope = Rope::from_str(&seed_text).unwrap();
        assert!(rope.chunk_count() > 1);
        let mut model = seed_text;
        assert_matches_model(&rope, &model, &mut rng, "crlf start");
        for step in 0..1000 {
            let ctx = format!("crlf step {step}");
            let raw_start = sweep_offset(&mut rng, model.len());
            let raw_end = raw_start.saturating_add(rng.below(80));
            let piece = sweep_piece(&mut rng);
            let start = model_snap(&model, raw_start);
            let end = model_snap(&model, raw_end.max(start));
            rope.replace(raw_start, raw_end, &piece).unwrap();
            model.replace_range(start..end, &piece);
            assert_matches_model(&rope, &model, &mut rng, &ctx);
        }
    }

    #[test]
    fn delete_whole_chunk_leaves_no_empty_chunk() {
        // Regression (#765 sweep): deleting exactly one whole
        // chunk (seam..end) left an empty chunk among others,
        // failing `validate`.
        let text = "x".repeat(MAX_CHUNK_BYTES + 10);
        let mut rope = Rope::from_str(&text).unwrap();
        assert_eq!(rope.chunk_count(), 2);
        let seam = rope.chunks().next().unwrap().len();
        assert_eq!(rope.delete(seam, usize::MAX), 10);
        assert_eq!(rope.chunk_count(), 1);
        rope.validate().unwrap();
        // Same through the multi-chunk branch: a span from a
        // seam to the end covering several whole chunks.
        let mut rope = Rope::from_str(&"y".repeat(3 * MAX_CHUNK_BYTES)).unwrap();
        assert!(rope.chunk_count() >= 3);
        let seam = rope.chunks().next().unwrap().len();
        rope.delete(seam, usize::MAX);
        assert_eq!(rope.to_string(), "y".repeat(seam));
        rope.validate().unwrap();
    }
}
