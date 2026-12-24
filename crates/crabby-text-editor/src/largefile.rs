//! Large-file mode: chunked line index + feature degradation
//! policy (Leap-6).
//!
//! `Document::line_range` scans from byte 0 on every call and
//! several features (highlighting, minimap, wrap, spell) are
//! O(document) per frame — fine for Notepad-sized files, a hang
//! on a 200 MB log. This module is the standard answer, as pure
//! logic:
//!
//! - [`LineIndex`]: a sparse checkpoint index. Building scans
//!   the bytes once (incrementally, in caller-fed chunks, so a
//!   streaming read never needs the whole file resident to start
//!   indexing), recording the byte offset of every
//!   [`CHECKPOINT_EVERY`]-th line start. Line lookup then costs
//!   one binary search plus a scan of at most
//!   `CHECKPOINT_EVERY` lines, and offset→line is symmetric.
//!   Memory is ~8 bytes per 256 lines instead of per line.
//! - [`LargeFilePolicy`]: given byte/line/longest-line facts,
//!   decides which expensive features stay on. Thresholds are
//!   explicit constants, the decision is a plain struct the view
//!   and status bar can both read, and every degradation carries
//!   a human reason so the UI can say *why* highlighting is off
//!   instead of silently looking broken.
//! - [`index_stats`]: one bounded pass computing the facts the
//!   policy needs (lines, longest line, mean line length, NUL /
//!   binary suspicion) without materialising lines.
//!
//! Line semantics match the rest of the crate: `\n` terminates,
//! a `\r` before it is trimmed in `line_range` (CRLF files
//! index identically to LF; a lone trailing `\r` at EOF is
//! content), a final
//! line without a newline still counts, and empty input is one
//! empty line. Hostile input: chunk feeds are capped, counts
//! saturate, and lookups clamp instead of panicking.

/// Lines between checkpoints in the sparse index.
pub const CHECKPOINT_EVERY: usize = 256;
/// Cap on bytes fed to one index build.
pub const MAX_INDEX_BYTES: usize = 512 * 1024 * 1024;
/// Cap on lines one index tracks exactly; past it the index
/// reports `truncated` and counts saturate at the cap.
pub const MAX_INDEX_LINES: usize = 64 * 1024 * 1024;

/// Bytes at/above which a file counts as "large".
pub const LARGE_BYTES: usize = 8 * 1024 * 1024;
/// Lines at/above which a file counts as "large".
pub const LARGE_LINES: usize = 200_000;
/// A single line this long disables wrap/highlight on its own
/// (minified bundles, base64 blobs).
pub const HUGE_LINE_BYTES: usize = 256 * 1024;
/// Bytes at/above which even the minimap/outline turn off.
pub const VERY_LARGE_BYTES: usize = 64 * 1024 * 1024;

/// Incremental builder for [`LineIndex`]: feed chunks as they
/// are read; chunk boundaries may fall anywhere, including
/// between `\r` and `\n`.
#[derive(Clone, Debug)]
pub struct LineIndexBuilder {
    checkpoints: Vec<usize>,
    total_bytes: usize,
    /// Completed lines (newline-terminated) so far.
    lines_done: usize,
    longest_line: usize,
    current_line_len: usize,
    /// Previous chunk ended with `\r` whose line-length effect
    /// (CRLF trim) is not yet decided.
    pending_cr: bool,
    truncated: bool,
    saw_nul: bool,
}

impl Default for LineIndexBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl LineIndexBuilder {
    pub fn new() -> LineIndexBuilder {
        LineIndexBuilder {
            checkpoints: vec![0],
            total_bytes: 0,
            lines_done: 0,
            longest_line: 0,
            current_line_len: 0,
            pending_cr: false,
            truncated: false,
            saw_nul: false,
        }
    }

    /// Feed one chunk. Returns false once a cap is hit (the
    /// index keeps what it has and reports `truncated`); the
    /// caller should stop feeding and treat counts as floors.
    pub fn feed(&mut self, chunk: &[u8]) -> bool {
        if self.truncated {
            return false;
        }
        // Index the fitting prefix of an oversized chunk
        // before truncating: rejecting it whole left a huge
        // file indexed as empty.
        let (chunk, over_cap) = if self.total_bytes.saturating_add(chunk.len()) > MAX_INDEX_BYTES {
            let fit = MAX_INDEX_BYTES.saturating_sub(self.total_bytes);
            (&chunk[..fit.min(chunk.len())], true)
        } else {
            (chunk, false)
        };
        let base = self.total_bytes;
        for (i, &b) in chunk.iter().enumerate() {
            if b == 0 {
                self.saw_nul = true;
            }
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' {
                    // The \r was half of CRLF: it does not count
                    // toward the line's content length.
                    self.current_line_len = self.current_line_len.saturating_sub(1);
                }
            }
            match b {
                b'\n' => {
                    self.longest_line = self.longest_line.max(self.current_line_len);
                    self.current_line_len = 0;
                    self.lines_done = self.lines_done.saturating_add(1);
                    if self.lines_done >= MAX_INDEX_LINES {
                        self.truncated = true;
                        self.total_bytes = base + i + 1;
                        return false;
                    }
                    if self.lines_done % CHECKPOINT_EVERY == 0 {
                        self.checkpoints.push(base + i + 1);
                    }
                }
                b'\r' => {
                    self.current_line_len = self.current_line_len.saturating_add(1);
                    self.pending_cr = true;
                }
                _ => {
                    self.current_line_len = self.current_line_len.saturating_add(1);
                }
            }
        }
        self.total_bytes = base + chunk.len();
        if over_cap {
            self.truncated = true;
            return false;
        }
        true
    }

    pub fn finish(self) -> LineIndex {
        // A trailing lone CR at EOF is content, not half of
        // a CRLF (proof15): it counts toward the final
        // line's length, matching `line_range`.
        let longest = self.longest_line.max(self.current_line_len);
        LineIndex {
            checkpoints: self.checkpoints,
            total_bytes: self.total_bytes,
            // Final unterminated line counts; empty input is one
            // empty line, matching Document::line_count.
            line_count: self.lines_done.saturating_add(1),
            longest_line: longest,
            truncated: self.truncated,
            saw_nul: self.saw_nul,
        }
    }
}

/// Sparse checkpoint line index over a byte buffer the caller
/// retains. Lookups take the same `&[u8]` the index was built
/// from; passing a shorter buffer clamps rather than panics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineIndex {
    /// Byte offset of line `i * CHECKPOINT_EVERY`'s start.
    checkpoints: Vec<usize>,
    total_bytes: usize,
    line_count: usize,
    longest_line: usize,
    truncated: bool,
    saw_nul: bool,
}

impl LineIndex {
    /// Build in one pass over `bytes`.
    pub fn build(bytes: &[u8]) -> LineIndex {
        let mut builder = LineIndexBuilder::new();
        // Feed in slices so the cap logic is exercised the same
        // way as a streaming caller.
        for chunk in bytes.chunks(1024 * 1024) {
            if !builder.feed(chunk) {
                break;
            }
        }
        builder.finish()
    }

    pub fn line_count(&self) -> usize {
        self.line_count
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn longest_line(&self) -> usize {
        self.longest_line
    }

    /// True when a cap stopped indexing early: counts are
    /// floors, and lookups past the indexed region clamp.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn saw_nul(&self) -> bool {
        self.saw_nul
    }

    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints.len()
    }

    /// Approximate heap bytes the index itself retains.
    pub fn index_bytes(&self) -> usize {
        self.checkpoints.len().saturating_mul(8)
    }

    /// Byte offset where 0-based `line` starts (clamped to the
    /// last line). Scans at most [`CHECKPOINT_EVERY`] lines
    /// from the nearest checkpoint.
    pub fn line_start(&self, bytes: &[u8], line: usize) -> usize {
        let line = line.min(self.line_count.saturating_sub(1));
        let checkpoint = (line / CHECKPOINT_EVERY).min(self.checkpoints.len() - 1);
        let mut at = self.checkpoints[checkpoint].min(bytes.len());
        let mut remaining = line - checkpoint * CHECKPOINT_EVERY;
        while remaining > 0 {
            match bytes[at..].iter().position(|&b| b == b'\n') {
                Some(off) => {
                    at += off + 1;
                    remaining -= 1;
                }
                None => return bytes.len(),
            }
        }
        at
    }

    /// (start, end) of `line`, excluding the newline and a
    /// CRLF's `\r`, matching `Document::line_range` on
    /// LF-normalised text.
    pub fn line_range(&self, bytes: &[u8], line: usize) -> (usize, usize) {
        let start = self.line_start(bytes, line);
        let mut end = bytes[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|off| start + off)
            .unwrap_or(bytes.len());
        // Strip CR only as half of a CRLF terminator: a lone
        // trailing CR at EOF is content (proof15).
        if end < bytes.len() && end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        (start, end)
    }

    /// 0-based line containing byte `offset` (clamped). An
    /// offset on a `\n` belongs to the line it terminates.
    pub fn line_of_offset(&self, bytes: &[u8], offset: usize) -> usize {
        let offset = offset.min(bytes.len());
        // Last checkpoint at or before offset.
        let checkpoint = self
            .checkpoints
            .partition_point(|&start| start <= offset)
            .saturating_sub(1);
        let mut line = checkpoint * CHECKPOINT_EVERY;
        let mut at = self.checkpoints[checkpoint].min(bytes.len());
        while at < offset {
            match bytes[at..offset].iter().position(|&b| b == b'\n') {
                Some(off) => {
                    at += off + 1;
                    line += 1;
                }
                None => break,
            }
        }
        line.min(self.line_count.saturating_sub(1))
    }

    /// Byte ranges for lines `start..start+count`, capped at
    /// `count` entries and the document end — the viewport
    /// extraction a lazy renderer needs.
    pub fn window(&self, bytes: &[u8], start: usize, count: usize) -> Vec<(usize, usize, usize)> {
        let count = count.min(10_000);
        let mut out = Vec::with_capacity(count.min(self.line_count));
        let mut line = start.min(self.line_count);
        if count == 0 || line >= self.line_count {
            return out;
        }
        // One checkpoint seek, then walk forward: calling
        // line_range per line rescanned up to CHECKPOINT_EVERY
        // lines each, quadratic in the window size.
        let mut at = self.line_start(bytes, line);
        while out.len() < count && line < self.line_count {
            // A buffer shorter than the indexed one must not
            // fabricate phantom empty rows up to the claimed
            // line count (proof24). The one legitimate row
            // at/past the end is the final claimed line
            // itself (e.g. the trailing empty line of
            // "a\n", or the sole line of an empty buffer).
            if at >= bytes.len() && line + 1 < self.line_count {
                break;
            }
            let mut end = bytes[at.min(bytes.len())..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|off| at + off)
                .unwrap_or(bytes.len());
            let next = if end < bytes.len() { end + 1 } else { end };
            // CRLF's CR only; a lone CR at EOF is content.
            if end < bytes.len() && end > at && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            out.push((line, at, end));
            line += 1;
            at = next;
        }
        out
    }
}

/// Facts the degradation policy decides from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexStats {
    pub bytes: usize,
    pub lines: usize,
    pub longest_line: usize,
    /// Mean content bytes per line (0 for empty).
    pub mean_line_bytes: usize,
    pub saw_nul: bool,
    pub truncated: bool,
}

/// One bounded pass over `bytes` for the policy facts.
pub fn index_stats(bytes: &[u8]) -> IndexStats {
    let index = LineIndex::build(bytes);
    let lines = index.line_count();
    IndexStats {
        bytes: index.total_bytes(),
        lines,
        longest_line: index.longest_line(),
        mean_line_bytes: if lines == 0 {
            0
        } else {
            index.total_bytes() / lines
        },
        saw_nul: index.saw_nul(),
        truncated: index.truncated(),
    }
}

/// Which expensive features stay enabled for a document, and
/// why not when they do not. The view renders from this; the
/// status bar shows `reasons` verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargeFilePolicy {
    pub is_large: bool,
    pub syntax_highlight: bool,
    pub word_wrap: bool,
    pub minimap: bool,
    pub outline: bool,
    pub spell_check: bool,
    pub folding: bool,
    /// Undo snapshots clone the whole text; large files get a
    /// shallower history instead of none.
    pub undo_depth: usize,
    pub reasons: Vec<String>,
}

impl LargeFilePolicy {
    pub fn for_stats(stats: &IndexStats) -> LargeFilePolicy {
        let mut reasons = Vec::new();
        let huge_line = stats.longest_line >= HUGE_LINE_BYTES;
        // Truncated counts are floors: the real file is at
        // least cap-sized, so it is large by construction.
        let large = stats.truncated
            || stats.bytes >= LARGE_BYTES
            || stats.lines >= LARGE_LINES
            || huge_line;
        let very_large = stats.bytes >= VERY_LARGE_BYTES;
        if stats.bytes >= LARGE_BYTES {
            reasons.push(format!(
                "large file ({} MiB): expensive features reduced",
                stats.bytes / (1024 * 1024)
            ));
        }
        if stats.lines >= LARGE_LINES {
            reasons.push(format!(
                "many lines ({}): expensive features reduced",
                stats.lines
            ));
        }
        if huge_line {
            reasons.push(format!(
                "very long line ({} KiB): wrap and highlighting off",
                stats.longest_line / 1024
            ));
        }
        if very_large {
            reasons.push("very large file: minimap and outline off".to_string());
        }
        if stats.truncated {
            reasons.push("index truncated at cap: counts are floors, treating as large".into());
        }
        if stats.saw_nul {
            reasons.push("contains NUL bytes: treated as binary-leaning".to_string());
        }
        LargeFilePolicy {
            is_large: large,
            // NUL/binary-leaning content gets no highlighting
            // or spell-check at any size (proof15: the reason
            // was recorded but both stayed on for small files).
            syntax_highlight: !large && !stats.saw_nul,
            word_wrap: !huge_line && !very_large,
            minimap: !very_large,
            outline: !very_large,
            spell_check: !large && !stats.saw_nul,
            folding: !very_large,
            undo_depth: if very_large {
                20
            } else if large {
                50
            } else {
                200
            },
            reasons,
        }
    }

    /// Policy for an ordinary document (everything on).
    pub fn normal() -> LargeFilePolicy {
        LargeFilePolicy::for_stats(&IndexStats {
            bytes: 0,
            lines: 1,
            longest_line: 0,
            mean_line_bytes: 0,
            saw_nul: false,
            truncated: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(lines: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..lines {
            out.extend_from_slice(format!("line {i} content\n").as_bytes());
        }
        out
    }

    #[test]
    fn line_lookups_match_naive_scan() {
        let bytes = sample(1000);
        let index = LineIndex::build(&bytes);
        assert_eq!(index.line_count(), 1001); // trailing newline = empty last line
        for line in [0, 1, 255, 256, 257, 511, 512, 999, 1000] {
            let (s, e) = index.line_range(&bytes, line);
            let expect = if line < 1000 {
                format!("line {line} content")
            } else {
                String::new()
            };
            assert_eq!(&bytes[s..e], expect.as_bytes(), "line {line}");
            assert_eq!(index.line_of_offset(&bytes, s), line);
        }
        assert!(index.checkpoint_count() >= 4);
        assert!(index.index_bytes() < bytes.len() / 10);
    }

    #[test]
    fn crlf_and_chunk_boundaries() {
        let bytes = b"one\r\ntwo\r\nthree";
        let mut builder = LineIndexBuilder::new();
        // Split inside the CRLF pair and mid-line.
        for chunk in [&bytes[..4], &bytes[4..9], &bytes[9..]] {
            assert!(builder.feed(chunk));
        }
        let index = builder.finish();
        assert_eq!(index.line_count(), 3);
        assert_eq!(index.longest_line(), 5); // "three", \r not counted
        let (s, e) = index.line_range(bytes, 1);
        assert_eq!(&bytes[s..e], b"two");
        let (s, e) = index.line_range(bytes, 2);
        assert_eq!(&bytes[s..e], b"three");
    }

    #[test]
    fn empty_and_unterminated() {
        let index = LineIndex::build(b"");
        assert_eq!(index.line_count(), 1);
        assert_eq!(index.line_range(b"", 0), (0, 0));
        assert_eq!(index.line_of_offset(b"", 100), 0);
        let index = LineIndex::build(b"no newline");
        assert_eq!(index.line_count(), 1);
        assert_eq!(index.longest_line(), 10);
    }

    #[test]
    fn offset_on_newline_belongs_to_its_line() {
        let bytes = b"ab\ncd\nef";
        let index = LineIndex::build(bytes);
        assert_eq!(index.line_of_offset(bytes, 2), 0); // the \n
        assert_eq!(index.line_of_offset(bytes, 3), 1);
        assert_eq!(index.line_of_offset(bytes, usize::MAX), 2);
        assert_eq!(index.line_start(bytes, usize::MAX), 6); // clamps to last
    }

    #[test]
    fn window_extracts_viewport() {
        let bytes = sample(50);
        let index = LineIndex::build(&bytes);
        let window = index.window(&bytes, 48, 10);
        assert_eq!(window.len(), 3); // 48, 49, empty 50
        assert_eq!(window[0].0, 48);
        assert!(index.window(&bytes, 10_000, 5).is_empty());
    }

    #[test]
    fn nul_detection_and_stats() {
        let stats = index_stats(b"a\0b\ncc\n");
        assert!(stats.saw_nul);
        assert_eq!(stats.lines, 3);
        assert_eq!(stats.longest_line, 3);
        assert!(!stats.truncated);
    }

    #[test]
    fn policy_thresholds() {
        let normal = LargeFilePolicy::normal();
        assert!(!normal.is_large);
        assert!(normal.syntax_highlight && normal.word_wrap && normal.minimap);
        assert_eq!(normal.undo_depth, 200);
        assert!(normal.reasons.is_empty());

        let large = LargeFilePolicy::for_stats(&IndexStats {
            bytes: LARGE_BYTES,
            lines: 10,
            longest_line: 80,
            mean_line_bytes: 80,
            saw_nul: false,
            truncated: false,
        });
        assert!(large.is_large);
        assert!(!large.syntax_highlight && !large.spell_check);
        assert!(large.minimap); // not very large yet
        assert_eq!(large.undo_depth, 50);
        assert!(!large.reasons.is_empty());

        let huge_line = LargeFilePolicy::for_stats(&IndexStats {
            bytes: HUGE_LINE_BYTES,
            lines: 1,
            longest_line: HUGE_LINE_BYTES,
            mean_line_bytes: HUGE_LINE_BYTES,
            saw_nul: false,
            truncated: false,
        });
        assert!(huge_line.is_large);
        assert!(!huge_line.word_wrap);

        let very = LargeFilePolicy::for_stats(&IndexStats {
            bytes: VERY_LARGE_BYTES,
            lines: 10,
            longest_line: 80,
            mean_line_bytes: 80,
            saw_nul: true,
            truncated: false,
        });
        assert!(!very.minimap && !very.outline && !very.folding);
        assert_eq!(very.undo_depth, 20);
        assert!(very.reasons.iter().any(|r| r.contains("NUL")));
    }

    #[test]
    fn shorter_buffer_than_index_clamps() {
        let bytes = sample(600);
        let index = LineIndex::build(&bytes);
        // Hostile/stale pairing must not panic.
        let _ = index.line_range(&bytes[..10], 599);
        let _ = index.line_of_offset(&bytes[..10], 5000);
        let _ = index.window(&[], 0, 5);
    }
    #[test]
    fn proof7_largefile_oversized_chunk_prefix_and_policy() {
        // One chunk crossing the byte cap indexed nothing, and
        // policy ignored `truncated`, so a huge file could
        // report as small/normal.
        let mut builder = LineIndexBuilder::new();
        builder.total_bytes = MAX_INDEX_BYTES - 10;
        assert!(!builder.feed(b"0123456789ABCDEF"));
        let index = builder.finish();
        assert!(index.truncated());
        assert_eq!(index.total_bytes(), MAX_INDEX_BYTES);
        let stats = IndexStats {
            bytes: 10,
            lines: 1,
            longest_line: 10,
            mean_line_bytes: 10,
            saw_nul: false,
            truncated: true,
        };
        assert!(LargeFilePolicy::for_stats(&stats).is_large);
    }
}
