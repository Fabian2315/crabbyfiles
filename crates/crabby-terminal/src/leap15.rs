//! Leap-15: six terminal subsystems the crate did not have yet.
//!
//! Earlier leaps covered the obvious ground — SGR state and
//! colour quantization (Leap-11/13), scrollback codec/index
//! (Leap-11/13), shell-integration marks, kitty/modifyOtherKeys
//! encoding (Leap-6), capability negotiation, workspace restore
//! planning (Leap-10), the incremental VT reassembler
//! (Leap-12) and VT geometry (Leap-14). What was still missing
//! is the layer a user actually touches and the layer that
//! proves the parser survives hostile input:
//!
//! - [`copy_mode`] — keyboard (vi-style) scrollback navigation
//!   and selection: counts, word/WORD motions, `f`/`t` finds,
//!   `/` search, char/line/block visual modes and a yank that
//!   can redact secrets before text leaves the terminal.
//!   `selection.rs` is mouse selection; nothing modelled the
//!   keyboard path tmux/alacritty/kitty users live in.
//! - [`hints`] — quick-select hint labelling: prefix-free
//!   labels for on-screen targets (URLs, paths, hashes that
//!   `links.rs` detects) plus the type-to-narrow session.
//! - [`rect_ops`] — VT400 rectangular area operations
//!   (DECCRA copy, DECFRA fill, DECERA/DECSERA erase,
//!   DECRQCRA checksum) as a clipped, overlap-aware plan over
//!   a bounded cell grid with protected-cell semantics.
//! - [`html_export`] — styled-grid → HTML export: SGR runs to
//!   CSS spans, link-scheme allow-listing, hidden-text
//!   omission and per-line secret redaction that never emits
//!   a secret's tail.
//! - [`fuzz_audit`] — deterministic VT parser fuzz-hardening
//!   audit: a seeded mutator over escape-sequence corpus
//!   templates, checking chunk-split invariance and pending-
//!   state caps against `vt_stream.rs`.
//! - [`cursor_status`] — DECSCUSR cursor style, DECRQSS
//!   status-string query replies, DECSSDT/DECSASD status-line
//!   state and a blink/reduced-motion visibility policy.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! every input is capped before allocation, arithmetic is
//! checked or saturating, nothing panics on arbitrary bytes
//! or text, retained state is bounded, and every `summary`
//! is counts/shape only — payload text, yanked text, search
//! queries, status-line text and titles never appear in one.

pub mod copy_mode {
    //! Keyboard copy mode over scrollback lines (vi motions).
    //!
    //! Positions are `(row, col)` in *characters* (not cells,
    //! not bytes), rows are absolute within the supplied line
    //! snapshot. The snapshot is capped on construction:
    //! excess lines/characters are dropped and counted, never
    //! retained. Yank text is built under a character cap; when
    //! redaction is requested a truncated yank drops its final
    //! partial line before redacting, so a secret split by the
    //! cap cannot leak its included half unredacted (the same
    //! no-tail rule `redact.rs` applies to spans).

    /// Most lines retained in one snapshot.
    pub const MAX_LINES: usize = 100_000;
    /// Most characters retained per line.
    pub const MAX_LINE_CHARS: usize = 8_192;
    /// Most characters retained across the snapshot.
    pub const MAX_TOTAL_CHARS: usize = 4 * 1024 * 1024;
    /// Largest count prefix (`9999j`); larger saturates.
    pub const MAX_COUNT: u32 = 9_999;
    /// Most characters one yank returns.
    pub const MAX_YANK_CHARS: usize = 1024 * 1024;
    /// Longest `/` search query retained.
    pub const MAX_SEARCH_CHARS: usize = 512;
    /// Default viewport height for page/half-page motions.
    pub const DEFAULT_VIEWPORT_ROWS: usize = 24;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum Visual {
        #[default]
        None,
        Char,
        Line,
        Block,
    }

    impl Visual {
        pub fn name(self) -> &'static str {
            match self {
                Visual::None => "none",
                Visual::Char => "char",
                Visual::Line => "line",
                Visual::Block => "block",
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FindKind {
        ForwardTo,
        ForwardTill,
        BackTo,
        BackTill,
    }

    /// What one key did. Counts only — never yanked/searched text.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CopyOutcome {
        Moved,
        VisualChanged(Visual),
        Yanked {
            chars: usize,
            lines: usize,
            redactions: usize,
            truncated: bool,
        },
        SearchJump {
            matches: usize,
        },
        NoMatch,
        Exited,
        Ignored,
    }

    /// A yank result. `text` is the caller's to place on the
    /// clipboard; summaries and audit trails must use counts.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Yank {
        pub text: String,
        pub lines: usize,
        pub redactions: usize,
        pub truncated: bool,
    }

    #[derive(Clone, Debug)]
    pub struct CopyMode {
        lines: Vec<String>,
        dropped_lines: usize,
        truncated_lines: usize,
        cursor: (usize, usize),
        anchor: Option<(usize, usize)>,
        visual: Visual,
        viewport_rows: usize,
        pending_count: Option<u32>,
        pending_g: bool,
        pending_find: Option<FindKind>,
        last_find: Option<(FindKind, char)>,
        searching: bool,
        search_query: String,
        last_search: Option<String>,
        redact_yanks: bool,
        last_yank: Option<Yank>,
        exited: bool,
    }

    fn char_class(c: char) -> u8 {
        if c.is_whitespace() {
            0
        } else if c.is_alphanumeric() || c == '_' {
            1
        } else {
            2
        }
    }

    impl CopyMode {
        /// Build from a line snapshot (oldest first). Starts at
        /// the last line, column 0 — where copy mode opens.
        pub fn new<I, S>(lines: I, viewport_rows: usize) -> Self
        where
            I: IntoIterator<Item = S>,
            S: AsRef<str>,
        {
            let mut kept: Vec<String> = Vec::new();
            let mut total = 0usize;
            let mut dropped = 0usize;
            let mut truncated = 0usize;
            for line in lines {
                if kept.len() >= MAX_LINES || total >= MAX_TOTAL_CHARS {
                    dropped = dropped.saturating_add(1);
                    continue;
                }
                let text = line.as_ref();
                let budget = MAX_LINE_CHARS.min(MAX_TOTAL_CHARS - total);
                let mut s: String = text.chars().take(budget).collect();
                if s.chars().count() < text.chars().count() {
                    truncated = truncated.saturating_add(1);
                }
                // Control characters have no place in a snapshot
                // that may be yanked to a clipboard.
                if s.chars()
                    .any(|c| (c.is_control() && c != '\t') || crate::proof3::is_spoof_format(c))
                {
                    s = s
                        .chars()
                        .filter(|c| !crate::proof3::is_spoof_format(*c))
                        .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
                        .collect();
                }
                total = total.saturating_add(s.chars().count());
                kept.push(s);
            }
            if kept.is_empty() {
                kept.push(String::new());
            }
            let last = kept.len() - 1;
            Self {
                lines: kept,
                dropped_lines: dropped,
                truncated_lines: truncated,
                cursor: (last, 0),
                anchor: None,
                visual: Visual::None,
                viewport_rows: viewport_rows.clamp(1, 1_024),
                pending_count: None,
                pending_g: false,
                pending_find: None,
                last_find: None,
                searching: false,
                search_query: String::new(),
                last_search: None,
                redact_yanks: false,
                last_yank: None,
                exited: false,
            }
        }

        pub fn set_redact_yanks(&mut self, on: bool) {
            self.redact_yanks = on;
        }
        pub fn cursor(&self) -> (usize, usize) {
            self.cursor
        }
        pub fn visual(&self) -> Visual {
            self.visual
        }
        pub fn line_count(&self) -> usize {
            self.lines.len()
        }
        pub fn dropped_lines(&self) -> usize {
            self.dropped_lines
        }
        pub fn truncated_lines(&self) -> usize {
            self.truncated_lines
        }
        pub fn exited(&self) -> bool {
            self.exited
        }
        pub fn is_searching(&self) -> bool {
            self.searching
        }
        pub fn take_yank(&mut self) -> Option<Yank> {
            self.last_yank.take()
        }

        fn line_chars(&self, row: usize) -> Vec<char> {
            self.lines
                .get(row)
                .map(|l| l.chars().collect())
                .unwrap_or_default()
        }
        fn line_len(&self, row: usize) -> usize {
            self.lines.get(row).map(|l| l.chars().count()).unwrap_or(0)
        }
        fn clamp_cursor(&mut self) {
            let row = self.cursor.0.min(self.lines.len() - 1);
            let max_col = self.line_len(row).saturating_sub(1);
            self.cursor = (row, self.cursor.1.min(max_col));
        }
        fn take_count(&mut self) -> usize {
            self.pending_count.take().unwrap_or(1).max(1) as usize
        }

        /// Normalised selection `(start, end, visual)`, inclusive.
        pub fn selection(&self) -> Option<((usize, usize), (usize, usize), Visual)> {
            let anchor = self.anchor?;
            if self.visual == Visual::None {
                return None;
            }
            let (a, b) = if anchor <= self.cursor {
                (anchor, self.cursor)
            } else {
                (self.cursor, anchor)
            };
            Some((a, b, self.visual))
        }

        fn move_vertical(&mut self, delta: isize) {
            let row = (self.cursor.0 as isize)
                .saturating_add(delta)
                .clamp(0, self.lines.len() as isize - 1);
            self.cursor.0 = row as usize;
            self.clamp_cursor();
        }
        fn move_horizontal(&mut self, delta: isize) {
            let col = (self.cursor.1 as isize).saturating_add(delta).max(0);
            self.cursor.1 = col as usize;
            self.clamp_cursor();
        }

        /// Word motion. `big` = WORD (whitespace-delimited only).
        fn word_motion(&mut self, dir: isize, end: bool, big: bool, count: usize) {
            for _ in 0..count {
                if !self.word_step(dir, end, big) {
                    break;
                }
            }
            self.clamp_cursor();
        }
        fn word_step(&mut self, dir: isize, end: bool, big: bool) -> bool {
            // Flatten to (row, col, class) on the fly, walking
            // line by line; bounded by the snapshot caps.
            let class = |c: char| {
                if big {
                    u8::from(!c.is_whitespace())
                } else {
                    char_class(c)
                }
            };
            let (mut row, mut col) = self.cursor;
            let step = |row: &mut usize, col: &mut usize, lines: &[String]| -> Option<char> {
                if dir > 0 {
                    let chars: Vec<char> = lines[*row].chars().collect();
                    if *col + 1 < chars.len() {
                        *col += 1;
                        Some(chars[*col])
                    } else if *row + 1 < lines.len() {
                        *row += 1;
                        *col = 0;
                        lines[*row].chars().next().or(Some('\n'))
                    } else {
                        None
                    }
                } else if *col > 0 {
                    *col -= 1;
                    lines[*row].chars().nth(*col)
                } else if *row > 0 {
                    *row -= 1;
                    let len = lines[*row].chars().count();
                    *col = len.saturating_sub(1);
                    lines[*row].chars().nth(*col).or(Some('\n'))
                } else {
                    None
                }
            };
            let cur = self.line_chars(row).get(col).copied();
            let start_class = cur.map(class);
            let mut seen_space = start_class == Some(0);
            let mut moved = false;
            loop {
                let Some(c) = step(&mut row, &mut col, &self.lines) else {
                    break;
                };
                moved = true;
                let cc = class(c);
                if end && dir > 0 {
                    // Land on last char of next word: peek ahead.
                    if cc == 0 {
                        continue;
                    }
                    let (mut r2, mut c2) = (row, col);
                    match step(&mut r2, &mut c2, &self.lines) {
                        Some(n) if class(n) == cc && r2 == row => continue,
                        _ => break,
                    }
                }
                if dir > 0 {
                    if cc == 0 {
                        seen_space = true;
                    } else if seen_space || Some(cc) != start_class {
                        break;
                    }
                } else if cc != 0 {
                    // Backward: land on first char of prev word.
                    let (mut r2, mut c2) = (row, col);
                    match step(&mut r2, &mut c2, &self.lines) {
                        Some(n) if class(n) == cc && r2 == row => continue,
                        _ => break,
                    }
                }
            }
            if moved {
                self.cursor = (row, col);
            }
            moved
        }

        fn find_in_line(&mut self, kind: FindKind, target: char, count: usize) -> bool {
            let chars = self.line_chars(self.cursor.0);
            let mut col = self.cursor.1;
            for _ in 0..count {
                let found = match kind {
                    FindKind::ForwardTo | FindKind::ForwardTill => {
                        (col + 1..chars.len()).find(|&i| chars[i] == target)
                    }
                    FindKind::BackTo | FindKind::BackTill => {
                        (0..col).rev().find(|&i| chars[i] == target)
                    }
                };
                let Some(i) = found else { return false };
                col = match kind {
                    FindKind::ForwardTill => i.saturating_sub(1),
                    FindKind::BackTill => (i + 1).min(chars.len().saturating_sub(1)),
                    _ => i,
                };
            }
            self.cursor.1 = col;
            true
        }

        fn search(&mut self, forward: bool) -> CopyOutcome {
            let Some(query) = self.last_search.clone() else {
                return CopyOutcome::NoMatch;
            };
            if query.is_empty() {
                return CopyOutcome::NoMatch;
            }
            let mut matches = 0usize;
            let mut hit: Option<(usize, usize)> = None;
            for (row, line) in self.lines.iter().enumerate() {
                let mut from = 0usize;
                while let Some(pos) = line[from..].find(&query) {
                    let byte = from + pos;
                    let col = line[..byte].chars().count();
                    matches = matches.saturating_add(1);
                    let after = (row, col) > self.cursor;
                    let before = (row, col) < self.cursor;
                    if forward && after && hit.is_none() {
                        hit = Some((row, col));
                    }
                    if !forward && before {
                        hit = Some((row, col));
                    }
                    from = byte + query.len().max(1);
                    if matches > MAX_LINES {
                        break;
                    }
                }
            }
            // Wrap around once, like vi.
            if hit.is_none() && matches > 0 {
                'outer: for (row, line) in self.lines.iter().enumerate() {
                    if let Some(pos) = line.find(&query) {
                        hit = Some((row, line[..pos].chars().count()));
                        break 'outer;
                    }
                }
                if !forward {
                    for (row, line) in self.lines.iter().enumerate().rev() {
                        if let Some(pos) = line.rfind(&query) {
                            hit = Some((row, line[..pos].chars().count()));
                            break;
                        }
                    }
                }
            }
            match hit {
                Some(pos) => {
                    self.cursor = pos;
                    self.clamp_cursor();
                    CopyOutcome::SearchJump { matches }
                }
                None => CopyOutcome::NoMatch,
            }
        }

        fn build_yank(&self, count: usize) -> Yank {
            let (start, end, visual) = match self.selection() {
                Some(sel) => sel,
                None => {
                    let row = self.cursor.0;
                    let last = (row + count - 1).min(self.lines.len() - 1);
                    ((row, 0), (last, 0), Visual::Line)
                }
            };
            let mut parts: Vec<String> = Vec::new();
            let mut chars = 0usize;
            let mut truncated = false;
            for row in start.0..=end.0 {
                let line = self.line_chars(row);
                let piece: String = match visual {
                    Visual::Line | Visual::None => line.iter().collect(),
                    Visual::Char => {
                        let from = if row == start.0 { start.1 } else { 0 };
                        let to = if row == end.0 {
                            (end.1 + 1).min(line.len())
                        } else {
                            line.len()
                        };
                        line.get(from..to)
                            .map(|s| s.iter().collect())
                            .unwrap_or_default()
                    }
                    Visual::Block => {
                        let (from, to) =
                            (start.1.min(end.1), (start.1.max(end.1) + 1).min(line.len()));
                        line.get(from..to)
                            .map(|s| s.iter().collect())
                            .unwrap_or_default()
                    }
                };
                let piece_chars = piece.chars().count();
                if chars.saturating_add(piece_chars) > MAX_YANK_CHARS {
                    truncated = true;
                    break;
                }
                chars = chars.saturating_add(piece_chars + 1);
                parts.push(piece);
            }
            let lines = parts.len();
            let mut text = parts.join("\n");
            let mut redactions = 0usize;
            if self.redact_yanks {
                // `parts` holds only complete lines (the cap
                // breaks before adding a partial one), so the
                // redactor sees every secret whole or not at all.
                let report = crate::redact::redact(&text);
                redactions = report.redactions.len();
                text = report.text;
            }
            Yank {
                text,
                lines,
                redactions,
                truncated,
            }
        }

        fn toggle_visual(&mut self, mode: Visual) -> CopyOutcome {
            if self.visual == mode {
                self.visual = Visual::None;
                self.anchor = None;
            } else {
                if self.visual == Visual::None {
                    self.anchor = Some(self.cursor);
                }
                self.visual = mode;
            }
            CopyOutcome::VisualChanged(self.visual)
        }

        /// Feed one key. Control keys arrive as their control
        /// characters (`\x1b` Esc, `\x16` Ctrl-V, `\x04` Ctrl-D,
        /// `\x15` Ctrl-U, `\x06`/`\x02` page down/up, `\r`/`\n`
        /// Enter while searching).
        pub fn feed_key(&mut self, key: char) -> CopyOutcome {
            if self.exited {
                return CopyOutcome::Ignored;
            }
            if self.searching {
                return match key {
                    '\x1b' => {
                        self.searching = false;
                        self.search_query.clear();
                        CopyOutcome::Ignored
                    }
                    '\r' | '\n' => {
                        self.searching = false;
                        if !self.search_query.is_empty() {
                            self.last_search = Some(std::mem::take(&mut self.search_query));
                        } else {
                            self.search_query.clear();
                        }
                        self.search(true)
                    }
                    '\x7f' | '\x08' => {
                        self.search_query.pop();
                        CopyOutcome::Ignored
                    }
                    c if !c.is_control() => {
                        if self.search_query.chars().count() < MAX_SEARCH_CHARS {
                            self.search_query.push(c);
                        }
                        CopyOutcome::Ignored
                    }
                    _ => CopyOutcome::Ignored,
                };
            }
            if let Some(kind) = self.pending_find.take() {
                if key.is_control() {
                    return CopyOutcome::Ignored;
                }
                let count = self.take_count();
                self.last_find = Some((kind, key));
                return if self.find_in_line(kind, key, count) {
                    CopyOutcome::Moved
                } else {
                    CopyOutcome::NoMatch
                };
            }
            if self.pending_g {
                self.pending_g = false;
                if key == 'g' {
                    let count = self.pending_count.take();
                    self.cursor.0 = match count {
                        Some(n) => (n.max(1) as usize - 1).min(self.lines.len() - 1),
                        None => 0,
                    };
                    self.clamp_cursor();
                    return CopyOutcome::Moved;
                }
                self.pending_count = None;
                return CopyOutcome::Ignored;
            }
            match key {
                '0'..='9' if !(key == '0' && self.pending_count.is_none()) => {
                    let digit = key as u32 - '0' as u32;
                    let next = self
                        .pending_count
                        .unwrap_or(0)
                        .saturating_mul(10)
                        .saturating_add(digit)
                        .min(MAX_COUNT);
                    self.pending_count = Some(next);
                    CopyOutcome::Ignored
                }
                'q' | '\x1b' => {
                    if self.visual != Visual::None && key == '\x1b' {
                        self.visual = Visual::None;
                        self.anchor = None;
                        CopyOutcome::VisualChanged(Visual::None)
                    } else {
                        self.exited = true;
                        CopyOutcome::Exited
                    }
                }
                'h' | '\x7f' => {
                    let n = self.take_count() as isize;
                    self.move_horizontal(-n);
                    CopyOutcome::Moved
                }
                'l' | ' ' => {
                    let n = self.take_count() as isize;
                    self.move_horizontal(n);
                    CopyOutcome::Moved
                }
                'j' | '\n' | '\r' => {
                    let n = self.take_count() as isize;
                    self.move_vertical(n);
                    CopyOutcome::Moved
                }
                'k' => {
                    let n = self.take_count() as isize;
                    self.move_vertical(-n);
                    CopyOutcome::Moved
                }
                'w' => {
                    let n = self.take_count();
                    self.word_motion(1, false, false, n);
                    CopyOutcome::Moved
                }
                'W' => {
                    let n = self.take_count();
                    self.word_motion(1, false, true, n);
                    CopyOutcome::Moved
                }
                'b' => {
                    let n = self.take_count();
                    self.word_motion(-1, false, false, n);
                    CopyOutcome::Moved
                }
                'B' => {
                    let n = self.take_count();
                    self.word_motion(-1, false, true, n);
                    CopyOutcome::Moved
                }
                'e' => {
                    let n = self.take_count();
                    self.word_motion(1, true, false, n);
                    CopyOutcome::Moved
                }
                'E' => {
                    let n = self.take_count();
                    self.word_motion(1, true, true, n);
                    CopyOutcome::Moved
                }
                '0' => {
                    self.pending_count = None;
                    self.cursor.1 = 0;
                    CopyOutcome::Moved
                }
                '^' => {
                    self.pending_count = None;
                    let chars = self.line_chars(self.cursor.0);
                    self.cursor.1 = chars.iter().position(|c| !c.is_whitespace()).unwrap_or(0);
                    CopyOutcome::Moved
                }
                '$' => {
                    let count = self.take_count();
                    self.move_vertical(count as isize - 1);
                    self.cursor.1 = self.line_len(self.cursor.0).saturating_sub(1);
                    CopyOutcome::Moved
                }
                'g' => {
                    self.pending_g = true;
                    CopyOutcome::Ignored
                }
                'G' => {
                    let count = self.pending_count.take();
                    self.cursor.0 = match count {
                        Some(n) => (n.max(1) as usize - 1).min(self.lines.len() - 1),
                        None => self.lines.len() - 1,
                    };
                    self.clamp_cursor();
                    CopyOutcome::Moved
                }
                '\x04' => {
                    let n = (self.viewport_rows / 2).max(1) as isize;
                    self.move_vertical(n);
                    CopyOutcome::Moved
                }
                '\x15' => {
                    let n = (self.viewport_rows / 2).max(1) as isize;
                    self.move_vertical(-n);
                    CopyOutcome::Moved
                }
                '\x06' => {
                    let n = self.viewport_rows as isize;
                    self.move_vertical(n);
                    CopyOutcome::Moved
                }
                '\x02' => {
                    let n = self.viewport_rows as isize;
                    self.move_vertical(-n);
                    CopyOutcome::Moved
                }
                'v' => {
                    self.pending_count = None;
                    self.toggle_visual(Visual::Char)
                }
                'V' => {
                    self.pending_count = None;
                    self.toggle_visual(Visual::Line)
                }
                '\x16' => {
                    self.pending_count = None;
                    self.toggle_visual(Visual::Block)
                }
                'y' => {
                    let count = self.take_count();
                    let yank = self.build_yank(count);
                    let outcome = CopyOutcome::Yanked {
                        chars: yank.text.chars().count(),
                        lines: yank.lines,
                        redactions: yank.redactions,
                        truncated: yank.truncated,
                    };
                    self.last_yank = Some(yank);
                    self.visual = Visual::None;
                    self.anchor = None;
                    outcome
                }
                'f' => {
                    self.pending_find = Some(FindKind::ForwardTo);
                    CopyOutcome::Ignored
                }
                'F' => {
                    self.pending_find = Some(FindKind::BackTo);
                    CopyOutcome::Ignored
                }
                't' => {
                    self.pending_find = Some(FindKind::ForwardTill);
                    CopyOutcome::Ignored
                }
                'T' => {
                    self.pending_find = Some(FindKind::BackTill);
                    CopyOutcome::Ignored
                }
                ';' | ',' => {
                    let count = self.take_count();
                    match self.last_find {
                        Some((kind, target)) => {
                            let kind = if key == ',' {
                                match kind {
                                    FindKind::ForwardTo => FindKind::BackTo,
                                    FindKind::ForwardTill => FindKind::BackTill,
                                    FindKind::BackTo => FindKind::ForwardTo,
                                    FindKind::BackTill => FindKind::ForwardTill,
                                }
                            } else {
                                kind
                            };
                            if self.find_in_line(kind, target, count) {
                                CopyOutcome::Moved
                            } else {
                                CopyOutcome::NoMatch
                            }
                        }
                        None => CopyOutcome::NoMatch,
                    }
                }
                '/' => {
                    self.pending_count = None;
                    self.searching = true;
                    self.search_query.clear();
                    CopyOutcome::Ignored
                }
                'n' => {
                    self.pending_count = None;
                    self.search(true)
                }
                'N' => {
                    self.pending_count = None;
                    self.search(false)
                }
                _ => {
                    self.pending_count = None;
                    CopyOutcome::Ignored
                }
            }
        }

        /// Feed a key string (agent/planner convenience).
        pub fn feed_keys(&mut self, keys: &str) -> CopyOutcome {
            let mut last = CopyOutcome::Ignored;
            for key in keys.chars().take(65_536) {
                last = self.feed_key(key);
            }
            last
        }
    }

    /// Counts/shape only: no line text, query or yank content.
    pub fn summary(mode: &CopyMode) -> String {
        format!(
            "copy-mode: {} line(s) ({} dropped, {} truncated), cursor row {} col {}, visual {}, searching {}, exited {}",
            mode.lines.len(),
            mode.dropped_lines,
            mode.truncated_lines,
            mode.cursor.0,
            mode.cursor.1,
            mode.visual.name(),
            mode.searching,
            mode.exited
        )
    }
}

pub mod hints {
    //! Quick-select hint labelling (kitty hints / wezterm
    //! quick-select): assign short prefix-free labels to
    //! on-screen targets so the user types 1–3 keys instead of
    //! reaching for the mouse. `links.rs` finds the targets;
    //! this module only labels them and runs the narrowing
    //! session. Labels are prefix-free by construction, so a
    //! completed label is unambiguous the moment it is typed —
    //! no timeout, no Enter.

    /// Most targets labelled in one session.
    pub const MAX_TARGETS: usize = 4_096;
    /// Longest label generated.
    pub const MAX_LABEL_LEN: usize = 6;
    /// Home-row-first default alphabet.
    pub const DEFAULT_ALPHABET: &str = "asdfghjklqwertyuiopzxcvbnm";

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub enum HintKind {
        Url,
        Path,
        Hash,
        IpAddress,
        Word,
        Custom,
    }

    impl HintKind {
        pub fn name(self) -> &'static str {
            match self {
                HintKind::Url => "url",
                HintKind::Path => "path",
                HintKind::Hash => "hash",
                HintKind::IpAddress => "ip",
                HintKind::Word => "word",
                HintKind::Custom => "custom",
            }
        }
    }

    /// One labelable on-screen target (character coordinates).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct HintTarget {
        pub row: usize,
        pub col: usize,
        pub len: usize,
        pub kind: HintKind,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Hint {
        pub label: String,
        pub target_index: usize,
        pub target: HintTarget,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct HintPlan {
        pub hints: Vec<Hint>,
        /// Targets past [`MAX_TARGETS`] (or past label capacity).
        pub dropped: usize,
        pub alphabet_len: usize,
        pub max_label_len: usize,
    }

    /// Validate/normalise an alphabet: ASCII alphanumerics,
    /// case-folded, deduplicated, 2..=36 symbols. `None` if
    /// unusable — a bad alphabet must not silently label with
    /// duplicate or control characters.
    pub fn normalize_alphabet(raw: &str) -> Option<Vec<char>> {
        let mut out: Vec<char> = Vec::new();
        for c in raw.chars().take(256) {
            if !c.is_ascii_alphanumeric() {
                continue;
            }
            let c = c.to_ascii_lowercase();
            if !out.contains(&c) {
                out.push(c);
            }
        }
        if (2..=36).contains(&out.len()) {
            Some(out)
        } else {
            None
        }
    }

    /// Generate `n` prefix-free labels over `alphabet`, shortest
    /// first. Uses the classic construction: with label length
    /// `L` minimal such that `a^L >= n`, `(a^L - n) / (a - 1)`
    /// labels may be one character shorter (each short label
    /// consumes `a` long slots). Deterministic order.
    pub fn generate_labels(n: usize, alphabet: &[char]) -> Vec<String> {
        let a = alphabet.len();
        if n == 0 || a < 2 {
            return Vec::new();
        }
        let mut len = 1usize;
        let mut capacity = a;
        while capacity < n && len < MAX_LABEL_LEN {
            capacity = capacity.saturating_mul(a);
            len += 1;
        }
        let n = n.min(capacity);
        if len == 1 {
            return alphabet.iter().take(n).map(|c| c.to_string()).collect();
        }
        let short = (capacity - n) / (a - 1);
        let mut labels: Vec<String> = Vec::with_capacity(n);
        // Short labels take the first `short` prefixes; long
        // labels use the remaining prefixes, so no label is a
        // prefix of another.
        let encode = |mut idx: usize, width: usize| -> String {
            let mut chars = vec![alphabet[0]; width];
            for pos in (0..width).rev() {
                chars[pos] = alphabet[idx % a];
                idx /= a;
            }
            chars.into_iter().collect()
        };
        for i in 0..short {
            labels.push(encode(i, len - 1));
        }
        let long_needed = n - short;
        let first_long_prefix = short;
        for i in 0..long_needed {
            labels.push(encode(first_long_prefix * a + i, len));
        }
        labels
    }

    /// Label targets in input order (callers sort by priority:
    /// nearest the cursor / most likely first, so short labels
    /// land on the targets users pick most).
    pub fn plan_hints(targets: &[HintTarget], alphabet_raw: &str) -> HintPlan {
        let alphabet =
            normalize_alphabet(alphabet_raw).unwrap_or_else(|| DEFAULT_ALPHABET.chars().collect());
        let kept = targets.len().min(MAX_TARGETS);
        let labels = generate_labels(kept, &alphabet);
        let max_label_len = labels.iter().map(|l| l.chars().count()).max().unwrap_or(0);
        let hints: Vec<Hint> = labels
            .into_iter()
            .enumerate()
            .map(|(i, label)| Hint {
                label,
                target_index: i,
                target: targets[i],
            })
            .collect();
        HintPlan {
            dropped: targets.len() - hints.len(),
            alphabet_len: alphabet.len(),
            max_label_len,
            hints,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HintOutcome {
        Narrowed { remaining: usize },
        Selected { target_index: usize },
        NoMatch,
        Cancelled,
        Ignored,
    }

    /// Type-to-narrow session over a plan.
    #[derive(Clone, Debug)]
    pub struct HintSession {
        plan: HintPlan,
        typed: String,
        selected: Option<usize>,
        cancelled: bool,
    }

    impl HintSession {
        pub fn new(plan: HintPlan) -> Self {
            Self {
                plan,
                typed: String::new(),
                selected: None,
                cancelled: false,
            }
        }
        pub fn remaining(&self) -> Vec<&Hint> {
            self.plan
                .hints
                .iter()
                .filter(|h| h.label.starts_with(&self.typed))
                .collect()
        }
        pub fn typed(&self) -> &str {
            &self.typed
        }
        pub fn feed_key(&mut self, key: char) -> HintOutcome {
            if self.selected.is_some() || self.cancelled {
                return HintOutcome::Ignored;
            }
            match key {
                '\x1b' => {
                    self.cancelled = true;
                    HintOutcome::Cancelled
                }
                '\x7f' | '\x08' => {
                    self.typed.pop();
                    HintOutcome::Narrowed {
                        remaining: self.remaining().len(),
                    }
                }
                c if c.is_ascii_alphanumeric() => {
                    let mut candidate = self.typed.clone();
                    candidate.push(c.to_ascii_lowercase());
                    if candidate.chars().count() > MAX_LABEL_LEN {
                        return HintOutcome::NoMatch;
                    }
                    let matches: Vec<&Hint> = self
                        .plan
                        .hints
                        .iter()
                        .filter(|h| h.label.starts_with(&candidate))
                        .collect();
                    if matches.is_empty() {
                        // Keep the previous prefix: a typo must
                        // not destroy the session.
                        return HintOutcome::NoMatch;
                    }
                    self.typed = candidate;
                    if let Some(exact) = matches.iter().find(|h| h.label == self.typed) {
                        self.selected = Some(exact.target_index);
                        return HintOutcome::Selected {
                            target_index: exact.target_index,
                        };
                    }
                    HintOutcome::Narrowed {
                        remaining: matches.len(),
                    }
                }
                _ => HintOutcome::Ignored,
            }
        }
    }

    pub fn summary(plan: &HintPlan) -> String {
        let mut by_kind: Vec<(&'static str, usize)> = Vec::new();
        for hint in &plan.hints {
            match by_kind
                .iter_mut()
                .find(|(k, _)| *k == hint.target.kind.name())
            {
                Some((_, n)) => *n += 1,
                None => by_kind.push((hint.target.kind.name(), 1)),
            }
        }
        by_kind.sort();
        let kinds: Vec<String> = by_kind.iter().map(|(k, n)| format!("{k}={n}")).collect();
        format!(
            "hints: {} labelled ({} dropped), alphabet {}, max label {} char(s), kinds [{}]",
            plan.hints.len(),
            plan.dropped,
            plan.alphabet_len,
            plan.max_label_len,
            kinds.join(", ")
        )
    }
}

pub mod rect_ops {
    //! VT400 rectangular area operations: DECCRA (copy
    //! rectangle, `CSI … $ v`), DECFRA (fill, `CSI … $ x`),
    //! DECERA (erase, `CSI … $ z`), DECSERA (selective erase,
    //! `CSI … $ {`) and DECRQCRA (checksum, `CSI … * y`).
    //! Programs that draw box UIs (and tmux) use these; a
    //! terminal that ignores them garbles, and one that applies
    //! them unclipped corrupts. This is the pure plan/apply
    //! layer over a bounded cell grid: coordinates are the
    //! wire's 1-based inclusive form, clipping is explicit,
    //! overlapping copies get a smear-free traversal order,
    //! and selective erase honours DECSCA-protected cells.
    //!
    //! The checksum is this model's own (FNV-1a over cell
    //! characters and protection flags, negated per the
    //! DECRQCRA response convention); it is a consistency
    //! token for tests/diagnostics, not a claim of DEC
    //! hardware equivalence.

    /// Largest grid dimension modelled.
    pub const MAX_DIM: usize = 1_024;
    /// Most cells in one modelled grid.
    pub const MAX_CELLS: usize = 1024 * 1024;
    /// Largest parameter value retained; larger saturates.
    pub const MAX_PARAM: u32 = 65_535;

    /// 1-based inclusive rectangle, as on the wire.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Rect {
        pub top: usize,
        pub left: usize,
        pub bottom: usize,
        pub right: usize,
    }

    impl Rect {
        pub fn new(top: usize, left: usize, bottom: usize, right: usize) -> Self {
            Self {
                top,
                left,
                bottom,
                right,
            }
        }
        pub fn height(&self) -> usize {
            self.bottom.saturating_sub(self.top).saturating_add(1)
        }
        pub fn width(&self) -> usize {
            self.right.saturating_sub(self.left).saturating_add(1)
        }
        pub fn area(&self) -> usize {
            self.height().saturating_mul(self.width())
        }
        pub fn is_inverted(&self) -> bool {
            self.bottom < self.top || self.right < self.left
        }
        /// Clip to a `cols`×`rows` grid; `None` when nothing of
        /// the rectangle is on the grid (or it is inverted).
        pub fn clipped(&self, cols: usize, rows: usize) -> Option<Rect> {
            if self.is_inverted() || cols == 0 || rows == 0 {
                return None;
            }
            let top = self.top.max(1);
            let left = self.left.max(1);
            let bottom = self.bottom.min(rows);
            let right = self.right.min(cols);
            if bottom < top || right < left || top > rows || left > cols {
                return None;
            }
            Some(Rect {
                top,
                left,
                bottom,
                right,
            })
        }
        pub fn contains(&self, row: usize, col: usize) -> bool {
            row >= self.top && row <= self.bottom && col >= self.left && col <= self.right
        }
        pub fn overlaps(&self, other: &Rect) -> bool {
            self.top <= other.bottom
                && other.top <= self.bottom
                && self.left <= other.right
                && other.left <= self.right
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RectOp {
        Copy {
            src: Rect,
            src_page: u32,
            dst_row: usize,
            dst_col: usize,
            dst_page: u32,
        },
        Fill {
            rect: Rect,
            ch: char,
        },
        Erase {
            rect: Rect,
            selective: bool,
        },
        Checksum {
            rect: Rect,
            id: u32,
            page: u32,
        },
    }

    impl RectOp {
        pub fn name(&self) -> &'static str {
            match self {
                RectOp::Copy { .. } => "DECCRA",
                RectOp::Fill { .. } => "DECFRA",
                RectOp::Erase {
                    selective: false, ..
                } => "DECERA",
                RectOp::Erase {
                    selective: true, ..
                } => "DECSERA",
                RectOp::Checksum { .. } => "DECRQCRA",
            }
        }
        fn rect(&self) -> Rect {
            match *self {
                RectOp::Copy { src, .. } => src,
                RectOp::Fill { rect, .. }
                | RectOp::Erase { rect, .. }
                | RectOp::Checksum { rect, .. } => rect,
            }
        }
    }

    fn param(params: &[u32], idx: usize, default: u32) -> u32 {
        match params.get(idx) {
            Some(&0) | None => default,
            Some(&v) => v.min(MAX_PARAM),
        }
    }

    /// Parse the parameter list of a rectangular-op CSI.
    /// `intermediate`/`final_byte` identify the operation
    /// (`$v`, `$x`, `$z`, `${`, `*y`). Strict shape, bounded:
    /// malformed input is `None`, never a guessed rectangle.
    pub fn parse_op(params: &[u32], intermediate: u8, final_byte: u8) -> Option<RectOp> {
        if params.len() > 8 || params.iter().any(|&p| p > MAX_PARAM.saturating_mul(16)) {
            return None;
        }
        let rect_at = |base: usize| {
            Rect::new(
                param(params, base, 1) as usize,
                param(params, base + 1, 1) as usize,
                param(params, base + 2, 1) as usize,
                param(params, base + 3, 1) as usize,
            )
        };
        match (intermediate, final_byte) {
            (b'$', b'v') => Some(RectOp::Copy {
                src: rect_at(0),
                src_page: param(params, 4, 1),
                dst_row: param(params, 5, 1) as usize,
                dst_col: param(params, 6, 1) as usize,
                dst_page: param(params, 7, 1),
            }),
            (b'$', b'x') => {
                let code = param(params, 0, 32);
                let ch = char::from_u32(code).filter(|c| !c.is_control())?;
                Some(RectOp::Fill {
                    rect: rect_at(1),
                    ch,
                })
            }
            (b'$', b'z') => Some(RectOp::Erase {
                rect: rect_at(0),
                selective: false,
            }),
            (b'$', b'{') => Some(RectOp::Erase {
                rect: rect_at(0),
                selective: true,
            }),
            (b'*', b'y') => Some(RectOp::Checksum {
                id: params.first().copied().unwrap_or(0).min(MAX_PARAM),
                page: param(params, 1, 1),
                rect: rect_at(2),
            }),
            _ => None,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RectWarning {
        EmptyAfterClip,
        Clipped,
        Inverted,
        CrossPage,
        OverlapBackward,
        FillCharDefaulted,
    }

    impl RectWarning {
        pub fn name(self) -> &'static str {
            match self {
                RectWarning::EmptyAfterClip => "empty-after-clip",
                RectWarning::Clipped => "clipped",
                RectWarning::Inverted => "inverted",
                RectWarning::CrossPage => "cross-page",
                RectWarning::OverlapBackward => "overlap-backward",
                RectWarning::FillCharDefaulted => "fill-char-defaulted",
            }
        }
    }

    /// Traversal order that makes an overlapping copy smear-free.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CopyOrder {
        Forward,
        Backward,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RectPlan {
        pub op_name: &'static str,
        /// Effective source/target rectangle after clipping.
        pub rect: Option<Rect>,
        /// Effective destination rectangle for copies.
        pub dst_rect: Option<Rect>,
        pub cells: usize,
        pub order: CopyOrder,
        pub warnings: Vec<RectWarning>,
    }

    /// Plan an operation against a grid size without applying it.
    pub fn plan(op: &RectOp, cols: usize, rows: usize) -> RectPlan {
        let cols = cols.min(MAX_DIM);
        let rows = rows.min(MAX_DIM);
        let mut warnings = Vec::new();
        let raw = op.rect();
        if raw.is_inverted() {
            warnings.push(RectWarning::Inverted);
        }
        let rect = raw.clipped(cols, rows);
        match rect {
            None => warnings.push(RectWarning::EmptyAfterClip),
            Some(r) if r != raw => warnings.push(RectWarning::Clipped),
            _ => {}
        }
        let mut dst_rect = None;
        let mut order = CopyOrder::Forward;
        if let RectOp::Copy {
            src_page,
            dst_row,
            dst_col,
            dst_page,
            ..
        } = *op
        {
            if src_page != dst_page {
                warnings.push(RectWarning::CrossPage);
            }
            if let Some(src) = rect {
                // Destination is clipped independently; the
                // copyable region shrinks to the intersection
                // shape so source/destination stay congruent.
                let want = Rect::new(
                    dst_row.max(1),
                    dst_col.max(1),
                    dst_row
                        .max(1)
                        .saturating_add(src.height())
                        .saturating_sub(1),
                    dst_col.max(1).saturating_add(src.width()).saturating_sub(1),
                );
                dst_rect = want.clipped(cols, rows);
                if dst_rect.is_none() {
                    warnings.push(RectWarning::EmptyAfterClip);
                } else if dst_rect != Some(want) {
                    warnings.push(RectWarning::Clipped);
                }
                if let Some(dst) = dst_rect {
                    if src.overlaps(&dst)
                        && (dst.top > src.top || (dst.top == src.top && dst.left > src.left))
                    {
                        order = CopyOrder::Backward;
                        warnings.push(RectWarning::OverlapBackward);
                    }
                }
            }
        }
        let cells = match (rect, dst_rect) {
            (Some(src), Some(dst)) => src.area().min(dst.area()),
            (Some(r), None) if !matches!(op, RectOp::Copy { .. }) => r.area(),
            _ => 0,
        };
        RectPlan {
            op_name: op.name(),
            rect,
            dst_rect,
            cells: cells.min(MAX_CELLS),
            order,
            warnings,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Cell {
        pub ch: char,
        /// DECSCA-protected: selective erase leaves it alone.
        pub protected: bool,
    }

    impl Default for Cell {
        fn default() -> Self {
            Self {
                ch: ' ',
                protected: false,
            }
        }
    }

    /// Bounded cell grid the operations apply to.
    #[derive(Clone, Debug)]
    pub struct RectGrid {
        cols: usize,
        rows: usize,
        cells: Vec<Cell>,
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ApplyReport {
        pub changed: usize,
        pub skipped_protected: usize,
        pub checksum: Option<u16>,
    }

    impl RectGrid {
        pub fn new(cols: usize, rows: usize) -> Self {
            let cols = cols.clamp(1, MAX_DIM);
            let rows = rows.clamp(1, MAX_DIM).min(MAX_CELLS / cols);
            Self {
                cols,
                rows,
                cells: vec![Cell::default(); cols * rows],
            }
        }
        pub fn cols(&self) -> usize {
            self.cols
        }
        pub fn rows(&self) -> usize {
            self.rows
        }
        fn idx(&self, row: usize, col: usize) -> Option<usize> {
            if row == 0 || col == 0 || row > self.rows || col > self.cols {
                None
            } else {
                Some((row - 1) * self.cols + (col - 1))
            }
        }
        pub fn get(&self, row: usize, col: usize) -> Option<Cell> {
            self.idx(row, col).map(|i| self.cells[i])
        }
        pub fn set(&mut self, row: usize, col: usize, cell: Cell) {
            if let Some(i) = self.idx(row, col) {
                // Forged cells/ops revalidate like write_row:
                // raw ESC/control/bidi never enters grid text.
                let ch = if cell.ch.is_control() || crate::proof2::is_hidden_format(cell.ch) {
                    ' '
                } else {
                    cell.ch
                };
                self.cells[i] = Cell { ch, ..cell };
            }
        }
        pub fn write_row(&mut self, row: usize, text: &str) {
            for (i, ch) in text.chars().take(self.cols).enumerate() {
                self.set(
                    row,
                    i + 1,
                    Cell {
                        ch: if ch.is_control() { ' ' } else { ch },
                        protected: false,
                    },
                );
            }
        }
        pub fn row_text(&self, row: usize) -> String {
            (1..=self.cols)
                .filter_map(|col| self.get(row, col))
                .map(|c| c.ch)
                .collect()
        }

        pub fn checksum(&self, rect: Rect) -> u16 {
            let mut hash: u32 = 0x811c_9dc5;
            if let Some(r) = rect.clipped(self.cols, self.rows) {
                for row in r.top..=r.bottom {
                    for col in r.left..=r.right {
                        if let Some(cell) = self.get(row, col) {
                            hash ^= cell.ch as u32;
                            hash = hash.wrapping_mul(0x0100_0193);
                            hash ^= u32::from(cell.protected);
                            hash = hash.wrapping_mul(0x0100_0193);
                        }
                    }
                }
            }
            (hash as u16).wrapping_neg()
        }

        /// DECRQCRA response: `DCS Pid ! ~ XXXX ST`.
        pub fn checksum_response(&self, id: u32, rect: Rect) -> String {
            format!(
                "\x1bP{}!~{:04X}\x1b\\",
                id.min(MAX_PARAM),
                self.checksum(rect)
            )
        }

        pub fn apply(&mut self, op: &RectOp) -> ApplyReport {
            let planned = plan(op, self.cols, self.rows);
            let mut report = ApplyReport::default();
            let Some(rect) = planned.rect else {
                return report;
            };
            match *op {
                RectOp::Fill { ch, .. } => {
                    for row in rect.top..=rect.bottom {
                        for col in rect.left..=rect.right {
                            self.set(
                                row,
                                col,
                                Cell {
                                    ch,
                                    protected: false,
                                },
                            );
                            report.changed += 1;
                        }
                    }
                }
                RectOp::Erase { selective, .. } => {
                    for row in rect.top..=rect.bottom {
                        for col in rect.left..=rect.right {
                            let cell = self.get(row, col).unwrap_or_default();
                            if selective && cell.protected {
                                report.skipped_protected += 1;
                                continue;
                            }
                            self.set(row, col, Cell::default());
                            report.changed += 1;
                        }
                    }
                }
                RectOp::Copy { .. } => {
                    let Some(dst) = planned.dst_rect else {
                        return report;
                    };
                    let height = rect.height().min(dst.height());
                    let width = rect.width().min(dst.width());
                    // Snapshot the source first: simplest correct
                    // answer to overlap, bounded by MAX_CELLS.
                    let mut snapshot: Vec<Cell> = Vec::with_capacity(height * width);
                    for dr in 0..height {
                        for dc in 0..width {
                            snapshot
                                .push(self.get(rect.top + dr, rect.left + dc).unwrap_or_default());
                        }
                    }
                    let order: Vec<usize> = match planned.order {
                        CopyOrder::Forward => (0..height * width).collect(),
                        CopyOrder::Backward => (0..height * width).rev().collect(),
                    };
                    for i in order {
                        let (dr, dc) = (i / width.max(1), i % width.max(1));
                        self.set(dst.top + dr, dst.left + dc, snapshot[i]);
                        report.changed += 1;
                    }
                }
                RectOp::Checksum { .. } => {
                    report.checksum = Some(self.checksum(rect));
                }
            }
            report
        }
    }

    pub fn summary(plan: &RectPlan) -> String {
        let warnings: Vec<&'static str> = plan.warnings.iter().map(|w| w.name()).collect();
        format!(
            "rect-op {}: {} cell(s), rect {:?}, dst {:?}, order {:?}, warnings [{}]",
            plan.op_name,
            plan.cells,
            plan.rect.map(|r| (r.top, r.left, r.bottom, r.right)),
            plan.dst_rect.map(|r| (r.top, r.left, r.bottom, r.right)),
            plan.order,
            warnings.join(", ")
        )
    }
}

pub mod html_export {
    //! Styled-grid → HTML export ("copy as HTML", share a
    //! transcript as a web page). `recording.rs` exports
    //! asciicast and `redact.rs` exports safe plain text;
    //! nothing turned SGR runs into markup. The hazards are
    //! the usual export ones, made explicit:
    //!
    //! - Text and title are HTML-escaped; control/bidi
    //!   characters are stripped, never emitted raw.
    //! - Links are allow-listed (`http`, `https`, `mailto`)
    //!   and attribute-escaped; anything else (`javascript:`,
    //!   `file:`, control-laden) renders as plain text.
    //! - *Hidden* (SGR 8) runs are omitted entirely — emitting
    //!   them with `visibility:hidden` would still ship the
    //!   text to whoever opens the file.
    //! - With redaction on, each line is redacted whole before
    //!   styling; a line containing a secret falls back to a
    //!   single plain span of redacted text, so no styling
    //!   boundary can split a secret and leak its tail. The
    //!   output cap drops whole trailing lines, never a
    //!   partial line, for the same reason. (A secret wrapped
    //!   across two terminal lines is only as detectable as
    //!   `redact.rs` finds its halves — the documented limit
    //!   of pattern redaction.)
    //! - Adjacent runs with equal attributes/link merge into
    //!   one span, so a per-cell grid does not become a
    //!   per-cell DOM.

    use crate::color_scheme::Rgb;
    use crate::sgr_state::{Attrs, Underline};

    /// Most lines exported.
    pub const MAX_LINES: usize = 50_000;
    /// Most runs considered per line.
    pub const MAX_RUNS_PER_LINE: usize = 4_096;
    /// Most characters per run.
    pub const MAX_RUN_CHARS: usize = 16_384;
    /// Largest HTML output (bytes, approximate: whole lines).
    pub const MAX_HTML_BYTES: usize = 8 * 1024 * 1024;
    /// Longest title retained.
    pub const MAX_TITLE_CHARS: usize = 200;
    /// Longest link target retained.
    pub const MAX_LINK_BYTES: usize = 2_048;

    #[derive(Clone, Debug, PartialEq)]
    pub struct StyledRun {
        pub text: String,
        pub attrs: Attrs,
        pub link: Option<String>,
    }

    impl StyledRun {
        pub fn plain(text: impl Into<String>) -> Self {
            Self {
                text: text.into(),
                attrs: Attrs::default(),
                link: None,
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct HtmlOptions {
        pub title: String,
        pub redact_secrets: bool,
        pub include_links: bool,
        pub default_fg: Rgb,
        pub default_bg: Rgb,
    }

    impl Default for HtmlOptions {
        fn default() -> Self {
            Self {
                title: "Terminal".to_string(),
                redact_secrets: true,
                include_links: true,
                default_fg: Rgb::new(0xd0, 0xd0, 0xd0),
                default_bg: Rgb::new(0x1e, 0x1e, 0x1e),
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct HtmlExport {
        pub html: String,
        pub lines: usize,
        pub spans: usize,
        pub links_emitted: usize,
        pub links_dropped: usize,
        pub hidden_runs_omitted: usize,
        pub redactions: usize,
        pub redacted_lines: usize,
        pub truncated: bool,
    }

    pub fn escape_html(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                c if c.is_control() && c != '\t' => {}
                // Spoof-format characters can reorder or
                // disguise exported text; strip the shared
                // set like controls (ZWJ/ZWNJ survive).
                c if crate::proof3::is_spoof_format(c) => {}
                c => out.push(c),
            }
        }
        out
    }

    /// Allow-list check for link targets. Returns the cleaned
    /// URL or `None` to render as text.
    pub fn safe_link(raw: &str) -> Option<String> {
        if raw.len() > MAX_LINK_BYTES
            || raw
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::proof2::is_hidden_format(c))
        {
            return None;
        }
        // Same host rules as link_policy: an authority-less
        // `https:///path` is not a link, and a one-character
        // http host is (the old length check compared both
        // schemes against the https prefix length).
        let parsed = crate::link_policy::parse_uri(raw)?;
        match parsed.scheme.as_str() {
            "http" | "https" if !parsed.host.is_empty() => Some(raw.to_string()),
            "mailto" => Some(raw.to_string()),
            _ => None,
        }
    }

    fn css_for(attrs: &Attrs, opts: &HtmlOptions) -> String {
        let mut fg = attrs.fg.to_rgb().unwrap_or(opts.default_fg);
        let mut bg = attrs.bg.to_rgb().unwrap_or(opts.default_bg);
        if attrs.reverse {
            std::mem::swap(&mut fg, &mut bg);
        }
        let mut css = format!("color:{};background-color:{}", fg.to_hex(), bg.to_hex());
        if attrs.bold {
            css.push_str(";font-weight:bold");
        }
        if attrs.dim {
            css.push_str(";opacity:0.65");
        }
        if attrs.italic {
            css.push_str(";font-style:italic");
        }
        let mut deco: Vec<&str> = Vec::new();
        match attrs.underline {
            Underline::None => {}
            Underline::Single => deco.push("underline"),
            Underline::Double => deco.push("underline double"),
            Underline::Curly => deco.push("underline wavy"),
            Underline::Dotted => deco.push("underline dotted"),
            Underline::Dashed => deco.push("underline dashed"),
        }
        if attrs.strike {
            deco.push("line-through");
        }
        if attrs.overline {
            deco.push("overline");
        }
        if !deco.is_empty() {
            css.push_str(&format!(";text-decoration:{}", deco.join(" ")));
            if let Some(uc) = attrs.underline_color.to_rgb() {
                css.push_str(&format!(";text-decoration-color:{}", uc.to_hex()));
            }
        }
        if attrs.framed {
            css.push_str(";border:1px solid currentColor");
        }
        css
    }

    fn merge_runs(runs: &[StyledRun]) -> Vec<StyledRun> {
        let mut out: Vec<StyledRun> = Vec::new();
        for run in runs.iter().take(MAX_RUNS_PER_LINE) {
            let text: String = run.text.chars().take(MAX_RUN_CHARS).collect();
            if text.is_empty() {
                continue;
            }
            match out.last_mut() {
                Some(last)
                    if last.attrs == run.attrs
                        && last.link == run.link
                        && last.text.chars().count() + text.chars().count() <= MAX_RUN_CHARS =>
                {
                    last.text.push_str(&text);
                }
                _ => out.push(StyledRun {
                    text,
                    attrs: run.attrs,
                    link: run.link.clone(),
                }),
            }
        }
        out
    }

    /// Export styled lines to a self-contained HTML document.
    pub fn export_html(lines: &[Vec<StyledRun>], opts: &HtmlOptions) -> HtmlExport {
        let title: String = opts.title.chars().take(MAX_TITLE_CHARS).collect();
        let mut body = String::new();
        let mut report = HtmlExport {
            html: String::new(),
            lines: 0,
            spans: 0,
            links_emitted: 0,
            links_dropped: 0,
            hidden_runs_omitted: 0,
            redactions: 0,
            redacted_lines: 0,
            truncated: lines.len() > MAX_LINES,
        };
        for line in lines.iter().take(MAX_LINES) {
            let merged = merge_runs(line);
            let mut line_html = String::new();
            let plain: String = merged
                .iter()
                .filter(|r| !r.attrs.hidden)
                .map(|r| r.text.as_str())
                .collect();
            report.hidden_runs_omitted += merged.iter().filter(|r| r.attrs.hidden).count();
            let redacted = if opts.redact_secrets {
                let r = crate::redact::redact(&plain);
                if r.redactions.is_empty() {
                    None
                } else {
                    report.redactions += r.redactions.len();
                    report.redacted_lines += 1;
                    Some(r.text)
                }
            } else {
                None
            };
            if let Some(text) = redacted {
                // Whole-line plain fallback: no run boundary
                // can split a secret.
                line_html.push_str(&escape_html(&text));
                report.spans += 1;
            } else {
                for run in merged.iter().filter(|r| !r.attrs.hidden) {
                    let inner = if run.attrs.is_default() {
                        escape_html(&run.text)
                    } else {
                        report.spans += 1;
                        format!(
                            "<span style=\"{}\">{}</span>",
                            css_for(&run.attrs, opts),
                            escape_html(&run.text)
                        )
                    };
                    match (&run.link, opts.include_links) {
                        (Some(raw), true) => match safe_link(raw) {
                            Some(url) => {
                                report.links_emitted += 1;
                                line_html.push_str(&format!(
                                    "<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
                                    escape_html(&url),
                                    inner
                                ));
                            }
                            None => {
                                report.links_dropped += 1;
                                line_html.push_str(&inner);
                            }
                        },
                        (Some(_), false) => {
                            report.links_dropped += 1;
                            line_html.push_str(&inner);
                        }
                        (None, _) => line_html.push_str(&inner),
                    }
                }
            }
            // Whole-line cap: never cut a line (and therefore
            // never cut a redacted secret's placeholder region
            // or leave half a span) to fit the byte budget.
            if body.len().saturating_add(line_html.len() + 1) > MAX_HTML_BYTES {
                report.truncated = true;
                break;
            }
            body.push_str(&line_html);
            body.push('\n');
            report.lines += 1;
        }
        report.html = format!(
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{}</title></head>\
             <body style=\"background-color:{};color:{}\">\
             <pre style=\"font-family:ui-monospace,monospace\">{}</pre></body></html>\n",
            escape_html(&title),
            opts.default_bg.to_hex(),
            opts.default_fg.to_hex(),
            body
        );
        report
    }

    /// Counts only: no title, text or link targets.
    pub fn summary(export: &HtmlExport) -> String {
        format!(
            "html-export: {} line(s), {} span(s), {} link(s) emitted, {} dropped, {} hidden run(s) omitted, {} redaction(s) on {} line(s), {} byte(s), truncated {}",
            export.lines,
            export.spans,
            export.links_emitted,
            export.links_dropped,
            export.hidden_runs_omitted,
            export.redactions,
            export.redacted_lines,
            export.html.len(),
            export.truncated
        )
    }
}

pub mod fuzz_audit {
    //! Deterministic fuzz-hardening audit for the VT parser.
    //!
    //! `vt_stream.rs` claims to be total, bounded and
    //! chunk-split invariant; this module is how that claim
    //! gets exercised without a fuzzer harness or randomness
    //! from the OS. A seeded xorshift mutator mangles a corpus
    //! of escape-sequence templates (CSI, OSC 52/8, DCS, APC,
    //! charset shifts, kitty keyboard, tmux passthrough…):
    //! truncations, byte flips, ESC/control insertions, slice
    //! duplication, splices, digit-run inflation and
    //! unterminated strings. Each case is fed whole and in
    //! 1/3/7-byte chunks; the audit checks that the stream
    //! statistics agree across chunkings (split invariance),
    //! pending state never exceeds the caps, and `finish`
    //! always settles. Same seed, same report — a failure is
    //! reproducible from the seed and case index alone.
    //!
    //! Honest scope: this is a regression/audit tool, not a
    //! coverage-guided fuzzer. It proves the invariants hold
    //! over the generated corpus, nothing more.

    use crate::vt_stream::{StreamStats, VtStream};

    /// Most cases one audit run generates.
    pub const MAX_CASES: usize = 100_000;
    /// Largest mutated input per case.
    pub const MAX_CASE_BYTES: usize = 64 * 1024;
    /// Most violations retained in a report.
    pub const MAX_VIOLATIONS: usize = 64;
    /// Pending-state ceiling the audit enforces (string cap
    /// plus CSI/text slack from `vt_stream.rs`).
    pub const MAX_PENDING_BYTES: usize =
        crate::vt_stream::MAX_STRING_PENDING + crate::vt_stream::MAX_CSI_PENDING + 64;

    /// xorshift64* — tiny, deterministic, no OS entropy.
    #[derive(Clone, Debug)]
    pub struct Rng(u64);

    impl Rng {
        pub fn new(seed: u64) -> Self {
            // Zero is a fixed point for xorshift; remap it.
            Self(if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            })
        }
        pub fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        pub fn below(&mut self, n: usize) -> usize {
            if n == 0 {
                0
            } else {
                (self.next_u64() % n as u64) as usize
            }
        }
        pub fn byte(&mut self) -> u8 {
            (self.next_u64() >> 32) as u8
        }
    }

    /// Corpus templates: one per sequence family the parser
    /// must survive, including the sensitive ones (OSC 52).
    pub fn corpus() -> Vec<Vec<u8>> {
        let raw: &[&[u8]] = &[
            b"hello world\r\n",
            b"\x1b[1;31mbold red\x1b[0m plain",
            b"\x1b[38;2;10;20;30mtruecolor\x1b[48;5;196m",
            b"\x1b[?1049h\x1b[?1049l",
            b"\x1b[5;20r\x1b[?6h\x1b[2;3H",
            b"\x1b]0;window title\x07",
            b"\x1b]8;;https://example.invalid/\x1b\\link\x1b]8;;\x1b\\",
            b"\x1b]52;c;aGVsbG8=\x07",
            b"\x1b]133;A\x07prompt\x1b]133;B\x07",
            b"\x1bPq#0;2;0;0;0#1;2;100;0;0$1~\x1b\\",
            b"\x1b_Gi=1;abcd\x1b\\",
            b"\x1b(B\x0e\x0f\x1b)0",
            b"\x1b[>5u\x1b[<u\x1b[?u",
            b"\x1b[>4;2m",
            b"\x1b[200~pasted text\x1b[201~",
            b"\x1b[?2026hframe\x1b[?2026l",
            b"\xc3\xa9\xe2\x82\xac\xf0\x9f\x99\x82 text",
            b"\x9b31mC1 csi\x9c",
            b"\x1bPtmux;\x1b\x1b]52;c;AAAA\x07\x1b\\",
            b"\x1b[1;2;3;4;5;6;7;8;9;10;11;12m",
            b"\x1b]11;?\x07\x1b[?25l\x1b[?25h",
            b"\x1b[3J\x1b[H\x1b[2J",
            b"tab\there\x08back\x7fdel",
        ];
        raw.iter().map(|s| s.to_vec()).collect()
    }

    /// Mutate one corpus entry. Bounded output, always.
    pub fn mutate(rng: &mut Rng, corpus: &[Vec<u8>]) -> Vec<u8> {
        if corpus.is_empty() {
            return Vec::new();
        }
        let mut data = corpus[rng.below(corpus.len())].clone();
        let rounds = 1 + rng.below(4);
        for _ in 0..rounds {
            match rng.below(8) {
                0 => {
                    // Truncate anywhere (split sequence).
                    if !data.is_empty() {
                        let at = rng.below(data.len());
                        data.truncate(at);
                    }
                }
                1 => {
                    // Flip a byte.
                    if !data.is_empty() {
                        let at = rng.below(data.len());
                        data[at] ^= 1u8 << rng.below(8);
                    }
                }
                2 => {
                    // Insert ESC / control / C1.
                    let at = rng.below(data.len() + 1);
                    let b = [0x1b, 0x07, 0x18, 0x1a, 0x9b, 0x9c, 0x00, 0xff][rng.below(8)];
                    data.insert(at, b);
                }
                3 => {
                    // Duplicate a slice.
                    if data.len() > 1 {
                        let start = rng.below(data.len());
                        let len = 1 + rng.below((data.len() - start).min(64));
                        let slice: Vec<u8> = data[start..start + len].to_vec();
                        let at = rng.below(data.len() + 1);
                        for (i, b) in slice.into_iter().enumerate() {
                            data.insert(at + i, b);
                        }
                    }
                }
                4 => {
                    // Splice with another corpus entry.
                    let other = &corpus[rng.below(corpus.len())];
                    let at = rng.below(data.len() + 1);
                    for (i, b) in other.iter().enumerate() {
                        data.insert(at + i, *b);
                    }
                }
                5 => {
                    // Inflate a digit run (huge parameters).
                    let at = rng.below(data.len() + 1);
                    for i in 0..(8 + rng.below(40)) {
                        data.insert(at + i, b'0' + (rng.below(10) as u8));
                    }
                }
                6 => {
                    // Unterminated string payload.
                    data.extend_from_slice(b"\x1b]52;c;");
                    for _ in 0..rng.below(512) {
                        data.push(b'A' + (rng.below(26) as u8));
                    }
                }
                _ => {
                    // Random byte soup tail.
                    for _ in 0..rng.below(64) {
                        data.push(rng.byte());
                    }
                }
            }
            if data.len() > MAX_CASE_BYTES {
                data.truncate(MAX_CASE_BYTES);
            }
        }
        data
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ViolationKind {
        StatsMismatch,
        PendingOverCap,
        FinishLeftPending,
        EventsOverCap,
    }

    impl ViolationKind {
        pub fn name(self) -> &'static str {
            match self {
                ViolationKind::StatsMismatch => "stats-mismatch",
                ViolationKind::PendingOverCap => "pending-over-cap",
                ViolationKind::FinishLeftPending => "finish-left-pending",
                ViolationKind::EventsOverCap => "events-over-cap",
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Violation {
        pub case: usize,
        pub kind: ViolationKind,
        pub chunk: usize,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct FuzzReport {
        pub seed: u64,
        pub cases: usize,
        pub bytes: u64,
        pub oversized: u64,
        pub aborted: u64,
        pub sensitive: u64,
        pub max_pending: usize,
        pub violations: Vec<Violation>,
        pub violations_dropped: usize,
    }

    fn stats_key(s: &StreamStats) -> [u64; 11] {
        [
            s.bytes_fed,
            s.text_bytes,
            s.controls,
            s.invalid_bytes,
            s.csi,
            s.strings,
            s.escapes,
            s.oversized,
            s.aborted,
            s.dropped_payload_bytes,
            s.sensitive,
        ]
    }

    fn run_chunked(
        input: &[u8],
        chunk: usize,
        report: &mut FuzzReport,
        case: usize,
    ) -> StreamStats {
        let mut stream = VtStream::new();
        let chunk = chunk.max(1);
        for piece in input.chunks(chunk) {
            let feed = stream.feed(piece);
            if feed.events.len() > crate::vt_stream::MAX_EVENTS_PER_FEED {
                push_violation(report, case, ViolationKind::EventsOverCap, chunk);
            }
            report.max_pending = report.max_pending.max(stream.pending_bytes());
            if stream.pending_bytes() > MAX_PENDING_BYTES {
                push_violation(report, case, ViolationKind::PendingOverCap, chunk);
            }
        }
        stream.finish();
        if stream.is_pending() {
            push_violation(report, case, ViolationKind::FinishLeftPending, chunk);
        }
        stream.stats()
    }

    fn push_violation(report: &mut FuzzReport, case: usize, kind: ViolationKind, chunk: usize) {
        // One violation per (case, kind, chunk) is enough signal.
        if report
            .violations
            .iter()
            .any(|v| v.case == case && v.kind == kind && v.chunk == chunk)
        {
            return;
        }
        if report.violations.len() >= MAX_VIOLATIONS {
            report.violations_dropped += 1;
            return;
        }
        report.violations.push(Violation { case, kind, chunk });
    }

    /// Audit one input for chunk-split invariance.
    pub fn audit_bytes(input: &[u8], report: &mut FuzzReport, case: usize) {
        let input = &input[..input.len().min(MAX_CASE_BYTES)];
        report.bytes = report.bytes.saturating_add(input.len() as u64);
        let whole = run_chunked(input, input.len().max(1), report, case);
        report.oversized = report.oversized.saturating_add(whole.oversized);
        report.aborted = report.aborted.saturating_add(whole.aborted);
        report.sensitive = report.sensitive.saturating_add(whole.sensitive);
        for chunk in [1usize, 3, 7] {
            let stats = run_chunked(input, chunk, report, case);
            if stats_key(&stats) != stats_key(&whole) {
                push_violation(report, case, ViolationKind::StatsMismatch, chunk);
            }
        }
    }

    /// Run a seeded audit: corpus entries verbatim first, then
    /// mutated cases up to `cases` (capped).
    pub fn audit(seed: u64, cases: usize) -> FuzzReport {
        let cases = cases.min(MAX_CASES);
        let corpus = corpus();
        let mut report = FuzzReport {
            seed,
            ..Default::default()
        };
        let mut rng = Rng::new(seed);
        for case in 0..cases {
            let input = if case < corpus.len() {
                corpus[case].clone()
            } else {
                mutate(&mut rng, &corpus)
            };
            audit_bytes(&input, &mut report, case);
            report.cases += 1;
        }
        report
    }

    /// Counts only: seed/cases/violations, no payload bytes.
    pub fn summary(report: &FuzzReport) -> String {
        let mut kinds: Vec<(&'static str, usize)> = Vec::new();
        for v in &report.violations {
            match kinds.iter_mut().find(|(k, _)| *k == v.kind.name()) {
                Some((_, n)) => *n += 1,
                None => kinds.push((v.kind.name(), 1)),
            }
        }
        kinds.sort();
        let detail: Vec<String> = kinds.iter().map(|(k, n)| format!("{k}={n}")).collect();
        format!(
            "vt-fuzz-audit seed {}: {} case(s), {} byte(s), {} oversized, {} aborted, {} sensitive, max pending {} byte(s), {} violation(s) [{}]{}",
            report.seed,
            report.cases,
            report.bytes,
            report.oversized,
            report.aborted,
            report.sensitive,
            report.max_pending,
            report.violations.len() + report.violations_dropped,
            detail.join(", "),
            if report.violations_dropped > 0 {
                format!(" (+{} dropped)", report.violations_dropped)
            } else {
                String::new()
            }
        )
    }
}

pub mod cursor_status {
    //! Cursor style (DECSCUSR), status-string queries
    //! (DECRQSS) and the status line (DECSSDT/DECSASD).
    //!
    //! `capabilities.rs` can *name* cursor-style support and
    //! `vt.rs` classifies the sequences, but nothing modelled
    //! the state: a program sets `CSI 5 SP q` (blinking bar),
    //! later asks `DCS $ q SP q ST` what the style is, and
    //! expects the exact reply or it falls back to guessing.
    //! Likewise the host-writable status line is a classic
    //! injection surface — text a program writes there must be
    //! sanitised and capped before it reaches chrome, and
    //! must never appear in summaries/audit. Blink visibility
    //! is a policy (reduced motion, focus, typing pause), not
    //! a timer each caller re-invents.

    /// Most bytes scanned per `feed` call.
    pub const MAX_FEED_BYTES: usize = 256 * 1024;
    /// Longest status-line text retained (characters).
    pub const MAX_STATUS_CHARS: usize = 256;
    /// Blink period bounds (ms) the policy will honour.
    pub const MIN_BLINK_MS: u64 = 100;
    pub const MAX_BLINK_MS: u64 = 2_000;
    pub const DEFAULT_BLINK_MS: u64 = 530;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum CursorShape {
        #[default]
        Block,
        Underline,
        Bar,
    }

    impl CursorShape {
        pub fn name(self) -> &'static str {
            match self {
                CursorShape::Block => "block",
                CursorShape::Underline => "underline",
                CursorShape::Bar => "bar",
            }
        }
    }

    /// DECSCUSR style: `CSI Ps SP q`, Ps 0–6 (0/1 blinking
    /// block, 2 steady block, 3/4 underline, 5/6 bar).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CursorStyle {
        pub shape: CursorShape,
        pub blink: bool,
        /// True when Ps was 0 (terminal default requested).
        pub defaulted: bool,
    }

    impl Default for CursorStyle {
        fn default() -> Self {
            Self {
                shape: CursorShape::Block,
                blink: true,
                defaulted: true,
            }
        }
    }

    impl CursorStyle {
        pub fn from_param(ps: u32) -> Option<Self> {
            Some(match ps {
                0 => Self::default(),
                1 => Self {
                    shape: CursorShape::Block,
                    blink: true,
                    defaulted: false,
                },
                2 => Self {
                    shape: CursorShape::Block,
                    blink: false,
                    defaulted: false,
                },
                3 => Self {
                    shape: CursorShape::Underline,
                    blink: true,
                    defaulted: false,
                },
                4 => Self {
                    shape: CursorShape::Underline,
                    blink: false,
                    defaulted: false,
                },
                5 => Self {
                    shape: CursorShape::Bar,
                    blink: true,
                    defaulted: false,
                },
                6 => Self {
                    shape: CursorShape::Bar,
                    blink: false,
                    defaulted: false,
                },
                _ => return None,
            })
        }
        pub fn to_param(self) -> u32 {
            match (self.shape, self.blink) {
                (CursorShape::Block, true) => 1,
                (CursorShape::Block, false) => 2,
                (CursorShape::Underline, true) => 3,
                (CursorShape::Underline, false) => 4,
                (CursorShape::Bar, true) => 5,
                (CursorShape::Bar, false) => 6,
            }
        }
        /// The sequence a program would send to request this.
        pub fn sequence(self) -> String {
            format!("\x1b[{} q", self.to_param())
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum StatusLineKind {
        #[default]
        None,
        /// Terminal indicator line (insert mode, etc.).
        Indicator,
        /// Host-writable line (DECSASD selects it for output).
        HostWritable,
    }

    impl StatusLineKind {
        pub fn name(self) -> &'static str {
            match self {
                StatusLineKind::None => "none",
                StatusLineKind::Indicator => "indicator",
                StatusLineKind::HostWritable => "host-writable",
            }
        }
    }

    /// What one fed sequence did.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum CursorOutcome {
        StyleSet(CursorStyle),
        StatusKindSet(StatusLineKind),
        ActiveDisplaySet {
            status_line: bool,
        },
        StatusTextWritten {
            chars: usize,
            stripped: usize,
        },
        /// DECRQSS reply bytes to write back to the program.
        QueryReply(String),
        Ignored,
    }

    #[derive(Clone, Debug, Default)]
    pub struct CursorStatus {
        style: CursorStyle,
        status_kind: StatusLineKind,
        /// DECSASD: output currently targets the status line.
        status_active: bool,
        status_text: String,
        style_changes: u64,
        queries: u64,
        queries_refused: u64,
        ignored: u64,
    }

    /// Sanitise host-writable status text: strip controls,
    /// escapes and bidi overrides, cap length. Returns
    /// `(text, stripped_count)`.
    pub fn sanitize_status_text(raw: &str) -> (String, usize) {
        let mut out = String::new();
        let mut stripped = 0usize;
        for c in raw.chars() {
            if out.chars().count() >= MAX_STATUS_CHARS {
                stripped += 1;
                continue;
            }
            if c.is_control() || crate::proof3::is_spoof_format(c) {
                stripped += 1;
            } else {
                out.push(c);
            }
        }
        (out, stripped)
    }

    impl CursorStatus {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn style(&self) -> CursorStyle {
            self.style
        }
        pub fn status_kind(&self) -> StatusLineKind {
            self.status_kind
        }
        pub fn status_active(&self) -> bool {
            self.status_active
        }
        /// The sanitised status text for chrome rendering.
        /// Callers must not log it (summaries carry counts).
        pub fn status_text(&self) -> &str {
            &self.status_text
        }
        pub fn set_style(&mut self, style: CursorStyle) {
            self.style = style;
            self.style_changes = self.style_changes.saturating_add(1);
        }
        pub fn write_status_text(&mut self, raw: &str) -> (usize, usize) {
            let (text, stripped) = sanitize_status_text(raw);
            let chars = text.chars().count();
            self.status_text = text;
            (chars, stripped)
        }

        /// Answer a DECRQSS request body (the bytes between
        /// `DCS $ q` and ST): `SP q` cursor style, `m` SGR
        /// (answered with reset — this model does not own SGR
        /// state; see `sgr_state.rs`), `r` margins (full
        /// screen default), `"p` conformance. Unknown requests
        /// get the `DCS 0 $ r` refusal, per spec.
        pub fn decrqss_reply(&mut self, request: &[u8]) -> String {
            self.queries = self.queries.saturating_add(1);
            let body: Option<String> = match request {
                b" q" => Some(format!("{} q", self.style.to_param())),
                b"m" => Some("0m".to_string()),
                b"r" => Some("1;24r".to_string()),
                b"\"p" => Some("65;1\"p".to_string()),
                b"$}" => Some(format!(
                    "{}$}}",
                    match self.status_kind {
                        StatusLineKind::None => 0,
                        StatusLineKind::Indicator => 1,
                        StatusLineKind::HostWritable => 2,
                    }
                )),
                _ => None,
            };
            match body {
                Some(body) => format!("\x1bP1$r{body}\x1b\\"),
                None => {
                    self.queries_refused = self.queries_refused.saturating_add(1);
                    "\x1bP0$r\x1b\\".to_string()
                }
            }
        }

        /// Feed raw bytes; recognises only this module's
        /// sequences (DECSCUSR, DECSSDT `CSI Ps $ }`, DECSASD
        /// `CSI Ps $ ~`, DECRQSS `DCS $ q … ST`) and, while the
        /// status line is the active display, printable text
        /// runs as status writes. Everything else is counted
        /// and ignored. Bounded scan, no panics.
        pub fn feed(&mut self, bytes: &[u8]) -> Vec<CursorOutcome> {
            let bytes = &bytes[..bytes.len().min(MAX_FEED_BYTES)];
            let mut outcomes = Vec::new();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == 0x1b && i + 1 < bytes.len() {
                    match bytes[i + 1] {
                        b'[' => {
                            // CSI: params/intermediates to final.
                            let mut j = i + 2;
                            while j < bytes.len()
                                && (0x30..=0x3f).contains(&bytes[j])
                                && j - i <= 32
                            {
                                j += 1;
                            }
                            let params = &bytes[i + 2..j];
                            let mut k = j;
                            while k < bytes.len() && (0x20..=0x2f).contains(&bytes[k]) && k - j <= 4
                            {
                                k += 1;
                            }
                            if k < bytes.len() && (0x40..=0x7e).contains(&bytes[k]) {
                                let intermediates = &bytes[j..k];
                                let final_byte = bytes[k];
                                let ps = parse_first_param(params);
                                match (intermediates, final_byte) {
                                    (b" ", b'q') => match ps.and_then(CursorStyle::from_param) {
                                        Some(style) => {
                                            self.set_style(style);
                                            outcomes.push(CursorOutcome::StyleSet(style));
                                        }
                                        None => self.ignored += 1,
                                    },
                                    (b"$", b'}') => match ps {
                                        Some(0) => {
                                            self.status_kind = StatusLineKind::None;
                                            self.status_active = false;
                                            outcomes.push(CursorOutcome::StatusKindSet(
                                                StatusLineKind::None,
                                            ));
                                        }
                                        Some(1) => {
                                            self.status_kind = StatusLineKind::Indicator;
                                            outcomes.push(CursorOutcome::StatusKindSet(
                                                StatusLineKind::Indicator,
                                            ));
                                        }
                                        Some(2) => {
                                            self.status_kind = StatusLineKind::HostWritable;
                                            outcomes.push(CursorOutcome::StatusKindSet(
                                                StatusLineKind::HostWritable,
                                            ));
                                        }
                                        _ => self.ignored += 1,
                                    },
                                    (b"$", b'~') => match ps {
                                        Some(0) => {
                                            self.status_active = false;
                                            outcomes.push(CursorOutcome::ActiveDisplaySet {
                                                status_line: false,
                                            });
                                        }
                                        Some(1)
                                            if self.status_kind == StatusLineKind::HostWritable =>
                                        {
                                            self.status_active = true;
                                            outcomes.push(CursorOutcome::ActiveDisplaySet {
                                                status_line: true,
                                            });
                                        }
                                        _ => self.ignored += 1,
                                    },
                                    _ => self.ignored += 1,
                                }
                                i = k + 1;
                                continue;
                            }
                            self.ignored += 1;
                            i += 2;
                            continue;
                        }
                        b'P' => {
                            // DCS … ST (ESC \ or 0x9c), capped.
                            let start = i + 2;
                            let mut j = start;
                            let mut end = None;
                            while j < bytes.len() && j - start <= 1_024 {
                                if bytes[j] == 0x9c {
                                    end = Some((j, j + 1));
                                    break;
                                }
                                if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\'
                                {
                                    end = Some((j, j + 2));
                                    break;
                                }
                                j += 1;
                            }
                            match end {
                                Some((payload_end, next)) => {
                                    let payload = &bytes[start..payload_end];
                                    if let Some(request) = payload.strip_prefix(b"$q") {
                                        let reply = self.decrqss_reply(request);
                                        outcomes.push(CursorOutcome::QueryReply(reply));
                                    } else {
                                        self.ignored += 1;
                                    }
                                    i = next;
                                }
                                None => {
                                    self.ignored += 1;
                                    break;
                                }
                            }
                            continue;
                        }
                        _ => {
                            self.ignored += 1;
                            i += 2;
                            continue;
                        }
                    }
                }
                if self.status_active && bytes[i] >= 0x20 && bytes[i] != 0x7f {
                    // Printable run destined for the status line.
                    let start = i;
                    while i < bytes.len()
                        && bytes[i] >= 0x20
                        && bytes[i] != 0x7f
                        && i - start <= MAX_STATUS_CHARS * 4
                    {
                        i += 1;
                    }
                    let raw = String::from_utf8_lossy(&bytes[start..i]);
                    let (chars, stripped) = self.write_status_text(&raw);
                    outcomes.push(CursorOutcome::StatusTextWritten { chars, stripped });
                    continue;
                }
                i += 1;
            }
            outcomes
        }
    }

    fn parse_first_param(params: &[u8]) -> Option<u32> {
        if params.is_empty() {
            return Some(0);
        }
        let mut value: u32 = 0;
        let mut seen = false;
        for &b in params {
            match b {
                b'0'..=b'9' => {
                    seen = true;
                    value = value
                        .saturating_mul(10)
                        .saturating_add(u32::from(b - b'0'))
                        .min(65_535);
                }
                b';' => break,
                _ => return None,
            }
        }
        seen.then_some(value)
    }

    /// Blink visibility policy: reduced-motion and unfocused
    /// windows never blink; typing pauses the blink (solid
    /// cursor) for a bounded interval; the period is clamped
    /// so a hostile profile cannot strobe.
    #[derive(Clone, Copy, Debug)]
    pub struct BlinkPolicy {
        pub period_ms: u64,
        pub reduced_motion: bool,
        pub focused: bool,
        pub typing_pause_ms: u64,
    }

    impl Default for BlinkPolicy {
        fn default() -> Self {
            Self {
                period_ms: DEFAULT_BLINK_MS,
                reduced_motion: false,
                focused: true,
                typing_pause_ms: 500,
            }
        }
    }

    impl BlinkPolicy {
        pub fn clamped_period(&self) -> u64 {
            self.period_ms.clamp(MIN_BLINK_MS, MAX_BLINK_MS)
        }
        /// Is the cursor visible at `now_ms`, given the style
        /// and the last keystroke time (same clock)?
        pub fn visible(&self, style: CursorStyle, now_ms: u64, last_key_ms: Option<u64>) -> bool {
            if !style.blink || self.reduced_motion || !self.focused {
                return true;
            }
            if let Some(last) = last_key_ms {
                if now_ms.saturating_sub(last) < self.typing_pause_ms.min(5_000) {
                    return true;
                }
            }
            let period = self.clamped_period();
            (now_ms / period) % 2 == 0
        }
        /// Milliseconds until visibility next flips, if it will.
        pub fn next_flip_in(&self, style: CursorStyle, now_ms: u64) -> Option<u64> {
            if !style.blink || self.reduced_motion || !self.focused {
                return None;
            }
            let period = self.clamped_period();
            Some(period - (now_ms % period))
        }
    }

    /// Counts/shape only: status text never appears.
    pub fn summary(state: &CursorStatus) -> String {
        format!(
            "cursor-status: {} {}, status-line {}, active {}, status {} char(s), {} style change(s), {} quer(ies) ({} refused), {} ignored",
            state.style.shape.name(),
            if state.style.blink { "blinking" } else { "steady" },
            state.status_kind.name(),
            state.status_active,
            state.status_text.chars().count(),
            state.style_changes,
            state.queries,
            state.queries_refused,
            state.ignored
        )
    }
}

#[cfg(test)]
mod tests {
    use super::copy_mode::*;
    use super::cursor_status::*;
    use super::fuzz_audit::*;
    use super::hints::*;
    use super::html_export::*;
    use super::rect_ops::*;
    use crate::sgr_state::{Attrs, Color, Underline};

    fn sample_mode() -> CopyMode {
        CopyMode::new(
            [
                "first line here",
                "  indented second",
                "foo_bar baz-qux end",
                "last",
            ],
            10,
        )
    }

    #[test]
    fn copy_mode_basic_motions_and_counts() {
        let mut m = sample_mode();
        assert_eq!(m.cursor(), (3, 0));
        m.feed_keys("gg");
        assert_eq!(m.cursor(), (0, 0));
        m.feed_keys("2j");
        assert_eq!(m.cursor().0, 2);
        m.feed_keys("k");
        assert_eq!(m.cursor().0, 1);
        m.feed_keys("^");
        assert_eq!(m.cursor(), (1, 2));
        m.feed_keys("$");
        assert_eq!(m.cursor().1, "  indented second".len() - 1);
        m.feed_keys("0");
        assert_eq!(m.cursor().1, 0);
        m.feed_keys("G");
        assert_eq!(m.cursor().0, 3);
        m.feed_keys("2G");
        assert_eq!(m.cursor().0, 1);
        // Counts saturate, motion clamps at edges.
        m.feed_keys("99999j");
        assert_eq!(m.cursor().0, 3);
        m.feed_keys("99999h");
        assert_eq!(m.cursor().1, 0);
    }

    #[test]
    fn copy_mode_word_motions() {
        let mut m = sample_mode();
        m.feed_keys("3G0"); // foo_bar baz-qux end
        m.feed_keys("w");
        assert_eq!(m.cursor(), (2, 8)); // baz
        m.feed_keys("w");
        assert_eq!(m.cursor(), (2, 11)); // '-' punctuation word
        m.feed_keys("e");
        assert_eq!(m.cursor(), (2, 14)); // end of qux
        m.feed_keys("b");
        assert_eq!(m.cursor(), (2, 12)); // start of qux
        m.feed_keys("0W");
        assert_eq!(m.cursor(), (2, 8)); // WORD skips foo_bar whole
        m.feed_keys("B");
        assert_eq!(m.cursor(), (2, 0));
    }

    #[test]
    fn copy_mode_visual_yank_char_line_block() {
        let mut m = sample_mode();
        m.feed_keys("ggv2ly");
        let yank = m.take_yank().unwrap();
        assert_eq!(yank.text, "fir");
        assert_eq!(m.visual(), Visual::None);

        let mut m = sample_mode();
        m.feed_keys("ggVjy");
        assert_eq!(
            m.take_yank().unwrap().text,
            "first line here\n  indented second"
        );

        let mut m = sample_mode();
        m.feed_keys("gg0");
        m.feed_key('\x16');
        m.feed_keys("2jl");
        m.feed_key('y');
        assert_eq!(m.take_yank().unwrap().text, "fi\n  \nfo");

        // Bare y yanks count lines.
        let mut m = sample_mode();
        m.feed_keys("gg2y");
        assert_eq!(m.take_yank().unwrap().lines, 2);
    }

    #[test]
    fn copy_mode_find_and_repeat() {
        let mut m = sample_mode();
        m.feed_keys("3G0");
        m.feed_keys("f-");
        assert_eq!(m.cursor(), (2, 11));
        m.feed_keys(",");
        assert_eq!(m.cursor().1, 11); // no earlier '-'
        m.feed_keys("0t-");
        assert_eq!(m.cursor().1, 10);
        assert_eq!(m.feed_keys("fz"), CopyOutcome::NoMatch);
    }

    #[test]
    fn copy_mode_search_and_repeat() {
        let mut m = sample_mode();
        m.feed_keys("gg");
        m.feed_keys("/second\r");
        assert_eq!(m.cursor(), (1, 11));
        assert_eq!(m.feed_keys("n"), CopyOutcome::SearchJump { matches: 1 });
        assert_eq!(m.cursor(), (1, 11)); // wrapped to the only match
        m.feed_keys("/nonexistent\r");
        assert_eq!(m.cursor(), (1, 11));
    }

    #[test]
    fn copy_mode_redacted_yank_never_leaks_tail() {
        let secret = "sk-live-0123456789abcdef0123456789abcdef";
        let mut m = CopyMode::new(
            [
                format!("export API_KEY={secret}"),
                "ordinary line".to_string(),
            ],
            10,
        );
        m.set_redact_yanks(true);
        m.feed_keys("ggVy");
        let yank = m.take_yank().unwrap();
        assert!(yank.redactions >= 1, "yank: {}", yank.text);
        assert!(!yank.text.contains(secret));
        assert!(!yank.text.contains("89abcdef"));
        // Summary carries no text.
        assert!(!super::copy_mode::summary(&m).contains("API_KEY"));
    }

    #[test]
    fn copy_mode_caps_and_exit() {
        let lines: Vec<String> = (0..10)
            .map(|i| "x".repeat(9_000) + &i.to_string())
            .collect();
        let mut m = CopyMode::new(lines, 10);
        assert!(m.truncated_lines() > 0);
        m.feed_key('v');
        assert_eq!(m.feed_key('\x1b'), CopyOutcome::VisualChanged(Visual::None));
        assert_eq!(m.feed_key('q'), CopyOutcome::Exited);
        assert_eq!(m.feed_key('j'), CopyOutcome::Ignored);
        let empty = CopyMode::new(Vec::<String>::new(), 10);
        assert_eq!(empty.line_count(), 1);
    }

    #[test]
    fn hints_prefix_free_and_shortest() {
        let alphabet: Vec<char> = "asd".chars().collect();
        for n in 1..=40usize {
            let labels = generate_labels(n, &alphabet);
            assert_eq!(labels.len(), n);
            let mut sorted = labels.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(sorted.len(), n, "duplicates at n={n}");
            for a in &labels {
                for b in &labels {
                    if a != b {
                        assert!(!b.starts_with(a.as_str()), "{a} prefixes {b} at n={n}");
                    }
                }
            }
        }
        // 4 targets over 3 letters: two 1-char, two 2-char.
        let labels = generate_labels(4, &alphabet);
        assert_eq!(labels.iter().filter(|l| l.len() == 1).count(), 2);
        assert_eq!(labels.iter().filter(|l| l.len() == 2).count(), 2);
    }

    #[test]
    fn hints_session_narrows_and_selects() {
        let targets: Vec<HintTarget> = (0..30)
            .map(|i| HintTarget {
                row: i,
                col: 0,
                len: 5,
                kind: HintKind::Url,
            })
            .collect();
        let plan = plan_hints(&targets, DEFAULT_ALPHABET);
        assert_eq!(plan.hints.len(), 30);
        assert_eq!(plan.max_label_len, 2);
        let label = plan.hints[7].label.clone();
        let mut session = HintSession::new(plan);
        let mut outcome = HintOutcome::Ignored;
        for c in label.chars() {
            outcome = session.feed_key(c);
        }
        assert_eq!(outcome, HintOutcome::Selected { target_index: 7 });
        // Typo keeps the session; Esc cancels.
        let plan = plan_hints(&targets, "ab");
        let mut session = HintSession::new(plan);
        assert_eq!(session.feed_key('z'), HintOutcome::NoMatch);
        assert_eq!(session.feed_key('\x1b'), HintOutcome::Cancelled);
    }

    #[test]
    fn hints_alphabet_validation_and_caps() {
        assert_eq!(normalize_alphabet("aA b!b"), Some(vec!['a', 'b']));
        assert_eq!(normalize_alphabet("a"), None);
        assert_eq!(normalize_alphabet("!!!"), None);
        let targets = vec![
            HintTarget {
                row: 0,
                col: 0,
                len: 1,
                kind: HintKind::Word
            };
            MAX_TARGETS + 5
        ];
        let plan = plan_hints(&targets, DEFAULT_ALPHABET);
        assert_eq!(plan.hints.len(), MAX_TARGETS);
        assert_eq!(plan.dropped, 5);
        assert!(super::hints::summary(&plan).contains("hints:"));
    }

    #[test]
    fn rect_parse_all_ops() {
        assert_eq!(
            parse_op(&[1, 2, 3, 4], b'$', b'z'),
            Some(RectOp::Erase {
                rect: Rect::new(1, 2, 3, 4),
                selective: false
            })
        );
        assert!(matches!(
            parse_op(&[35, 1, 1, 2, 2], b'$', b'x'),
            Some(RectOp::Fill { ch: '#', .. })
        ));
        assert!(matches!(
            parse_op(&[1, 1, 2, 2, 1, 3, 3, 1], b'$', b'v'),
            Some(RectOp::Copy { dst_row: 3, .. })
        ));
        assert!(matches!(
            parse_op(&[7, 1, 1, 1, 2, 2], b'*', b'y'),
            Some(RectOp::Checksum { id: 7, .. })
        ));
        // Control fill char and unknown ops refused.
        assert_eq!(parse_op(&[27, 1, 1, 2, 2], b'$', b'x'), None);
        assert_eq!(parse_op(&[1], b'$', b'q'), None);
        assert_eq!(parse_op(&[1; 99], b'$', b'z'), None);
    }

    #[test]
    fn rect_plan_clips_and_orders_overlap() {
        let op = RectOp::Erase {
            rect: Rect::new(0, 0, 100, 100),
            selective: false,
        };
        let p = plan(&op, 80, 24);
        assert_eq!(p.rect, Some(Rect::new(1, 1, 24, 80)));
        assert_eq!(p.cells, 80 * 24);
        assert!(p.warnings.contains(&RectWarning::Clipped));

        let inverted = plan(
            &RectOp::Erase {
                rect: Rect::new(5, 5, 2, 2),
                selective: true,
            },
            80,
            24,
        );
        assert_eq!(inverted.cells, 0);
        assert!(inverted.warnings.contains(&RectWarning::Inverted));

        let overlap = plan(
            &RectOp::Copy {
                src: Rect::new(1, 1, 3, 10),
                src_page: 1,
                dst_row: 2,
                dst_col: 1,
                dst_page: 1,
            },
            80,
            24,
        );
        assert_eq!(overlap.order, CopyOrder::Backward);
    }

    #[test]
    fn rect_apply_fill_copy_selective_erase_checksum() {
        let mut grid = RectGrid::new(10, 4);
        grid.write_row(1, "abcdefghij");
        grid.write_row(2, "klmnopqrst");
        // Overlapping copy down one row must not smear.
        let copy = parse_op(&[1, 1, 2, 10, 1, 2, 1, 1], b'$', b'v').unwrap();
        grid.apply(&copy);
        assert_eq!(grid.row_text(2), "abcdefghij");
        assert_eq!(grid.row_text(3), "klmnopqrst");

        grid.set(
            1,
            1,
            Cell {
                ch: 'X',
                protected: true,
            },
        );
        let selective = parse_op(&[1, 1, 1, 10], b'$', b'{').unwrap();
        let report = grid.apply(&selective);
        assert_eq!(report.skipped_protected, 1);
        assert_eq!(grid.row_text(1), "X         ");

        let fill = parse_op(&[35, 4, 2, 4, 5], b'$', b'x').unwrap();
        grid.apply(&fill);
        assert_eq!(grid.row_text(4), " ####     ");

        let before = grid.checksum(Rect::new(1, 1, 4, 10));
        grid.set(
            4,
            10,
            Cell {
                ch: '!',
                protected: false,
            },
        );
        assert_ne!(before, grid.checksum(Rect::new(1, 1, 4, 10)));
        let response = grid.checksum_response(7, Rect::new(1, 1, 4, 10));
        assert!(response.starts_with("\x1bP7!~"));
        assert!(response.ends_with("\x1b\\"));
    }

    #[test]
    fn html_escapes_styles_and_merges() {
        let bold = Attrs {
            bold: true,
            fg: Color::Indexed(196),
            ..Default::default()
        };
        let lines = vec![vec![
            StyledRun {
                text: "<b>&\"".into(),
                attrs: bold,
                link: None,
            },
            StyledRun {
                text: "more".into(),
                attrs: bold,
                link: None,
            },
            StyledRun::plain(" plain"),
        ]];
        let export = export_html(&lines, &HtmlOptions::default());
        assert!(export.html.contains("&lt;b&gt;&amp;&quot;more"));
        assert_eq!(export.spans, 1, "adjacent equal runs merge");
        assert!(export.html.contains("font-weight:bold"));
        assert!(export.html.contains("color:#ff0000"));
    }

    #[test]
    fn html_link_allowlist_and_hidden_omission() {
        let hidden = Attrs {
            hidden: true,
            ..Default::default()
        };
        let lines = vec![vec![
            StyledRun {
                text: "good".into(),
                attrs: Attrs::default(),
                link: Some("https://example.invalid/x?a=1&b=2".into()),
            },
            StyledRun {
                text: "bad".into(),
                attrs: Attrs::default(),
                link: Some("javascript:alert(1)".into()),
            },
            StyledRun {
                text: "secret-hidden".into(),
                attrs: hidden,
                link: None,
            },
        ]];
        let export = export_html(&lines, &HtmlOptions::default());
        assert_eq!(export.links_emitted, 1);
        assert_eq!(export.links_dropped, 1);
        assert_eq!(export.hidden_runs_omitted, 1);
        assert!(!export.html.contains("secret-hidden"));
        assert!(!export.html.contains("javascript:"));
        assert!(export.html.contains("a=1&amp;b=2"));
        assert!(export.html.contains("rel=\"noopener noreferrer\""));
    }

    #[test]
    fn html_redaction_never_leaks_tail() {
        let secret = "ghp_0123456789abcdef0123456789abcdef0123";
        let lines = vec![
            vec![StyledRun::plain(format!("token {secret} end"))],
            vec![StyledRun::plain("clean line")],
        ];
        let export = export_html(&lines, &HtmlOptions::default());
        assert!(export.redactions >= 1);
        assert_eq!(export.redacted_lines, 1);
        assert!(!export.html.contains(secret));
        assert!(!export.html.contains("89abcdef0123"));
        assert!(export.html.contains("clean line"));
        // Opting out is explicit.
        let raw = export_html(
            &lines,
            &HtmlOptions {
                redact_secrets: false,
                ..Default::default()
            },
        );
        assert!(raw.html.contains(secret));
    }

    #[test]
    fn html_underline_styles_and_title_escape() {
        let curly = Attrs {
            underline: Underline::Curly,
            ..Default::default()
        };
        let lines = vec![vec![StyledRun {
            text: "warn".into(),
            attrs: curly,
            link: None,
        }]];
        let export = export_html(
            &lines,
            &HtmlOptions {
                title: "<script>x</script>".into(),
                ..Default::default()
            },
        );
        assert!(export.html.contains("underline wavy"));
        assert!(!export.html.contains("<script>"));
        assert!(export.html.contains("&lt;script&gt;"));
    }

    #[test]
    fn fuzz_rng_deterministic_and_mutations_bounded() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let corpus = corpus();
        let mut rng = Rng::new(0);
        for _ in 0..500 {
            let case = mutate(&mut rng, &corpus);
            assert!(case.len() <= MAX_CASE_BYTES);
        }
        assert!(mutate(&mut rng, &[]).is_empty());
    }

    #[test]
    fn fuzz_audit_clean_and_deterministic() {
        let report = audit(0xC0FFEE, 400);
        assert_eq!(report.cases, 400);
        assert!(
            report.violations.is_empty(),
            "violations: {:?}",
            report.violations
        );
        assert!(report.max_pending <= MAX_PENDING_BYTES);
        assert_eq!(report, audit(0xC0FFEE, 400));
        assert!(super::fuzz_audit::summary(&report).contains("0 violation(s)"));
    }

    #[test]
    fn fuzz_audit_hostile_inputs() {
        let mut report = FuzzReport::default();
        audit_bytes(b"\x1b]52;c;", &mut report, 0);
        audit_bytes(&vec![0xff; 10_000], &mut report, 1);
        audit_bytes(b"\x1b[999999999999999999m", &mut report, 2);
        audit_bytes(b"", &mut report, 3);
        assert!(report.violations.is_empty(), "{:?}", report.violations);
    }

    #[test]
    fn cursor_style_round_trip() {
        for ps in 0..=6u32 {
            let style = CursorStyle::from_param(ps).unwrap();
            if ps > 0 {
                assert_eq!(style.to_param(), ps);
            }
        }
        assert_eq!(CursorStyle::from_param(7), None);
        assert_eq!(CursorStyle::from_param(5).unwrap().sequence(), "\x1b[5 q");
    }

    #[test]
    fn cursor_feed_decscusr_and_decrqss() {
        let mut state = CursorStatus::new();
        let outcomes = state.feed(b"text\x1b[5 qmore");
        assert!(outcomes.iter().any(|o| matches!(
            o,
            CursorOutcome::StyleSet(s) if s.shape == CursorShape::Bar && s.blink
        )));
        let outcomes = state.feed(b"\x1bP$q q\x1b\\");
        assert_eq!(
            outcomes,
            vec![CursorOutcome::QueryReply("\x1bP1$r5 q\x1b\\".into())]
        );
        // Unknown DECRQSS request: spec refusal.
        assert_eq!(state.decrqss_reply(b"zz"), "\x1bP0$r\x1b\\");
        // Invalid style param ignored, state unchanged.
        state.feed(b"\x1b[9 q");
        assert_eq!(state.style().shape, CursorShape::Bar);
    }

    #[test]
    fn status_line_host_writable_sanitised() {
        let mut state = CursorStatus::new();
        // DECSASD before DECSSDT host-writable: refused.
        state.feed(b"\x1b[1$~");
        assert!(!state.status_active());
        state.feed(b"\x1b[2$}\x1b[1$~");
        assert_eq!(state.status_kind(), StatusLineKind::HostWritable);
        assert!(state.status_active());
        let outcomes = state.feed("build ok\x1b[31m red\u{202e}evil".as_bytes());
        assert!(outcomes
            .iter()
            .any(|o| matches!(o, CursorOutcome::StatusTextWritten { .. })));
        assert!(!state.status_text().contains('\u{202e}'));
        assert!(!super::cursor_status::summary(&state).contains("build ok"));
        state.feed(b"\x1b[0$~");
        assert!(!state.status_active());
        let (text, stripped) = sanitize_status_text(&"x".repeat(1_000));
        assert_eq!(text.chars().count(), MAX_STATUS_CHARS);
        assert!(stripped > 0);
    }

    #[test]
    fn blink_policy_reduced_motion_focus_typing() {
        let style = CursorStyle::from_param(1).unwrap();
        let policy = BlinkPolicy::default();
        assert!(policy.visible(style, 0, None));
        assert!(!policy.visible(style, DEFAULT_BLINK_MS, None));
        let reduced = BlinkPolicy {
            reduced_motion: true,
            ..policy
        };
        assert!(reduced.visible(style, DEFAULT_BLINK_MS, None));
        assert_eq!(reduced.next_flip_in(style, 0), None);
        let unfocused = BlinkPolicy {
            focused: false,
            ..policy
        };
        assert!(unfocused.visible(style, DEFAULT_BLINK_MS, None));
        // Typing pause keeps it solid; steady never blinks.
        assert!(policy.visible(style, DEFAULT_BLINK_MS, Some(DEFAULT_BLINK_MS - 10)));
        let steady = CursorStyle::from_param(2).unwrap();
        assert!(policy.visible(steady, DEFAULT_BLINK_MS, None));
        // Hostile period clamps instead of strobing.
        let strobe = BlinkPolicy {
            period_ms: 1,
            ..policy
        };
        assert_eq!(strobe.clamped_period(), MIN_BLINK_MS);
    }
}
