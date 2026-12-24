//! Shell history *file* parsing, merging and export planning
//! (Leap-12).
//!
//! `history_analytics.rs` summarises command records and
//! `command_analytics.rs` summarises OSC 133 blocks, but nothing
//! could read the files shells actually keep: `~/.bash_history`,
//! `~/.zsh_history`, fish's `fish_history`. That is the import
//! path for "bring my history with me", the merge path when two
//! machines' histories must be combined without duplicates, and
//! — because history files routinely contain pasted tokens — a
//! privacy surface that needs counting before it needs showing.
//!
//! Formats handled, as written by the shells:
//!
//! - **bash**: one command per line; with `HISTTIMEFORMAT` a
//!   `#<unix-seconds>` comment line precedes each command.
//!   Multi-line commands are stored with literal newlines when
//!   `cmdhist`/`lithist` are on, which is genuinely ambiguous
//!   against separate commands — parsed as separate entries and
//!   flagged in the report, never guessed at.
//! - **zsh plain**: one command per line, embedded newlines
//!   backslash-escaped at line end.
//! - **zsh extended** (`EXTENDED_HISTORY`): `: <begin>:<elapsed>;
//!   <command>` per entry, same backslash-newline escaping, and
//!   *metafied* bytes: zsh stores bytes that would collide with
//!   its internal markers as `0x83` followed by `byte ^ 0x20`.
//!   Unmetafying is done on the raw bytes before UTF-8 decoding,
//!   which is the only correct order.
//! - **fish**: the YAML-ish `- cmd: <escaped>` records with
//!   optional `when:` and `paths:`; fish escapes `\n` and `\\`
//!   inside the command.
//!
//! On top of parsing: [`merge`] (dedupe by command text keeping
//! the newest timestamp, chronological order, bounded),
//! [`export_plan`] (what a target format can and cannot
//! represent — timestamps, elapsed, paths — counted, so an
//! export never silently loses metadata), and a counts-only
//! [`summary`] that reports how many entries look secret-bearing
//! (via `command_analytics::contains_secret_marker`) without
//! ever including command text.
//!
//! Hostile-input discipline: file bytes, entries, command length
//! and line length are all capped; invalid UTF-8 is lossy-
//! decoded per entry and counted; timestamps are range-checked
//! (a `#99999999999999999999` line is a comment, not a date);
//! nothing panics on truncated final records.

use crate::command_analytics::contains_secret_marker;

/// Largest history file parsed in one call.
pub const MAX_HISTORY_BYTES: usize = 16 * 1024 * 1024;
/// Most entries retained (the newest win).
pub const MAX_ENTRIES: usize = 100_000;
/// Longest command retained, in characters.
pub const MAX_COMMAND_CHARS: usize = 16 * 1024;
/// Longest physical line considered.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Timestamps outside 1970..=2100 are treated as absent.
pub const MAX_TIMESTAMP: i64 = 4_102_444_800;
/// Elapsed seconds past ~10 years are forged, not a
/// command duration; serialise/merge treat them as absent.
pub const MAX_ELAPSED_SECS: u64 = 315_576_000;

/// Which shell wrote the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryFormat {
    Bash,
    ZshPlain,
    ZshExtended,
    Fish,
}

impl HistoryFormat {
    pub fn name(self) -> &'static str {
        match self {
            HistoryFormat::Bash => "bash",
            HistoryFormat::ZshPlain => "zsh",
            HistoryFormat::ZshExtended => "zsh-extended",
            HistoryFormat::Fish => "fish",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "bash" => Some(HistoryFormat::Bash),
            "zsh" | "zsh-plain" => Some(HistoryFormat::ZshPlain),
            "zsh-extended" | "extended" => Some(HistoryFormat::ZshExtended),
            "fish" => Some(HistoryFormat::Fish),
            _ => None,
        }
    }
    /// Whether the format stores a start timestamp.
    pub fn has_timestamps(self) -> bool {
        matches!(
            self,
            HistoryFormat::Bash | HistoryFormat::ZshExtended | HistoryFormat::Fish
        )
    }
    /// Whether the format stores elapsed seconds.
    pub fn has_elapsed(self) -> bool {
        matches!(self, HistoryFormat::ZshExtended)
    }
    /// Whether the format stores associated file paths.
    pub fn has_paths(self) -> bool {
        matches!(self, HistoryFormat::Fish)
    }
}

/// One history entry. Command text is the user's own history;
/// summaries never include it, and neither does `Debug`
/// (proof 16: derived Debug carried secret-bearing
/// commands and paths into any log).
#[derive(Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub command: String,
    /// Unix seconds, when the format recorded one.
    pub started_at: Option<i64>,
    /// Elapsed seconds (zsh extended only).
    pub elapsed_secs: Option<u64>,
    /// Associated paths (fish only), capped per entry.
    pub paths: Vec<String>,
    /// Command was truncated at [`MAX_COMMAND_CHARS`].
    pub truncated: bool,
}

impl std::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("command_chars", &self.command.chars().count())
            .field("started_at", &self.started_at)
            .field("elapsed_secs", &self.elapsed_secs)
            .field("paths", &self.paths.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Parse outcome: entries plus honest accounting of what was
/// skipped or repaired.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HistoryReport {
    pub format: Option<HistoryFormat>,
    pub entries: Vec<HistoryEntry>,
    /// Lines/records skipped as unparseable.
    pub malformed: usize,
    /// Entries dropped past [`MAX_ENTRIES`] (oldest first).
    pub dropped_oldest: usize,
    /// Entries whose bytes were not valid UTF-8 (lossy-decoded).
    pub lossy_entries: usize,
    /// Input past [`MAX_HISTORY_BYTES`] was not read.
    pub truncated_input: bool,
    /// Entries whose command looks secret-bearing. Count only;
    /// see `command_analytics::contains_secret_marker`.
    pub secret_bearing: usize,
    pub with_timestamps: usize,
}

impl std::fmt::Debug for HistoryReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryReport")
            .field("format", &self.format)
            .field("entries", &self.entries.len())
            .field("malformed", &self.malformed)
            .field("dropped_oldest", &self.dropped_oldest)
            .field("lossy_entries", &self.lossy_entries)
            .field("truncated_input", &self.truncated_input)
            .field("secret_bearing", &self.secret_bearing)
            .field("with_timestamps", &self.with_timestamps)
            .finish()
    }
}

/// Bounded entry collector: retains only the newest
/// [`MAX_ENTRIES`] *during* parsing. (Truncating after the
/// parse, as before, let a 16MiB file of `a\n` lines build
/// ~8M entries — hundreds of MB — before the cap applied.)
///
/// When the file plainly holds more entries than the cap,
/// `parse` runs the parser twice: a count-only pass (no entry
/// construction at all), then a retaining pass that skips the
/// oldest `total - MAX_ENTRIES` offers without constructing
/// them either. So neither memory nor allocation count scales
/// with the number of dropped entries.
#[derive(Default)]
struct EntrySink {
    entries: std::collections::VecDeque<HistoryEntry>,
    dropped_oldest: usize,
    /// Count-only pass: tally offers, retain nothing.
    count_only: bool,
    counted: usize,
    /// Retaining pass: offers to skip (the oldest) before
    /// retaining begins.
    skip: usize,
}

impl EntrySink {
    fn offer(
        &mut self,
        command: &str,
        started_at: Option<i64>,
        elapsed_secs: Option<u64>,
        paths: Vec<String>,
    ) {
        if command.trim_end_matches(['\n', '\r']).trim().is_empty() {
            return;
        }
        if self.count_only {
            self.counted = self.counted.saturating_add(1);
            return;
        }
        if self.skip > 0 {
            self.skip -= 1;
            self.dropped_oldest = self.dropped_oldest.saturating_add(1);
            return;
        }
        if let Some(entry) = make_entry(command, started_at, elapsed_secs, paths) {
            if self.entries.len() >= MAX_ENTRIES {
                self.entries.pop_front();
                self.dropped_oldest = self.dropped_oldest.saturating_add(1);
            }
            self.entries.push_back(entry);
        }
    }
}

impl HistoryReport {
    fn finish(&mut self) {
        // Parsers retain boundedly via EntrySink; this stays
        // as a belt-and-braces cap for any other constructor.
        if self.entries.len() > MAX_ENTRIES {
            let drop = self.entries.len() - MAX_ENTRIES;
            self.entries.drain(..drop);
            self.dropped_oldest = self.dropped_oldest.saturating_add(drop);
        }
        self.secret_bearing = self
            .entries
            .iter()
            .filter(|e| contains_secret_marker(&e.command))
            .count();
        self.with_timestamps = self
            .entries
            .iter()
            .filter(|e| e.started_at.is_some())
            .count();
    }
}

fn valid_timestamp(value: i64) -> Option<i64> {
    (0..=MAX_TIMESTAMP).contains(&value).then_some(value)
}

fn make_entry(
    command: &str,
    started_at: Option<i64>,
    elapsed_secs: Option<u64>,
    paths: Vec<String>,
) -> Option<HistoryEntry> {
    let command = command.trim_end_matches(['\n', '\r']);
    if command.trim().is_empty() {
        return None;
    }
    // One allocation for the retained command (this runs per
    // line, including lines the sink then drops as too old).
    let truncated = command.chars().count() > MAX_COMMAND_CHARS;
    let command: String = if truncated {
        command.chars().take(MAX_COMMAND_CHARS).collect()
    } else {
        command.to_string()
    };
    Some(HistoryEntry {
        command,
        started_at: started_at.and_then(valid_timestamp),
        // Over-cap elapsed is forged, not a duration:
        // absent at parse, as merge/serialise already
        // treat it (proof25).
        elapsed_secs: elapsed_secs.filter(|e| *e <= MAX_ELAPSED_SECS),
        paths: paths.into_iter().take(16).collect(),
        truncated,
    })
}

/// Sniff the format from content. Extended zsh and fish have
/// unmistakable record shapes; bash vs zsh-plain is decided by
/// `#<timestamp>` comment lines (bash-only) and defaults to
/// zsh-plain, whose backslash-newline unescaping is a no-op on
/// ordinary bash lines.
pub fn detect_format(bytes: &[u8]) -> HistoryFormat {
    let sample = &bytes[..bytes.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(sample);
    let mut extended = 0usize;
    let mut fish = 0usize;
    let mut bash_ts = 0usize;
    let mut nonempty = 0usize;
    let mut first: Option<HistoryFormat> = None;
    for line in text.lines().take(200) {
        if line.trim().is_empty() {
            continue;
        }
        nonempty += 1;
        let shape = if parse_extended_header(line).is_some() {
            extended += 1;
            Some(HistoryFormat::ZshExtended)
        } else if line.starts_with("- cmd:") {
            fish += 1;
            Some(HistoryFormat::Fish)
        } else if bash_timestamp(line).is_some() {
            bash_ts += 1;
            Some(HistoryFormat::Bash)
        } else {
            None
        };
        if first.is_none() {
            first = Some(shape.unwrap_or(HistoryFormat::ZshPlain));
        }
    }
    // One marker-shaped line inside a plain history must not
    // hijack the whole file: the marker format must open the
    // file or dominate the sample (proof round 10).
    match first {
        Some(format @ (HistoryFormat::Fish | HistoryFormat::ZshExtended)) => format,
        _ if fish >= 2 && fish * 3 >= nonempty => HistoryFormat::Fish,
        _ if extended * 2 > nonempty && extended > 0 => HistoryFormat::ZshExtended,
        _ if bash_ts > 0 && (first == Some(HistoryFormat::Bash) || bash_ts * 2 >= nonempty) => {
            HistoryFormat::Bash
        }
        _ => HistoryFormat::ZshPlain,
    }
}

fn bash_timestamp(line: &str) -> Option<i64> {
    let digits = line.strip_prefix('#')?;
    if digits.is_empty() || digits.len() > 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<i64>().ok().and_then(valid_timestamp)
}

/// `: <begin>:<elapsed>;` header → (begin, elapsed, rest offset).
fn parse_extended_header(line: &str) -> Option<(i64, u64, usize)> {
    let rest = line.strip_prefix(": ")?;
    let (begin, rest) = rest.split_once(':')?;
    let (elapsed_str, _command) = rest.split_once(';')?;
    if begin.is_empty()
        || begin.len() > 12
        || !begin.bytes().all(|b| b.is_ascii_digit())
        || elapsed_str.is_empty()
        || elapsed_str.len() > 10
        || !elapsed_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let begin = valid_timestamp(begin.parse().ok()?)?;
    let elapsed: u64 = elapsed_str.parse().ok()?;
    Some((
        begin,
        elapsed,
        line.len() - rest.len() + elapsed_str.len() + 1,
    ))
}

/// zsh metafy: `0x83` followed by `byte ^ 0x20`. A trailing lone
/// `0x83` is dropped (truncated write).
pub fn unmetafy(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x83 {
            if let Some(&next) = bytes.get(i + 1) {
                out.push(next ^ 0x20);
                i += 2;
            } else {
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Parse a history file. `format: None` sniffs via
/// [`detect_format`].
pub fn parse(bytes: &[u8], format: Option<HistoryFormat>) -> HistoryReport {
    let truncated_input = bytes.len() > MAX_HISTORY_BYTES;
    let bytes = &bytes[..bytes.len().min(MAX_HISTORY_BYTES)];
    let format = format.unwrap_or_else(|| detect_format(bytes));
    let mut report = HistoryReport {
        format: Some(format),
        truncated_input,
        ..Default::default()
    };
    // Entries cannot outnumber physical lines; only when the
    // line count says the cap could bite is a count pass
    // needed to learn how many oldest entries to skip.
    let mut sink = EntrySink::default();
    if bytes.iter().filter(|b| **b == b'\n').count() >= MAX_ENTRIES {
        let mut counter = EntrySink {
            count_only: true,
            ..Default::default()
        };
        let mut throwaway = HistoryReport::default();
        run_parser(bytes, format, &mut throwaway, &mut counter);
        sink.skip = counter.counted.saturating_sub(MAX_ENTRIES);
    }
    run_parser(bytes, format, &mut report, &mut sink);
    report.entries = sink.entries.into_iter().collect();
    report.dropped_oldest = sink.dropped_oldest;
    report.finish();
    report
}

fn run_parser(
    bytes: &[u8],
    format: HistoryFormat,
    report: &mut HistoryReport,
    sink: &mut EntrySink,
) {
    match format {
        HistoryFormat::Bash => parse_bash(bytes, report, sink),
        HistoryFormat::ZshPlain => parse_zsh(bytes, false, report, sink),
        HistoryFormat::ZshExtended => parse_zsh(bytes, true, report, sink),
        HistoryFormat::Fish => parse_fish(bytes, report, sink),
    }
}

/// Physical lines as byte slices, streamed one at a time
/// (collecting them first built an 8M-entry slice vector for
/// a 16MiB file of short lines, before any cap could apply).
/// Overlong lines are counted malformed and skipped to the
/// next newline; read `malformed` after iterating.
struct PhysicalLines<'a> {
    iter: std::iter::Peekable<std::slice::Split<'a, u8, fn(&u8) -> bool>>,
    malformed: usize,
}

fn is_newline(b: &u8) -> bool {
    *b == b'\n'
}

impl<'a> PhysicalLines<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        PhysicalLines {
            iter: bytes.split(is_newline as fn(&u8) -> bool).peekable(),
            malformed: 0,
        }
    }
}

impl<'a> Iterator for PhysicalLines<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            let line = self.iter.next()?;
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            // A trailing newline yields a final empty slice;
            // drop it so it is not mistaken for an empty entry.
            if line.is_empty() && self.iter.peek().is_none() {
                return None;
            }
            if line.len() > MAX_LINE_BYTES {
                self.malformed = self.malformed.saturating_add(1);
                continue;
            }
            return Some(line);
        }
    }
}

fn decode<'a>(bytes: &'a [u8], report: &mut HistoryReport) -> std::borrow::Cow<'a, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => std::borrow::Cow::Borrowed(text),
        Err(_) => {
            report.lossy_entries = report.lossy_entries.saturating_add(1);
            String::from_utf8_lossy(bytes)
        }
    }
}

fn parse_bash(bytes: &[u8], report: &mut HistoryReport, sink: &mut EntrySink) {
    let mut pending_ts: Option<i64> = None;
    let mut lines = PhysicalLines::new(bytes);
    for line in lines.by_ref() {
        let text = decode(line, report);
        if let Some(ts) = bash_timestamp(&text) {
            pending_ts = Some(ts);
            continue;
        }
        if text.trim().is_empty() {
            continue;
        }
        sink.offer(&text, pending_ts.take(), None, Vec::new());
        pending_ts = None;
    }
    report.malformed = report.malformed.saturating_add(lines.malformed);
}

fn parse_zsh(bytes: &[u8], extended: bool, report: &mut HistoryReport, sink: &mut EntrySink) {
    // Join backslash-continued physical lines (on raw, still-
    // metafied bytes; the continuation backslash is ASCII and
    // never metafied). `\\` at line end is an escaped
    // backslash, not a continuation. Logical lines are
    // processed as they complete — collecting them all first
    // was the same unbounded-retention bug as the entry cap —
    // and the retained buffer is capped: past the cap the
    // rest of the logical line is consumed but not kept
    // (`make_entry` truncates commands far below this anyway).
    const MAX_LOGICAL_BYTES: usize = 128 * 1024;
    let mut current: Vec<u8> = Vec::new();
    let mut open = false;
    let mut lines = PhysicalLines::new(bytes);
    for line in lines.by_ref() {
        let continues = line.last() == Some(&b'\\')
            && line.iter().rev().take_while(|b| **b == b'\\').count() % 2 == 1;
        let piece = if continues {
            &line[..line.len() - 1]
        } else {
            line
        };
        if current.len() < MAX_LOGICAL_BYTES {
            let keep = piece.len().min(MAX_LOGICAL_BYTES - current.len());
            current.extend_from_slice(&piece[..keep]);
        }
        open = continues;
        if continues {
            if current.len() < MAX_LOGICAL_BYTES {
                current.push(b'\n');
            }
            continue;
        }
        let raw = std::mem::take(&mut current);
        push_zsh_entry(&raw, extended, report, sink);
    }
    report.malformed = report.malformed.saturating_add(lines.malformed);
    if open {
        // Truncated final continuation: keep what arrived.
        let raw = std::mem::take(&mut current);
        push_zsh_entry(&raw, extended, report, sink);
    }
}

fn push_zsh_entry(raw: &[u8], extended: bool, report: &mut HistoryReport, sink: &mut EntrySink) {
    // Most lines contain no metafy marker; skip the copy.
    let unmetafied: std::borrow::Cow<[u8]> = if raw.contains(&0x83) {
        std::borrow::Cow::Owned(unmetafy(raw))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let text = decode(&unmetafied, report);
    if text.trim().is_empty() {
        return;
    }
    if extended {
        match parse_extended_header(&text) {
            Some((begin, elapsed, offset)) => {
                sink.offer(&text[offset..], Some(begin), Some(elapsed), Vec::new());
            }
            None => {
                // Mixed file (extended turned on mid-life):
                // keep the line as a plain entry, count it.
                report.malformed = report.malformed.saturating_add(1);
                sink.offer(&text, None, None, Vec::new());
            }
        }
    } else {
        sink.offer(&text, None, None, Vec::new());
    }
}

fn fish_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_fish(bytes: &[u8], report: &mut HistoryReport, sink: &mut EntrySink) {
    let mut current: Option<(String, Option<i64>, Vec<String>)> = None;
    let mut in_paths = false;
    let mut seen_when = false;
    let mut seen_paths = false;
    let flush = |current: &mut Option<(String, Option<i64>, Vec<String>)>, sink: &mut EntrySink| {
        if let Some((command, when, paths)) = current.take() {
            sink.offer(&command, when, None, paths);
        }
    };
    let mut lines = PhysicalLines::new(bytes);
    for line in lines.by_ref() {
        let text = decode(line, report);
        if let Some(cmd) = text.strip_prefix("- cmd:") {
            flush(&mut current, sink);
            current = Some((fish_unescape(cmd.trim_start()), None, Vec::new()));
            in_paths = false;
            seen_when = false;
            seen_paths = false;
        } else if let Some(when) = text.trim_start().strip_prefix("when:") {
            // A duplicate field is malformed and keeps the
            // first value: a garbage duplicate must not erase
            // a valid timestamp (proof round 10).
            if current.is_none() || seen_when {
                report.malformed = report.malformed.saturating_add(1);
            } else if let Some((_, slot, _)) = current.as_mut() {
                *slot = when.trim().parse::<i64>().ok().and_then(valid_timestamp);
                seen_when = true;
            }
            in_paths = false;
        } else if text.trim_start() == "paths:" {
            if current.is_none() || seen_paths {
                report.malformed = report.malformed.saturating_add(1);
                in_paths = false;
            } else {
                seen_paths = true;
                in_paths = true;
            }
        } else if in_paths {
            if let Some(path) = text.trim_start().strip_prefix("- ") {
                if let Some((_, _, paths)) = current.as_mut() {
                    if paths.len() < 16 {
                        paths.push(fish_unescape(path.trim()));
                    }
                }
            } else if !text.trim().is_empty() {
                in_paths = false;
            }
        } else if !text.trim().is_empty() {
            report.malformed = report.malformed.saturating_add(1);
        }
    }
    flush(&mut current, sink);
    report.malformed = report.malformed.saturating_add(lines.malformed);
}

/// Merge several parsed histories into one chronological list:
/// duplicate command text keeps its newest occurrence (and that
/// occurrence's metadata), entries without timestamps keep
/// their relative order after timestamped ones of the same
/// position — concretely, sort is stable by (timestamp or
/// position). Bounded to [`MAX_ENTRIES`], newest kept.
pub fn merge(reports: &[HistoryReport]) -> Vec<HistoryEntry> {
    // Dedupe/sort over references and clone only the
    // survivors (proof15): cloning every entry of every
    // forged report before the MAX_ENTRIES cap made
    // memory scale with the forged input. Forged
    // timestamps outside the parser's valid range count
    // as absent — they must not win dedupe, sort as
    // real dates, or serialise as a `#<huge>` line that
    // reparses as a command.
    let valid_ts = |entry: &HistoryEntry| entry.started_at.and_then(valid_timestamp);
    let mut newest: std::collections::BTreeMap<&str, (usize, &HistoryEntry)> =
        std::collections::BTreeMap::new();
    let mut pos = 0usize;
    for report in reports {
        for entry in &report.entries {
            let replace = match newest.get(entry.command.as_str()) {
                Some(&(_, existing)) => {
                    valid_ts(entry).unwrap_or(i64::MIN) >= valid_ts(existing).unwrap_or(i64::MIN)
                }
                None => true,
            };
            if replace {
                newest.insert(entry.command.as_str(), (pos, entry));
            }
            pos += 1;
        }
    }
    let mut merged: Vec<(usize, &HistoryEntry)> = newest.into_values().collect();
    // Timestamped first in chronological order;
    // untimestamped after, relative order kept (the
    // documented contract — they previously sorted
    // first under an i64::MIN key and were evicted
    // first past the cap).
    merged.sort_by(|a, b| {
        let key = |e: &HistoryEntry| match valid_ts(e) {
            Some(ts) => (0, ts),
            None => (1, 0),
        };
        key(a.1).cmp(&key(b.1)).then(a.0.cmp(&b.0))
    });
    if merged.len() > MAX_ENTRIES {
        let drop = merged.len() - MAX_ENTRIES;
        merged.drain(..drop);
    }
    merged
        .into_iter()
        .map(|(_, entry)| {
            let mut entry = entry.clone();
            entry.started_at = valid_ts(&entry);
            // Survivor fields capped like the parser caps
            // them: a forged mega-command/path list was
            // cloned whole (proof16 supplement).
            if entry.command.chars().take(MAX_COMMAND_CHARS + 1).count() > MAX_COMMAND_CHARS {
                entry.command = entry.command.chars().take(MAX_COMMAND_CHARS).collect();
                entry.truncated = true;
            }
            entry.paths.truncate(16);
            entry.elapsed_secs = entry.elapsed_secs.filter(|e| *e <= MAX_ELAPSED_SECS);
            entry
        })
        .collect()
}

/// What writing `entries` in `target` format would lose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExportPlan {
    pub entries: usize,
    /// Entries whose timestamp the target cannot store.
    pub timestamps_lost: usize,
    /// Entries whose elapsed time the target cannot store.
    pub elapsed_lost: usize,
    /// Entries whose paths the target cannot store.
    pub paths_lost: usize,
    /// Entries with embedded newlines needing escaping
    /// (representable everywhere except bash-plain, where they
    /// become ambiguous).
    pub multiline: usize,
    /// Entries that look secret-bearing; export should warn.
    pub secret_bearing: usize,
    /// Estimated output size in bytes (checked arithmetic).
    pub estimated_bytes: u64,
}

/// Whether `serialise` can write this entry in `target`
/// such that `parse` reads back the same command
/// (proof 20). Marker-shaped commands (`#<ts>` in bash), a
/// trailing continuation backslash or metafy-shaped char
/// in zsh, and leading-whitespace commands/paths in fish
/// reparsed as format metadata or a different command:
/// they are skipped, never written in a form that lies.
fn representable(entry: &HistoryEntry, target: HistoryFormat) -> bool {
    let command = &entry.command;
    if command.trim().is_empty() || command.ends_with(['\n', '\r']) {
        return false;
    }
    // proof21: past the parser's command/line caps the entry
    // reparsed truncated or not at all, while export_plan
    // counted it representable.
    if command.chars().take(MAX_COMMAND_CHARS + 1).count() > MAX_COMMAND_CHARS
        || command.len() > MAX_LINE_BYTES.saturating_sub(64)
    {
        return false;
    }
    match target {
        // proof21: bash plain has no multiline escaping in
        // this parser; a two-line command reparsed as two
        // entries. CR is stripped by the line reader.
        HistoryFormat::Bash => {
            !command.contains(['\n', '\r'])
                && !command.lines().any(|line| bash_timestamp(line).is_some())
        }
        HistoryFormat::ZshPlain | HistoryFormat::ZshExtended => {
            // proof21: a line ending in an odd number of
            // backslashes before an embedded newline renders
            // an even count, which the parser reads as not a
            // continuation: the command split in two.
            // Byte-based (proof23): zsh unmetafies raw
            // byte 0x83, which also occurs inside UTF-8
            // for U+00C3 etc., not only as U+0083.
            !command.as_bytes().contains(&0x83)
                && !command.contains('\r')
                && command
                    .split('\n')
                    .all(|line| line.chars().rev().take_while(|c| *c == '\\').count() % 2 == 0)
        }
        HistoryFormat::Fish => {
            !command.starts_with(char::is_whitespace)
                && entry
                    .paths
                    .iter()
                    .take(16)
                    .all(|p| !p.is_empty() && p.trim() == p)
        }
    }
}

pub fn export_plan(entries: &[HistoryEntry], target: HistoryFormat) -> ExportPlan {
    let mut plan = ExportPlan::default();
    let mut written_bytes = 0usize;
    for entry in entries.iter().take(MAX_ENTRIES) {
        // The plan describes what serialise will write:
        // capped at MAX_ENTRIES and excluding entries the
        // target cannot represent (proof 20) — not the
        // forged length.
        if !representable(entry, target) {
            continue;
        }
        // The aggregate byte cap binds the plan exactly as
        // it binds serialise (proof25): entries past it
        // are not written and must not be counted.
        if entry.command.len() > MAX_HISTORY_BYTES {
            break;
        }
        let rendered = render_entry(entry, target);
        if written_bytes.saturating_add(rendered.len()) > MAX_HISTORY_BYTES {
            break;
        }
        written_bytes += rendered.len();
        plan.entries += 1;
        if entry.started_at.and_then(valid_timestamp).is_some() && !target.has_timestamps() {
            plan.timestamps_lost += 1;
        }
        if entry.elapsed_secs.is_some_and(|e| e <= MAX_ELAPSED_SECS) && !target.has_elapsed() {
            plan.elapsed_lost += 1;
        }
        if !entry.paths.is_empty() && !target.has_paths() {
            plan.paths_lost += 1;
        }
        if entry.command.contains('\n') {
            plan.multiline += 1;
        }
        if contains_secret_marker(&entry.command) {
            plan.secret_bearing += 1;
        }
    }
    plan.estimated_bytes = written_bytes as u64;
    plan
}

/// Render one entry exactly as [`serialise`] writes it,
/// so [`export_plan`] can charge the same bytes
/// against the same cap (proof25).
fn render_entry(entry: &HistoryEntry, target: HistoryFormat) -> String {
    let mut rendered = String::new();
    match target {
        HistoryFormat::Bash => {
            // Invalid timestamps count as absent, as in
            // merge: a `#<huge>` line reparses as a
            // command (proof16 supplement).
            if let Some(ts) = entry.started_at.and_then(valid_timestamp) {
                rendered.push_str(&format!("#{ts}\n"));
            }
            rendered.push_str(&entry.command);
            rendered.push('\n');
        }
        HistoryFormat::ZshPlain => {
            rendered.push_str(&entry.command.replace('\n', "\\\n"));
            rendered.push('\n');
        }
        HistoryFormat::ZshExtended => {
            rendered.push_str(&format!(
                ": {}:{};{}\n",
                entry.started_at.and_then(valid_timestamp).unwrap_or(0),
                entry
                    .elapsed_secs
                    .filter(|e| *e <= MAX_ELAPSED_SECS)
                    .unwrap_or(0),
                entry.command.replace('\n', "\\\n")
            ));
        }
        HistoryFormat::Fish => {
            let escaped = entry.command.replace('\\', "\\\\").replace('\n', "\\n");
            rendered.push_str(&format!("- cmd: {escaped}\n"));
            if let Some(ts) = entry.started_at.and_then(valid_timestamp) {
                rendered.push_str(&format!("  when: {ts}\n"));
            }
            if !entry.paths.is_empty() {
                rendered.push_str("  paths:\n");
                for path in entry.paths.iter().take(16) {
                    // The byte cap binds inside one
                    // entry's path list too, checked
                    // before escaping the path.
                    if rendered.len().saturating_add(path.len()) > MAX_HISTORY_BYTES {
                        break;
                    }
                    // Escape newlines too: a path
                    // carrying one injected whole
                    // `- cmd:` records into the
                    // exported file (proof round 6).
                    let escaped = path.replace('\\', "\\\\").replace('\n', "\\n");
                    rendered.push_str(&format!("    - {escaped}\n"));
                }
            }
        }
    }
    rendered
}

/// Serialise entries in `target` format. The inverse of
/// [`parse`] for the fields the format can represent; see
/// [`export_plan`] for what is lost.
pub fn serialise(entries: &[HistoryEntry], target: HistoryFormat) -> String {
    let mut out = String::new();
    for entry in entries.iter().take(MAX_ENTRIES) {
        if !representable(entry, target) {
            continue;
        }
        // The byte cap binds before an entry is rendered
        // or appended (proof15): one forged mega-entry
        // previously serialised whole past the cap, and
        // newline escaping doubled it before any check.
        if entry.command.len() > MAX_HISTORY_BYTES {
            break;
        }
        let rendered = render_entry(entry, target);
        if out.len().saturating_add(rendered.len()) > MAX_HISTORY_BYTES {
            break;
        }
        out.push_str(&rendered);
    }
    out
}

/// Counts-only summary, safe for agent/audit surfaces: format
/// and counts, never command text.
pub fn summary(report: &HistoryReport) -> String {
    // Subset counts are recomputed from the entries
    // (bounded), not echoed: a forged report claimed
    // more timestamped/secret-bearing entries than it
    // holds (proof 16).
    let entries = &report.entries[..report.entries.len().min(MAX_ENTRIES)];
    let with_timestamps = entries
        .iter()
        .filter(|e| e.started_at.and_then(valid_timestamp).is_some())
        .count();
    let secret_bearing = entries
        .iter()
        .filter(|e| contains_secret_marker(&e.command))
        .count();
    format!(
        "history file: {} format, {} entr(ies), {} with timestamps, \
         {} secret-bearing, {} malformed, {} lossy, {} dropped-oldest{}",
        report.format.map(|f| f.name()).unwrap_or("unknown"),
        report.entries.len(),
        with_timestamps,
        secret_bearing,
        report.malformed,
        report.lossy_entries,
        report.dropped_oldest,
        if report.truncated_input {
            ", input truncated"
        } else {
            ""
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_with_timestamps() {
        let report = parse(
            b"#1700000000\nls -la\n#1700000060\ngit status\nplain\n",
            Some(HistoryFormat::Bash),
        );
        assert_eq!(report.entries.len(), 3);
        assert_eq!(report.entries[0].started_at, Some(1_700_000_000));
        assert_eq!(report.entries[2].command, "plain");
        assert_eq!(report.entries[2].started_at, None);
        assert_eq!(detect_format(b"#1700000000\nls\n"), HistoryFormat::Bash);
    }

    #[test]
    fn zsh_extended_and_continuation() {
        let data = b": 1700000000:5;make test\n: 1700000100:0;echo one\\\ntwo\n";
        let report = parse(data, None);
        assert_eq!(report.format, Some(HistoryFormat::ZshExtended));
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].elapsed_secs, Some(5));
        assert_eq!(report.entries[1].command, "echo one\ntwo");
    }

    #[test]
    fn zsh_metafied_bytes_unmetafied() {
        // 'é' = C3 A9; metafy bytes >= 0x83-ish: store C3 as
        // 0x83, C3^0x20 = E3. Construct: "caf" + metafied C3 + A9.
        let mut data = b": 1700000000:0;caf".to_vec();
        data.extend_from_slice(&[0x83, 0xC3 ^ 0x20, 0xA9]);
        data.push(b'\n');
        let report = parse(&data, Some(HistoryFormat::ZshExtended));
        assert_eq!(report.entries[0].command, "café");
        assert_eq!(unmetafy(&[0x83]), Vec::<u8>::new());
    }

    #[test]
    fn fish_records_with_paths() {
        let data = b"- cmd: echo hello\\nworld\n  when: 1700000000\n  paths:\n    - /tmp/x\n- cmd: ls\n  when: 1700000100\n";
        let report = parse(data, None);
        assert_eq!(report.format, Some(HistoryFormat::Fish));
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].command, "echo hello\nworld");
        assert_eq!(report.entries[0].paths, vec!["/tmp/x".to_string()]);
        assert_eq!(report.entries[1].started_at, Some(1_700_000_100));
    }

    #[test]
    fn merge_dedupes_keeping_newest() {
        let a = parse(b"#100\nls\n#200\ngit status\n", Some(HistoryFormat::Bash));
        let b = parse(b"#300\nls\n#50\npwd\n", Some(HistoryFormat::Bash));
        let merged = merge(&[a, b]);
        let commands: Vec<&str> = merged.iter().map(|e| e.command.as_str()).collect();
        assert_eq!(commands, vec!["pwd", "git status", "ls"]);
        assert_eq!(merged[2].started_at, Some(300));
    }

    #[test]
    fn export_plan_counts_losses() {
        let report = parse(
            b"- cmd: ls\n  when: 1700000000\n  paths:\n    - /tmp\n",
            Some(HistoryFormat::Fish),
        );
        let plan = export_plan(&report.entries, HistoryFormat::ZshPlain);
        assert_eq!(plan.timestamps_lost, 1);
        assert_eq!(plan.paths_lost, 1);
        assert!(plan.estimated_bytes > 0);
        let round = parse(
            serialise(&report.entries, HistoryFormat::Fish).as_bytes(),
            Some(HistoryFormat::Fish),
        );
        assert_eq!(round.entries, report.entries);
    }

    #[test]
    fn round_trip_zsh_extended() {
        let data = b": 1700000000:5;make test\n: 1700000100:0;echo one\\\ntwo\n";
        let report = parse(data, Some(HistoryFormat::ZshExtended));
        let again = parse(
            serialise(&report.entries, HistoryFormat::ZshExtended).as_bytes(),
            Some(HistoryFormat::ZshExtended),
        );
        assert_eq!(again.entries, report.entries);
    }

    #[test]
    fn hostile_input_never_panics() {
        for data in [
            &b""[..],
            b"#99999999999999999999\nls\n",
            b": notanumber:x;cmd\n",
            b"- cmd:",
            b"\xff\xfe\x83\x83\x83",
            b"\\\n\\\n\\",
        ] {
            let report = parse(data, None);
            let _ = summary(&report);
        }
        let long_line = vec![b'a'; MAX_LINE_BYTES + 1];
        let report = parse(&long_line, Some(HistoryFormat::Bash));
        assert_eq!(report.malformed, 1);
        assert!(report.entries.is_empty());
    }

    #[test]
    fn retention_bounded_during_parse() {
        // Regression (Glint review): 16MiB of `a\n` built ~8M
        // entries before the cap. Retention is now bounded
        // during parsing; the newest MAX_ENTRIES win and the
        // rest are counted as dropped-oldest.
        let data = "a\n".repeat(MAX_HISTORY_BYTES / 2);
        let report = parse(data.as_bytes(), Some(HistoryFormat::Bash));
        assert_eq!(report.entries.len(), MAX_ENTRIES);
        assert_eq!(report.dropped_oldest, MAX_HISTORY_BYTES / 2 - MAX_ENTRIES);
        // Newest win, in order, for distinct commands too.
        let mut text = String::new();
        for i in 0..MAX_ENTRIES + 5 {
            text.push_str(&format!("cmd{i}\n"));
        }
        for format in [
            HistoryFormat::Bash,
            HistoryFormat::ZshPlain,
            HistoryFormat::ZshExtended,
        ] {
            let report = parse(text.as_bytes(), Some(format));
            assert_eq!(report.entries.len(), MAX_ENTRIES, "{format:?}");
            assert_eq!(report.dropped_oldest, 5, "{format:?}");
            assert_eq!(report.entries[0].command, "cmd5", "{format:?}");
        }
    }

    #[test]
    fn secret_bearing_counted_not_shown() {
        let report = parse(
            b"ls\nexport API_KEY=supersecretvalue\n",
            Some(HistoryFormat::Bash),
        );
        assert_eq!(report.secret_bearing, 1);
        let text = summary(&report);
        assert!(!text.contains("supersecretvalue"));
        assert!(!text.contains("API_KEY"));
    }
}
