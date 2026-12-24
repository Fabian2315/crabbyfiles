//! History persistence: line-oriented store with durable
//! atomic save and per-line corruption recovery. Sensitive
//! entries are **never written** (privacy default, labelled
//! in the UI), and a sensitive-looking entry found in a
//! hand-edited store is dropped on load rather than
//! resurrected into memory. The file is plain text with
//! backslash-escaped entry bodies; point `--store` somewhere
//! private. On Unix it is created owner-only (`0600`) from
//! the first byte, fsynced, renamed over the old store, and
//! the parent directory is fsynced so a crash cannot leave
//! a torn or vanished history.
//!
//! Format (v2, written now; v1 still loads):
//! ```text
//! crabby-clipboard-history 2
//! entry <id> <created_unix> <pinned 0|1> <copy_count> <source> <escaped text>
//! ```
//! v1 lines omit `<source>`; those entries load as
//! `Source::Captured` (the only thing v1 could record).
//! Escapes: `\\`, `\n`, `\r`, `\t`, and `\xNN` for other
//! control characters, so raw ESC/NUL bytes never reach the
//! file. Kind/sensitivity are recomputed on load rather
//! than trusted from disk.
//!
//! Recovery: a bad header is the only fatal parse error for
//! a single file, with one deliberate exception: a header
//! naming a format version newer than this build understands
//! is never treated as corruption. Such a primary is newer
//! data, not a torn file, so it does not fall back to the
//! older backup and a session refuses to save over it. Every save also writes the same serialised
//! history to a last-good backup (`<store>.bak`, same atomic
//! owner-only write, sensitive entries withheld from both),
//! and a load whose primary file is missing, oversized or
//! fatally corrupt falls back to that backup instead of
//! starting empty. A primary that parses at all always wins
//! over the backup, even with skipped lines: it is newer.
//! Individual corrupt lines (bad fields, bad escapes,
//! invalid UTF-8, unknown source, empty/oversized text)
//! are skipped and counted in [`LoadReport`] instead of
//! losing the whole history, duplicate ids/texts are
//! merged by the model, and unpinned entries evicted by
//! the history cap on load are counted too, so no drop is
//! silent before the next save makes it permanent. The next save rewrites the store
//! without the skipped lines, so callers should surface
//! the report (the GUI does, in its status line). Loads
//! are bounded ([`MAX_STORE_BYTES`], [`MAX_STORE_ENTRIES`])
//! so a hostile or runaway file cannot exhaust memory;
//! pinned entries still bypass the history cap, as before.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::model::{
    classify, looks_sensitive, Entry, History, Source, DEFAULT_BYTE_BUDGET, DEFAULT_CAP,
    MAX_ENTRY_BYTES,
};

/// Header written by current versions.
pub const HEADER: &str = "crabby-clipboard-history 2";
/// Header of the previous format; still accepted on load.
pub const HEADER_V1: &str = "crabby-clipboard-history 1";
/// Refuse to read a store larger than this. The history cap
/// (200 unpinned x 256 KiB) plus pinned entries fits well
/// inside it; anything bigger is not a store we wrote.
pub const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;
/// Most entries a single load will consider; further valid
/// lines are counted as skipped. Pinned entries are exempt
/// from the history cap, so this is the load-side bound.
pub const MAX_STORE_ENTRIES: usize = 5_000;
/// Longest line that can hold a valid entry: every byte of a
/// max-size entry escaped as `\xNN` (4x) plus field overhead.
const MAX_LINE_BYTES: usize = 4 * MAX_ENTRY_BYTES + 1024;
/// Line numbers retained in a [`LoadReport`]; the total is
/// always exact even when the list is truncated.
const MAX_REPORTED_SKIPS: usize = 100;

/// Bidi/format characters that must not appear raw in
/// the store file: they spoof editors, logs and `cat`
/// output (Trojan-Source style) even though the text
/// itself is legitimate clipboard content.
fn is_format_spoof(c: char) -> bool {
    matches!(
        c,
        '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

fn escape(text: &str) -> String {
    // Fast path: plain ASCII with nothing to escape is
    // a copy, not a per-char rebuild (store-sized
    // entries serialise through here).
    if text.is_ascii() && !text.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // is_control covers C0, DEL and the C1 range
            // (U+0080..=U+009F, e.g. NEL, which some
            // editors treat as a line break).
            c if c.is_control() => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if is_format_spoof(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            _ => out.push(c),
        }
    }
    out
}

fn unescape(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            // Raw control characters are never written by
            // `escape`, so a line carrying one (e.g. a raw
            // ESC colour sequence) is corrupt/forged, not
            // text to load into history where it would
            // spoof terminals and logs. Raw bidi/format
            // chars are still accepted: stores written
            // before they were escaped contain them, and
            // the next save escapes them.
            if c.is_control() {
                return Err("raw control character in store line".into());
            }
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                // Only the bidi/format set is written this
                // way (`\u{202e}`); anything else is a
                // corrupt/hand-made line.
                if chars.next() != Some('{') {
                    return Err("bad escape \\u".into());
                }
                let mut hex = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(d) if d.is_ascii_hexdigit() && hex.len() < 6 => hex.push(d),
                        _ => return Err("bad escape \\u{...}".into()),
                    }
                }
                let code =
                    u32::from_str_radix(&hex, 16).map_err(|_| "bad escape \\u{...}".to_string())?;
                let c = char::from_u32(code)
                    .filter(|c| is_format_spoof(*c))
                    .ok_or_else(|| format!("bad escape \\u{{{hex}}}"))?;
                out.push(c);
            }
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                let byte =
                    u8::from_str_radix(&hex, 16).map_err(|_| format!("bad escape \\x{hex}"))?;
                // Only control characters are written this
                // way; anything else is a corrupt/hand-made
                // line, not text we should invent.
                if byte >= 0x20 && !(0x7f..=0x9f).contains(&byte) {
                    return Err(format!("bad escape \\x{hex}"));
                }
                out.push(byte as char);
            }
            other => return Err(format!("bad escape \\{}", other.unwrap_or(' '))),
        }
    }
    Ok(out)
}

/// Serialise as v2, skipping sensitive entries. Returns the
/// text and how many sensitive entries were withheld.
pub fn serialize_history(history: &History) -> (String, usize) {
    let mut out = String::from(HEADER);
    out.push('\n');
    let mut withheld = 0;
    // Only entries the loader would read back whole are
    // written: a forged history (duplicate/zero ids,
    // duplicate texts, empty/oversize entries, more
    // entries/bytes than a load considers) must not
    // serialise into a store that silently drops lines
    // on reload, nor scan/escape unbounded text.
    // Everything not written counts as withheld.
    let mut ids = std::collections::HashSet::new();
    let mut texts = std::collections::HashSet::new();
    let mut written = 0usize;
    for (index, e) in history.entries.iter().enumerate() {
        // Examination cap, as in validate_writable: the
        // unexamined tail counts as withheld without
        // being scanned.
        if index >= 20_000 {
            withheld += history.entries.len() - index;
            break;
        }
        if written >= MAX_STORE_ENTRIES
            || e.id == 0
            || e.id == u64::MAX
            || e.text.trim().is_empty()
            || e.text.len() > MAX_ENTRY_BYTES
            || ids.contains(&e.id)
            || texts.contains(e.text.as_str())
        {
            withheld += 1;
            continue;
        }
        // Length refusal before the sensitivity scan
        // and escape: the escaped line is never shorter
        // than the text, so an entry that cannot fit
        // under the store cap is withheld from its
        // length alone.
        if (out.len() + e.text.len()) as u64 > MAX_STORE_BYTES {
            withheld += 1;
            continue;
        }
        if e.sensitive || looks_sensitive(&e.text) {
            withheld += 1;
            continue;
        }
        let line = format!(
            "entry {} {} {} {} {} {}\n",
            e.id,
            e.created_unix,
            if e.pinned { 1 } else { 0 },
            e.copy_count,
            e.source.token(),
            escape(&e.text)
        );
        if (out.len() + line.len()) as u64 > MAX_STORE_BYTES {
            withheld += 1;
            continue;
        }
        ids.insert(e.id);
        texts.insert(e.text.as_str());
        written += 1;
        out.push_str(&line);
    }
    (out, withheld)
}

/// Outcome of a recovering load: the history plus exactly
/// what was dropped and why, so callers can tell the user
/// instead of silently discarding lines on the next save.
#[derive(Clone, Debug)]
pub struct LoadReport {
    pub history: History,
    /// Store format version that was read (1 or 2).
    pub version: u32,
    /// Corrupt/invalid lines skipped (exact total).
    pub skipped_total: usize,
    /// First [`MAX_REPORTED_SKIPS`] skipped line numbers
    /// (1-based, header is line 1).
    pub skipped_lines: Vec<usize>,
    /// Sensitive-looking entries found in the file and
    /// dropped rather than loaded.
    pub sensitive_dropped: usize,
    /// Entries dropped because their id or exact text was
    /// already present (pin/copy-count merged).
    pub duplicates_dropped: usize,
    /// Valid unpinned entries evicted by the history cap
    /// while loading (the store held more than the cap,
    /// e.g. hand-edited or written under a larger cap).
    /// Counted so the next save cannot silently make the
    /// eviction permanent.
    pub cap_dropped: usize,
    /// The primary store could not be read at all and this
    /// history came from its last-good backup instead. The
    /// corrupt primary was left untouched; the next save
    /// rewrites both files.
    pub recovered_from_backup: bool,
    /// Why the primary store failed, when
    /// `recovered_from_backup` is set. Contains the path and
    /// the failure kind only, never store contents.
    pub primary_error: Option<String>,
}

impl LoadReport {
    /// Anything at all was dropped while loading.
    pub fn dropped_anything(&self) -> bool {
        self.skipped_total > 0
            || self.sensitive_dropped > 0
            || self.duplicates_dropped > 0
            || self.cap_dropped > 0
    }
}

fn parse_entry(line: &str, version: u32) -> Option<Entry> {
    let fields = if version == 2 { 7 } else { 6 };
    let mut parts = line.splitn(fields, ' ');
    if parts.next() != Some("entry") {
        return None;
    }
    let id: u64 = parts.next()?.parse().ok()?;
    // u64::MAX leaves no successor id for the next entry;
    // the model would saturate and hand out a duplicate.
    if id == 0 || id == u64::MAX {
        return None;
    }
    let created_unix: i64 = parts.next()?.parse().ok()?;
    let pinned = match parts.next() {
        Some("1") => true,
        Some("0") => false,
        _ => return None,
    };
    let copy_count: u32 = parts.next()?.parse().ok()?;
    let source = if version == 2 {
        Source::from_token(parts.next()?)?
    } else {
        Source::Captured
    };
    let text = unescape(parts.next()?).ok()?;
    if text.trim().is_empty() || text.len() > MAX_ENTRY_BYTES {
        return None;
    }
    Some(Entry {
        id,
        kind: classify(&text),
        sensitive: looks_sensitive(&text),
        text,
        pinned,
        created_unix,
        source,
        copy_count,
    })
}

/// Why one store file could not be loaded. The future-
/// version case is kept distinct all the way up: it must
/// not trigger backup fallback (see the module docs).
enum LoadError {
    Message(String),
    FutureVersion(String),
}

impl LoadError {
    fn into_message(self) -> String {
        match self {
            LoadError::Message(m) | LoadError::FutureVersion(m) => m,
        }
    }
}

/// A header naming a numeric format version above the
/// newest this build writes, e.g. `...-history 3`. Such a
/// file was written by a newer build and may hold entries
/// this build cannot represent; it is not corruption.
fn future_version(header: &str) -> Option<&str> {
    let rest = header.strip_prefix("crabby-clipboard-history ")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let significant = rest.trim_start_matches('0');
    if significant.len() > 1 || significant.bytes().next().is_some_and(|b| b > b'2') {
        Some(rest)
    } else {
        None
    }
}

/// Shared recovering parser. Lines arrive as `Option<&str>`:
/// `None` marks a line that was not valid UTF-8 (only
/// possible on the byte-oriented file path).
fn parse_lines<'a, I>(mut lines: I) -> Result<LoadReport, LoadError>
where
    I: Iterator<Item = Option<&'a str>>,
{
    let header = lines.next().flatten().unwrap_or("");
    let header = header.trim().trim_start_matches('\u{feff}').trim();
    let version = match header {
        h if h == HEADER => 2,
        h if h == HEADER_V1 => 1,
        h => {
            return Err(match future_version(h) {
                Some(v) => LoadError::FutureVersion(format!(
                    "history store format version {v} is newer than this build                      supports (2); refusing to fall back to the older backup                      or overwrite it"
                )),
                None => LoadError::Message(
                    "not a crabby-clipboard history file (bad header)".into(),
                ),
            })
        }
    };
    let mut report = LoadReport {
        history: History::default(),
        version,
        skipped_total: 0,
        skipped_lines: Vec::new(),
        sensitive_dropped: 0,
        duplicates_dropped: 0,
        cap_dropped: 0,
        recovered_from_backup: false,
        primary_error: None,
    };
    let mut entries: Vec<Entry> = Vec::new();
    // Every considered line counts toward the cap,
    // sensitive ones included: they are the most
    // expensive to scan, so exempting them bypassed the
    // bound exactly where it matters.
    let mut considered = 0usize;
    for (index, line) in lines.enumerate() {
        let line_no = index + 2;
        let skip = |report: &mut LoadReport| {
            report.skipped_total += 1;
            if report.skipped_lines.len() < MAX_REPORTED_SKIPS {
                report.skipped_lines.push(line_no);
            }
        };
        let Some(line) = line else {
            skip(&mut report);
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > MAX_LINE_BYTES || considered >= MAX_STORE_ENTRIES {
            skip(&mut report);
            continue;
        }
        considered += 1;
        match parse_entry(line, version) {
            Some(entry) if entry.sensitive => {
                // Never resurrect a secret from disk: the
                // store should never have contained it.
                report.sensitive_dropped += 1;
            }
            Some(entry) => entries.push(entry),
            None => skip(&mut report),
        }
    }
    let accepted = entries.len();
    report.duplicates_dropped = report.history.load_entries(entries);
    // Whatever valid entries neither survived nor merged
    // as duplicates were evicted by the history cap.
    report.cap_dropped = accepted
        .saturating_sub(report.duplicates_dropped)
        .saturating_sub(report.history.entries.len());
    Ok(report)
}

/// Parse a store, recovering every readable entry. Only a
/// bad header (or an oversized input) is an error; corrupt
/// entry lines are skipped. Use
/// [`deserialize_history_with_report`] to see what dropped.
pub fn deserialize_history(text: &str) -> Result<History, String> {
    Ok(deserialize_history_with_report(text)?.history)
}

pub fn deserialize_history_with_report(text: &str) -> Result<LoadReport, String> {
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "history store is {} bytes; the limit is {MAX_STORE_BYTES}",
            text.len()
        ));
    }
    parse_lines(text.lines().map(Some)).map_err(LoadError::into_message)
}

/// The last-good backup kept beside a store: the store's
/// full file name with `.bak` appended, so `history.crabby`
/// backs up to `history.crabby.bak` (never replacing an
/// extension another file might own). Deleting a store to
/// erase history means deleting this file too; an in-app
/// clear empties both.
pub fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".bak");
    PathBuf::from(name)
}

/// Refuse to write a history the loader would not read
/// back whole. The model's own entry points already keep
/// histories storable, but `History::entries` is public:
/// a hand-built or mutated history can carry a zero or
/// successor-less id, empty/oversized text, duplicate
/// ids/texts the loader would merge, more entries than a
/// load considers, or more unpinned entries than the
/// history cap keeps. Writing any of those would silently
/// lose entries on the next load, so the save is refused
/// before either file is touched. Sensitive entries are
/// withheld, not validated: they never reach the file.
/// Error text names the problem class only, never entry
/// contents.
fn validate_writable(history: &History) -> Result<(), String> {
    let refuse = |reason: &str| {
        Err(format!(
            "refusing to save clipboard history: {reason}; \
             the existing store and backup were left untouched"
        ))
    };
    let mut ids = std::collections::HashSet::new();
    let mut texts = std::collections::HashSet::new();
    // A history far past any legitimate size (count cap
    // plus pins) is refused from its length alone rather
    // than sensitivity-scanned whole in validation and
    // again in serialisation.
    const MAX_SAVE_EXAMINED: usize = 20_000;
    if history.entries.len() > MAX_SAVE_EXAMINED {
        return refuse("more entries than a save will examine");
    }
    let mut written = 0usize;
    let mut unpinned = 0usize;
    let mut unpinned_bytes = 0usize;
    let mut pinned_bytes = 0usize;
    for e in &history.entries {
        if e.sensitive || looks_sensitive(&e.text) {
            continue;
        }
        if e.id == 0 || e.id == u64::MAX {
            return refuse("an entry id cannot be stored");
        }
        if e.text.trim().is_empty() || e.text.len() > MAX_ENTRY_BYTES {
            return refuse("an entry is empty or oversized");
        }
        if !ids.insert(e.id) || !texts.insert(e.text.as_str()) {
            return refuse("duplicate entry ids or texts would merge on reload");
        }
        written += 1;
        if written > MAX_STORE_ENTRIES {
            return refuse("more entries than a load will consider");
        }
        if e.pinned {
            pinned_bytes = pinned_bytes.saturating_add(e.text.len());
            // Pinned entries bypass the history caps, so
            // their total alone can pass the store cap:
            // refuse here, from lengths, instead of
            // serialising the whole history first.
            if pinned_bytes as u64 > MAX_STORE_BYTES {
                return refuse(&format!(
                    "pinned entries total {pinned_bytes} bytes, over the {MAX_STORE_BYTES}-byte store limit; nothing was written"
                ));
            }
        } else {
            unpinned += 1;
            if unpinned > DEFAULT_CAP {
                return refuse("more unpinned entries than the history cap keeps on reload");
            }
            unpinned_bytes = unpinned_bytes.saturating_add(e.text.len());
            if unpinned_bytes > DEFAULT_BYTE_BUDGET {
                return refuse("more unpinned text bytes than the byte budget keeps on reload");
            }
        }
    }
    Ok(())
}

/// Durably save: unique temp file in the same directory
/// (owner-only from creation on Unix), write + fsync,
/// rename over the store, fsync the directory, then the
/// same write to the last-good backup ([`backup_path`]).
/// The primary is written first, so it is never older than
/// the backup; if the backup write fails the error says so
/// explicitly (the primary did save, the recovery copy is
/// stale, and the next save refreshes it). A failure of the
/// primary write removes the temp file and leaves both old
/// files intact. Returns how many sensitive entries were
/// withheld from both files.
pub fn save_history(history: &History, path: &Path) -> Result<usize, String> {
    validate_writable(history)?;
    let (text, withheld) = serialize_history(history);
    // Never write a store our own loader would refuse:
    // pinned entries are exempt from the model's caps, so
    // enough large pins can serialise past the load bound.
    // Refuse before touching either file, leaving the
    // previous (loadable) store and backup intact.
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "history serialises to {} bytes, over the {MAX_STORE_BYTES}-byte store limit              (pinned entries are exempt from the caps); nothing was written —              unpin or delete large entries and save again",
            text.len()
        ));
    }
    write_store_file(path, &text)?;
    let backup = backup_path(path);
    write_store_file(&backup, &text).map_err(|e| {
        format!(
            "primary store {} saved, but its backup {} could not be updated ({e}); \
             the recovery copy is stale until the next save",
            path.display(),
            backup.display()
        )
    })?;
    Ok(withheld)
}

/// Create the store's parent directory if needed.
/// Directories this call creates are owner-only (`0700`)
/// on Unix, so a fresh store tree is private even under a
/// permissive umask; a directory that already exists
/// (including a symlink to one) is left exactly as found.
fn ensure_parent_dir(parent: &Path) -> Result<(), String> {
    if parent.as_os_str().is_empty() || parent == Path::new(".") {
        return Ok(());
    }
    if std::fs::symlink_metadata(parent).is_ok() {
        return match std::fs::metadata(parent) {
            Ok(m) if m.is_dir() => Ok(()),
            _ => Err(format!(
                "cannot create {}: not a directory",
                parent.display()
            )),
        };
    }
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cursor = Some(parent);
    while let Some(dir) = cursor {
        if dir.as_os_str().is_empty() || std::fs::symlink_metadata(dir).is_ok() {
            break;
        }
        missing.push(dir.to_path_buf());
        cursor = dir.parent();
    }
    for dir in missing.iter().rev() {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(dir) {
            Ok(()) => {}
            // Another process created it first; accept a
            // real directory, reject anything else.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                match std::fs::metadata(dir) {
                    Ok(m) if m.is_dir() => {}
                    _ => return Err(format!("cannot create {}: not a directory", dir.display())),
                }
            }
            Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
        }
    }
    Ok(())
}

/// One durable atomic file write; see [`save_history`].
fn write_store_file(path: &Path, text: &str) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => Path::new(".").to_path_buf(),
    };
    ensure_parent_dir(&parent)?;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "clipboard".into());
    // Unique temp, owner-only from the first byte. A name
    // collision (a leftover from a crashed save with a
    // recycled pid, or a planted file/symlink) retries
    // with the next counter instead of failing the save;
    // `create_new` means a planted symlink is never
    // followed, and only a temp this call created is ever
    // removed on failure.
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..100 {
        let tmp = parent.join(format!(
            ".{file_name}.tmp-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(file) => {
                created = Some((tmp, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write {}: {e}", tmp.display())),
        }
    }
    let Some((tmp, mut file)) = created else {
        return Err(format!(
            "cannot write {}: no free temporary file name",
            path.display()
        ));
    };
    let write_result = (|| -> Result<(), String> {
        // Exact owner-only permissions even under a umask
        // that would strip bits from the creation mode,
        // set before any content lands.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        }
        file.write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))
    })();
    drop(file);
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot rename to {}: {e}", path.display()));
    }
    // Make the rename itself durable. Best-effort: some
    // filesystems refuse directory fsync, and the store is
    // already correctly in place either way.
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(&parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub fn load_history(path: &Path) -> Result<History, String> {
    Ok(load_history_with_report(path)?.history)
}

/// Load a store file with recovery. The size bound is
/// checked from metadata before reading, and lines are
/// decoded individually so one invalid-UTF-8 line cannot
/// lose the rest of the history. If the primary file cannot
/// be read at all (missing, oversized, bad header, I/O
/// error), its last-good backup ([`backup_path`]) is tried
/// and the report is marked `recovered_from_backup`; the
/// primary is left exactly as found. Only when the backup
/// also fails is the primary's error returned.
pub fn load_history_with_report(path: &Path) -> Result<LoadReport, String> {
    match load_one_store(path) {
        Ok(report) => Ok(report),
        // A newer-format primary is not corruption: the
        // backup is older data, and loading it with saving
        // on would overwrite the newer store at the next
        // save. Refuse, leaving both files untouched.
        Err(e @ LoadError::FutureVersion(_)) => Err(e.into_message()),
        Err(primary_error) => match load_one_store(&backup_path(path)) {
            Ok(mut report) => {
                report.recovered_from_backup = true;
                report.primary_error = Some(primary_error.into_message());
                Ok(report)
            }
            Err(backup_error) => Err(format!(
                "{}; backup {} also unreadable: {}",
                primary_error.into_message(),
                backup_path(path).display(),
                backup_error.into_message()
            )),
        },
    }
}

/// How a session (GUI window or agent host) should start
/// from a store path: the one decision every loader must
/// make identically, so no host can start empty with saving
/// on over a store it never read.
#[derive(Clone, Debug)]
pub enum SessionLoad {
    /// Neither the primary nor its backup exists yet:
    /// empty history, saving on, first save creates both.
    Fresh,
    /// A history was read, from the primary or (marked in
    /// the report) recovered from the last-good backup.
    /// Saving stays on; the next save rewrites both files.
    Loaded(LoadReport),
    /// Something exists at the primary or backup path but
    /// neither could be read. The files must be left
    /// untouched and saving disabled for the session, or
    /// the first mutation would overwrite the only copies
    /// (including a corrupt backup whose primary is gone).
    /// Carries the primary's error, contents-free.
    Unreadable(String),
}

impl SessionLoad {
    /// Whether this session may save back to the store.
    pub fn saving_enabled(&self) -> bool {
        !matches!(self, SessionLoad::Unreadable(_))
    }
}

/// Load a store for a new session, classifying the outcome
/// as [`SessionLoad`]. This is the loader both the GUI and
/// the agent host use; calling
/// [`load_history_with_report`] only when the primary
/// exists would skip backup recovery for a missing primary
/// and then let the first save clobber the backup.
pub fn load_history_for_session(path: &Path) -> SessionLoad {
    match load_history_with_report(path) {
        Ok(report) => SessionLoad::Loaded(report),
        Err(e) => {
            // Fresh only when both files are provably
            // absent. Any other metadata outcome (present,
            // or an error that is not NotFound, e.g. a
            // permission failure) means something may be
            // there that we could not read: refuse to save
            // over it.
            let absent = |p: &Path| {
                matches!(
                    std::fs::symlink_metadata(p),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                )
            };
            if absent(path) && absent(&backup_path(path)) {
                SessionLoad::Fresh
            } else {
                SessionLoad::Unreadable(e)
            }
        }
    }
}

fn load_one_store(path: &Path) -> Result<LoadReport, LoadError> {
    let fail = |m: String| LoadError::Message(m);
    let metadata = std::fs::metadata(path)
        .map_err(|e| fail(format!("cannot read {}: {e}", path.display())))?;
    // Only a regular file can be a store. Rejecting a
    // directory, FIFO, device or socket up front means a
    // swapped-in FIFO cannot block the load forever.
    if !metadata.is_file() {
        return Err(fail(format!(
            "cannot read {}: not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_STORE_BYTES {
        return Err(fail(format!(
            "history store {} is {} bytes; the limit is {MAX_STORE_BYTES}",
            path.display(),
            metadata.len()
        )));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Non-blocking open on Unix so even a path swapped to
    // a FIFO between the metadata check and the open
    // cannot hang; the fstat below then rejects it. A
    // regular file reads normally either way.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        options.custom_flags(nonblock);
    }
    let file = options
        .open(path)
        .map_err(|e| fail(format!("cannot read {}: {e}", path.display())))?;
    match file.metadata() {
        Ok(m) if m.is_file() => {}
        _ => {
            return Err(fail(format!(
                "cannot read {}: not a regular file",
                path.display()
            )))
        }
    }
    // Bounded read: never allocate past the limit, even if
    // the file grows (or is swapped) after the metadata
    // check above.
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_STORE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(format!("cannot read {}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        return Err(fail(format!(
            "history store {} grew past the {MAX_STORE_BYTES}-byte limit while reading",
            path.display()
        )));
    }
    // Split on \n, tolerating \r\n; a trailing line without
    // a newline (torn final write) still gets its chance.
    let lines = bytes.split(|b| *b == b'\n').map(|raw| {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        std::str::from_utf8(raw).ok()
    });
    parse_lines(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AddOutcome;

    fn secret() -> String {
        ["ghp", "_1234567890abcdefghij"].concat()
    }

    #[test]
    fn roundtrip_v2_preserves_source_pin_and_copies() {
        let mut h = History::default();
        h.add("line one\nline two\ttabbed \\ slash", Source::Manual, 100);
        h.add("https://example.com", Source::Captured, 200);
        h.add(&secret(), Source::Captured, 300);
        if let AddOutcome::Added(id) = h.add("pinned note", Source::Agent, 400) {
            h.toggle_pin(id);
            h.record_copy(id);
            h.record_copy(id);
        }
        let (text, withheld) = serialize_history(&h);
        assert_eq!(withheld, 1);
        assert!(text.starts_with(HEADER), "writes v2: {text}");
        assert!(!text.contains("ghp_"), "secret must not reach disk");
        let report = deserialize_history_with_report(&text).unwrap();
        assert_eq!(report.version, 2);
        assert!(!report.dropped_anything(), "{report:?}");
        let back = report.history;
        assert_eq!(back.entries.len(), 3);
        assert!(back
            .entries
            .iter()
            .any(|e| e.text.contains("line two\ttabbed")));
        let pinned = back.entries.iter().find(|e| e.pinned).unwrap();
        assert_eq!(pinned.source, Source::Agent, "source survives the store");
        assert_eq!(pinned.copy_count, 2);
        assert_eq!(
            back.entries
                .iter()
                .find(|e| e.text.contains("line two"))
                .unwrap()
                .source,
            Source::Manual
        );
        // Defense in depth: an entry whose sensitive flag was
        // lost (legacy/hand-edited) is still withheld, because
        // serialisation re-detects instead of trusting the flag.
        let mut rogue = History::default();
        rogue.insert_entry(Entry {
            id: 99,
            text: ["sk", "-1234567890abcdef1234567890"].concat(),
            kind: crate::model::EntryKind::Text,
            pinned: false,
            created_unix: 500,
            source: Source::Captured,
            sensitive: false,
            copy_count: 0,
        });
        assert!(rogue.entries[0].sensitive, "insert re-detects");
        let (rogue_text, rogue_withheld) = serialize_history(&rogue);
        assert_eq!(rogue_withheld, 1);
        assert!(!rogue_text.contains("1234567890abcdef"));
    }

    #[test]
    fn v1_store_still_loads_as_captured() {
        let text = "crabby-clipboard-history 1\n\
                    entry 7 100 1 3 pinned old note\n\
                    entry 9 200 0 0 https://example.com\n";
        let report = deserialize_history_with_report(text).unwrap();
        assert_eq!(report.version, 1);
        assert_eq!(report.history.entries.len(), 2);
        assert!(report
            .history
            .entries
            .iter()
            .all(|e| e.source == Source::Captured));
        assert_eq!(report.history.pinned_count(), 1);
        // Re-saving upgrades the file to v2.
        let (upgraded, _) = serialize_history(&report.history);
        assert!(upgraded.starts_with(HEADER));
    }

    #[test]
    fn corrupt_lines_recover_instead_of_losing_history() {
        let oversized = "x".repeat(MAX_ENTRY_BYTES + 1);
        let text = format!(
            "{HEADER}\n\
             entry 1 100 0 0 manual first good\n\
             entry x 100 0 0 bad id\n\
             entry 2 200 0 0 manual bad \\q escape\n\
             entry 3 300 0 0 nowhere unknown source\n\
             entry 0 300 0 0 manual zero id\n\
             entry 4 400 0 0 manual {oversized}\n\
             entry 5 500 0 0 manual    \n\
             garbage line\n\
             \n\
             entry 6 600 1 2 manual last good\n"
        );
        let report = deserialize_history_with_report(&text).unwrap();
        let texts: Vec<&str> = report
            .history
            .entries
            .iter()
            .map(|e| e.text.as_str())
            .collect();
        assert_eq!(texts, ["last good", "first good"]);
        assert_eq!(report.skipped_total, 7);
        assert_eq!(report.skipped_lines, [3, 4, 5, 6, 7, 8, 9]);
        assert!(report.dropped_anything());
        // A bad header is still fatal: it is not our file.
        assert!(deserialize_history("nope").is_err());
        assert!(deserialize_history("crabby-clipboard-history 99\n").is_err());
        assert!(deserialize_history("").is_err());
        // BOM and CRLF from a Windows editor still load.
        let crlf = format!("\u{feff}{HEADER}\r\nentry 1 100 0 0 manual hi\r\n");
        assert_eq!(deserialize_history(&crlf).unwrap().entries.len(), 1);
    }

    #[test]
    fn duplicates_merge_and_sensitive_on_disk_is_dropped() {
        let text = format!(
            "{HEADER}\n\
             entry 5 500 0 1 captured same text\n\
             entry 3 300 1 9 manual same text\n\
             entry 7 700 0 0 captured same id newer\n\
             entry 7 650 0 0 captured same id older\n\
             entry 8 800 0 0 captured {}\n\
             entry 9 900 0 0 captured ordinary\n",
            secret()
        );
        let report = deserialize_history_with_report(&text).unwrap();
        assert_eq!(report.sensitive_dropped, 1);
        assert_eq!(report.duplicates_dropped, 2);
        assert_eq!(report.history.entries.len(), 3);
        let merged = report
            .history
            .entries
            .iter()
            .find(|e| e.text == "same text")
            .unwrap();
        assert!(merged.pinned, "pin from the dropped duplicate survives");
        assert_eq!(merged.copy_count, 9);
        assert!(
            report.history.entries.iter().all(|e| !e.sensitive),
            "secret in the file is not resurrected"
        );
        // Next id is past every id seen, duplicates included.
        let mut history = report.history;
        assert!(matches!(
            history.add("fresh", Source::Manual, 1000),
            AddOutcome::Added(id) if id > 9
        ));
    }

    #[test]
    fn control_characters_escape_and_roundtrip() {
        let mut h = History::default();
        h.add(
            "bell\u{7} esc\u{1b}[31m nul\u{0} del\u{7f} nel\u{85} csi\u{9b}",
            Source::Manual,
            100,
        );
        let (text, _) = serialize_history(&h);
        assert!(!text.contains('\u{1b}'), "no raw ESC in store: {text:?}");
        assert!(!text.contains('\u{0}'));
        assert!(text.contains("\\x1b") && text.contains("\\x00"));
        // C1 controls are escaped too, not written raw.
        assert!(!text.contains('\u{85}') && !text.contains('\u{9b}'));
        assert!(text.contains("\\x85") && text.contains("\\x9b"));
        let back = deserialize_history(&text).unwrap();
        assert_eq!(back.entries[0].text, h.entries[0].text);
        // \x escapes for printable characters are not ours.
        let forged = format!("{HEADER}\nentry 1 100 0 0 manual \\x41\n");
        let report = deserialize_history_with_report(&forged).unwrap();
        assert_eq!(report.skipped_total, 1);
        assert!(report.history.entries.is_empty());
    }

    /// Entry texts at the edges of what the store must hold:
    /// multi-script Unicode, embedded line breaks, NUL and
    /// other controls, text that looks like an escape, and
    /// one entry of exactly the size cap.
    fn edge_entry_texts() -> Vec<String> {
        vec![
            "caf\u{e9} \u{65e5}\u{672c}\u{8a9e} \u{0645}\u{0631}\u{062d}\u{0628}\u{0627} \u{1f980}\u{200d}\u{1f525}".into(),
            "line one\nline two\r\nline three\rend".into(),
            "nul\u{0}in the middle\u{0}".into(),
            "  leading and trailing spaces\t ".into(),
            "looks escaped: \\n \\x41 \\\\ \\".into(),
            "\u{1b}[31mansi\u{1b}[0m \u{7f} \u{85} \u{9b} \u{feff}bom".into(),
            "x".repeat(MAX_ENTRY_BYTES),
        ]
    }

    #[test]
    fn edge_entries_roundtrip_exactly() {
        let mut h = History::default();
        for (i, text) in edge_entry_texts().iter().enumerate() {
            let outcome = h.add(text, Source::Manual, 100 + i as i64);
            assert!(matches!(outcome, AddOutcome::Added(_)), "{outcome:?}");
        }
        let (stored, withheld) = serialize_history(&h);
        assert_eq!(withheld, 0);
        // One line per entry: no raw line break leaks out of
        // an entry body.
        assert_eq!(stored.lines().count(), 1 + h.entries.len());
        let report = deserialize_history_with_report(&stored).unwrap();
        assert!(!report.dropped_anything(), "{report:?}");
        let texts = |h: &History| h.entries.iter().map(|e| e.text.clone()).collect::<Vec<_>>();
        assert_eq!(texts(&report.history), texts(&h));
        assert_eq!(
            serialize_history(&report.history).0,
            stored,
            "stable on re-save"
        );
    }

    #[test]
    fn oversize_entry_is_refused_at_the_cap() {
        let mut h = History::default();
        let at_cap = "y".repeat(MAX_ENTRY_BYTES);
        assert!(matches!(
            h.add(&at_cap, Source::Manual, 1),
            AddOutcome::Added(_)
        ));
        let over = "z".repeat(MAX_ENTRY_BYTES + 1);
        assert!(matches!(
            h.add(&over, Source::Manual, 2),
            AddOutcome::Rejected(_)
        ));
        // A multi-byte character that crosses the cap counts
        // in bytes, not characters.
        let crossing = format!("{}\u{e9}", "w".repeat(MAX_ENTRY_BYTES - 1));
        assert!(matches!(
            h.add(&crossing, Source::Manual, 3),
            AddOutcome::Rejected(_)
        ));
        // A hand-made store line over the cap is skipped and
        // counted; the entry at the cap beside it loads.
        let stored =
            format!("{HEADER}\nentry 1 1 0 0 manual {at_cap}\nentry 2 2 0 0 manual {over}\n");
        let report = deserialize_history_with_report(&stored).unwrap();
        assert_eq!(report.skipped_total, 1);
        assert_eq!(report.skipped_lines, vec![3]);
        assert_eq!(report.history.entries.len(), 1);
        assert_eq!(report.history.entries[0].text, at_cap);
    }

    /// A store cut at every byte: never a panic. A cut in the
    /// header is the fatal "bad header" error; otherwise every
    /// entry on a complete line loads exactly, and the entry
    /// on the cut line is either skipped and counted (a cut
    /// field or escape) or loads with the start of its text,
    /// the documented chance given to a torn final line.
    #[test]
    fn truncated_store_loads_complete_lines_and_never_panics() {
        let mut h = History::default();
        let texts = [
            "first \u{1f980} entry",
            "second\nwith a break",
            "third\u{0}nul \\ slash",
            "fourth \u{e9}t\u{e9}",
        ];
        for (i, text) in texts.iter().enumerate() {
            h.add(text, Source::Manual, 10 + i as i64);
        }
        let (stored, _) = serialize_history(&h);
        let lines: Vec<&str> = stored.lines().collect();
        for end in 0..=stored.len() {
            if !stored.is_char_boundary(end) {
                continue;
            }
            let cut = &stored[..end];
            let Ok(report) = deserialize_history_with_report(cut) else {
                assert!(
                    end < HEADER.len(),
                    "only a cut header is fatal (cut at {end})"
                );
                continue;
            };
            assert!(report.skipped_total <= 1, "cut at {end}: {report:?}");
            let complete = cut.matches('\n').count();
            let whole: Vec<String> = lines[1..complete.max(1)]
                .iter()
                .map(|l| {
                    deserialize_history(&format!("{HEADER}\n{l}\n"))
                        .unwrap()
                        .entries[0]
                        .text
                        .clone()
                })
                .collect();
            let torn = cut.rsplit('\n').next().filter(|_| !cut.ends_with('\n'));
            for entry in &report.history.entries {
                let full = whole.contains(&entry.text);
                let partial =
                    torn.is_some() && texts.iter().any(|t| t.starts_with(entry.text.as_str()));
                assert!(full || partial, "cut at {end} loaded {:?}", entry.text);
            }
            for text in &whole {
                assert!(
                    report.history.entries.iter().any(|e| &e.text == text),
                    "cut at {end} lost the complete entry {text:?}"
                );
            }
        }
    }

    /// Single-byte flips anywhere in a store: an error (only
    /// a broken header) or a load whose accounting adds up,
    /// never a panic. Each entry line is loaded, skipped or
    /// counted as a duplicate; nothing disappears silently.
    #[test]
    fn flipped_store_bytes_never_panic_and_drops_are_counted() {
        let mut h = History::default();
        for (i, text) in [
            "alpha \u{e9}",
            "beta\tgamma",
            "delta\u{0}",
            "epsilon \u{1f980}",
        ]
        .iter()
        .enumerate()
        {
            h.add(text, Source::Captured, 50 + i as i64);
        }
        let (stored, _) = serialize_history(&h);
        let bytes = stored.as_bytes();
        for i in 0..bytes.len() {
            for mask in [0x01u8, 0x20, 0x80] {
                let mut flipped = bytes.to_vec();
                flipped[i] ^= mask;
                let text = String::from_utf8_lossy(&flipped);
                let Ok(report) = deserialize_history_with_report(&text) else {
                    // The header line, or the newline that ends it
                    // (flipped, it joins the header to an entry).
                    assert!(i <= HEADER.len(), "byte {i}: only the header is fatal");
                    continue;
                };
                let entry_lines = text
                    .lines()
                    .skip(1)
                    .filter(|l| !l.trim().is_empty())
                    .count();
                let accounted = report.history.entries.len()
                    + report.skipped_total
                    + report.sensitive_dropped
                    + report.duplicates_dropped
                    + report.cap_dropped;
                assert_eq!(accounted, entry_lines, "byte {i} ^ {mask:#04x}: {report:?}");
            }
        }
    }

    #[test]
    fn load_bounds_entries_and_reports_truncation() {
        let mut text = String::from(HEADER);
        text.push('\n');
        for i in 0..(MAX_STORE_ENTRIES + 5) {
            text.push_str(&format!("entry {} {} 0 0 manual note {i}\n", i + 1, i));
        }
        let report = deserialize_history_with_report(&text).unwrap();
        assert_eq!(report.skipped_total, 5, "lines past the entry bound");
        // History cap still applies to the unpinned survivors.
        assert_eq!(report.history.entries.len(), crate::model::DEFAULT_CAP);
    }

    #[test]
    fn save_load_file_roundtrip_permissions_and_no_temp_left() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-clipboard-persist-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("history.crabby");
        let mut h = History::default();
        h.add("manual note", Source::Manual, 100);
        h.add(&secret(), Source::Captured, 200);
        assert_eq!(save_history(&h, &path).unwrap(), 1);
        // Overwrite an existing store in place.
        h.add("second note", Source::Agent, 300);
        assert_eq!(save_history(&h, &path).unwrap(), 1);
        let report = load_history_with_report(&path).unwrap();
        assert_eq!(report.history.entries.len(), 2);
        assert_eq!(
            report
                .history
                .entries
                .iter()
                .find(|e| e.text == "second note")
                .unwrap()
                .source,
            Source::Agent
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "store is owner-only");
        }
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files left: {leftovers:?}");

        // One invalid-UTF-8 line does not lose the rest.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"entry 50 500 0 0 manual \xff\xfe broken\n");
        bytes.extend_from_slice(b"entry 51 600 0 0 manual after broken\n");
        std::fs::write(&path, bytes).unwrap();
        let report = load_history_with_report(&path).unwrap();
        assert_eq!(report.skipped_total, 1);
        assert!(report
            .history
            .entries
            .iter()
            .any(|e| e.text == "after broken"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_store(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-clipboard-{name}-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("history.crabby")
    }

    #[test]
    fn backup_path_appends_instead_of_replacing_extension() {
        assert_eq!(
            backup_path(Path::new("/tmp/a/history.crabby")),
            Path::new("/tmp/a/history.crabby.bak")
        );
        assert_eq!(backup_path(Path::new("history")), Path::new("history.bak"));
        assert_eq!(
            backup_path(Path::new("my.history.v2")),
            Path::new("my.history.v2.bak")
        );
    }

    #[test]
    fn save_writes_identical_backup_without_sensitive_entries() {
        let path = temp_store("backup-save");
        let mut h = History::default();
        h.add("ordinary note", Source::Manual, 100);
        h.add(&secret(), Source::Captured, 200);
        assert_eq!(save_history(&h, &path).unwrap(), 1);
        let backup = backup_path(&path);
        let primary_text = std::fs::read_to_string(&path).unwrap();
        let backup_text = std::fs::read_to_string(&backup).unwrap();
        assert_eq!(primary_text, backup_text, "backup mirrors the save");
        assert!(
            !backup_text.contains("ghp_"),
            "secret must not reach the backup either"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backup).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "backup is owner-only");
        }
        let report = load_history_with_report(&path).unwrap();
        assert!(!report.recovered_from_backup);
        assert_eq!(report.primary_error, None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn fatally_corrupt_or_missing_primary_recovers_from_backup() {
        let path = temp_store("backup-recover");
        let mut h = History::default();
        h.add("kept note", Source::Manual, 100);
        h.add("https://example.com", Source::Captured, 200);
        save_history(&h, &path).unwrap();

        // Bad header: previously fatal, saving off all session.
        std::fs::write(&path, "not a store at all\n").unwrap();
        let report = load_history_with_report(&path).unwrap();
        assert!(report.recovered_from_backup);
        assert!(
            report
                .primary_error
                .as_deref()
                .unwrap_or("")
                .contains("bad header"),
            "primary failure is reported, without contents: {:?}",
            report.primary_error
        );
        assert_eq!(report.history.entries.len(), 2);
        // Loading never rewrites the corrupt primary.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "not a store at all\n"
        );
        // The next save heals both files.
        save_history(&report.history, &path).unwrap();
        let healed = load_history_with_report(&path).unwrap();
        assert!(!healed.recovered_from_backup);
        assert_eq!(healed.history.entries.len(), 2);

        // Missing primary (deleted, disk hiccup): backup serves.
        std::fs::remove_file(&path).unwrap();
        let report = load_history_with_report(&path).unwrap();
        assert!(report.recovered_from_backup);
        assert_eq!(report.history.entries.len(), 2);

        // Oversized primary: rejected from metadata, backup serves.
        let big = std::fs::File::create(&path).unwrap();
        big.set_len(MAX_STORE_BYTES + 1).unwrap();
        drop(big);
        let report = load_history_with_report(&path).unwrap();
        assert!(report.recovered_from_backup);
        assert_eq!(report.history.entries.len(), 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn parseable_primary_wins_over_backup_and_both_bad_is_an_error() {
        let path = temp_store("backup-preference");
        let mut h = History::default();
        h.add("older backup note", Source::Manual, 100);
        save_history(&h, &path).unwrap();
        // Primary is newer and parses, with one corrupt line:
        // per-line recovery applies, the backup is not consulted.
        std::fs::write(
            &path,
            format!("{HEADER}\nentry 9 900 0 0 manual newer note\ngarbage\n"),
        )
        .unwrap();
        let report = load_history_with_report(&path).unwrap();
        assert!(!report.recovered_from_backup);
        assert_eq!(report.skipped_total, 1);
        assert_eq!(report.history.entries[0].text, "newer note");

        // Both unreadable: the primary's error is returned and
        // neither file is touched, so the GUI can disable
        // saving instead of overwriting the evidence.
        std::fs::write(&path, "primary junk\n").unwrap();
        std::fs::write(backup_path(&path), "backup junk\n").unwrap();
        let err = load_history_with_report(&path).unwrap_err();
        assert!(err.contains("bad header"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "primary junk\n");
        assert_eq!(
            std::fs::read_to_string(backup_path(&path)).unwrap(),
            "backup junk\n"
        );

        // Neither file exists: still an error, as before, so
        // callers can tell "no store yet" from an empty one.
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(backup_path(&path)).unwrap();
        assert!(load_history_with_report(&path).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn backup_failure_is_reported_but_primary_saved_and_clear_empties_both() {
        let path = temp_store("backup-failure");
        let mut h = History::default();
        h.add("first note", Source::Manual, 100);
        save_history(&h, &path).unwrap();

        // A directory where the backup belongs makes its
        // atomic rename fail.
        std::fs::remove_file(backup_path(&path)).unwrap();
        std::fs::create_dir(backup_path(&path)).unwrap();
        h.add("second note", Source::Manual, 200);
        let err = save_history(&h, &path).unwrap_err();
        assert!(err.contains("primary store"), "{err}");
        assert!(err.contains("recovery copy is stale"), "{err}");
        // The primary really did save the newer history.
        let report = load_history_with_report(&path).unwrap();
        assert!(!report.recovered_from_backup);
        assert_eq!(report.history.entries.len(), 2);

        // Once the obstruction is gone, saving an emptied
        // history empties the backup too: an in-app clear
        // cannot be resurrected from the recovery copy.
        std::fs::remove_dir(backup_path(&path)).unwrap();
        save_history(&History::default(), &path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let report = load_history_with_report(&path).unwrap();
        assert!(report.recovered_from_backup);
        assert!(report.history.entries.is_empty(), "clear emptied both");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
    #[test]
    fn save_refuses_store_over_load_limit_and_writes_nothing() {
        let path = temp_store("oversized-save");
        std::fs::write(&path, "previous loadable store\n").unwrap();
        // Pinned entries are exempt from model caps, so
        // enough large pins serialise past MAX_STORE_BYTES;
        // writing that would produce a store the loader
        // refuses (and clobber the backup with it too).
        let mut h = History::default();
        let chunk = "x".repeat(crate::model::MAX_ENTRY_BYTES - 16);
        for i in 0..260u64 {
            h.insert_entry(Entry {
                id: i + 1,
                text: format!("{i:04}{chunk}"),
                kind: crate::model::EntryKind::Text,
                pinned: true,
                created_unix: i as i64,
                source: Source::Manual,
                sensitive: false,
                copy_count: 0,
            });
        }
        // Proof12: serialize itself now stays inside the
        // store cap (excess counted withheld); the save
        // still refuses whole rather than writing a
        // truncated store.
        let (text, withheld) = serialize_history(&h);
        assert!(text.len() as u64 <= MAX_STORE_BYTES);
        assert!(withheld > 0);
        let err = save_history(&h, &path).unwrap_err();
        assert!(err.contains("nothing was written"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "previous loadable store\n",
            "previous store untouched"
        );
        assert!(!backup_path(&path).exists(), "backup not clobbered");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn save_refuses_unpinned_bytes_over_budget() {
        // Hand-built history bypassing model caps: unpinned
        // bytes past the reload byte budget would be evicted
        // on load, so the save must refuse up front.
        let path = temp_store("byte-budget-save");
        let mut h = History::default();
        let chunk = "y".repeat(crate::model::MAX_ENTRY_BYTES - 16);
        for i in 0..65u64 {
            h.entries.push(Entry {
                id: i + 1,
                text: format!("{i:04}{chunk}"),
                kind: crate::model::EntryKind::Text,
                pinned: false,
                created_unix: i as i64,
                source: Source::Manual,
                sensitive: false,
                copy_count: 0,
            });
        }
        let err = save_history(&h, &path).unwrap_err();
        assert!(err.contains("byte budget"), "{err}");
        assert!(!path.exists(), "nothing written");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn session_load_classifies_fresh_loaded_recovered_and_unreadable() {
        let path = temp_store("session-load");

        // Neither file exists: fresh, saving on.
        let load = load_history_for_session(&path);
        assert!(matches!(load, SessionLoad::Fresh), "{load:?}");
        assert!(load.saving_enabled());

        // Normal store: loaded from the primary.
        let mut h = History::default();
        h.add("session note", Source::Manual, 100);
        save_history(&h, &path).unwrap();
        match load_history_for_session(&path) {
            SessionLoad::Loaded(report) => {
                assert!(!report.recovered_from_backup);
                assert_eq!(report.history.entries.len(), 1);
            }
            other => panic!("expected Loaded, got {other:?}"),
        }

        // Missing primary, good backup: recovered, saving on.
        // (The agent host used to skip this case entirely
        // and start empty with saving on.)
        std::fs::remove_file(&path).unwrap();
        let load = load_history_for_session(&path);
        assert!(load.saving_enabled());
        match load {
            SessionLoad::Loaded(report) => {
                assert!(report.recovered_from_backup);
                assert_eq!(report.history.entries[0].text, "session note");
            }
            other => panic!("expected recovered Loaded, got {other:?}"),
        }

        // Missing primary, corrupt backup: unreadable,
        // saving off, backup left untouched. Treating this
        // as fresh would let the first save overwrite the
        // only remaining copy.
        std::fs::write(backup_path(&path), "backup junk\n").unwrap();
        let load = load_history_for_session(&path);
        assert!(!load.saving_enabled());
        match load {
            SessionLoad::Unreadable(e) => assert!(!e.is_empty()),
            other => panic!("expected Unreadable, got {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(backup_path(&path)).unwrap(),
            "backup junk\n"
        );

        // Corrupt primary, no backup: unreadable, saving off.
        std::fs::remove_file(backup_path(&path)).unwrap();
        std::fs::write(&path, "primary junk\n").unwrap();
        let load = load_history_for_session(&path);
        assert!(matches!(load, SessionLoad::Unreadable(_)), "{load:?}");
        assert!(!load.saving_enabled());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "primary junk\n");

        // Both corrupt: unreadable, saving off.
        std::fs::write(backup_path(&path), "backup junk\n").unwrap();
        assert!(matches!(
            load_history_for_session(&path),
            SessionLoad::Unreadable(_)
        ));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
    fn rogue_entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: crate::model::EntryKind::Text,
            pinned: false,
            created_unix: 100,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    #[test]
    fn future_version_primary_never_falls_back_or_saves_over_it() {
        let path = temp_store("future-version");
        let mut h = History::default();
        h.add("older backup note", Source::Manual, 100);
        save_history(&h, &path).unwrap();
        let backup_before = std::fs::read_to_string(backup_path(&path)).unwrap();

        // A newer build wrote the primary. It is not
        // corruption: no backup fallback, saving off, and
        // neither file is touched, so the newer entries
        // cannot be overwritten by the older backup.
        let future = "crabby-clipboard-history 3\nentry 9 900 0 0 manual newer note\n";
        std::fs::write(&path, future).unwrap();
        let err = load_history_with_report(&path).unwrap_err();
        assert!(err.contains("newer than this build"), "{err}");
        let load = load_history_for_session(&path);
        assert!(matches!(load, SessionLoad::Unreadable(_)), "{load:?}");
        assert!(!load.saving_enabled());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), future);
        assert_eq!(
            std::fs::read_to_string(backup_path(&path)).unwrap(),
            backup_before
        );
        // The text API reports the same distinction.
        assert!(deserialize_history(future)
            .unwrap_err()
            .contains("newer than this build"));

        // A version this build never wrote (0) is plain
        // corruption and still recovers from the backup.
        std::fs::write(&path, "crabby-clipboard-history 0\n").unwrap();
        let report = load_history_with_report(&path).unwrap();
        assert!(report.recovered_from_backup);
        assert_eq!(report.history.entries.len(), 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn cap_evicted_entries_are_counted_not_silent() {
        let mut text = String::from(HEADER);
        text.push('\n');
        for i in 0..(DEFAULT_CAP + 5) {
            text.push_str(&format!("entry {} {} 0 0 manual note {i}\n", i + 1, i));
        }
        let report = deserialize_history_with_report(&text).unwrap();
        assert_eq!(report.history.entries.len(), DEFAULT_CAP);
        assert_eq!(report.cap_dropped, 5);
        assert_eq!(report.skipped_total, 0);
        assert!(report.dropped_anything());

        // Pinned entries are cap-exempt, as before.
        let mut pinned = String::from(HEADER);
        pinned.push('\n');
        for i in 0..(DEFAULT_CAP + 5) {
            pinned.push_str(&format!("entry {} {} 1 0 manual pinned {i}\n", i + 1, i));
        }
        let report = deserialize_history_with_report(&pinned).unwrap();
        assert_eq!(report.history.entries.len(), DEFAULT_CAP + 5);
        assert_eq!(report.cap_dropped, 0);
        assert!(!report.dropped_anything());
    }

    #[test]
    fn save_refuses_unloadable_history_without_touching_either_file() {
        let path = temp_store("save-refusal");
        let mut good = History::default();
        good.add("kept note", Source::Manual, 100);
        save_history(&good, &path).unwrap();
        let primary_before = std::fs::read(&path).unwrap();
        let backup_before = std::fs::read(backup_path(&path)).unwrap();

        // `entries` is public, so a mutated history can
        // hold entries the loader would drop or merge.
        // Every such save is refused before either file
        // is touched, instead of losing entries silently
        // on the next load.
        let oversized = "x".repeat(MAX_ENTRY_BYTES + 1);
        let cases: Vec<Vec<Entry>> = vec![
            vec![rogue_entry(0, "zero id")],
            vec![rogue_entry(u64::MAX, "successor-less id")],
            vec![rogue_entry(1, "   ")],
            vec![rogue_entry(1, &oversized)],
            vec![rogue_entry(1, "first"), rogue_entry(1, "second")],
            vec![rogue_entry(1, "same"), rogue_entry(2, "same")],
            (0..=DEFAULT_CAP as u64)
                .map(|i| rogue_entry(i + 1, &format!("unpinned {i}")))
                .collect(),
        ];
        for entries in cases {
            let mut rogue = History::default();
            rogue.entries = entries;
            let err = save_history(&rogue, &path).unwrap_err();
            assert!(err.contains("refusing to save"), "{err}");
            assert_eq!(std::fs::read(&path).unwrap(), primary_before);
            assert_eq!(std::fs::read(backup_path(&path)).unwrap(), backup_before);
        }

        // A sensitive entry is withheld, not a refusal,
        // even when it would otherwise be unloadable.
        let mut mixed = History::default();
        mixed.add("ordinary note", Source::Manual, 100);
        let mut secret_entry = rogue_entry(0, &secret());
        secret_entry.sensitive = true;
        mixed.entries.push(secret_entry);
        assert_eq!(save_history(&mixed, &path).unwrap(), 1);
        assert_eq!(load_history(&path).unwrap().entries.len(), 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn non_regular_primary_recovers_from_backup_and_new_dirs_are_private() {
        let path = temp_store("non-regular");
        let mut h = History::default();
        h.add("kept note", Source::Manual, 100);
        save_history(&h, &path).unwrap();

        // A directory where the store belongs is rejected
        // as not-a-regular-file, not read as garbage.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let report = load_history_with_report(&path).unwrap();
        assert!(report.recovered_from_backup);
        assert!(
            report
                .primary_error
                .as_deref()
                .unwrap_or("")
                .contains("not a regular file"),
            "{:?}",
            report.primary_error
        );
        std::fs::remove_dir(&path).unwrap();

        // A FIFO must not block the load either.
        #[cfg(unix)]
        {
            let made = std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .map(|st| st.success())
                .unwrap_or(false);
            if made {
                let report = load_history_with_report(&path).unwrap();
                assert!(report.recovered_from_backup);
                assert_eq!(report.history.entries.len(), 1);
                std::fs::remove_file(&path).unwrap();
            }
        }

        // Directories created for a fresh store are
        // owner-only on Unix; the files already were.
        let nested = path
            .parent()
            .unwrap()
            .join("fresh")
            .join("deeper")
            .join("history.crabby");
        save_history(&h, &nested).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [
                nested.parent().unwrap(),
                nested.parent().unwrap().parent().unwrap(),
            ] {
                let mode = std::fs::metadata(dir).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o700, "{} is owner-only", dir.display());
            }
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn successor_less_id_line_is_skipped() {
        let text = format!(
            "{HEADER}\nentry {} 100 0 0 manual no successor\n\
             entry 2 200 0 0 manual ordinary\n",
            u64::MAX
        );
        let report = deserialize_history_with_report(&text).unwrap();
        assert_eq!(report.skipped_total, 1);
        assert_eq!(report.history.entries.len(), 1);
        assert_eq!(report.history.entries[0].text, "ordinary");
    }
}
