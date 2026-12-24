//! Persistent, append-only, hash-chained audit log.
//!
//! Shared home rationale: `foundation` is the lowest crate in the
//! workspace (41 crates depend on it, including `crabby-core` and,
//! transitively, `crabby-agent`), and it already wraps the audited
//! pure-Rust SHA-256 (ADR 0002) and the OS randomness source. Every
//! agent facade can therefore adopt this log without a dependency
//! cycle or a new external crate. See
//! `docs/AGENT_AUDIT_PERSISTENCE.md` for the format, threat model,
//! and anchoring limits.
//!
//! Guarantees, when a log is open:
//! - **Hash chain.** Each entry commits to its predecessor
//!   (`prev_hash`) and to length-prefixed canonical encodings of all
//!   its fields, so editing, deleting, or reordering any stored
//!   entry breaks verification at that point.
//! - **Monotonic sequence across sessions.** `seq` is recovered
//!   from the verified tail on open and never resets; each process
//!   stamps entries with a fresh random `session` id.
//! - **Anchored head.** A sibling `<log>.head` file records
//!   `{seq, head}` and is rewritten atomically (temp file + rename
//!   + directory fsync) after every append, so truncating the tail
//!   of the log is detectable. The anchor is *local*: an attacker
//!   who can rewrite both files can forge a consistent pair (see
//!   the doc's threat model; external anchoring is future work).
//! - **Durability.** Appends are fsynced before the anchor moves
//!   (configurable). A crash between the two leaves the anchor
//!   behind a chain-valid log by at most that one entry, which
//!   open recovers by re-anchoring; a larger lag is not a crash
//!   window this writer can produce (a failed anchor write
//!   poisons the handle before any further append), so it is
//!   refused rather than laundered into the anchor. An anchor
//!   *ahead* of the log is treated as truncation and refused.
//! - **Fail closed, never silent.** Symlinked log/anchor paths are
//!   refused, files are created `0600` on Unix, a second live
//!   handle on the same log is refused (advisory file lock), and
//!   every sink error is returned to the caller. After a failed
//!   append the handle is poisoned: further appends error until
//!   the log is reopened and re-verified.
//! - **Streaming verification.** Opening and verifying scan the
//!   segment line by line in bounded memory (one capped stored
//!   line plus O(1) chain state), never reading the whole log or
//!   anchor into memory. Non-regular log/anchor paths (FIFO,
//!   device, directory) are refused without blocking, an
//!   oversized stored line or anchor is refused whole, and
//!   [`verify_file_with_limit`] additionally caps total bytes
//!   for callers with a size policy. Nothing is ever accepted
//!   from a partial scan.
//! - **Rotation.** Past `max_bytes` the log is archived by rename
//!   and a new segment starts whose first entry (`audit.rotate`)
//!   links back to the prior head hash; `seq` continues.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crypto::Sha256;

/// Domain separator for the entry hash, versioned with the format.
const HASH_DOMAIN: &[u8] = b"crabby-audit-v1";
/// Format version written as `"v"` in every record.
const FORMAT_VERSION: u64 = 1;
/// Action id of the first entry of a rotated segment.
pub const ROTATE_ACTION: &str = "audit.rotate";
/// Default rotation cap: 16 MiB of JSON lines per segment.
pub const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Stored-field caps. Detail is truncated (with a marker) rather
/// than rejected so auditing a pathological request still records
/// that it happened; see the privacy rules in the doc.
const MAX_ACTOR_BYTES: usize = 256;
const MAX_ACTION_BYTES: usize = 256;
const MAX_OUTCOME_BYTES: usize = 64;
const MAX_DETAIL_BYTES: usize = 2048;
const TRUNCATION_MARKER: &str = " [truncated]";
/// Largest anchor lag open may recover by re-anchoring. The
/// writer fsyncs one entry, then moves the anchor, and a failed
/// anchor write poisons the handle, so a genuine crash can leave
/// the anchor behind by exactly one entry (the rotation genesis
/// included). Anything further behind means entries were
/// appended without anchoring — by a foreign writer, since the
/// chain hash has no secret — and re-anchoring them would
/// launder them into the trusted head.
pub const MAX_ANCHOR_RECOVERY_LAG: u64 = 1;
/// Largest torn tail open may truncate. A torn append is a
/// prefix of one stored line; stored fields are capped above
/// (2,624 bytes total) and JSON escaping expands a byte to at
/// most 6 (`\u00XX`), so no genuine torn line approaches this.
/// A longer unparseable tail is foreign bytes, not a crash.
const MAX_TORN_TAIL_BYTES: u64 = 32 * 1024;
/// Largest single stored line (including its newline) the
/// streaming scan will hold. Stored fields are capped above
/// (2,624 bytes total) and JSON escaping expands a byte to at
/// most 6, so a genuine line stays under ~17 KiB; a longer
/// line is foreign bytes, refused whole from a bounded buffer
/// rather than read entire. Matches the audit-export line cap.
pub const MAX_STORED_LINE_BYTES: usize = 64 * 1024;
/// Largest anchor file accepted. The anchor is one tiny JSON
/// object (~110 bytes); anything larger is planted or corrupt
/// and is refused by bound, never read whole.
pub const MAX_ANCHOR_BYTES: u64 = 4096;

/// Tunables for [`PersistentAuditLog::open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditConfig {
    /// fsync the log (and anchor) on every append. Default true;
    /// disabling trades crash durability for throughput and is
    /// only appropriate for tests or explicitly ephemeral hosts.
    pub fsync: bool,
    /// Rotate to an archive segment once an append would push the
    /// log past this many bytes. `0` disables rotation.
    pub max_bytes: u64,
}

impl Default for AuditConfig {
    fn default() -> AuditConfig {
        AuditConfig {
            fsync: true,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

/// One record as supplied by the caller. `seq`, `session`,
/// `prev_hash`, and `hash` are assigned by the log.
#[derive(Clone, Copy, Debug)]
pub struct AuditRecord<'a> {
    pub unix_time: i64,
    pub actor: &'a str,
    pub action: &'a str,
    /// Short outcome label, e.g. `completed` / `denied` / `failed`.
    pub outcome: &'a str,
    /// Human-readable detail. Must never contain file contents or
    /// secrets; for query-like input record its length only.
    pub detail: &'a str,
}

/// One entry as stored on disk (and returned by a successful
/// append), with the chain fields filled in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEntry {
    pub seq: u64,
    pub unix_time: i64,
    pub session: String,
    pub actor: String,
    pub action: String,
    pub outcome: String,
    pub detail: String,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

impl StoredEntry {
    pub fn hash_hex(&self) -> String {
        to_hex(&self.hash)
    }
    pub fn prev_hash_hex(&self) -> String {
        to_hex(&self.prev_hash)
    }
}

/// The externally-checkable head of a log: the last sequence number
/// and its entry hash. This is what the `.head` anchor file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub seq: u64,
    pub head: [u8; 32],
}

impl Anchor {
    pub fn head_hex(&self) -> String {
        to_hex(&self.head)
    }
}

/// Result of a successful [`verify_file`] / [`PersistentAuditLog::verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// Entries in the verified segment.
    pub entries: u64,
    /// Sequence number of the first entry (1, or higher for a
    /// rotated segment; 0 when the segment is empty).
    pub first_seq: u64,
    /// Sequence number of the last entry (0 when empty).
    pub head_seq: u64,
    pub head: [u8; 32],
    /// True when the segment starts with an `audit.rotate` genesis
    /// link to a prior segment instead of the zero genesis.
    pub rotated_segment: bool,
}

/// Every way opening, appending to, or verifying a log can fail.
/// Callers must surface these; nothing in this module swallows a
/// sink error.
#[derive(Debug)]
pub enum AuditError {
    Io {
        context: String,
        source: io::Error,
    },
    /// The log or anchor path is a symlink; following it would let
    /// a planted link redirect the trail. Refused outright.
    SymlinkRefused {
        path: PathBuf,
    },
    /// Another live handle (this process or another) holds the log.
    Locked {
        path: PathBuf,
    },
    /// Stored bytes do not parse, or the hash chain / sequence
    /// continuity is broken: an edit, deletion, or reorder.
    Corrupt {
        seq: Option<u64>,
        reason: String,
    },
    /// The anchor records entries the log no longer has: the tail
    /// was truncated (or the log was replaced with a shorter one).
    Truncated {
        anchor_seq: u64,
        log_seq: u64,
    },
    /// Log and anchor disagree about the head at the same seq, or
    /// the anchor is missing/malformed for a non-empty log.
    AnchorMismatch {
        reason: String,
    },
    /// The file changed size under this handle despite the lock
    /// (advisory locks do not stop a non-cooperating writer).
    ConcurrentModification {
        expected_bytes: u64,
        actual_bytes: u64,
    },
    /// A previous append failed partway; reopen to re-verify and
    /// recover before appending again.
    Poisoned {
        reason: String,
    },
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditError::Io { context, source } => write!(f, "{context}: {source}"),
            AuditError::SymlinkRefused { path } => {
                write!(f, "audit path is a symlink, refusing: {}", path.display())
            }
            AuditError::Locked { path } => {
                write!(f, "audit log already open elsewhere: {}", path.display())
            }
            AuditError::Corrupt { seq, reason } => match seq {
                Some(seq) => write!(f, "audit log corrupt at seq {seq}: {reason}"),
                None => write!(f, "audit log corrupt: {reason}"),
            },
            AuditError::Truncated {
                anchor_seq,
                log_seq,
            } => write!(
                f,
                "audit log truncated: anchor records seq {anchor_seq}, log ends at seq {log_seq}"
            ),
            AuditError::AnchorMismatch { reason } => {
                write!(f, "audit anchor mismatch: {reason}")
            }
            AuditError::ConcurrentModification {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "audit log changed under this handle: expected {expected_bytes} bytes, found {actual_bytes}"
            ),
            AuditError::Poisoned { reason } => {
                write!(f, "audit log handle poisoned by earlier failure ({reason}); reopen to recover")
            }
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AuditError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type AuditResult<T> = Result<T, AuditError>;

fn io_err(context: impl Into<String>) -> impl Fn(io::Error) -> AuditError {
    let context = context.into();
    move |source| AuditError::Io {
        context: context.clone(),
        source,
    }
}

// ------------------------------------------------------------ encoding

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0xf) as usize] as char);
    }
    out
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

fn hash_from_hex(s: &str) -> Option<[u8; 32]> {
    from_hex(s)?.try_into().ok()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Format/bidi characters are escaped so the stored
            // line a human reviews cannot reorder or hide text.
            c if (c as u32) < 0x20
                || (c as u32 & 0xffff) >= 0xfffe
                || matches!(
                    c,
                    '\u{007f}' | '\u{00ad}'
                        | '\u{034f}'
                        | '\u{061c}'
                        | '\u{115f}'
                        | '\u{1160}'
                        | '\u{17b4}'
                        | '\u{17b5}'
                        | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{2800}'
                        | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}'
                        | '\u{feff}'
                        | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffc}'
                        | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}'
                        | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                ) =>
            {
                // Astral format chars need a surrogate pair:
                // a bare \u1bca0 would parse back as U+1BCA
                // plus '0', corrupting the stored field.
                let u = c as u32;
                if u > 0xffff {
                    let v = u - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                } else {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Truncate to at most `max` bytes on a char boundary, appending
/// the truncation marker (counted inside the cap).
fn cap_field(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let budget = max.saturating_sub(TRUNCATION_MARKER.len());
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{}", &s[..end], TRUNCATION_MARKER)
}

/// Canonical entry hash: SHA-256 over the domain separator, the
/// previous hash, fixed-width seq/time, and length-prefixed string
/// fields. Length prefixes make field boundaries unambiguous, so
/// no two distinct field tuples can collide by concatenation.
fn entry_hash(
    prev_hash: &[u8; 32],
    seq: u64,
    unix_time: i64,
    session: &str,
    actor: &str,
    action: &str,
    outcome: &str,
    detail: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(HASH_DOMAIN);
    h.update(prev_hash);
    h.update(&seq.to_be_bytes());
    h.update(&unix_time.to_be_bytes());
    for field in [session, actor, action, outcome, detail] {
        h.update(&(field.len() as u32).to_be_bytes());
        h.update(field.as_bytes());
    }
    h.finalize()
}

fn entry_to_line(e: &StoredEntry) -> String {
    format!(
        "{{\"v\":{},\"seq\":{},\"ts\":{},\"session\":\"{}\",\"actor\":\"{}\",\"action\":\"{}\",\"outcome\":\"{}\",\"detail\":\"{}\",\"prev\":\"{}\",\"hash\":\"{}\"}}\n",
        FORMAT_VERSION,
        e.seq,
        e.unix_time,
        json_escape(&e.session),
        json_escape(&e.actor),
        json_escape(&e.action),
        json_escape(&e.outcome),
        json_escape(&e.detail),
        to_hex(&e.prev_hash),
        to_hex(&e.hash),
    )
}

fn anchor_to_json(a: &Anchor) -> String {
    format!(
        "{{\"v\":{},\"seq\":{},\"head\":\"{}\"}}\n",
        FORMAT_VERSION,
        a.seq,
        to_hex(&a.head)
    )
}

// ------------------------------------------------------------ parsing
//
// A strict parser for the flat JSON objects this module writes
// (string and integer values only). Anything else is corruption,
// including legacy pre-chain JSON lines from older sinks.

enum JsonValue {
    Str(String),
    Int(i64),
}

fn parse_flat_object(line: &str) -> Option<Vec<(String, JsonValue)>> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\r' | b'\n') {
            *i += 1;
        }
    };
    fn parse_string(bytes: &[u8], i: &mut usize) -> Option<String> {
        if bytes.get(*i) != Some(&b'"') {
            return None;
        }
        *i += 1;
        let mut out = String::new();
        loop {
            let b = *bytes.get(*i)?;
            *i += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *bytes.get(*i)?;
                    *i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'u' => {
                            let hex = std::str::from_utf8(bytes.get(*i..*i + 4)?).ok()?;
                            let mut code = u32::from_str_radix(hex, 16).ok()?;
                            *i += 4;
                            // Combine a surrogate pair if present.
                            if (0xd800..0xdc00).contains(&code)
                                && bytes.get(*i..*i + 2) == Some(b"\\u".as_slice())
                            {
                                let hex2 = std::str::from_utf8(bytes.get(*i + 2..*i + 6)?).ok()?;
                                let low = u32::from_str_radix(hex2, 16).ok()?;
                                if (0xdc00..0xe000).contains(&low) {
                                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                    *i += 6;
                                }
                            }
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                _ => {
                    // Copy one UTF-8 scalar; reject raw control chars.
                    if b < 0x20 {
                        return None;
                    }
                    let start = *i - 1;
                    let width = if b < 0x80 {
                        1
                    } else if b >= 0xf0 {
                        4
                    } else if b >= 0xe0 {
                        3
                    } else {
                        2
                    };
                    let s = std::str::from_utf8(bytes.get(start..start + width)?).ok()?;
                    out.push_str(s);
                    *i = start + width;
                }
            }
        }
    }

    skip_ws(&mut i);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut fields = Vec::new();
    loop {
        skip_ws(&mut i);
        if bytes.get(i) == Some(&b'}') {
            i += 1;
            break;
        }
        let key = parse_string(bytes, &mut i)?;
        skip_ws(&mut i);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        skip_ws(&mut i);
        let value = if bytes.get(i) == Some(&b'"') {
            JsonValue::Str(parse_string(bytes, &mut i)?)
        } else {
            let start = i;
            if bytes.get(i) == Some(&b'-') {
                i += 1;
            }
            while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
                i += 1;
            }
            if i == start || (i == start + 1 && bytes[start] == b'-') {
                return None;
            }
            JsonValue::Int(line[start..i].parse().ok()?)
        };
        fields.push((key, value));
        skip_ws(&mut i);
        match bytes.get(i) {
            Some(&b',') => i += 1,
            Some(&b'}') => {
                i += 1;
                break;
            }
            _ => return None,
        }
    }
    skip_ws(&mut i);
    if i != bytes.len() {
        return None;
    }
    Some(fields)
}

fn field_str<'a>(fields: &'a [(String, JsonValue)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| match v {
            JsonValue::Str(s) => Some(s.as_str()),
            JsonValue::Int(_) => None,
        })
}

fn field_int(fields: &[(String, JsonValue)], key: &str) -> Option<i64> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| match v {
            JsonValue::Int(n) => Some(*n),
            JsonValue::Str(_) => None,
        })
}

/// Identity fields (actor/action/outcome) must be one visible
/// token sequence: no controls, no format/bidi characters
/// anywhere (a trailing zero-width char makes a second,
/// visually identical identity), no leading/trailing space.
fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.chars().any(|c| !c.is_whitespace())
        && !value.chars().any(|c| {
            c.is_control() || (c as u32 & 0xffff) >= 0xfffe
                || matches!(
                    c,
                    '\u{00ad}'
                        | '\u{034f}'
                        | '\u{061c}'
                        | '\u{115f}'
                        | '\u{1160}'
                        | '\u{17b4}'
                        | '\u{17b5}'
                        | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{2800}'
                        | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}'
                        | '\u{feff}'
                        | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffc}'
                        | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}'
                        | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                )
        })
}

fn parse_entry_line(line: &str) -> Option<StoredEntry> {
    let fields = parse_flat_object(line)?;
    if fields.len() != 10 {
        return None; // unknown or duplicate fields are not our format
    }
    if field_int(&fields, "v")? != FORMAT_VERSION as i64 {
        return None;
    }
    let seq = u64::try_from(field_int(&fields, "seq")?).ok()?;
    if seq == 0 {
        return None;
    }
    let entry = StoredEntry {
        seq,
        unix_time: field_int(&fields, "ts")?,
        session: field_str(&fields, "session")?.to_string(),
        actor: field_str(&fields, "actor")?.to_string(),
        action: field_str(&fields, "action")?.to_string(),
        outcome: field_str(&fields, "outcome")?.to_string(),
        detail: field_str(&fields, "detail")?.to_string(),
        prev_hash: hash_from_hex(field_str(&fields, "prev")?)?,
        hash: hash_from_hex(field_str(&fields, "hash")?)?,
    };
    // Stored-field caps are part of the format: a foreign writer
    // must not store oversized fields the genuine writer caps.
    if entry.session.len() > 64
        || entry.actor.len() > MAX_ACTOR_BYTES
        || entry.action.len() > MAX_ACTION_BYTES
        || entry.outcome.len() > MAX_OUTCOME_BYTES
        || entry.detail.len() > MAX_DETAIL_BYTES
    {
        return None;
    }
    // Stored identity coherence: the genuine writer only emits
    // a 32-hex session, valid identity fields, and a
    // non-negative timestamp.
    if entry.session.len() != 32
        || !entry
            .session
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !valid_identity(&entry.actor)
        || !valid_identity(&entry.action)
        || !valid_identity(&entry.outcome)
        || entry.action.chars().any(|c| c.is_whitespace())
        || entry.outcome.chars().any(|c| c.is_whitespace())
        || entry.unix_time < 0
    {
        return None;
    }
    // Canonical form: the hash covers fields, not raw bytes, so
    // without this a line could be reformatted (key order,
    // spacing, escape spelling, leading-zero ints, uppercase
    // hex) without breaking verification. Genuine lines are
    // exactly entry_to_line's output.
    if entry_to_line(&entry).trim_end_matches('\n') != line {
        return None;
    }
    Some(entry)
}

fn parse_anchor(text: &str) -> Option<Anchor> {
    let fields = parse_flat_object(text.strip_suffix('\n').unwrap_or(text))?;
    if fields.len() != 3 {
        return None;
    }
    if field_int(&fields, "v")? != FORMAT_VERSION as i64 {
        return None;
    }
    let anchor = Anchor {
        seq: u64::try_from(field_int(&fields, "seq")?).ok()?,
        head: hash_from_hex(field_str(&fields, "head")?)?,
    };
    // Exact writer form (one trailing newline): padded or
    // newline-stripped anchors are second spellings.
    if anchor_to_json(&anchor) != text {
        return None;
    }
    Some(anchor)
}

/// Outcome of streaming a log segment. O(1) in the segment
/// size: only the first entry's genesis facts, the head, and
/// (when the caller named an anchor seq before scanning) the
/// hash of the entry the anchor names are retained. The
/// entries themselves are chain-verified as they pass and
/// then dropped, so verifying a segment never holds it, or
/// its parsed entries, in memory.
struct Scan {
    /// Complete, chain-verified entries seen.
    entries: u64,
    first_seq: u64,
    first_is_rotate: bool,
    first_prev_hash: [u8; 32],
    head_seq: u64,
    head: [u8; 32],
    /// Hash of the entry at the anchor seq the caller asked
    /// about, if that entry is in this segment.
    anchor_entry_hash: Option<[u8; 32]>,
    /// Bytes covered by complete, newline-terminated lines.
    complete_bytes: u64,
    /// Total bytes read, torn tail included.
    total_bytes: u64,
    /// A trailing partial/unparseable chunk follows the complete
    /// lines (torn write or tampering; the anchor decides which).
    torn_tail: bool,
    /// Bytes in that trailing chunk when `torn_tail`, else 0.
    torn_bytes: u64,
}

impl Scan {
    fn is_empty(&self) -> bool {
        self.entries == 0
    }
}

/// Stream-parse and chain-verify a log segment from `reader`
/// in bounded memory: one stored line (capped at
/// [`MAX_STORED_LINE_BYTES`], cap+1 proof) plus O(1) chain
/// state, however large the segment. A trailing chunk that is
/// not a complete newline-terminated parseable line is
/// reported as a torn tail rather than corruption; every
/// complete line must parse and chain correctly. An oversized
/// stored line is corruption outright: no genuine torn append
/// (a prefix of one capped line) or complete entry approaches
/// the cap, so refusing it whole cannot discard a crash tail
/// open could have recovered. `max_total_bytes`, when set, is
/// proven from bytes actually read, so a file that grows past
/// the limit mid-scan is refused, never partially accepted.
fn scan_reader(
    reader: impl Read,
    anchor_seq: Option<u64>,
    max_total_bytes: Option<u64>,
) -> AuditResult<Scan> {
    let mut reader = BufReader::with_capacity(8 * 1024, reader);
    let mut scan = Scan {
        entries: 0,
        first_seq: 0,
        first_is_rotate: false,
        first_prev_hash: [0u8; 32],
        head_seq: 0,
        head: [0u8; 32],
        anchor_entry_hash: None,
        complete_bytes: 0,
        total_bytes: 0,
        torn_tail: false,
        torn_bytes: 0,
    };
    let mut prev: Option<(u64, [u8; 32])> = None;
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        // cap+1: read at most one byte past the stored-line
        // limit so an oversized line is proven from bytes
        // actually read without ever holding it whole.
        let read = (&mut reader)
            .take((MAX_STORED_LINE_BYTES as u64).saturating_add(1))
            .read_until(b'\n', &mut line)
            .map_err(io_err("read audit log"))?;
        if read == 0 {
            break;
        }
        scan.total_bytes += read as u64;
        if let Some(limit) = max_total_bytes {
            if scan.total_bytes > limit {
                return Err(AuditError::Corrupt {
                    seq: (scan.entries > 0).then_some(scan.head_seq.saturating_add(1)),
                    reason: format!(
                        "audit log exceeds the {limit}-byte verification limit; \
                         refusing it whole rather than accepting a partial trail"
                    ),
                });
            }
        }
        if line.len() > MAX_STORED_LINE_BYTES {
            return Err(AuditError::Corrupt {
                seq: (scan.entries > 0).then_some(scan.head_seq.saturating_add(1)),
                reason: format!(
                    "stored line exceeds the {MAX_STORED_LINE_BYTES}-byte \
                     stored-line limit; refusing it whole rather than \
                     reading it entire or accepting a partial trail"
                ),
            });
        }
        if !line.ends_with(b"\n") {
            // No newline within the cap means EOF: a trailing
            // partial chunk, torn even if it happens to parse.
            scan.torn_tail = true;
            scan.torn_bytes = read as u64;
            break;
        }
        let parsed = std::str::from_utf8(&line[..line.len() - 1])
            .ok()
            .and_then(parse_entry_line);
        match parsed {
            Some(entry) => {
                verify_chain_link(prev, &entry)?;
                if scan.entries == 0 {
                    scan.first_seq = entry.seq;
                    scan.first_is_rotate = entry.action == ROTATE_ACTION;
                    scan.first_prev_hash = entry.prev_hash;
                }
                if anchor_seq == Some(entry.seq) {
                    scan.anchor_entry_hash = Some(entry.hash);
                }
                prev = Some((entry.seq, entry.hash));
                scan.entries += 1;
                scan.head_seq = entry.seq;
                scan.head = entry.hash;
                scan.complete_bytes = scan.total_bytes;
            }
            None => {
                // Complete-looking line that does not parse.
                // At the very tail it could be a torn write that
                // happened to include the newline, or tampering;
                // the anchor check in the caller distinguishes
                // them. Anywhere else it is corruption.
                let at_eof = reader
                    .fill_buf()
                    .map_err(io_err("read audit log"))?
                    .is_empty();
                if at_eof {
                    scan.torn_tail = true;
                    scan.torn_bytes = read as u64;
                    break;
                }
                return Err(AuditError::Corrupt {
                    seq: (scan.entries > 0).then_some(scan.head_seq.saturating_add(1)),
                    reason: "unparseable entry (edited, or a legacy pre-chain audit line; \
                             move the old file aside to start a chained log)"
                        .to_string(),
                });
            }
        }
    }
    Ok(scan)
}

/// Check one entry against its predecessor (or the segment genesis
/// rules for the first entry).
fn verify_chain_link(prev: Option<(u64, [u8; 32])>, entry: &StoredEntry) -> AuditResult<()> {
    let corrupt = |reason: &str| AuditError::Corrupt {
        seq: Some(entry.seq),
        reason: reason.to_string(),
    };
    match prev {
        None => {
            if entry.action == ROTATE_ACTION {
                // Rotated segment: prev_hash links to the prior
                // segment's head, named exactly in the detail.
                if entry.seq == 1
                    || entry.prev_hash == [0u8; 32]
                    || entry.actor != "crabby-audit"
                    || entry.outcome != "completed"
                    || entry.detail
                        != format!(
                            "prior_seq={} prior_head={}",
                            entry.seq - 1,
                            to_hex(&entry.prev_hash)
                        )
                {
                    return Err(corrupt("incoherent rotation genesis"));
                }
            } else if entry.seq != 1 || entry.prev_hash != [0u8; 32] {
                return Err(corrupt(
                    "first entry is neither the zero genesis (seq 1) nor a rotation link; \
                     head of log may have been deleted",
                ));
            }
        }
        Some((prev_seq, prev_hash)) => {
            if entry.action == ROTATE_ACTION {
                return Err(corrupt("rotation action outside segment genesis"));
            }
            if prev_seq.checked_add(1) != Some(entry.seq) {
                return Err(corrupt(&format!(
                    "sequence discontinuity after {prev_seq}, found {} (entry deleted or reordered)",
                    entry.seq
                )));
            }
            if entry.prev_hash != prev_hash {
                return Err(corrupt(
                    "prev_hash does not match predecessor (entry edited, deleted, or reordered)",
                ));
            }
        }
    }
    let recomputed = entry_hash(
        &entry.prev_hash,
        entry.seq,
        entry.unix_time,
        &entry.session,
        &entry.actor,
        &entry.action,
        &entry.outcome,
        &entry.detail,
    );
    if recomputed != entry.hash {
        return Err(corrupt("entry hash mismatch (entry was edited)"));
    }
    Ok(())
}

fn report_of(scan: &Scan) -> VerifyReport {
    VerifyReport {
        entries: scan.entries,
        first_seq: scan.first_seq,
        head_seq: scan.head_seq,
        head: scan.head,
        rotated_segment: scan.first_is_rotate,
    }
}

/// Cross-check a scanned segment against an anchor, if one is
/// supplied. `allow_anchor_behind` is for open-time crash
/// recovery and is bounded by [`MAX_ANCHOR_RECOVERY_LAG`]:
/// strict verification requires exact agreement, and recovery
/// may re-anchor at most the one entry a crash between log
/// fsync and anchor rename can leave unanchored. The scan
/// must have been told the anchor seq so it retained that
/// entry's hash (see [`scan_reader`]).
fn check_anchor(scan: &Scan, anchor: &Anchor, allow_anchor_behind: bool) -> AuditResult<()> {
    let head_seq = scan.head_seq;
    if anchor.seq > head_seq {
        return Err(AuditError::Truncated {
            anchor_seq: anchor.seq,
            log_seq: head_seq,
        });
    }
    // The recovery bound, enforced before any branch can wave a
    // behind anchor through (genesis and rotation included).
    // Without it, anyone able to append chain-valid entries to
    // the log alone — the hash has no secret — could have an
    // arbitrary forged tail re-anchored as trusted on next open.
    if head_seq - anchor.seq > MAX_ANCHOR_RECOVERY_LAG {
        return Err(AuditError::AnchorMismatch {
            reason: format!(
                "anchor is {} entries behind the log (anchor seq {}, log seq {}); \
                 recovery covers at most {MAX_ANCHOR_RECOVERY_LAG} unanchored entry, \
                 so this is entries appended without anchoring, not a crash window",
                head_seq - anchor.seq,
                anchor.seq,
                head_seq
            ),
        });
    }
    if anchor.seq == 0 {
        if anchor.head != [0u8; 32] {
            return Err(AuditError::AnchorMismatch {
                reason: "anchor seq 0 with a non-zero head".to_string(),
            });
        }
        if head_seq > 0 && !allow_anchor_behind {
            return Err(AuditError::AnchorMismatch {
                reason: format!("anchor is at genesis but log has {head_seq} entries"),
            });
        }
        return Ok(());
    }
    // Rotation crash window: the new segment is in place but the
    // anchor still names the prior segment's head, which the
    // rotation genesis commits to via prev_hash.
    if scan.first_is_rotate
        && scan.first_seq == anchor.seq.saturating_add(1)
        && scan.first_prev_hash == anchor.head
    {
        if allow_anchor_behind {
            return Ok(());
        }
        return Err(AuditError::AnchorMismatch {
            reason: format!(
                "anchor is behind the log (anchor seq {}, log seq {}): \
                 crash during rotation anchoring",
                anchor.seq, head_seq
            ),
        });
    }
    // Otherwise the entry the anchor names must be present in this
    // segment with that hash.
    match scan.anchor_entry_hash {
        Some(hash) if hash == anchor.head => {}
        Some(_) => {
            return Err(AuditError::AnchorMismatch {
                reason: format!("anchor head does not match log entry at seq {}", anchor.seq),
            });
        }
        None => {
            return Err(AuditError::AnchorMismatch {
                reason: format!(
                    "anchor names seq {} which is not in this segment ({}..={})",
                    anchor.seq, scan.first_seq, head_seq
                ),
            });
        }
    }
    if anchor.seq < head_seq && !allow_anchor_behind {
        return Err(AuditError::AnchorMismatch {
            reason: format!(
                "anchor is behind the log (anchor seq {}, log seq {}): \
                 crash before anchoring, or entries appended without anchoring",
                anchor.seq, head_seq
            ),
        });
    }
    Ok(())
}

// ------------------------------------------------------------ filesystem

/// The anchor path for a log path: `<log>.head` beside it.
pub fn anchor_path_for(log_path: &Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_os_string();
    name.push(".head");
    PathBuf::from(name)
}

fn lock_path_for(log_path: &Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Acquire the one-writer lock on a sidecar `<log>.lock` file.
/// Locking the data file itself is wrong on Windows: LockFileEx
/// byte-range locks block reads through other handles (error 33),
/// unlike advisory flock. The sidecar is never read or renamed.
fn acquire_lock_file(log_path: &Path) -> AuditResult<File> {
    let lock_path = lock_path_for(log_path);
    refuse_symlink(&lock_path)?;
    refuse_non_regular(&lock_path, "audit lock")?;
    let mut opts = secure_options();
    opts.read(true).write(true).create(true);
    let file = opts
        .open(&lock_path)
        .map_err(io_err(format!("open audit lock {}", lock_path.display())))?;
    // Re-check on the opened handle: a FIFO swapped in after
    // the pre-check opened without blocking (O_NONBLOCK) and
    // must be refused here, not locked or read.
    if !file
        .metadata()
        .map_err(io_err(format!("stat {}", lock_path.display())))?
        .is_file()
    {
        return Err(not_regular(&lock_path, "audit lock"));
    }
    lock_exclusive(&file, log_path)?;
    Ok(file)
}

fn staging_path_for(log_path: &Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_os_string();
    name.push(".new");
    PathBuf::from(name)
}

/// Refuse if `path` exists as a symlink. Missing is fine.
fn refuse_symlink(path: &Path) -> AuditResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AuditError::SymlinkRefused {
            path: path.to_path_buf(),
        }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(format!("stat {}", path.display()))(e)),
    }
}

fn not_regular(path: &Path, what: &str) -> AuditError {
    AuditError::Io {
        context: format!("{what} {} is not a regular file, refusing", path.display()),
        source: io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"),
    }
}

/// Refuse if `path` exists and is not a regular file (FIFO,
/// device, directory, socket). Missing is fine; symlinks are
/// [`refuse_symlink`]'s job and also fail this check, so call
/// that first where the distinction matters. Opening a FIFO
/// for read would otherwise block until a writer appears.
fn refuse_non_regular(path: &Path, what: &str) -> AuditResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(not_regular(path, what)),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(format!("stat {}", path.display()))(e)),
    }
}

/// Open `path` read-only as a regular file, refusing symlinks
/// and non-regular files without ever blocking on one:
/// metadata pre-check, then `O_NOFOLLOW | O_NONBLOCK` on Unix
/// (via [`secure_options`]) closes the check-then-open race
/// for the final component, then an fstat re-check on the
/// opened handle. On Windows there is no std equivalent for
/// the flags, so the pre-check plus fstat is the documented
/// best effort, as elsewhere in this module.
fn open_regular_readonly(path: &Path, what: &str) -> AuditResult<File> {
    refuse_symlink(path)?;
    refuse_non_regular(path, what)?;
    let mut opts = secure_options();
    opts.read(true);
    let file = opts.open(path).map_err(|e| {
        // A symlink swapped in after the pre-check fails the
        // O_NOFOLLOW open; report it as the refusal it is.
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            AuditError::SymlinkRefused {
                path: path.to_path_buf(),
            }
        } else {
            io_err(format!("read {}", path.display()))(e)
        }
    })?;
    if !file
        .metadata()
        .map_err(io_err(format!("stat {}", path.display())))?
        .is_file()
    {
        return Err(not_regular(path, what));
    }
    Ok(file)
}

/// Take the advisory exclusive lock, mapping contention to
/// [`AuditError::Locked`].
fn lock_exclusive(file: &File, path: &Path) -> AuditResult<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(fs::TryLockError::WouldBlock) => Err(AuditError::Locked {
            path: path.to_path_buf(),
        }),
        Err(fs::TryLockError::Error(e)) => {
            Err(io_err(format!("lock audit log {}", path.display()))(e))
        }
    }
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// OpenOptions with `0600` creation mode and
/// `O_NOFOLLOW | O_NONBLOCK` on Unix. The no-follow flag
/// closes the check-then-open race for the final component;
/// the non-block flag means a FIFO swapped in after a
/// pre-check opens (or fails) immediately instead of hanging
/// the caller, and the fstat re-check then refuses it. Both
/// are inert on regular files. On Windows there is no std
/// equivalent, so the `refuse_symlink` / `refuse_non_regular`
/// pre-checks are the (documented) best effort.
fn secure_options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        opts.custom_flags(0o400000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    }
    opts
}

/// Tighten an existing file to `0600` on Unix if it is wider.
fn tighten_perms(file: &File, path: &Path) -> AuditResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file
            .metadata()
            .map_err(io_err(format!("stat {}", path.display())))?;
        if meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(io_err(format!("chmod 0600 {}", path.display())))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (file, path);
    Ok(())
}

/// fsync a directory so a rename/creation inside it is durable.
/// Unix only; Windows has no std equivalent (documented limit).
fn sync_dir(dir: &Path) -> AuditResult<()> {
    #[cfg(unix)]
    {
        let d = File::open(dir).map_err(io_err(format!("open dir {}", dir.display())))?;
        d.sync_all()
            .map_err(io_err(format!("fsync dir {}", dir.display())))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn parent_dir(path: &Path) -> AuditResult<PathBuf> {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => Ok(p.to_path_buf()),
        _ => std::env::current_dir().map_err(io_err("current dir")),
    }
}

/// Atomically replace the anchor file: write a fresh `0600` temp
/// file in the same directory, fsync it, rename over the anchor,
/// fsync the directory. A symlinked anchor is refused first
/// (rename would replace the link itself on Unix, but refusing is
/// the clearer signal that something planted it).
fn write_anchor(anchor_path: &Path, anchor: &Anchor, fsync: bool) -> AuditResult<()> {
    refuse_symlink(anchor_path)?;
    // Rename would silently replace a planted FIFO/device;
    // refuse it as the signal it is, like a symlinked anchor.
    refuse_non_regular(anchor_path, "audit anchor")?;
    let dir = parent_dir(anchor_path)?;
    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".crabby-audit-head-{}-{}-{}.tmp",
        std::process::id(),
        anchor.seq,
        TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let _ = fs::remove_file(&tmp); // stale temp from a crashed write
    let mut opts = secure_options();
    opts.write(true).create_new(true);
    let mut f = opts
        .open(&tmp)
        .map_err(io_err(format!("create anchor temp {}", tmp.display())))?;
    let write_result = (|| -> AuditResult<()> {
        f.write_all(anchor_to_json(anchor).as_bytes())
            .map_err(io_err("write anchor"))?;
        if fsync {
            f.sync_all().map_err(io_err("fsync anchor"))?;
        }
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, anchor_path).map_err(io_err(format!(
        "rename anchor into {}",
        anchor_path.display()
    )))?;
    if fsync {
        sync_dir(&dir)?;
    }
    Ok(())
}

/// Read and parse the anchor, bounded: regular file only
/// (never a symlink, FIFO, device, or directory, and never
/// blocking on one) and at most [`MAX_ANCHOR_BYTES`], checked
/// from metadata and again from bytes actually read, so a
/// planted huge or swapped-in anchor is refused rather than
/// read whole. Missing is `None`; the caller decides whether
/// the segment may legitimately have no anchor.
fn read_anchor(anchor_path: &Path) -> AuditResult<Option<Anchor>> {
    refuse_symlink(anchor_path)?;
    match fs::symlink_metadata(anchor_path) {
        Ok(meta) if !meta.is_file() => {
            return Err(AuditError::AnchorMismatch {
                reason: format!(
                    "anchor {} is not a regular file, refusing",
                    anchor_path.display()
                ),
            });
        }
        Ok(meta) if meta.len() > MAX_ANCHOR_BYTES => {
            return Err(AuditError::AnchorMismatch {
                reason: format!(
                    "anchor {} is {} bytes, exceeds the {MAX_ANCHOR_BYTES}-byte \
                     limit for an anchor, refusing",
                    anchor_path.display(),
                    meta.len()
                ),
            });
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(format!("stat {}", anchor_path.display()))(e)),
    }
    let file = match open_regular_readonly(anchor_path, "audit anchor") {
        Ok(f) => f,
        // Deleted between the metadata check and the open:
        // same as missing, the caller decides.
        Err(AuditError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let mut raw = Vec::new();
    file.take(MAX_ANCHOR_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(io_err(format!("read anchor {}", anchor_path.display())))?;
    if raw.len() as u64 > MAX_ANCHOR_BYTES {
        return Err(AuditError::AnchorMismatch {
            reason: format!(
                "anchor {} exceeds the {MAX_ANCHOR_BYTES}-byte limit for an \
                 anchor, refusing",
                anchor_path.display()
            ),
        });
    }
    let text = std::str::from_utf8(&raw).map_err(|_| AuditError::AnchorMismatch {
        reason: format!("anchor file is malformed: {}", anchor_path.display()),
    })?;
    match parse_anchor(text) {
        Some(a) => Ok(Some(a)),
        None => Err(AuditError::AnchorMismatch {
            reason: format!("anchor file is malformed: {}", anchor_path.display()),
        }),
    }
}

fn new_session_id() -> String {
    let mut raw = [0u8; 16];
    if crate::tls::fill_random(&mut raw).is_ok() {
        return to_hex(&raw);
    }
    // Session ids only need to distinguish processes in the trail,
    // not to be secret; fall back to pid + time if the OS RNG is
    // unavailable rather than failing the audit open.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{}:{nanos}", std::process::id());
    to_hex(&crate::crypto::sha256(seed.as_bytes())[..16])
}

// ------------------------------------------------------------ the log

/// An open persistent audit log. Holds an advisory exclusive lock
/// for its lifetime; drop releases it. Not `Sync`: serialize
/// appends through one handle (hosts already serialize calls).
pub struct PersistentAuditLog {
    path: PathBuf,
    anchor_path: PathBuf,
    file: File,
    /// Held for the handle lifetime; drop releases the lock.
    _lock_file: File,
    config: AuditConfig,
    session: String,
    /// Seq of the last entry (0 = empty log).
    seq: u64,
    head: [u8; 32],
    /// Current file size, tracked to detect foreign writes.
    bytes: u64,
    /// Set when open truncated a torn, unanchored tail (crash
    /// mid-append). Surfaced so hosts can log the recovery.
    recovered_torn_tail: bool,
    poisoned: Option<String>,
}

impl PersistentAuditLog {
    /// Open (creating if needed) the log at `path`, verifying the
    /// full chain and the `<path>.head` anchor before returning.
    /// The parent directory must already exist; hosts choose a
    /// location outside any agent-writable root.
    pub fn open(path: impl Into<PathBuf>, config: AuditConfig) -> AuditResult<PersistentAuditLog> {
        let path = path.into();
        let anchor_path = anchor_path_for(&path);
        let dir = parent_dir(&path)?;
        if !dir.is_dir() {
            return Err(AuditError::Io {
                context: format!("audit log parent does not exist: {}", dir.display()),
                source: io::Error::new(io::ErrorKind::NotFound, "parent directory missing"),
            });
        }
        // The final component is O_NOFOLLOW, but a symlinked
        // immediate parent would silently redirect the log,
        // anchor, and lock into another directory. Refuse
        // that component only: a real parent under a symlinked
        // ancestor (the macOS /tmp shape) still opens.
        refuse_symlink(&dir)?;
        refuse_symlink(&path)?;
        refuse_symlink(&anchor_path)?;
        refuse_non_regular(&path, "audit log")?;
        // One live writer per log, claimed before any recovery or
        // mutation. Cooperating handles serialize by refusal;
        // append() also checks file size so a non-cooperating
        // writer is detected, not silently merged.
        let lock_file = acquire_lock_file(&path)?;
        Self::recover_rotation_staging(&path, &anchor_path)?;

        // Create-or-open. create_new first so a fresh log is born
        // 0600 with no window; fall back to opening the existing
        // file (still O_NOFOLLOW on Unix).
        let mut create_opts = secure_options();
        create_opts.read(true).write(true).create_new(true);
        let (mut file, created) = match create_opts.open(&path) {
            Ok(f) => (f, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let mut opts = secure_options();
                opts.read(true).write(true);
                let f = opts
                    .open(&path)
                    .map_err(io_err(format!("open audit log {}", path.display())))?;
                (f, false)
            }
            Err(e) => return Err(io_err(format!("create audit log {}", path.display()))(e)),
        };
        // Fstat re-check on the opened handle: a non-regular
        // file swapped in after the pre-check opened without
        // blocking (O_NONBLOCK) and is refused here, never read.
        if !file
            .metadata()
            .map_err(io_err(format!("stat {}", path.display())))?
            .is_file()
        {
            return Err(not_regular(&path, "audit log"));
        }
        tighten_perms(&file, &path)?;
        if created && config.fsync {
            sync_dir(&dir)?;
        }

        // Anchor first (bounded read) so the streaming scan
        // knows which entry's hash to retain for the anchor
        // cross-check; the scan itself is O(1) memory however
        // large the segment, with no total cap: a segment
        // written under a larger rotation cap, or with rotation
        // disabled, must still reopen and verify.
        let anchor = read_anchor(&anchor_path)?;
        file.seek(SeekFrom::Start(0))
            .map_err(io_err("seek audit log"))?;
        let scan = scan_reader(&mut file, anchor.as_ref().map(|a| a.seq), None)?;

        let mut recovered_torn_tail = false;
        let mut bytes = scan.total_bytes;
        match (&anchor, scan.is_empty()) {
            (None, true) if scan.torn_tail => {
                // Foreign bytes with no anchor and no entries are
                // not a fresh log: anchoring genesis over them
                // would strand them ahead of the first entry.
                return Err(AuditError::Corrupt {
                    seq: None,
                    reason: "unparseable bytes in an unanchored empty audit log".to_string(),
                });
            }
            (None, true) => {
                // Fresh log: anchor the genesis so later truncation
                // to empty is detectable from the start.
                write_anchor(
                    &anchor_path,
                    &Anchor {
                        seq: 0,
                        head: [0u8; 32],
                    },
                    config.fsync,
                )?;
            }
            (None, false) => {
                return Err(AuditError::AnchorMismatch {
                    reason: format!(
                        "anchor file missing for non-empty log {} (deleted, or log copied \
                         without its .head); refusing to trust or extend it",
                        path.display()
                    ),
                });
            }
            (Some(anchor), _) => {
                if scan.torn_tail {
                    // A torn tail is recoverable only if the anchor
                    // does not cover it: the append never completed,
                    // so nothing anchored is being discarded. It
                    // must also be no larger than one stored line
                    // could be; a longer tail is foreign bytes and
                    // truncating it would silently discard them.
                    if scan.torn_bytes > MAX_TORN_TAIL_BYTES {
                        return Err(AuditError::Corrupt {
                            seq: Some(scan.head_seq.saturating_add(1)),
                            reason: format!(
                                "unparseable tail is {} bytes, larger than one \
                                 torn audit entry can be ({MAX_TORN_TAIL_BYTES}); \
                                 refusing to discard it",
                                scan.torn_bytes
                            ),
                        });
                    }
                    let complete_seq = scan.head_seq;
                    if anchor.seq < complete_seq {
                        // Torn tail *and* an unanchored complete
                        // entry cannot both come from this writer:
                        // an append either tears (anchor still at
                        // the prior head, lag 0) or completes and
                        // crashes before anchoring (lag 1, no torn
                        // bytes); a failed anchor write poisons the
                        // handle, so no later append can tear on
                        // top. The combination is a foreign complete
                        // append plus foreign torn bytes — recovering
                        // would truncate one and re-anchor (legitimize)
                        // the other. Refuse, leaving both untouched.
                        return Err(AuditError::AnchorMismatch {
                            reason: format!(
                                "anchor is behind the log (anchor seq {}, log seq                                  {complete_seq}) and a torn tail follows; no single                                  crash produces both, so this is not a recoverable                                  crash window",
                                anchor.seq
                            ),
                        });
                    }
                    if anchor.seq > complete_seq {
                        return Err(AuditError::Corrupt {
                            seq: Some(complete_seq.saturating_add(1)),
                            reason: "anchored entry is torn/unparseable".to_string(),
                        });
                    }
                    check_anchor(&scan, anchor, true)?;
                    file.set_len(scan.complete_bytes)
                        .map_err(io_err("truncate torn audit tail"))?;
                    if config.fsync {
                        file.sync_all().map_err(io_err("fsync audit log"))?;
                    }
                    bytes = scan.complete_bytes;
                    recovered_torn_tail = true;
                } else {
                    // Anchor-behind is the crash-between-append-and-
                    // anchor window: chain-valid, recover by
                    // re-anchoring below. Anchor-ahead is
                    // truncation and errors inside check_anchor.
                    check_anchor(&scan, anchor, true)?;
                }
                if anchor.seq < scan.head_seq {
                    write_anchor(
                        &anchor_path,
                        &Anchor {
                            seq: scan.head_seq,
                            head: scan.head,
                        },
                        config.fsync,
                    )?;
                }
            }
        }

        let (seq, head) = (scan.head_seq, scan.head);
        Ok(PersistentAuditLog {
            path,
            anchor_path,
            file,
            _lock_file: lock_file,
            config,
            session: new_session_id(),
            seq,
            head,
            bytes,
            recovered_torn_tail,
            poisoned: None,
        })
    }

    /// Rotation staging recovery. Rotation writes the next segment
    /// to `<log>.new`, renames `<log>` to its archive, then renames
    /// `<log>.new` into place. A crash can leave:
    /// - staging beside an intact log: the rotation never
    ///   committed; discard the staging file.
    /// - staging with no log: the archive rename committed but the
    ///   staging rename did not; move staging into place (its
    ///   genesis link is verified by the normal open path).
    fn recover_rotation_staging(path: &Path, anchor_path: &Path) -> AuditResult<()> {
        let staging = staging_path_for(path);
        if !exists(&staging) {
            return Ok(());
        }
        refuse_symlink(&staging)?;
        refuse_non_regular(&staging, "audit rotation staging")?;
        if exists(path) {
            fs::remove_file(&staging).map_err(io_err(format!(
                "discard stale rotation staging {}",
                staging.display()
            )))?;
        } else if exists(anchor_path) {
            fs::rename(&staging, path).map_err(io_err(format!(
                "recover rotation staging into {}",
                path.display()
            )))?;
        } else {
            // No log and no anchor: nothing was ever anchored;
            // staging alone is not a trail. Discard it.
            fs::remove_file(&staging).map_err(io_err(format!(
                "discard orphan rotation staging {}",
                staging.display()
            )))?;
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn anchor_path(&self) -> &Path {
        &self.anchor_path
    }
    pub fn session(&self) -> &str {
        &self.session
    }
    /// Current anchored head (last seq + entry hash).
    pub fn head(&self) -> Anchor {
        Anchor {
            seq: self.seq,
            head: self.head,
        }
    }
    pub fn recovered_torn_tail(&self) -> bool {
        self.recovered_torn_tail
    }
    /// Why this handle is poisoned, if a previous append failed.
    pub fn poisoned_reason(&self) -> Option<&str> {
        self.poisoned.as_deref()
    }

    /// Append one record: assign seq/session, chain, write, fsync
    /// (per config), then atomically move the anchor. The entry is
    /// durable and anchored before this returns `Ok`. Any failure
    /// is returned and poisons the handle.
    pub fn append(&mut self, record: AuditRecord<'_>) -> AuditResult<StoredEntry> {
        // Identity fields must name someone/something visibly
        // and unambiguously; overlong identity fields refuse
        // instead of truncating into a colliding identity.
        // Reject before touching the log and without poisoning.
        for (field, value, max) in [
            ("actor", record.actor, MAX_ACTOR_BYTES),
            ("action", record.action, MAX_ACTION_BYTES),
            ("outcome", record.outcome, MAX_OUTCOME_BYTES),
        ] {
            if !valid_identity(value)
                || value.len() > max
                || (field != "actor" && value.chars().any(|c| c.is_whitespace()))
            {
                return Err(AuditError::Io {
                    context: format!("audit record {field} is not a valid identity"),
                    source: io::Error::new(io::ErrorKind::InvalidInput, "invalid audit field"),
                });
            }
        }
        if record.unix_time < 0 {
            return Err(AuditError::Io {
                context: "audit record unix_time must not be negative".to_string(),
                source: io::Error::new(io::ErrorKind::InvalidInput, "invalid audit time"),
            });
        }
        if record.action == ROTATE_ACTION {
            return Err(AuditError::Io {
                context: format!("audit action {ROTATE_ACTION} is reserved for rotation"),
                source: io::Error::new(io::ErrorKind::InvalidInput, "reserved audit action"),
            });
        }
        // Stored seq is an i64 in the JSON line; never append an
        // entry the next open could not parse back.
        if self.seq >= i64::MAX as u64 {
            return Err(AuditError::Corrupt {
                seq: Some(self.seq),
                reason: "audit sequence exhausted".to_string(),
            });
        }
        if let Some(reason) = &self.poisoned {
            return Err(AuditError::Poisoned {
                reason: reason.clone(),
            });
        }
        match self.append_inner(record) {
            Ok(entry) => Ok(entry),
            Err(e) => {
                self.poisoned = Some(e.to_string());
                Err(e)
            }
        }
    }

    fn append_inner(&mut self, record: AuditRecord<'_>) -> AuditResult<StoredEntry> {
        // Detect a non-cooperating writer before chaining onto a
        // head that is no longer the file's tail.
        let actual = self
            .file
            .metadata()
            .map_err(io_err("stat audit log"))?
            .len();
        if actual != self.bytes {
            return Err(AuditError::ConcurrentModification {
                expected_bytes: self.bytes,
                actual_bytes: actual,
            });
        }
        let next_seq = self.seq.checked_add(1).ok_or_else(|| AuditError::Corrupt {
            seq: Some(self.seq),
            reason: "audit sequence exhausted".to_string(),
        })?;
        let entry = self.build_entry(record, next_seq, self.head);
        let line = entry_to_line(&entry);
        if self.config.max_bytes > 0
            && self.bytes > 0
            && self.bytes + line.len() as u64 > self.config.max_bytes
        {
            self.rotate(record.unix_time)?;
            // Rotation consumed one seq for its genesis entry.
            let next_seq = self.seq.checked_add(1).ok_or_else(|| AuditError::Corrupt {
                seq: Some(self.seq),
                reason: "audit sequence exhausted".to_string(),
            })?;
            let entry = self.build_entry(record, next_seq, self.head);
            return self.write_entry(entry);
        }
        self.write_entry(entry)
    }

    fn build_entry(&self, record: AuditRecord<'_>, seq: u64, prev_hash: [u8; 32]) -> StoredEntry {
        let actor = cap_field(record.actor, MAX_ACTOR_BYTES);
        let action = cap_field(record.action, MAX_ACTION_BYTES);
        let outcome = cap_field(record.outcome, MAX_OUTCOME_BYTES);
        let detail = cap_field(record.detail, MAX_DETAIL_BYTES);
        let hash = entry_hash(
            &prev_hash,
            seq,
            record.unix_time,
            &self.session,
            &actor,
            &action,
            &outcome,
            &detail,
        );
        StoredEntry {
            seq,
            unix_time: record.unix_time,
            session: self.session.clone(),
            actor,
            action,
            outcome,
            detail,
            prev_hash,
            hash,
        }
    }

    fn write_entry(&mut self, entry: StoredEntry) -> AuditResult<StoredEntry> {
        let line = entry_to_line(&entry);
        // Not append-mode: Windows denies set_len (torn-tail
        // truncation) on append handles. The sidecar lock plus
        // the size check in append_inner make seek-to-end safe.
        self.file
            .seek(SeekFrom::End(0))
            .map_err(io_err("seek audit log end"))?;
        self.file
            .write_all(line.as_bytes())
            .map_err(io_err("append audit entry"))?;
        if self.config.fsync {
            self.file.sync_all().map_err(io_err("fsync audit log"))?;
        }
        // Anchor after the entry is durable. If this fails, the
        // entry is in the log but unanchored; the handle poisons
        // and reopen recovers by re-anchoring the valid chain.
        write_anchor(
            &self.anchor_path,
            &Anchor {
                seq: entry.seq,
                head: entry.hash,
            },
            self.config.fsync,
        )?;
        self.seq = entry.seq;
        self.head = entry.hash;
        self.bytes += line.len() as u64;
        Ok(entry)
    }

    /// Archive the current segment and start a new one whose first
    /// entry links to the prior head. Archives are named
    /// `<log>.<last_seq>.archive` (`.1`, `.2`, … on collision) and
    /// are never deleted by this module; retention is the
    /// operator's policy.
    fn rotate(&mut self, unix_time: i64) -> AuditResult<()> {
        let prior = self.head();
        let genesis_seq = prior
            .seq
            .checked_add(1)
            .ok_or_else(|| AuditError::Corrupt {
                seq: Some(prior.seq),
                reason: "audit sequence exhausted".to_string(),
            })?;
        let genesis = self.build_entry(
            AuditRecord {
                unix_time,
                actor: "crabby-audit",
                action: ROTATE_ACTION,
                outcome: "completed",
                detail: &format!("prior_seq={} prior_head={}", prior.seq, to_hex(&prior.head)),
            },
            genesis_seq,
            prior.head,
        );
        // Stage the new segment beside the log and make it durable
        // before either rename, so a crash leaves a recoverable
        // state (see recover_rotation_staging).
        let staging = staging_path_for(&self.path);
        refuse_symlink(&staging)?;
        let _ = fs::remove_file(&staging);
        let genesis_line = entry_to_line(&genesis);
        {
            let mut opts = secure_options();
            opts.write(true).create_new(true);
            let mut f = opts.open(&staging).map_err(io_err(format!(
                "create rotation staging {}",
                staging.display()
            )))?;
            f.write_all(genesis_line.as_bytes())
                .map_err(io_err("write rotation genesis"))?;
            if self.config.fsync {
                f.sync_all().map_err(io_err("fsync rotation staging"))?;
            }
        }
        let archive = self.archive_path(prior.seq);
        if self.config.fsync {
            self.file.sync_all().map_err(io_err("fsync audit log"))?;
        }
        // Close the data handle before renaming: Windows refuses
        // to rename a file with an open handle. The sidecar lock
        // stays held throughout, so no other writer can slip in.
        // Placeholder handle on the anchor, dropped below when the
        // new segment is opened (before write_anchor).
        let placeholder = open_regular_readonly(&self.anchor_path, "audit anchor")?;
        drop(std::mem::replace(&mut self.file, placeholder));
        fs::rename(&self.path, &archive).map_err(io_err(format!(
            "archive audit segment to {}",
            archive.display()
        )))?;
        fs::rename(&staging, &self.path).map_err(io_err(format!(
            "move new audit segment into {}",
            self.path.display()
        )))?;
        if self.config.fsync {
            sync_dir(&parent_dir(&self.path)?)?;
        }
        // Reopen the new segment (the sidecar lock was held
        // throughout; assigning drops the anchor placeholder).
        let mut opts = secure_options();
        opts.read(true).write(true);
        let file = opts.open(&self.path).map_err(io_err(format!(
            "open new audit segment {}",
            self.path.display()
        )))?;
        self.file = file;
        self.seq = genesis.seq;
        self.head = genesis.hash;
        self.bytes = genesis_line.len() as u64;
        write_anchor(
            &self.anchor_path,
            &Anchor {
                seq: genesis.seq,
                head: genesis.hash,
            },
            self.config.fsync,
        )?;
        Ok(())
    }

    fn archive_path(&self, last_seq: u64) -> PathBuf {
        let base = format!("{}.{}.archive", self.path.display(), last_seq);
        if !exists(Path::new(&base)) {
            return PathBuf::from(base);
        }
        for n in 1.. {
            let candidate = format!("{base}.{n}");
            if !exists(Path::new(&candidate)) {
                return PathBuf::from(candidate);
            }
        }
        unreachable!()
    }

    /// Re-read the log and anchor from disk and verify them
    /// strictly (anchor must match the head exactly). Detects
    /// edits/reorders/deletions (chain), tail truncation (anchor
    /// ahead), and unanchored appends (anchor behind).
    pub fn verify(&self) -> AuditResult<VerifyReport> {
        verify_file(&self.path, Some(&self.anchor_path))
    }
}

/// Verify a log segment on disk without opening it for append.
/// With `anchor_path`, the anchor must match the segment head
/// exactly; without one, only the internal chain is checked (the
/// mode for archived segments, whose head is committed by the next
/// segment's rotation genesis). A torn tail is corruption here:
/// strict verification never discards bytes.
///
/// Streaming: the segment is scanned line by line in bounded
/// memory (one capped stored line plus O(1) chain state),
/// however large it is, and the anchor read is bounded at
/// [`MAX_ANCHOR_BYTES`]. Symlinked or non-regular log/anchor
/// paths (FIFO, device, directory) are refused without
/// blocking. There is no total-size cap: verification work is
/// proportional to the segment, as hashing must be, and a
/// segment written under a large rotation cap (or none) still
/// verifies. Callers with a size policy of their own should
/// use [`verify_file_with_limit`] so the cap is enforced
/// inside the scan, not just by a pre-check the file could
/// outgrow before this reads it.
pub fn verify_file(log_path: &Path, anchor_path: Option<&Path>) -> AuditResult<VerifyReport> {
    verify_file_inner(log_path, anchor_path, None)
}

/// [`verify_file`] with a total-size cap: a segment larger
/// than `max_bytes` is refused whole, never partially
/// accepted. The cap is checked from metadata before reading
/// and again from bytes actually read, so a file that grows
/// past it mid-scan (or is swapped for a larger one after a
/// caller's own pre-check) is still refused.
pub fn verify_file_with_limit(
    log_path: &Path,
    anchor_path: Option<&Path>,
    max_bytes: u64,
) -> AuditResult<VerifyReport> {
    verify_file_inner(log_path, anchor_path, Some(max_bytes))
}

fn verify_file_inner(
    log_path: &Path,
    anchor_path: Option<&Path>,
    max_bytes: Option<u64>,
) -> AuditResult<VerifyReport> {
    // Anchor first (bounded read) so the streaming scan knows
    // which entry's hash to retain for the cross-check.
    let anchor = match anchor_path {
        Some(anchor_path) => read_anchor(anchor_path)?,
        None => None,
    };
    let file = open_regular_readonly(log_path, "audit log")?;
    if let Some(limit) = max_bytes {
        let len = file
            .metadata()
            .map_err(io_err(format!("stat {}", log_path.display())))?
            .len();
        if len > limit {
            return Err(AuditError::Corrupt {
                seq: None,
                reason: format!(
                    "audit log {} is {len} bytes, exceeds the {limit}-byte \
                     verification limit; refusing it whole rather than \
                     accepting a partial trail",
                    log_path.display()
                ),
            });
        }
    }
    let scan = scan_reader(file, anchor.as_ref().map(|a| a.seq), max_bytes)?;
    if scan.torn_tail {
        return Err(AuditError::Corrupt {
            seq: Some(scan.head_seq.saturating_add(1)),
            reason: "torn or unparseable tail".to_string(),
        });
    }
    if let Some(anchor_path) = anchor_path {
        match &anchor {
            Some(anchor) => check_anchor(&scan, anchor, false)?,
            // An explicitly named anchor that is missing never
            // verifies, even for an empty log: that state is
            // indistinguishable from truncation-to-empty plus
            // anchor deletion. (Chain-only archived-segment
            // checks pass `None` for the anchor path itself.)
            None => {
                return Err(AuditError::AnchorMismatch {
                    reason: format!("anchor file missing: {}", anchor_path.display()),
                });
            }
        }
    }
    Ok(report_of(&scan))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-audit-test-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn log(&self) -> PathBuf {
            self.0.join("audit.jsonl")
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn record<'a>(action: &'a str, detail: &'a str) -> AuditRecord<'a> {
        AuditRecord {
            unix_time: 1_700_000_000,
            actor: "tester",
            action,
            outcome: "completed",
            detail,
        }
    }

    fn open(path: &Path) -> PersistentAuditLog {
        PersistentAuditLog::open(path.to_path_buf(), AuditConfig::default()).unwrap()
    }

    #[test]
    fn append_reopen_seq_continuity_and_session_change() {
        let dir = TempDir::new("continuity");
        let path = dir.log();
        let session1;
        {
            let mut log = open(&path);
            session1 = log.session().to_string();
            let e1 = log.append(record("files.list", "a")).unwrap();
            let e2 = log.append(record("files.copy", "b")).unwrap();
            assert_eq!((e1.seq, e2.seq), (1, 2));
            assert_eq!(e1.prev_hash, [0u8; 32]);
            assert_eq!(e2.prev_hash, e1.hash);
            assert_eq!(log.head().seq, 2);
        }
        {
            let mut log = open(&path);
            assert_ne!(log.session(), session1, "new process, new session id");
            let e3 = log.append(record("files.trash", "c")).unwrap();
            assert_eq!(e3.seq, 3, "seq continues across sessions");
            let report = log.verify().unwrap();
            assert_eq!(report.entries, 3);
            assert_eq!(report.head_seq, 3);
            assert!(!report.rotated_segment);
        }
        // Anchor on disk names the head.
        let anchor = read_anchor(&anchor_path_for(&path)).unwrap().unwrap();
        assert_eq!(anchor.seq, 3);
    }

    #[test]
    fn tamper_edit_delete_reorder_truncate_detected() {
        let dir = TempDir::new("tamper");
        let path = dir.log();
        {
            let mut log = open(&path);
            for i in 0..4 {
                log.append(record("files.list", &format!("entry {i}")))
                    .unwrap();
            }
        }
        let original = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = original.lines().collect();
        let anchor = anchor_path_for(&path);

        // Edit a detail in place.
        let edited = original.replacen("entry 1", "entry X", 1);
        fs::write(&path, &edited).unwrap();
        assert!(matches!(
            verify_file(&path, Some(&anchor)),
            Err(AuditError::Corrupt { seq: Some(2), .. })
        ));
        assert!(PersistentAuditLog::open(&path, AuditConfig::default()).is_err());

        // Delete a middle entry.
        let deleted = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]);
        fs::write(&path, &deleted).unwrap();
        assert!(matches!(
            verify_file(&path, Some(&anchor)),
            Err(AuditError::Corrupt { .. })
        ));

        // Reorder two entries.
        let reordered = format!("{}\n{}\n{}\n{}\n", lines[0], lines[2], lines[1], lines[3]);
        fs::write(&path, &reordered).unwrap();
        assert!(matches!(
            verify_file(&path, Some(&anchor)),
            Err(AuditError::Corrupt { .. })
        ));

        // Truncate the tail: chain still valid, anchor catches it.
        let truncated = format!("{}\n{}\n", lines[0], lines[1]);
        fs::write(&path, &truncated).unwrap();
        assert!(
            verify_file(&path, None).is_ok(),
            "chain alone cannot see truncation"
        );
        assert!(matches!(
            verify_file(&path, Some(&anchor)),
            Err(AuditError::Truncated {
                anchor_seq: 4,
                log_seq: 2
            })
        ));
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::Truncated { .. })
        ));

        // Delete the anchor: refuse to trust the log.
        fs::write(&path, &original).unwrap();
        fs::remove_file(&anchor).unwrap();
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::AnchorMismatch { .. })
        ));
    }

    #[test]
    fn torn_tail_recovered_only_when_unanchored() {
        let dir = TempDir::new("torn");
        let path = dir.log();
        {
            let mut log = open(&path);
            log.append(record("a", "one")).unwrap();
            log.append(record("b", "two")).unwrap();
        }
        // Simulate a crash mid-append: partial third line, anchor
        // still at seq 2.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"v\":1,\"seq\":3,\"ts\":").unwrap();
        drop(f);
        {
            let mut log = open(&path);
            assert!(log.recovered_torn_tail());
            let e = log.append(record("c", "three")).unwrap();
            assert_eq!(e.seq, 3);
            log.verify().unwrap();
        }
        // But if the anchor covers the torn entry, it is corruption.
        let anchor = anchor_path_for(&path);
        let text = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.truncate(2);
        fs::write(
            &path,
            format!("{}\n{}\n{{\"v\":1,\"seq\":3", lines[0], lines[1]),
        )
        .unwrap();
        assert!(anchor.exists());
        let reopened = PersistentAuditLog::open(&path, AuditConfig::default());
        assert!(
            matches!(reopened, Err(AuditError::Corrupt { .. })),
            "expected Corrupt, got {:?}",
            reopened.map(|log| log.head())
        );
    }

    #[test]
    fn anchor_behind_recovers_by_reanchoring() {
        // Crash between log fsync and anchor rename.
        let dir = TempDir::new("behind");
        let path = dir.log();
        let first_head;
        {
            let mut log = open(&path);
            first_head = log.append(record("a", "one")).unwrap().hash;
            log.append(record("b", "two")).unwrap();
        }
        write_anchor(
            &anchor_path_for(&path),
            &Anchor {
                seq: 1,
                head: first_head,
            },
            true,
        )
        .unwrap();
        // Strict verify flags it; open recovers.
        assert!(matches!(
            verify_file(&path, Some(&anchor_path_for(&path))),
            Err(AuditError::AnchorMismatch { .. })
        ));
        let log = open(&path);
        assert_eq!(log.head().seq, 2);
        log.verify().unwrap();
    }

    #[test]
    fn anchor_behind_by_more_than_one_is_not_recovered() {
        // The crash window is one entry: append fsyncs, then the
        // anchor moves, and a failed anchor write poisons the
        // handle. A lag of two or more can only be entries
        // appended without anchoring (the chain hash is public,
        // so a foreign writer can forge chain-valid entries);
        // open must refuse instead of re-anchoring them as
        // trusted, and must leave the anchor untouched.
        let dir = TempDir::new("behind-bound");
        let path = dir.log();
        let first_head;
        {
            let mut log = open(&path);
            first_head = log.append(record("a", "one")).unwrap().hash;
            log.append(record("b", "two")).unwrap();
            log.append(record("c", "three")).unwrap();
        }
        write_anchor(
            &anchor_path_for(&path),
            &Anchor {
                seq: 1,
                head: first_head,
            },
            true,
        )
        .unwrap();
        match PersistentAuditLog::open(&path, AuditConfig::default()) {
            Err(AuditError::AnchorMismatch { reason }) => {
                assert!(reason.contains("2 entries behind"), "{reason}");
            }
            Err(e) => panic!("expected AnchorMismatch, got {e}"),
            Ok(_) => panic!("anchor lag of 2 must not recover"),
        }
        let anchor = read_anchor(&anchor_path_for(&path)).unwrap().unwrap();
        assert_eq!(anchor.seq, 1, "refused recovery must not move the anchor");

        // Same bound at genesis: an anchor still at seq 0 with
        // two entries in the log is not a first-append crash.
        write_anchor(
            &anchor_path_for(&path),
            &Anchor {
                seq: 0,
                head: [0u8; 32],
            },
            true,
        )
        .unwrap();
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::AnchorMismatch { .. })
        ));
    }

    #[test]
    fn torn_tail_plus_anchor_behind_is_not_recovered() {
        // Adversarial: a foreign writer appends one chain-valid
        // entry (anchor now behind by one, inside the crash
        // bound) and then torn bytes. Recovering would truncate
        // the torn bytes *and* re-anchor the forged entry,
        // legitimizing it. No single crash of this writer
        // produces both, so open must refuse and touch neither
        // the log nor the anchor.
        let dir = TempDir::new("torn-behind");
        let path = dir.log();
        let first_head;
        {
            let mut log = open(&path);
            first_head = log.append(record("a", "one")).unwrap().hash;
            log.append(record("b", "forged")).unwrap();
        }
        write_anchor(
            &anchor_path_for(&path),
            &Anchor {
                seq: 1,
                head: first_head,
            },
            true,
        )
        .unwrap();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"v\":1,\"seq\":3,\"ts\":").unwrap();
        drop(f);
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::AnchorMismatch { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), before, "log untouched");
        let anchor = read_anchor(&anchor_path_for(&path)).unwrap().unwrap();
        assert_eq!(anchor.seq, 1, "anchor must not legitimize the forged entry");
    }

    #[test]
    fn oversized_torn_tail_is_not_discarded() {
        // A torn append is a prefix of one capped stored line.
        // A tail far larger than that is foreign bytes; open
        // must refuse rather than silently truncate them away.
        let dir = TempDir::new("torn-oversized");
        let path = dir.log();
        {
            let mut log = open(&path);
            log.append(record("a", "one")).unwrap();
        }
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&vec![b'x'; (MAX_TORN_TAIL_BYTES + 1) as usize])
            .unwrap();
        drop(f);
        let before = fs::metadata(&path).unwrap().len();
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::Corrupt { .. })
        ));
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            before,
            "refused recovery must not truncate the log"
        );
    }

    #[cfg(unix)]
    #[test]
    fn proof60_open_refuses_symlinked_parent_dir() {
        use std::os::unix::fs::symlink;
        // The final component is O_NOFOLLOW, but a symlinked
        // immediate parent silently redirects the whole log
        // (and anchor/lock) into another directory.
        let dir = TempDir::new("parent-symlink");
        let real = dir.0.join("real");
        fs::create_dir_all(&real).unwrap();
        let link = dir.0.join("link");
        symlink(&real, &link).unwrap();
        let path = link.join("audit.jsonl");
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::SymlinkRefused { .. })
        ));
        assert!(!real.join("audit.jsonl").exists(), "nothing created");
        // A real parent under a symlinked ancestor (the macOS
        // /tmp shape) still opens: only the immediate parent
        // component is refused.
        let inner = link.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let mut log = open(&inner.join("audit.jsonl"));
        log.append(record("a", "one")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_refused_and_perms_0600() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = TempDir::new("symlink");
        let target = dir.0.join("elsewhere.jsonl");
        fs::write(&target, "").unwrap();
        let path = dir.log();
        symlink(&target, &path).unwrap();
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::SymlinkRefused { .. })
        ));
        fs::remove_file(&path).unwrap();

        // Fresh log + anchor are 0600 even under a permissive umask
        // expectation; a pre-existing wider file is tightened.
        {
            let mut log = open(&path);
            log.append(record("a", "one")).unwrap();
        }
        for p in [&path, &anchor_path_for(&path)] {
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} mode {mode:o}", p.display());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let _log = open(&path);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "existing wider perms tightened on open");

        // Symlinked anchor refused too.
        drop(_log);
        let anchor = anchor_path_for(&path);
        let saved = fs::read(&anchor).unwrap();
        fs::remove_file(&anchor).unwrap();
        symlink(&target, &anchor).unwrap();
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::SymlinkRefused { .. })
        ));
        fs::remove_file(&anchor).unwrap();
        fs::write(&anchor, saved).unwrap();
    }

    #[test]
    fn second_live_handle_refused() {
        let dir = TempDir::new("locked");
        let path = dir.log();
        let mut first = open(&path);
        first.append(record("a", "one")).unwrap();
        assert!(matches!(
            PersistentAuditLog::open(&path, AuditConfig::default()),
            Err(AuditError::Locked { .. })
        ));
        drop(first);
        // After release, reopening works and seq continues.
        let mut second = open(&path);
        assert_eq!(second.append(record("b", "two")).unwrap().seq, 2);
    }

    #[test]
    fn foreign_write_detected_and_poisons() {
        let dir = TempDir::new("foreign");
        let path = dir.log();
        let mut log = open(&path);
        log.append(record("a", "one")).unwrap();
        // A non-cooperating writer appends behind the lock's back.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"junk\n").unwrap();
        drop(f);
        assert!(matches!(
            log.append(record("b", "two")),
            Err(AuditError::ConcurrentModification { .. })
        ));
        assert!(matches!(
            log.append(record("b", "two")),
            Err(AuditError::Poisoned { .. })
        ));
        assert!(log.poisoned_reason().is_some());
    }

    #[test]
    fn rotation_archives_and_chain_continues() {
        let dir = TempDir::new("rotate");
        let path = dir.log();
        let config = AuditConfig {
            fsync: true,
            max_bytes: 900,
        };
        let mut seqs = Vec::new();
        {
            let mut log = PersistentAuditLog::open(&path, config).unwrap();
            for i in 0..12 {
                let e = log
                    .append(record("files.list", &format!("rotation filler {i}")))
                    .unwrap();
                seqs.push(e.seq);
            }
            log.verify().unwrap();
        }
        // Seqs strictly increase; rotation genesis entries consume
        // seqs too, so gaps in caller-visible seqs are expected but
        // the stored chain has none (verify above + below).
        assert!(seqs.windows(2).all(|w| w[1] > w[0]));
        let archives: Vec<PathBuf> = fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().contains(".archive"))
            .collect();
        assert!(!archives.is_empty(), "rotation produced an archive");
        for archive in &archives {
            let report = verify_file(archive, None).unwrap();
            assert!(report.entries > 0);
        }
        // Current segment is a rotated segment anchored exactly,
        // and reopening continues the sequence.
        let report = verify_file(&path, Some(&anchor_path_for(&path))).unwrap();
        assert!(report.rotated_segment);
        // Reopen without the tiny cap so this append does not
        // itself rotate (which would consume a genesis seq).
        let mut log = PersistentAuditLog::open(&path, AuditConfig::default()).unwrap();
        let next = log.append(record("after", "reopen")).unwrap();
        assert_eq!(next.seq, report.head_seq + 1);
        log.verify().unwrap();
    }

    #[test]
    fn legacy_unchained_line_rejected_with_guidance() {
        let dir = TempDir::new("legacy");
        let path = dir.log();
        fs::write(
            &path,
            "{\"seq\":1,\"unix_time\":1,\"actor\":\"a\",\"kind\":\"list\",\"paths\":[],\"outcome\":\"completed\",\"detail\":\"ok\"}\n{\"seq\":2,\"unix_time\":2,\"actor\":\"a\",\"kind\":\"list\",\"paths\":[],\"outcome\":\"completed\",\"detail\":\"ok\"}\n",
        )
        .unwrap();
        match PersistentAuditLog::open(&path, AuditConfig::default()) {
            Err(AuditError::Corrupt { reason, .. }) => {
                assert!(reason.contains("legacy"), "reason: {reason}");
            }
            Err(e) => panic!("expected Corrupt, got {e}"),
            Ok(_) => panic!("legacy log must not open"),
        }
    }

    #[test]
    fn field_caps_and_escaping_round_trip() {
        let dir = TempDir::new("caps");
        let path = dir.log();
        let long_detail = "x".repeat(5000);
        {
            let mut log = open(&path);
            let e = log
                .append(AuditRecord {
                    unix_time: 5,
                    actor: "a\"b\\c",
                    action: "files.search",
                    outcome: "completed",
                    detail: &long_detail,
                })
                .unwrap();
            assert!(e.detail.len() <= MAX_DETAIL_BYTES);
            assert!(e.detail.ends_with(TRUNCATION_MARKER));
            log.append(record("unicode", "héllo 🦀 \"quoted\""))
                .unwrap();
        }
        let log = open(&path);
        log.verify().unwrap();
        assert_eq!(log.head().seq, 2);
    }

    #[test]
    fn missing_parent_is_an_error_not_a_panic() {
        let dir = TempDir::new("parent");
        let path = dir.0.join("nope").join("audit.jsonl");
        assert!(PersistentAuditLog::open(&path, AuditConfig::default()).is_err());
    }
    #[test]
    fn rotation_crash_window_anchor_recovers() {
        // Crash after the new segment was renamed into place but
        // before the anchor moved: anchor still names the prior
        // segment head, which the rotation genesis commits to.
        let dir = TempDir::new("rotate-crash");
        let path = dir.log();
        let prior_head;
        {
            let mut log = open(&path);
            prior_head = log.append(record("a", "one")).unwrap().hash;
        }
        fs::rename(&path, dir.0.join("audit.jsonl.1.archive")).unwrap();
        let genesis = StoredEntry {
            seq: 2,
            unix_time: 1_700_000_100,
            session: "00".repeat(16),
            actor: "crabby-audit".into(),
            action: ROTATE_ACTION.into(),
            outcome: "completed".into(),
            detail: format!("prior_seq=1 prior_head={}", to_hex(&prior_head)),
            prev_hash: prior_head,
            hash: [0u8; 32],
        };
        let genesis = StoredEntry {
            hash: entry_hash(
                &genesis.prev_hash,
                genesis.seq,
                genesis.unix_time,
                &genesis.session,
                &genesis.actor,
                &genesis.action,
                &genesis.outcome,
                &genesis.detail,
            ),
            ..genesis
        };
        fs::write(&path, entry_to_line(&genesis)).unwrap();
        // Strict verify flags the behind anchor; open recovers.
        assert!(verify_file(&path, Some(&anchor_path_for(&path))).is_err());
        let mut log = open(&path);
        assert_eq!(log.head().seq, 2);
        assert_eq!(log.append(record("b", "two")).unwrap().seq, 3);
        log.verify().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn verify_and_open_refuse_fifo_without_blocking() {
        // Regression: verify_file used fs::read and open used
        // read_to_end on whatever the path named. A FIFO at the
        // log (or anchor) path blocked forever waiting for a
        // writer; a symlink was refused but other non-regular
        // files were followed into a hang / unbounded read.
        let dir = TempDir::new("fifo");
        let fifo = dir.0.join("fifo.jsonl");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available on unix test hosts");
        assert!(status.success());
        let err = verify_file(&fifo, None).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let err = match PersistentAuditLog::open(&fifo, AuditConfig::default()) {
            Ok(_) => panic!("FIFO log must not open"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("not a regular file"), "{err}");

        // FIFO anchor beside a genuine log: same refusal.
        let path = dir.log();
        {
            let mut log = open(&path);
            log.append(record("a", "one")).unwrap();
        }
        let anchor = anchor_path_for(&path);
        fs::remove_file(&anchor).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&anchor)
            .status()
            .expect("mkfifo available on unix test hosts");
        assert!(status.success());
        assert!(verify_file(&path, Some(&anchor)).is_err());
    }

    #[test]
    fn verify_refuses_directory_and_oversized_anchor() {
        let dir = TempDir::new("nonregular");
        let err = verify_file(&dir.0, None).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");

        // The anchor is one tiny JSON object. Padding it far past
        // any genuine size must be refused by bound, not read
        // whole and trimmed into acceptance.
        let path = dir.log();
        {
            let mut log = open(&path);
            log.append(record("a", "one")).unwrap();
        }
        let anchor = anchor_path_for(&path);
        let mut text = fs::read_to_string(&anchor).unwrap();
        text.push_str(&" ".repeat(64 * 1024));
        fs::write(&anchor, text).unwrap();
        assert!(matches!(
            verify_file(&path, Some(&anchor)),
            Err(AuditError::AnchorMismatch { .. })
        ));
    }

    #[test]
    fn verify_refuses_oversized_stored_line() {
        // A genuine stored line is bounded by the field caps
        // (well under 64 KiB even fully escaped). A longer line
        // is foreign bytes: refused whole from a bounded buffer,
        // never held entire or accepted as a partial trail.
        let dir = TempDir::new("bigline");
        let path = dir.log();
        let mut data = vec![b'x'; 1024 * 1024];
        data.push(b'\n');
        fs::write(&path, &data).unwrap();
        match verify_file(&path, None) {
            Err(AuditError::Corrupt { reason, .. }) => {
                assert!(reason.contains("stored-line limit"), "{reason}");
            }
            Err(e) => panic!("expected Corrupt, got {e}"),
            Ok(_) => panic!("oversized line must not verify"),
        }
    }

    #[test]
    fn verify_with_limit_refuses_oversize_whole() {
        let dir = TempDir::new("limit");
        let path = dir.log();
        {
            let mut log = open(&path);
            log.append(record("a", "one")).unwrap();
            log.append(record("b", "two")).unwrap();
        }
        let anchor = anchor_path_for(&path);
        let len = fs::metadata(&path).unwrap().len();
        // At the limit: verifies. One byte under: refused whole.
        assert_eq!(
            verify_file_with_limit(&path, Some(&anchor), len)
                .unwrap()
                .entries,
            2
        );
        match verify_file_with_limit(&path, Some(&anchor), len - 1) {
            Err(AuditError::Corrupt { reason, .. }) => {
                assert!(reason.contains("verification limit"), "{reason}");
                assert!(reason.contains("partial"), "{reason}");
            }
            Err(e) => panic!("expected Corrupt, got {e}"),
            Ok(_) => panic!("oversize segment must not verify under a limit"),
        }
        // Sparse planted file far past the limit: refused from
        // metadata, not read. Unbounded verify of the same
        // zeros refuses on the stored-line cap instead of
        // holding them.
        let sparse = dir.0.join("sparse.jsonl");
        let f = File::create(&sparse).unwrap();
        f.set_len(64 * 1024 * 1024).unwrap();
        drop(f);
        assert!(verify_file_with_limit(&sparse, None, 32 * 1024 * 1024).is_err());
        match verify_file(&sparse, None) {
            Err(AuditError::Corrupt { reason, .. }) => {
                assert!(reason.contains("stored-line limit"), "{reason}");
            }
            Err(e) => panic!("expected Corrupt, got {e}"),
            Ok(_) => panic!("sparse zeros must not verify"),
        }
        // The total cap is also proven from bytes actually
        // read, for a file that grows past it mid-scan.
        let data = fs::read(&path).unwrap();
        assert!(scan_reader(&data[..], None, Some(len - 1)).is_err());
        // The anchored entry's hash is retained for the
        // cross-check even though entries are dropped as
        // they pass: asking for seq 1 retains its hash, and
        // asking for an absent seq retains nothing.
        let first_line_end = data.iter().position(|&b| b == b'\n').unwrap();
        let first =
            parse_entry_line(std::str::from_utf8(&data[..first_line_end]).unwrap()).unwrap();
        assert_eq!(
            scan_reader(&data[..], Some(1), Some(len))
                .unwrap()
                .anchor_entry_hash,
            Some(first.hash)
        );
        assert_eq!(
            scan_reader(&data[..], Some(99), None)
                .unwrap()
                .anchor_entry_hash,
            None
        );
    }

    #[test]
    fn streaming_scan_many_entries_and_anchor_capture() {
        // Enough entries that retaining them (or the raw log)
        // would be the old behavior; the scan must still
        // report the exact count/head and retain the anchored
        // entry's hash for the cross-check.
        let dir = TempDir::new("streaming");
        let path = dir.log();
        let config = AuditConfig {
            fsync: false,
            max_bytes: 0,
        };
        let mut hashes = Vec::new();
        {
            let mut log = PersistentAuditLog::open(&path, config).unwrap();
            for i in 0..2000 {
                let e = log
                    .append(record("files.list", &format!("entry {i}")))
                    .unwrap();
                hashes.push(e.hash);
            }
        }
        let anchor = anchor_path_for(&path);
        let report = verify_file(&path, Some(&anchor)).unwrap();
        assert_eq!(report.entries, 2000);
        assert_eq!(report.first_seq, 1);
        assert_eq!(report.head_seq, 2000);
        assert_eq!(report.head, hashes[1999]);

        // Anchor one behind with the correct hash: strict
        // verify flags the lag (hash captured mid-stream).
        write_anchor(
            &anchor,
            &Anchor {
                seq: 1999,
                head: hashes[1998],
            },
            false,
        )
        .unwrap();
        match verify_file(&path, Some(&anchor)) {
            Err(AuditError::AnchorMismatch { reason }) => {
                assert!(reason.contains("behind"), "{reason}");
            }
            Err(e) => panic!("expected AnchorMismatch, got {e}"),
            Ok(_) => panic!("behind anchor must not strictly verify"),
        }
        // Anchor one behind with a wrong hash: mismatch, not lag.
        write_anchor(
            &anchor,
            &Anchor {
                seq: 1999,
                head: [7u8; 32],
            },
            false,
        )
        .unwrap();
        match verify_file(&path, Some(&anchor)) {
            Err(AuditError::AnchorMismatch { reason }) => {
                assert!(reason.contains("does not match"), "{reason}");
            }
            Err(e) => panic!("expected AnchorMismatch, got {e}"),
            Ok(_) => panic!("wrong anchor hash must not verify"),
        }
        // Reopen streams the same segment and continues seq.
        write_anchor(
            &anchor,
            &Anchor {
                seq: 2000,
                head: hashes[1999],
            },
            false,
        )
        .unwrap();
        let mut log = PersistentAuditLog::open(&path, config).unwrap();
        assert_eq!(log.append(record("after", "stream")).unwrap().seq, 2001);
        log.verify().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn verify_refuses_symlinked_log_and_anchor() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new("verify-symlink");
        let path = dir.log();
        {
            let mut log = open(&path);
            log.append(record("a", "one")).unwrap();
        }
        let link = dir.0.join("link.jsonl");
        symlink(&path, &link).unwrap();
        assert!(matches!(
            verify_file(&link, None),
            Err(AuditError::SymlinkRefused { .. })
        ));
        let anchor = anchor_path_for(&path);
        let saved = fs::read(&anchor).unwrap();
        fs::remove_file(&anchor).unwrap();
        symlink(&path, &anchor).unwrap();
        assert!(matches!(
            verify_file(&path, Some(&anchor)),
            Err(AuditError::SymlinkRefused { .. })
        ));
        fs::remove_file(&anchor).unwrap();
        fs::write(&anchor, saved).unwrap();
        verify_file(&path, Some(&anchor)).unwrap();
    }

    #[test]
    fn proof56_append_rejects_empty_identity_and_reserved_action() {
        let dir = TempDir::new("proof56-identity");
        let path = dir.log();
        let mut log = open(&path);
        // Empty/whitespace identity fields and the reserved
        // rotation action are caller bugs, not trail entries;
        // rejecting them must not poison the handle.
        for bad in [
            AuditRecord {
                actor: "",
                ..record("files.list", "x")
            },
            AuditRecord {
                actor: "  ",
                ..record("files.list", "x")
            },
            AuditRecord {
                actor: "\u{200b}",
                ..record("files.list", "x")
            },
            AuditRecord {
                action: "",
                ..record("", "x")
            },
            AuditRecord {
                outcome: " ",
                ..record("files.list", "x")
            },
            record(ROTATE_ACTION, "forged genesis"),
        ] {
            assert!(log.append(bad).is_err(), "{bad:?}");
            assert!(log.poisoned_reason().is_none(), "{bad:?}");
        }
        assert_eq!(log.head().seq, 0);
        assert_eq!(log.append(record("files.list", "ok")).unwrap().seq, 1);
        log.verify().unwrap();
    }
    #[test]
    fn proof99_canonical_extended_format_set_identity_and_escape() {
        // Canonical extended set members the narrow list missed:
        // each must refuse an identity and be escaped (not raw)
        // in the stored line, astral ones as surrogate pairs so
        // the strict parser round-trips the exact detail.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{2800}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e0100}',
        ] {
            assert!(!valid_identity(&format!("agent{c}x")), "U+{:04X}", c as u32);
            let detail = format!("a{c}b");
            let line = format!("{{\"detail\":\"{}\"}}", json_escape(&detail));
            assert!(!line.contains(c), "U+{:04X} raw in {line}", c as u32);
            let fields = parse_flat_object(&line).expect("escaped line parses");
            match &fields[0].1 {
                JsonValue::Str(s) => assert_eq!(s, &detail, "U+{:04X}", c as u32),
                JsonValue::Int(_) => panic!("detail parsed as int"),
            }
        }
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
            assert!(
                !valid_identity(&format!("a{c}b")),
                "{c:?} identity accepted"
            );
            assert!(
                !json_escape(&format!("a{c}b")).contains(c),
                "{c:?} raw in json"
            );
        }
    }
}

#[cfg(test)]
mod proof165_tests {
    use super::*;
    #[test]
    fn proof165_anchor_padded_spellings_refused() {
        let anchor = Anchor {
            seq: 1,
            head: [0; 32],
        };
        let exact = anchor_to_json(&anchor);
        assert!(parse_anchor(&exact).is_some());
        for bad in [
            format!(" {exact}"),
            format!("\u{a0}{exact}"),
            format!("{exact}\n"),
            exact.trim_end_matches('\n').to_string(),
            format!("{exact} "),
        ] {
            assert!(parse_anchor(&bad).is_none(), "{bad:?}");
        }
    }
}
