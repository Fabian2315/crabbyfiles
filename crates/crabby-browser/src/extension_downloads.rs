//! `chrome.downloads` backing model: the download-history
//! registry an extension manages through `downloads.download`
//! / `search` / `pause` / `resume` / `cancel` / `erase` /
//! `removeFile` / `open` / `show` / `showDefaultFolder` /
//! `acceptDanger` / `setShelfEnabled` / `getFileIcon`, with
//! `onCreated` / `onChanged` / `onDeterminingFilename` /
//! `onErased` change records.
//!
//! Semantics modeled on Chrome's downloads API:
//! - One registry per profile, shared by every extension with
//!   the `downloads` permission (as in Chrome, search sees
//!   browser-initiated downloads too); the initiating
//!   extension is recorded as `byExtensionId` /
//!   `byExtensionName`. Incognito items are session-only and
//!   never persisted.
//! - `download()` validates the URL (http/https/data/blob
//!   only; credentials, `file:`, `javascript:`, internal and
//!   extension URLs refuse by name), the requested filename
//!   (downloads-directory-relative, subdirectories allowed,
//!   absolute/drive/UNC/traversal refused, each segment run
//!   through the library filename sanitizer so bidi spoofing
//!   and Windows device stems cannot survive), the method
//!   (GET/POST), request headers (hop-by-hop and credential
//!   headers refused) and the POST body. Filename conflicts
//!   resolve by `uniquify` (`name (2).ext`, matching
//!   [`crate::downloads::unique_path`]), `overwrite` (the
//!   displaced item's `exists` flips false) or `prompt`;
//!   `saveAs` and `prompt` park the item in a pending-prompt
//!   state the shell resolves. Executable-looking names start
//!   with danger `uncommon`, never silently `safe`.
//! - Filename determination is an arbitration, as in Chrome:
//!   creation emits an `onDeterminingFilename` record,
//!   listeners may suggest a name (one live suggestion per
//!   extension, first valid suggestion wins), and the shell
//!   finalizes with the server-suggested name as fallback
//!   before any bytes are written.
//! - The lifecycle is a state machine (`in_progress` /
//!   `interrupted` / `complete`) with Chrome's danger types
//!   and interrupt reasons. Pause/resume/cancel refuse
//!   impossible transitions by name; the shell feeds progress,
//!   redirects, response metadata, completion, interruption
//!   and danger verdicts through the `record_*` hooks, each
//!   returning the `onChanged` delta records it caused
//!   (`{previous, current}` per changed field, Chrome's
//!   `DownloadDelta` shape). `acceptDanger` is a two-step
//!   user prompt: request, then resolve accepted (danger
//!   becomes `accepted`, a resumable download resumes) or
//!   refused (cancelled as `USER_CANCELED`).
//! - `search` implements the full `DownloadQuery` filter set
//!   (id, free-text tokens, started/ended windows, byte
//!   bounds, filename/url regexes over the crate regex
//!   engine, mime, file size, exists, danger, state, paused,
//!   error, multi-key `orderBy` with `-` for descending, and
//!   `limit`); the default order is newest first. `erase`
//!   removes history records (never files) and skips
//!   in-progress items. Shelf visibility is per extension.
//! - Persistence is bounded and re-validated whole on load;
//!   incognito items, filename suggestions and pending
//!   prompts do not survive, and an item that was
//!   in-progress at shutdown restores as `interrupted` /
//!   `USER_SHUTDOWN` (resumable only when partial bytes are
//!   held), never as a phantom live transfer.
//!
//! Honest scope: this is the decision/model layer. It
//! fetches nothing, writes no file, opens nothing and draws
//! no shelf or prompt; the dispatch layer turns each call
//! into a plan for the shell (which owns the real transfer
//! through [`crate::downloads::PartDownload`], the downloads
//! directory, and every prompt), and `filename` is the
//! downloads-directory-relative path the shell resolves to
//! an absolute path. Caps below are labeled subset limits
//! where they differ from Chrome.

use std::collections::BTreeMap;

use crate::downloads::is_executable_name;
use crate::extension_package::is_valid_extension_id;
use crate::library::{filename_from_url, sanitize_filename};
use crate::regex::Regex;
use crate::url::parse_absolute;

/// Download-history records kept (labeled subset cap; the
/// oldest finished record is evicted, with an `onErased`
/// record, before a new download is refused).
pub const MAX_DOWNLOAD_ITEMS: usize = 10_000;
/// Persisted download-history state size cap.
pub const MAX_DOWNLOAD_STATE_BYTES: usize = 4 * 1024 * 1024;
/// Longest accepted download URL (`data:` bodies ride in
/// the URL, so this is generous but bounded).
pub const MAX_DOWNLOAD_URL_CHARS: usize = 1024 * 1024;
/// Longest accepted relative filename path.
pub const MAX_DOWNLOAD_FILENAME_CHARS: usize = 1024;
/// Request headers per download (labeled subset cap).
pub const MAX_DOWNLOAD_HEADERS: usize = 64;
/// POST body size cap (labeled subset cap).
pub const MAX_DOWNLOAD_BODY_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------- enums

/// Chrome `DownloadItem.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DownloadState {
    InProgress,
    Interrupted,
    Complete,
}

impl DownloadState {
    pub fn label(self) -> &'static str {
        match self {
            DownloadState::InProgress => "in_progress",
            DownloadState::Interrupted => "interrupted",
            DownloadState::Complete => "complete",
        }
    }
    pub fn parse(raw: &str) -> Result<DownloadState, String> {
        match raw {
            "in_progress" => Ok(DownloadState::InProgress),
            "interrupted" => Ok(DownloadState::Interrupted),
            "complete" => Ok(DownloadState::Complete),
            other => Err(format!("unknown download state \"{other}\"")),
        }
    }
}

/// Chrome `DangerType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DangerType {
    File,
    Url,
    Content,
    Uncommon,
    Host,
    Unwanted,
    Safe,
    Accepted,
}

impl DangerType {
    pub fn label(self) -> &'static str {
        match self {
            DangerType::File => "file",
            DangerType::Url => "url",
            DangerType::Content => "content",
            DangerType::Uncommon => "uncommon",
            DangerType::Host => "host",
            DangerType::Unwanted => "unwanted",
            DangerType::Safe => "safe",
            DangerType::Accepted => "accepted",
        }
    }
    pub fn parse(raw: &str) -> Result<DangerType, String> {
        match raw {
            "file" => Ok(DangerType::File),
            "url" => Ok(DangerType::Url),
            "content" => Ok(DangerType::Content),
            "uncommon" => Ok(DangerType::Uncommon),
            "host" => Ok(DangerType::Host),
            "unwanted" => Ok(DangerType::Unwanted),
            "safe" => Ok(DangerType::Safe),
            "accepted" => Ok(DangerType::Accepted),
            other => Err(format!("unknown danger type \"{other}\"")),
        }
    }
    /// Whether the user must accept before the file may open.
    pub fn needs_acceptance(self) -> bool {
        !matches!(self, DangerType::Safe | DangerType::Accepted)
    }
}

/// Chrome `InterruptReason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InterruptReason {
    FileFailed,
    FileAccessDenied,
    FileNoSpace,
    FileNameTooLong,
    FileTooLarge,
    FileVirusInfected,
    FileTransientError,
    FileBlocked,
    FileSecurityCheckFailed,
    FileTooShort,
    FileHashMismatch,
    NetworkFailed,
    NetworkTimeout,
    NetworkDisconnected,
    NetworkServerDown,
    NetworkInvalidRequest,
    ServerFailed,
    ServerNoRange,
    ServerBadContent,
    ServerUnauthorized,
    ServerCertProblem,
    ServerForbidden,
    ServerUnreachable,
    ServerContentLengthMismatch,
    ServerCrossOriginRedirect,
    UserCanceled,
    UserShutdown,
    Crash,
}

impl InterruptReason {
    pub fn label(self) -> &'static str {
        use InterruptReason::*;
        match self {
            FileFailed => "FILE_FAILED",
            FileAccessDenied => "FILE_ACCESS_DENIED",
            FileNoSpace => "FILE_NO_SPACE",
            FileNameTooLong => "FILE_NAME_TOO_LONG",
            FileTooLarge => "FILE_TOO_LARGE",
            FileVirusInfected => "FILE_VIRUS_INFECTED",
            FileTransientError => "FILE_TRANSIENT_ERROR",
            FileBlocked => "FILE_BLOCKED",
            FileSecurityCheckFailed => "FILE_SECURITY_CHECK_FAILED",
            FileTooShort => "FILE_TOO_SHORT",
            FileHashMismatch => "FILE_HASH_MISMATCH",
            NetworkFailed => "NETWORK_FAILED",
            NetworkTimeout => "NETWORK_TIMEOUT",
            NetworkDisconnected => "NETWORK_DISCONNECTED",
            NetworkServerDown => "NETWORK_SERVER_DOWN",
            NetworkInvalidRequest => "NETWORK_INVALID_REQUEST",
            ServerFailed => "SERVER_FAILED",
            ServerNoRange => "SERVER_NO_RANGE",
            ServerBadContent => "SERVER_BAD_CONTENT",
            ServerUnauthorized => "SERVER_UNAUTHORIZED",
            ServerCertProblem => "SERVER_CERT_PROBLEM",
            ServerForbidden => "SERVER_FORBIDDEN",
            ServerUnreachable => "SERVER_UNREACHABLE",
            ServerContentLengthMismatch => "SERVER_CONTENT_LENGTH_MISMATCH",
            ServerCrossOriginRedirect => "SERVER_CROSS_ORIGIN_REDIRECT",
            UserCanceled => "USER_CANCELED",
            UserShutdown => "USER_SHUTDOWN",
            Crash => "CRASH",
        }
    }
    pub fn parse(raw: &str) -> Result<InterruptReason, String> {
        use InterruptReason::*;
        Ok(match raw {
            "FILE_FAILED" => FileFailed,
            "FILE_ACCESS_DENIED" => FileAccessDenied,
            "FILE_NO_SPACE" => FileNoSpace,
            "FILE_NAME_TOO_LONG" => FileNameTooLong,
            "FILE_TOO_LARGE" => FileTooLarge,
            "FILE_VIRUS_INFECTED" => FileVirusInfected,
            "FILE_TRANSIENT_ERROR" => FileTransientError,
            "FILE_BLOCKED" => FileBlocked,
            "FILE_SECURITY_CHECK_FAILED" => FileSecurityCheckFailed,
            "FILE_TOO_SHORT" => FileTooShort,
            "FILE_HASH_MISMATCH" => FileHashMismatch,
            "NETWORK_FAILED" => NetworkFailed,
            "NETWORK_TIMEOUT" => NetworkTimeout,
            "NETWORK_DISCONNECTED" => NetworkDisconnected,
            "NETWORK_SERVER_DOWN" => NetworkServerDown,
            "NETWORK_INVALID_REQUEST" => NetworkInvalidRequest,
            "SERVER_FAILED" => ServerFailed,
            "SERVER_NO_RANGE" => ServerNoRange,
            "SERVER_BAD_CONTENT" => ServerBadContent,
            "SERVER_UNAUTHORIZED" => ServerUnauthorized,
            "SERVER_CERT_PROBLEM" => ServerCertProblem,
            "SERVER_FORBIDDEN" => ServerForbidden,
            "SERVER_UNREACHABLE" => ServerUnreachable,
            "SERVER_CONTENT_LENGTH_MISMATCH" => ServerContentLengthMismatch,
            "SERVER_CROSS_ORIGIN_REDIRECT" => ServerCrossOriginRedirect,
            "USER_CANCELED" => UserCanceled,
            "USER_SHUTDOWN" => UserShutdown,
            "CRASH" => Crash,
            other => return Err(format!("unknown interrupt reason \"{other}\"")),
        })
    }
}

/// Chrome `FilenameConflictAction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilenameConflictAction {
    Uniquify,
    Overwrite,
    Prompt,
}

impl FilenameConflictAction {
    pub fn label(self) -> &'static str {
        match self {
            FilenameConflictAction::Uniquify => "uniquify",
            FilenameConflictAction::Overwrite => "overwrite",
            FilenameConflictAction::Prompt => "prompt",
        }
    }
    pub fn parse(raw: &str) -> Result<FilenameConflictAction, String> {
        match raw {
            "uniquify" => Ok(FilenameConflictAction::Uniquify),
            "overwrite" => Ok(FilenameConflictAction::Overwrite),
            "prompt" => Ok(FilenameConflictAction::Prompt),
            other => Err(format!("unknown filename conflict action \"{other}\"")),
        }
    }
}

// ---------------------------------------------------------------- item

/// One download-history record (Chrome `DownloadItem` plus
/// the request and arbitration state the shell needs).
/// Times are epoch milliseconds; the dispatch layer shapes
/// them as ISO 8601 strings. `file_size` / `total_bytes`
/// are -1 while unknown, as in Chrome.
#[derive(Clone, Debug, PartialEq)]
pub struct DownloadItem {
    pub id: i64,
    pub url: String,
    pub final_url: String,
    pub referrer: String,
    /// Downloads-directory-relative path, `/`-separated.
    pub filename: String,
    pub incognito: bool,
    pub danger: DangerType,
    pub mime: String,
    pub start_time_ms: i64,
    pub end_time_ms: Option<i64>,
    pub estimated_end_time_ms: Option<i64>,
    pub state: DownloadState,
    pub paused: bool,
    pub can_resume: bool,
    pub error: Option<InterruptReason>,
    pub bytes_received: i64,
    pub total_bytes: i64,
    pub file_size: i64,
    pub exists: bool,
    pub by_extension_id: Option<String>,
    pub by_extension_name: Option<String>,
    pub method: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub conflict_action: FilenameConflictAction,
    pub save_as: bool,
    /// False until filename arbitration finalizes.
    pub filename_determined: bool,
    /// True while a save-as / conflict prompt is owed.
    pub pending_prompt: bool,
}

/// `downloads.download` options after dispatch parsing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DownloadOptions {
    pub url: String,
    pub filename: Option<String>,
    pub conflict_action: Option<FilenameConflictAction>,
    pub save_as: bool,
    pub method: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub incognito: bool,
    pub by_extension_id: Option<String>,
    pub by_extension_name: Option<String>,
    pub referrer: Option<String>,
}

/// Chrome `DownloadQuery`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DownloadQuery {
    pub id: Option<i64>,
    pub query: Option<Vec<String>>,
    pub started_before_ms: Option<i64>,
    pub started_after_ms: Option<i64>,
    pub ended_before_ms: Option<i64>,
    pub ended_after_ms: Option<i64>,
    pub total_bytes_greater: Option<i64>,
    pub total_bytes_less: Option<i64>,
    pub filename_regex: Option<String>,
    pub url_regex: Option<String>,
    pub mime: Option<String>,
    pub file_size: Option<i64>,
    pub exists: Option<bool>,
    pub danger: Option<DangerType>,
    pub state: Option<DownloadState>,
    pub paused: Option<bool>,
    pub error: Option<InterruptReason>,
    pub order_by: Vec<String>,
    pub limit: Option<usize>,
}

/// One changed field of a `DownloadDelta`.
#[derive(Clone, Debug, PartialEq)]
pub enum DeltaValue {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

/// Chrome `DownloadDelta`: changed fields only, each with
/// its previous and current value.
#[derive(Clone, Debug, PartialEq)]
pub struct DownloadDelta {
    pub id: i64,
    pub fields: Vec<(String, DeltaValue, DeltaValue)>,
}

/// A change record the dispatch layer turns into event
/// deliveries (`onCreated` / `onChanged` /
/// `onDeterminingFilename` / `onErased`).
#[derive(Clone, Debug, PartialEq)]
pub enum DownloadChange {
    Created(DownloadItem),
    Changed(DownloadDelta),
    DeterminingFilename(DownloadItem),
    Erased(i64),
}

// ---------------------------------------------------------------- validation

/// Validate a download URL. Returns the URL unchanged
/// (Chrome records it as given) or refuses by name.
pub fn validate_download_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.chars().count() > MAX_DOWNLOAD_URL_CHARS {
        return Err("download URL is empty or past the size cap".into());
    }
    if raw.chars().any(|c| c.is_control() || c == ' ') {
        return Err("download URL contains whitespace or control characters".into());
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("data:") {
        if !rest.contains(',') {
            return Err("data: download URL has no comma separator".into());
        }
        return Ok(raw.to_string());
    }
    if lower.starts_with("blob:") {
        let inner = &raw[5..];
        let parsed = parse_absolute(inner)
            .ok_or_else(|| "blob: download URL does not wrap an http(s) URL".to_string())?;
        if parsed.scheme != "http" && parsed.scheme != "https" {
            return Err("blob: download URL does not wrap an http(s) URL".into());
        }
        return Ok(raw.to_string());
    }
    let parsed = parse_absolute(raw)
        .ok_or_else(|| format!("download URL \"{}\" is not an absolute URL", truncate(raw)))?;
    if parsed.scheme != "http" && parsed.scheme != "https" {
        return Err(format!("downloads of {}: URLs are refused", parsed.scheme));
    }
    if parsed.host.is_empty() {
        return Err("download URL has no host".into());
    }
    // Credentials in the authority would leak into history,
    // search results and event payloads.
    let authority = raw
        .split("://")
        .nth(1)
        .unwrap_or_default()
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.contains('@') {
        return Err("download URL must not embed credentials".into());
    }
    Ok(raw.to_string())
}

fn truncate(raw: &str) -> String {
    let mut out: String = raw.chars().take(64).collect();
    if raw.chars().count() > 64 {
        out.push_str("...");
    }
    out
}

/// Validate and normalize a requested relative filename:
/// `/`-separated, no absolute/drive/UNC/traversal segments,
/// each segment sanitized. Returns the normalized path.
pub fn validate_download_filename(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.chars().count() > MAX_DOWNLOAD_FILENAME_CHARS {
        return Err("download filename is empty or past the size cap".into());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("download filename must be relative to the downloads directory".into());
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err("download filename must be relative to the downloads directory".into());
    }
    let mut segments = Vec::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "download filename \"{}\" contains an empty or traversal segment",
                truncate(raw)
            ));
        }
        if segment.chars().count() > 255 {
            return Err("download filename segment past 255 characters".into());
        }
        let cleaned = sanitize_filename(segment);
        if cleaned.is_empty()
            || cleaned == "download" && segment.trim_matches(['.', ' ']).is_empty()
        {
            return Err(format!(
                "download filename segment \"{}\" has no usable name",
                truncate(segment)
            ));
        }
        segments.push(cleaned);
    }
    Ok(segments.join("/"))
}

fn validate_headers(headers: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
    if headers.len() > MAX_DOWNLOAD_HEADERS {
        return Err(format!(
            "download request has more than {MAX_DOWNLOAD_HEADERS} headers"
        ));
    }
    let mut out = Vec::new();
    for (name, value) in headers {
        let name = name.trim();
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
        {
            return Err(format!(
                "invalid download header name \"{}\"",
                truncate(name)
            ));
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "cookie"
                | "authorization"
                | "proxy-authorization"
                | "referer"
                | "origin"
        ) {
            return Err(format!(
                "download header \"{name}\" is set by the browser, not the extension"
            ));
        }
        if value.chars().any(|c| c.is_control()) || value.len() > 8192 {
            return Err(format!(
                "download header \"{name}\" value is invalid or past the size cap"
            ));
        }
        if out
            .iter()
            .any(|(seen, _): &(String, String)| seen.eq_ignore_ascii_case(name))
        {
            return Err(format!("duplicate download header \"{name}\""));
        }
        out.push((name.to_string(), value.trim().to_string()));
    }
    Ok(out)
}

fn validate_mime(raw: &str) -> Result<String, String> {
    let mime = raw.trim().to_ascii_lowercase();
    let mut parts = mime.split('/');
    let (Some(kind), Some(sub), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("invalid MIME type \"{}\"", truncate(raw)));
    };
    let token = |text: &str| {
        !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-".contains(c))
    };
    if !token(kind) || !token(sub) {
        return Err(format!("invalid MIME type \"{}\"", truncate(raw)));
    }
    Ok(mime)
}

// ---------------------------------------------------------------- ISO 8601

/// Epoch milliseconds as an ISO 8601 UTC string
/// (`2026-12-23T10:52:00.000Z`), Chrome's time shaping.
pub fn iso8601_ms(ms: i64) -> String {
    let (days, rem) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let (hour, rem) = (rem / 3_600_000, rem % 3_600_000);
    let (minute, rem) = (rem / 60_000, rem % 60_000);
    let (second, milli) = (rem / 1000, rem % 1000);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milli:03}Z")
}

/// Parse an ISO 8601 timestamp (`...Z` or `±HH:MM` offset,
/// fractional seconds optional) to epoch milliseconds.
pub fn parse_iso8601_ms(raw: &str) -> Result<i64, String> {
    let bad = || format!("\"{}\" is not an ISO 8601 timestamp", truncate(raw));
    let bytes = raw.as_bytes();
    if bytes.len() < 20 {
        return Err(bad());
    }
    let num = |from: usize, len: usize| -> Result<i64, String> {
        raw.get(from..from + len)
            .filter(|text| text.chars().all(|c| c.is_ascii_digit()))
            .and_then(|text| text.parse().ok())
            .ok_or_else(bad)
    };
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(bad());
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(bad());
    }
    let mut index = 19;
    let mut milli = 0i64;
    if bytes.get(index) == Some(&b'.') {
        let start = index + 1;
        let mut end = start;
        while bytes.get(end).is_some_and(|b| b.is_ascii_digit()) {
            end += 1;
        }
        if end == start || end - start > 9 {
            return Err(bad());
        }
        let digits = &raw[start..end];
        milli = format!("{digits:0<3}")[..3].parse().map_err(|_| bad())?;
        index = end;
    }
    let offset_ms = match bytes.get(index) {
        Some(b'Z') | Some(b'z') if index + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) => {
            let rest = &raw[index + 1..];
            let (oh, om) = match rest.split_once(':') {
                Some((h, m)) if h.len() == 2 && m.len() == 2 => (
                    h.parse::<i64>().map_err(|_| bad())?,
                    m.parse::<i64>().map_err(|_| bad())?,
                ),
                _ => return Err(bad()),
            };
            if oh > 23 || om > 59 {
                return Err(bad());
            }
            let value = (oh * 60 + om) * 60_000;
            if *sign == b'-' {
                -value
            } else {
                value
            }
        }
        _ => return Err(bad()),
    };
    // Days-from-civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    // Round-trip check rejects 2026-02-31 and friends.
    let ms = days * 86_400_000 + ((hour * 60 + minute) * 60 + second) * 1000 + milli - offset_ms;
    if iso8601_ms(ms + offset_ms)[..10] != raw[..10] {
        return Err(bad());
    }
    Ok(ms)
}

// ---------------------------------------------------------------- registry

/// The profile's download history plus per-extension shelf
/// visibility and live filename suggestions.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExtensionDownloads {
    items: BTreeMap<i64, DownloadItem>,
    next_id: i64,
    shelf: BTreeMap<String, bool>,
    /// id -> (extension, filename, conflict action) in
    /// suggestion order; session-only.
    suggestions: BTreeMap<i64, Vec<(String, String, FilenameConflictAction)>>,
}

impl ExtensionDownloads {
    pub fn new() -> ExtensionDownloads {
        ExtensionDownloads {
            next_id: 1,
            ..ExtensionDownloads::default()
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn get(&self, id: i64) -> Option<&DownloadItem> {
        self.items.get(&id)
    }
    pub fn items(&self) -> impl Iterator<Item = &DownloadItem> {
        self.items.values()
    }

    pub fn shelf_enabled(&self, extension_id: &str) -> bool {
        self.shelf.get(extension_id).copied().unwrap_or(true)
    }
    pub fn set_shelf_enabled(&mut self, extension_id: &str, enabled: bool) -> bool {
        self.shelf.insert(extension_id.to_string(), enabled) != Some(enabled)
    }

    /// Uninstall cleanup: shelf preference dies; history
    /// records stay (they are the user's, as in Chrome).
    pub fn forget_extension(&mut self, extension_id: &str) {
        self.shelf.remove(extension_id);
        for list in self.suggestions.values_mut() {
            list.retain(|(id, _, _)| id != extension_id);
        }
    }

    fn filename_taken(&self, filename: &str, except: Option<i64>) -> bool {
        self.items.values().any(|item| {
            Some(item.id) != except && item.exists && item.filename.eq_ignore_ascii_case(filename)
        })
    }

    fn uniquify(&self, filename: &str, except: Option<i64>) -> String {
        if !self.filename_taken(filename, except) {
            return filename.to_string();
        }
        let (dir, name) = match filename.rsplit_once('/') {
            Some((dir, name)) => (format!("{dir}/"), name),
            None => (String::new(), filename),
        };
        let (stem, ext) = match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
            _ => (name.to_string(), String::new()),
        };
        for n in 2..10_000 {
            let candidate = format!("{dir}{stem} ({n}){ext}");
            if !self.filename_taken(&candidate, except) {
                return candidate;
            }
        }
        format!("{dir}{stem} (many){ext}")
    }

    /// Apply a conflict action for `filename`, returning the
    /// resolved name and any displaced-item change records.
    fn resolve_conflict(
        &mut self,
        filename: &str,
        action: FilenameConflictAction,
        except: Option<i64>,
    ) -> (String, Vec<DownloadChange>) {
        match action {
            FilenameConflictAction::Uniquify | FilenameConflictAction::Prompt => {
                (self.uniquify(filename, except), Vec::new())
            }
            FilenameConflictAction::Overwrite => {
                let mut changes = Vec::new();
                let displaced: Vec<i64> = self
                    .items
                    .values()
                    .filter(|item| {
                        Some(item.id) != except
                            && item.exists
                            && item.filename.eq_ignore_ascii_case(filename)
                    })
                    .map(|item| item.id)
                    .collect();
                for id in displaced {
                    if let Some(item) = self.items.get_mut(&id) {
                        let before = item.clone();
                        item.exists = false;
                        if let Some(delta) = delta_between(&before, item) {
                            changes.push(DownloadChange::Changed(delta));
                        }
                    }
                }
                (filename.to_string(), changes)
            }
        }
    }

    /// Create a download record (`downloads.download`, or a
    /// browser-initiated download with no extension). The
    /// item starts `in_progress`; the shell performs the
    /// transfer and reports back through the `record_*`
    /// hooks. Emits `Created` then `DeterminingFilename`.
    pub fn create(
        &mut self,
        options: &DownloadOptions,
        now_ms: i64,
    ) -> Result<(DownloadItem, Vec<DownloadChange>), String> {
        let url = validate_download_url(&options.url)?;
        let method = match options.method.as_deref() {
            None => "GET".to_string(),
            Some(raw) => {
                let upper = raw.to_ascii_uppercase();
                if upper != "GET" && upper != "POST" {
                    return Err(format!(
                        "download method \"{}\" is refused; Chrome allows GET or POST",
                        truncate(raw)
                    ));
                }
                upper
            }
        };
        if options.body.is_some() && method != "POST" {
            return Err("download body requires the POST method".into());
        }
        if options
            .body
            .as_ref()
            .is_some_and(|body| body.len() > MAX_DOWNLOAD_BODY_BYTES)
        {
            return Err("download body past the size cap".into());
        }
        let headers = validate_headers(&options.headers)?;
        if let Some(id) = &options.by_extension_id {
            if !is_valid_extension_id(id) {
                return Err(format!("\"{id}\" is not a valid extension ID"));
            }
        }
        let referrer = match &options.referrer {
            None => String::new(),
            Some(raw) => validate_download_url(raw)
                .map_err(|_| "download referrer is not a valid http(s) URL".to_string())?,
        };
        let conflict_action = options
            .conflict_action
            .unwrap_or(FilenameConflictAction::Uniquify);
        let requested = match &options.filename {
            Some(raw) => validate_download_filename(raw)?,
            None => {
                if url.starts_with("data:") || url.starts_with("blob:") {
                    "download".to_string()
                } else {
                    let from_url = filename_from_url(&url);
                    validate_download_filename(&from_url)
                        .unwrap_or_else(|_| "download".to_string())
                }
            }
        };
        let mut changes = Vec::new();
        if self.items.len() >= MAX_DOWNLOAD_ITEMS {
            let evict = self
                .items
                .values()
                .filter(|item| item.state != DownloadState::InProgress)
                .min_by_key(|item| (item.start_time_ms, item.id))
                .map(|item| item.id);
            match evict {
                Some(id) => {
                    self.items.remove(&id);
                    self.suggestions.remove(&id);
                    changes.push(DownloadChange::Erased(id));
                }
                None => {
                    return Err(format!(
                        "download history cap reached ({MAX_DOWNLOAD_ITEMS} live downloads)"
                    ))
                }
            }
        }
        let pending_prompt = options.save_as || conflict_action == FilenameConflictAction::Prompt;
        let (filename, displaced) = if pending_prompt {
            (requested, Vec::new())
        } else {
            self.resolve_conflict(&requested, conflict_action, None)
        };
        changes.extend(displaced);
        let id = self.next_id;
        self.next_id += 1;
        let danger = if is_executable_name(&filename) {
            DangerType::Uncommon
        } else {
            DangerType::Safe
        };
        let item = DownloadItem {
            id,
            final_url: url.clone(),
            url,
            referrer,
            filename,
            incognito: options.incognito,
            danger,
            mime: String::new(),
            start_time_ms: now_ms,
            end_time_ms: None,
            estimated_end_time_ms: None,
            state: DownloadState::InProgress,
            paused: false,
            can_resume: false,
            error: None,
            bytes_received: 0,
            total_bytes: -1,
            file_size: -1,
            exists: false,
            by_extension_id: options.by_extension_id.clone(),
            by_extension_name: options
                .by_extension_name
                .as_ref()
                .map(|name| name.chars().take(256).collect()),
            method,
            request_headers: headers,
            request_body: options.body.clone(),
            conflict_action,
            save_as: options.save_as,
            filename_determined: false,
            pending_prompt,
        };
        self.items.insert(id, item.clone());
        changes.push(DownloadChange::Created(item.clone()));
        changes.push(DownloadChange::DeterminingFilename(item.clone()));
        Ok((item, changes))
    }

    fn item_mut(&mut self, id: i64) -> Result<&mut DownloadItem, String> {
        self.items
            .get_mut(&id)
            .ok_or_else(|| format!("no download with ID {id}"))
    }

    /// Mutate one item and collect its delta record.
    fn mutate(
        &mut self,
        id: i64,
        edit: impl FnOnce(&mut DownloadItem) -> Result<(), String>,
    ) -> Result<Vec<DownloadChange>, String> {
        let before = self
            .items
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("no download with ID {id}"))?;
        let item = self.item_mut(id)?;
        edit(item)?;
        Ok(delta_between(&before, item)
            .map(DownloadChange::Changed)
            .into_iter()
            .collect())
    }

    /// A listener's `onDeterminingFilename` suggestion. One
    /// live suggestion per extension; re-suggesting replaces
    /// it without losing its place in line.
    pub fn suggest_filename(
        &mut self,
        id: i64,
        extension_id: &str,
        filename: &str,
        conflict_action: FilenameConflictAction,
    ) -> Result<(), String> {
        if !is_valid_extension_id(extension_id) {
            return Err(format!("\"{extension_id}\" is not a valid extension ID"));
        }
        let item = self
            .items
            .get(&id)
            .ok_or_else(|| format!("no download with ID {id}"))?;
        if item.filename_determined {
            return Err(format!("download {id} filename is already determined"));
        }
        let filename = validate_download_filename(filename)?;
        let list = self.suggestions.entry(id).or_default();
        if let Some(slot) = list.iter_mut().find(|(seen, _, _)| seen == extension_id) {
            slot.1 = filename;
            slot.2 = conflict_action;
        } else {
            if list.len() >= 256 {
                return Err("too many filename suggestions for one download".into());
            }
            list.push((extension_id.to_string(), filename, conflict_action));
        }
        Ok(())
    }

    /// Close filename arbitration: the first valid listener
    /// suggestion wins, else the server-suggested name
    /// (Content-Disposition), else the requested name. The
    /// shell calls this before writing bytes. A pending
    /// save-as/conflict prompt stays pending for the shell.
    pub fn finalize_filename(
        &mut self,
        id: i64,
        server_suggested: Option<&str>,
    ) -> Result<(DownloadItem, Vec<DownloadChange>), String> {
        let item = self
            .items
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("no download with ID {id}"))?;
        if item.filename_determined {
            return Ok((item, Vec::new()));
        }
        let suggestions = self.suggestions.remove(&id).unwrap_or_default();
        let (wanted, action) = match suggestions.into_iter().next() {
            Some((_, filename, action)) => (filename, action),
            None => match server_suggested {
                Some(raw) => (
                    validate_download_filename(raw).unwrap_or_else(|_| item.filename.clone()),
                    item.conflict_action,
                ),
                None => (item.filename.clone(), item.conflict_action),
            },
        };
        let (filename, mut changes) = if item.pending_prompt {
            (wanted, Vec::new())
        } else {
            self.resolve_conflict(&wanted, action, Some(id))
        };
        changes.extend(self.mutate(id, |item| {
            item.filename = filename;
            item.filename_determined = true;
            if is_executable_name(&item.filename) && item.danger == DangerType::Safe {
                item.danger = DangerType::Uncommon;
            }
            Ok(())
        })?);
        Ok((self.items[&id].clone(), changes))
    }

    /// Resolve a save-as / conflict prompt. `None` is the
    /// user cancelling: the download interrupts as
    /// `USER_CANCELED`. A chosen name is uniquified against
    /// existing files.
    pub fn resolve_filename_prompt(
        &mut self,
        id: i64,
        chosen: Option<&str>,
        now_ms: i64,
    ) -> Result<(DownloadItem, Vec<DownloadChange>), String> {
        let item = self
            .items
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("no download with ID {id}"))?;
        if !item.pending_prompt {
            return Err(format!("download {id} has no filename prompt pending"));
        }
        match chosen {
            None => {
                let changes = self.mutate(id, |item| {
                    item.pending_prompt = false;
                    item.filename_determined = true;
                    item.state = DownloadState::Interrupted;
                    item.error = Some(InterruptReason::UserCanceled);
                    item.paused = false;
                    item.can_resume = false;
                    item.end_time_ms = Some(now_ms);
                    Ok(())
                })?;
                self.suggestions.remove(&id);
                Ok((self.items[&id].clone(), changes))
            }
            Some(raw) => {
                let wanted = validate_download_filename(raw)?;
                let filename = self.uniquify(&wanted, Some(id));
                let changes = self.mutate(id, |item| {
                    item.filename = filename;
                    item.pending_prompt = false;
                    item.filename_determined = true;
                    if is_executable_name(&item.filename) && item.danger == DangerType::Safe {
                        item.danger = DangerType::Uncommon;
                    }
                    Ok(())
                })?;
                self.suggestions.remove(&id);
                Ok((self.items[&id].clone(), changes))
            }
        }
    }

    pub fn pause(&mut self, id: i64) -> Result<Vec<DownloadChange>, String> {
        self.mutate(id, |item| {
            if item.state != DownloadState::InProgress {
                return Err(format!(
                    "download {id} cannot pause: it is {}",
                    item.state.label()
                ));
            }
            if item.paused {
                return Err(format!("download {id} is already paused"));
            }
            item.paused = true;
            item.can_resume = true;
            Ok(())
        })
    }

    pub fn resume(&mut self, id: i64) -> Result<Vec<DownloadChange>, String> {
        self.mutate(id, |item| {
            let resumable = (item.state == DownloadState::InProgress && item.paused)
                || (item.state == DownloadState::Interrupted && item.can_resume);
            if !resumable {
                return Err(format!(
                    "download {id} cannot resume: it is {}{}",
                    item.state.label(),
                    if item.state == DownloadState::Interrupted {
                        " and not resumable"
                    } else {
                        " and not paused"
                    }
                ));
            }
            item.state = DownloadState::InProgress;
            item.paused = false;
            item.error = None;
            item.end_time_ms = None;
            Ok(())
        })
    }

    pub fn cancel(&mut self, id: i64, now_ms: i64) -> Result<Vec<DownloadChange>, String> {
        self.mutate(id, |item| {
            if item.state != DownloadState::InProgress {
                return Err(format!(
                    "download {id} cannot cancel: it is {}",
                    item.state.label()
                ));
            }
            item.state = DownloadState::Interrupted;
            item.error = Some(InterruptReason::UserCanceled);
            item.paused = false;
            item.can_resume = false;
            item.pending_prompt = false;
            item.end_time_ms = Some(now_ms);
            item.estimated_end_time_ms = None;
            Ok(())
        })
    }

    /// Shell hook: transfer progress. Bytes never rewind;
    /// `total_bytes` is -1 while unknown. Emits a delta only
    /// when a `DownloadDelta` field actually changed
    /// (`bytesReceived` alone does not fire `onChanged`).
    pub fn record_progress(
        &mut self,
        id: i64,
        bytes_received: i64,
        total_bytes: i64,
        estimated_end_time_ms: Option<i64>,
    ) -> Result<Vec<DownloadChange>, String> {
        self.mutate(id, |item| {
            if item.state != DownloadState::InProgress {
                return Err(format!(
                    "download {id} progress refused: it is {}",
                    item.state.label()
                ));
            }
            if bytes_received < item.bytes_received {
                return Err(format!(
                    "download {id} progress rewinds ({bytes_received} < {})",
                    item.bytes_received
                ));
            }
            if total_bytes < -1 || (total_bytes >= 0 && total_bytes < bytes_received) {
                return Err(format!("download {id} total bytes are inconsistent"));
            }
            item.bytes_received = bytes_received;
            item.total_bytes = total_bytes;
            item.estimated_end_time_ms = estimated_end_time_ms;
            Ok(())
        })
    }

    /// Shell hook: a redirect landed on `final_url`.
    pub fn record_redirect(
        &mut self,
        id: i64,
        final_url: &str,
    ) -> Result<Vec<DownloadChange>, String> {
        let final_url = validate_download_url(final_url)?;
        self.mutate(id, |item| {
            item.final_url = final_url;
            Ok(())
        })
    }

    /// Shell hook: response metadata (MIME type, size).
    pub fn record_response(
        &mut self,
        id: i64,
        mime: &str,
        total_bytes: i64,
    ) -> Result<Vec<DownloadChange>, String> {
        let mime = if mime.is_empty() {
            String::new()
        } else {
            validate_mime(mime)?
        };
        self.mutate(id, |item| {
            if total_bytes < -1 {
                return Err(format!("download {id} total bytes are inconsistent"));
            }
            item.mime = mime;
            item.total_bytes = total_bytes;
            Ok(())
        })
    }

    /// Shell hook: a danger verdict (safe-browsing style).
    pub fn set_danger(
        &mut self,
        id: i64,
        danger: DangerType,
    ) -> Result<Vec<DownloadChange>, String> {
        self.mutate(id, |item| {
            item.danger = danger;
            Ok(())
        })
    }

    /// Shell hook: the transfer finished and the file is
    /// published. `file_size` defaults to bytes received.
    pub fn complete(
        &mut self,
        id: i64,
        file_size: Option<i64>,
        mime: Option<&str>,
        now_ms: i64,
    ) -> Result<Vec<DownloadChange>, String> {
        let mime = match mime {
            None => None,
            Some(raw) if raw.is_empty() => Some(String::new()),
            Some(raw) => Some(validate_mime(raw)?),
        };
        self.mutate(id, |item| {
            if item.state != DownloadState::InProgress {
                return Err(format!(
                    "download {id} cannot complete: it is {}",
                    item.state.label()
                ));
            }
            if item.pending_prompt {
                return Err(format!(
                    "download {id} cannot complete before its filename prompt resolves"
                ));
            }
            let size = file_size.unwrap_or(item.bytes_received);
            if size < 0 {
                return Err(format!("download {id} file size is negative"));
            }
            item.file_size = size;
            item.total_bytes = size;
            item.bytes_received = size;
            if let Some(mime) = mime {
                item.mime = mime;
            }
            item.state = DownloadState::Complete;
            item.paused = false;
            item.can_resume = false;
            item.error = None;
            item.exists = true;
            item.filename_determined = true;
            item.end_time_ms = Some(now_ms);
            item.estimated_end_time_ms = None;
            Ok(())
        })
    }

    /// Shell hook: the transfer interrupted.
    pub fn interrupt(
        &mut self,
        id: i64,
        reason: InterruptReason,
        can_resume: bool,
        now_ms: i64,
    ) -> Result<Vec<DownloadChange>, String> {
        self.mutate(id, |item| {
            if item.state == DownloadState::Complete {
                return Err(format!("download {id} is complete and cannot interrupt"));
            }
            item.state = DownloadState::Interrupted;
            item.error = Some(reason);
            item.paused = false;
            item.can_resume = can_resume && reason != InterruptReason::UserCanceled;
            item.pending_prompt = false;
            item.exists = item.bytes_received > 0;
            item.end_time_ms = Some(now_ms);
            item.estimated_end_time_ms = None;
            Ok(())
        })
    }

    /// Validate an `acceptDanger` request (the user prompt
    /// itself is the shell's plan).
    pub fn check_accept_danger(&self, id: i64) -> Result<DownloadItem, String> {
        let item = self
            .items
            .get(&id)
            .ok_or_else(|| format!("no download with ID {id}"))?;
        if !item.danger.needs_acceptance() {
            return Err(format!(
                "download {id} danger is {}; nothing to accept",
                item.danger.label()
            ));
        }
        Ok(item.clone())
    }

    /// Resolve the accept-danger prompt.
    pub fn resolve_accept_danger(
        &mut self,
        id: i64,
        accepted: bool,
        now_ms: i64,
    ) -> Result<Vec<DownloadChange>, String> {
        self.check_accept_danger(id)?;
        self.mutate(id, |item| {
            if accepted {
                item.danger = DangerType::Accepted;
                if item.state == DownloadState::Interrupted && item.can_resume {
                    item.state = DownloadState::InProgress;
                    item.error = None;
                    item.end_time_ms = None;
                }
            } else if item.state != DownloadState::Complete {
                item.state = DownloadState::Interrupted;
                item.error = Some(InterruptReason::UserCanceled);
                item.paused = false;
                item.can_resume = false;
                item.pending_prompt = false;
                item.end_time_ms = Some(now_ms);
            }
            Ok(())
        })
    }

    /// `downloads.search` over the full query surface.
    pub fn search(&self, query: &DownloadQuery) -> Result<Vec<DownloadItem>, String> {
        let filename_re = query
            .filename_regex
            .as_deref()
            .map(|raw| {
                Regex::compile(raw, "").map_err(|e| format!("filenameRegex does not compile: {e}"))
            })
            .transpose()?;
        let url_re = query
            .url_regex
            .as_deref()
            .map(|raw| {
                Regex::compile(raw, "").map_err(|e| format!("urlRegex does not compile: {e}"))
            })
            .transpose()?;
        for key in &query.order_by {
            let name = key.strip_prefix('-').unwrap_or(key);
            if !matches!(
                name,
                "startTime"
                    | "endTime"
                    | "filename"
                    | "url"
                    | "totalBytes"
                    | "fileSize"
                    | "state"
                    | "danger"
                    | "mime"
            ) {
                return Err(format!("unknown orderBy key \"{key}\""));
            }
        }
        let matches = |item: &DownloadItem| -> Result<bool, String> {
            if query.id.is_some_and(|id| id != item.id) {
                return Ok(false);
            }
            if let Some(tokens) = &query.query {
                let haystack = format!("{} {} {}", item.url, item.final_url, item.filename)
                    .to_ascii_lowercase();
                if tokens
                    .iter()
                    .any(|token| !haystack.contains(&token.to_ascii_lowercase()))
                {
                    return Ok(false);
                }
            }
            if query
                .started_before_ms
                .is_some_and(|t| item.start_time_ms >= t)
                || query
                    .started_after_ms
                    .is_some_and(|t| item.start_time_ms <= t)
                || query
                    .ended_before_ms
                    .is_some_and(|t| item.end_time_ms.is_none_or(|end| end >= t))
                || query
                    .ended_after_ms
                    .is_some_and(|t| item.end_time_ms.is_none_or(|end| end <= t))
                || query
                    .total_bytes_greater
                    .is_some_and(|n| item.total_bytes <= n)
                || query
                    .total_bytes_less
                    .is_some_and(|n| item.total_bytes >= n)
                || query.mime.as_ref().is_some_and(|mime| &item.mime != mime)
                || query.file_size.is_some_and(|n| item.file_size != n)
                || query.exists.is_some_and(|exists| item.exists != exists)
                || query.danger.is_some_and(|danger| item.danger != danger)
                || query.state.is_some_and(|state| item.state != state)
                || query.paused.is_some_and(|paused| item.paused != paused)
                || query.error.is_some_and(|error| item.error != Some(error))
            {
                return Ok(false);
            }
            if let Some(regex) = &filename_re {
                if regex
                    .find_from(&item.filename, 0)
                    .map_err(|e| format!("filenameRegex match failed: {e}"))?
                    .is_none()
                {
                    return Ok(false);
                }
            }
            if let Some(regex) = &url_re {
                if regex
                    .find_from(&item.url, 0)
                    .map_err(|e| format!("urlRegex match failed: {e}"))?
                    .is_none()
                {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        let mut found = Vec::new();
        for item in self.items.values() {
            if matches(item)? {
                found.push(item.clone());
            }
        }
        if query.order_by.is_empty() {
            found.sort_by(|a, b| (b.start_time_ms, b.id).cmp(&(a.start_time_ms, a.id)));
        } else {
            found.sort_by(|a, b| {
                for key in &query.order_by {
                    let (name, descending) = match key.strip_prefix('-') {
                        Some(name) => (name, true),
                        None => (key.as_str(), false),
                    };
                    let ord = match name {
                        "startTime" => a.start_time_ms.cmp(&b.start_time_ms),
                        "endTime" => a.end_time_ms.cmp(&b.end_time_ms),
                        "filename" => a.filename.cmp(&b.filename),
                        "url" => a.url.cmp(&b.url),
                        "totalBytes" => a.total_bytes.cmp(&b.total_bytes),
                        "fileSize" => a.file_size.cmp(&b.file_size),
                        "state" => a.state.cmp(&b.state),
                        "danger" => a.danger.cmp(&b.danger),
                        _ => a.mime.cmp(&b.mime),
                    };
                    let ord = if descending { ord.reverse() } else { ord };
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                a.id.cmp(&b.id)
            });
        }
        if let Some(limit) = query.limit {
            found.truncate(limit);
        }
        Ok(found)
    }

    /// `downloads.erase`: remove matching history records
    /// (files stay). In-progress items are skipped, never
    /// silently cancelled.
    pub fn erase(
        &mut self,
        query: &DownloadQuery,
    ) -> Result<(Vec<i64>, Vec<DownloadChange>), String> {
        let found = self.search(&DownloadQuery {
            limit: None,
            order_by: Vec::new(),
            ..query.clone()
        })?;
        let mut erased = Vec::new();
        let mut changes = Vec::new();
        for item in found {
            if item.state == DownloadState::InProgress {
                continue;
            }
            self.items.remove(&item.id);
            self.suggestions.remove(&item.id);
            erased.push(item.id);
            changes.push(DownloadChange::Erased(item.id));
        }
        Ok((erased, changes))
    }

    /// `downloads.removeFile`: the record stays, `exists`
    /// flips false; the shell deletes the file by plan.
    pub fn remove_file(&mut self, id: i64) -> Result<(DownloadItem, Vec<DownloadChange>), String> {
        let item = self
            .items
            .get(&id)
            .ok_or_else(|| format!("no download with ID {id}"))?;
        if item.state == DownloadState::InProgress {
            return Err(format!("download {id} is in progress; cancel it first"));
        }
        if !item.exists {
            return Err(format!("download {id} file does not exist"));
        }
        let changes = self.mutate(id, |item| {
            item.exists = false;
            Ok(())
        })?;
        Ok((self.items[&id].clone(), changes))
    }

    /// Validate `downloads.open`: complete, present, and
    /// danger accepted/safe.
    pub fn check_open(&self, id: i64) -> Result<DownloadItem, String> {
        let item = self
            .items
            .get(&id)
            .ok_or_else(|| format!("no download with ID {id}"))?;
        if item.state != DownloadState::Complete || !item.exists {
            return Err(format!(
                "download {id} cannot open: it is {}{}",
                item.state.label(),
                if item.exists {
                    ""
                } else {
                    " and its file is gone"
                }
            ));
        }
        if item.danger.needs_acceptance() {
            return Err(format!(
                "download {id} danger is {}; accept it before opening",
                item.danger.label()
            ));
        }
        Ok(item.clone())
    }

    /// Validate `downloads.show` / `getFileIcon`: a file
    /// must be present to reveal or iconify.
    pub fn check_show(&self, id: i64) -> Result<DownloadItem, String> {
        let item = self
            .items
            .get(&id)
            .ok_or_else(|| format!("no download with ID {id}"))?;
        if !item.exists {
            return Err(format!("download {id} file does not exist"));
        }
        Ok(item.clone())
    }

    /// Browser restart: incognito records die, live
    /// transfers restore as interrupted/`USER_SHUTDOWN`,
    /// suggestions and prompts die. Returns erased ids.
    pub fn browser_restart(&mut self, now_ms: i64) -> Vec<i64> {
        let incognito: Vec<i64> = self
            .items
            .values()
            .filter(|item| item.incognito)
            .map(|item| item.id)
            .collect();
        for id in &incognito {
            self.items.remove(id);
        }
        for item in self.items.values_mut() {
            if item.state == DownloadState::InProgress {
                item.state = DownloadState::Interrupted;
                item.error = Some(InterruptReason::UserShutdown);
                item.can_resume = item.bytes_received > 0
                    && (item.total_bytes < 0 || item.bytes_received < item.total_bytes);
                item.paused = false;
                item.pending_prompt = false;
                item.exists = item.bytes_received > 0;
                item.end_time_ms = Some(now_ms);
                item.estimated_end_time_ms = None;
            }
        }
        self.suggestions.clear();
        incognito
    }
}

/// Chrome `DownloadDelta` between two snapshots; `None`
/// when no delta field changed.
pub fn delta_between(before: &DownloadItem, after: &DownloadItem) -> Option<DownloadDelta> {
    let mut fields: Vec<(String, DeltaValue, DeltaValue)> = Vec::new();
    let mut text = |name: &str, old: &str, new: &str| {
        if old != new {
            fields.push((
                name.to_string(),
                DeltaValue::Str(old.to_string()),
                DeltaValue::Str(new.to_string()),
            ));
        }
    };
    text("url", &before.url, &after.url);
    text("finalUrl", &before.final_url, &after.final_url);
    text("filename", &before.filename, &after.filename);
    text("danger", before.danger.label(), after.danger.label());
    text("mime", &before.mime, &after.mime);
    text(
        "startTime",
        &iso8601_ms(before.start_time_ms),
        &iso8601_ms(after.start_time_ms),
    );
    text("state", before.state.label(), after.state.label());
    let mut flag = |name: &str, old: bool, new: bool| {
        if old != new {
            fields.push((
                name.to_string(),
                DeltaValue::Bool(old),
                DeltaValue::Bool(new),
            ));
        }
    };
    flag("paused", before.paused, after.paused);
    flag("canResume", before.can_resume, after.can_resume);
    flag("exists", before.exists, after.exists);
    let mut number = |name: &str, old: i64, new: i64| {
        if old != new {
            fields.push((
                name.to_string(),
                DeltaValue::Num(old as f64),
                DeltaValue::Num(new as f64),
            ));
        }
    };
    number("totalBytes", before.total_bytes, after.total_bytes);
    number("fileSize", before.file_size, after.file_size);
    let opt_text = |value: Option<i64>| value.map(iso8601_ms);
    if before.end_time_ms != after.end_time_ms {
        fields.push((
            "endTime".to_string(),
            opt_text(before.end_time_ms).map_or(DeltaValue::Null, DeltaValue::Str),
            opt_text(after.end_time_ms).map_or(DeltaValue::Null, DeltaValue::Str),
        ));
    }
    if before.error != after.error {
        fields.push((
            "error".to_string(),
            before
                .error
                .map_or(DeltaValue::Null, |e| DeltaValue::Str(e.label().to_string())),
            after
                .error
                .map_or(DeltaValue::Null, |e| DeltaValue::Str(e.label().to_string())),
        ));
    }
    if fields.is_empty() {
        None
    } else {
        Some(DownloadDelta {
            id: after.id,
            fields,
        })
    }
}

// ---------------------------------------------------------------- persistence

impl ExtensionDownloads {
    /// Serialize history (incognito excluded) and shelf
    /// preferences. Length-prefixed fields;
    /// [`Self::from_state`] re-validates everything, so a
    /// tampered file cannot smuggle in a record `create`
    /// would refuse.
    pub fn save_state(&self) -> String {
        let mut out = String::from("CRABBY-EXTENSION-DOWNLOADS 1\n");
        let field = |out: &mut String, value: &str| {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        };
        field(&mut out, &self.next_id.to_string());
        let kept: Vec<&DownloadItem> = self.items.values().filter(|item| !item.incognito).collect();
        field(&mut out, &kept.len().to_string());
        for item in kept {
            field(&mut out, &item.id.to_string());
            field(&mut out, &item.url);
            field(&mut out, &item.final_url);
            field(&mut out, &item.referrer);
            field(&mut out, &item.filename);
            field(&mut out, item.danger.label());
            field(&mut out, &item.mime);
            field(&mut out, &item.start_time_ms.to_string());
            field(
                &mut out,
                &item.end_time_ms.map(|t| t.to_string()).unwrap_or_default(),
            );
            field(&mut out, item.state.label());
            field(&mut out, if item.paused { "1" } else { "0" });
            field(&mut out, if item.can_resume { "1" } else { "0" });
            field(&mut out, item.error.map(|e| e.label()).unwrap_or_default());
            field(&mut out, &item.bytes_received.to_string());
            field(&mut out, &item.total_bytes.to_string());
            field(&mut out, &item.file_size.to_string());
            field(&mut out, if item.exists { "1" } else { "0" });
            field(
                &mut out,
                item.by_extension_id.as_deref().unwrap_or_default(),
            );
            field(
                &mut out,
                item.by_extension_name.as_deref().unwrap_or_default(),
            );
            field(&mut out, &item.method);
            field(&mut out, item.conflict_action.label());
            field(&mut out, if item.save_as { "1" } else { "0" });
        }
        field(&mut out, &self.shelf.len().to_string());
        for (extension_id, enabled) in &self.shelf {
            field(&mut out, extension_id);
            field(&mut out, if *enabled { "1" } else { "0" });
        }
        out
    }

    pub fn from_state(state: &str) -> Result<ExtensionDownloads, String> {
        if state.len() > MAX_DOWNLOAD_STATE_BYTES {
            return Err(format!(
                "download history state exceeds {MAX_DOWNLOAD_STATE_BYTES} bytes"
            ));
        }
        let mut reader = StateReader { rest: state };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-DOWNLOADS 1" {
            return Err(format!(
                "unknown download history state header \"{header}\""
            ));
        }
        let next_id: i64 = reader
            .field()?
            .parse()
            .map_err(|_| "invalid next download ID in state".to_string())?;
        if next_id < 1 {
            return Err("invalid next download ID in state".into());
        }
        let count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid download count in state".to_string())?;
        if count > MAX_DOWNLOAD_ITEMS {
            return Err("download count past cap in state".into());
        }
        let mut downloads = ExtensionDownloads {
            next_id,
            ..ExtensionDownloads::new()
        };
        let flag = |raw: &str| -> Result<bool, String> {
            match raw {
                "1" => Ok(true),
                "0" => Ok(false),
                _ => Err("invalid flag in download history state".into()),
            }
        };
        let number = |raw: &str, what: &str| -> Result<i64, String> {
            raw.parse()
                .map_err(|_| format!("invalid {what} in download history state"))
        };
        for _ in 0..count {
            let id = number(&reader.field()?, "download ID")?;
            if id < 1 || id >= next_id {
                return Err("download ID out of range in state".into());
            }
            let url = validate_download_url(&reader.field()?)?;
            let final_url = validate_download_url(&reader.field()?)?;
            let referrer_raw = reader.field()?;
            let referrer = if referrer_raw.is_empty() {
                String::new()
            } else {
                validate_download_url(&referrer_raw)?
            };
            let filename = validate_download_filename(&reader.field()?)?;
            let danger = DangerType::parse(&reader.field()?)?;
            let mime_raw = reader.field()?;
            let mime = if mime_raw.is_empty() {
                String::new()
            } else {
                validate_mime(&mime_raw)?
            };
            let start_time_ms = number(&reader.field()?, "start time")?;
            let end_raw = reader.field()?;
            let end_time_ms = if end_raw.is_empty() {
                None
            } else {
                Some(number(&end_raw, "end time")?)
            };
            let state = DownloadState::parse(&reader.field()?)?;
            let paused = flag(&reader.field()?)?;
            let can_resume = flag(&reader.field()?)?;
            let error_raw = reader.field()?;
            let error = if error_raw.is_empty() {
                None
            } else {
                Some(InterruptReason::parse(&error_raw)?)
            };
            let bytes_received = number(&reader.field()?, "bytes received")?;
            let total_bytes = number(&reader.field()?, "total bytes")?;
            let file_size = number(&reader.field()?, "file size")?;
            if bytes_received < 0 || total_bytes < -1 || file_size < -1 {
                return Err("negative byte count in download history state".into());
            }
            if total_bytes >= 0 && bytes_received > total_bytes && state != DownloadState::Complete
            {
                return Err("bytes received past total in download history state".into());
            }
            let exists = flag(&reader.field()?)?;
            let by_raw = reader.field()?;
            let by_extension_id = if by_raw.is_empty() {
                None
            } else if is_valid_extension_id(&by_raw) {
                Some(by_raw)
            } else {
                return Err("invalid by-extension ID in download history state".into());
            };
            let name_raw = reader.field()?;
            let by_extension_name = if name_raw.is_empty() {
                None
            } else {
                Some(name_raw.chars().take(256).collect())
            };
            let method = reader.field()?;
            if method != "GET" && method != "POST" {
                return Err("invalid download method in state".into());
            }
            let conflict_action = FilenameConflictAction::parse(&reader.field()?)?;
            let save_as = flag(&reader.field()?)?;
            // A live transfer cannot survive a restart.
            let (state, error, paused, can_resume, end_time_ms) =
                if state == DownloadState::InProgress {
                    (
                        DownloadState::Interrupted,
                        Some(InterruptReason::UserShutdown),
                        false,
                        bytes_received > 0 && (total_bytes < 0 || bytes_received < total_bytes),
                        end_time_ms.or(Some(start_time_ms)),
                    )
                } else {
                    (state, error, paused, can_resume, end_time_ms)
                };
            let item = DownloadItem {
                id,
                url,
                final_url,
                referrer,
                filename,
                incognito: false,
                danger,
                mime,
                start_time_ms,
                end_time_ms,
                estimated_end_time_ms: None,
                state,
                paused,
                can_resume,
                error,
                bytes_received,
                total_bytes,
                file_size,
                exists,
                by_extension_id,
                by_extension_name,
                method,
                request_headers: Vec::new(),
                request_body: None,
                conflict_action,
                save_as,
                filename_determined: true,
                pending_prompt: false,
            };
            if downloads.items.insert(id, item).is_some() {
                return Err("duplicate download ID in state".into());
            }
        }
        let shelf_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid shelf count in download history state".to_string())?;
        if shelf_count > 4096 {
            return Err("shelf count past cap in download history state".into());
        }
        for _ in 0..shelf_count {
            let extension_id = reader.field()?;
            if !is_valid_extension_id(&extension_id) {
                return Err("invalid shelf extension ID in download history state".into());
            }
            let enabled = flag(&reader.field()?)?;
            if downloads.shelf.insert(extension_id, enabled).is_some() {
                return Err("duplicate shelf entry in download history state".into());
            }
        }
        if !reader.rest.is_empty() {
            return Err("trailing data in download history state".into());
        }
        Ok(downloads)
    }
}

struct StateReader<'a> {
    rest: &'a str,
}

impl<'a> StateReader<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        let (line, rest) = self
            .rest
            .split_once('\n')
            .ok_or_else(|| "truncated download history state".to_string())?;
        self.rest = rest;
        Ok(line)
    }
    fn field(&mut self) -> Result<String, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "invalid field length in download history state".to_string())?;
        if len > self.rest.len() {
            return Err("truncated download history state".into());
        }
        let (value, rest) = self.rest.split_at(len);
        let value = value.to_string();
        self.rest = rest
            .strip_prefix('\n')
            .ok_or_else(|| "malformed download history state".to_string())?;
        Ok(value)
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const EXT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const EXT2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn options(url: &str) -> DownloadOptions {
        DownloadOptions {
            url: url.to_string(),
            by_extension_id: Some(EXT.to_string()),
            by_extension_name: Some("Fixture".into()),
            ..DownloadOptions::default()
        }
    }

    #[test]
    fn create_validates_url_filename_method_headers() {
        let mut downloads = ExtensionDownloads::new();
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "chrome://settings",
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/x.zip",
            "https://user:secret@example.com/x.zip",
            "ftp://example.com/x.zip",
            "https://example.com/a b.zip",
            "data:text/plain",
            "blob:file:///tmp/x",
            "",
        ] {
            assert!(
                downloads.create(&options(bad), 1_000).is_err(),
                "must refuse {bad}"
            );
        }
        for bad_name in [
            "/abs.zip",
            "../escape.zip",
            "a/../../escape.zip",
            "C:\\evil.zip",
            "\\\\server\\share.zip",
            "a//b.zip",
            "./x.zip",
            "",
        ] {
            let mut opts = options("https://example.com/x.zip");
            opts.filename = Some(bad_name.to_string());
            assert!(
                downloads.create(&opts, 1_000).is_err(),
                "must refuse {bad_name}"
            );
        }
        let mut opts = options("https://example.com/x.zip");
        opts.method = Some("DELETE".into());
        assert!(downloads.create(&opts, 1_000).is_err());
        let mut opts = options("https://example.com/x.zip");
        opts.body = Some("x".into());
        assert!(downloads.create(&opts, 1_000).is_err(), "body needs POST");
        let mut opts = options("https://example.com/x.zip");
        opts.headers = vec![("Cookie".into(), "session=1".into())];
        assert!(downloads.create(&opts, 1_000).is_err());
        let mut opts = options("https://example.com/x.zip");
        opts.headers = vec![("X-Test".into(), "1".into()), ("x-test".into(), "2".into())];
        assert!(downloads.create(&opts, 1_000).is_err(), "duplicate header");
        // Happy path: subdirectories, POST, data URL, exe danger.
        let mut opts = options("https://example.com/files/report.pdf?dl=1");
        opts.filename = Some("docs/2026/report.pdf".into());
        let (item, changes) = downloads.create(&opts, 1_000).unwrap();
        assert_eq!(item.filename, "docs/2026/report.pdf");
        assert_eq!(item.danger, DangerType::Safe);
        assert_eq!(changes.len(), 2);
        assert!(matches!(changes[0], DownloadChange::Created(_)));
        assert!(matches!(changes[1], DownloadChange::DeterminingFilename(_)));
        let (exe, _) = downloads
            .create(&options("https://example.com/setup.exe"), 2_000)
            .unwrap();
        assert_eq!(exe.danger, DangerType::Uncommon);
        assert_eq!(exe.filename, "setup.exe");
        let (data, _) = downloads
            .create(&options("data:text/plain,hello"), 3_000)
            .unwrap();
        assert_eq!(data.filename, "download");
        // Bidi spoofing cannot survive sanitization.
        let mut opts = options("https://example.com/x.zip");
        opts.filename = Some("report\u{202e}fdp.exe".into());
        let (spoof, _) = downloads.create(&opts, 4_000).unwrap();
        assert!(!spoof.filename.contains('\u{202e}'));
    }

    #[test]
    fn conflict_actions_uniquify_overwrite_prompt() {
        let mut downloads = ExtensionDownloads::new();
        let (first, _) = downloads
            .create(&options("https://example.com/a.zip"), 1_000)
            .unwrap();
        downloads.complete(first.id, Some(10), None, 1_500).unwrap();
        // Uniquify against the existing file.
        let (second, _) = downloads
            .create(&options("https://example.com/a.zip"), 2_000)
            .unwrap();
        assert_eq!(second.filename, "a (2).zip");
        downloads
            .complete(second.id, Some(10), None, 2_500)
            .unwrap();
        // Overwrite displaces both existing copies by name:
        // only the exact-name holder flips exists=false.
        let mut opts = options("https://example.com/a.zip");
        opts.conflict_action = Some(FilenameConflictAction::Overwrite);
        let (third, changes) = downloads.create(&opts, 3_000).unwrap();
        assert_eq!(third.filename, "a.zip");
        assert!(!downloads.get(first.id).unwrap().exists);
        assert!(downloads.get(second.id).unwrap().exists);
        assert!(changes
            .iter()
            .any(|c| matches!(c, DownloadChange::Changed(d) if d.id == first.id)));
        downloads.complete(third.id, Some(10), None, 3_500).unwrap();
        // Prompt parks until resolved; cancelling interrupts.
        let mut opts = options("https://example.com/b.zip");
        opts.save_as = true;
        let (prompted, _) = downloads.create(&opts, 4_000).unwrap();
        assert!(prompted.pending_prompt);
        assert!(downloads
            .complete(prompted.id, Some(1), None, 4_100)
            .is_err());
        let (cancelled, _) = downloads
            .resolve_filename_prompt(prompted.id, None, 4_200)
            .unwrap();
        assert_eq!(cancelled.state, DownloadState::Interrupted);
        assert_eq!(cancelled.error, Some(InterruptReason::UserCanceled));
        // A chosen name is uniquified and clears the prompt.
        let mut opts = options("https://example.com/c.zip");
        opts.conflict_action = Some(FilenameConflictAction::Prompt);
        let (prompted, _) = downloads.create(&opts, 5_000).unwrap();
        let (chosen, _) = downloads
            .resolve_filename_prompt(prompted.id, Some("a.zip"), 5_100)
            .unwrap();
        assert_eq!(chosen.filename, "a (3).zip");
        assert!(!chosen.pending_prompt && chosen.filename_determined);
    }

    #[test]
    fn filename_arbitration_first_suggestion_wins() {
        let mut downloads = ExtensionDownloads::new();
        let (item, _) = downloads
            .create(&options("https://example.com/dl?id=9"), 1_000)
            .unwrap();
        downloads
            .suggest_filename(
                item.id,
                EXT,
                "from-ext.zip",
                FilenameConflictAction::Uniquify,
            )
            .unwrap();
        downloads
            .suggest_filename(
                item.id,
                EXT2,
                "second.zip",
                FilenameConflictAction::Uniquify,
            )
            .unwrap();
        // Re-suggesting replaces in place, keeping priority.
        downloads
            .suggest_filename(
                item.id,
                EXT,
                "renamed.zip",
                FilenameConflictAction::Uniquify,
            )
            .unwrap();
        let (final_item, changes) = downloads
            .finalize_filename(item.id, Some("server.zip"))
            .unwrap();
        assert_eq!(final_item.filename, "renamed.zip");
        assert!(final_item.filename_determined);
        assert!(changes.iter().any(|c| matches!(
            c,
            DownloadChange::Changed(d)
                if d.fields.iter().any(|(name, _, _)| name == "filename")
        )));
        assert!(downloads
            .suggest_filename(item.id, EXT, "late.zip", FilenameConflictAction::Uniquify)
            .is_err());
        // No suggestion: server name wins; hostile server
        // names fall back to the requested name.
        let (item2, _) = downloads
            .create(&options("https://example.com/other.bin"), 2_000)
            .unwrap();
        let (final2, _) = downloads
            .finalize_filename(item2.id, Some("../evil.zip"))
            .unwrap();
        assert_eq!(final2.filename, "other.bin");
        let (item3, _) = downloads
            .create(&options("https://example.com/third.bin"), 3_000)
            .unwrap();
        let (final3, _) = downloads
            .finalize_filename(item3.id, Some("Server Name.zip"))
            .unwrap();
        assert_eq!(final3.filename, "Server Name.zip");
    }

    #[test]
    fn lifecycle_pause_resume_cancel_complete_interrupt() {
        let mut downloads = ExtensionDownloads::new();
        let (item, _) = downloads
            .create(&options("https://example.com/big.iso"), 1_000)
            .unwrap();
        assert!(downloads.resume(item.id).is_err());
        let changes = downloads.pause(item.id).unwrap();
        assert!(matches!(&changes[0], DownloadChange::Changed(d)
            if d.fields.iter().any(|(n, _, v)| n == "paused" && *v == DeltaValue::Bool(true))));
        assert!(downloads.pause(item.id).is_err());
        downloads.resume(item.id).unwrap();
        // Progress: bytes alone fire no delta; total does.
        let changes = downloads.record_progress(item.id, 500, -1, None).unwrap();
        assert!(changes.is_empty());
        let changes = downloads
            .record_progress(item.id, 600, 1_000, Some(9_000))
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert!(downloads
            .record_progress(item.id, 100, 1_000, None)
            .is_err());
        assert!(downloads.record_progress(item.id, 700, 650, None).is_err());
        downloads
            .record_redirect(item.id, "https://cdn.example.com/big.iso")
            .unwrap();
        downloads
            .record_response(item.id, "Application/X-ISO9660-Image", 1_000)
            .unwrap();
        assert_eq!(
            downloads.get(item.id).unwrap().mime,
            "application/x-iso9660-image"
        );
        downloads
            .complete(item.id, Some(1_000), None, 2_000)
            .unwrap();
        let done = downloads.get(item.id).unwrap();
        assert_eq!(done.state, DownloadState::Complete);
        assert!(done.exists && done.file_size == 1_000 && done.end_time_ms == Some(2_000));
        assert!(downloads.pause(item.id).is_err());
        assert!(downloads.cancel(item.id, 2_100).is_err());
        assert!(downloads
            .interrupt(item.id, InterruptReason::NetworkFailed, true, 2_100)
            .is_err());
        // Interrupt + resume + cancel.
        let (item2, _) = downloads
            .create(&options("https://example.com/flaky.zip"), 3_000)
            .unwrap();
        downloads.record_progress(item2.id, 10, 100, None).unwrap();
        downloads
            .interrupt(item2.id, InterruptReason::NetworkDisconnected, true, 3_500)
            .unwrap();
        assert!(downloads.get(item2.id).unwrap().exists);
        downloads.resume(item2.id).unwrap();
        downloads.cancel(item2.id, 4_000).unwrap();
        let cancelled = downloads.get(item2.id).unwrap();
        assert_eq!(cancelled.error, Some(InterruptReason::UserCanceled));
        assert!(!cancelled.can_resume);
        assert!(downloads.resume(item2.id).is_err());
        assert!(downloads.pause(999).is_err());
    }

    #[test]
    fn danger_acceptance_and_open_gating() {
        let mut downloads = ExtensionDownloads::new();
        let (item, _) = downloads
            .create(&options("https://example.com/tool.exe"), 1_000)
            .unwrap();
        downloads.complete(item.id, Some(5), None, 1_500).unwrap();
        assert!(
            downloads.check_open(item.id).is_err(),
            "uncommon must accept"
        );
        downloads.check_accept_danger(item.id).unwrap();
        downloads
            .resolve_accept_danger(item.id, true, 1_600)
            .unwrap();
        assert_eq!(downloads.get(item.id).unwrap().danger, DangerType::Accepted);
        downloads.check_open(item.id).unwrap();
        assert!(downloads.check_accept_danger(item.id).is_err());
        // Refusing acceptance cancels a live dangerous item.
        let (item2, _) = downloads
            .create(&options("https://example.com/bad.zip"), 2_000)
            .unwrap();
        downloads.set_danger(item2.id, DangerType::Content).unwrap();
        downloads
            .resolve_accept_danger(item2.id, false, 2_100)
            .unwrap();
        let refused = downloads.get(item2.id).unwrap();
        assert_eq!(refused.state, DownloadState::Interrupted);
        assert_eq!(refused.error, Some(InterruptReason::UserCanceled));
        // removeFile / show gating.
        assert!(downloads.check_show(item.id).is_ok());
        let (removed, _) = downloads.remove_file(item.id).unwrap();
        assert!(!removed.exists);
        assert!(downloads.remove_file(item.id).is_err());
        assert!(downloads.check_show(item.id).is_err());
    }

    #[test]
    fn search_filters_order_limit_and_erase() {
        let mut downloads = ExtensionDownloads::new();
        let mut ids = Vec::new();
        for (index, name) in ["alpha.zip", "beta.pdf", "gamma.zip"].iter().enumerate() {
            let (item, _) = downloads
                .create(
                    &options(&format!("https://example.com/{name}")),
                    1_000 + index as i64 * 1_000,
                )
                .unwrap();
            downloads
                .record_response(
                    item.id,
                    if name.ends_with(".pdf") {
                        "application/pdf"
                    } else {
                        "application/zip"
                    },
                    100 * (index as i64 + 1),
                )
                .unwrap();
            downloads
                .complete(
                    item.id,
                    Some(100 * (index as i64 + 1)),
                    None,
                    1_500 + index as i64 * 1_000,
                )
                .unwrap();
            ids.push(item.id);
        }
        let (live, _) = downloads
            .create(&options("https://example.com/live.zip"), 9_000)
            .unwrap();
        // Default order: newest first.
        let all = downloads.search(&DownloadQuery::default()).unwrap();
        assert_eq!(all[0].id, live.id);
        assert_eq!(all.len(), 4);
        let zips = downloads
            .search(&DownloadQuery {
                filename_regex: Some(r"\.zip$".into()),
                order_by: vec!["filename".into()],
                ..DownloadQuery::default()
            })
            .unwrap();
        assert_eq!(
            zips.iter().map(|i| i.filename.as_str()).collect::<Vec<_>>(),
            ["alpha.zip", "gamma.zip", "live.zip"]
        );
        let filtered = downloads
            .search(&DownloadQuery {
                query: Some(vec!["EXAMPLE".into(), "gamma".into()]),
                mime: Some("application/zip".into()),
                total_bytes_greater: Some(200),
                started_after_ms: Some(2_500),
                state: Some(DownloadState::Complete),
                ..DownloadQuery::default()
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, ids[2]);
        let limited = downloads
            .search(&DownloadQuery {
                order_by: vec!["-totalBytes".into(), "startTime".into()],
                limit: Some(2),
                ..DownloadQuery::default()
            })
            .unwrap();
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].id, ids[2]);
        assert!(downloads
            .search(&DownloadQuery {
                filename_regex: Some("([".into()),
                ..DownloadQuery::default()
            })
            .is_err());
        assert!(downloads
            .search(&DownloadQuery {
                order_by: vec!["bogus".into()],
                ..DownloadQuery::default()
            })
            .is_err());
        // Erase skips the live item.
        let (erased, changes) = downloads.erase(&DownloadQuery::default()).unwrap();
        assert_eq!(erased.len(), 3);
        assert_eq!(changes.len(), 3);
        assert!(downloads.get(live.id).is_some());
    }

    #[test]
    fn persistence_round_trip_incognito_and_hostile() {
        let mut downloads = ExtensionDownloads::new();
        let (done, _) = downloads
            .create(&options("https://example.com/keep.zip"), 1_000)
            .unwrap();
        downloads
            .complete(done.id, Some(42), Some("application/zip"), 1_500)
            .unwrap();
        let (live, _) = downloads
            .create(&options("https://example.com/live.zip"), 2_000)
            .unwrap();
        downloads.record_progress(live.id, 10, 100, None).unwrap();
        let mut secret = options("https://example.com/secret.zip");
        secret.incognito = true;
        let (hidden, _) = downloads.create(&secret, 3_000).unwrap();
        downloads.set_shelf_enabled(EXT, false);
        let state = downloads.save_state();
        assert!(!state.contains("secret.zip"), "incognito never persists");
        let restored = ExtensionDownloads::from_state(&state).unwrap();
        assert_eq!(restored.len(), 2);
        assert!(restored.get(hidden.id).is_none());
        let restored_live = restored.get(live.id).unwrap();
        assert_eq!(restored_live.state, DownloadState::Interrupted);
        assert_eq!(restored_live.error, Some(InterruptReason::UserShutdown));
        assert!(restored_live.can_resume);
        assert!(!restored.shelf_enabled(EXT));
        assert!(restored.shelf_enabled(EXT2));
        // IDs never reuse after restore.
        let mut restored = restored;
        let (next, _) = restored
            .create(&options("https://example.com/next.zip"), 4_000)
            .unwrap();
        assert!(next.id > hidden.id);
        // Hostile states refuse whole.
        assert!(ExtensionDownloads::from_state("junk").is_err());
        assert!(ExtensionDownloads::from_state(&format!("{state}trailing")).is_err());
        let tampered = state.replacen("keep.zip", "../evil.zip", 1);
        // Length prefix no longer matches: refused either way.
        assert!(ExtensionDownloads::from_state(&tampered).is_err());
        assert!(ExtensionDownloads::from_state(&"x".repeat(MAX_DOWNLOAD_STATE_BYTES + 1)).is_err());
        // Browser restart: incognito dies, live interrupts.
        let erased = downloads.browser_restart(9_000);
        assert_eq!(erased, vec![hidden.id]);
        assert_eq!(
            downloads.get(live.id).unwrap().error,
            Some(InterruptReason::UserShutdown)
        );
    }

    #[test]
    fn iso8601_round_trip_and_refusals() {
        assert_eq!(iso8601_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(parse_iso8601_ms("1970-01-01T00:00:00.000Z").unwrap(), 0);
        assert_eq!(
            parse_iso8601_ms("2026-12-23T10:52:00Z").unwrap(),
            parse_iso8601_ms("2026-12-23T05:52:00-05:00").unwrap()
        );
        let ms = parse_iso8601_ms("2024-02-29T23:59:59.999Z").unwrap();
        assert_eq!(iso8601_ms(ms), "2024-02-29T23:59:59.999Z");
        for bad in [
            "2026-02-31T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-23 10:52:00Z",
            "2026-12-23T10:52:00",
            "not a time",
            "2026-12-23T25:00:00Z",
        ] {
            assert!(parse_iso8601_ms(bad).is_err(), "must refuse {bad}");
        }
    }

    #[test]
    fn seeded_hostile_inputs_never_panic() {
        let mut downloads = ExtensionDownloads::new();
        let mut seed = 0x2545_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..500 {
            let junk: String = (0..(next() % 80))
                .map(|_| char::from_u32((next() % 0x300) as u32).unwrap_or('x'))
                .collect();
            let _ = validate_download_url(&junk);
            let _ = validate_download_filename(&junk);
            let _ = parse_iso8601_ms(&junk);
            let _ = ExtensionDownloads::from_state(&junk);
            let mut opts = options(&format!("https://example.com/{round}.zip"));
            opts.filename = Some(junk.clone());
            let _ = downloads.create(&opts, round);
            let _ = downloads.search(&DownloadQuery {
                filename_regex: Some(junk.clone()),
                url_regex: Some(junk),
                ..DownloadQuery::default()
            });
        }
    }
}
