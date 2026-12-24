//! Per-extension storage isolation: the `chrome.storage`
//! model layer (local / sync / session / managed areas),
//! keyed by validated extension ID so one extension can
//! never read, overwrite, exhaust, or enumerate another
//! extension's data.
//!
//! This closes the "per-extension storage isolation" item in
//! GAPS.md. It sits beside the manifest model
//! ([`crate::extensions`]), the package layer
//! ([`crate::extension_package`]) and the installed-extension
//! registry ([`crate::extension_registry`]): the registry
//! decides what is installed and granted; this store is
//! provisioned per installed extension with the granted
//! `storage` / `unlimitedStorage` permissions and then
//! answers the storage operations a future `chrome.*` /
//! `browser.*` runtime would dispatch.
//!
//! Semantics modeled on Chrome's `chrome.storage`:
//! - Four areas with Chrome quotas: local and session
//!   10 MiB, sync 100 KiB total / 8 KiB per item / 512 items,
//!   sync write-rate limits (120/minute, 1800/hour).
//!   `unlimitedStorage` lifts the local quota to a labeled
//!   subset cap instead of literally unbounded.
//! - `get` with no keys / a key list / a defaults object,
//!   `set` / `remove` / `clear` / `getBytesInUse` /
//!   `getKeys`, all-or-nothing batches (a quota or validity
//!   refusal applies nothing), and `onChanged`-shaped change
//!   records (only keys whose value actually changed).
//! - The managed area is policy-owned: extension contexts
//!   read it, only the host sets it
//!   ([`ExtensionStorage::set_managed_policy`]).
//! - The session area is memory-only (never persisted,
//!   cleared wholesale on browser restart) and defaults to
//!   trusted contexts only; `setAccessLevel` can open it to
//!   untrusted (content-script) contexts, per extension.
//! - Values are JSON values. Item size is the key length
//!   plus the canonical JSON length of the value (UTF-8
//!   bytes; Chrome counts UTF-16 code units, so non-ASCII
//!   items measure slightly larger here -- conservative,
//!   labeled).
//! - Bounded persistence in the registry's length-prefixed
//!   state format, re-validated whole on load (IDs, quotas,
//!   caps, duplicate keys); session data and the sync
//!   write-rate log are excluded by design, so the rate
//!   budget resets on restart (labeled).
//!
//! Honest scope: this is the model layer only. There is
//! still no extension runtime and no `chrome.*` JS surface
//! dispatching into it, sync data is stored locally (no
//! account sync transport exists), and nothing here is
//! wired into the shell yet. Values are never exposed
//! through counts/health queries.

use std::collections::{BTreeMap, BTreeSet};

use crate::extension_package::is_valid_extension_id;

/// Extensions that may hold storage at once (matches the
/// registry's installed-extension cap).
pub const MAX_STORAGE_EXTENSIONS: usize = 256;
/// Local area quota in bytes (Chrome `QUOTA_BYTES`).
pub const LOCAL_QUOTA_BYTES: usize = 10_485_760;
/// Session area quota in bytes (Chrome `QUOTA_BYTES`).
pub const SESSION_QUOTA_BYTES: usize = 10_485_760;
/// Sync area total quota in bytes (Chrome `QUOTA_BYTES`).
pub const SYNC_QUOTA_BYTES: usize = 102_400;
/// Sync per-item quota in bytes (Chrome
/// `QUOTA_BYTES_PER_ITEM`): key length + JSON value length.
pub const SYNC_QUOTA_BYTES_PER_ITEM: usize = 8_192;
/// Sync item-count cap (Chrome `MAX_ITEMS`).
pub const SYNC_MAX_ITEMS: usize = 512;
/// Sync write operations per minute (Chrome
/// `MAX_WRITE_OPERATIONS_PER_MINUTE`).
pub const SYNC_MAX_WRITES_PER_MINUTE: usize = 120;
/// Sync write operations per hour (Chrome
/// `MAX_WRITE_OPERATIONS_PER_HOUR`).
pub const SYNC_MAX_WRITES_PER_HOUR: usize = 1_800;
/// Managed area quota in bytes. Chrome publishes no managed
/// quota constant; this labeled subset cap keeps a hostile
/// or broken policy payload bounded like the local area.
pub const MANAGED_QUOTA_BYTES: usize = 10_485_760;
/// Local quota with `unlimitedStorage`. Chrome removes the
/// quota; this labeled subset cap keeps one extension from
/// filling the disk through the model layer.
pub const UNLIMITED_LOCAL_QUOTA_BYTES: usize = 256 * 1024 * 1024;
/// Longest storage key accepted, in bytes (labeled subset
/// cap; Chrome bounds keys only through the item quotas).
pub const MAX_STORAGE_KEY_BYTES: usize = 8_192;
/// Deepest value nesting accepted (matches the manifest
/// JSON depth cap).
pub const MAX_STORAGE_VALUE_DEPTH: usize = 64;
/// Most JSON nodes in one value (labeled subset cap, so a
/// 10 MiB `[0,0,...]` cannot expand into unbounded memory).
pub const MAX_STORAGE_VALUE_NODES: usize = 250_000;
/// Persisted state accepted by [`ExtensionStorage::from_state`].
pub const MAX_STORAGE_STATE_BYTES: usize = 128 * 1024 * 1024;

// ---------------------------------------------------------------- values

/// A JSON value as stored. Object keys are sorted
/// (canonical form), numbers are finite `f64` (NaN and
/// infinities are refused at every entry point, as JSON
/// cannot carry them).
#[derive(Clone, Debug, PartialEq)]
pub enum StorageValue {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<StorageValue>),
    Obj(BTreeMap<String, StorageValue>),
}

impl StorageValue {
    /// Canonical JSON text: sorted object keys, minimal
    /// string escaping, integers without a fraction. This
    /// text is what item-size accounting measures and what
    /// persistence stores.
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            StorageValue::Null => out.push_str("null"),
            StorageValue::Bool(true) => out.push_str("true"),
            StorageValue::Bool(false) => out.push_str("false"),
            StorageValue::Num(n) => out.push_str(&format_number(*n)),
            StorageValue::Str(s) => write_json_string(s, out),
            StorageValue::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            StorageValue::Obj(pairs) => {
                out.push('{');
                for (i, (key, value)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    value.write_json(out);
                }
                out.push('}');
            }
        }
    }

    /// Parse one JSON value under the storage caps (depth,
    /// nodes, duplicate object keys refused rather than
    /// last-wins). Used by persistence re-validation and
    /// available to a future JS dispatch layer.
    pub fn from_json(input: &str) -> Result<StorageValue, StorageError> {
        let mut parser = ValueParser {
            bytes: input.as_bytes(),
            pos: 0,
            nodes: 0,
        };
        let value = parser.value(0)?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(StorageError::InvalidValue(format!(
                "trailing data after the JSON value at byte {}",
                parser.pos
            )));
        }
        Ok(value)
    }

    /// Validate a directly-constructed value (finite numbers,
    /// depth and node caps) before it may be stored.
    fn validate(&self) -> Result<(), StorageError> {
        fn walk(value: &StorageValue, depth: usize, nodes: &mut usize) -> Result<(), StorageError> {
            if depth > MAX_STORAGE_VALUE_DEPTH {
                return Err(StorageError::InvalidValue(format!(
                    "value nesting past the {MAX_STORAGE_VALUE_DEPTH} depth cap"
                )));
            }
            *nodes += 1;
            if *nodes > MAX_STORAGE_VALUE_NODES {
                return Err(StorageError::InvalidValue(format!(
                    "value node count past the {MAX_STORAGE_VALUE_NODES} cap"
                )));
            }
            match value {
                StorageValue::Num(n) if !n.is_finite() => Err(StorageError::InvalidValue(
                    "numbers must be finite (JSON cannot carry NaN or Infinity)".into(),
                )),
                StorageValue::Arr(items) => {
                    for item in items {
                        walk(item, depth + 1, nodes)?;
                    }
                    Ok(())
                }
                StorageValue::Obj(pairs) => {
                    for value in pairs.values() {
                        walk(value, depth + 1, nodes)?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }
        walk(self, 0, &mut 0)
    }
}

fn format_number(n: f64) -> String {
    if n == 0.0 {
        // Preserve -0.0 like JSON.stringify does not need to,
        // but keep the sign so round-trips are exact.
        return if n.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
        return format!("{}", n as i64);
    }
    // Rust's Display for f64 is shortest round-trip decimal,
    // which is valid JSON (never exponent form for the
    // magnitudes JSON.stringify would exponentiate; the
    // value, not the spelling, is what round-trips).
    format!("{n}")
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct ValueParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl ValueParser<'_> {
    fn err(&self, msg: &str) -> StorageError {
        StorageError::InvalidValue(format!("{msg} at byte {}", self.pos))
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<StorageValue, StorageError> {
        if depth > MAX_STORAGE_VALUE_DEPTH {
            return Err(self.err("JSON nesting past the depth cap"));
        }
        self.nodes += 1;
        if self.nodes > MAX_STORAGE_VALUE_NODES {
            return Err(self.err("JSON node count past the cap"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut pairs = BTreeMap::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(StorageValue::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err(self.err("object key must be a string"));
                    }
                    let key = self.string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(self.err("expected ':' after object key"));
                    }
                    self.pos += 1;
                    let value = self.value(depth + 1)?;
                    if pairs.insert(key.clone(), value).is_some() {
                        return Err(StorageError::InvalidValue(format!(
                            "duplicate key \"{key}\" in stored value"
                        )));
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(StorageValue::Obj(pairs));
                        }
                        _ => return Err(self.err("expected ',' or '}' in object")),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(StorageValue::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(StorageValue::Arr(items));
                        }
                        _ => return Err(self.err("expected ',' or ']' in array")),
                    }
                }
            }
            Some(b'"') => Ok(StorageValue::Str(self.string()?)),
            Some(b't') => self.literal("true", StorageValue::Bool(true)),
            Some(b'f') => self.literal("false", StorageValue::Bool(false)),
            Some(b'n') => self.literal("null", StorageValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.err("expected a JSON value")),
        }
    }
    fn literal(&mut self, word: &str, value: StorageValue) -> Result<StorageValue, StorageError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("invalid literal"))
        }
    }
    fn hex4(&mut self) -> Result<u32, StorageError> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(c @ b'0'..=b'9') => u32::from(c - b'0'),
                Some(c @ b'a'..=b'f') => u32::from(c - b'a') + 10,
                Some(c @ b'A'..=b'F') => u32::from(c - b'A') + 10,
                _ => return Err(self.err("invalid \\u escape")),
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }
    fn string(&mut self) -> Result<String, StorageError> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xD800..0xDC00).contains(&first) {
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let second = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&second) {
                                        return Err(self.err(
                                            "high surrogate not followed by a low surrogate",
                                        ));
                                    }
                                    let cp = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                                    out.push(
                                        char::from_u32(cp)
                                            .ok_or_else(|| self.err("invalid surrogate pair"))?,
                                    );
                                } else {
                                    return Err(self.err("lone high surrogate in string"));
                                }
                            } else if (0xDC00..0xE000).contains(&first) {
                                return Err(self.err("lone low surrogate in string"));
                            } else {
                                out.push(
                                    char::from_u32(first)
                                        .ok_or_else(|| self.err("invalid \\u escape"))?,
                                );
                            }
                        }
                        _ => return Err(self.err("invalid string escape")),
                    }
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in string")),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unterminated string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }
    fn number(&mut self) -> Result<StorageValue, StorageError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("fraction needs at least one digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("exponent needs at least one digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number"))?;
        let n: f64 = text.parse().map_err(|_| self.err("invalid number"))?;
        if !n.is_finite() {
            return Err(self.err("number overflows to a non-finite value"));
        }
        Ok(StorageValue::Num(n))
    }
}

// ---------------------------------------------------------------- areas / errors

/// One `chrome.storage` area.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageArea {
    Local,
    Sync,
    Session,
    Managed,
}

impl StorageArea {
    /// Chrome's area name, as passed to `onChanged`.
    pub fn label(self) -> &'static str {
        match self {
            StorageArea::Local => "local",
            StorageArea::Sync => "sync",
            StorageArea::Session => "session",
            StorageArea::Managed => "managed",
        }
    }
    fn quota(self, unlimited_storage: bool) -> usize {
        match self {
            StorageArea::Local if unlimited_storage => UNLIMITED_LOCAL_QUOTA_BYTES,
            StorageArea::Local => LOCAL_QUOTA_BYTES,
            StorageArea::Sync => SYNC_QUOTA_BYTES,
            StorageArea::Session => SESSION_QUOTA_BYTES,
            StorageArea::Managed => MANAGED_QUOTA_BYTES,
        }
    }
}

/// Which kind of extension context is calling. Session
/// storage defaults to trusted contexts only (extension
/// pages and the background service worker); content
/// scripts are untrusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageContext {
    Trusted,
    Untrusted,
}

/// Session-area access level (`setAccessLevel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAccessLevel {
    TrustedContexts,
    TrustedAndUntrustedContexts,
}

/// Permissions the registry granted this extension, as they
/// affect storage. Supplied at provision time and on update;
/// storage itself survives permission changes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoragePermissions {
    /// The `storage` permission. Without it every area
    /// operation refuses (Chrome does not expose the API).
    pub storage: bool,
    /// The `unlimitedStorage` permission (local quota lift).
    pub unlimited_storage: bool,
}

/// Why a storage operation refused. Messages follow
/// Chrome's `runtime.lastError` wording where Chrome has
/// one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    InvalidExtensionId(String),
    UnknownExtension(String),
    /// No `storage` permission granted.
    PermissionDenied,
    /// Untrusted context touching a trusted-only session area.
    AccessLevelDenied,
    /// Extension context writing the managed area.
    ManagedReadOnly,
    QuotaExceeded {
        area: StorageArea,
        limit: usize,
        attempted: usize,
    },
    ItemTooLarge {
        key: String,
        size: usize,
        limit: usize,
    },
    TooManyItems {
        area: StorageArea,
        limit: usize,
    },
    /// Sync write-rate limit; `per_minute` picks the window.
    WriteRateExceeded {
        per_minute: bool,
    },
    InvalidKey(String),
    InvalidValue(String),
    TooManyExtensions,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::InvalidExtensionId(id) => {
                write!(f, "\"{id}\" is not a valid extension ID")
            }
            StorageError::UnknownExtension(id) => {
                write!(f, "extension {id} has no provisioned storage")
            }
            StorageError::PermissionDenied => {
                write!(f, "the \"storage\" permission is not granted")
            }
            StorageError::AccessLevelDenied => write!(
                f,
                "session storage is restricted to trusted contexts for this extension"
            ),
            StorageError::ManagedReadOnly => {
                write!(f, "managed storage is read-only for extensions")
            }
            StorageError::QuotaExceeded {
                area,
                limit,
                attempted,
            } => write!(
                f,
                "QUOTA_BYTES quota exceeded for {} storage ({attempted} > {limit})",
                area.label()
            ),
            StorageError::ItemTooLarge { key, size, limit } => write!(
                f,
                "QUOTA_BYTES_PER_ITEM quota exceeded for key \"{key}\" ({size} > {limit})"
            ),
            StorageError::TooManyItems { area, limit } => write!(
                f,
                "MAX_ITEMS quota exceeded for {} storage ({limit})",
                area.label()
            ),
            StorageError::WriteRateExceeded { per_minute } => {
                if *per_minute {
                    write!(f, "MAX_WRITE_OPERATIONS_PER_MINUTE quota exceeded")
                } else {
                    write!(f, "MAX_WRITE_OPERATIONS_PER_HOUR quota exceeded")
                }
            }
            StorageError::InvalidKey(msg) => write!(f, "{msg}"),
            StorageError::InvalidValue(msg) => write!(f, "{msg}"),
            StorageError::TooManyExtensions => write!(
                f,
                "storage extension cap exceeded ({MAX_STORAGE_EXTENSIONS})"
            ),
        }
    }
}

impl std::error::Error for StorageError {}

/// One key's change, as delivered to `storage.onChanged`
/// listeners (with the area name alongside).
#[derive(Clone, Debug, PartialEq)]
pub struct StorageChange {
    pub key: String,
    pub old_value: Option<StorageValue>,
    pub new_value: Option<StorageValue>,
}

/// What a `get` asks for: everything, a key list, or a
/// defaults object (stored value wins, default fills gaps;
/// a key with neither is absent, never null-filled).
#[derive(Clone, Debug, PartialEq)]
pub enum GetKeys {
    All,
    Keys(Vec<String>),
    Defaults(BTreeMap<String, StorageValue>),
}

/// Counts-only summary for health/agent surfaces. Never
/// carries keys or values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageUsage {
    pub local_items: usize,
    pub local_bytes: usize,
    pub sync_items: usize,
    pub sync_bytes: usize,
    pub session_items: usize,
    pub session_bytes: usize,
    pub managed_items: usize,
    pub managed_bytes: usize,
}

// ---------------------------------------------------------------- store

#[derive(Default)]
struct ExtensionAreas {
    permissions: StoragePermissions,
    session_access: Option<SessionAccessLevel>,
    local: BTreeMap<String, StorageValue>,
    sync: BTreeMap<String, StorageValue>,
    session: BTreeMap<String, StorageValue>,
    managed: BTreeMap<String, StorageValue>,
    /// Sync write-operation timestamps (ms), pruned to the
    /// last hour. Memory-only by design (see module docs).
    sync_writes: Vec<u64>,
}

impl ExtensionAreas {
    fn area(&self, area: StorageArea) -> &BTreeMap<String, StorageValue> {
        match area {
            StorageArea::Local => &self.local,
            StorageArea::Sync => &self.sync,
            StorageArea::Session => &self.session,
            StorageArea::Managed => &self.managed,
        }
    }
    fn area_mut(&mut self, area: StorageArea) -> &mut BTreeMap<String, StorageValue> {
        match area {
            StorageArea::Local => &mut self.local,
            StorageArea::Sync => &mut self.sync,
            StorageArea::Session => &mut self.session,
            StorageArea::Managed => &mut self.managed,
        }
    }
    fn session_access(&self) -> SessionAccessLevel {
        self.session_access
            .unwrap_or(SessionAccessLevel::TrustedContexts)
    }
}

fn item_size(key: &str, value: &StorageValue) -> usize {
    key.len() + value.to_canonical_json().len()
}

fn area_bytes(items: &BTreeMap<String, StorageValue>) -> usize {
    items.iter().map(|(k, v)| item_size(k, v)).sum()
}

fn check_key(key: &str) -> Result<(), StorageError> {
    if key.len() > MAX_STORAGE_KEY_BYTES {
        return Err(StorageError::InvalidKey(format!(
            "storage key of {} bytes past the {MAX_STORAGE_KEY_BYTES} cap",
            key.len()
        )));
    }
    Ok(())
}

/// The per-extension storage store. One instance serves the
/// whole browser profile; isolation is by construction --
/// every operation names exactly one extension ID and only
/// ever touches that extension's areas.
#[derive(Default)]
pub struct ExtensionStorage {
    extensions: BTreeMap<String, ExtensionAreas>,
}

impl ExtensionStorage {
    pub fn new() -> ExtensionStorage {
        ExtensionStorage::default()
    }

    /// Provision storage for an installed extension (or
    /// refresh its granted permissions on update; stored
    /// data and the session access level survive). Refuses
    /// malformed IDs and provisioning past the cap.
    pub fn provision(
        &mut self,
        extension_id: &str,
        permissions: StoragePermissions,
    ) -> Result<(), StorageError> {
        if !is_valid_extension_id(extension_id) {
            return Err(StorageError::InvalidExtensionId(extension_id.to_string()));
        }
        if let Some(existing) = self.extensions.get_mut(extension_id) {
            existing.permissions = permissions;
            return Ok(());
        }
        if self.extensions.len() >= MAX_STORAGE_EXTENSIONS {
            return Err(StorageError::TooManyExtensions);
        }
        self.extensions.insert(
            extension_id.to_string(),
            ExtensionAreas {
                permissions,
                ..ExtensionAreas::default()
            },
        );
        Ok(())
    }

    /// Remove every area of an extension (uninstall).
    /// Returns whether it had storage. Other extensions are
    /// untouched.
    pub fn deprovision(&mut self, extension_id: &str) -> bool {
        self.extensions.remove(extension_id).is_some()
    }

    /// Whether this extension has provisioned storage.
    pub fn is_provisioned(&self, extension_id: &str) -> bool {
        self.extensions.contains_key(extension_id)
    }

    /// Browser restart: every session area empties; local,
    /// sync and managed data and access levels survive.
    pub fn clear_all_sessions(&mut self) {
        for areas in self.extensions.values_mut() {
            areas.session.clear();
        }
    }

    fn areas(&self, extension_id: &str) -> Result<&ExtensionAreas, StorageError> {
        self.extensions
            .get(extension_id)
            .ok_or_else(|| StorageError::UnknownExtension(extension_id.to_string()))
    }

    fn areas_mut(&mut self, extension_id: &str) -> Result<&mut ExtensionAreas, StorageError> {
        self.extensions
            .get_mut(extension_id)
            .ok_or_else(|| StorageError::UnknownExtension(extension_id.to_string()))
    }

    fn check_access(
        areas: &ExtensionAreas,
        area: StorageArea,
        context: StorageContext,
        write: bool,
    ) -> Result<(), StorageError> {
        if !areas.permissions.storage {
            return Err(StorageError::PermissionDenied);
        }
        if write && area == StorageArea::Managed {
            return Err(StorageError::ManagedReadOnly);
        }
        if area == StorageArea::Session
            && context == StorageContext::Untrusted
            && areas.session_access() == SessionAccessLevel::TrustedContexts
        {
            return Err(StorageError::AccessLevelDenied);
        }
        Ok(())
    }

    /// `storage.<area>.get`: all items, the listed keys
    /// that exist, or defaults filled from storage.
    pub fn get(
        &self,
        extension_id: &str,
        area: StorageArea,
        context: StorageContext,
        keys: GetKeys,
    ) -> Result<BTreeMap<String, StorageValue>, StorageError> {
        let areas = self.areas(extension_id)?;
        Self::check_access(areas, area, context, false)?;
        let items = areas.area(area);
        match keys {
            GetKeys::All => Ok(items.clone()),
            GetKeys::Keys(list) => {
                let mut out = BTreeMap::new();
                for key in list {
                    check_key(&key)?;
                    if let Some(value) = items.get(&key) {
                        out.insert(key, value.clone());
                    }
                }
                Ok(out)
            }
            GetKeys::Defaults(defaults) => {
                let mut out = BTreeMap::new();
                for (key, default) in defaults {
                    check_key(&key)?;
                    default.validate()?;
                    match items.get(&key) {
                        Some(value) => {
                            out.insert(key, value.clone());
                        }
                        None => {
                            out.insert(key, default);
                        }
                    }
                }
                Ok(out)
            }
        }
    }

    /// `storage.<area>.getKeys`.
    pub fn get_keys(
        &self,
        extension_id: &str,
        area: StorageArea,
        context: StorageContext,
    ) -> Result<Vec<String>, StorageError> {
        let areas = self.areas(extension_id)?;
        Self::check_access(areas, area, context, false)?;
        Ok(areas.area(area).keys().cloned().collect())
    }

    /// `storage.<area>.getBytesInUse`: the named keys, or
    /// the whole area when `keys` is `None`. Missing keys
    /// count zero.
    pub fn get_bytes_in_use(
        &self,
        extension_id: &str,
        area: StorageArea,
        context: StorageContext,
        keys: Option<&[String]>,
    ) -> Result<usize, StorageError> {
        let areas = self.areas(extension_id)?;
        Self::check_access(areas, area, context, false)?;
        let items = areas.area(area);
        match keys {
            None => Ok(area_bytes(items)),
            Some(list) => {
                let mut total = 0usize;
                let mut seen = BTreeSet::new();
                for key in list {
                    check_key(key)?;
                    if seen.insert(key.as_str()) {
                        if let Some(value) = items.get(key) {
                            total += item_size(key, value);
                        }
                    }
                }
                Ok(total)
            }
        }
    }

    fn check_sync_write_rate(areas: &ExtensionAreas, now_ms: u64) -> Result<(), StorageError> {
        let per_minute = areas
            .sync_writes
            .iter()
            .filter(|&&t| now_ms.saturating_sub(t) < 60_000)
            .count();
        if per_minute >= SYNC_MAX_WRITES_PER_MINUTE {
            return Err(StorageError::WriteRateExceeded { per_minute: true });
        }
        let per_hour = areas
            .sync_writes
            .iter()
            .filter(|&&t| now_ms.saturating_sub(t) < 3_600_000)
            .count();
        if per_hour >= SYNC_MAX_WRITES_PER_HOUR {
            return Err(StorageError::WriteRateExceeded { per_minute: false });
        }
        Ok(())
    }

    fn record_sync_write(areas: &mut ExtensionAreas, now_ms: u64) {
        areas
            .sync_writes
            .retain(|&t| now_ms.saturating_sub(t) < 3_600_000);
        areas.sync_writes.push(now_ms);
    }

    /// `storage.<area>.set`: all-or-nothing. The whole
    /// batch is validated against the post-image (item
    /// size, item count, total quota, sync write rate)
    /// before anything applies; a refusal changes nothing
    /// and records no write operation. Returns the
    /// `onChanged` records for keys whose value changed.
    pub fn set(
        &mut self,
        extension_id: &str,
        area: StorageArea,
        context: StorageContext,
        items: BTreeMap<String, StorageValue>,
        now_ms: u64,
    ) -> Result<Vec<StorageChange>, StorageError> {
        let areas = self.areas_mut(extension_id)?;
        Self::check_access(areas, area, context, true)?;
        for (key, value) in &items {
            check_key(key)?;
            value.validate()?;
            if area == StorageArea::Sync {
                let size = item_size(key, value);
                if size > SYNC_QUOTA_BYTES_PER_ITEM {
                    return Err(StorageError::ItemTooLarge {
                        key: key.clone(),
                        size,
                        limit: SYNC_QUOTA_BYTES_PER_ITEM,
                    });
                }
            }
        }
        if area == StorageArea::Sync {
            Self::check_sync_write_rate(areas, now_ms)?;
        }
        // Post-image accounting without cloning the area.
        let existing = areas.area(area);
        let mut post_items = existing.len();
        let mut post_bytes = area_bytes(existing);
        for (key, value) in &items {
            match existing.get(key) {
                Some(old) => post_bytes = post_bytes - item_size(key, old) + item_size(key, value),
                None => {
                    post_items += 1;
                    post_bytes += item_size(key, value);
                }
            }
        }
        if area == StorageArea::Sync && post_items > SYNC_MAX_ITEMS {
            return Err(StorageError::TooManyItems {
                area,
                limit: SYNC_MAX_ITEMS,
            });
        }
        let quota = area.quota(areas.permissions.unlimited_storage);
        if post_bytes > quota {
            return Err(StorageError::QuotaExceeded {
                area,
                limit: quota,
                attempted: post_bytes,
            });
        }
        let stored = areas.area_mut(area);
        let mut changes = Vec::new();
        for (key, value) in items {
            let old = stored.insert(key.clone(), value.clone());
            if old.as_ref() != Some(&value) {
                changes.push(StorageChange {
                    key,
                    old_value: old,
                    new_value: Some(value),
                });
            }
        }
        if area == StorageArea::Sync {
            Self::record_sync_write(areas, now_ms);
        }
        Ok(changes)
    }

    /// `storage.<area>.remove`: missing keys are a no-op.
    /// Returns `onChanged` records for keys that existed.
    pub fn remove(
        &mut self,
        extension_id: &str,
        area: StorageArea,
        context: StorageContext,
        keys: &[String],
        now_ms: u64,
    ) -> Result<Vec<StorageChange>, StorageError> {
        let areas = self.areas_mut(extension_id)?;
        Self::check_access(areas, area, context, true)?;
        for key in keys {
            check_key(key)?;
        }
        if area == StorageArea::Sync {
            Self::check_sync_write_rate(areas, now_ms)?;
        }
        let stored = areas.area_mut(area);
        let mut changes = Vec::new();
        let mut seen = BTreeSet::new();
        for key in keys {
            if seen.insert(key.as_str()) {
                if let Some(old) = stored.remove(key) {
                    changes.push(StorageChange {
                        key: key.clone(),
                        old_value: Some(old),
                        new_value: None,
                    });
                }
            }
        }
        if area == StorageArea::Sync {
            Self::record_sync_write(areas, now_ms);
        }
        Ok(changes)
    }

    /// `storage.<area>.clear`. Returns `onChanged` records
    /// for every removed key.
    pub fn clear(
        &mut self,
        extension_id: &str,
        area: StorageArea,
        context: StorageContext,
        now_ms: u64,
    ) -> Result<Vec<StorageChange>, StorageError> {
        let areas = self.areas_mut(extension_id)?;
        Self::check_access(areas, area, context, true)?;
        if area == StorageArea::Sync {
            Self::check_sync_write_rate(areas, now_ms)?;
        }
        let stored = areas.area_mut(area);
        let changes = std::mem::take(stored)
            .into_iter()
            .map(|(key, old)| StorageChange {
                key,
                old_value: Some(old),
                new_value: None,
            })
            .collect();
        if area == StorageArea::Sync {
            Self::record_sync_write(areas, now_ms);
        }
        Ok(changes)
    }

    /// `storage.session.setAccessLevel` (trusted contexts
    /// only, per extension; survives restart via state).
    pub fn set_session_access_level(
        &mut self,
        extension_id: &str,
        context: StorageContext,
        level: SessionAccessLevel,
    ) -> Result<(), StorageError> {
        let areas = self.areas_mut(extension_id)?;
        if !areas.permissions.storage {
            return Err(StorageError::PermissionDenied);
        }
        if context == StorageContext::Untrusted {
            return Err(StorageError::AccessLevelDenied);
        }
        areas.session_access = Some(level);
        Ok(())
    }

    /// Host-side managed policy install/replace (the
    /// enterprise-policy channel; extension contexts can
    /// never call this through the area operations).
    /// All-or-nothing under the managed quota; returns
    /// `onChanged` records. Provisions the extension's
    /// storage if needed, without granting permissions --
    /// policy may predate install, and reads still require
    /// the `storage` permission.
    pub fn set_managed_policy(
        &mut self,
        extension_id: &str,
        policy: BTreeMap<String, StorageValue>,
    ) -> Result<Vec<StorageChange>, StorageError> {
        if !is_valid_extension_id(extension_id) {
            return Err(StorageError::InvalidExtensionId(extension_id.to_string()));
        }
        for (key, value) in &policy {
            check_key(key)?;
            value.validate()?;
        }
        let bytes = area_bytes(&policy);
        if bytes > MANAGED_QUOTA_BYTES {
            return Err(StorageError::QuotaExceeded {
                area: StorageArea::Managed,
                limit: MANAGED_QUOTA_BYTES,
                attempted: bytes,
            });
        }
        if !self.extensions.contains_key(extension_id) {
            if self.extensions.len() >= MAX_STORAGE_EXTENSIONS {
                return Err(StorageError::TooManyExtensions);
            }
            self.extensions
                .insert(extension_id.to_string(), ExtensionAreas::default());
        }
        let areas = self.areas_mut(extension_id)?;
        let old = std::mem::replace(&mut areas.managed, policy);
        let mut changes = Vec::new();
        let keys: BTreeSet<&String> = old.keys().chain(areas.managed.keys()).collect();
        for key in keys {
            let old_value = old.get(key).cloned();
            let new_value = areas.managed.get(key).cloned();
            if old_value != new_value {
                changes.push(StorageChange {
                    key: key.clone(),
                    old_value,
                    new_value,
                });
            }
        }
        Ok(changes)
    }

    /// Counts-only usage for one extension (health/agent
    /// surfaces; no keys or values leave through here).
    pub fn usage(&self, extension_id: &str) -> Option<StorageUsage> {
        let areas = self.extensions.get(extension_id)?;
        Some(StorageUsage {
            local_items: areas.local.len(),
            local_bytes: area_bytes(&areas.local),
            sync_items: areas.sync.len(),
            sync_bytes: area_bytes(&areas.sync),
            session_items: areas.session.len(),
            session_bytes: area_bytes(&areas.session),
            managed_items: areas.managed.len(),
            managed_bytes: area_bytes(&areas.managed),
        })
    }

    // ------------------------------------------------------------ persistence

    /// Serialize local/sync/managed data, permissions and
    /// session access levels (session data and the sync
    /// write-rate log excluded by design). Length-prefixed
    /// fields, values as canonical JSON;
    /// [`Self::from_state`] re-validates everything, so a
    /// tampered state file cannot smuggle in data the
    /// operations would refuse.
    pub fn save_state(&self) -> String {
        fn field(out: &mut String, value: &str) {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        }
        fn area_fields(out: &mut String, items: &BTreeMap<String, StorageValue>) {
            field(out, &items.len().to_string());
            for (key, value) in items {
                field(out, key);
                field(out, &value.to_canonical_json());
            }
        }
        let mut out = String::from("CRABBY-EXTENSION-STORAGE 1\n");
        field(&mut out, &self.extensions.len().to_string());
        for (id, areas) in &self.extensions {
            field(&mut out, id);
            field(&mut out, if areas.permissions.storage { "1" } else { "0" });
            field(
                &mut out,
                if areas.permissions.unlimited_storage {
                    "1"
                } else {
                    "0"
                },
            );
            field(
                &mut out,
                match areas.session_access() {
                    SessionAccessLevel::TrustedContexts => "trusted",
                    SessionAccessLevel::TrustedAndUntrustedContexts => "trusted+untrusted",
                },
            );
            area_fields(&mut out, &areas.local);
            area_fields(&mut out, &areas.sync);
            area_fields(&mut out, &areas.managed);
        }
        out
    }

    /// Rebuild from [`Self::save_state`] output. Atomic:
    /// any malformed field, invalid ID, duplicate key or
    /// extension, quota/cap breach, or trailing data
    /// refuses the whole state. Session areas start empty.
    pub fn from_state(state: &str) -> Result<Self, String> {
        if state.len() > MAX_STORAGE_STATE_BYTES {
            return Err(format!(
                "storage state of {} bytes exceeds the {MAX_STORAGE_STATE_BYTES} cap",
                state.len()
            ));
        }
        let mut reader = StateReader {
            bytes: state.as_bytes(),
            pos: 0,
        };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-STORAGE 1" {
            return Err(format!("unrecognized storage state header: {header}"));
        }
        let count = reader.count(MAX_STORAGE_EXTENSIONS, "extension count")?;
        let mut store = ExtensionStorage::new();
        for _ in 0..count {
            let id = reader.field()?.to_string();
            if !is_valid_extension_id(&id) {
                return Err(format!(
                    "storage state carries invalid extension ID \"{id}\""
                ));
            }
            if store.extensions.contains_key(&id) {
                return Err(format!("storage state repeats extension ID {id}"));
            }
            let permissions = StoragePermissions {
                storage: reader.flag()?,
                unlimited_storage: reader.flag()?,
            };
            let session_access = match reader.field()? {
                "trusted" => SessionAccessLevel::TrustedContexts,
                "trusted+untrusted" => SessionAccessLevel::TrustedAndUntrustedContexts,
                other => return Err(format!("unknown session access level \"{other}\"")),
            };
            let mut areas = ExtensionAreas {
                permissions,
                session_access: Some(session_access),
                ..ExtensionAreas::default()
            };
            for area in [StorageArea::Local, StorageArea::Sync, StorageArea::Managed] {
                let items = reader.area(&id, area, permissions.unlimited_storage)?;
                *areas.area_mut(area) = items;
            }
            store.extensions.insert(id, areas);
        }
        if reader.pos != reader.bytes.len() {
            return Err("trailing data after storage state".into());
        }
        Ok(store)
    }
}

struct StateReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl StateReader<'_> {
    fn line(&mut self) -> Result<&str, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated storage state".into());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "storage state is not UTF-8".to_string())?;
        self.pos += 1; // newline
        Ok(text)
    }
    fn field(&mut self) -> Result<&str, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "bad field length in storage state".to_string())?;
        if self
            .pos
            .checked_add(len)
            .is_none_or(|end| end > self.bytes.len())
        {
            return Err("truncated field in storage state".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + len])
            .map_err(|_| "storage state field is not UTF-8".to_string())?;
        self.pos += len;
        if self.bytes.get(self.pos) != Some(&b'\n') {
            return Err("storage state field missing its terminator".into());
        }
        self.pos += 1;
        Ok(text)
    }
    fn count(&mut self, cap: usize, what: &str) -> Result<usize, String> {
        let n: usize = self
            .field()?
            .parse()
            .map_err(|_| format!("bad {what} in storage state"))?;
        if n > cap {
            return Err(format!("{what} {n} past the {cap} cap in storage state"));
        }
        Ok(n)
    }
    fn flag(&mut self) -> Result<bool, String> {
        match self.field()? {
            "0" => Ok(false),
            "1" => Ok(true),
            other => Err(format!("bad flag \"{other}\" in storage state")),
        }
    }
    fn area(
        &mut self,
        extension_id: &str,
        area: StorageArea,
        unlimited_storage: bool,
    ) -> Result<BTreeMap<String, StorageValue>, String> {
        // Item-count ceiling per area: sync has Chrome's
        // cap; the byte quotas bound the rest, but a count
        // ceiling keeps a hostile state from forcing a huge
        // allocation before quota accounting runs.
        let count_cap = if area == StorageArea::Sync {
            SYNC_MAX_ITEMS
        } else {
            MAX_STORAGE_VALUE_NODES
        };
        let count = self.count(count_cap, "item count")?;
        let mut items = BTreeMap::new();
        for _ in 0..count {
            let key = self.field()?.to_string();
            check_key(&key).map_err(|e| e.to_string())?;
            let raw = self.field()?;
            let value = StorageValue::from_json(raw)
                .map_err(|e| format!("stored value for {extension_id} \"{key}\": {e}"))?;
            if area == StorageArea::Sync && item_size(&key, &value) > SYNC_QUOTA_BYTES_PER_ITEM {
                return Err(format!(
                    "sync item \"{key}\" for {extension_id} past the per-item quota in storage state"
                ));
            }
            if items.insert(key.clone(), value).is_some() {
                return Err(format!(
                    "storage state repeats key \"{key}\" for {extension_id}"
                ));
            }
        }
        let bytes = area_bytes(&items);
        let quota = area.quota(unlimited_storage);
        if bytes > quota {
            return Err(format!(
                "{} storage for {extension_id} is {bytes} bytes, past the {quota} quota, in storage state",
                area.label()
            ));
        }
        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn granted() -> StoragePermissions {
        StoragePermissions {
            storage: true,
            unlimited_storage: false,
        }
    }
    fn s(v: &str) -> StorageValue {
        StorageValue::Str(v.to_string())
    }
    fn items(pairs: &[(&str, StorageValue)]) -> BTreeMap<String, StorageValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }
    fn store_ab() -> ExtensionStorage {
        let mut store = ExtensionStorage::new();
        store.provision(A, granted()).unwrap();
        store.provision(B, granted()).unwrap();
        store
    }

    #[test]
    fn isolation_between_extensions() {
        let mut store = store_ab();
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("token", s("a-secret")), ("n", StorageValue::Num(1.0))]),
                0,
            )
            .unwrap();
        // B sees none of A's keys, and writing the same key
        // name does not disturb A.
        assert!(store
            .get(B, StorageArea::Local, StorageContext::Trusted, GetKeys::All)
            .unwrap()
            .is_empty());
        store
            .set(
                B,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("token", s("b-value"))]),
                0,
            )
            .unwrap();
        let a = store
            .get(A, StorageArea::Local, StorageContext::Trusted, GetKeys::All)
            .unwrap();
        assert_eq!(a["token"], s("a-secret"));
        // Clearing B leaves A intact; deprovisioning A
        // leaves B intact.
        store
            .clear(B, StorageArea::Local, StorageContext::Trusted, 0)
            .unwrap();
        assert_eq!(
            store
                .get_keys(A, StorageArea::Local, StorageContext::Trusted)
                .unwrap(),
            vec!["n", "token"]
        );
        assert!(store.deprovision(A));
        assert!(store.is_provisioned(B));
        assert_eq!(
            store.get(A, StorageArea::Local, StorageContext::Trusted, GetKeys::All),
            Err(StorageError::UnknownExtension(A.to_string()))
        );
        // Malformed IDs never provision.
        assert!(matches!(
            store.provision("not-an-id", granted()),
            Err(StorageError::InvalidExtensionId(_))
        ));
        assert!(matches!(
            store.provision("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", granted()),
            Err(StorageError::InvalidExtensionId(_))
        ));
    }

    #[test]
    fn get_forms_and_change_records() {
        let mut store = store_ab();
        let changes = store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("x", StorageValue::Num(1.0)), ("y", s("two"))]),
                0,
            )
            .unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].key, "x");
        assert_eq!(changes[0].old_value, None);
        // Re-setting the same value fires no change record.
        let changes = store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("x", StorageValue::Num(1.0)), ("y", s("TWO"))]),
                0,
            )
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].key, "y");
        assert_eq!(changes[0].old_value, Some(s("two")));
        // Key list: missing keys absent, not null.
        let got = store
            .get(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                GetKeys::Keys(vec!["x".into(), "missing".into()]),
            )
            .unwrap();
        assert_eq!(got.len(), 1);
        // Defaults: stored wins, default fills, both present.
        let got = store
            .get(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                GetKeys::Defaults(items(&[
                    ("x", StorageValue::Num(99.0)),
                    ("theme", s("dark")),
                ])),
            )
            .unwrap();
        assert_eq!(got["x"], StorageValue::Num(1.0));
        assert_eq!(got["theme"], s("dark"));
        // Remove: only existing keys report; duplicates once.
        let changes = store
            .remove(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                &["x".into(), "x".into(), "missing".into()],
                0,
            )
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].new_value, None);
        // Bytes in use: key + canonical JSON, deduped keys.
        let bytes = store
            .get_bytes_in_use(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                Some(&["y".into(), "y".into(), "missing".into()]),
            )
            .unwrap();
        assert_eq!(bytes, 1 + "\"TWO\"".len());
        assert_eq!(
            store
                .get_bytes_in_use(A, StorageArea::Local, StorageContext::Trusted, None)
                .unwrap(),
            bytes
        );
    }

    #[test]
    fn permission_gate_and_managed_read_only() {
        let mut store = ExtensionStorage::new();
        store.provision(A, StoragePermissions::default()).unwrap();
        for area in [
            StorageArea::Local,
            StorageArea::Sync,
            StorageArea::Session,
            StorageArea::Managed,
        ] {
            assert_eq!(
                store.get(A, area, StorageContext::Trusted, GetKeys::All),
                Err(StorageError::PermissionDenied)
            );
            assert_eq!(
                store.set(A, area, StorageContext::Trusted, items(&[("k", s("v"))]), 0),
                Err(StorageError::PermissionDenied)
            );
        }
        // Granting on update keeps data and opens the API.
        store.provision(A, granted()).unwrap();
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("k", s("v"))]),
                0,
            )
            .unwrap();
        // Managed: extension writes refuse even with the
        // permission; host policy installs and reads back.
        assert_eq!(
            store.set(
                A,
                StorageArea::Managed,
                StorageContext::Trusted,
                items(&[("k", s("v"))]),
                0
            ),
            Err(StorageError::ManagedReadOnly)
        );
        assert_eq!(
            store.clear(A, StorageArea::Managed, StorageContext::Trusted, 0),
            Err(StorageError::ManagedReadOnly)
        );
        let changes = store
            .set_managed_policy(A, items(&[("homepage", s("https://example.com"))]))
            .unwrap();
        assert_eq!(changes.len(), 1);
        let got = store
            .get(
                A,
                StorageArea::Managed,
                StorageContext::Untrusted,
                GetKeys::All,
            )
            .unwrap();
        assert_eq!(got["homepage"], s("https://example.com"));
        // Policy replace reports removals too, atomically
        // refuses over-quota policy.
        let changes = store.set_managed_policy(A, BTreeMap::new()).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].new_value, None);
        let huge = items(&[("big", s(&"x".repeat(MANAGED_QUOTA_BYTES)))]);
        assert!(matches!(
            store.set_managed_policy(A, huge),
            Err(StorageError::QuotaExceeded {
                area: StorageArea::Managed,
                ..
            })
        ));
        assert!(store
            .get(
                A,
                StorageArea::Managed,
                StorageContext::Trusted,
                GetKeys::All
            )
            .unwrap()
            .is_empty());
    }

    #[test]
    fn session_access_level_and_restart() {
        let mut store = store_ab();
        store
            .set(
                A,
                StorageArea::Session,
                StorageContext::Trusted,
                items(&[("tab", StorageValue::Num(7.0))]),
                0,
            )
            .unwrap();
        // Content-script (untrusted) context is refused by
        // default, for reads and writes, and cannot widen
        // its own access.
        assert_eq!(
            store.get(
                A,
                StorageArea::Session,
                StorageContext::Untrusted,
                GetKeys::All
            ),
            Err(StorageError::AccessLevelDenied)
        );
        assert_eq!(
            store.set(
                A,
                StorageArea::Session,
                StorageContext::Untrusted,
                items(&[("tab", StorageValue::Num(8.0))]),
                0
            ),
            Err(StorageError::AccessLevelDenied)
        );
        assert_eq!(
            store.set_session_access_level(
                A,
                StorageContext::Untrusted,
                SessionAccessLevel::TrustedAndUntrustedContexts
            ),
            Err(StorageError::AccessLevelDenied)
        );
        // Widening is per-extension: B stays trusted-only.
        store
            .set_session_access_level(
                A,
                StorageContext::Trusted,
                SessionAccessLevel::TrustedAndUntrustedContexts,
            )
            .unwrap();
        assert_eq!(
            store
                .get(
                    A,
                    StorageArea::Session,
                    StorageContext::Untrusted,
                    GetKeys::All
                )
                .unwrap()["tab"],
            StorageValue::Num(7.0)
        );
        assert_eq!(
            store.get(
                B,
                StorageArea::Session,
                StorageContext::Untrusted,
                GetKeys::All
            ),
            Err(StorageError::AccessLevelDenied)
        );
        // Local/sync stay reachable from untrusted contexts.
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Untrusted,
                items(&[("k", s("v"))]),
                0,
            )
            .unwrap();
        // Restart empties session, keeps local + access level.
        store.clear_all_sessions();
        assert!(store
            .get(
                A,
                StorageArea::Session,
                StorageContext::Untrusted,
                GetKeys::All
            )
            .unwrap()
            .is_empty());
        assert_eq!(store.usage(A).unwrap().local_items, 1);
    }

    #[test]
    fn sync_quotas_are_atomic() {
        let mut store = store_ab();
        // Per-item quota: one oversized item refuses the
        // whole batch, including its valid sibling.
        let big = s(&"x".repeat(SYNC_QUOTA_BYTES_PER_ITEM));
        assert!(matches!(
            store.set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("ok", s("v")), ("big", big)]),
                0
            ),
            Err(StorageError::ItemTooLarge { .. })
        ));
        assert!(store
            .get(A, StorageArea::Sync, StorageContext::Trusted, GetKeys::All)
            .unwrap()
            .is_empty());
        // Total quota: fill near the cap, then a batch that
        // would cross it applies nothing; replacing an
        // existing key with a smaller value still fits.
        let chunk = s(&"y".repeat(7_000));
        for i in 0..14 {
            store
                .set(
                    A,
                    StorageArea::Sync,
                    StorageContext::Trusted,
                    items(&[(&format!("k{i}"), chunk.clone())]),
                    0,
                )
                .unwrap();
        }
        let before = store.usage(A).unwrap().sync_bytes;
        assert!(before <= SYNC_QUOTA_BYTES && before > SYNC_QUOTA_BYTES - 8_192);
        assert!(matches!(
            store.set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("one-more", chunk.clone())]),
                0
            ),
            Err(StorageError::QuotaExceeded {
                area: StorageArea::Sync,
                ..
            })
        ));
        assert_eq!(store.usage(A).unwrap().sync_bytes, before);
        store
            .set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("k0", s("small"))]),
                0,
            )
            .unwrap();
        assert!(store.usage(A).unwrap().sync_bytes < before);
        // Item-count cap.
        let mut store = store_ab();
        for i in 0..SYNC_MAX_ITEMS {
            store
                .set(
                    A,
                    StorageArea::Sync,
                    StorageContext::Trusted,
                    items(&[(&format!("i{i}"), StorageValue::Null)]),
                    i as u64 * 1_000,
                )
                .unwrap();
        }
        assert!(matches!(
            store.set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("overflow", StorageValue::Null)]),
                SYNC_MAX_ITEMS as u64 * 1_000
            ),
            Err(StorageError::TooManyItems {
                area: StorageArea::Sync,
                ..
            })
        ));
        // Replacing an existing key at the cap still works.
        store
            .set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("i0", StorageValue::Bool(true))]),
                SYNC_MAX_ITEMS as u64 * 1_000 + 1,
            )
            .unwrap();
    }

    #[test]
    fn sync_write_rate_limits() {
        let mut store = store_ab();
        for i in 0..SYNC_MAX_WRITES_PER_MINUTE {
            store
                .set(
                    A,
                    StorageArea::Sync,
                    StorageContext::Trusted,
                    items(&[("k", StorageValue::Num(i as f64))]),
                    1_000,
                )
                .unwrap();
        }
        assert_eq!(
            store.set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("k", StorageValue::Num(0.0))]),
                1_000
            ),
            Err(StorageError::WriteRateExceeded { per_minute: true })
        );
        // Refused writes do not consume budget, other areas
        // and other extensions are unaffected, and the
        // window slides.
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("k", s("v"))]),
                1_000,
            )
            .unwrap();
        store
            .set(
                B,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("k", s("v"))]),
                1_000,
            )
            .unwrap();
        store
            .set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("k", StorageValue::Num(0.0))]),
                61_001,
            )
            .unwrap();
        // Hour limit: 1800 writes spread under the minute
        // cap still refuse the 1801st inside the hour.
        let mut store = store_ab();
        for i in 0..SYNC_MAX_WRITES_PER_HOUR {
            // 100/minute keeps every minute window legal.
            let t = (i as u64 / 100) * 60_000 + (i as u64 % 100);
            store
                .set(
                    A,
                    StorageArea::Sync,
                    StorageContext::Trusted,
                    items(&[("k", StorageValue::Num(i as f64))]),
                    t,
                )
                .unwrap();
        }
        let t = 18 * 60_000;
        assert_eq!(
            store.set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("k", StorageValue::Num(0.0))]),
                t
            ),
            Err(StorageError::WriteRateExceeded { per_minute: false })
        );
        // remove/clear count as write operations too.
        let mut store = store_ab();
        for _ in 0..SYNC_MAX_WRITES_PER_MINUTE {
            store
                .remove(A, StorageArea::Sync, StorageContext::Trusted, &[], 5_000)
                .unwrap();
        }
        assert_eq!(
            store.clear(A, StorageArea::Sync, StorageContext::Trusted, 5_000),
            Err(StorageError::WriteRateExceeded { per_minute: true })
        );
    }

    #[test]
    fn local_quota_and_unlimited_storage() {
        let mut store = store_ab();
        let over = s(&"x".repeat(LOCAL_QUOTA_BYTES));
        assert!(matches!(
            store.set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("big", over.clone())]),
                0
            ),
            Err(StorageError::QuotaExceeded {
                area: StorageArea::Local,
                limit: LOCAL_QUOTA_BYTES,
                ..
            })
        ));
        // unlimitedStorage lifts local (only local) to the
        // labeled cap; data survives the permission change.
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("keep", s("me"))]),
                0,
            )
            .unwrap();
        store
            .provision(
                A,
                StoragePermissions {
                    storage: true,
                    unlimited_storage: true,
                },
            )
            .unwrap();
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("big", over)]),
                0,
            )
            .unwrap();
        assert_eq!(
            store
                .get(
                    A,
                    StorageArea::Local,
                    StorageContext::Trusted,
                    GetKeys::Keys(vec!["keep".into()])
                )
                .unwrap()["keep"],
            s("me")
        );
        // Session quota is not lifted.
        assert!(matches!(
            store.set(
                A,
                StorageArea::Session,
                StorageContext::Trusted,
                items(&[("big", s(&"x".repeat(SESSION_QUOTA_BYTES)))]),
                0
            ),
            Err(StorageError::QuotaExceeded {
                area: StorageArea::Session,
                ..
            })
        ));
    }

    #[test]
    fn value_validation_and_canonical_json() {
        // Canonical form: sorted keys, escapes, numbers.
        let value =
            StorageValue::from_json(r#"{"b":[1,2.5,-0,1e3,true,null,"a\nbé"],"a":{"z":0}}"#)
                .unwrap();
        assert_eq!(
            value.to_canonical_json(),
            "{\"a\":{\"z\":0},\"b\":[1,2.5,-0,1000,true,null,\"a\\nbé\"]}"
        );
        // Round-trip is exact.
        assert_eq!(
            StorageValue::from_json(&value.to_canonical_json()).unwrap(),
            value
        );
        // Hostile/invalid JSON refuses, never panics.
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,\"a\":2}",
            "01",
            "1e999",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "tru",
            "[1] trailing",
            "{\"a\" 1}",
        ] {
            assert!(StorageValue::from_json(bad).is_err(), "accepted {bad:?}");
        }
        // Depth cap.
        let deep = format!("{}0{}", "[".repeat(200), "]".repeat(200));
        assert!(StorageValue::from_json(&deep).is_err());
        // Directly-constructed non-finite numbers refuse at
        // set time and apply nothing.
        let mut store = store_ab();
        assert!(matches!(
            store.set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("ok", s("v")), ("bad", StorageValue::Num(f64::NAN))]),
                0
            ),
            Err(StorageError::InvalidValue(_))
        ));
        assert!(store
            .get(A, StorageArea::Local, StorageContext::Trusted, GetKeys::All)
            .unwrap()
            .is_empty());
        // Oversized keys refuse everywhere.
        let long_key = "k".repeat(MAX_STORAGE_KEY_BYTES + 1);
        assert!(matches!(
            store.set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[(&long_key, s("v"))]),
                0
            ),
            Err(StorageError::InvalidKey(_))
        ));
    }

    #[test]
    fn persistence_round_trip_and_tamper_refusal() {
        let mut store = store_ab();
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[
                    (
                        "nested",
                        StorageValue::from_json(r#"{"a":[1,"x",null]}"#).unwrap(),
                    ),
                    ("unicode", s("héllo\nworld")),
                ]),
                0,
            )
            .unwrap();
        store
            .set(
                A,
                StorageArea::Sync,
                StorageContext::Trusted,
                items(&[("synced", StorageValue::Bool(true))]),
                0,
            )
            .unwrap();
        store
            .set(
                A,
                StorageArea::Session,
                StorageContext::Trusted,
                items(&[("ephemeral", s("gone"))]),
                0,
            )
            .unwrap();
        store
            .set_managed_policy(B, items(&[("policy", s("on"))]))
            .unwrap();
        store
            .set_session_access_level(
                A,
                StorageContext::Trusted,
                SessionAccessLevel::TrustedAndUntrustedContexts,
            )
            .unwrap();

        let state = store.save_state();
        let mut restored = ExtensionStorage::from_state(&state).unwrap();
        assert_eq!(
            restored
                .get(A, StorageArea::Local, StorageContext::Trusted, GetKeys::All)
                .unwrap(),
            store
                .get(A, StorageArea::Local, StorageContext::Trusted, GetKeys::All)
                .unwrap()
        );
        assert_eq!(restored.usage(A).unwrap().sync_items, 1);
        assert_eq!(restored.usage(B).unwrap().managed_items, 1);
        // Session data never persists; the access level does.
        assert!(restored
            .get(
                A,
                StorageArea::Session,
                StorageContext::Untrusted,
                GetKeys::All
            )
            .unwrap()
            .is_empty());
        // Saving the restored store reproduces the state.
        assert_eq!(restored.save_state(), state);
        // Restored store keeps working.
        restored
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("after", s("restore"))]),
                0,
            )
            .unwrap();

        // Tamper/truncation/trailing data refuse whole, and
        // truncations/mutations never panic.
        assert!(ExtensionStorage::from_state("nonsense").is_err());
        assert!(ExtensionStorage::from_state(&format!("{state}trailing")).is_err());
        let tampered = state.replacen("\"synced\"", "\"synced\"", 1);
        assert!(ExtensionStorage::from_state(&tampered).is_ok());
        let broken = state.replacen("true", "truX", 1);
        assert!(ExtensionStorage::from_state(&broken).is_err());
        for cut in (0..state.len()).step_by(37) {
            let _ = ExtensionStorage::from_state(&state[..cut]);
        }
        let mut bytes = state.clone().into_bytes();
        for i in (0..bytes.len()).step_by(53) {
            let original = bytes[i];
            bytes[i] = if original == b'9' { b'0' } else { b'9' };
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let _ = ExtensionStorage::from_state(text);
            }
            bytes[i] = original;
        }
    }

    #[test]
    fn persistence_revalidates_quotas_and_duplicates() {
        // Hand-build a state whose sync area is over the
        // per-item quota: load must refuse it even though
        // the framing is well-formed.
        fn field(out: &mut String, value: &str) {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        }
        let mut state = String::from("CRABBY-EXTENSION-STORAGE 1\n");
        field(&mut state, "1");
        field(&mut state, A);
        field(&mut state, "1");
        field(&mut state, "0");
        field(&mut state, "trusted");
        field(&mut state, "0"); // local
        field(&mut state, "1"); // sync: one oversized item
        field(&mut state, "big");
        field(
            &mut state,
            &format!("\"{}\"", "x".repeat(SYNC_QUOTA_BYTES_PER_ITEM)),
        );
        field(&mut state, "0"); // managed
        assert!(ExtensionStorage::from_state(&state).is_err());

        // Duplicate keys in one area refuse.
        let mut state = String::from("CRABBY-EXTENSION-STORAGE 1\n");
        field(&mut state, "1");
        field(&mut state, A);
        field(&mut state, "1");
        field(&mut state, "0");
        field(&mut state, "trusted");
        field(&mut state, "2");
        field(&mut state, "k");
        field(&mut state, "1");
        field(&mut state, "k");
        field(&mut state, "2");
        field(&mut state, "0");
        field(&mut state, "0");
        assert!(ExtensionStorage::from_state(&state).is_err());

        // Duplicate extension IDs refuse.
        let mut store = store_ab();
        store
            .set(
                A,
                StorageArea::Local,
                StorageContext::Trusted,
                items(&[("k", s("v"))]),
                0,
            )
            .unwrap();
        let state = store.save_state();
        let doubled = state.replacen(B, A, 1);
        assert!(ExtensionStorage::from_state(&doubled).is_err());
    }

    #[test]
    fn provision_cap() {
        let mut store = ExtensionStorage::new();
        for i in 0..MAX_STORAGE_EXTENSIONS {
            // 32-char IDs over a..p from the counter.
            let mut id = String::new();
            let mut n = i;
            for _ in 0..32 {
                id.push((b'a' + (n % 16) as u8) as char);
                n /= 16;
            }
            store.provision(&id, granted()).unwrap();
        }
        assert_eq!(
            store.provision("pppppppppppppppppppppppppppppppp", granted()),
            Err(StorageError::TooManyExtensions)
        );
        // Re-provisioning an existing extension still works
        // at the cap (permission refresh on update).
        store
            .provision("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", granted())
            .unwrap();
    }
}
