//! Settings Leap-11: versioned settings bundle (v2) with
//! per-page inclusion, conflict/merge policy, dry-run migration
//! planning, rollback snapshots, and profile migration.
//!
//! What already existed: `settings_bundle` exports/imports the
//! whole settings document as a v1 text file (merge-only, no page
//! selection, no conflict policy, no rollback) and
//! `settings_profiles` imports one named profile at a time.
//! `notification_center_model` already groups/snoozes/coalesces.
//! This module is the missing migration layer above those:
//!
//! - **Bundle v2**: deterministic text format with a header,
//!   declared pages, typed entries grouped by Settings page,
//!   explicit deletion tombstones, embedded named profiles, and
//!   an FNV-1a integrity checksum (corruption detection only; it
//!   is not a signature and proves nothing about the sender).
//! - **Per-page inclusion** on both export and import, so a user
//!   can move only Display + Personalization to a new machine.
//! - **Conflict/merge policy**: prefer incoming, prefer current
//!   (fill gaps only), or fail on conflict, with per-page
//!   overrides and optional replace-page semantics (keys absent
//!   from the bundle are deleted) gated behind an explicit
//!   allow-deletions flag.
//! - **Dry-run plan first**: `plan_import` never mutates; the
//!   plan lists every set/delete/skip with old and new values,
//!   conflicts, refusals and per-page counts. `apply_plan`
//!   refuses a blocked plan and returns a rollback snapshot of
//!   exactly the touched keys; `rollback` restores them
//!   (including re-adding deleted and removing added keys).
//! - **Profile migration**: bundle profiles planned against an
//!   existing `ProfileStore` with skip/replace/merge/rename
//!   conflict policies.
//! - **Version migration**: v1 whole-document exports convert to
//!   v2; future versions and downgrades are refused honestly.
//!
//! Hostile-input rules (bundles are untrusted files): hard caps
//! on bytes/lines/line length/entries/profiles/keys, strict
//! percent-unescaping, page-spoofing entries refused (an entry's
//! declared page must match the page its key belongs to and must
//! be declared in the bundle), duplicate keys with differing
//! values refused, sensitive keys (see
//! `settings_bundle::is_sensitive_key`) refused for set, delete
//! and profile values alike, known core keys semantically
//! validated through the existing `settings_bundle` import
//! validation, and profile names rejected when path-shaped
//! (`../`, separators, drive/reserved names) so a profile name
//! can never become a filesystem path downstream.
//!
//! Pure Rust, no new dependencies, no telemetry, no emojis. The
//! integrator owns file dialogs and writing the resulting
//! `Config` through the normal settings path.

use std::collections::{BTreeMap, BTreeSet};

use foundation::{Config, ConfigValue};

use crate::settings_bundle::{self, is_sensitive_key};
use crate::settings_profiles::{ProfileStore, SettingsProfile, MAX_KEYS_PER_PROFILE, MAX_PROFILES};

pub const BUNDLE_HEADER: &str = "# Crabby Settings bundle v2";
pub const BUNDLE_VERSION: u32 = 2;
pub const MIN_SUPPORTED_VERSION: u32 = 1;
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
pub const MAX_BUNDLE_LINES: usize = 20_000;
pub const MAX_LINE_BYTES: usize = 8 * 1024;
pub const MAX_BUNDLE_ENTRIES: usize = 4096;
pub const MAX_BUNDLE_PROFILES: usize = MAX_PROFILES;
pub const MAX_PROFILE_NAME_CHARS: usize = 48;
pub const MAX_SOURCE_CHARS: usize = 64;

// ------------------------------------------------------------------ pages

/// A Settings page a bundle entry belongs to. The first sixteen
/// mirror `settings::Category`; the rest cover key families the
/// category list does not own (notifications, appearance density,
/// extension overrides, and anything unrecognised).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsPage {
    Display,
    Sound,
    Network,
    Power,
    Storage,
    Bluetooth,
    Printers,
    DefaultApps,
    Startup,
    Personalization,
    Gaming,
    Accounts,
    TimeLanguage,
    Update,
    Privacy,
    Accessibility,
    Notifications,
    Appearance,
    Extensions,
    Other,
}

impl SettingsPage {
    pub const ALL: [SettingsPage; 20] = [
        SettingsPage::Display,
        SettingsPage::Sound,
        SettingsPage::Network,
        SettingsPage::Power,
        SettingsPage::Storage,
        SettingsPage::Bluetooth,
        SettingsPage::Printers,
        SettingsPage::DefaultApps,
        SettingsPage::Startup,
        SettingsPage::Personalization,
        SettingsPage::Gaming,
        SettingsPage::Accounts,
        SettingsPage::TimeLanguage,
        SettingsPage::Update,
        SettingsPage::Privacy,
        SettingsPage::Accessibility,
        SettingsPage::Notifications,
        SettingsPage::Appearance,
        SettingsPage::Extensions,
        SettingsPage::Other,
    ];

    pub fn id(self) -> &'static str {
        match self {
            SettingsPage::Display => "display",
            SettingsPage::Sound => "sound",
            SettingsPage::Network => "network",
            SettingsPage::Power => "power",
            SettingsPage::Storage => "storage",
            SettingsPage::Bluetooth => "bluetooth",
            SettingsPage::Printers => "printers",
            SettingsPage::DefaultApps => "default-apps",
            SettingsPage::Startup => "startup",
            SettingsPage::Personalization => "personalization",
            SettingsPage::Gaming => "gaming",
            SettingsPage::Accounts => "accounts",
            SettingsPage::TimeLanguage => "time-language",
            SettingsPage::Update => "update",
            SettingsPage::Privacy => "privacy",
            SettingsPage::Accessibility => "accessibility",
            SettingsPage::Notifications => "notifications",
            SettingsPage::Appearance => "appearance",
            SettingsPage::Extensions => "extensions",
            SettingsPage::Other => "other",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SettingsPage::Display => "Display",
            SettingsPage::Sound => "Sound",
            SettingsPage::Network => "Network",
            SettingsPage::Power => "Power",
            SettingsPage::Storage => "Storage",
            SettingsPage::Bluetooth => "Bluetooth",
            SettingsPage::Printers => "Printers",
            SettingsPage::DefaultApps => "Default Apps",
            SettingsPage::Startup => "Startup",
            SettingsPage::Personalization => "Personalization",
            SettingsPage::Gaming => "Gaming",
            SettingsPage::Accounts => "Accounts",
            SettingsPage::TimeLanguage => "Time & Language",
            SettingsPage::Update => "Update",
            SettingsPage::Privacy => "Privacy",
            SettingsPage::Accessibility => "Accessibility",
            SettingsPage::Notifications => "Notifications",
            SettingsPage::Appearance => "Appearance",
            SettingsPage::Extensions => "Extensions",
            SettingsPage::Other => "Other",
        }
    }

    pub fn from_id(id: &str) -> Option<SettingsPage> {
        let norm = id.trim().to_ascii_lowercase().replace('_', "-");
        SettingsPage::ALL
            .iter()
            .copied()
            .find(|p| p.id() == norm)
            .or(match norm.as_str() {
                "users" | "user" => Some(SettingsPage::Accounts),
                "apps" | "defaults" => Some(SettingsPage::DefaultApps),
                "time" | "language" | "region" => Some(SettingsPage::TimeLanguage),
                "updates" | "system-update" => Some(SettingsPage::Update),
                "ext" => Some(SettingsPage::Extensions),
                _ => None,
            })
    }

    /// The page owning a settings key, by its first segment.
    pub fn for_key(key: &str) -> SettingsPage {
        match key.split('.').next().unwrap_or("") {
            "display" => SettingsPage::Display,
            "sound" => SettingsPage::Sound,
            "network" => SettingsPage::Network,
            "power" => SettingsPage::Power,
            "storage" => SettingsPage::Storage,
            "bluetooth" => SettingsPage::Bluetooth,
            "printers" => SettingsPage::Printers,
            "default_apps" => SettingsPage::DefaultApps,
            "startup" => SettingsPage::Startup,
            "personalization" => SettingsPage::Personalization,
            "gaming" => SettingsPage::Gaming,
            "accounts" => SettingsPage::Accounts,
            "time" => SettingsPage::TimeLanguage,
            "update" => SettingsPage::Update,
            "privacy" => SettingsPage::Privacy,
            "accessibility" => SettingsPage::Accessibility,
            "notifications" => SettingsPage::Notifications,
            "appearance" => SettingsPage::Appearance,
            "ext" => SettingsPage::Extensions,
            _ => SettingsPage::Other,
        }
    }

    /// Keys on the Other page are not owned by any known page;
    /// they migrate as-is but are flagged in plans.
    pub fn is_known_key(key: &str) -> bool {
        SettingsPage::for_key(key) != SettingsPage::Other
    }
}

// ------------------------------------------------------------ text codec

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(c),
        }
    }
    out
}

/// Strict unescape: a `%` not followed by two hex digits of a
/// known escape is an error, never a silent pass-through.
fn unesc(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            let decoded = match hex {
                "25" => '%',
                "09" => '\t',
                "0A" | "0a" => '\n',
                "0D" | "0d" => '\r',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
        } else {
            let ch_len = s[i..].chars().next()?.len_utf8();
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    Some(out)
}

/// FNV-1a 64-bit. Integrity/corruption detection only.
fn checksum_hex(body: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in body.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn with_checksum(body: String) -> String {
    let sum = checksum_hex(&body);
    format!("{body}checksum\t{sum}\n")
}

/// Split off and verify a trailing checksum line. Returns the
/// body and whether a checksum was present.
fn strip_checksum(text: &str) -> Result<(&str, bool), String> {
    let Some(pos) = text.rfind("\nchecksum\t") else {
        return Ok((text, false));
    };
    let body = &text[..pos + 1];
    // Canonical spelling only (proof25): lower-case hex and
    // exactly one trailing newline, no padding.
    let claimed = text[pos + "\nchecksum\t".len()..]
        .strip_suffix('\n')
        .unwrap_or("");
    if claimed.len() != 16
        || !claimed
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err("malformed bundle checksum".into());
    }
    if checksum_hex(body) != claimed {
        return Err(
            "bundle checksum mismatch: the file is corrupt or was modified after export".into(),
        );
    }
    Ok((body, true))
}

// ----------------------------------------------------------- value codec

fn esc_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            ',' => out.push_str("%2C"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            _ => out.push(c),
        }
    }
    out
}

/// Typed value encoding: `s<text>`, `i<int>`, `b<true|false>`,
/// `f<float>`, `a[<item>,...]`. Tables are not leaf values and
/// are never encoded.
pub fn encode_value(value: &ConfigValue) -> Option<String> {
    encode_value_depth(value, 0)
}

fn encode_value_depth(value: &ConfigValue, depth: usize) -> Option<String> {
    // Bounded nesting (proof25), matching the decoder: a
    // forged deeply-nested value must not recurse unbounded.
    if depth > 4 {
        return None;
    }
    Some(match value {
        ConfigValue::String(s) => format!("s{}", esc_value(s)),
        ConfigValue::Integer(i) => format!("i{i}"),
        ConfigValue::Bool(b) => format!("b{b}"),
        ConfigValue::Float(f) => {
            if !f.is_finite() {
                return None;
            }
            format!("f{f:?}")
        }
        ConfigValue::Array(items) => {
            if items.len() > 1024 {
                return None;
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(encode_value_depth(item, depth + 1)?);
            }
            format!("a[{}]", parts.join(","))
        }
        ConfigValue::Table(_) => return None,
    })
}

struct ValueParser {
    chars: Vec<char>,
    pos: usize,
}

impl ValueParser {
    fn parse(&mut self, depth: usize) -> Option<ConfigValue> {
        if depth > 4 {
            return None;
        }
        let tag = *self.chars.get(self.pos)?;
        self.pos += 1;
        match tag {
            's' => {
                let start = self.pos;
                while self.pos < self.chars.len()
                    && self.chars[self.pos] != ','
                    && self.chars[self.pos] != ']'
                {
                    self.pos += 1;
                }
                let raw: String = self.chars[start..self.pos].iter().collect();
                Some(ConfigValue::String(unesc_value(&raw)?))
            }
            'i' => {
                let raw = self.take_scalar()?;
                raw.parse::<i64>().ok().map(ConfigValue::Integer)
            }
            'b' => match self.take_scalar()?.as_str() {
                "true" => Some(ConfigValue::Bool(true)),
                "false" => Some(ConfigValue::Bool(false)),
                _ => None,
            },
            'f' => {
                let v: f64 = self.take_scalar()?.parse().ok()?;
                v.is_finite().then_some(ConfigValue::Float(v))
            }
            'a' => {
                if self.chars.get(self.pos) != Some(&'[') {
                    return None;
                }
                self.pos += 1;
                let mut items = Vec::new();
                if self.chars.get(self.pos) == Some(&']') {
                    self.pos += 1;
                    return Some(ConfigValue::Array(items));
                }
                loop {
                    if items.len() >= 1024 {
                        return None;
                    }
                    items.push(self.parse(depth + 1)?);
                    match self.chars.get(self.pos) {
                        Some(',') => self.pos += 1,
                        Some(']') => {
                            self.pos += 1;
                            return Some(ConfigValue::Array(items));
                        }
                        _ => return None,
                    }
                }
            }
            _ => None,
        }
    }

    fn take_scalar(&mut self) -> Option<String> {
        let start = self.pos;
        while self.pos < self.chars.len()
            && self.chars[self.pos] != ','
            && self.chars[self.pos] != ']'
        {
            self.pos += 1;
        }
        if start == self.pos {
            return None;
        }
        Some(self.chars[start..self.pos].iter().collect())
    }
}

fn unesc_value(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let decoded = match s.get(i + 1..i + 3)? {
                "25" => '%',
                "09" => '\t',
                "0A" | "0a" => '\n',
                "0D" | "0d" => '\r',
                "2C" | "2c" => ',',
                "5B" | "5b" => '[',
                "5D" | "5d" => ']',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
        } else {
            let ch_len = s[i..].chars().next()?.len_utf8();
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    Some(out)
}

pub fn decode_value(text: &str) -> Option<ConfigValue> {
    if text.len() > MAX_LINE_BYTES {
        return None;
    }
    let mut parser = ValueParser {
        chars: text.chars().collect(),
        pos: 0,
    };
    let value = parser.parse(0)?;
    if parser.pos != parser.chars.len() {
        return None;
    }
    // Canonical spelling only (proof25): signed/leading-zero
    // numbers, loose floats and lower-case escapes are not
    // what the encoder writes and must not be repaired.
    (encode_value(&value).as_deref() == Some(text)).then_some(value)
}

pub fn value_type_name(value: &ConfigValue) -> &'static str {
    match value {
        ConfigValue::String(_) => "string",
        ConfigValue::Integer(_) => "integer",
        ConfigValue::Float(_) => "float",
        ConfigValue::Bool(_) => "boolean",
        ConfigValue::Array(_) => "array",
        ConfigValue::Table(_) => "table",
    }
}

/// Short human display of a value for plans/summaries. Sensitive
/// keys never reach a plan, so this never renders a secret.
pub fn display_value(value: &ConfigValue) -> String {
    let raw = match value {
        ConfigValue::String(s) => s.clone(),
        ConfigValue::Integer(i) => i.to_string(),
        ConfigValue::Float(f) => format!("{f:?}"),
        ConfigValue::Bool(b) => b.to_string(),
        ConfigValue::Array(items) => format!("[{} item(s)]", items.len()),
        ConfigValue::Table(_) => "{table}".into(),
    };
    if raw.chars().count() > 80 {
        format!("{}...", raw.chars().take(77).collect::<String>())
    } else {
        raw
    }
}

// ------------------------------------------------------------- validation

pub fn validate_key(key: &str) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 256
        || key.split('.').any(|seg| seg.is_empty())
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("invalid settings key {key:?}"));
    }
    Ok(())
}

fn validate_value_shape(key: &str, value: &ConfigValue, depth: usize) -> Result<(), String> {
    match value {
        ConfigValue::String(s) => {
            if s.chars().count() > settings_bundle::MAX_VALUE_CHARS {
                return Err(format!("value for {key} is too long"));
            }
            if s.chars().any(|c| c.is_control() && c != '\t') {
                return Err(format!("value for {key} contains control characters"));
            }
            Ok(())
        }
        ConfigValue::Float(f) if !f.is_finite() => Err(format!("value for {key} is not finite")),
        ConfigValue::Array(items) => {
            if depth > 4 || items.len() > 1024 {
                return Err(format!("value for {key} is nested or long beyond limits"));
            }
            items
                .iter()
                .try_for_each(|v| validate_value_shape(key, v, depth + 1))
        }
        ConfigValue::Table(_) => Err(format!("value for {key} is a table, not a setting")),
        _ => Ok(()),
    }
}

/// Semantic validation of one entry, reusing the existing v1
/// import validator (known core keys must carry a type/value
/// `Settings` accepts; unknown keys pass structurally).
fn validate_entry_semantics(key: &str, value: &ConfigValue) -> Result<(), String> {
    validate_key(key)?;
    validate_value_shape(key, value, 0)?;
    let mut probe = Config::new();
    probe.set(key, value.clone());
    let preview = settings_bundle::import_preview(&Config::new(), &probe.serialize())
        .map_err(|e| format!("{key}: {e}"))?;
    // import_preview reports sensitive / credentialed-URL
    // entries as refused, not as an error; treating Ok as
    // valid let a proxy URL with credentials migrate.
    if preview.refused.iter().any(|k| k == key) {
        return Err(format!(
            "{key}: sensitive or credential-bearing values never migrate"
        ));
    }
    Ok(())
}

/// A profile name must be a display name, never a path. Rejects
/// separators, parent references, leading dots/dashes, trailing
/// dots/spaces, control characters and Windows reserved device
/// names, so no downstream code can turn it into a traversal.
pub fn validate_profile_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_PROFILE_NAME_CHARS {
        return Err(format!(
            "profile name must be 1-{MAX_PROFILE_NAME_CHARS} characters"
        ));
    }
    if trimmed != name {
        return Err("profile name has leading or trailing whitespace".into());
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || (c.is_whitespace() && c != ' ')
            || matches!(c,
                '\u{00ad}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
    }) || trimmed.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || trimmed.contains("..")
        || trimmed.starts_with(['.', '-'])
        || trimmed.ends_with(['.', ' '])
    {
        return Err(format!("profile name {name:?} is path-shaped or unsafe"));
    }
    let stem = trimmed.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(format!("profile name {name:?} is a reserved device name"));
    }
    if !trimmed.chars().any(|c| c.is_alphanumeric()) {
        return Err("profile name needs at least one letter or digit".into());
    }
    Ok(trimmed.to_string())
}

fn profile_slug(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn validate_source_label(source: &str) -> Result<String, String> {
    let source = source.trim();
    if source.chars().count() > MAX_SOURCE_CHARS || source.chars().any(|c| c.is_control()) {
        return Err(format!(
            "source label must be at most {MAX_SOURCE_CHARS} printable characters"
        ));
    }
    Ok(source.to_string())
}

// ---------------------------------------------------------------- bundle

#[derive(Clone, Debug, PartialEq)]
pub struct BundleEntry {
    pub key: String,
    pub page: SettingsPage,
    pub value: ConfigValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleProfile {
    pub name: String,
    pub values: BTreeMap<String, String>,
    pub updated_unix: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettingsBundle {
    pub version: u32,
    pub created_unix: i64,
    pub source: String,
    pub pages: BTreeSet<SettingsPage>,
    pub entries: Vec<BundleEntry>,
    /// Keys the bundle asks to delete on import (applied only
    /// when the import plan allows deletions).
    pub tombstones: Vec<String>,
    pub profiles: Vec<BundleProfile>,
    pub has_checksum: bool,
}

impl SettingsBundle {
    pub fn entries_for_page(&self, page: SettingsPage) -> usize {
        self.entries.iter().filter(|e| e.page == page).count()
    }

    pub fn summary(&self) -> String {
        format!(
            "bundle v{}: {} setting(s) across {} page(s), {} deletion(s), {} profile(s){}",
            self.version,
            self.entries.len(),
            self.pages.len(),
            self.tombstones.len(),
            self.profiles.len(),
            if self.has_checksum {
                ", checksum verified"
            } else {
                ", no checksum"
            },
        )
    }
}

/// One refused item from a hostile or stale bundle. Refusals are
/// reported, never silently dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub subject: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedBundle {
    pub bundle: SettingsBundle,
    pub refused: Vec<Refusal>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportOptions {
    /// `None` = every page present in the document.
    pub pages: Option<BTreeSet<SettingsPage>>,
    pub include_profiles: bool,
    /// `None` = all profiles; otherwise only these names/ids.
    pub profile_names: Option<Vec<String>>,
    /// Keys to carry as deletion tombstones.
    pub tombstones: Vec<String>,
    pub created_unix: i64,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReport {
    pub text: String,
    pub included_entries: usize,
    /// Sensitive keys present in the document but excluded.
    pub excluded_sensitive: usize,
    pub included_profiles: usize,
    pub pages: Vec<SettingsPage>,
}

impl ExportReport {
    pub fn summary(&self) -> String {
        format!(
            "exported {} setting(s) on {} page(s), {} profile(s); {} sensitive key(s) excluded",
            self.included_entries,
            self.pages.len(),
            self.included_profiles,
            self.excluded_sensitive,
        )
    }
}

/// Serialize a v2 bundle. Sensitive values never leave: they are
/// excluded and counted, exactly as v1 redaction refused them.
pub fn export_bundle(
    cfg: &Config,
    profiles: Option<&ProfileStore>,
    options: &ExportOptions,
) -> Result<ExportReport, String> {
    if let Some(pages) = &options.pages {
        if pages.is_empty() {
            return Err("no pages selected for export".into());
        }
    }
    let source = validate_source_label(&options.source)?;
    let mut entries: Vec<BundleEntry> = Vec::new();
    let mut excluded_sensitive = 0usize;
    let mut pages_present: BTreeSet<SettingsPage> = BTreeSet::new();
    for (key, value) in cfg.flatten() {
        let page = SettingsPage::for_key(&key);
        if let Some(selected) = &options.pages {
            if !selected.contains(&page) {
                continue;
            }
        }
        if is_sensitive_key(&key) || settings_bundle::config_value_has_url_credentials(&value) {
            excluded_sensitive += 1;
            continue;
        }
        validate_entry_semantics(&key, &value)
            .map_err(|e| format!("cannot export invalid current setting: {e}"))?;
        if entries.len() >= MAX_BUNDLE_ENTRIES {
            return Err(format!(
                "too many settings to export (max {MAX_BUNDLE_ENTRIES})"
            ));
        }
        pages_present.insert(page);
        entries.push(BundleEntry { key, page, value });
    }
    // Declared pages: the selection if given (so replace-page
    // import knows a page was intentionally empty), else pages
    // actually present plus tombstone pages.
    let mut declared: BTreeSet<SettingsPage> = match &options.pages {
        Some(selected) => selected.clone(),
        None => pages_present.clone(),
    };
    let mut tombstones: Vec<String> = Vec::new();
    for key in &options.tombstones {
        validate_key(key)?;
        if is_sensitive_key(key) {
            return Err(format!(
                "{key} is sensitive and cannot be a deletion tombstone"
            ));
        }
        if entries.iter().any(|e| &e.key == key) {
            return Err(format!("{key} is both exported and tombstoned"));
        }
        if !tombstones.contains(key) {
            declared.insert(SettingsPage::for_key(key));
            tombstones.push(key.clone());
        }
    }
    tombstones.sort();

    let mut bundle_profiles: Vec<BundleProfile> = Vec::new();
    if options.include_profiles {
        let store = profiles.ok_or("profiles requested but no profile store supplied")?;
        let wanted: Option<BTreeSet<String>> = options
            .profile_names
            .as_ref()
            .map(|names| names.iter().map(|n| profile_slug(n)).collect());
        if let Some(names) = &options.profile_names {
            for name in names {
                if store.get(name).is_none() {
                    return Err(format!("no profile named {name:?}"));
                }
            }
        }
        for profile in store.profiles() {
            if let Some(wanted) = &wanted {
                if !wanted.contains(&profile.id()) {
                    continue;
                }
            }
            let name = validate_profile_name(&profile.name)?;
            let values: BTreeMap<String, String> = profile
                .values
                .iter()
                .filter(|(k, v)| {
                    !is_sensitive_key(k) && !settings_bundle::value_has_url_credentials(v)
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            bundle_profiles.push(BundleProfile {
                name,
                values,
                updated_unix: profile.updated_unix,
            });
        }
    }

    let mut body = String::new();
    body.push_str(BUNDLE_HEADER);
    body.push('\n');
    body.push_str(&format!("meta\tversion\t{BUNDLE_VERSION}\n"));
    body.push_str(&format!("meta\tcreated\t{}\n", options.created_unix));
    if !source.is_empty() {
        body.push_str(&format!("meta\tsource\t{}\n", esc(&source)));
    }
    body.push_str("# Sensitive keys are excluded and refused on import.\n");
    for page in &declared {
        body.push_str(&format!("page\t{}\n", page.id()));
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    for entry in &entries {
        let encoded = encode_value(&entry.value)
            .ok_or_else(|| format!("cannot encode value for {}", entry.key))?;
        body.push_str(&format!(
            "entry\t{}\t{}\t{}\n",
            entry.page.id(),
            esc(&entry.key),
            encoded
        ));
    }
    for key in &tombstones {
        body.push_str(&format!(
            "delete\t{}\t{}\n",
            SettingsPage::for_key(key).id(),
            esc(key)
        ));
    }
    for profile in &bundle_profiles {
        body.push_str(&format!(
            "profile\t{}\t{}\n",
            esc(&profile.name),
            profile.updated_unix
        ));
        for (key, value) in &profile.values {
            body.push_str(&format!(
                "pvalue\t{}\t{}\t{}\n",
                esc(&profile.name),
                esc(key),
                esc(value)
            ));
        }
    }
    let included_entries = entries.len();
    let included_profiles = bundle_profiles.len();
    Ok(ExportReport {
        text: with_checksum(body),
        included_entries,
        excluded_sensitive,
        included_profiles,
        pages: declared.into_iter().collect(),
    })
}

/// Detect the bundle/export version from its header line.
pub fn detect_version(text: &str) -> Result<u32, String> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle too large: {} bytes (max {MAX_BUNDLE_BYTES})",
            text.len()
        ));
    }
    let first = text.lines().next().unwrap_or("").trim();
    if first == BUNDLE_HEADER {
        return Ok(BUNDLE_VERSION);
    }
    if first == settings_bundle::EXPORT_HEADER {
        return Ok(1);
    }
    if let Some(rest) = first.strip_prefix("# Crabby Settings bundle v") {
        if let Ok(v) = rest.trim().parse::<u32>() {
            return Ok(v);
        }
    }
    if let Some(rest) = first.strip_prefix("# Crabby Settings export v") {
        if let Ok(v) = rest.trim().parse::<u32>() {
            return Ok(v);
        }
    }
    Err("not a Crabby settings bundle (missing header)".into())
}

/// Parse and validate a v2 bundle. Structural damage (oversize,
/// bad header, future version, checksum mismatch) is a hard
/// error; individual hostile/stale items are refused and
/// reported while the rest of the bundle stays usable.
pub fn parse_bundle(text: &str) -> Result<ParsedBundle, String> {
    let version = detect_version(text)?;
    if version > BUNDLE_VERSION {
        return Err(format!(
            "bundle version {version} is newer than this build supports (v{BUNDLE_VERSION}); update Crabby first"
        ));
    }
    if version != BUNDLE_VERSION {
        return Err(format!(
            "bundle version {version} needs conversion first (see convert_v1_to_v2)"
        ));
    }
    let (body, has_checksum) = strip_checksum(text)?;
    let mut warnings: Vec<String> = Vec::new();
    if !has_checksum {
        warnings.push("bundle has no checksum; integrity not verified".into());
    }
    let mut refused: Vec<Refusal> = Vec::new();
    let mut pages: BTreeSet<SettingsPage> = BTreeSet::new();
    let mut entries: Vec<BundleEntry> = Vec::new();
    let mut entry_keys: BTreeMap<String, ConfigValue> = BTreeMap::new();
    let mut tombstones: Vec<String> = Vec::new();
    let mut profiles: Vec<BundleProfile> = Vec::new();
    let mut profile_slugs: BTreeSet<String> = BTreeSet::new();
    let mut created_unix: i64 = 0;
    let mut seen_created = false;
    let mut source = String::new();
    let mut seen_source = false;
    let mut meta_version: Option<u32> = None;

    let refuse = |refused: &mut Vec<Refusal>, subject: &str, reason: String| {
        refused.push(Refusal {
            subject: subject.chars().take(120).collect(),
            reason,
        });
    };

    let mut line_count = 0usize;
    for raw_line in body.lines() {
        line_count += 1;
        if line_count > MAX_BUNDLE_LINES {
            return Err(format!(
                "bundle has too many lines (max {MAX_BUNDLE_LINES})"
            ));
        }
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(format!(
                "bundle line {line_count} exceeds {MAX_LINE_BYTES} bytes"
            ));
        }
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["meta", "version", v] => {
                meta_version = v.parse::<u32>().ok();
                if meta_version != Some(BUNDLE_VERSION) {
                    return Err(format!(
                        "bundle meta version {v:?} does not match header v{BUNDLE_VERSION}"
                    ));
                }
            }
            ["meta", "created", v] => {
                // First wins: an appended duplicate meta line
                // must not rewrite bundle provenance.
                if seen_created {
                    warnings.push("duplicate bundle meta created ignored".into());
                } else {
                    seen_created = true;
                    created_unix = v.parse::<i64>().unwrap_or(0);
                    if created_unix < 0 {
                        created_unix = 0;
                        warnings.push("bundle creation time was negative and ignored".into());
                    }
                }
            }
            ["meta", "source", v] => {
                if seen_source {
                    warnings.push("duplicate bundle meta source ignored".into());
                } else {
                    seen_source = true;
                    match unesc(v).and_then(|s| validate_source_label(&s).ok()) {
                        Some(s) => source = s,
                        None => warnings.push("bundle source label was invalid and ignored".into()),
                    }
                }
            }
            ["meta", other, ..] => {
                warnings.push(format!("unknown bundle meta field {other:?} ignored"));
            }
            ["page", id] => match SettingsPage::from_id(id) {
                Some(page) => {
                    pages.insert(page);
                }
                None => warnings.push(format!("unknown page {id:?} ignored")),
            },
            ["entry", page_id, raw_key, raw_value] => {
                let Some(key) = unesc(raw_key) else {
                    refuse(&mut refused, raw_key, "key has invalid escaping".into());
                    continue;
                };
                let Some(page) = SettingsPage::from_id(page_id) else {
                    refuse(&mut refused, &key, format!("unknown page {page_id:?}"));
                    continue;
                };
                if !pages.contains(&page) {
                    refuse(
                        &mut refused,
                        &key,
                        format!("page {} was not declared in the bundle", page.id()),
                    );
                    continue;
                }
                if SettingsPage::for_key(&key) != page {
                    refuse(
                        &mut refused,
                        &key,
                        format!(
                            "entry claims page {} but the key belongs to {}",
                            page.id(),
                            SettingsPage::for_key(&key).id()
                        ),
                    );
                    continue;
                }
                if is_sensitive_key(&key) {
                    refuse(&mut refused, &key, "sensitive keys never migrate".into());
                    continue;
                }
                let Some(value) = decode_value(raw_value) else {
                    refuse(&mut refused, &key, "value encoding is invalid".into());
                    continue;
                };
                if let Err(reason) = validate_entry_semantics(&key, &value) {
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                match entry_keys.get(&key) {
                    Some(existing) if *existing == value => {
                        warnings.push(format!("duplicate entry for {key} ignored"));
                        continue;
                    }
                    Some(_) => {
                        refuse(
                            &mut refused,
                            &key,
                            "duplicate entry with a different value".into(),
                        );
                        continue;
                    }
                    None => {}
                }
                if entries.len() >= MAX_BUNDLE_ENTRIES {
                    return Err(format!(
                        "bundle has too many entries (max {MAX_BUNDLE_ENTRIES})"
                    ));
                }
                entry_keys.insert(key.clone(), value.clone());
                entries.push(BundleEntry { key, page, value });
            }
            ["delete", page_id, raw_key] => {
                let Some(key) = unesc(raw_key) else {
                    refuse(&mut refused, raw_key, "key has invalid escaping".into());
                    continue;
                };
                let Some(page) = SettingsPage::from_id(page_id) else {
                    refuse(&mut refused, &key, format!("unknown page {page_id:?}"));
                    continue;
                };
                if !pages.contains(&page) || SettingsPage::for_key(&key) != page {
                    refuse(
                        &mut refused,
                        &key,
                        "deletion page is undeclared or does not own the key".into(),
                    );
                    continue;
                }
                if let Err(reason) = validate_key(&key) {
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                if is_sensitive_key(&key) {
                    refuse(
                        &mut refused,
                        &key,
                        "sensitive keys cannot be deleted by a bundle".into(),
                    );
                    continue;
                }
                if entry_keys.contains_key(&key) {
                    refuse(
                        &mut refused,
                        &key,
                        "key is both set and deleted by the bundle".into(),
                    );
                    continue;
                }
                if !tombstones.contains(&key) {
                    tombstones.push(key);
                }
            }
            ["profile", raw_name, updated] => {
                let Some(raw_name) = unesc(raw_name) else {
                    refuse(
                        &mut refused,
                        raw_name,
                        "profile name has invalid escaping".into(),
                    );
                    continue;
                };
                let name = match validate_profile_name(&raw_name) {
                    Ok(name) => name,
                    Err(reason) => {
                        refuse(&mut refused, &raw_name, reason);
                        continue;
                    }
                };
                if !profile_slugs.insert(profile_slug(&name)) {
                    refuse(
                        &mut refused,
                        &name,
                        "duplicate profile in bundle (names collide after normalisation)".into(),
                    );
                    continue;
                }
                if profiles.len() >= MAX_BUNDLE_PROFILES {
                    return Err(format!(
                        "bundle has too many profiles (max {MAX_BUNDLE_PROFILES})"
                    ));
                }
                profiles.push(BundleProfile {
                    name,
                    values: BTreeMap::new(),
                    updated_unix: updated.parse::<i64>().unwrap_or(0).max(0),
                });
            }
            ["pvalue", raw_name, raw_key, raw_value] => {
                let (Some(name), Some(key), Some(value)) =
                    (unesc(raw_name), unesc(raw_key), unesc(raw_value))
                else {
                    refuse(
                        &mut refused,
                        raw_key,
                        "profile value has invalid escaping".into(),
                    );
                    continue;
                };
                // Exact name only: a slug-colliding spelling
                // ("My Profile!") must not attribute values
                // to a different profile declaration.
                let Some(profile) = profiles.iter_mut().find(|p| p.name == name) else {
                    refuse(
                        &mut refused,
                        &key,
                        format!("profile value for undeclared profile {name:?}"),
                    );
                    continue;
                };
                if is_sensitive_key(&key) {
                    refuse(&mut refused, &key, "sensitive keys never migrate".into());
                    continue;
                }
                if let Err(reason) = crate::settings_profiles::validate_entry(&key, &value) {
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                if profile.values.len() >= MAX_KEYS_PER_PROFILE
                    && !profile.values.contains_key(&key)
                {
                    refuse(&mut refused, &key, "profile key limit reached".into());
                    continue;
                }
                match profile.values.get(&key) {
                    Some(existing) if *existing != value => {
                        refuse(
                            &mut refused,
                            &key,
                            "duplicate profile value with different content".into(),
                        );
                    }
                    _ => {
                        profile.values.insert(key, value);
                    }
                }
            }
            [kind, ..] => {
                warnings.push(format!("unknown bundle line kind {kind:?} ignored"));
            }
            [] => {}
        }
    }
    if meta_version.is_none() {
        warnings.push("bundle has no meta version line; header version trusted".into());
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    tombstones.sort();
    Ok(ParsedBundle {
        bundle: SettingsBundle {
            version: BUNDLE_VERSION,
            created_unix,
            source,
            pages,
            entries,
            tombstones,
            profiles,
            has_checksum,
        },
        refused,
        warnings,
    })
}

// ------------------------------------------------------- migration plan

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergePolicy {
    /// Incoming value wins on conflict (classic import).
    PreferIncoming,
    /// Current value wins; the bundle only fills missing keys.
    PreferCurrent,
    /// Any conflict blocks the whole import until resolved.
    FailOnConflict,
}

impl MergePolicy {
    pub fn id(self) -> &'static str {
        match self {
            MergePolicy::PreferIncoming => "prefer-incoming",
            MergePolicy::PreferCurrent => "prefer-current",
            MergePolicy::FailOnConflict => "fail-on-conflict",
        }
    }
    pub fn from_id(id: &str) -> Option<MergePolicy> {
        match id.trim().to_ascii_lowercase().as_str() {
            "prefer-incoming" | "incoming" | "overwrite" => Some(MergePolicy::PreferIncoming),
            "prefer-current" | "current" | "fill-gaps" => Some(MergePolicy::PreferCurrent),
            "fail-on-conflict" | "fail" | "strict" => Some(MergePolicy::FailOnConflict),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanOptions {
    pub policy: Option<MergePolicy>,
    pub page_policies: BTreeMap<SettingsPage, MergePolicy>,
    /// Pages where current keys absent from the bundle are
    /// planned for deletion (still gated by `allow_deletions`).
    pub replace_pages: BTreeSet<SettingsPage>,
    /// Tombstones and replace-page deletions only take effect
    /// when this is set; otherwise they plan as skips.
    pub allow_deletions: bool,
    /// Import-side page filter; `None` = every declared page.
    pub include_pages: Option<BTreeSet<SettingsPage>>,
}

impl PlanOptions {
    pub fn new(policy: MergePolicy) -> Self {
        Self {
            policy: Some(policy),
            ..Self::default()
        }
    }
    fn policy_for(&self, page: SettingsPage) -> MergePolicy {
        self.page_policies
            .get(&page)
            .copied()
            .or(self.policy)
            .unwrap_or(MergePolicy::PreferIncoming)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    Set,
    Delete,
    Skip,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlanAction {
    pub key: String,
    pub page: SettingsPage,
    pub kind: ActionKind,
    pub old: Option<ConfigValue>,
    pub new: Option<ConfigValue>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Conflict {
    pub key: String,
    pub page: SettingsPage,
    pub current: ConfigValue,
    pub incoming: ConfigValue,
    /// True when the value *type* changes, not just the value.
    pub type_change: bool,
    pub resolution: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageSummary {
    pub set: usize,
    pub delete: usize,
    pub skip: usize,
    pub unchanged: usize,
    pub conflicts: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MigrationPlan {
    pub actions: Vec<PlanAction>,
    pub conflicts: Vec<Conflict>,
    pub refused: Vec<Refusal>,
    pub warnings: Vec<String>,
    pub unchanged: usize,
    pub per_page: BTreeMap<SettingsPage, PageSummary>,
    /// Fail-on-conflict found conflicts: apply must refuse.
    pub blocked: bool,
    /// Deletions or conflicts present: the UI must confirm.
    pub requires_confirmation: bool,
}

impl MigrationPlan {
    pub fn sets(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == ActionKind::Set)
            .count()
    }
    pub fn deletes(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == ActionKind::Delete)
            .count()
    }
    pub fn skips(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == ActionKind::Skip)
            .count()
    }
    pub fn is_noop(&self) -> bool {
        self.sets() == 0 && self.deletes() == 0
    }

    pub fn summary(&self) -> String {
        format!(
            "{} to set, {} to delete, {} skipped, {} unchanged, {} conflict(s), {} refused{}",
            self.sets(),
            self.deletes(),
            self.skips(),
            self.unchanged,
            self.conflicts.len(),
            self.refused.len(),
            if self.blocked { " (blocked)" } else { "" },
        )
    }

    /// Plain-text dry-run diff for the Settings UI / agent.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec![format!("Import plan: {}", self.summary())];
        for (page, s) in &self.per_page {
            lines.push(format!(
                "{}: {} set, {} delete, {} skip, {} unchanged, {} conflict(s)",
                page.label(),
                s.set,
                s.delete,
                s.skip,
                s.unchanged,
                s.conflicts
            ));
        }
        for action in &self.actions {
            let line = match action.kind {
                ActionKind::Set => format!(
                    "set {}: {} -> {}",
                    action.key,
                    action
                        .old
                        .as_ref()
                        .map(display_value)
                        .unwrap_or_else(|| "(unset)".into()),
                    action.new.as_ref().map(display_value).unwrap_or_default()
                ),
                ActionKind::Delete => format!(
                    "delete {} (was {})",
                    action.key,
                    action.old.as_ref().map(display_value).unwrap_or_default()
                ),
                ActionKind::Skip => format!("skip {}: {}", action.key, action.reason),
            };
            lines.push(line);
        }
        for refusal in &self.refused {
            lines.push(format!("refused {}: {}", refusal.subject, refusal.reason));
        }
        for warning in &self.warnings {
            lines.push(format!("warning: {warning}"));
        }
        lines
    }
}

/// Dry-run: plan importing `parsed` into `current` without
/// mutating anything.
pub fn plan_import(
    current: &Config,
    parsed: &ParsedBundle,
    options: &PlanOptions,
) -> MigrationPlan {
    let bundle = &parsed.bundle;
    let mut plan = MigrationPlan {
        actions: Vec::new(),
        conflicts: Vec::new(),
        refused: parsed.refused.clone(),
        warnings: parsed.warnings.clone(),
        unchanged: 0,
        per_page: BTreeMap::new(),
        blocked: false,
        requires_confirmation: false,
    };
    let page_included = |page: SettingsPage| match &options.include_pages {
        Some(selected) => selected.contains(&page),
        None => true,
    };
    let mut bundle_keys: BTreeSet<&str> = BTreeSet::new();

    for entry in &bundle.entries {
        bundle_keys.insert(entry.key.as_str());
        let summary = plan.per_page.entry(entry.page).or_default();
        if !page_included(entry.page) {
            summary.skip += 1;
            plan.actions.push(PlanAction {
                key: entry.key.clone(),
                page: entry.page,
                kind: ActionKind::Skip,
                old: current.get(&entry.key).cloned(),
                new: Some(entry.value.clone()),
                reason: "page not selected for import".into(),
            });
            continue;
        }
        if !SettingsPage::is_known_key(&entry.key) {
            plan.warnings.push(format!(
                "{} is not owned by a known Settings page; kept as-is",
                entry.key
            ));
        }
        let existing = current.get(&entry.key).cloned();
        match &existing {
            Some(old) if *old == entry.value => {
                summary.unchanged += 1;
                plan.unchanged += 1;
            }
            Some(old) => {
                let type_change = value_type_name(old) != value_type_name(&entry.value);
                let policy = options.policy_for(entry.page);
                let (kind, resolution) = match policy {
                    MergePolicy::PreferIncoming => (
                        ActionKind::Set,
                        if type_change {
                            "incoming wins (type changes)".to_string()
                        } else {
                            "incoming wins".to_string()
                        },
                    ),
                    MergePolicy::PreferCurrent => {
                        (ActionKind::Skip, "current value kept".to_string())
                    }
                    MergePolicy::FailOnConflict => {
                        plan.blocked = true;
                        (ActionKind::Skip, "blocked: unresolved conflict".to_string())
                    }
                };
                summary.conflicts += 1;
                match kind {
                    ActionKind::Set => summary.set += 1,
                    _ => summary.skip += 1,
                }
                plan.conflicts.push(Conflict {
                    key: entry.key.clone(),
                    page: entry.page,
                    current: old.clone(),
                    incoming: entry.value.clone(),
                    type_change,
                    resolution: resolution.clone(),
                });
                plan.actions.push(PlanAction {
                    key: entry.key.clone(),
                    page: entry.page,
                    kind,
                    old: existing,
                    new: Some(entry.value.clone()),
                    reason: resolution,
                });
            }
            None => {
                summary.set += 1;
                plan.actions.push(PlanAction {
                    key: entry.key.clone(),
                    page: entry.page,
                    kind: ActionKind::Set,
                    old: None,
                    new: Some(entry.value.clone()),
                    reason: "new setting".into(),
                });
            }
        }
    }

    // Tombstones.
    for key in &bundle.tombstones {
        let page = SettingsPage::for_key(key);
        let summary = plan.per_page.entry(page).or_default();
        let existing = current.get(key).cloned();
        if !page_included(page) {
            summary.skip += 1;
            plan.actions.push(PlanAction {
                key: key.clone(),
                page,
                kind: ActionKind::Skip,
                old: existing,
                new: None,
                reason: "page not selected for import".into(),
            });
        } else if existing.is_none() {
            summary.unchanged += 1;
            plan.unchanged += 1;
        } else if options.allow_deletions {
            summary.delete += 1;
            plan.actions.push(PlanAction {
                key: key.clone(),
                page,
                kind: ActionKind::Delete,
                old: existing,
                new: None,
                reason: "bundle tombstone".into(),
            });
        } else {
            summary.skip += 1;
            plan.actions.push(PlanAction {
                key: key.clone(),
                page,
                kind: ActionKind::Skip,
                old: existing,
                new: None,
                reason: "deletions not allowed for this import".into(),
            });
        }
    }

    // Replace-page semantics: current keys on a replaced page
    // that the bundle does not carry are deleted (sensitive keys
    // are never touched, even here).
    for page in &options.replace_pages {
        if !bundle.pages.contains(page) {
            plan.warnings.push(format!(
                "replace requested for {} but the bundle does not declare that page; ignored",
                page.label()
            ));
            continue;
        }
        if !page_included(*page) {
            continue;
        }
        for (key, value) in current.flatten() {
            if SettingsPage::for_key(&key) != *page
                || bundle_keys.contains(key.as_str())
                || bundle.tombstones.contains(&key)
            {
                continue;
            }
            if is_sensitive_key(&key) {
                plan.warnings.push(format!(
                    "{key} is sensitive and survives replace-page import"
                ));
                continue;
            }
            let summary = plan.per_page.entry(*page).or_default();
            if options.allow_deletions {
                summary.delete += 1;
                plan.actions.push(PlanAction {
                    key,
                    page: *page,
                    kind: ActionKind::Delete,
                    old: Some(value),
                    new: None,
                    reason: "absent from bundle on a replaced page".into(),
                });
            } else {
                summary.skip += 1;
                plan.actions.push(PlanAction {
                    key,
                    page: *page,
                    kind: ActionKind::Skip,
                    old: Some(value),
                    new: None,
                    reason: "replace-page deletion not allowed for this import".into(),
                });
            }
        }
    }

    plan.actions.sort_by(|a, b| a.key.cmp(&b.key));
    plan.conflicts.sort_by(|a, b| a.key.cmp(&b.key));
    plan.requires_confirmation = plan.deletes() > 0 || !plan.conflicts.is_empty();
    plan
}

// -------------------------------------------------------------- rollback

/// Prior state of exactly the keys an import touched, so the
/// import can be undone precisely. Serialisable with the same
/// hardening as a bundle; sensitive keys can never be inside
/// because a plan never touches them.
#[derive(Clone, Debug, PartialEq)]
pub struct RollbackSnapshot {
    pub created_unix: i64,
    pub label: String,
    /// key -> prior value (`None` = key was absent).
    pub prior: Vec<(String, Option<ConfigValue>)>,
}

impl RollbackSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "rollback snapshot ({} key(s), taken at {})",
            self.prior.len(),
            self.created_unix
        )
    }

    pub fn serialize(&self) -> String {
        let mut body = String::from("# Crabby Settings rollback v1\n");
        body.push_str(&format!("meta\tcreated\t{}\n", self.created_unix));
        if !self.label.is_empty() {
            body.push_str(&format!("meta\tlabel\t{}\n", esc(&self.label)));
        }
        let mut prior = self.prior.clone();
        prior.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, value) in &prior {
            // Sensitive / credential-bearing / unencodable
            // prior values are never written in clear and
            // never silently dropped: a `withheld` marker
            // makes deserialize refuse the token loudly
            // instead of undoing only part of the import.
            let withheld = is_sensitive_key(key)
                || value
                    .as_ref()
                    .is_some_and(settings_bundle::config_value_has_url_credentials);
            match value {
                Some(value) if !withheld => match encode_value(value) {
                    Some(encoded) => {
                        body.push_str(&format!("prior\t{}\t{}\n", esc(key), encoded));
                    }
                    None => {
                        body.push_str(&format!("withheld\t{}\n", esc(key)));
                    }
                },
                Some(_) => {
                    body.push_str(&format!("withheld\t{}\n", esc(key)));
                }
                None if withheld => {
                    body.push_str(&format!("withheld\t{}\n", esc(key)));
                }
                None => body.push_str(&format!("absent\t{}\n", esc(key))),
            }
        }
        with_checksum(body)
    }

    pub fn deserialize(text: &str) -> Result<RollbackSnapshot, String> {
        if text.len() > MAX_BUNDLE_BYTES {
            return Err("rollback snapshot too large".into());
        }
        let first = text.lines().next().unwrap_or("").trim();
        if first != "# Crabby Settings rollback v1" {
            return Err("not a Crabby settings rollback snapshot".into());
        }
        let (body, has_checksum) = strip_checksum(text)?;
        if !has_checksum {
            return Err("rollback snapshot has no checksum; refusing to trust it".into());
        }
        let mut snapshot = RollbackSnapshot {
            created_unix: 0,
            label: String::new(),
            prior: Vec::new(),
        };
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut seen_created = false;
        let mut seen_label = false;
        for (index, raw_line) in body.lines().enumerate() {
            if index > MAX_BUNDLE_LINES || raw_line.len() > MAX_LINE_BYTES {
                return Err("rollback snapshot exceeds size limits".into());
            }
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["meta", "created", v] => {
                    if seen_created {
                        return Err("rollback snapshot repeats meta created".into());
                    }
                    seen_created = true;
                    snapshot.created_unix = v.parse::<i64>().unwrap_or(0).max(0);
                }
                ["meta", "label", v] => {
                    if seen_label {
                        return Err("rollback snapshot repeats meta label".into());
                    }
                    seen_label = true;
                    snapshot.label = unesc(v)
                        .and_then(|s| validate_source_label(&s).ok())
                        .unwrap_or_default();
                }
                ["withheld", raw_key] => {
                    let key = unesc(raw_key).unwrap_or_else(|| raw_key.to_string());
                    return Err(format!(
                        "rollback snapshot withholds {key} (sensitive or unencodable);                          refusing a partial undo token"
                    ));
                }
                ["prior", raw_key, raw_value] => {
                    let key = unesc(raw_key).ok_or("snapshot key has invalid escaping")?;
                    validate_key(&key)?;
                    if is_sensitive_key(&key) {
                        return Err(format!("snapshot contains sensitive key {key}"));
                    }
                    let value = decode_value(raw_value)
                        .ok_or_else(|| format!("snapshot value for {key} is invalid"))?;
                    validate_value_shape(&key, &value, 0)?;
                    // Semantic gate too: a snapshot must not
                    // restore a value import would refuse
                    // (out-of-range core value, credentialed
                    // URL) just because it parses.
                    validate_entry_semantics(&key, &value)?;
                    if !seen.insert(key.clone()) {
                        return Err(format!("snapshot repeats key {key}"));
                    }
                    if snapshot.prior.len() >= MAX_BUNDLE_ENTRIES {
                        return Err("rollback snapshot has too many keys".into());
                    }
                    snapshot.prior.push((key, Some(value)));
                }
                ["absent", raw_key] => {
                    let key = unesc(raw_key).ok_or("snapshot key has invalid escaping")?;
                    validate_key(&key)?;
                    if is_sensitive_key(&key) {
                        return Err(format!("snapshot contains sensitive key {key}"));
                    }
                    if !seen.insert(key.clone()) {
                        return Err(format!("snapshot repeats key {key}"));
                    }
                    if snapshot.prior.len() >= MAX_BUNDLE_ENTRIES {
                        return Err("rollback snapshot has too many keys".into());
                    }
                    snapshot.prior.push((key, None));
                }
                _ => {
                    return Err(format!(
                        "unknown snapshot line: {}",
                        line.chars().take(60).collect::<String>()
                    ))
                }
            }
        }
        snapshot.prior.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(snapshot)
    }
}

/// Apply a dry-run plan. Blocked plans and hand-built plans
/// touching sensitive/invalid keys are refused before anything
/// changes; the input document is never mutated.
pub fn apply_plan(
    current: &Config,
    plan: &MigrationPlan,
    now_unix: i64,
    label: &str,
) -> Result<(Config, RollbackSnapshot), String> {
    if plan.blocked {
        return Err(format!(
            "import blocked by {} unresolved conflict(s); resolve them or choose another merge policy",
            plan.conflicts.len()
        ));
    }
    let mut planned: BTreeSet<&str> = BTreeSet::new();
    for action in &plan.actions {
        if action.kind == ActionKind::Skip {
            continue;
        }
        validate_key(&action.key)?;
        if is_sensitive_key(&action.key) {
            return Err(format!("plan touches sensitive key {}", action.key));
        }
        // Contradictory duplicate actions must not resolve
        // last-wins, and a Set with no value (or a Delete
        // carrying one) is not an honest action to count,
        // snapshot, or report as applied.
        if !planned.insert(action.key.as_str()) {
            return Err(format!("plan repeats key {}", action.key));
        }
        match (action.kind, &action.new) {
            (ActionKind::Set, Some(value)) => {
                validate_entry_semantics(&action.key, value)?;
            }
            (ActionKind::Set, None) => {
                return Err(format!("plan sets {} with no value", action.key));
            }
            (ActionKind::Delete, Some(_)) => {
                return Err(format!("plan deletes {} but carries a value", action.key));
            }
            _ => {}
        }
    }
    let mut out = current.clone();
    let mut prior: Vec<(String, Option<ConfigValue>)> = Vec::new();
    let mut recorded: BTreeSet<String> = BTreeSet::new();
    for action in &plan.actions {
        if action.kind == ActionKind::Skip {
            continue;
        }
        if recorded.insert(action.key.clone()) {
            prior.push((action.key.clone(), current.get(&action.key).cloned()));
        }
        match action.kind {
            ActionKind::Set => {
                if let Some(value) = &action.new {
                    out.set(&action.key, value.clone());
                }
            }
            ActionKind::Delete => {
                out.remove(&action.key);
            }
            ActionKind::Skip => {}
        }
    }
    prior.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((
        out,
        RollbackSnapshot {
            created_unix: now_unix,
            label: validate_source_label(label).unwrap_or_default(),
            prior,
        },
    ))
}

/// Undo an import: restore every touched key to its prior state
/// (re-adding deleted keys, removing added ones). Keys the
/// import never touched are left exactly as they are now.
pub fn rollback(current: &Config, snapshot: &RollbackSnapshot) -> Result<Config, String> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for (key, prior) in &snapshot.prior {
        validate_key(key)?;
        if is_sensitive_key(key) {
            return Err(format!("snapshot touches sensitive key {key}"));
        }
        if !seen.insert(key.as_str()) {
            return Err(format!("snapshot repeats key {key}"));
        }
        if let Some(value) = prior {
            validate_entry_semantics(key, value)?;
        }
    }
    let mut out = current.clone();
    for (key, prior) in &snapshot.prior {
        match prior {
            Some(value) => out.set(key, value.clone()),
            None => {
                out.remove(key);
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------ profile migration

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileConflictPolicy {
    SkipExisting,
    ReplaceExisting,
    /// Existing keys survive; incoming keys overlay per key.
    MergeValues,
    /// Import under a deterministic "Name (2)" style rename.
    RenameIncoming,
}

impl ProfileConflictPolicy {
    pub fn id(self) -> &'static str {
        match self {
            ProfileConflictPolicy::SkipExisting => "skip-existing",
            ProfileConflictPolicy::ReplaceExisting => "replace-existing",
            ProfileConflictPolicy::MergeValues => "merge-values",
            ProfileConflictPolicy::RenameIncoming => "rename-incoming",
        }
    }
    pub fn from_id(id: &str) -> Option<ProfileConflictPolicy> {
        match id.trim().to_ascii_lowercase().as_str() {
            "skip-existing" | "skip" => Some(ProfileConflictPolicy::SkipExisting),
            "replace-existing" | "replace" => Some(ProfileConflictPolicy::ReplaceExisting),
            "merge-values" | "merge" => Some(ProfileConflictPolicy::MergeValues),
            "rename-incoming" | "rename" => Some(ProfileConflictPolicy::RenameIncoming),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileActionKind {
    Create,
    Replace,
    Merge,
    RenameCreate,
    Skip,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileAction {
    pub incoming_name: String,
    pub final_name: String,
    pub kind: ProfileActionKind,
    pub keys: usize,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileMigrationPlan {
    pub actions: Vec<ProfileAction>,
    pub refused: Vec<Refusal>,
}

impl ProfileMigrationPlan {
    pub fn summary(&self) -> String {
        let count =
            |kind: ProfileActionKind| self.actions.iter().filter(|a| a.kind == kind).count();
        format!(
            "{} create, {} replace, {} merge, {} renamed, {} skipped, {} refused",
            count(ProfileActionKind::Create),
            count(ProfileActionKind::Replace),
            count(ProfileActionKind::Merge),
            count(ProfileActionKind::RenameCreate),
            count(ProfileActionKind::Skip),
            self.refused.len(),
        )
    }
}

fn renamed_candidate(base: &str, taken: &BTreeSet<String>) -> Option<String> {
    for n in 2..=9 {
        let suffix = format!(" ({n})");
        let keep = MAX_PROFILE_NAME_CHARS - suffix.chars().count();
        let stem: String = base.chars().take(keep).collect();
        let candidate = format!("{}{}", stem.trim_end(), suffix);
        if validate_profile_name(&candidate).is_ok() && !taken.contains(&profile_slug(&candidate)) {
            return Some(candidate);
        }
    }
    None
}

/// Dry-run profile migration against the existing store.
pub fn plan_profile_migration(
    existing: &ProfileStore,
    parsed: &ParsedBundle,
    policy: ProfileConflictPolicy,
) -> ProfileMigrationPlan {
    let mut plan = ProfileMigrationPlan {
        actions: Vec::new(),
        refused: parsed
            .refused
            .iter()
            .filter(|r| r.reason.contains("profile"))
            .cloned()
            .collect(),
    };
    let mut taken: BTreeSet<String> = existing
        .profiles()
        .iter()
        .map(SettingsProfile::id)
        .collect();
    let mut planned_new = 0usize;
    for profile in &parsed.bundle.profiles {
        let slug = profile_slug(&profile.name);
        let exists = taken.contains(&slug);
        let room = existing.len() + planned_new < MAX_PROFILES;
        let action = if !exists {
            if room {
                planned_new += 1;
                taken.insert(slug);
                ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Create,
                    keys: profile.values.len(),
                    reason: "new profile".into(),
                }
            } else {
                ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Skip,
                    keys: profile.values.len(),
                    reason: format!("profile limit ({MAX_PROFILES}) reached"),
                }
            }
        } else {
            match policy {
                ProfileConflictPolicy::SkipExisting => ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Skip,
                    keys: profile.values.len(),
                    reason: "a profile with this name already exists".into(),
                },
                ProfileConflictPolicy::ReplaceExisting => ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Replace,
                    keys: profile.values.len(),
                    reason: "existing profile will be replaced".into(),
                },
                ProfileConflictPolicy::MergeValues => ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Merge,
                    keys: profile.values.len(),
                    reason: "values merge per key, incoming wins".into(),
                },
                ProfileConflictPolicy::RenameIncoming => {
                    match renamed_candidate(&profile.name, &taken) {
                        Some(candidate) if room => {
                            planned_new += 1;
                            taken.insert(profile_slug(&candidate));
                            ProfileAction {
                                incoming_name: profile.name.clone(),
                                final_name: candidate,
                                kind: ProfileActionKind::RenameCreate,
                                keys: profile.values.len(),
                                reason: "name taken; imported under a new name".into(),
                            }
                        }
                        _ => ProfileAction {
                            incoming_name: profile.name.clone(),
                            final_name: profile.name.clone(),
                            kind: ProfileActionKind::Skip,
                            keys: profile.values.len(),
                            reason: "no free rename available".into(),
                        },
                    }
                }
            }
        };
        plan.actions.push(action);
    }
    plan
}

/// Apply a profile migration plan through the store's own
/// validated capture path. Returns per-profile outcome lines.
pub fn apply_profile_migration(
    store: &mut ProfileStore,
    parsed: &ParsedBundle,
    plan: &ProfileMigrationPlan,
    now_unix: i64,
) -> Result<Vec<String>, String> {
    let mut outcomes = Vec::new();
    for action in &plan.actions {
        let Some(incoming) = parsed
            .bundle
            .profiles
            .iter()
            .find(|p| p.name == action.incoming_name)
        else {
            return Err(format!(
                "plan refers to profile {:?} which is not in the bundle",
                action.incoming_name
            ));
        };
        match action.kind {
            ProfileActionKind::Skip => {
                outcomes.push(format!(
                    "skipped {}: {}",
                    action.incoming_name, action.reason
                ));
            }
            ProfileActionKind::Create
            | ProfileActionKind::Replace
            | ProfileActionKind::RenameCreate => {
                let refused = store.capture(&action.final_name, &incoming.values, now_unix)?;
                outcomes.push(format!(
                    "imported {} as {}{}",
                    action.incoming_name,
                    action.final_name,
                    if refused.is_empty() {
                        String::new()
                    } else {
                        format!(" ({} value(s) refused)", refused.len())
                    }
                ));
            }
            ProfileActionKind::Merge => {
                let mut merged = store
                    .get(&action.final_name)
                    .map(|p| p.values.clone())
                    .unwrap_or_default();
                for (key, value) in &incoming.values {
                    merged.insert(key.clone(), value.clone());
                }
                let refused = store.capture(&action.final_name, &merged, now_unix)?;
                outcomes.push(format!(
                    "merged {} into {}{}",
                    action.incoming_name,
                    action.final_name,
                    if refused.is_empty() {
                        String::new()
                    } else {
                        format!(" ({} value(s) refused)", refused.len())
                    }
                ));
            }
        }
    }
    Ok(outcomes)
}

// ------------------------------------------------------- version migration

/// Human-readable migration steps between bundle versions, or
/// an honest refusal for downgrades/future versions.
pub fn migration_steps(from: u32, to: u32) -> Result<Vec<String>, String> {
    if from < MIN_SUPPORTED_VERSION {
        return Err(format!("bundle version {from} is not a known format"));
    }
    if to > BUNDLE_VERSION || from > BUNDLE_VERSION {
        return Err(format!(
            "this build supports bundles up to v{BUNDLE_VERSION}; update Crabby first"
        ));
    }
    if to < from {
        return Err(
            "downgrading a settings bundle is not supported; export again from the older build"
                .into(),
        );
    }
    let mut steps = Vec::new();
    let mut v = from;
    while v < to {
        steps.push(match v {
            1 => "v1 whole-document export -> v2 bundle: group keys by page, type every value, drop sensitive keys, add checksum".to_string(),
            _ => format!("v{v} -> v{}: no changes required", v + 1),
        });
        v += 1;
    }
    if steps.is_empty() {
        steps.push(format!("already at bundle v{to}; no migration needed"));
    }
    Ok(steps)
}

/// Convert a v1 whole-document export into a v2 bundle, with
/// the same page selection and sensitive-key exclusion as a
/// native v2 export.
pub fn convert_v1_to_v2(text: &str, options: &ExportOptions) -> Result<ExportReport, String> {
    let version = detect_version(text)?;
    if version != 1 {
        return Err(format!("expected a v1 export to convert, found v{version}"));
    }
    // Validate through the v1 importer first (bounds, key shape,
    // known-core semantics); sensitive keys come back refused.
    settings_bundle::import_preview(&Config::new(), text)?;
    let cfg = Config::parse(text).map_err(|e| format!("invalid v1 export: {e}"))?;
    export_bundle(&cfg, None, options)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, ConfigValue)]) -> Config {
        let mut c = Config::new();
        for (k, v) in pairs {
            c.set(k, v.clone());
        }
        c
    }

    fn sample() -> Config {
        cfg(&[
            ("display.brightness_pct", ConfigValue::Integer(70)),
            ("display.night_light", ConfigValue::Bool(true)),
            ("personalization.theme", ConfigValue::String("dark".into())),
            ("sound.volume_pct", ConfigValue::Integer(40)),
            ("privacy.location", ConfigValue::Bool(true)),
            ("ext.keyboard.repeat_ms", ConfigValue::Integer(300)),
        ])
    }

    fn export(c: &Config) -> String {
        export_bundle(
            c,
            None,
            &ExportOptions {
                created_unix: 1_700_000_000,
                source: "test".into(),
                ..ExportOptions::default()
            },
        )
        .unwrap()
        .text
    }

    fn store_with(name: &str, pairs: &[(&str, &str)]) -> ProfileStore {
        let mut store = ProfileStore::new();
        let values: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        store.capture(name, &values, 1).unwrap();
        store
    }

    #[test]
    fn roundtrip_excludes_sensitive_and_verifies_checksum() {
        let text = export(&sample());
        assert!(!text.contains("privacy.location"));
        let parsed = parse_bundle(&text).unwrap();
        assert!(parsed.bundle.has_checksum);
        assert_eq!(parsed.bundle.entries.len(), 5);
        assert!(parsed.refused.is_empty());
        let plan = plan_import(
            &Config::new(),
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert_eq!(plan.sets(), 5);
        let (out, snapshot) = apply_plan(&Config::new(), &plan, 2, "test").unwrap();
        assert_eq!(
            out.get("display.brightness_pct"),
            Some(&ConfigValue::Integer(70))
        );
        assert_eq!(snapshot.prior.len(), 5);
    }

    #[test]
    fn per_page_export_and_import_selection() {
        let options = ExportOptions {
            pages: Some(BTreeSet::from([SettingsPage::Display])),
            ..ExportOptions::default()
        };
        let report = export_bundle(&sample(), None, &options).unwrap();
        assert_eq!(report.included_entries, 2);
        assert_eq!(report.pages, vec![SettingsPage::Display]);
        let parsed = parse_bundle(&report.text).unwrap();
        // Import-side filter can narrow further.
        let mut plan_options = PlanOptions::new(MergePolicy::PreferIncoming);
        plan_options.include_pages = Some(BTreeSet::from([SettingsPage::Sound]));
        let plan = plan_import(&Config::new(), &parsed, &plan_options);
        assert_eq!(plan.sets(), 0);
        assert_eq!(plan.skips(), 2);
        // Empty page selection is an error, not an empty bundle.
        let bad = ExportOptions {
            pages: Some(BTreeSet::new()),
            ..ExportOptions::default()
        };
        assert!(export_bundle(&sample(), None, &bad).is_err());
    }

    #[test]
    fn checksum_tamper_and_missing_checksum() {
        let text = export(&sample());
        let tampered = text.replace("i70", "i71");
        assert!(parse_bundle(&tampered)
            .unwrap_err()
            .contains("checksum mismatch"));
        let unsigned = text
            .lines()
            .filter(|l| !l.starts_with("checksum\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed = parse_bundle(&unsigned).unwrap();
        assert!(!parsed.bundle.has_checksum);
        assert!(parsed.warnings.iter().any(|w| w.contains("no checksum")));
    }

    #[test]
    fn hostile_bundles_are_bounded() {
        let huge = format!("{BUNDLE_HEADER}\n{}", "x".repeat(MAX_BUNDLE_BYTES));
        assert!(parse_bundle(&huge).unwrap_err().contains("too large"));
        let long_line = format!("{BUNDLE_HEADER}\n{}\n", "y".repeat(MAX_LINE_BYTES + 1));
        assert!(parse_bundle(&long_line).unwrap_err().contains("exceeds"));
        assert!(parse_bundle("not a bundle").is_err());
        assert!(parse_bundle("# Crabby Settings bundle v99\n")
            .unwrap_err()
            .contains("newer than this build"));
        assert!(parse_bundle(settings_bundle::EXPORT_HEADER)
            .unwrap_err()
            .contains("conversion"));
    }

    #[test]
    fn page_spoofing_undeclared_and_sensitive_entries_refused() {
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tdisplay\n\
             entry\tsound\tdisplay.brightness_pct\ti50\n\
             entry\tdisplay\tsound.volume_pct\ti50\n\
             entry\tprivacy\tprivacy.location\tbtrue\n\
             page\tprivacy\n\
             entry\tprivacy\tprivacy.location\tbtrue\n\
             entry\tdisplay\tdisplay.brightness_pct\ti55\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 1);
        assert_eq!(parsed.refused.len(), 4);
        assert!(parsed
            .refused
            .iter()
            .any(|r| r.reason.contains("sensitive")));
    }

    #[test]
    fn duplicate_and_invalid_entries_refused() {
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tdisplay\npage\tpersonalization\n\
             entry\tdisplay\tdisplay.brightness_pct\ti50\n\
             entry\tdisplay\tdisplay.brightness_pct\ti50\n\
             entry\tdisplay\tdisplay.brightness_pct\ti60\n\
             entry\tdisplay\tdisplay.brightness_pct\tsbright\n\
             entry\tpersonalization\tpersonalization.theme\tsevil\n\
             entry\tdisplay\t../etc.passwd\tsx\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 1);
        // duplicate-different, type mismatch, bad theme, bad key.
        assert_eq!(parsed.refused.len(), 4);
        assert!(parsed.warnings.iter().any(|w| w.contains("duplicate")));
    }

    #[test]
    fn unknown_page_and_meta_warn_not_fail() {
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\nmeta\tfuture_field\tx\npage\ttelepathy\npage\tdisplay\nentry\tdisplay\tdisplay.night_light\tbtrue\nmystery\tline\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 1);
        assert_eq!(parsed.warnings.len(), 3);
    }

    #[test]
    fn merge_policies_and_per_page_override() {
        let current = sample();
        let incoming = cfg(&[
            ("display.brightness_pct", ConfigValue::Integer(10)),
            ("sound.volume_pct", ConfigValue::Integer(90)),
            ("gaming.game_mode", ConfigValue::Bool(true)),
        ]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();

        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert_eq!(plan.conflicts.len(), 2);
        assert_eq!(plan.sets(), 3);
        assert!(plan.requires_confirmation);

        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferCurrent),
        );
        assert_eq!(plan.sets(), 1); // only the new key
        assert_eq!(plan.skips(), 2);

        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::FailOnConflict),
        );
        assert!(plan.blocked);
        assert!(apply_plan(&current, &plan, 0, "").is_err());

        // Per-page override: Display strict, rest incoming.
        let mut options = PlanOptions::new(MergePolicy::PreferIncoming);
        options
            .page_policies
            .insert(SettingsPage::Display, MergePolicy::PreferCurrent);
        let plan = plan_import(&current, &parsed, &options);
        assert_eq!(plan.sets(), 2);
        assert_eq!(plan.per_page[&SettingsPage::Display].skip, 1);
    }

    #[test]
    fn type_change_conflict_is_flagged() {
        let current = cfg(&[("ext.custom.level", ConfigValue::Integer(3))]);
        let incoming = cfg(&[("ext.custom.level", ConfigValue::String("high".into()))]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();
        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert_eq!(plan.conflicts.len(), 1);
        assert!(plan.conflicts[0].type_change);
        assert!(plan.conflicts[0].resolution.contains("type"));
    }

    #[test]
    fn tombstones_and_replace_page_need_deletion_opt_in() {
        let current = sample();
        let options = ExportOptions {
            pages: Some(BTreeSet::from([SettingsPage::Display])),
            tombstones: vec!["sound.volume_pct".into()],
            ..ExportOptions::default()
        };
        let only_display = cfg(&[("display.brightness_pct", ConfigValue::Integer(70))]);
        let text = export_bundle(&only_display, None, &options).unwrap().text;
        let parsed = parse_bundle(&text).unwrap();

        let mut plan_options = PlanOptions::new(MergePolicy::PreferIncoming);
        plan_options.replace_pages = BTreeSet::from([SettingsPage::Display]);
        let plan = plan_import(&current, &parsed, &plan_options);
        assert_eq!(plan.deletes(), 0);
        assert!(plan.skips() >= 2); // night_light + tombstone

        plan_options.allow_deletions = true;
        let plan = plan_import(&current, &parsed, &plan_options);
        assert_eq!(plan.deletes(), 2);
        let (out, snapshot) = apply_plan(&current, &plan, 5, "replace").unwrap();
        assert!(out.get("display.night_light").is_none());
        assert!(out.get("sound.volume_pct").is_none());
        // Sensitive keys survive even replace-page imports.
        assert_eq!(out.get("privacy.location"), Some(&ConfigValue::Bool(true)));
        let restored = rollback(&out, &snapshot).unwrap();
        assert_eq!(restored.flatten(), current.flatten());
    }

    #[test]
    fn rollback_restores_added_changed_and_deleted_exactly() {
        let current = sample();
        let incoming = cfg(&[
            ("display.brightness_pct", ConfigValue::Integer(5)),
            ("gaming.game_mode", ConfigValue::Bool(true)),
        ]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();
        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        let (out, snapshot) = apply_plan(&current, &plan, 9, "import").unwrap();
        assert_ne!(out.flatten(), current.flatten());
        // Snapshot survives serialisation; tampering is refused.
        let text = snapshot.serialize();
        let loaded = RollbackSnapshot::deserialize(&text).unwrap();
        assert_eq!(loaded, snapshot);
        assert!(RollbackSnapshot::deserialize(&text.replace("i70", "i71")).is_err());
        let restored = rollback(&out, &loaded).unwrap();
        assert_eq!(restored.flatten(), current.flatten());
        // Keys changed after the import but untouched by it stay.
        let mut later = out.clone();
        later.set("sound.volume_pct", ConfigValue::Integer(1));
        let restored = rollback(&later, &loaded).unwrap();
        assert_eq!(
            restored.get("sound.volume_pct"),
            Some(&ConfigValue::Integer(1))
        );
    }

    #[test]
    fn hand_built_plan_cannot_touch_sensitive_keys() {
        let plan = MigrationPlan {
            actions: vec![PlanAction {
                key: "privacy.location".into(),
                page: SettingsPage::Privacy,
                kind: ActionKind::Set,
                old: None,
                new: Some(ConfigValue::Bool(true)),
                reason: "hostile".into(),
            }],
            conflicts: Vec::new(),
            refused: Vec::new(),
            warnings: Vec::new(),
            unchanged: 0,
            per_page: BTreeMap::new(),
            blocked: false,
            requires_confirmation: false,
        };
        assert!(apply_plan(&Config::new(), &plan, 0, "").is_err());
    }

    #[test]
    fn profile_names_reject_traversal_and_reserved() {
        for bad in [
            "../etc",
            "..\\windows",
            "a/b",
            "a\\b",
            ".hidden",
            "-flag",
            "trailing.",
            "CON",
            "nul.txt",
            "com1",
            "  padded  ",
            "",
            "!!!",
        ] {
            assert!(validate_profile_name(bad).is_err(), "{bad:?} must refuse");
        }
        assert!(validate_profile_name("Low vision evening").is_ok());
        assert!(validate_profile_name("Work (2)").is_ok());
    }

    #[test]
    fn bundle_profiles_roundtrip_and_hostile_profiles_refused() {
        let store = store_with("Work", &[("display.brightness_pct", "80")]);
        let options = ExportOptions {
            include_profiles: true,
            ..ExportOptions::default()
        };
        let report = export_bundle(&sample(), Some(&store), &options).unwrap();
        assert_eq!(report.included_profiles, 1);
        let parsed = parse_bundle(&report.text).unwrap();
        assert_eq!(parsed.bundle.profiles[0].name, "Work");
        assert_eq!(
            parsed.bundle.profiles[0].values["display.brightness_pct"],
            "80"
        );

        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\n\
             profile\t../../etc\t1\n\
             profile\tWork\t1\n\
             profile\twork!\t1\n\
             pvalue\tWork\tprivacy.location\ttrue\n\
             pvalue\tGhost\tdisplay.brightness_pct\t50\n\
             pvalue\tWork\tdisplay.brightness_pct\t60\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.profiles.len(), 1);
        assert_eq!(parsed.bundle.profiles[0].values.len(), 1);
        assert_eq!(parsed.refused.len(), 4);
    }

    #[test]
    fn profile_migration_policies() {
        let mut existing = store_with(
            "Work",
            &[("display.brightness_pct", "80"), ("sound.volume_pct", "10")],
        );
        let incoming_store = store_with(
            "Work",
            &[
                ("display.brightness_pct", "30"),
                ("gaming.game_mode", "true"),
            ],
        );
        let options = ExportOptions {
            include_profiles: true,
            ..ExportOptions::default()
        };
        let text = export_bundle(&Config::new(), Some(&incoming_store), &options)
            .unwrap()
            .text;
        let parsed = parse_bundle(&text).unwrap();

        let plan = plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::SkipExisting);
        assert_eq!(plan.actions[0].kind, ProfileActionKind::Skip);

        let plan = plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::MergeValues);
        apply_profile_migration(&mut existing, &parsed, &plan, 3).unwrap();
        let merged = existing.get("Work").unwrap();
        assert_eq!(merged.values["display.brightness_pct"], "30");
        assert_eq!(merged.values["sound.volume_pct"], "10");
        assert_eq!(merged.values["gaming.game_mode"], "true");

        let plan =
            plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::RenameIncoming);
        assert_eq!(plan.actions[0].final_name, "Work (2)");
        apply_profile_migration(&mut existing, &parsed, &plan, 4).unwrap();
        assert!(existing.get("Work (2)").is_some());

        let plan =
            plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::ReplaceExisting);
        apply_profile_migration(&mut existing, &parsed, &plan, 5).unwrap();
        assert!(!existing
            .get("Work")
            .unwrap()
            .values
            .contains_key("sound.volume_pct"));
    }

    #[test]
    fn v1_conversion_and_version_steps() {
        let v1 = settings_bundle::export_text(&sample());
        assert_eq!(detect_version(&v1).unwrap(), 1);
        let report = convert_v1_to_v2(&v1, &ExportOptions::default()).unwrap();
        let parsed = parse_bundle(&report.text).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 5);
        assert!(convert_v1_to_v2(&report.text, &ExportOptions::default()).is_err());
        assert!(migration_steps(1, 2).unwrap()[0].contains("v1"));
        assert!(migration_steps(2, 1).is_err());
        assert!(migration_steps(2, 99).is_err());
        assert!(migration_steps(2, 2).unwrap()[0].contains("no migration"));
    }

    #[test]
    fn value_codec_roundtrips_hostile_strings_and_arrays() {
        let values = [
            ConfigValue::String("a,b[c]\td\ne%f".into()),
            ConfigValue::Integer(-42),
            ConfigValue::Float(1.5),
            ConfigValue::Bool(false),
            ConfigValue::Array(vec![
                ConfigValue::String("x,y".into()),
                ConfigValue::Array(vec![ConfigValue::Integer(1)]),
                ConfigValue::Bool(true),
            ]),
            ConfigValue::Array(Vec::new()),
        ];
        for value in &values {
            let encoded = encode_value(value).unwrap();
            assert!(!encoded.contains('\t') && !encoded.contains('\n'));
            assert_eq!(decode_value(&encoded).as_ref(), Some(value));
        }
        for bad in [
            "", "x1", "i12x", "bmaybe", "finf", "fNaN", "a[", "s%zz", "s%2",
        ] {
            assert!(decode_value(bad).is_none(), "{bad:?} must refuse");
        }
        // Deep nesting is refused, not recursed into.
        let deep = format!("{}i1{}", "a[".repeat(20), "]".repeat(20));
        assert!(decode_value(&deep).is_none());
    }

    #[test]
    fn unknown_keys_warn_and_dry_run_summary_renders() {
        let incoming = cfg(&[("mystery.deep.value", ConfigValue::Integer(1))]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();
        let plan = plan_import(
            &Config::new(),
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("mystery.deep.value")));
        let lines = plan.summary_lines();
        assert!(lines[0].contains("1 to set"));
        assert!(lines.iter().any(|l| l.contains("set mystery.deep.value")));
        assert!(!plan.is_noop());
        let noop = plan_import(
            &incoming,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert!(noop.is_noop());
        assert_eq!(noop.unchanged, 1);
    }

    #[test]
    fn page_catalog_ids_roundtrip() {
        for page in SettingsPage::ALL {
            assert_eq!(SettingsPage::from_id(page.id()), Some(page));
        }
        assert_eq!(SettingsPage::from_id("users"), Some(SettingsPage::Accounts));
        assert_eq!(SettingsPage::from_id("telepathy"), None);
        assert_eq!(
            SettingsPage::for_key("default_apps.browser"),
            SettingsPage::DefaultApps
        );
        assert_eq!(
            MergePolicy::from_id("strict"),
            Some(MergePolicy::FailOnConflict)
        );
        assert_eq!(MergePolicy::from_id("yolo"), None);
    }

    #[test]
    fn proof4_url_credentials_never_migrate() {
        // Non-sensitive key, credential-bearing value: export
        // excludes it and a crafted bundle entry is refused.
        let c = cfg(&[(
            "network.proxy",
            ConfigValue::String("http://user:pass@host:8080".into()),
        )]);
        let report = export_bundle(&c, None, &ExportOptions::default()).unwrap();
        assert!(!report.text.contains("pass@host"), "{}", report.text);
        assert_eq!(report.included_entries, 0);
        assert_eq!(report.excluded_sensitive, 1);
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tnetwork\n\
             entry\tnetwork\tnetwork.proxy\tshttp://user:pass@host:8080\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert!(parsed.bundle.entries.is_empty());
        assert_eq!(parsed.refused.len(), 1);
        // Profile values likewise.
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\nprofile\tWork\t1\n\
             pvalue\tWork\tnetwork.proxy\thttp://user:pass@host:8080\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert!(parsed.bundle.profiles[0].values.is_empty());
        assert_eq!(parsed.refused.len(), 1);
    }

    #[test]
    fn proof4_pvalue_must_name_profile_exactly() {
        // Slug-colliding spelling must not attribute values
        // to a different profile declaration.
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\nprofile\tMy Profile\t1\n\
             pvalue\tMy Profile!\tpersonalization.theme\tdark\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert!(parsed.bundle.profiles[0].values.is_empty());
        assert_eq!(parsed.refused.len(), 1);
    }

    #[test]
    fn proof4_apply_plan_refuses_duplicate_and_empty_actions() {
        let action = |kind, new| PlanAction {
            key: "personalization.theme".into(),
            page: SettingsPage::Personalization,
            kind,
            old: None,
            new,
            reason: "test".into(),
        };
        let plan = |actions| MigrationPlan {
            actions,
            conflicts: Vec::new(),
            refused: Vec::new(),
            warnings: Vec::new(),
            unchanged: 0,
            per_page: BTreeMap::new(),
            blocked: false,
            requires_confirmation: false,
        };
        // Contradictory duplicate actions: last-wins is not
        // an honest apply.
        let dup = plan(vec![
            action(ActionKind::Set, Some(ConfigValue::String("dark".into()))),
            action(ActionKind::Delete, None),
        ]);
        assert!(apply_plan(&Config::new(), &dup, 1, "t").is_err());
        // A Set with no value changes nothing but would be
        // counted and snapshotted as touched.
        let empty = plan(vec![action(ActionKind::Set, None)]);
        assert!(apply_plan(&Config::new(), &empty, 1, "t").is_err());
        let delete_with_value = plan(vec![action(
            ActionKind::Delete,
            Some(ConfigValue::String("dark".into())),
        )]);
        assert!(apply_plan(&Config::new(), &delete_with_value, 1, "t").is_err());
    }

    #[test]
    fn proof4_rollback_refuses_duplicate_and_invalid_prior() {
        let dup = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![
                (
                    "personalization.theme".into(),
                    Some(ConfigValue::String("dark".into())),
                ),
                (
                    "personalization.theme".into(),
                    Some(ConfigValue::String("light".into())),
                ),
            ],
        };
        assert!(rollback(&Config::new(), &dup).is_err());
        let invalid = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![(
                "display.brightness_pct".into(),
                Some(ConfigValue::Integer(99_999)),
            )],
        };
        assert!(rollback(&Config::new(), &invalid).is_err());
        let creds = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![(
                "network.proxy".into(),
                Some(ConfigValue::String("http://user:pass@host".into())),
            )],
        };
        assert!(rollback(&Config::new(), &creds).is_err());
    }

    #[test]
    fn proof4_snapshot_serialize_never_leaks_or_silently_drops() {
        let snap = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![
                (
                    "account.password".into(),
                    Some(ConfigValue::String("hunter2".into())),
                ),
                (
                    "network.proxy".into(),
                    Some(ConfigValue::String("http://user:pass@host".into())),
                ),
            ],
        };
        let text = snap.serialize();
        assert!(
            !text.contains("hunter2") && !text.contains("pass@host"),
            "{text}"
        );
        // Withheld entries make the persisted token refuse
        // loudly on load instead of undoing only part.
        assert!(RollbackSnapshot::deserialize(&text).is_err());
    }

    #[test]
    fn proof4_snapshot_unknown_multibyte_line_no_panic() {
        let body = format!(
            "# Crabby Settings rollback v1\n{}\n",
            format!("{}{}", "x".repeat(59), "\u{00e9}".repeat(10))
        );
        let text = with_checksum(body);
        assert!(RollbackSnapshot::deserialize(&text).is_err());
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_value_codec_canonical_and_bounded() {
        for bad in [
            "i+7", "i007", "i-0", "f+1.5", "f.5", "f1.", "f1", "s%0a", "s\ta",
        ] {
            assert_eq!(decode_value(bad), None, "{bad:?}");
        }
        assert_eq!(decode_value("i-7"), Some(ConfigValue::Integer(-7)));
        assert_eq!(decode_value("f1.5"), Some(ConfigValue::Float(1.5)));
        // Deeply nested forged value: encode refuses instead of recursing.
        let mut deep = ConfigValue::Integer(1);
        for _ in 0..64 {
            deep = ConfigValue::Array(vec![deep]);
        }
        assert_eq!(encode_value(&deep), None);
        let shallow = ConfigValue::Array(vec![ConfigValue::Array(vec![ConfigValue::Integer(1)])]);
        assert!(encode_value(&shallow).is_some());
        // Checksum spelling is canonical lower-case, no trailing padding.
        let text = with_checksum("body\n".to_string());
        let upper = text
            .to_uppercase()
            .replace("BODY", "body")
            .replace("CHECKSUM", "checksum");
        assert!(strip_checksum(&upper).is_err(), "{upper:?}");
        assert!(strip_checksum(&format!("{} \n", text.trim_end())).is_err());
        // Profile names: bidi / NBSP spoofing refused.
        assert!(validate_profile_name("a\u{202e}b").is_err());
        assert!(validate_profile_name("a\u{a0}b").is_err());
        assert!(validate_profile_name("Work").is_ok());
    }
}
