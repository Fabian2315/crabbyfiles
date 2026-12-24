//! Settings Leap-4 depth: named Settings profiles and
//! per-display recall.
//!
//! `settings_bundle` already exports/imports/resets the whole
//! settings document; what was missing is *named, switchable*
//! snapshots ("Work", "Presentation", "Low vision evening") and
//! remembering which profile + per-monitor tweaks belong to a
//! monitor set, so docking/undocking restores them instead of
//! leaving the last arrangement's scale/brightness behind.
//!
//! A profile is a bounded map of settings key -> string value
//! (the same flattened shape export uses). Sensitive keys (see
//! `settings_bundle::is_sensitive_key`) are refused at capture,
//! import and apply-plan time, so a profile can never flip
//! auto-login, sensors or agent permissions — switching profiles
//! is a comfort feature, not a security-posture change. Applying
//! is a *plan* (changed keys only); the integrator writes it
//! through the normal settings path and reports honestly.
//! Pure std, no telemetry, corrupt lines skipped on load.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use foundation::{Config, ConfigValue};

use crate::settings_bundle::{self, is_sensitive_key};

pub const MAX_PROFILES: usize = 32;
pub const MAX_KEYS_PER_PROFILE: usize = 1024;
pub const MAX_DISPLAY_SETS: usize = 32;

fn clean_name(name: &str) -> Option<String> {
    let name = name.trim();
    // Bidi/zero-width format chars are name-spoofing kit, not
    // profile-name text (proof21).
    let ok = (1..=48).contains(&name.chars().count())
        && !name
            .chars()
            .any(|c| c.is_control() || settings_bundle::is_bidi_or_zero_width(c));
    ok.then(|| name.to_string())
}

fn slug(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('=', "%3D")
        // Comma joins the monitor fingerprint (proof16):
        // an id containing one must not split into two.
        .replace(',', "%2C")
}

fn unesc(s: &str) -> String {
    s.replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%3D", "=")
        .replace("%2C", ",")
        .replace("%25", "%")
}

/// Bounded regular-file read: a planted FIFO must not
/// block load and an oversized file must not be slurped.
fn read_bounded_text(path: &Path) -> Option<String> {
    use std::io::Read;
    const MAX_BYTES: u64 = 4 * 1024 * 1024;
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() <= MAX_BYTES => {}
        _ => return None,
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    if f.by_ref()
        .take(MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_BYTES
    {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Unique create_new temp + rename, owner-only on Unix: a
/// predictable/direct write would let a pre-planted symlink
/// redirect the truncate onto another file.
fn write_private_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
    let write_tmp = |tmp: &Path| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Validate one key/value pair for a profile. Returns the refusal
/// reason; sensitive keys are refused, never silently dropped,
/// so capture/import can tell the user exactly what was excluded.
pub fn validate_entry(key: &str, value: &str) -> Result<(), String> {
    let key = key.trim();
    // Settings keys are dotted ascii identifiers; anything
    // else (slashes, bidi/format chars, empty segments) is
    // not a key a profile may carry into a merge.
    if key.is_empty()
        || key.len() > 160
        || key.split('.').any(|seg| seg.is_empty())
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("invalid settings key {key:?}"));
    }
    if value.chars().count() > 4096
        || value
            .chars()
            .any(|c| (c.is_control() && c != '\t') || settings_bundle::is_bidi_or_zero_width(c))
    {
        return Err(format!("invalid value for {key}"));
    }
    if is_sensitive_key(key) {
        return Err(format!("{key} is sensitive and cannot live in a profile"));
    }
    if settings_bundle::value_has_url_credentials(value) {
        return Err(format!(
            "{key} carries URL credentials and cannot live in a profile"
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsProfile {
    pub name: String,
    pub values: BTreeMap<String, String>,
    /// Unix seconds of last capture/update (0 = unknown).
    pub updated_unix: i64,
}

impl SettingsProfile {
    pub fn id(&self) -> String {
        slug(&self.name)
    }
}

/// Keys whose value differs between two snapshots, sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileDiff {
    pub changed: Vec<(String, Option<String>, String)>, // key, current, profile
    pub unchanged: usize,
}

impl ProfileDiff {
    pub fn is_empty(&self) -> bool {
        self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.changed.is_empty() {
            "no changes".into()
        } else {
            format!(
                "{} setting(s) would change, {} already match",
                self.changed.len(),
                self.unchanged
            )
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileStore {
    profiles: Vec<SettingsProfile>,
    active: Option<String>, // profile id
}

impl ProfileStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn profiles(&self) -> &[SettingsProfile] {
        &self.profiles
    }
    pub fn len(&self) -> usize {
        self.profiles.len()
    }
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }
    pub fn get(&self, name_or_id: &str) -> Option<&SettingsProfile> {
        let want = slug(name_or_id);
        self.profiles.iter().find(|p| p.id() == want)
    }
    pub fn active(&self) -> Option<&SettingsProfile> {
        self.active.as_deref().and_then(|id| self.get(id))
    }
    pub fn active_id(&self) -> Option<&str> {
        self.active.as_deref()
    }

    /// Capture a snapshot under `name`. Sensitive/invalid entries
    /// are excluded and reported, never stored. Re-capturing an
    /// existing name replaces its values (that is the point of
    /// "update profile"); the active marker is untouched.
    pub fn capture(
        &mut self,
        name: &str,
        snapshot: &BTreeMap<String, String>,
        now_unix: i64,
    ) -> Result<Vec<String>, String> {
        let name = clean_name(name).ok_or("profile name must be 1-48 printable characters")?;
        if slug(&name).is_empty() {
            return Err("profile name needs at least one letter or digit".into());
        }
        let mut values = BTreeMap::new();
        let mut refused = Vec::new();
        for (key, value) in snapshot {
            match validate_entry(key, value) {
                Ok(()) => {
                    // Canonical-key first wins (proof21): a
                    // whitespace-aliased duplicate must not
                    // overwrite the value already captured.
                    if values.contains_key(key.trim()) {
                        refused.push(format!("duplicate profile key {} ignored", key.trim()));
                    } else if values.len() < MAX_KEYS_PER_PROFILE {
                        values.insert(key.trim().to_string(), value.clone());
                    } else {
                        refused.push(format!("{key} (profile key limit)"));
                    }
                }
                Err(reason) => refused.push(reason),
            }
        }
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id() == slug(&name)) {
            existing.name = name;
            existing.values = values;
            existing.updated_unix = now_unix;
            return Ok(refused);
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!("at most {MAX_PROFILES} settings profiles"));
        }
        self.profiles.push(SettingsProfile {
            name,
            values,
            updated_unix: now_unix,
        });
        self.profiles.sort_by_key(|p| p.id());
        Ok(refused)
    }

    pub fn rename(&mut self, name_or_id: &str, new_name: &str) -> Result<(), String> {
        let new_name = clean_name(new_name).ok_or("invalid new name")?;
        let new_id = slug(&new_name);
        if new_id.is_empty() {
            return Err("profile name needs at least one letter or digit".into());
        }
        let old_id = slug(name_or_id);
        if new_id != old_id && self.get(&new_id).is_some() {
            return Err(format!("a profile named {new_name:?} already exists"));
        }
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.id() == old_id)
            .ok_or("no such profile")?;
        profile.name = new_name;
        if self.active.as_deref() == Some(old_id.as_str()) {
            self.active = Some(new_id);
        }
        self.profiles.sort_by_key(|p| p.id());
        Ok(())
    }

    pub fn duplicate(
        &mut self,
        name_or_id: &str,
        new_name: &str,
        now_unix: i64,
    ) -> Result<(), String> {
        let source = self.get(name_or_id).ok_or("no such profile")?.clone();
        if self.get(new_name).is_some() {
            return Err("a profile with that name already exists".into());
        }
        self.capture(new_name, &source.values, now_unix)?;
        Ok(())
    }

    /// Deleting the active profile clears the active marker; the
    /// live settings themselves are not touched (no surprise reset).
    pub fn delete(&mut self, name_or_id: &str) -> bool {
        let id = slug(name_or_id);
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id() != id);
        if self.active.as_deref() == Some(id.as_str()) {
            self.active = None;
        }
        self.profiles.len() != before
    }

    /// Diff a profile against the current flattened settings.
    pub fn diff(
        &self,
        name_or_id: &str,
        current: &BTreeMap<String, String>,
    ) -> Option<ProfileDiff> {
        let profile = self.get(name_or_id)?;
        let mut diff = ProfileDiff::default();
        for (key, value) in &profile.values {
            match current.get(key) {
                Some(cur) if cur == value => diff.unchanged += 1,
                cur => diff
                    .changed
                    .push((key.clone(), cur.cloned(), value.clone())),
            }
        }
        Some(diff)
    }

    /// Plan applying a profile: the changed key/value pairs to
    /// write, in key order. Marks the profile active only when
    /// the caller confirms via `mark_active` after writing, so a
    /// failed write never leaves a lying active marker.
    pub fn apply_plan(
        &self,
        name_or_id: &str,
        current: &BTreeMap<String, String>,
    ) -> Option<Vec<(String, String)>> {
        let diff = self.diff(name_or_id, current)?;
        Some(
            diff.changed
                .into_iter()
                .filter(|(key, _, value)| validate_entry(key, value).is_ok())
                .map(|(key, _, value)| (key, value))
                .collect(),
        )
    }

    pub fn mark_active(&mut self, name_or_id: &str) -> bool {
        match self.get(name_or_id) {
            Some(p) => {
                self.active = Some(p.id());
                true
            }
            None => false,
        }
    }
    pub fn clear_active(&mut self) {
        self.active = None;
    }

    /// Single-profile export text (shareable; sensitive keys were
    /// never stored, and are re-checked on import regardless).
    pub fn export_profile(&self, name_or_id: &str) -> Option<String> {
        let p = self.get(name_or_id)?;
        let mut out = format!("# Crabby Settings profile v1\nname\t{}\n", esc(&p.name));
        for (k, v) in &p.values {
            // Re-check at export: a hand-built or stale store
            // must not leak what capture would refuse today.
            if validate_entry(k, v).is_err() {
                continue;
            }
            out.push_str(&format!("{}\t{}\n", esc(k), esc(v)));
        }
        Some(out)
    }

    pub fn import_profile(&mut self, text: &str, now_unix: i64) -> Result<Vec<String>, String> {
        if text.len() > 512 * 1024 {
            return Err("profile file too large".into());
        }
        let mut name = None;
        let mut values = BTreeMap::new();
        let mut duplicate_refusals: Vec<String> = Vec::new();
        for line in text.lines().take(MAX_KEYS_PER_PROFILE + 64) {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('\t') else {
                continue;
            };
            if k == "name" {
                if name.is_none() {
                    name = Some(unesc(v));
                } else {
                    duplicate_refusals.push("duplicate profile name line ignored".into());
                }
                continue;
            }
            // First wins: an appended duplicate line must
            // not flip a value the file already stated.
            // Canonicalise the key first (proof21): capture
            // trims keys, so a padded spelling is the same key.
            let (key, value) = (unesc(k).trim().to_string(), unesc(v));
            if values.contains_key(&key) {
                duplicate_refusals.push(format!("duplicate profile key {key} ignored"));
            } else {
                values.insert(key, value);
            }
        }
        let name = name.ok_or("profile file has no name line")?;
        let mut refused = self.capture(&name, &values, now_unix)?;
        refused.extend(duplicate_refusals);
        Ok(refused)
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("# Crabby Settings profiles v1\n");
        if let Some(active) = &self.active {
            out.push_str(&format!("active\t{}\n", esc(active)));
        }
        for p in &self.profiles {
            out.push_str(&format!("profile\t{}\t{}\n", esc(&p.name), p.updated_unix));
            for (k, v) in &p.values {
                out.push_str(&format!("value\t{}\t{}\n", esc(k), esc(v)));
            }
        }
        out
    }

    pub fn deserialize(text: &str) -> ProfileStore {
        let mut store = ProfileStore::new();
        let mut current: Option<(String, i64, BTreeMap<String, String>)> = None;
        // First wins throughout: appended duplicate active /
        // profile / value lines must not flip stored state.
        let flush =
            |store: &mut ProfileStore,
             current: &mut Option<(String, i64, BTreeMap<String, String>)>| {
                if let Some((name, updated, values)) = current.take() {
                    if store.get(&name).is_none() {
                        let _ = store.capture(&name, &values, updated);
                    }
                }
            };
        for line in text.lines().take(64 * 1024) {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["active", id] => {
                    if store.active.is_none() {
                        store.active = Some(unesc(id));
                    }
                }
                ["profile", name, updated] => {
                    flush(&mut store, &mut current);
                    current = Some((unesc(name), updated.parse().unwrap_or(0), BTreeMap::new()));
                }
                ["value", k, v] => {
                    if let Some((_, _, values)) = &mut current {
                        values.entry(unesc(k)).or_insert_with(|| unesc(v));
                    }
                }
                _ => {}
            }
        }
        flush(&mut store, &mut current);
        // Active marker must name a real profile.
        if store.active().is_none() {
            store.active = None;
        }
        store
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_private_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> ProfileStore {
        read_bounded_text(path)
            .map(|t| ProfileStore::deserialize(&t))
            .unwrap_or_default()
    }
}

/// Flatten a config document to the scalar string map a
/// profile stores. Arrays/tables cannot live in a profile;
/// they are reported in the second return value instead of
/// being silently dropped. Sensitive keys stay in the map
/// here so `capture` can refuse them by name.
pub fn flatten_scalars(cfg: &Config) -> (BTreeMap<String, String>, Vec<String>) {
    let mut out = BTreeMap::new();
    let mut skipped = Vec::new();
    for (key, value) in cfg.flatten() {
        // Borrow: ConfigValue implements Drop (iterative
        // deep-drop in foundation), so fields cannot move out.
        match &value {
            ConfigValue::String(v) => {
                out.insert(key, v.clone());
            }
            ConfigValue::Bool(v) => {
                out.insert(key, v.to_string());
            }
            ConfigValue::Integer(v) => {
                out.insert(key, v.to_string());
            }
            ConfigValue::Float(v) => {
                out.insert(key, v.to_string());
            }
            ConfigValue::Array(_) | ConfigValue::Table(_) => {
                skipped.push(format!("{key} (not a scalar setting)"));
            }
        }
    }
    (out, skipped)
}

/// Merge an apply plan (changed key/value strings) into the
/// current document, restoring each value's type from the
/// current document when the key exists there (bool/int/
/// float stay typed; new keys infer bool/int, else string).
/// The merged document is validated through the bundle
/// import checker, so a profile can never store a value the
/// import path would refuse; on error nothing is returned
/// and the caller writes nothing.
pub fn merged_config_for_plan(
    current: &Config,
    plan: &[(String, String)],
) -> Result<Config, String> {
    let mut merged = current.clone();
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for (key, value) in plan {
        if !seen.insert(key.as_str()) {
            return Err(format!("plan repeats key {key}"));
        }
        validate_entry(key, value)?;
        let typed = match current.get(key) {
            Some(ConfigValue::Bool(_)) => match value.as_str() {
                "true" => ConfigValue::Bool(true),
                "false" => ConfigValue::Bool(false),
                _ => return Err(format!("invalid boolean for {key}: {value:?}")),
            },
            Some(ConfigValue::Integer(_)) => value
                .parse::<i64>()
                .map(ConfigValue::Integer)
                .map_err(|_| format!("invalid integer for {key}: {value:?}"))?,
            Some(ConfigValue::Float(_)) => value
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(ConfigValue::Float)
                .ok_or_else(|| format!("invalid number for {key}: {value:?}"))?,
            Some(ConfigValue::String(_)) => ConfigValue::String(value.clone()),
            Some(ConfigValue::Array(_)) | Some(ConfigValue::Table(_)) => {
                return Err(format!("{key} is not a scalar setting"));
            }
            None => match value.as_str() {
                "true" => ConfigValue::Bool(true),
                "false" => ConfigValue::Bool(false),
                _ => match value.parse::<i64>() {
                    Ok(n) => ConfigValue::Integer(n),
                    Err(_) => ConfigValue::String(value.clone()),
                },
            },
        };
        merged.set(key, typed);
    }
    // Whole-document validation, same gate as bundle import.
    settings_bundle::import_preview(current, &merged.serialize())?;
    Ok(merged)
}

pub fn profiles_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings-profiles.txt")
}

// ---------------------------------------------------------- per-display recall

/// Per-monitor overrides remembered for one monitor set.
/// `None` = leave the global/profile value alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MonitorOverride {
    pub monitor_id: String,
    pub scale_pct: Option<u16>,
    pub brightness_pct: Option<u8>,
    pub night_light: Option<bool>,
    pub primary: bool,
}

impl MonitorOverride {
    pub fn validated(mut self) -> Option<Self> {
        self.monitor_id = self.monitor_id.trim().to_string();
        if self.monitor_id.is_empty()
            || self.monitor_id.len() > 128
            || self.monitor_id.chars().any(|c| c.is_control())
        {
            return None;
        }
        self.scale_pct = self.scale_pct.map(|s| s.clamp(50, 300));
        self.brightness_pct = self.brightness_pct.map(|b| b.min(100));
        Some(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplaySetRecall {
    /// Sorted monitor ids forming the fingerprint.
    pub monitors: Vec<String>,
    pub profile_id: Option<String>,
    pub overrides: Vec<MonitorOverride>,
}

impl DisplaySetRecall {
    pub fn fingerprint(monitors: &[&str]) -> Vec<String> {
        let mut ids: Vec<String> = monitors
            .iter()
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
    /// How many of `present` this recall covers (for fallback).
    fn overlap(&self, present: &[String]) -> usize {
        self.monitors.iter().filter(|m| present.contains(m)).count()
    }
}

/// Remembers profile + overrides per monitor set. Resolution:
/// exact set wins; otherwise the remembered set covering the
/// most present monitors (ties: smaller set, i.e. closer match);
/// a recall covering none of the present monitors never applies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisplayRecallStore {
    sets: Vec<DisplaySetRecall>,
}

impl DisplayRecallStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn sets(&self) -> &[DisplaySetRecall] {
        &self.sets
    }

    pub fn remember(
        &mut self,
        monitors: &[&str],
        profile_id: Option<&str>,
        overrides: Vec<MonitorOverride>,
    ) -> Result<(), String> {
        let fingerprint = DisplaySetRecall::fingerprint(monitors);
        if fingerprint.is_empty() {
            return Err("no monitors to remember".into());
        }
        // One override per monitor, first wins (proof21):
        // contradictory duplicates (incl. padded-id aliases)
        // must not both reach apply/serialize.
        let mut seen_monitors: Vec<String> = Vec::new();
        let overrides: Vec<MonitorOverride> = overrides
            .into_iter()
            .filter_map(|o| o.validated())
            .filter(|o| fingerprint.contains(&o.monitor_id))
            .filter(|o| {
                let first = !seen_monitors.contains(&o.monitor_id);
                if first {
                    seen_monitors.push(o.monitor_id.clone());
                }
                first
            })
            .collect();
        // At most one primary; first marked wins.
        let mut seen_primary = false;
        let overrides: Vec<MonitorOverride> = overrides
            .into_iter()
            .map(|mut o| {
                if o.primary && seen_primary {
                    o.primary = false;
                }
                seen_primary |= o.primary;
                o
            })
            .collect();
        let recall = DisplaySetRecall {
            monitors: fingerprint.clone(),
            profile_id: profile_id.map(slug).filter(|s| !s.is_empty()),
            overrides,
        };
        if let Some(existing) = self.sets.iter_mut().find(|s| s.monitors == fingerprint) {
            *existing = recall;
            return Ok(());
        }
        if self.sets.len() >= MAX_DISPLAY_SETS {
            // Forget the oldest-remembered set rather than refusing:
            // the set in front of the user matters most.
            self.sets.remove(0);
        }
        self.sets.push(recall);
        Ok(())
    }

    pub fn resolve(&self, present: &[&str]) -> Option<&DisplaySetRecall> {
        let present = DisplaySetRecall::fingerprint(present);
        if present.is_empty() {
            return None;
        }
        if let Some(exact) = self.sets.iter().find(|s| s.monitors == present) {
            return Some(exact);
        }
        self.sets
            .iter()
            .filter(|s| s.overlap(&present) > 0)
            .max_by(|a, b| {
                a.overlap(&present)
                    .cmp(&b.overlap(&present))
                    .then(b.monitors.len().cmp(&a.monitors.len()))
            })
    }

    pub fn forget(&mut self, monitors: &[&str]) -> bool {
        let fingerprint = DisplaySetRecall::fingerprint(monitors);
        let before = self.sets.len();
        self.sets.retain(|s| s.monitors != fingerprint);
        self.sets.len() != before
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("# Crabby display recall v1\n");
        for set in &self.sets {
            out.push_str(&format!(
                "set\t{}\t{}\n",
                set.monitors
                    .iter()
                    .map(|m| esc(m))
                    .collect::<Vec<_>>()
                    .join(","),
                esc(set.profile_id.as_deref().unwrap_or(""))
            ));
            for o in &set.overrides {
                out.push_str(&format!(
                    "monitor\t{}\t{}\t{}\t{}\t{}\n",
                    esc(&o.monitor_id),
                    o.scale_pct.map(|v| v.to_string()).unwrap_or_default(),
                    o.brightness_pct.map(|v| v.to_string()).unwrap_or_default(),
                    o.night_light.map(|v| v.to_string()).unwrap_or_default(),
                    o.primary
                ));
            }
        }
        out
    }

    pub fn deserialize(text: &str) -> DisplayRecallStore {
        let mut store = DisplayRecallStore::new();
        let mut current: Option<(Vec<String>, Option<String>, Vec<MonitorOverride>)> = None;
        let flush = |store: &mut DisplayRecallStore,
                         current: &mut Option<(
            Vec<String>,
            Option<String>,
            Vec<MonitorOverride>,
        )>| {
            if let Some((monitors, profile, overrides)) = current.take() {
                let refs: Vec<&str> = monitors.iter().map(|s| s.as_str()).collect();
                let _ = store.remember(&refs, profile.as_deref(), overrides);
            }
        };
        for line in text.lines().take(8192) {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["set", monitors, profile] => {
                    flush(&mut store, &mut current);
                    // Split on separator commas first, then
                    // unescape each id (proof16).
                    let ids: Vec<String> = monitors
                        .split(',')
                        .map(unesc)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let profile = unesc(profile);
                    current = Some((ids, (!profile.is_empty()).then_some(profile), Vec::new()));
                }
                ["monitor", id, scale, bright, night, primary] => {
                    if let Some((_, _, overrides)) = &mut current {
                        overrides.push(MonitorOverride {
                            monitor_id: unesc(id),
                            scale_pct: scale.parse().ok(),
                            brightness_pct: bright.parse().ok(),
                            night_light: night.parse().ok(),
                            primary: *primary == "true",
                        });
                    }
                }
                _ => {}
            }
        }
        flush(&mut store, &mut current);
        store
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_private_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> DisplayRecallStore {
        read_bounded_text(path)
            .map(|t| DisplayRecallStore::deserialize(&t))
            .unwrap_or_default()
    }
}

pub fn display_recall_path(data_dir: &Path) -> PathBuf {
    data_dir.join("display-recall.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn capture_refuses_sensitive_and_diff_plans() {
        let mut store = ProfileStore::new();
        let refused = store
            .capture(
                "Work",
                &snapshot(&[
                    ("personalization.theme", "dark"),
                    ("accounts.auto_login", "true"),
                    ("privacy.camera", "true"),
                    ("display.brightness", "70"),
                ]),
                100,
            )
            .unwrap();
        assert_eq!(refused.len(), 2);
        let profile = store.get("work").unwrap();
        assert_eq!(profile.values.len(), 2);
        assert!(!profile.values.contains_key("accounts.auto_login"));

        let current = snapshot(&[
            ("personalization.theme", "light"),
            ("display.brightness", "70"),
        ]);
        let diff = store.diff("Work", &current).unwrap();
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(
            store.apply_plan("work", &current).unwrap(),
            [("personalization.theme".into(), "dark".into())]
        );
        assert!(store.mark_active("Work"));
        assert_eq!(store.active().unwrap().name, "Work");
    }

    #[test]
    fn rename_duplicate_delete_export_import() {
        let mut store = ProfileStore::new();
        store
            .capture("Evening", &snapshot(&[("display.night_light", "true")]), 1)
            .unwrap();
        store.duplicate("evening", "Evening copy", 2).unwrap();
        assert!(store.duplicate("evening", "Evening copy", 3).is_err());
        store.mark_active("evening");
        store.rename("evening", "Night").unwrap();
        assert_eq!(store.active_id(), Some("night"));
        let text = store.export_profile("night").unwrap();
        let mut other = ProfileStore::new();
        // Tampered import trying to smuggle a sensitive key.
        let tampered = format!("{text}accounts.auto_login\ttrue\n");
        let refused = other.import_profile(&tampered, 5).unwrap();
        assert_eq!(refused.len(), 1);
        assert!(!other
            .get("night")
            .unwrap()
            .values
            .contains_key("accounts.auto_login"));
        assert!(store.delete("night"));
        assert_eq!(store.active_id(), None);
        assert!(!store.delete("night"));
    }

    #[test]
    fn profiles_persist_round_trip() {
        let mut store = ProfileStore::new();
        store
            .capture("Work = Desk", &snapshot(&[("a.b", "x=y\tz")]), 42)
            .unwrap();
        store.mark_active("work-desk");
        let back = ProfileStore::deserialize(&store.serialize());
        assert_eq!(back, store);
        let corrupt =
            ProfileStore::deserialize("junk\nactive\tnope\nprofile\tSolo\t7\nvalue\tk\tv\n");
        assert_eq!(corrupt.len(), 1);
        assert_eq!(corrupt.active_id(), None);
    }

    #[test]
    fn display_recall_exact_partial_and_none() {
        let mut store = DisplayRecallStore::new();
        store
            .remember(
                &["DP-1", "HDMI-1"],
                Some("Work"),
                vec![
                    MonitorOverride {
                        monitor_id: "DP-1".into(),
                        scale_pct: Some(999),
                        brightness_pct: Some(80),
                        night_light: None,
                        primary: true,
                    },
                    MonitorOverride {
                        monitor_id: "HDMI-1".into(),
                        scale_pct: Some(100),
                        brightness_pct: None,
                        night_light: Some(true),
                        primary: true, // second primary is demoted
                    },
                    MonitorOverride {
                        monitor_id: "GHOST".into(), // not in set: dropped
                        scale_pct: Some(100),
                        brightness_pct: None,
                        night_light: None,
                        primary: false,
                    },
                ],
            )
            .unwrap();
        store.remember(&["eDP-1"], Some("Travel"), vec![]).unwrap();
        let exact = store.resolve(&["HDMI-1", "DP-1"]).unwrap();
        assert_eq!(exact.profile_id.as_deref(), Some("work"));
        assert_eq!(exact.overrides.len(), 2);
        assert_eq!(exact.overrides[0].scale_pct, Some(300)); // clamped
        assert!(!exact.overrides[1].primary);
        // Undocked to just the laptop panel.
        assert_eq!(
            store.resolve(&["eDP-1"]).unwrap().profile_id.as_deref(),
            Some("travel")
        );
        // Partial: one known + one unknown monitor still recalls.
        assert_eq!(
            store
                .resolve(&["DP-1", "USB-C-9"])
                .unwrap()
                .profile_id
                .as_deref(),
            Some("work")
        );
        // Nothing known: never apply a stranger's arrangement.
        assert!(store.resolve(&["VGA-1"]).is_none());
        assert!(store.resolve(&[]).is_none());
        let back = DisplayRecallStore::deserialize(&store.serialize());
        assert_eq!(back, store);
        assert!(store.forget(&["eDP-1"]));
    }
    #[test]
    fn flatten_and_merge_round_trip_typed() {
        let mut cfg = Config::new();
        cfg.set("display.night_light", ConfigValue::Bool(false));
        cfg.set("power.sleep_min", ConfigValue::Integer(30));
        cfg.set("personalization.theme", ConfigValue::String("dark".into()));
        cfg.set(
            "ext.list",
            ConfigValue::Array(vec![ConfigValue::String("a".into())]),
        );
        let (flat, skipped) = flatten_scalars(&cfg);
        assert_eq!(flat["display.night_light"], "false");
        assert_eq!(flat["power.sleep_min"], "30");
        assert_eq!(skipped.len(), 1);
        let mut store = ProfileStore::new();
        let refused = store.capture("Work", &flat, 7).unwrap();
        assert!(refused.is_empty(), "{refused:?}");
        let mut live = cfg.clone();
        live.set("display.night_light", ConfigValue::Bool(true));
        live.set("power.sleep_min", ConfigValue::Integer(10));
        let (live_flat, _) = flatten_scalars(&live);
        let plan = store.apply_plan("Work", &live_flat).unwrap();
        assert_eq!(plan.len(), 2);
        let merged = merged_config_for_plan(&live, &plan).unwrap();
        assert_eq!(
            merged.get("display.night_light"),
            Some(&ConfigValue::Bool(false))
        );
        assert_eq!(
            merged.get("power.sleep_min"),
            Some(&ConfigValue::Integer(30))
        );
        let bad = vec![("personalization.theme".to_string(), "evil".to_string())];
        assert!(merged_config_for_plan(&live, &bad).is_err());
        let bad_bool = vec![("display.night_light".to_string(), "yes".to_string())];
        assert!(merged_config_for_plan(&live, &bad_bool).is_err());
    }

    #[test]
    fn proof4_profile_values_cannot_carry_url_credentials() {
        let mut store = ProfileStore::new();
        let values: BTreeMap<String, String> = [(
            "network.proxy".to_string(),
            "http://user:pass@host:8080".to_string(),
        )]
        .into_iter()
        .collect();
        let refused = store.capture("Work", &values, 1).unwrap();
        assert_eq!(refused.len(), 1);
        let exported = store.export_profile("Work").unwrap();
        assert!(!exported.contains("pass@host"), "{exported}");
        assert!(validate_entry("network.proxy", "http://user:pass@host").is_err());
        assert!(validate_entry("theme\u{202e}x", "dark").is_err());
    }

    #[test]
    fn proof4_import_profile_duplicates_first_wins() {
        let mut store = ProfileStore::new();
        let text = "# Crabby Settings profile v1\nname\tWork\n\
                    personalization.theme\tdark\npersonalization.theme\tlight\n\
                    name\tOther\n";
        let refused = store.import_profile(text, 1).unwrap();
        let profile = store.get("Work").unwrap();
        assert_eq!(
            profile
                .values
                .get("personalization.theme")
                .map(String::as_str),
            Some("dark")
        );
        assert!(!profile.values.contains_key("name"));
        assert!(!refused.is_empty(), "duplicates are reported");
    }

    #[test]
    fn proof4_deserialize_duplicates_first_wins() {
        let text = "# Crabby Settings profiles v1\nactive\twork\nactive\tother\n\
                    profile\tWork\t1\nvalue\tpersonalization.theme\tdark\n\
                    value\tpersonalization.theme\tlight\n\
                    profile\tWork!\t2\nvalue\tpersonalization.theme\tglass\n\
                    profile\tOther\t3\nvalue\tpersonalization.theme\tlight\n";
        let store = ProfileStore::deserialize(text);
        assert_eq!(store.active_id(), Some("work"));
        assert_eq!(
            store
                .get("Work")
                .unwrap()
                .values
                .get("personalization.theme")
                .map(String::as_str),
            Some("dark")
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_display_recall_comma_monitor_id_round_trips() {
        let mut store = DisplayRecallStore::new();
        store
            .remember(
                &["DP-1,HDMI-1"],
                None,
                vec![MonitorOverride {
                    monitor_id: "DP-1,HDMI-1".into(),
                    scale_pct: Some(125),
                    brightness_pct: None,
                    night_light: None,
                    primary: true,
                }],
            )
            .unwrap();
        let back = DisplayRecallStore::deserialize(&store.serialize());
        assert_eq!(back.sets().len(), 1);
        assert_eq!(
            back.sets()[0].monitors,
            vec!["DP-1,HDMI-1".to_string()],
            "comma id split into two monitors"
        );
        assert_eq!(back.sets()[0].overrides.len(), 1, "override dropped");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_import_padded_duplicate_key_cannot_flip_value() {
        let mut store = ProfileStore::new();
        let text = "# Crabby Settings profile v1\nname\tWork\n personalization.theme \tdark\npersonalization.theme\tlight\n";
        store.import_profile(text, 1).unwrap();
        assert_eq!(
            store
                .get("work")
                .unwrap()
                .values
                .get("personalization.theme")
                .map(String::as_str),
            Some("dark"),
            "whitespace-aliased duplicate flipped the imported value"
        );
    }
    #[test]
    fn proof21_display_recall_duplicate_monitor_override_first_wins() {
        let mut store = DisplayRecallStore::new();
        store
            .remember(
                &["DP-1"],
                None,
                vec![
                    MonitorOverride {
                        monitor_id: "DP-1".into(),
                        scale_pct: Some(100),
                        brightness_pct: None,
                        night_light: None,
                        primary: true,
                    },
                    MonitorOverride {
                        monitor_id: " DP-1 ".into(),
                        scale_pct: Some(200),
                        brightness_pct: None,
                        night_light: None,
                        primary: true,
                    },
                ],
            )
            .unwrap();
        let recall = store.resolve(&["DP-1"]).unwrap();
        assert_eq!(
            recall.overrides.len(),
            1,
            "contradictory duplicate overrides kept: {:?}",
            recall.overrides
        );
        assert_eq!(recall.overrides[0].scale_pct, Some(100));
    }
    #[test]
    fn proof21_profile_name_bidi_spoof_refused() {
        let mut store = ProfileStore::new();
        assert!(store
            .capture("Work\u{202e}evil", &BTreeMap::new(), 1)
            .is_err());
        assert!(store.is_empty());
    }
}
