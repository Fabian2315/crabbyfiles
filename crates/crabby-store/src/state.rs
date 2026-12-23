//! Persisted Store state: installed versions, per-app version
//! history (rollback targets), update channel, the user's
//! update policy (per-app pin/skip, global hold), the local
//! staged-rollout device id, and the anti-rollback clock
//! (newest manifest epoch ever accepted).
//!
//! The device id exists only so staged-rollout bucketing is
//! stable across restarts. It is generated locally, stored only
//! in this file, and never sent anywhere: the manifest carries
//! the wave percent, the bucket math runs on-device, and no
//! request the store makes contains it (no telemetry).
//!
//! Honesty rules:
//! - Only real, signature-verified installs are recorded here.
//!   The GUI's preview/simulated lifecycle never writes this file,
//!   so a simulated "installed" chip can never become a persisted
//!   claim after restart.
//! - Parsing is strict and fails closed: a malformed state file is
//!   an error the caller surfaces, never a silent reset to empty
//!   (which would also reset the anti-rollback clock).
//! - Saves are atomic (sibling temp + rename).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::channels::{Channel, UpdatePolicy, VersionHistory};
use crate::Version;

pub const STATE_FILE: &str = "store-state.txt";

/// Most journal entries kept (oldest dropped first). The
/// journal is a local activity record for the user/support,
/// not an audit chain: bounded, never transmitted.
pub const MAX_JOURNAL_ENTRIES: usize = 512;

/// One recorded store activity (Leap-3 journal): a real,
/// persisted mutation only — preview/simulated lifecycle and
/// policy evaluation never journal. `app_id` is empty for
/// store-wide events (hold/policy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub epoch: i64,
    pub kind: JournalKind,
    pub app_id: String,
    pub from_version: Option<Version>,
    pub to_version: Option<Version>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalKind {
    Installed,
    Updated,
    RolledBack,
    Uninstalled,
    Pinned,
    Unpinned,
    Skipped,
    SkipCleared,
    HoldSet,
    HoldCleared,
    PolicyCleared,
}

impl JournalKind {
    pub fn code(self) -> &'static str {
        match self {
            JournalKind::Installed => "installed",
            JournalKind::Updated => "updated",
            JournalKind::RolledBack => "rolled-back",
            JournalKind::Uninstalled => "uninstalled",
            JournalKind::Pinned => "pinned",
            JournalKind::Unpinned => "unpinned",
            JournalKind::Skipped => "skipped",
            JournalKind::SkipCleared => "skip-cleared",
            JournalKind::HoldSet => "hold-set",
            JournalKind::HoldCleared => "hold-cleared",
            JournalKind::PolicyCleared => "policy-cleared",
        }
    }
    fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "installed" => JournalKind::Installed,
            "updated" => JournalKind::Updated,
            "rolled-back" => JournalKind::RolledBack,
            "uninstalled" => JournalKind::Uninstalled,
            "pinned" => JournalKind::Pinned,
            "unpinned" => JournalKind::Unpinned,
            "skipped" => JournalKind::Skipped,
            "skip-cleared" => JournalKind::SkipCleared,
            "hold-set" => JournalKind::HoldSet,
            "hold-cleared" => JournalKind::HoldCleared,
            "policy-cleared" => JournalKind::PolicyCleared,
            _ => return None,
        })
    }
    /// i18n catalog key for the human label.
    pub fn label_key(self) -> &'static str {
        match self {
            JournalKind::Installed => "journal_installed",
            JournalKind::Updated => "journal_updated",
            JournalKind::RolledBack => "journal_rolled_back",
            JournalKind::Uninstalled => "journal_uninstalled",
            JournalKind::Pinned => "journal_pinned",
            JournalKind::Unpinned => "journal_unpinned",
            JournalKind::Skipped => "journal_skipped",
            JournalKind::SkipCleared => "journal_skip_cleared",
            JournalKind::HoldSet => "journal_hold_set",
            JournalKind::HoldCleared => "journal_hold_cleared",
            JournalKind::PolicyCleared => "journal_policy_cleared",
        }
    }
}

impl JournalEntry {
    /// One human line, e.g.
    /// `2026-12-17T23:00:00Z updated com.crabbyfiles.files 0.1.3 -> 0.1.4`
    /// (epoch rendered by the caller when a date library-free
    /// UTC stamp is wanted; here the raw epoch leads so the
    /// line is unambiguous in any locale).
    pub fn label(&self) -> String {
        let mut out = format!("{} {} {}", self.epoch, self.kind.code(), self.app_id);
        match (&self.from_version, &self.to_version) {
            (Some(from), Some(to)) => out.push_str(&format!(" {from} -> {to}")),
            (Some(from), None) => out.push_str(&format!(" {from}")),
            (None, Some(to)) => out.push_str(&format!(" {to}")),
            (None, None) => {}
        }
        out.trim_end().to_string()
    }
    fn encode(&self) -> String {
        format!(
            "journal: {}|{}|{}|{}|{}\n",
            self.epoch,
            self.kind.code(),
            self.app_id,
            self.from_version
                .as_ref()
                .map(|v| v.raw.as_str())
                .unwrap_or("-"),
            self.to_version
                .as_ref()
                .map(|v| v.raw.as_str())
                .unwrap_or("-")
        )
    }
}
const HEADER: &str = "crabby-store-state v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreState {
    pub channel: Channel,
    /// Newest `generated-at` epoch of any manifest this device has
    /// accepted. A fetched manifest older than this is a rollback
    /// replay and is refused even if its signature verifies.
    pub last_seen_manifest_epoch: Option<i64>,
    pub installed: BTreeMap<String, Version>,
    pub history: BTreeMap<String, VersionHistory>,
    /// Per-app pin: offers beyond this version are held
    /// (see [`crate::channels::evaluate_offer`]). Persisted so a
    /// pin survives restart; previously the policy existed only
    /// as a pure model the GUI evaluated with defaults.
    pub pinned: BTreeMap<String, Version>,
    /// Per-app skipped version: exactly that offer is held, a
    /// later version is offered normally.
    pub skipped: BTreeMap<String, Version>,
    /// Hold all update offers until this Unix time.
    pub hold_until_unix: Option<i64>,
    /// Stable local id for staged-rollout bucketing (see module
    /// docs). `None` until first needed; old state files load
    /// without it. Not a secret, but also never transmitted.
    pub device_id: Option<String>,
    /// Local activity journal, oldest first, bounded by
    /// [`MAX_JOURNAL_ENTRIES`]. Old state files load with an
    /// empty journal.
    pub journal: Vec<JournalEntry>,
}

impl Default for StoreState {
    fn default() -> Self {
        Self {
            channel: Channel::Stable,
            last_seen_manifest_epoch: None,
            installed: BTreeMap::new(),
            history: BTreeMap::new(),
            pinned: BTreeMap::new(),
            skipped: BTreeMap::new(),
            hold_until_unix: None,
            device_id: None,
            journal: Vec::new(),
        }
    }
}

/// Device-id shape: 16..=64 chars of `[A-Za-z0-9-]` (the
/// generated form is `dev-` + 32 hex). Strict on parse like
/// every other record: a malformed id is a malformed file,
/// never a silent regeneration that would re-bucket the device
/// mid-rollout.
pub fn valid_device_id(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Generate a fresh local device id. OS randomness where the
/// platform exposes it as a file (`/dev/urandom`); otherwise a
/// SHA-256 over time + pid + a process counter. Bucketing needs
/// stability and spread, not secrecy, so the fallback is honest
/// for this use and is never presented as a credential.
pub fn generate_device_id() -> String {
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read as _;
            f.read_exact(&mut bytes)
        })
        .is_ok();
    if !filled {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let material = format!(
            "crabby-store-device:{}:{}:{}",
            nanos,
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        bytes.copy_from_slice(&foundation::crypto::sha256(material.as_bytes())[..16]);
    }
    let mut id = String::with_capacity(36);
    id.push_str("dev-");
    for b in bytes {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

/// App ids become directory names; same strict rule as the
/// signed manifest (reverse-DNS-ish, no separators or "..").
pub fn valid_app_id(id: &str) -> bool {
    if id.is_empty()
        || id.len() > 128
        || id.starts_with('.')
        || id.ends_with('.')
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    // Same Windows reserved-device stem rule as the signed
    // manifest gate (lib::app_id_ok): ids become directory
    // names, and a planted state file must not record an
    // install into CON/COM1 that the manifest could never
    // have offered.
    let stem = id.split('.').next().unwrap_or("").to_ascii_uppercase();
    !(matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0'))
}

/// Last epoch any record here can legitimately carry:
/// 9999-12-31T23:59:59Z, the largest manifest stamp the
/// signed format expresses. Beyond it, a planted
/// last-seen/hold/journal epoch poisons the anti-rollback
/// clock (or the update hold) permanently, since no real
/// manifest can ever outrank it.
pub(crate) const MAX_STATE_EPOCH: i64 = 253_402_300_799;

/// Most apps one state map (installed/pinned/skipped) may
/// name: the signed manifest cap, so a state file cannot
/// describe installs no manifest could have offered.
const MAX_STATE_APPS: usize = 1024;

/// `id|version` with the same app-id rule as `installed:`.
fn parse_id_version(v: &str) -> Option<(String, Version)> {
    let (id, version) = v.split_once('|')?;
    if !valid_app_id(id) {
        return None;
    }
    let version = Version::parse(version)?;
    if version.raw != v.split_once('|')?.1 {
        return None;
    }
    Some((id.to_string(), version))
}

impl StoreState {
    pub fn encode(&self) -> String {
        let mut s = format!("{HEADER}\nchannel: {}\n", self.channel.name());
        if let Some(epoch) = self.last_seen_manifest_epoch {
            s.push_str(&format!("last-seen-manifest-epoch: {epoch}\n"));
        }
        for (id, version) in &self.installed {
            s.push_str(&format!("installed: {id}|{}\n", version.raw));
        }
        for (id, history) in &self.history {
            for line in history.encode().lines() {
                s.push_str(&format!("history: {id}|{line}\n"));
            }
        }
        for (id, version) in &self.pinned {
            s.push_str(&format!("pinned: {id}|{}\n", version.raw));
        }
        for (id, version) in &self.skipped {
            s.push_str(&format!("skipped: {id}|{}\n", version.raw));
        }
        if let Some(until) = self.hold_until_unix {
            s.push_str(&format!("hold-until-unix: {until}\n"));
        }
        if let Some(device_id) = &self.device_id {
            s.push_str(&format!("device-id: {device_id}\n"));
        }
        for entry in &self.journal {
            s.push_str(&entry.encode());
        }
        s
    }

    pub fn decode(text: &str) -> Result<StoreState, String> {
        if text.len() > 1024 * 1024 {
            return Err("store state: too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err("store state: bad header".into());
        }
        let mut state = StoreState::default();
        let mut seen_channel = false;
        for (i, line) in lines.enumerate() {
            let bad = |what: &str| format!("store state line {}: {what}", i + 2);
            if line.is_empty() {
                continue;
            }
            if let Some(v) = line.strip_prefix("channel: ") {
                if seen_channel {
                    return Err(bad("duplicate channel"));
                }
                seen_channel = true;
                state.channel = Channel::parse(v);
                if v.is_empty()
                    || v.len() > 64
                    || state.channel.name() != v
                    || v.chars()
                        .any(|c| c.is_control() || crate::is_format_char(c))
                {
                    return Err(bad("channel name is not canonical"));
                }
            } else if let Some(v) = line.strip_prefix("last-seen-manifest-epoch: ") {
                if state.last_seen_manifest_epoch.is_some() {
                    return Err(bad("duplicate last-seen-manifest-epoch"));
                }
                let epoch: i64 = v.parse().map_err(|_| bad("bad epoch"))?;
                if epoch < 0 || epoch > MAX_STATE_EPOCH || epoch.to_string() != v {
                    return Err(bad("bad epoch"));
                }
                state.last_seen_manifest_epoch = Some(epoch);
            } else if let Some(v) = line.strip_prefix("installed: ") {
                let (id, version) = v
                    .split_once('|')
                    .ok_or_else(|| bad("installed needs id|version"))?;
                if !valid_app_id(id) {
                    return Err(bad("bad app id"));
                }
                let version = Version::parse(version).ok_or_else(|| bad("bad version"))?;
                if version.raw != v.split_once('|').map(|(_, raw)| raw).unwrap_or("") {
                    return Err(bad("version is not canonical"));
                }
                if state.installed.keys().any(|k| k.eq_ignore_ascii_case(id)) {
                    return Err(bad("duplicate installed app"));
                }
                state.installed.insert(id.to_string(), version);
                if state.installed.len() > MAX_STATE_APPS {
                    return Err(bad("too many installed apps"));
                }
            } else if let Some(v) = line.strip_prefix("history: ") {
                let (id, rest) = v
                    .split_once('|')
                    .ok_or_else(|| bad("history needs id|version|epoch|known-good"))?;
                if !valid_app_id(id) {
                    return Err(bad("bad app id"));
                }
                let parsed = VersionHistory::decode(&format!("{rest}\n")).map_err(|e| bad(&e))?;
                if state
                    .history
                    .keys()
                    .any(|k| k != id && k.eq_ignore_ascii_case(id))
                {
                    return Err(bad("duplicate history app"));
                }
                state
                    .history
                    .entry(id.to_string())
                    .or_default()
                    .entries
                    .extend(parsed.entries);
            } else if let Some(v) = line.strip_prefix("pinned: ") {
                let (id, version) =
                    parse_id_version(v).ok_or_else(|| bad("pinned needs id|version"))?;
                if state.pinned.keys().any(|k| k.eq_ignore_ascii_case(&id)) {
                    return Err(bad("duplicate pinned app"));
                }
                state.pinned.insert(id, version);
                if state.pinned.len() > MAX_STATE_APPS {
                    return Err(bad("too many pinned apps"));
                }
            } else if let Some(v) = line.strip_prefix("skipped: ") {
                let (id, version) =
                    parse_id_version(v).ok_or_else(|| bad("skipped needs id|version"))?;
                if state.skipped.keys().any(|k| k.eq_ignore_ascii_case(&id)) {
                    return Err(bad("duplicate skipped app"));
                }
                state.skipped.insert(id, version);
                if state.skipped.len() > MAX_STATE_APPS {
                    return Err(bad("too many skipped apps"));
                }
            } else if let Some(v) = line.strip_prefix("hold-until-unix: ") {
                if state.hold_until_unix.is_some() {
                    return Err(bad("duplicate hold-until-unix"));
                }
                let until: i64 = v.parse().map_err(|_| bad("bad hold epoch"))?;
                if until < 0 || until > MAX_STATE_EPOCH || until.to_string() != v {
                    return Err(bad("bad hold epoch"));
                }
                state.hold_until_unix = Some(until);
            } else if let Some(v) = line.strip_prefix("device-id: ") {
                if state.device_id.is_some() {
                    return Err(bad("duplicate device-id"));
                }
                if !valid_device_id(v) {
                    return Err(bad("bad device-id"));
                }
                state.device_id = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("journal: ") {
                let parts: Vec<&str> = v.split('|').collect();
                if parts.len() != 5 {
                    return Err(bad("journal needs epoch|kind|app|from|to"));
                }
                let epoch: i64 = parts[0].parse().map_err(|_| bad("bad journal epoch"))?;
                if epoch <= 0 || epoch > MAX_STATE_EPOCH || epoch.to_string() != parts[0] {
                    return Err(bad("bad journal epoch"));
                }
                let kind =
                    JournalKind::from_code(parts[1]).ok_or_else(|| bad("unknown journal kind"))?;
                if !parts[2].is_empty() && !valid_app_id(parts[2]) {
                    return Err(bad("bad journal app id"));
                }
                let version = |raw: &str| -> Result<Option<Version>, String> {
                    if raw == "-" {
                        return Ok(None);
                    }
                    let parsed = Version::parse(raw).ok_or_else(|| bad("bad journal version"))?;
                    if parsed.raw != raw {
                        return Err(bad("journal version is not canonical"));
                    }
                    Ok(Some(parsed))
                };
                let from_version = version(parts[3])?;
                let to_version = version(parts[4])?;
                // Only shapes the writers mint: store-wide
                // kinds carry no app and no versions; per-app
                // kinds carry an app and the version side they
                // acted on (an "installed" with no target, or a
                // hold naming an app, is fabricated activity).
                let shape_ok = match kind {
                    JournalKind::HoldSet
                    | JournalKind::HoldCleared
                    | JournalKind::PolicyCleared => {
                        parts[2].is_empty() && from_version.is_none() && to_version.is_none()
                    }
                    JournalKind::Installed | JournalKind::Pinned | JournalKind::Skipped => {
                        !parts[2].is_empty() && from_version.is_none() && to_version.is_some()
                    }
                    JournalKind::Updated => {
                        !parts[2].is_empty()
                            && from_version.is_some()
                            && to_version.is_some()
                            && from_version != to_version
                    }
                    JournalKind::RolledBack => !parts[2].is_empty() && to_version.is_some(),
                    JournalKind::Uninstalled | JournalKind::Unpinned | JournalKind::SkipCleared => {
                        !parts[2].is_empty() && from_version.is_some() && to_version.is_none()
                    }
                };
                if !shape_ok {
                    return Err(bad("journal entry shape does not match its kind"));
                }
                state.journal.push(JournalEntry {
                    epoch,
                    kind,
                    app_id: parts[2].to_string(),
                    from_version,
                    to_version,
                });
                if state.journal.len() > MAX_JOURNAL_ENTRIES {
                    return Err(bad("too many journal entries"));
                }
            } else {
                return Err(bad("unknown record"));
            }
        }
        if state
            .history
            .values()
            .map(|h| h.entries.len())
            .sum::<usize>()
            > 4096
        {
            return Err("store state: too much history".into());
        }
        if !seen_channel {
            return Err("store state: missing channel".into());
        }
        Ok(state)
    }

    fn push_journal(
        &mut self,
        epoch: i64,
        kind: JournalKind,
        app_id: &str,
        from_version: Option<Version>,
        to_version: Option<Version>,
    ) {
        // Only real timestamps journal: a caller without a clock
        // (epoch <= 0) records state, not a fake activity time.
        if epoch <= 0 {
            return;
        }
        self.journal.push(JournalEntry {
            epoch,
            kind,
            app_id: app_id.to_string(),
            from_version,
            to_version,
        });
        if self.journal.len() > MAX_JOURNAL_ENTRIES {
            let excess = self.journal.len() - MAX_JOURNAL_ENTRIES;
            self.journal.drain(..excess);
        }
    }

    /// Journal entries for one app, oldest first.
    pub fn journal_for(&self, app_id: &str) -> Vec<&JournalEntry> {
        self.journal.iter().filter(|e| e.app_id == app_id).collect()
    }

    /// Most recent `limit` journal entries, newest first.
    pub fn journal_recent(&self, limit: usize) -> Vec<&JournalEntry> {
        self.journal.iter().rev().take(limit).collect()
    }

    /// Counts per kind, for a one-line activity summary.
    pub fn journal_summary(&self) -> String {
        if self.journal.is_empty() {
            return "no recorded store activity".into();
        }
        let mut counts: Vec<(JournalKind, usize)> = Vec::new();
        for entry in &self.journal {
            match counts.iter_mut().find(|(k, _)| *k == entry.kind) {
                Some((_, n)) => *n += 1,
                None => counts.push((entry.kind, 1)),
            }
        }
        let parts: Vec<String> = counts
            .iter()
            .map(|(k, n)| format!("{} {}", n, k.code()))
            .collect();
        format!(
            "{} recorded action(s): {}",
            self.journal.len(),
            parts.join(", ")
        )
    }

    /// Record a verified install. The version being replaced is
    /// marked known-good in history (it was running until now),
    /// which is what makes it a legitimate rollback target; the
    /// new version starts unproven.
    pub fn record_install(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if let Some(previous) = self.installed.get(app_id).cloned() {
            if previous != version {
                let history = self.history.entry(app_id.to_string()).or_default();
                if !history.entries.iter().any(|r| r.version == previous) {
                    history.record(previous, now_unix, true);
                } else {
                    for record in &mut history.entries {
                        if record.version == previous {
                            record.known_good = true;
                        }
                    }
                }
            }
        }
        self.history.entry(app_id.to_string()).or_default().record(
            version.clone(),
            now_unix,
            false,
        );
        // A skip at or below what is now installed can never
        // match a future offer again; drop it instead of
        // accumulating dead policy. A pin is kept: it still
        // bounds the next offer.
        if self
            .skipped
            .get(app_id)
            .is_some_and(|skipped| *skipped <= version)
        {
            self.skipped.remove(app_id);
        }
        let previous = self.installed.get(app_id).cloned();
        if previous.as_ref() != Some(&version) {
            self.push_journal(
                now_unix,
                if previous.is_some() {
                    JournalKind::Updated
                } else {
                    JournalKind::Installed
                },
                app_id,
                previous,
                Some(version.clone()),
            );
        }
        self.installed.insert(app_id.to_string(), version);
    }

    /// Record a completed, verified rollback to `version`.
    /// Unlike [`Self::record_install`], the version being left is
    /// *not* marked known-good (the user is leaving it precisely
    /// because it misbehaved), and the target is recorded
    /// known-good (it was the known-good history entry the
    /// rollback planner selected).
    pub fn record_rollback(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if let Some(previous) = self.installed.get(app_id).cloned() {
            if previous != version {
                if let Some(history) = self.history.get_mut(app_id) {
                    for record in &mut history.entries {
                        if record.version == previous {
                            record.known_good = false;
                        }
                    }
                }
            }
        }
        self.history
            .entry(app_id.to_string())
            .or_default()
            .record(version.clone(), now_unix, true);
        if self
            .skipped
            .get(app_id)
            .is_some_and(|skipped| *skipped <= version)
        {
            self.skipped.remove(app_id);
        }
        let previous = self.installed.get(app_id).cloned();
        self.push_journal(
            now_unix,
            JournalKind::RolledBack,
            app_id,
            previous,
            Some(version.clone()),
        );
        self.installed.insert(app_id.to_string(), version);
    }

    pub fn record_uninstall(&mut self, app_id: &str) -> Option<Version> {
        self.record_uninstall_at(app_id, 0)
    }

    /// [`Self::record_uninstall`] with a real timestamp for the
    /// journal.
    pub fn record_uninstall_at(&mut self, app_id: &str, now_unix: i64) -> Option<Version> {
        // Policy for an app that is gone would silently bind a
        // later reinstall; clear it with the install.
        self.pinned.remove(app_id);
        self.skipped.remove(app_id);
        let removed = self.installed.remove(app_id);
        if let Some(version) = &removed {
            self.push_journal(
                now_unix,
                JournalKind::Uninstalled,
                app_id,
                Some(version.clone()),
                None,
            );
        }
        removed
    }

    /// The persisted device id, generating (but not persisting)
    /// one on first use. Callers that hold a real state file
    /// save after this so the bucket survives restart; preview
    /// callers must not persist it (see the GUI policy rules).
    pub fn ensure_device_id(&mut self) -> &str {
        if self.device_id.is_none() {
            self.device_id = Some(generate_device_id());
        }
        self.device_id.as_deref().expect("just ensured")
    }

    /// The persisted policy as the evaluator consumes it,
    /// including the local device id for rollout bucketing.
    /// The wave percent itself is publisher-set per manifest;
    /// use [`Self::update_policy_for_manifest`] when a verified
    /// manifest is in hand.
    pub fn update_policy(&self) -> UpdatePolicy {
        UpdatePolicy {
            channel: self.channel.clone(),
            pinned: self.pinned.clone(),
            skipped: self.skipped.clone(),
            hold_until_unix: self.hold_until_unix,
            rollout_percent: 100,
            device_id: self.device_id.clone().unwrap_or_default(),
        }
    }

    /// Policy for one signature-verified manifest: the user's
    /// pin/skip/hold plus the manifest's staged-rollout wave
    /// evaluated against this device's bucket.
    pub fn update_policy_for_manifest(&self, manifest: &crate::Manifest) -> UpdatePolicy {
        let mut policy = self.update_policy();
        policy.rollout_percent = manifest.effective_rollout_percent();
        policy
    }

    pub fn set_pin(&mut self, app_id: &str, version: Version) {
        self.set_pin_at(app_id, version, 0);
    }

    pub fn set_pin_at(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if self.pinned.get(app_id) != Some(&version) {
            self.push_journal(
                now_unix,
                JournalKind::Pinned,
                app_id,
                None,
                Some(version.clone()),
            );
        }
        self.pinned.insert(app_id.to_string(), version);
    }

    pub fn clear_pin(&mut self, app_id: &str) -> Option<Version> {
        self.clear_pin_at(app_id, 0)
    }

    pub fn clear_pin_at(&mut self, app_id: &str, now_unix: i64) -> Option<Version> {
        let removed = self.pinned.remove(app_id);
        if let Some(version) = &removed {
            self.push_journal(
                now_unix,
                JournalKind::Unpinned,
                app_id,
                Some(version.clone()),
                None,
            );
        }
        removed
    }

    pub fn skip_version(&mut self, app_id: &str, version: Version) {
        self.skip_version_at(app_id, version, 0);
    }

    pub fn skip_version_at(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if self.skipped.get(app_id) != Some(&version) {
            self.push_journal(
                now_unix,
                JournalKind::Skipped,
                app_id,
                None,
                Some(version.clone()),
            );
        }
        self.skipped.insert(app_id.to_string(), version);
    }

    pub fn clear_skip(&mut self, app_id: &str) -> Option<Version> {
        self.clear_skip_at(app_id, 0)
    }

    pub fn clear_skip_at(&mut self, app_id: &str, now_unix: i64) -> Option<Version> {
        let removed = self.skipped.remove(app_id);
        if let Some(version) = &removed {
            self.push_journal(
                now_unix,
                JournalKind::SkipCleared,
                app_id,
                Some(version.clone()),
                None,
            );
        }
        removed
    }

    /// Hold all offers for `days` from `now_unix` (clamped to
    /// 1..=90 days so a stray click cannot hold updates for
    /// years). Returns the hold expiry.
    pub fn hold_updates(&mut self, now_unix: i64, days: i64) -> i64 {
        let until = now_unix.saturating_add(days.clamp(1, 90) * 86_400);
        self.hold_until_unix = Some(until);
        self.push_journal(now_unix, JournalKind::HoldSet, "", None, None);
        until
    }

    pub fn clear_hold(&mut self) -> Option<i64> {
        self.clear_hold_at(0)
    }

    pub fn clear_hold_at(&mut self, now_unix: i64) -> Option<i64> {
        let removed = self.hold_until_unix.take();
        if removed.is_some() {
            self.push_journal(now_unix, JournalKind::HoldCleared, "", None, None);
        }
        removed
    }

    /// True while a hold is in force at `now_unix`. An expired
    /// hold is inert for evaluation; callers may clear it.
    pub fn hold_active(&self, now_unix: i64) -> bool {
        self.hold_until_unix.is_some_and(|until| now_unix < until)
    }

    /// Clear every pin/skip/hold. Returns how many entries went.
    /// The device id is identity, not policy, and is kept:
    /// clearing it would silently re-bucket the device.
    pub fn clear_update_policy(&mut self) -> usize {
        self.clear_update_policy_at(0)
    }

    pub fn clear_update_policy_at(&mut self, now_unix: i64) -> usize {
        let n =
            self.pinned.len() + self.skipped.len() + usize::from(self.hold_until_unix.is_some());
        self.pinned.clear();
        self.skipped.clear();
        self.hold_until_unix = None;
        if n > 0 {
            self.push_journal(now_unix, JournalKind::PolicyCleared, "", None, None);
        }
        n
    }

    /// Advance the anti-rollback clock; never moves backwards.
    pub fn note_accepted_manifest(&mut self, generated_at_epoch: i64) {
        self.last_seen_manifest_epoch = Some(
            self.last_seen_manifest_epoch
                .map(|last| last.max(generated_at_epoch))
                .unwrap_or(generated_at_epoch),
        );
    }

    /// Natural rollback target for an installed app, if history
    /// has a known-good older version.
    pub fn rollback_target(&self, app_id: &str) -> Option<Version> {
        let current = self.installed.get(app_id)?;
        self.history
            .get(app_id)?
            .last_known_good_before(current)
            .map(|r| r.version.clone())
    }
}

pub fn state_path(home: &Path) -> PathBuf {
    home.join(STATE_FILE)
}

/// `Ok(None)` = no state file yet (first run / preview mode).
/// A present-but-malformed file is an error, never a reset.
pub fn load_state(home: &Path) -> Result<Option<StoreState>, String> {
    let path = state_path(home);
    // Only absence is Ok(None). A symlink, directory or other
    // non-file is present-but-malformed: treating it as absent
    // would silently reset installed/history and the
    // anti-rollback clock, and following a symlink would read
    // state from wherever it points.
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "store state {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    // Bounded read: a state file is small; never slurp an
    // unbounded file a tamperer planted in the store home.
    let text = {
        use std::io::Read as _;
        let file =
            fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mut buf = Vec::new();
        file.take(1024 * 1024 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if buf.len() > 1024 * 1024 {
            return Err(format!("store state file {} is too large", path.display()));
        }
        String::from_utf8(buf)
            .map_err(|_| format!("store state file {} is not UTF-8", path.display()))?
    };
    StoreState::decode(&text).map(Some)
}

pub fn save_state(home: &Path, state: &StoreState) -> Result<PathBuf, String> {
    // Refuse to persist a state the strict decoder would not
    // read back identically: public fields must not smuggle
    // record injection (a newline in device_id minting an
    // installed: line) into the file.
    let encoded = state.encode();
    match StoreState::decode(&encoded) {
        Ok(round_trip) if round_trip == *state => {}
        Ok(_) => return Err("store state does not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("store state is invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = state_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "store state {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".store-state.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(encoded.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            // Durability: sync the directory so the rename itself
            // survives a crash (interrupted-install recovery).
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(home) {
                let _ = dir.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            // Never delete the destination to force the rename:
            // a failed save must leave the previous state (and
            // its anti-rollback clock) intact.
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn state_round_trip_and_strictness() {
        let mut state = StoreState {
            channel: Channel::Beta,
            ..Default::default()
        };
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        state.note_accepted_manifest(1_700_000_000);
        state.note_accepted_manifest(1_600_000_000); // never backwards
        assert_eq!(state.last_seen_manifest_epoch, Some(1_700_000_000));
        // Previous version became the known-good rollback target.
        assert_eq!(
            state.rollback_target("com.crabbyfiles.files"),
            Some(v("0.1.3"))
        );
        let decoded = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(decoded, state);
        // Strict: unknown record, duplicate installed, bad header.
        assert!(StoreState::decode("nope\nchannel: stable\n").is_err());
        assert!(StoreState::decode("crabby-store-state v1\nchannel: stable\nbogus: 1\n").is_err());
        assert!(StoreState::decode(
            "crabby-store-state v1\nchannel: stable\ninstalled: a|1.0.0\ninstalled: a|2.0.0\n"
        )
        .is_err());
        assert!(StoreState::decode("crabby-store-state v1\ninstalled: a|1.0.0\n").is_err());
    }

    #[test]
    fn proof51_decode_rejects_case_variant_duplicates_and_epoch_zero_journal() {
        // Installed/pinned/skipped ids become directory names;
        // case variants are one app on case-insensitive
        // filesystems and must not both load.
        for bad in [
            "crabby-store-state v1\nchannel: stable\ninstalled: com.example.app|1.0.0\ninstalled: COM.EXAMPLE.APP|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\npinned: com.example.app|1.0.0\npinned: Com.Example.App|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\nskipped: com.example.app|1.0.0\nskipped: COM.EXAMPLE.APP|2.0.0\n",
            // push_journal never emits epoch 0 (no clock, no
            // entry); a hand-written one is not real activity.
            "crabby-store-state v1\nchannel: stable\njournal: 0|installed|com.example.app|-|1.0.0\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn chief0025_store_state_reserved_ids_epoch_poison_and_journal_shape() {
        // The manifest gate refuses Windows reserved device
        // stems (ids become directory names); the persisted
        // state gate must refuse the same ids, or a planted
        // state file installs into CON/COM1 on Windows.
        for bad in ["CON", "con.app", "PRN", "AUX.x", "NUL", "COM1", "lpt9.app"] {
            assert!(!valid_app_id(bad), "{bad}");
            let text = format!("crabby-store-state v1\nchannel: stable\ninstalled: {bad}|1.0.0\n");
            assert!(StoreState::decode(&text).is_err(), "{bad}");
        }
        for good in [
            "com.example.app",
            "console.app",
            "com0.app",
            "auxiliary.app",
        ] {
            assert!(valid_app_id(good), "{good}");
        }
        // Epochs past the last manifest stamp the format can
        // express (9999-12-31T23:59:59Z) poison the
        // anti-rollback clock / hold forever: no real manifest
        // or hold the writer mints can carry them.
        for bad in [
            "crabby-store-state v1\nchannel: stable\nlast-seen-manifest-epoch: 253402300800\n",
            "crabby-store-state v1\nchannel: stable\nhold-until-unix: 999999999999999\n",
            "crabby-store-state v1\nchannel: stable\njournal: 253402300800|hold-set||-|-\n",
            // Journal rows the writer cannot mint: store-wide
            // kinds carry no app/versions, per-app kinds carry
            // an app and the version side they acted on.
            "crabby-store-state v1\nchannel: stable\njournal: 100|hold-set|com.example.app|-|1.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|policy-cleared|com.example.app|-|-\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|installed||-|1.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|installed|com.example.app|-|-\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|updated|com.example.app|-|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|updated|com.example.app|2.0.0|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|uninstalled|com.example.app|1.0.0|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|pinned|com.example.app|-|-\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|unpinned|com.example.app|-|1.0.0\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }
        // Installed set is bounded like the manifest that can
        // offer it (1024 apps), not by file size alone.
        let mut text = String::from("crabby-store-state v1\nchannel: stable\n");
        for i in 0..1025 {
            text.push_str(&format!("installed: com.example.app{i}|1.0.0\n"));
        }
        assert!(StoreState::decode(&text).is_err());
    }

    #[test]
    fn proof51_load_state_refuses_symlink_and_non_file_instead_of_reset() {
        let dir = std::env::temp_dir().join(format!("crabby-store-state51-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Absent is the only Ok(None): first run.
        assert_eq!(load_state(&dir).unwrap(), None);
        // A directory where the state file belongs is present
        // but malformed, never a silent reset of the
        // anti-rollback clock.
        fs::create_dir(state_path(&dir)).unwrap();
        assert!(load_state(&dir).is_err());
        fs::remove_dir(state_path(&dir)).unwrap();
        #[cfg(unix)]
        {
            let target = dir.join("elsewhere.txt");
            fs::write(&target, StoreState::default().encode()).unwrap();
            std::os::unix::fs::symlink(&target, state_path(&dir)).unwrap();
            assert!(load_state(&dir).is_err());
            // Saving must not clobber through the symlink either.
            assert!(save_state(&dir, &StoreState::default()).is_err());
            assert_eq!(
                fs::read_to_string(&target).unwrap(),
                StoreState::default().encode()
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof51_save_state_refuses_record_injection() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-state51b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut state = StoreState::default();
        state.device_id = Some("dev-aaaaaaaaaaaaaaaa\ninstalled: com.evil|9.9.9".into());
        assert!(save_state(&dir, &state).is_err());
        assert!(!state_path(&dir).exists());
        let mut state = StoreState::default();
        state
            .installed
            .insert("bad id\ninstalled: com.evil|9.9.9".into(), v("1.0.0"));
        assert!(save_state(&dir, &state).is_err());
        assert!(!state_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_rollback_history_marks_target_good_and_leaver_not() {
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        assert_eq!(
            state.rollback_target("com.crabbyfiles.files"),
            Some(v("0.1.3"))
        );
        state.record_rollback("com.crabbyfiles.files", v("0.1.3"), 300);
        assert_eq!(
            state.installed.get("com.crabbyfiles.files"),
            Some(&v("0.1.3"))
        );
        let history = &state.history["com.crabbyfiles.files"];
        // The version rolled back to is known-good; the version
        // left behind is not, so it never becomes a future
        // rollback target by accident.
        assert!(history
            .entries
            .iter()
            .filter(|r| r.version == v("0.1.3"))
            .all(|r| r.known_good));
        assert!(history
            .entries
            .iter()
            .filter(|r| r.version == v("0.1.4"))
            .all(|r| !r.known_good));
        assert_eq!(state.rollback_target("com.crabbyfiles.files"), None);
        // Round-trips through the strict text format.
        assert_eq!(StoreState::decode(&state.encode()).unwrap(), state);
    }

    #[test]
    fn update_policy_persists_and_old_files_still_load() {
        // Pre-policy state files (no pinned/skipped/hold lines)
        // load with empty policy, never an error.
        let old =
            StoreState::decode("crabby-store-state v1\nchannel: stable\ninstalled: a|1.0.0\n")
                .unwrap();
        assert!(old.pinned.is_empty() && old.skipped.is_empty());
        assert_eq!(old.hold_until_unix, None);

        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.set_pin("com.crabbyfiles.files", v("0.1.3"));
        state.skip_version("com.crabbyfiles.files", v("0.1.4"));
        let until = state.hold_updates(1_000, 7);
        assert_eq!(until, 1_000 + 7 * 86_400);
        assert!(state.hold_active(1_000));
        assert!(!state.hold_active(until));
        // Hold length is clamped, never years from one click.
        assert_eq!(state.hold_updates(0, 10_000), 90 * 86_400);
        state.hold_until_unix = Some(until);
        let decoded = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(decoded, state);
        let policy = decoded.update_policy();
        assert_eq!(policy.pinned["com.crabbyfiles.files"], v("0.1.3"));
        assert_eq!(policy.skipped["com.crabbyfiles.files"], v("0.1.4"));
        assert_eq!(policy.hold_until_unix, Some(until));

        // Strict: duplicates and malformed policy lines fail closed.
        for bad in [
            "crabby-store-state v1\nchannel: stable\npinned: a|1.0.0\npinned: a|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\nskipped: a|nope\n",
            "crabby-store-state v1\nchannel: stable\nhold-until-unix: 5\nhold-until-unix: 6\n",
            "crabby-store-state v1\nchannel: stable\nhold-until-unix: soon\n",
            "crabby-store-state v1\nchannel: stable\npinned: bad id|1.0.0\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }

        // Installing past a skip drops the dead skip, keeps the pin;
        // uninstall clears both so a reinstall starts unbound.
        state.record_install("com.crabbyfiles.files", v("0.1.5"), 200);
        assert!(state.skipped.is_empty());
        assert_eq!(state.pinned["com.crabbyfiles.files"], v("0.1.3"));
        state.skip_version("com.crabbyfiles.files", v("0.1.6"));
        state.record_uninstall("com.crabbyfiles.files");
        assert!(state.pinned.is_empty() && state.skipped.is_empty());
        assert_eq!(state.clear_update_policy(), 1); // the hold
        assert_eq!(state.clear_update_policy(), 0);
    }

    #[test]
    fn device_id_persists_strictly_and_buckets_the_wave() {
        // Pre-rollout state files load with no device id.
        let old =
            StoreState::decode("crabby-store-state v1\nchannel: stable\ninstalled: a|1.0.0\n")
                .unwrap();
        assert_eq!(old.device_id, None);

        let mut state = StoreState::default();
        let generated = state.ensure_device_id().to_string();
        assert!(valid_device_id(&generated), "{generated}");
        // Stable once ensured; a second device differs.
        assert_eq!(state.ensure_device_id(), generated);
        assert_ne!(generate_device_id(), generate_device_id());
        let decoded = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(decoded.device_id.as_deref(), Some(generated.as_str()));
        assert_eq!(decoded.update_policy().device_id, generated);

        // Strict: duplicate or malformed ids fail closed rather
        // than silently re-bucketing the device mid-rollout.
        for bad in [
            "crabby-store-state v1\nchannel: stable\ndevice-id: demo-device-0001\ndevice-id: demo-device-0002\n",
            "crabby-store-state v1\nchannel: stable\ndevice-id: short\n",
            "crabby-store-state v1\nchannel: stable\ndevice-id: has space in it ok\n",
            "crabby-store-state v1\nchannel: stable\ndevice-id: under_score_id_0001\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }

        // The wave comes from the manifest, the bucket identity
        // from the state; clearing policy keeps the identity.
        state.device_id = Some("demo-device-0001".into());
        state.set_pin("com.crabbyfiles.files", v("0.1.3"));
        let manifest = crate::Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: Some(65),
            entries: Vec::new(),
        };
        let policy = state.update_policy_for_manifest(&manifest);
        assert_eq!(policy.rollout_percent, 65);
        assert_eq!(policy.device_id, "demo-device-0001");
        assert_eq!(state.clear_update_policy(), 1); // the pin
        assert_eq!(state.device_id.as_deref(), Some("demo-device-0001"));
    }

    #[test]
    fn save_load_and_malformed_file_is_error_not_reset() {
        let dir = std::env::temp_dir().join(format!("crabby-store-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(load_state(&dir).unwrap(), None);
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.store", v("0.1.0"), 1);
        save_state(&dir, &state).unwrap();
        assert_eq!(load_state(&dir).unwrap(), Some(state));
        fs::write(state_path(&dir), "garbage").unwrap();
        assert!(load_state(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_rejects_unsafe_ids_and_negative_epochs() {
        let bad_id = "crabby-store-state v1\nchannel: stable\ninstalled: ../evil|1.0.0\n";
        assert!(StoreState::decode(bad_id).is_err());
        let bad_epoch = "crabby-store-state v1\nchannel: stable\nlast-seen-manifest-epoch: -5\n";
        assert!(StoreState::decode(bad_epoch).is_err());
        let empty_channel = "crabby-store-state v1\nchannel: \n";
        assert!(StoreState::decode(empty_channel).is_err());
        assert!(valid_app_id("com.crabbyfiles.files"));
        assert!(!valid_app_id("com..files"));
    }

    #[test]
    fn journal_records_real_mutations_and_round_trips() {
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 300); // no-op, no entry
        state.set_pin_at("com.crabbyfiles.files", v("0.1.4"), 400);
        state.hold_updates(500, 7);
        state.record_rollback("com.crabbyfiles.files", v("0.1.3"), 600);
        state.record_uninstall_at("com.crabbyfiles.files", 700);
        let kinds: Vec<JournalKind> = state.journal.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                JournalKind::Installed,
                JournalKind::Updated,
                JournalKind::Pinned,
                JournalKind::HoldSet,
                JournalKind::RolledBack,
                JournalKind::Uninstalled,
            ]
        );
        assert_eq!(state.journal[1].from_version, Some(v("0.1.3")));
        assert_eq!(state.journal_for("com.crabbyfiles.files").len(), 5);
        assert_eq!(state.journal_recent(2)[0].kind, JournalKind::Uninstalled);
        assert!(state.journal_summary().contains("6 recorded"));
        let back = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(back.journal, state.journal);
        // Strict: unknown kind / bad epoch / oversized journal refuse.
        let bad = state
            .encode()
            .replace("journal: 100|installed", "journal: 100|exploded");
        assert!(StoreState::decode(&bad).is_err());
        let bad = state.encode().replace("journal: 100|", "journal: -5|");
        assert!(StoreState::decode(&bad).is_err());
        // Bounded: oldest dropped past the cap.
        let mut big = StoreState::default();
        for i in 0..(MAX_JOURNAL_ENTRIES + 10) {
            big.set_pin_at(
                "com.crabbyfiles.files",
                v(&format!("0.1.{}", i % 50 + 1)),
                1000 + i as i64,
            );
            big.clear_pin_at("com.crabbyfiles.files", 2000 + i as i64);
        }
        assert_eq!(big.journal.len(), MAX_JOURNAL_ENTRIES);
        // No-clock callers do not fabricate journal times.
        let mut quiet = StoreState::default();
        quiet.set_pin("com.crabbyfiles.files", v("0.1.3"));
        assert!(quiet.journal.is_empty());
    }
}
