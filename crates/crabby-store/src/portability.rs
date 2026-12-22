//! Store state portability: export / preview / import.
//!
//! Moving to a new machine (or reinstalling) should not lose
//! the store's memory: installed versions, version history
//! (rollback targets), pins, skips, hold, channel and the
//! activity journal. This module bundles that state into one
//! checksummed text file the user can carry, previews exactly
//! what an import would change before anything is applied,
//! and merges under an explicit policy.
//!
//! Safety shape:
//! - The device id is **never** exported or imported: it is a
//!   per-device rollout-bucketing id, and cloning it would put
//!   two machines in the same wave slot. The importing device
//!   keeps (or generates) its own.
//! - The anti-rollback clock (`last_seen_manifest_epoch`) only
//!   ever moves forward: an import can raise it, never lower
//!   it, so a stale export cannot re-enable replayed manifests.
//! - Import never claims artifacts exist: installed records
//!   describe versions, and the library audit remains the
//!   authority on bytes on disk. The preview names installed
//!   records that would arrive without local artifacts being
//!   verified here.
//! - The bundle is integrity-checked (SHA-256 over the state
//!   payload, via foundation's audited RustCrypto) but not
//!   signed: it is the user's own file, and the preview is
//!   the trust decision. Tampering is detected, not hidden.

use crate::channels::VersionHistory;
use crate::state::{StoreState, MAX_JOURNAL_ENTRIES};
use crate::Version;

pub const BUNDLE_HEADER: &str = "crabby-store-export v1";
pub const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// Serialize `state` into a portable bundle. Device id is
/// stripped (see module docs); everything else round-trips.
pub fn export_state(state: &StoreState, exported_at_unix: i64) -> String {
    let mut portable = state.clone();
    portable.device_id = None;
    let payload = portable.encode();
    let digest = crate::hex_encode(&foundation::crypto::sha256(payload.as_bytes()));
    format!(
        "{BUNDLE_HEADER}\nexported-at-unix: {exported_at_unix}\nsha256: {digest}\n---\n{payload}"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedBundle {
    pub exported_at_unix: i64,
    pub state: StoreState,
}

/// Parse and integrity-check a bundle. Any mismatch, unknown
/// header, or malformed state payload is an error naming the
/// problem; nothing is partially imported.
pub fn parse_bundle(text: &str) -> Result<ImportedBundle, String> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "export bundle is {} bytes, over the {MAX_BUNDLE_BYTES} cap",
            text.len()
        ));
    }
    let (head, payload) = text
        .split_once("\n---\n")
        .ok_or("export bundle has no --- payload separator")?;
    let mut lines = head.lines();
    match lines.next() {
        Some(h) if h == BUNDLE_HEADER => {}
        other => {
            return Err(format!(
                "not a {BUNDLE_HEADER} bundle (first line: {:?})",
                other.unwrap_or("")
            ))
        }
    }
    // Header keys are unique and required, in canonical
    // spelling: duplicate sha256/exported-at lines must not
    // resolve last-wins, and a missing timestamp must not
    // silently default to the epoch.
    let mut exported_at_unix: Option<i64> = None;
    let mut expected_digest: Option<String> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("exported-at-unix: ") {
            if exported_at_unix.is_some() {
                return Err("duplicate exported-at-unix in bundle header".into());
            }
            let value: i64 = v
                .parse()
                .map_err(|_| "bad exported-at-unix in bundle header")?;
            if value < 0 || value.to_string() != v {
                return Err("bad exported-at-unix in bundle header".into());
            }
            exported_at_unix = Some(value);
        } else if let Some(v) = line.strip_prefix("sha256: ") {
            if expected_digest.is_some() {
                return Err("duplicate sha256 in bundle header".into());
            }
            if v.len() != 64
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("bad sha256 in bundle header".into());
            }
            expected_digest = Some(v.to_string());
        } else {
            return Err(format!("unknown bundle header line {line:?}"));
        }
    }
    let exported_at_unix = exported_at_unix.ok_or("bundle header has no exported-at-unix")?;
    let expected = expected_digest.ok_or("bundle header has no sha256 checksum")?;
    let actual = crate::hex_encode(&foundation::crypto::sha256(payload.as_bytes()));
    if actual != expected {
        return Err(
            "bundle checksum mismatch: the file was modified or corrupted; refusing import".into(),
        );
    }
    let mut state = StoreState::decode(payload)?;
    // Even a hand-crafted bundle cannot smuggle a device id in.
    state.device_id = None;
    Ok(ImportedBundle {
        exported_at_unix,
        state,
    })
}

/// How an import merges into the current state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportPolicy {
    /// Bundle wins wholesale (channel, installed, history,
    /// pins/skips/hold, journal), except device id (kept) and
    /// the anti-rollback clock (max of both).
    Replace,
    /// Per app, the newer installed version wins; history and
    /// journal union; bundle pins/skips/hold/channel apply
    /// only where the current state has none set.
    MergeNewer,
    /// Only update policy travels: pins, skips, hold, channel.
    /// Installed records, history and journal stay local.
    PolicyOnly,
}

impl ImportPolicy {
    pub fn parse(name: &str) -> Option<ImportPolicy> {
        match name.trim().to_ascii_lowercase().as_str() {
            "replace" => Some(ImportPolicy::Replace),
            "merge-newer" | "merge" => Some(ImportPolicy::MergeNewer),
            "policy-only" | "policy" => Some(ImportPolicy::PolicyOnly),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ImportPolicy::Replace => "replace",
            ImportPolicy::MergeNewer => "merge-newer",
            ImportPolicy::PolicyOnly => "policy-only",
        }
    }
}

/// What an import would do, computed without applying it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportPreview {
    pub policy: Option<ImportPolicy>,
    /// Apps whose installed record would be added.
    pub installed_added: Vec<(String, Version)>,
    /// Apps whose installed record would change version.
    pub installed_changed: Vec<(String, Version, Version)>,
    /// Apps whose local installed record would be removed
    /// (Replace only).
    pub installed_removed: Vec<String>,
    pub pins_applied: usize,
    pub skips_applied: usize,
    pub hold_applied: bool,
    pub channel_from: String,
    pub channel_to: String,
    pub journal_entries_added: usize,
    /// Anti-rollback clock after import (never lower).
    pub manifest_clock_after: Option<i64>,
    pub warnings: Vec<String>,
}

impl ImportPreview {
    pub fn is_noop(&self) -> bool {
        self.installed_added.is_empty()
            && self.installed_changed.is_empty()
            && self.installed_removed.is_empty()
            && self.pins_applied == 0
            && self.skips_applied == 0
            && !self.hold_applied
            && self.channel_from == self.channel_to
            && self.journal_entries_added == 0
    }
    pub fn summary(&self) -> String {
        if self.is_noop() {
            return "import would change nothing".into();
        }
        format!(
            "{} installed added, {} changed, {} removed, {} pins, {} skips, \
             hold {}, channel {} -> {}, {} journal entries",
            self.installed_added.len(),
            self.installed_changed.len(),
            self.installed_removed.len(),
            self.pins_applied,
            self.skips_applied,
            if self.hold_applied {
                "applied"
            } else {
                "unchanged"
            },
            self.channel_from,
            self.channel_to,
            self.journal_entries_added,
        )
    }
}

/// Apply `policy`, returning the merged state. Pure: callers
/// persist with `save_state` only after the user confirms the
/// preview. The current device id always survives.
pub fn apply_import(
    current: &StoreState,
    bundle: &ImportedBundle,
    policy: ImportPolicy,
) -> StoreState {
    let incoming = &bundle.state;
    let mut out = current.clone();
    out.last_seen_manifest_epoch = max_opt(
        current.last_seen_manifest_epoch,
        incoming.last_seen_manifest_epoch,
    );
    match policy {
        ImportPolicy::Replace => {
            out.channel = incoming.channel.clone();
            out.installed = incoming.installed.clone();
            out.history = incoming.history.clone();
            out.pinned = incoming.pinned.clone();
            out.skipped = incoming.skipped.clone();
            out.hold_until_unix = incoming.hold_until_unix;
            out.journal = incoming.journal.clone();
        }
        ImportPolicy::MergeNewer => {
            for (id, version) in &incoming.installed {
                match out.installed.get(id) {
                    None => {
                        out.installed.insert(id.clone(), version.clone());
                    }
                    Some(local) if version > local => {
                        out.installed.insert(id.clone(), version.clone());
                    }
                    _ => {}
                }
            }
            for (id, history) in &incoming.history {
                merge_history(out.history.entry(id.clone()).or_default(), history);
            }
            for (id, version) in &incoming.pinned {
                out.pinned
                    .entry(id.clone())
                    .or_insert_with(|| version.clone());
            }
            for (id, version) in &incoming.skipped {
                out.skipped
                    .entry(id.clone())
                    .or_insert_with(|| version.clone());
            }
            if out.hold_until_unix.is_none() {
                out.hold_until_unix = incoming.hold_until_unix;
            }
            merge_journal(&mut out, incoming);
        }
        ImportPolicy::PolicyOnly => {
            out.channel = incoming.channel.clone();
            out.pinned = incoming.pinned.clone();
            out.skipped = incoming.skipped.clone();
            out.hold_until_unix = incoming.hold_until_unix;
        }
    }
    out.device_id = current.device_id.clone();
    out
}

/// Preview is defined as the diff of applying, so preview and
/// apply can never disagree.
pub fn preview_import(
    current: &StoreState,
    bundle: &ImportedBundle,
    policy: ImportPolicy,
) -> ImportPreview {
    let after = apply_import(current, bundle, policy);
    let mut preview = ImportPreview {
        policy: Some(policy),
        channel_from: current.channel.name().to_string(),
        channel_to: after.channel.name().to_string(),
        manifest_clock_after: after.last_seen_manifest_epoch,
        ..Default::default()
    };
    for (id, version) in &after.installed {
        match current.installed.get(id) {
            None => preview.installed_added.push((id.clone(), version.clone())),
            Some(local) if local != version => {
                preview
                    .installed_changed
                    .push((id.clone(), local.clone(), version.clone()))
            }
            _ => {}
        }
    }
    for id in current.installed.keys() {
        if !after.installed.contains_key(id) {
            preview.installed_removed.push(id.clone());
        }
    }
    preview.pins_applied = after
        .pinned
        .iter()
        .filter(|(id, v)| current.pinned.get(*id) != Some(*v))
        .count();
    preview.skips_applied = after
        .skipped
        .iter()
        .filter(|(id, v)| current.skipped.get(*id) != Some(*v))
        .count();
    preview.hold_applied = after.hold_until_unix != current.hold_until_unix;
    preview.journal_entries_added = after
        .journal
        .iter()
        .filter(|e| !current.journal.contains(e))
        .count();
    if !preview.installed_added.is_empty() || !preview.installed_changed.is_empty() {
        preview.warnings.push(
            "installed records describe versions only; run the library audit \
             to verify artifact bytes on this device"
                .into(),
        );
    }
    if bundle.state.last_seen_manifest_epoch.is_some()
        && bundle.state.last_seen_manifest_epoch < current.last_seen_manifest_epoch
    {
        preview.warnings.push(
            "bundle anti-rollback clock is older than this device's; the newer clock is kept"
                .into(),
        );
    }
    preview
}

fn max_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

fn merge_history(local: &mut VersionHistory, incoming: &VersionHistory) {
    for record in &incoming.entries {
        if !local.entries.contains(record) {
            local.entries.push(record.clone());
        }
    }
    local
        .entries
        .sort_by_key(|r| (r.installed_at_unix, r.version.raw.clone()));
    if local.entries.len() > 64 {
        let excess = local.entries.len() - 64;
        local.entries.drain(..excess);
    }
}

fn merge_journal(out: &mut StoreState, incoming: &StoreState) {
    for entry in &incoming.journal {
        if !out.journal.contains(entry) {
            out.journal.push(entry.clone());
        }
    }
    out.journal.sort_by_key(|e| e.epoch);
    if out.journal.len() > MAX_JOURNAL_ENTRIES {
        let excess = out.journal.len() - MAX_JOURNAL_ENTRIES;
        out.journal.drain(..excess);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::Channel;

    fn state_with(installed: &[(&str, &str)]) -> StoreState {
        let mut state = StoreState::default();
        for (id, version) in installed {
            state
                .installed
                .insert(id.to_string(), Version::parse(version).unwrap());
        }
        state
    }

    #[test]
    fn export_round_trips_without_device_id() {
        let mut state = state_with(&[("com.crabbyfiles.files", "1.2.0")]);
        state.channel = Channel::Beta;
        state.device_id = Some("dev-0123456789abcdef0123456789abcdef".into());
        state.last_seen_manifest_epoch = Some(1_700_000_000);
        state.pinned.insert(
            "com.crabbyfiles.files".into(),
            Version::parse("1.2.0").unwrap(),
        );
        let bundle = export_state(&state, 1_700_000_100);
        assert!(!bundle.contains("dev-0123"), "device id must not export");
        let parsed = parse_bundle(&bundle).unwrap();
        assert_eq!(parsed.exported_at_unix, 1_700_000_100);
        assert_eq!(parsed.state.device_id, None);
        assert_eq!(parsed.state.installed, state.installed);
        assert_eq!(parsed.state.channel, Channel::Beta);
        assert_eq!(parsed.state.pinned, state.pinned);
    }

    #[test]
    fn proof51_bundle_header_keys_are_unique_and_required() {
        let state = state_with(&[("com.crabbyfiles.files", "1.0.0")]);
        let bundle = export_state(&state, 42);
        let dup = bundle.replacen(
            "sha256: ",
            &format!("sha256: {}\nsha256: ", "0".repeat(64)),
            1,
        );
        assert!(parse_bundle(&dup).is_err());
        let missing = bundle.replace("exported-at-unix: 42\n", "");
        assert!(parse_bundle(&missing).is_err());
        let dup_ts = bundle.replacen(
            "exported-at-unix: 42\n",
            "exported-at-unix: 1\nexported-at-unix: 42\n",
            1,
        );
        assert!(parse_bundle(&dup_ts).is_err());
        assert!(
            parse_bundle(&bundle.replacen(BUNDLE_HEADER, " crabby-store-export v1 ", 1)).is_err()
        );
    }

    #[test]
    fn tampered_bundle_is_refused() {
        let state = state_with(&[("com.crabbyfiles.files", "1.0.0")]);
        let bundle = export_state(&state, 1).replace("1.0.0", "9.9.9");
        let e = parse_bundle(&bundle).unwrap_err();
        assert!(e.contains("checksum"), "{e}");
        assert!(parse_bundle("hello").is_err());
    }

    #[test]
    fn merge_newer_keeps_newer_local_and_clock_never_drops() {
        let mut current = state_with(&[
            ("com.crabbyfiles.files", "2.0.0"),
            ("com.crabbyfiles.notes", "1.0.0"),
        ]);
        current.last_seen_manifest_epoch = Some(200);
        current.device_id = Some("dev-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
        let mut incoming = state_with(&[
            ("com.crabbyfiles.files", "1.5.0"),
            ("com.crabbyfiles.notes", "1.1.0"),
            ("com.crabbyfiles.office", "3.0.0"),
        ]);
        incoming.last_seen_manifest_epoch = Some(100);
        let bundle = parse_bundle(&export_state(&incoming, 2)).unwrap();
        let preview = preview_import(&current, &bundle, ImportPolicy::MergeNewer);
        assert_eq!(preview.installed_added.len(), 1);
        assert_eq!(preview.installed_changed.len(), 1);
        assert_eq!(preview.manifest_clock_after, Some(200));
        assert!(preview.warnings.iter().any(|w| w.contains("anti-rollback")));
        let after = apply_import(&current, &bundle, ImportPolicy::MergeNewer);
        assert_eq!(after.installed["com.crabbyfiles.files"].raw, "2.0.0");
        assert_eq!(after.installed["com.crabbyfiles.notes"].raw, "1.1.0");
        assert_eq!(after.device_id, current.device_id);
    }

    #[test]
    fn replace_and_policy_only_semantics() {
        let current = state_with(&[("com.crabbyfiles.files", "2.0.0")]);
        let mut incoming = state_with(&[("com.crabbyfiles.notes", "1.0.0")]);
        incoming.channel = Channel::Nightly;
        incoming.skipped.insert(
            "com.crabbyfiles.notes".into(),
            Version::parse("1.1.0").unwrap(),
        );
        let bundle = parse_bundle(&export_state(&incoming, 3)).unwrap();

        let preview = preview_import(&current, &bundle, ImportPolicy::Replace);
        assert_eq!(preview.installed_removed, vec!["com.crabbyfiles.files"]);
        assert_eq!(preview.channel_to, "nightly");

        let after = apply_import(&current, &bundle, ImportPolicy::PolicyOnly);
        assert_eq!(after.installed, current.installed);
        assert_eq!(after.channel, Channel::Nightly);
        assert_eq!(after.skipped.len(), 1);
        assert_eq!(ImportPolicy::parse("merge"), Some(ImportPolicy::MergeNewer));
        assert_eq!(ImportPolicy::parse("nope"), None);
    }
}
