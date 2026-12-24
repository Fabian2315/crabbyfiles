//! Settings Leap-5 depth: change journal with undo/redo, diff
//! against a baseline, and redacted export.
//!
//! Settings modules validate and persist values; profiles and
//! bundles snapshot them. What was missing is the history in
//! between: what changed, when, from what to what, and how to
//! undo it. This journal records key/value transitions as
//! opaque strings (the owning settings module re-validates on
//! apply, so a crafted journal cannot smuggle an invalid value
//! past validation). Sensitive keys are redacted in export and
//! their values are never journaled at all: a change to a
//! sensitive key records only that it changed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const MAX_JOURNAL: usize = 1024;
pub const REDACTED: &str = "<redacted>";

fn clean_key(key: &str) -> Option<String> {
    let key = key.trim();
    let ok = (1..=128).contains(&key.len())
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    ok.then(|| key.to_string())
}
fn clean_value(v: &str) -> Option<String> {
    // Bidi/zero-width format chars are refused like control
    // chars: a journaled value is rendered in undo labels,
    // where they would reorder/hide what undo restores.
    let ok = v.chars().count() <= 512
        && !v
            .chars()
            .any(|c| c.is_control() || crate::settings_bundle::is_bidi_or_zero_width(c));
    ok.then(|| v.to_string())
}
fn esc(s: &str) -> String {
    if s == "-" {
        return "%2D".into();
    }
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(s: &str) -> String {
    s.replace("%2D", "-")
        .replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

/// Keys whose values must never be journaled or exported.
/// Delegates to the settings-bundle list so journal, export and
/// import all redact exactly the same keys.
pub fn is_sensitive_key(key: &str) -> bool {
    crate::settings_bundle::is_sensitive_key(key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeSource {
    User,
    ProfileApply,
    Import,
    Undo,
    Redo,
    Agent,
    Reset,
}
impl ChangeSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeSource::User => "user",
            ChangeSource::ProfileApply => "profile",
            ChangeSource::Import => "import",
            ChangeSource::Undo => "undo",
            ChangeSource::Redo => "redo",
            ChangeSource::Agent => "agent",
            ChangeSource::Reset => "reset",
        }
    }
    pub fn parse(s: &str) -> Option<ChangeSource> {
        match s {
            "user" => Some(ChangeSource::User),
            "profile" => Some(ChangeSource::ProfileApply),
            "import" => Some(ChangeSource::Import),
            "undo" => Some(ChangeSource::Undo),
            "redo" => Some(ChangeSource::Redo),
            "agent" => Some(ChangeSource::Agent),
            "reset" => Some(ChangeSource::Reset),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub key: String,
    /// None = key was unset / removed, or value withheld
    /// (sensitive key; see `redacted`).
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub source: ChangeSource,
    pub redacted: bool,
}

impl ChangeEntry {
    pub fn describe(&self) -> String {
        if self.redacted {
            return format!("{} changed (value hidden)", self.key);
        }
        match (&self.old_value, &self.new_value) {
            (Some(o), Some(n)) => format!("{}: {o} -> {n}", self.key),
            (None, Some(n)) => format!("{} set to {n}", self.key),
            (Some(o), None) => format!("{} cleared (was {o})", self.key),
            (None, None) => format!("{} touched", self.key),
        }
    }
}

/// One key's difference between two snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDiff {
    pub key: String,
    pub baseline: Option<String>,
    pub current: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettingsJournal {
    entries: Vec<ChangeEntry>,
    /// Entries after this index are the redo tail.
    cursor: usize,
    next_seq: u64,
}

impl Default for SettingsJournal {
    fn default() -> Self {
        // Must agree with `new()`: a derived default had
        // next_seq 0, so the first change recorded into a
        // missing/corrupt journal (load_from's default) got
        // seq 0 and was dropped as hostile on reload.
        SettingsJournal::new()
    }
}

impl SettingsJournal {
    pub fn new() -> Self {
        SettingsJournal {
            entries: Vec::new(),
            cursor: 0,
            next_seq: 1,
        }
    }
    pub fn entries(&self) -> &[ChangeEntry] {
        &self.entries[..self.cursor]
    }
    pub fn len(&self) -> usize {
        self.cursor
    }
    pub fn is_empty(&self) -> bool {
        self.cursor == 0
    }
    pub fn can_undo(&self) -> bool {
        self.cursor > 0
    }
    pub fn can_redo(&self) -> bool {
        self.cursor < self.entries.len()
    }

    /// Record a change. No-op changes (old == new) and invalid
    /// keys/values are refused. Recording truncates the redo
    /// tail, like every editor. Sensitive values are dropped.
    pub fn record(
        &mut self,
        key: &str,
        old: Option<&str>,
        new: Option<&str>,
        source: ChangeSource,
        at_unix: i64,
    ) -> Result<u64, String> {
        let key = clean_key(key).ok_or("invalid settings key")?;
        let old = match old {
            None => None,
            Some(v) => Some(clean_value(v).ok_or("invalid old value")?),
        };
        let new = match new {
            None => None,
            Some(v) => Some(clean_value(v).ok_or("invalid new value")?),
        };
        if old == new {
            return Err("no change to record".into());
        }
        // Credentialed URL values are never journaled, even
        // under a non-sensitive key (proxy URLs): the journal
        // and its undo labels must not carry the secret.
        let redacted = is_sensitive_key(&key)
            || old
                .as_deref()
                .is_some_and(crate::settings_bundle::value_has_url_credentials)
            || new
                .as_deref()
                .is_some_and(crate::settings_bundle::value_has_url_credentials);
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or("settings journal sequence exhausted")?;
        self.entries.truncate(self.cursor);
        self.next_seq = next_seq;
        self.entries.push(ChangeEntry {
            seq,
            at_unix,
            key,
            old_value: if redacted { None } else { old },
            new_value: if redacted { None } else { new },
            source,
            redacted,
        });
        self.cursor = self.entries.len();
        if self.entries.len() > MAX_JOURNAL {
            let excess = self.entries.len() - MAX_JOURNAL;
            self.entries.drain(..excess);
            self.cursor -= excess;
        }
        Ok(seq)
    }

    /// Record a marker for a bulk change (reset/import/profile)
    /// whose individual values are not journaled: always
    /// redacted, so undo/redo skip it instead of trying to set
    /// a marker id and blocking earlier entries.
    pub fn record_marker(
        &mut self,
        key: &str,
        source: ChangeSource,
        at_unix: i64,
    ) -> Result<u64, String> {
        let key = clean_key(key).ok_or("invalid settings key")?;
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or("settings journal sequence exhausted")?;
        self.entries.truncate(self.cursor);
        self.next_seq = next_seq;
        self.entries.push(ChangeEntry {
            seq,
            at_unix,
            key,
            old_value: None,
            new_value: None,
            source,
            redacted: true,
        });
        self.cursor = self.entries.len();
        if self.entries.len() > MAX_JOURNAL {
            let excess = self.entries.len() - MAX_JOURNAL;
            self.entries.drain(..excess);
            self.cursor -= excess;
        }
        Ok(seq)
    }

    /// Undo the latest change: returns (key, value to restore).
    /// Redacted entries cannot be undone (the value was never
    /// stored) and are skipped over, reported as None for that
    /// step so the caller can say so honestly.
    pub fn undo(&mut self) -> Option<(String, Option<String>)> {
        while self.cursor > 0 {
            self.cursor -= 1;
            let e = &self.entries[self.cursor];
            if !e.redacted {
                return Some((e.key.clone(), e.old_value.clone()));
            }
        }
        None
    }

    pub fn redo(&mut self) -> Option<(String, Option<String>)> {
        while self.cursor < self.entries.len() {
            let e = self.entries[self.cursor].clone();
            self.cursor += 1;
            if !e.redacted {
                return Some((e.key, e.new_value));
            }
        }
        None
    }

    /// True when an undo step would actually restore a value
    /// (a journal of only redacted entries cannot undo, and the
    /// GUI button must say so instead of offering a dead click).
    pub fn can_undo_change(&self) -> bool {
        self.entries[..self.cursor].iter().any(|e| !e.redacted)
    }
    pub fn can_redo_change(&self) -> bool {
        self.entries[self.cursor..].iter().any(|e| !e.redacted)
    }
    /// The entry the next undo/redo would restore (redacted
    /// entries are skipped), for button subtitles.
    pub fn next_undo_entry(&self) -> Option<&ChangeEntry> {
        self.entries[..self.cursor]
            .iter()
            .rev()
            .find(|e| !e.redacted)
    }

    /// The entry `undo` would restore, without moving the
    /// cursor (redacted entries are skipped exactly as undo
    /// skips them, so a status label can never promise a
    /// restore undo would not perform, or name a hidden
    /// value). Alias of [`Self::next_undo_entry`].
    pub fn peek_undo(&self) -> Option<&ChangeEntry> {
        self.next_undo_entry()
    }

    /// The entry `redo` would re-apply, without moving the
    /// cursor; same redacted-skip rule as `redo`.
    /// Alias of [`Self::next_redo_entry`].
    pub fn peek_redo(&self) -> Option<&ChangeEntry> {
        self.next_redo_entry()
    }
    pub fn next_redo_entry(&self) -> Option<&ChangeEntry> {
        self.entries[self.cursor..].iter().find(|e| !e.redacted)
    }
    /// Redacted entries an undo/redo step would skip over.
    pub fn skipped_redacted(&self, undo: bool) -> usize {
        if undo {
            self.entries[..self.cursor]
                .iter()
                .rev()
                .take_while(|e| e.redacted)
                .count()
        } else {
            self.entries[self.cursor..]
                .iter()
                .take_while(|e| e.redacted)
                .count()
        }
    }

    /// History for one key, newest first.
    pub fn history_for(&self, key: &str) -> Vec<&ChangeEntry> {
        self.entries()
            .iter()
            .rev()
            .filter(|e| e.key == key)
            .collect()
    }

    /// Changes since a timestamp (exclusive), oldest first, for
    /// a "what changed today" view.
    pub fn since(&self, after_unix: i64) -> Vec<&ChangeEntry> {
        self.entries()
            .iter()
            .filter(|e| e.at_unix > after_unix)
            .collect()
    }

    /// Keys changed most often, for surfacing frequently-tweaked
    /// settings. Ties break alphabetically.
    pub fn most_changed(&self, limit: usize) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for e in self.entries() {
            *counts.entry(e.key.as_str()).or_default() += 1;
        }
        let mut v: Vec<(String, usize)> = counts
            .into_iter()
            .map(|(k, c)| (k.to_string(), c))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(limit);
        v
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("crabby-settings-journal\t1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "entry\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.seq,
                e.at_unix,
                esc(&e.key),
                e.old_value
                    .as_deref()
                    .map(esc)
                    .unwrap_or_else(|| "-".into()),
                e.new_value
                    .as_deref()
                    .map(esc)
                    .unwrap_or_else(|| "-".into()),
                e.source.as_str(),
                e.redacted as u8,
            ));
        }
        out.push_str(&format!("cursor\t{}\n", self.cursor));
        out
    }

    pub fn from_text(text: &str) -> SettingsJournal {
        let mut j = SettingsJournal::new();
        let mut cursor = None;
        // Header is mandatory (proof21): a foreign/headerless
        // file is not our journal, however entry-shaped.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-settings-journal\t1") {
            return j;
        }
        for line in lines.take(MAX_JOURNAL + 64) {
            // The cursor line is written last; anything after
            // it is appended forgery. A second cursor must not
            // flip applied/undone state, and an entry after
            // the cursor must not become a redoable change
            // nobody undid.
            if cursor.is_some() {
                break;
            }
            let p: Vec<&str> = line.split('\t').collect();
            match p.as_slice() {
                ["entry", seq, at, key, old, new, source, redacted] => {
                    let parsed = (
                        seq.parse::<u64>(),
                        at.parse::<i64>(),
                        clean_key(&unesc(key)),
                        ChangeSource::parse(source),
                    );
                    if let (Ok(seq), Ok(at), Some(key), Some(source)) = parsed {
                        // Hostile-file honesty: a planted journal
                        // must not be able to (a) reuse or reorder
                        // sequence numbers, (b) smuggle a value
                        // that fails validation in as "unset"
                        // (undo would then clear a key the entry
                        // never cleared), or (c) record a no-op
                        // transition `record` would have refused.
                        // Such lines are dropped whole, never
                        // repaired into a different change.
                        let seq_ok = seq > 0
                            && j.entries
                                .last()
                                .map(|e: &ChangeEntry| seq > e.seq)
                                .unwrap_or(true);
                        let flag_ok = matches!(*redacted, "0" | "1");
                        let redacted = *redacted == "1"
                            || is_sensitive_key(&key)
                            || crate::settings_bundle::value_has_url_credentials(&unesc(old))
                            || crate::settings_bundle::value_has_url_credentials(&unesc(new));
                        // Outer None = invalid present value;
                        // inner None = genuinely unset (or
                        // withheld for a redacted entry).
                        let val = |v: &str| -> Option<Option<String>> {
                            if redacted || v == "-" {
                                Some(None)
                            } else {
                                clean_value(&unesc(v)).map(Some)
                            }
                        };
                        if seq_ok && flag_ok && j.entries.len() < MAX_JOURNAL {
                            if let (Some(old_value), Some(new_value)) = (val(old), val(new)) {
                                if redacted || old_value != new_value {
                                    j.next_seq = j.next_seq.max(seq.saturating_add(1));
                                    j.entries.push(ChangeEntry {
                                        seq,
                                        at_unix: at,
                                        key,
                                        old_value,
                                        new_value,
                                        source,
                                        redacted,
                                    });
                                }
                            }
                        }
                    }
                }
                ["cursor", v] => cursor = v.parse::<usize>().ok(),
                _ => {}
            }
        }
        j.cursor = cursor.unwrap_or(j.entries.len()).min(j.entries.len());
        j
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        // Unique create_new temp + rename, owner-only on Unix:
        // a predictable temp name would let a pre-planted
        // symlink redirect the truncate onto another file, and
        // the journal names every changed key.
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
            f.write_all(self.to_text().as_bytes())?;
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
    pub fn load_from(path: &Path) -> SettingsJournal {
        // Bounded: MAX_JOURNAL entries of capped fields fit in
        // ~1 MiB; a planted oversized file is refused whole
        // rather than slurped.
        use std::io::Read;
        const MAX_JOURNAL_BYTES: u64 = 2 * 1024 * 1024;
        // Regular files only: a planted FIFO/device at the
        // journal path must not block the Settings/Search
        // status read forever.
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() && m.len() <= MAX_JOURNAL_BYTES => {}
            _ => return SettingsJournal::default(),
        }
        let Ok(mut f) = std::fs::File::open(path) else {
            return SettingsJournal::default();
        };
        let mut buf = Vec::new();
        if f.by_ref()
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() as u64 > MAX_JOURNAL_BYTES
        {
            return SettingsJournal::default();
        }
        String::from_utf8(buf)
            .map(|t| SettingsJournal::from_text(&t))
            .unwrap_or_default()
    }
}

pub fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings-journal.txt")
}

/// Outcome of one shared undo/redo step (GUI buttons, agent
/// verbs and the CLI all run this, so they cannot drift).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalStep {
    Applied {
        id: String,
        value: Option<String>,
        status: String,
        skipped_redacted: usize,
    },
    Nothing {
        skipped_redacted: usize,
    },
}

/// Run one undo (`undo=true`) or redo step: move the cursor
/// past any redacted entries (skipped, counted, never guessed),
/// then hand the (id, value) to `apply`, which must re-validate
/// through the settings set path. On refusal the cursor is
/// restored exactly (including the skipped redacted entries),
/// so journal state stays honest. The caller persists the
/// journal and the settings after `Applied`.
pub fn apply_journal_step(
    journal: &mut SettingsJournal,
    undo: bool,
    apply: impl FnOnce(&str, &str) -> Result<String, String>,
) -> Result<JournalStep, String> {
    let saved_cursor = journal.cursor;
    let skipped = journal.skipped_redacted(undo);
    let step = if undo { journal.undo() } else { journal.redo() };
    let Some((id, value)) = step else {
        // Nothing restorable: the cursor walked over redacted
        // entries only; restore it so history display and
        // can-undo state do not silently change.
        let skipped = if undo {
            saved_cursor
        } else {
            journal.entries.len() - saved_cursor
        };
        journal.cursor = saved_cursor;
        return Ok(JournalStep::Nothing {
            skipped_redacted: skipped,
        });
    };
    match apply(&id, value.as_deref().unwrap_or("")) {
        Ok(status) => Ok(JournalStep::Applied {
            id,
            value,
            status,
            skipped_redacted: skipped,
        }),
        Err(e) => {
            journal.cursor = saved_cursor;
            Err(e)
        }
    }
}

/// Diff two snapshots (baseline vs current), sorted by key.
/// Sensitive keys report presence only, never values.
pub fn diff_snapshots(
    baseline: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<KeyDiff> {
    let keys: std::collections::BTreeSet<&String> = baseline.keys().chain(current.keys()).collect();
    keys.into_iter()
        .filter_map(|k| {
            let (b, c) = (baseline.get(k), current.get(k));
            if b == c {
                return None;
            }
            let redacted = is_sensitive_key(k)
                || b.is_some_and(|v| crate::settings_bundle::value_has_url_credentials(v))
                || c.is_some_and(|v| crate::settings_bundle::value_has_url_credentials(v));
            Some(KeyDiff {
                key: k.clone(),
                baseline: if redacted {
                    b.map(|_| REDACTED.to_string())
                } else {
                    b.cloned()
                },
                current: if redacted {
                    c.map(|_| REDACTED.to_string())
                } else {
                    c.cloned()
                },
            })
        })
        .collect()
}

/// Export a snapshot as `key=value` lines for sharing/support,
/// with sensitive values redacted. Keys are validated; anything
/// malformed is dropped rather than exported raw.
pub fn export_redacted(snapshot: &BTreeMap<String, String>) -> String {
    let mut out = String::from("# CrabbyFiles settings export (sensitive values redacted)\n");
    for (k, v) in snapshot {
        if clean_key(k).is_none() || clean_value(v).is_none() {
            continue;
        }
        if is_sensitive_key(k) || crate::settings_bundle::value_has_url_credentials(v) {
            out.push_str(&format!("{k}={REDACTED}\n"));
        } else {
            out.push_str(&format!("{k}={v}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_undo_redo_and_tail_truncation() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("light"), Some("dark"), ChangeSource::User, 10)
            .unwrap();
        j.record("theme", Some("dark"), Some("glass"), ChangeSource::User, 20)
            .unwrap();
        assert!(j
            .record(
                "theme",
                Some("glass"),
                Some("glass"),
                ChangeSource::User,
                21
            )
            .is_err());
        assert!(j
            .record("bad key!", None, Some("x"), ChangeSource::User, 21)
            .is_err());
        assert_eq!(j.undo(), Some(("theme".into(), Some("dark".into()))));
        assert!(j.can_redo());
        assert_eq!(j.redo(), Some(("theme".into(), Some("glass".into()))));
        j.undo();
        // New change truncates the redo tail.
        j.record("accent", None, Some("blue"), ChangeSource::User, 30)
            .unwrap();
        assert!(!j.can_redo());
        assert_eq!(j.len(), 2);
        assert_eq!(j.history_for("theme").len(), 1);
    }

    #[test]
    fn sensitive_values_never_stored_or_exported() {
        let mut j = SettingsJournal::new();
        j.record(
            "account.password",
            Some("hunter2"),
            Some("correct horse"),
            ChangeSource::User,
            1,
        )
        .unwrap();
        let text = j.to_text();
        assert!(!text.contains("hunter2") && !text.contains("correct horse"));
        assert_eq!(
            j.entries()[0].describe(),
            "account.password changed (value hidden)"
        );
        assert_eq!(j.undo(), None, "redacted change cannot be undone");
        let snap: BTreeMap<String, String> = [
            ("theme".into(), "dark".into()),
            ("sync.token".into(), "abc123".into()),
        ]
        .into_iter()
        .collect();
        let export = export_redacted(&snap);
        assert!(export.contains("theme=dark"));
        assert!(!export.contains("abc123"));
        assert!(export.contains(REDACTED));
    }

    #[test]
    fn diff_and_most_changed_and_since() {
        let base: BTreeMap<String, String> = [("a".into(), "1".into()), ("b".into(), "2".into())]
            .into_iter()
            .collect();
        let cur: BTreeMap<String, String> = [("a".into(), "9".into()), ("c".into(), "3".into())]
            .into_iter()
            .collect();
        let diff = diff_snapshots(&base, &cur);
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0].key, "a");
        assert_eq!(diff[1].current, None);
        let mut j = SettingsJournal::new();
        for t in 0..3 {
            j.record("theme", Some("a"), Some("b"), ChangeSource::User, t)
                .unwrap();
        }
        j.record("accent", None, Some("red"), ChangeSource::User, 99)
            .unwrap();
        assert_eq!(j.most_changed(1), vec![("theme".to_string(), 3)]);
        assert_eq!(j.since(2).len(), 1);
    }

    #[test]
    fn persistence_roundtrip_with_cursor_and_corrupt() {
        let mut j = SettingsJournal::new();
        j.record(
            "theme",
            Some("light"),
            Some("dark"),
            ChangeSource::ProfileApply,
            5,
        )
        .unwrap();
        j.record("volume", Some("50"), None, ChangeSource::Reset, 6)
            .unwrap();
        j.undo();
        let back = SettingsJournal::from_text(&j.to_text());
        assert_eq!(back, j);
        assert!(back.can_redo());
        // Corrupt lines skipped; a sensitive key smuggled with a
        // value in the file is re-redacted on load.
        let corrupt = "crabby-settings-journal\t1\nentry\t1\t5\taccount.pin\t1234\t5678\tuser\t0\ngarbage\ncursor\t99\n";
        let loaded = SettingsJournal::from_text(corrupt);
        assert_eq!(loaded.len(), 1);
        assert!(loaded.entries()[0].redacted);
        assert_eq!(loaded.entries()[0].old_value, None);
    }

    #[test]
    fn hostile_journal_lines_dropped_not_repaired() {
        // Invalid present value must not become "unset"
        // (undo would clear a key never cleared); duplicate/
        // reordered/zero seq, bad redacted flag and no-op
        // transitions are dropped whole.
        let text = "\
crabby-settings-journal\t1\n\
entry\t1\t5\ttheme\tlight\tdark\tuser\t0\n\
entry\t1\t6\ttheme\tdark\tglass\tuser\t0\n\
entry\t0\t7\taccent\t-\tblue\tuser\t0\n\
entry\t2\t8\taccent\t-\tbad%09value\tuser\t0\n\
entry\t3\t9\taccent\tblue\tblue\tuser\t0\n\
entry\t4\t10\taccent\t-\tblue\tuser\tyes\n\
entry\t5\t11\taccent\t-\tblue\tuser\t0\n\
cursor\t2\n";
        let j = SettingsJournal::from_text(text);
        assert_eq!(j.len(), 2);
        assert_eq!(j.entries()[0].key, "theme");
        assert_eq!(j.entries()[1].seq, 5);
        assert_eq!(j.entries()[1].new_value.as_deref(), Some("blue"));
    }

    #[test]
    fn peek_matches_undo_redo_without_moving_cursor() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("light"), Some("dark"), ChangeSource::User, 1)
            .unwrap();
        j.record(
            "account.password",
            Some("a"),
            Some("b"),
            ChangeSource::User,
            2,
        )
        .unwrap();
        // Peek skips the redacted tail exactly like undo.
        assert_eq!(j.peek_undo().map(|e| e.key.as_str()), Some("theme"));
        assert_eq!(j.len(), 2, "peek must not move the cursor");
        assert_eq!(j.undo(), Some(("theme".into(), Some("light".into()))));
        assert_eq!(j.peek_redo().map(|e| e.key.as_str()), Some("theme"));
        assert_eq!(j.redo(), Some(("theme".into(), Some("dark".into()))));
        assert_eq!(j.peek_redo(), None, "redacted tail is not redoable");
    }

    #[test]
    fn journal_step_skips_redacted_and_restores_cursor_on_refusal() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("dark"), Some("glass"), ChangeSource::User, 1)
            .unwrap();
        j.record(
            "account.password",
            Some("old-secret"),
            Some("new-secret"),
            ChangeSource::User,
            2,
        )
        .unwrap();
        assert!(j.can_undo_change());
        assert_eq!(j.next_undo_entry().unwrap().key, "theme");
        assert_eq!(j.skipped_redacted(true), 1);
        let before = j.clone();
        let err = apply_journal_step(&mut j, true, |_, _| Err("refused".to_string()));
        assert_eq!(err.unwrap_err(), "refused");
        assert_eq!(j, before);
        let step = apply_journal_step(&mut j, true, |id, v| Ok(format!("{id}={v}"))).unwrap();
        match step {
            JournalStep::Applied {
                id,
                value,
                skipped_redacted,
                ..
            } => {
                assert_eq!(id, "theme");
                assert_eq!(value.as_deref(), Some("dark"));
                assert_eq!(skipped_redacted, 1);
            }
            other => panic!("expected Applied, got {other:?}"),
        }
        assert!(!j.can_undo_change());
        assert!(j.can_redo_change());
        assert!(matches!(
            apply_journal_step(&mut j, false, |_, _| Ok("ok".into())).unwrap(),
            JournalStep::Applied { .. }
        ));
        assert!(matches!(
            apply_journal_step(&mut j, false, |_, _| Ok("ok".into())).unwrap(),
            JournalStep::Nothing { .. }
        ));
        let mut only = SettingsJournal::new();
        only.record(
            "account.password",
            Some("a"),
            Some("b"),
            ChangeSource::User,
            3,
        )
        .unwrap();
        let before = only.clone();
        match apply_journal_step(&mut only, true, |_, _| Ok("ok".into())).unwrap() {
            JournalStep::Nothing { skipped_redacted } => assert_eq!(skipped_redacted, 1),
            other => panic!("expected Nothing, got {other:?}"),
        }
        assert_eq!(only, before);
        assert!(!only.can_undo_change());
    }

    #[test]
    fn proof4_default_journal_first_record_survives_reload() {
        // load_from returns default for a missing file; the
        // first change recorded into it must not get seq 0
        // (which from_text then drops as hostile).
        let mut j = SettingsJournal::default();
        let seq = j
            .record("theme", Some("light"), Some("dark"), ChangeSource::User, 1)
            .unwrap();
        assert!(seq > 0);
        let back = SettingsJournal::from_text(&j.to_text());
        assert_eq!(back.len(), 1);
        assert_eq!(back.peek_undo().map(|e| e.key.as_str()), Some("theme"));
    }

    #[test]
    fn proof4_seq_exhaustion_never_panics_or_duplicates() {
        let text = format!(
            "crabby-settings-journal\t1\nentry\t{}\t5\ttheme\tlight\tdark\tuser\t0\ncursor\t1\n",
            u64::MAX - 1
        );
        let mut j = SettingsJournal::from_text(&text);
        // Recording past the seq space is refused, not a
        // debug panic / release wrap to a duplicate seq.
        assert!(j
            .record("accent", None, Some("blue"), ChangeSource::User, 6)
            .is_err());
        assert!(j.record_marker("bulk", ChangeSource::Import, 6).is_err());
        assert_eq!(j.len(), 1);
    }

    #[test]
    fn proof4_appended_cursor_or_entry_cannot_flip_undo() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("light"), Some("dark"), ChangeSource::User, 1)
            .unwrap();
        j.undo();
        let mut text = j.to_text();
        // Appended second cursor must not resurrect the
        // undone entry as applied (first cursor wins).
        text.push_str("cursor\t1\n");
        let back = SettingsJournal::from_text(&text);
        assert_eq!(back.len(), 0);
        assert!(back.can_redo_change());
        // An entry planted after the cursor line must not
        // become a redoable change nobody undid.
        let mut text2 = j.to_text();
        text2.push_str("entry\t99\t2\taccent\t-\tblue\tuser\t0\n");
        let mut back2 = SettingsJournal::from_text(&text2);
        assert_eq!(
            back2.redo(),
            Some(("theme".into(), Some("dark".into()))),
            "only the genuinely undone entry redoes"
        );
        assert_eq!(back2.redo(), None);
    }

    #[test]
    fn proof4_bidi_values_refused() {
        let mut j = SettingsJournal::new();
        assert!(j
            .record(
                "theme",
                Some("light"),
                Some("dark\u{202e}evil"),
                ChangeSource::User,
                1
            )
            .is_err());
        let text = "entry\t1\t5\ttheme\tlight\tdark\u{202e}evil\tuser\t0\ncursor\t1\n";
        assert_eq!(SettingsJournal::from_text(text).len(), 0);
    }

    #[test]
    fn proof4_url_credential_values_never_journaled_or_exported() {
        let mut j = SettingsJournal::new();
        j.record(
            "network.proxy",
            Some("http://user:oldpass@host"),
            Some("http://user:newpass@host"),
            ChangeSource::User,
            1,
        )
        .unwrap();
        let text = j.to_text();
        assert!(
            !text.contains("oldpass") && !text.contains("newpass"),
            "{text}"
        );
        assert!(j.entries()[0].redacted);
        assert_eq!(j.undo(), None);
        // A planted journal line carrying credentials is
        // re-redacted on load.
        let planted =
            "crabby-settings-journal\t1\nentry\t1\t5\tnetwork.proxy\thttp://user:pass@host\tdirect\tuser\t0\ncursor\t1\n";
        let loaded = SettingsJournal::from_text(planted);
        assert!(loaded.entries()[0].redacted);
        assert_eq!(loaded.entries()[0].old_value, None);
        // Snapshot diff/export redact credentialed values too.
        let snap: BTreeMap<String, String> =
            [("network.proxy".into(), "http://user:pass@host".into())]
                .into_iter()
                .collect();
        assert!(!export_redacted(&snap).contains("pass@host"));
        let diff = diff_snapshots(&BTreeMap::new(), &snap);
        assert_eq!(diff[0].current.as_deref(), Some(REDACTED));
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_journal_without_header_is_not_a_journal() {
        let j = SettingsJournal::from_text("entry\t1\t100\ta.b\told\tnew\tuser\t0\ncursor\t1\n");
        assert!(
            j.is_empty() && !j.can_undo(),
            "headerless text loaded as journal"
        );
        let j2 = SettingsJournal::from_text(
            "foreign\t9\nentry\t1\t100\ta.b\told\tnew\tuser\t0\ncursor\t1\n",
        );
        assert!(j2.is_empty(), "foreign-header text loaded as journal");
    }
}
