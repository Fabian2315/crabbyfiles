//! Store update-notes diff (Leap-41): recorded release
//! notes for two versions of one app (category + text per
//! note) with an added / removed / unchanged diff,
//! category counts and security-note highlighting, shared
//! by the Store dialog, the `--update-notes-diff` CLI and
//! the `update_notes_diff_list` / `update_notes_diff_record`
//! agent verbs.
//!
//! Honest scope: recorded notes only. No server is asked,
//! no update is downloaded or installed and note text is
//! never executed or rendered as markup. Persistence is
//! strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const UPDATE_NOTES_DIFF_FILE: &str = "update-notes-diff.txt";
pub const MAX_UPDATE_NOTES_DIFF_BYTES: usize = 256 * 1024;
pub const MAX_NOTES: usize = 200;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("update notes diff {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!(
            "update notes diff {what} over {max} chars; refusing"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("update notes diff {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "update notes diff {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteCategory {
    Feature,
    Fix,
    Security,
    Performance,
    Removed,
    Other,
}

impl NoteCategory {
    pub fn parse(text: &str) -> Result<NoteCategory, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "feature" => Ok(NoteCategory::Feature),
            "fix" => Ok(NoteCategory::Fix),
            "security" => Ok(NoteCategory::Security),
            "performance" => Ok(NoteCategory::Performance),
            "removed" => Ok(NoteCategory::Removed),
            "other" => Ok(NoteCategory::Other),
            other => Err(format!(
                "note category wants feature|fix|security|performance|removed|other, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            NoteCategory::Feature => "feature",
            NoteCategory::Fix => "fix",
            NoteCategory::Security => "security",
            NoteCategory::Performance => "performance",
            NoteCategory::Removed => "removed",
            NoteCategory::Other => "other",
        }
    }
}

/// Dotted numeric version compare key; malformed refuses.
pub fn version_key(text: &str) -> Result<Vec<u64>, String> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(format!("version {text:?} wants 1-4 dotted numbers"));
    }
    let mut key = Vec::new();
    for part in parts {
        if part.is_empty()
            || !part.chars().all(|c| c.is_ascii_digit())
            || part.len() > 6
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(format!("version {text:?} wants dotted numbers"));
        }
        key.push(
            part.parse::<u64>()
                .map_err(|_| format!("version {text:?} is malformed"))?,
        );
    }
    while key.len() < 4 {
        key.push(0);
    }
    Ok(key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffNote {
    pub category: NoteCategory,
    pub text: String,
}

impl DiffNote {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.text, "note text", 300)
    }
    /// Spec: `category|text`.
    pub fn parse_spec(spec: &str) -> Result<DiffNote, String> {
        let (category, text) = spec
            .split_once('|')
            .ok_or_else(|| format!("release note spec {spec:?} wants category|text"))?;
        let note = DiffNote {
            category: NoteCategory::parse(category)?,
            text: text.trim().into(),
        };
        note.validate()?;
        Ok(note)
    }
    pub fn line(&self) -> String {
        format!("[{}] {}", self.category.key(), self.text)
    }
    fn same(&self, other: &DiffNote) -> bool {
        self.category == other.category && self.text.eq_ignore_ascii_case(&other.text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateNotesDiffBook {
    pub app_id: String,
    pub from_version: String,
    pub to_version: String,
    pub old_notes: Vec<DiffNote>,
    pub new_notes: Vec<DiffNote>,
}

impl Default for UpdateNotesDiffBook {
    fn default() -> Self {
        UpdateNotesDiffBook {
            app_id: "app".into(),
            from_version: "0.0.0".into(),
            to_version: "0.0.1".into(),
            old_notes: Vec::new(),
            new_notes: Vec::new(),
        }
    }
}

impl UpdateNotesDiffBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app_id, "app id", 120)?;
        if !self
            .app_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "update notes diff app id {:?} wants letters, digits, '-', '_' or '.'",
                self.app_id
            ));
        }
        let from = version_key(&self.from_version)?;
        let to = version_key(&self.to_version)?;
        if to <= from {
            return Err(format!("update notes diff to-version {:?} is not after from-version {:?}; refusing a backwards diff",
                self.to_version, self.from_version));
        }
        if self.old_notes.len() > MAX_NOTES || self.new_notes.len() > MAX_NOTES {
            return Err(format!("already {MAX_NOTES} notes on one side; refusing"));
        }
        for notes in [&self.old_notes, &self.new_notes] {
            let mut seen: Vec<String> = Vec::new();
            for note in notes {
                note.validate()?;
                let key = format!("{}|{}", note.category.key(), note.text.to_ascii_lowercase());
                if seen.contains(&key) {
                    return Err(format!(
                        "release note {:?} repeats on one side; refusing a duplicate",
                        note.text
                    ));
                }
                seen.push(key);
            }
        }
        Ok(())
    }

    /// Specs: notes `category|text;...` per side.
    pub fn parse_spec(
        app_id: &str,
        from_version: &str,
        to_version: &str,
        old_notes: &str,
        new_notes: &str,
    ) -> Result<UpdateNotesDiffBook, String> {
        let mut book = UpdateNotesDiffBook {
            app_id: app_id.trim().into(),
            from_version: from_version.trim().into(),
            to_version: to_version.trim().into(),
            old_notes: Vec::new(),
            new_notes: Vec::new(),
        };
        for part in old_notes.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_old(DiffNote::parse_spec(part.trim())?)?;
        }
        for part in new_notes.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_new(DiffNote::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }

    fn record_into(
        notes: &mut Vec<DiffNote>,
        note: DiffNote,
        side: &str,
    ) -> Result<String, String> {
        note.validate()?;
        if notes.len() >= MAX_NOTES {
            return Err(format!("already {MAX_NOTES} {side} notes; refusing"));
        }
        if notes.iter().any(|n| n.same(&note)) {
            return Err(format!(
                "release note {:?} is already recorded on the {side} side; refusing a duplicate",
                note.text
            ));
        }
        let line = note.line();
        notes.push(note);
        Ok(line)
    }

    pub fn record_old(&mut self, note: DiffNote) -> Result<String, String> {
        Self::record_into(&mut self.old_notes, note, "old")
    }
    pub fn record_new(&mut self, note: DiffNote) -> Result<String, String> {
        Self::record_into(&mut self.new_notes, note, "new")
    }

    /// Record one note on the new side (write path).
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let note = DiffNote::parse_spec(spec)?;
        let line = self.record_new(note)?;
        self.validate()?;
        Ok(vec![
            format!(
                "Recorded {line} for {} {} (new side).",
                self.app_id, self.to_version
            ),
            "Recorded notes only: no update was downloaded or installed.".into(),
        ])
    }

    pub fn added(&self) -> Vec<&DiffNote> {
        self.new_notes
            .iter()
            .filter(|n| !self.old_notes.iter().any(|o| o.same(n)))
            .collect()
    }
    pub fn removed(&self) -> Vec<&DiffNote> {
        self.old_notes
            .iter()
            .filter(|o| !self.new_notes.iter().any(|n| n.same(o)))
            .collect()
    }
    pub fn unchanged(&self) -> Vec<&DiffNote> {
        self.new_notes
            .iter()
            .filter(|n| self.old_notes.iter().any(|o| o.same(n)))
            .collect()
    }

    pub fn diff_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "{} {} -> {}: {} added, {} removed, {} unchanged",
            self.app_id,
            self.from_version,
            self.to_version,
            self.added().len(),
            self.removed().len(),
            self.unchanged().len()
        )];
        for note in self.added() {
            lines.push(format!(
                "+ {}{}",
                note.line(),
                if note.category == NoteCategory::Security {
                    " (security: review before updating)"
                } else {
                    ""
                }
            ));
        }
        for note in self.removed() {
            lines.push(format!("- {}", note.line()));
        }
        for note in self.unchanged() {
            lines.push(format!("= {}", note.line()));
        }
        if self.added().is_empty() && self.removed().is_empty() {
            lines.push("No note changes between the recorded versions.".into());
        }
        lines
    }

    pub fn summary(&self) -> String {
        format!(
            "update notes diff: {} {} -> {}, +{} -{} ={}",
            self.app_id,
            self.from_version,
            self.to_version,
            self.added().len(),
            self.removed().len(),
            self.unchanged().len()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(self.diff_lines().into_iter().skip(1).take(max));
        lines.push("Recorded notes only: no server was asked and no update was installed.".into());
        lines
    }

    pub fn demo() -> UpdateNotesDiffBook {
        UpdateNotesDiffBook::parse_spec("com.example.field-notes", "1.4.0", "1.5.0",
            "feature|Offline sync;fix|Crash on empty note;other|Minor polish",
            "feature|Offline sync;feature|Shared folders;security|Fix token storage on disk;fix|Faster search")
            .expect("demo update notes diff book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-update-notes-diff v1\n");
        out.push_str(&format!(
            "book: {}|{}|{}\n",
            esc(&self.app_id),
            esc(&self.from_version),
            esc(&self.to_version)
        ));
        for n in &self.old_notes {
            out.push_str(&format!("old: {}|{}\n", n.category.key(), esc(&n.text)));
        }
        for n in &self.new_notes {
            out.push_str(&format!("new: {}|{}\n", n.category.key(), esc(&n.text)));
        }
        out
    }

    pub fn decode(text: &str) -> Result<UpdateNotesDiffBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-update-notes-diff v1") {
            return Err("update notes diff file has an unknown header".into());
        }
        let mut book: Option<UpdateNotesDiffBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("update notes diff file repeats the book record".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("update notes diff record {line:?} is malformed"));
                }
                book = Some(UpdateNotesDiffBook {
                    app_id: unesc(parts[0])?,
                    from_version: unesc(parts[1])?,
                    to_version: unesc(parts[2])?,
                    old_notes: Vec::new(),
                    new_notes: Vec::new(),
                });
            } else if let Some(rest) = line
                .strip_prefix("old: ")
                .or_else(|| line.strip_prefix("new: "))
            {
                let is_old = line.starts_with("old: ");
                let book = book
                    .as_mut()
                    .ok_or("update notes diff note before the book record")?;
                let (category, text) = rest
                    .split_once('|')
                    .ok_or_else(|| format!("update notes diff record {line:?} is malformed"))?;
                let note = DiffNote {
                    category: NoteCategory::parse(category)?,
                    text: unesc(text)?,
                };
                if is_old {
                    book.record_old(note)?;
                } else {
                    book.record_new(note)?;
                }
            } else {
                return Err(format!(
                    "update notes diff file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("update notes diff file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, true)
}

pub fn update_notes_diff_path(dir: &Path) -> PathBuf {
    dir.join(UPDATE_NOTES_DIFF_FILE)
}

pub fn load_update_notes_diff(dir: &Path) -> Result<Option<UpdateNotesDiffBook>, String> {
    let path = update_notes_diff_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "update notes diff {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_UPDATE_NOTES_DIFF_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_UPDATE_NOTES_DIFF_BYTES {
        return Err(format!(
            "update notes diff file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("update notes diff file {} is not UTF-8", path.display()))?;
    UpdateNotesDiffBook::decode(&text).map(Some)
}

pub fn save_update_notes_diff(dir: &Path, book: &UpdateNotesDiffBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = update_notes_diff_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "update notes diff {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".update-notes-diff.tmp-{}-{}",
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
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_added_removed_unchanged_and_security_flag() {
        let book = UpdateNotesDiffBook::demo();
        assert_eq!(book.added().len(), 3);
        assert_eq!(book.removed().len(), 2);
        assert_eq!(book.unchanged().len(), 1);
        let diff = book.diff_lines().join("\n");
        assert!(
            diff.contains("+ [security] Fix token storage on disk (security: review"),
            "{diff}"
        );
        assert!(diff.contains("- [fix] Crash on empty note"), "{diff}");
        assert!(diff.contains("= [feature] Offline sync"), "{diff}");
    }

    #[test]
    fn backwards_versions_duplicates_and_secrets_refuse() {
        assert!(UpdateNotesDiffBook::parse_spec("a.b", "2.0", "1.0", "", "").is_err());
        assert!(UpdateNotesDiffBook::parse_spec("a.b", "1.0", "1.0", "", "").is_err());
        assert!(UpdateNotesDiffBook::parse_spec("a.b", "1.x", "2.0", "", "").is_err());
        let mut book = UpdateNotesDiffBook::demo();
        assert!(
            book.apply_record("feature|Shared folders").is_err(),
            "duplicate"
        );
        assert!(book.apply_record("feature|password=hunter2").is_err());
        assert!(book.apply_record("bogus|Something").is_err());
        book.apply_record("performance|Faster cold start").unwrap();
        assert_eq!(book.added().len(), 4);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = UpdateNotesDiffBook::demo();
        assert_eq!(UpdateNotesDiffBook::decode(&book.encode()).unwrap(), book);
        assert!(UpdateNotesDiffBook::decode("nope\n").is_err());
        assert!(UpdateNotesDiffBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-update-notes-diff-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_update_notes_diff(&dir).unwrap(), None);
        save_update_notes_diff(&dir, &book).unwrap();
        assert_eq!(load_update_notes_diff(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(update_notes_diff_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(update_notes_diff_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, update_notes_diff_path(&dir)).unwrap();
            assert!(load_update_notes_diff(&dir).is_err());
            assert!(save_update_notes_diff(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
