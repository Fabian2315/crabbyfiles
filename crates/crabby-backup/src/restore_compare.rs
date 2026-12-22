//! Backup restore-point comparison depth (Leap-45):
//! compare two recorded restore points (added/removed/
//! changed counts, size and file deltas, tag/pin state)
//! with a diff plan, over the existing snapshot diff
//! (`compare`/`diffplan`) and restore tags/pins. Shared
//! by the health dialog, the `--restore-compare` CLI and
//! the `restore_compare_plan` / `_record` agent verbs.
//!
//! Honest scope: recorded comparison model only. No
//! snapshot is read, restored or deleted; counts are
//! recorded facts. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control() || c == '|' || c == ';')
        || crate::has_invisible_format(text)
    {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL userinfo (scheme://user:pass@host) is credential-shaped.
    if let Some(pos) = lower.find("://") {
        let rest = &lower[pos + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(format!(
                "{what} carries URL credentials; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text).ok_or_else(|| format!("{what} wants a number, got {text:?}"))
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of restore_compare file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in restore_compare file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{what} {value:?} wants one of {}; refusing",
            allowed.join("|")
        ))
    }
}
fn bounded(value: u64, max: u64, what: &str) -> Result<(), String> {
    if value > max {
        Err(format!("{what} {value} over {max}; refusing"))
    } else {
        Ok(())
    }
}

pub const MAX_DAY: u64 = 1_000_000;
pub const MAX_MB: u64 = 100_000_000;
pub const MAX_FILES: u64 = 100_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreComparePoint {
    pub point: String,
    pub day: u64,
    pub size_mb: u64,
    pub files: u64,
    pub added: u64,
    pub removed: u64,
    pub changed: u64,
    pub tags: String,
    pub pinned: String,
}
impl RestoreComparePoint {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.point, "restore point", 80)?;
        bounded(self.day, MAX_DAY, "restore point day")?;
        bounded(self.size_mb, MAX_MB, "restore point size mb")?;
        bounded(self.files, MAX_FILES, "restore point files")?;
        bounded(self.added, MAX_FILES, "restore point added")?;
        bounded(self.removed, MAX_FILES, "restore point removed")?;
        bounded(self.changed, MAX_FILES, "restore point changed")?;
        if self.tags != "-" {
            valid_text(&self.tags, "restore point tags", 200)?;
            let tags: Vec<&str> = self.tags.split(',').collect();
            if tags.len() > 20 {
                return Err("restore point tags want 1..=20 non-empty tags or -; refusing".into());
            }
            // Each tag exact (proof153): a padded inner tag is
            // a second spelling, not a tag to trim into place.
            for tag in &tags {
                valid_text(tag, "restore point tag", 60)?;
            }
            for (i, t) in tags.iter().enumerate() {
                if tags[..i].contains(t) {
                    return Err(format!(
                        "restore point tag {t:?} repeats; refusing duplicate"
                    ));
                }
            }
        }
        one_of(&self.pinned, &["yes", "no"], "restore point pinned")?;
        if self.added + self.changed > self.files && self.files != 0 {
            return Err(format!(
                "restore point {:?} added+changed exceeds its file count; refusing",
                self.point
            ));
        }
        Ok(())
    }
    pub fn tag_list(&self) -> Vec<&str> {
        if self.tags == "-" {
            Vec::new()
        } else {
            self.tags.split(',').collect()
        }
    }
    /// Spec: `point|day|size-mb|files|added|removed|changed|tags|pinned`.
    pub fn parse_spec(spec: &str) -> Result<RestoreComparePoint, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 9 {
            return Err(format!("restore point spec {spec:?} wants point|day|size-mb|files|added|removed|changed|tags|pinned"));
        }
        let entry = RestoreComparePoint {
            point: parts[0].into(),
            day: num(parts[1], "restore point day")?,
            size_mb: num(parts[2], "restore point size-mb")?,
            files: num(parts[3], "restore point files")?,
            added: num(parts[4], "restore point added")?,
            removed: num(parts[5], "restore point removed")?,
            changed: num(parts[6], "restore point changed")?,
            tags: parts[7].into(),
            pinned: parts[8].into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.point,
            self.day,
            self.size_mb,
            self.files,
            self.added,
            self.removed,
            self.changed,
            self.tags,
            self.pinned
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} day {} {} MB {} file(s) +{} -{} ~{} tags {} pinned {}",
            self.point,
            self.day,
            self.size_mb,
            self.files,
            self.added,
            self.removed,
            self.changed,
            self.tags,
            self.pinned
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreCompareBook {
    pub job: String,
    /// Compared pair `from,to` (may be empty).
    pub pair: String,
    pub entries: Vec<RestoreComparePoint>,
}
impl Default for RestoreCompareBook {
    fn default() -> Self {
        RestoreCompareBook {
            job: "job".into(),
            pair: String::new(),
            entries: Vec::new(),
        }
    }
}
impl RestoreCompareBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.job, "restore compare job", 120)?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} restore points; refusing"));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.point == e.point) {
                return Err(format!(
                    "restore point {:?} is recorded twice; refusing duplicate",
                    e.point
                ));
            }
        }
        if !self.pair.is_empty() {
            let (from, to) = self
                .pair
                .split_once(',')
                .ok_or("restore compare pair wants from,to; refusing")?;
            if from == to {
                return Err("restore compare pair names the same point twice; refusing".into());
            }
            for name in [from, to] {
                if !self.entries.iter().any(|e| e.point == name) {
                    return Err(format!(
                        "restore compare point {name:?} is not recorded; refusing"
                    ));
                }
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.job.clone(), self.pair.clone()]
    }
    fn from_header(parts: Vec<String>) -> Result<RestoreCompareBook, String> {
        if parts.len() != 2 {
            return Err("restore compare book record is malformed".into());
        }
        Ok(RestoreCompareBook {
            job: parts[0].clone(),
            pair: parts[1].clone(),
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = RestoreComparePoint::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} restore points; refusing"));
        }
        if self.entries.iter().any(|e| e.point == entry.point) {
            return Err(format!(
                "restore point {:?} already recorded; refusing duplicate",
                entry.point
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Header: compared pair `from,to` (may be empty).
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<RestoreCompareBook, String> {
        let mut book = RestoreCompareBook {
            job: owner.into(),
            pair: header.into(),
            entries: Vec::new(),
        };
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one point, or `compare:<from>:<to>`,
    /// `pin:<point>:<yes|no>`, `tag:<point>:<tag>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("compare:") {
            let (from, to) = rest
                .rsplit_once(':')
                .ok_or("restore compare wants compare:<from>:<to>")?;
            let mut candidate = self.clone();
            candidate.pair = format!("{from},{to}");
            candidate.validate()?;
            *self = candidate;
            return Ok(vec![
                format!("Comparing {} to {} for job {:?}.", from, to, self.job),
                "Recorded comparison model only: no snapshot was read, restored or deleted.".into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("pin:") {
            let (point, value) = rest
                .rsplit_once(':')
                .ok_or("restore pin wants pin:<point>:<yes|no>")?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.point == point)
                .ok_or_else(|| format!("no restore point {point:?} recorded; refusing"))?;
            let mut candidate = entry.clone();
            candidate.pinned = value.into();
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Pinned state set: {line} for job {:?}.", self.job),
                "Recorded comparison model only: no snapshot was read, restored or deleted.".into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("tag:") {
            let (point, tag) = rest
                .rsplit_once(':')
                .ok_or("restore tag wants tag:<point>:<tag>")?;
            valid_text(tag, "restore point tag", 60)?;
            if tag.contains(',') {
                return Err("restore point tag holds a comma; refusing".into());
            }
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.point == point)
                .ok_or_else(|| format!("no restore point {point:?} recorded; refusing"))?;
            if entry.tag_list().contains(&tag) {
                return Err(format!(
                    "restore point {point:?} already tagged {tag:?}; refusing duplicate"
                ));
            }
            let mut candidate = entry.clone();
            candidate.tags = if candidate.tags == "-" {
                tag.into()
            } else {
                format!("{},{}", candidate.tags, tag)
            };
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Tagged {line} for job {:?}.", self.job),
                "Recorded comparison model only: no snapshot was read, restored or deleted.".into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} for job {:?}.", self.job),
            "Recorded comparison model only: no snapshot was read, restored or deleted.".into(),
        ])
    }
    fn pair_points(&self) -> Option<(&RestoreComparePoint, &RestoreComparePoint)> {
        let (from, to) = self.pair.split_once(',')?;
        Some((
            self.entries.iter().find(|e| e.point == from)?,
            self.entries.iter().find(|e| e.point == to)?,
        ))
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no restore points recorded".into());
        }
        for e in &self.entries {
            if e.tags == "-" {
                lines.push(format!("untagged: restore point {} has no tags", e.point));
            }
            if e.pinned == "no" && e.changed > 0 {
                lines.push(format!(
                    "unpinned-changed: restore point {} changed {} file(s) and is not pinned",
                    e.point, e.changed
                ));
            }
        }
        if let Some((from, to)) = self.pair_points() {
            if to.day < from.day {
                lines.push(format!(
                    "backwards-compare: {} (day {}) is older than {} (day {})",
                    to.point, to.day, from.point, from.day
                ));
            }
            if from.size_mb > 0 && to.size_mb * 2 < from.size_mb {
                lines.push(format!(
                    "size-shrink: {} is {} MB against {} at {} MB (over half smaller)",
                    to.point, to.size_mb, from.point, from.size_mb
                ));
            }
            if from.pinned == "yes" && to.pinned == "no" {
                lines.push(format!(
                    "pin-dropped: {} is pinned but {} is not",
                    from.point, to.point
                ));
            }
            if from.size_mb == to.size_mb
                && from.files == to.files
                && to.added == 0
                && to.removed == 0
                && to.changed == 0
            {
                lines.push(format!(
                    "identical-points: {} and {} record the same size, files and no changes",
                    from.point, to.point
                ));
            }
        } else if !self.entries.is_empty() {
            lines.push("no-pair: no restore-point pair is selected for comparison".into());
        }
        if lines.is_empty() {
            lines.push(format!(
                "Restore comparison audit clean: {} point(s).",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!("Restore-point diff plan for job {:?}:", self.job)];
        if let Some((from, to)) = self.pair_points() {
            let size_delta = to.size_mb as i64 - from.size_mb as i64;
            let file_delta = to.files as i64 - from.files as i64;
            lines.push(format!(
                "  {} -> {}: size {:+} MB, files {:+}, recorded +{} -{} ~{} at {}",
                from.point,
                to.point,
                size_delta,
                file_delta,
                to.added,
                to.removed,
                to.changed,
                to.point
            ));
            let only_from: Vec<&str> = from
                .tag_list()
                .into_iter()
                .filter(|t| !to.tag_list().contains(t))
                .collect();
            let only_to: Vec<&str> = to
                .tag_list()
                .into_iter()
                .filter(|t| !from.tag_list().contains(t))
                .collect();
            lines.push(format!(
                "  tags only on {}: {}; only on {}: {}; pinned {} -> {}",
                from.point,
                if only_from.is_empty() {
                    "-".into()
                } else {
                    only_from.join(",")
                },
                to.point,
                if only_to.is_empty() {
                    "-".into()
                } else {
                    only_to.join(",")
                },
                from.pinned,
                to.pinned
            ));
        } else {
            lines.push("  no pair selected; record compare:<from>:<to> to plan a diff".into());
        }
        lines.push("Plan only: no snapshot was read, restored or deleted.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "restore compare: {:?}, {} point(s), pair {:?}",
            self.job,
            self.entries.len(),
            self.pair
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.entries
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push(
            "Recorded comparison model only: no snapshot was read, restored or deleted.".into(),
        );
        lines
    }
    pub fn demo() -> RestoreCompareBook {
        RestoreCompareBook::parse_spec("Documents", "snap-a,snap-b",
            "snap-a|21000|4000|12000|0|0|0|weekly,pre-upgrade|yes;snap-b|21007|1500|11500|40|540|90|-|no")
            .expect("demo restore compare book is valid")
    }
}

impl RestoreCompareBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-restore-compare v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for entry in &self.entries {
            out.push_str(&format!("entry: {}\n", esc(&entry.spec())));
        }
        out
    }
    pub fn decode(text: &str) -> Result<RestoreCompareBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-restore-compare v1") {
            return Err("restore_compare file has an unknown header".into());
        }
        let mut book: Option<RestoreCompareBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("restore_compare file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(RestoreCompareBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("restore_compare entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "restore_compare file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("restore_compare file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const RESTORE_COMPARE_FILE: &str = "restore-compare.txt";
pub fn restore_compare_path(dir: &Path) -> PathBuf {
    dir.join(RESTORE_COMPARE_FILE)
}
pub fn load_restore_compare(dir: &Path) -> Result<Option<RestoreCompareBook>, String> {
    let path = restore_compare_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "restore_compare {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "restore_compare file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("restore_compare file {} is not UTF-8", path.display()))?;
    RestoreCompareBook::decode(&text).map(Some)
}
pub fn save_restore_compare(dir: &Path, book: &RestoreCompareBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = restore_compare_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "restore_compare {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".restore_compare.tmp-{}-{}",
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
    fn demo_audit_plan_and_steps() {
        let mut book = RestoreCompareBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("size-shrink:"), "{f}");
        assert!(f.contains("pin-dropped:"), "{f}");
        assert!(f.contains("untagged: restore point snap-b"), "{f}");
        let plan = book.plan().join("\n");
        assert!(plan.contains("size -2500 MB, files -500"), "{plan}");
        assert!(plan.contains("+40 -540 ~90"), "{plan}");
        book.apply_record("pin:snap-b:yes").unwrap();
        book.apply_record("tag:snap-b:weekly").unwrap();
        assert!(
            book.apply_record("tag:snap-b:weekly").is_err(),
            "duplicate tag"
        );
        assert!(book.apply_record("compare:snap-b:snap-b").is_err());
        assert!(book.apply_record("compare:snap-a:nope").is_err());
        book.apply_record("compare:snap-b:snap-a").unwrap();
        assert!(book.findings().join("\n").contains("backwards-compare:"));
    }
    #[test]
    fn bounds_refuse() {
        assert!(RestoreCompareBook::parse_spec("J", "", "a|1|10|5|9|0|0|-|no").is_err());
        assert!(RestoreCompareBook::parse_spec("J", "a,a", "a|1|10|5|0|0|0|-|no").is_err());
        assert!(RestoreCompareBook::parse_spec("J", "", "a|1|10|5|0|0|0|x,x|no").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = RestoreCompareBook::demo();
        assert_eq!(RestoreCompareBook::decode(&book.encode()).unwrap(), book);
        assert!(RestoreCompareBook::decode("nope\n").is_err());
        assert!(RestoreCompareBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(RestoreCompareBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-restore_compare-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_restore_compare(&dir).unwrap(), None);
        save_restore_compare(&dir, &book).unwrap();
        assert_eq!(load_restore_compare(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(restore_compare_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(restore_compare_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, restore_compare_path(&dir)).unwrap();
            assert!(load_restore_compare(&dir).is_err());
            assert!(save_restore_compare(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_restore_compare_spec_exact_no_trim_repair() {
        for bad in [
            " snap-a|21000|4000|12000|0|0|0|weekly|yes",
            "snap-a| 21000|4000|12000|0|0|0|weekly|yes",
            "snap-a|21000|4000|12000|0|0|0|weekly, pre|yes",
            "snap-a|21000|4000|12000|0|0|0|weekly| yes",
        ] {
            assert!(
                RestoreComparePoint::parse_spec(bad).is_err(),
                "spec {bad:?}"
            );
        }
        assert!(RestoreCompareBook::parse_spec(" Documents", "", "").is_err());
        assert!(RestoreCompareBook::parse_spec(
            "Documents",
            "snap-a, snap-b",
            "snap-a|21000|4000|12000|0|0|0|weekly|yes;snap-b|21007|1500|11500|40|540|90|-|no"
        )
        .is_err());
        assert!(RestoreCompareBook::parse_spec(
            "Documents",
            "",
            "snap-a|21000|4000|12000|0|0|0|weekly|yes;;snap-b|21007|1500|11500|40|540|90|-|no"
        )
        .is_err());
        let mut book = RestoreCompareBook::demo();
        assert!(book.apply_record(" compare:snap-a:snap-b").is_err());
        assert!(book.apply_record("compare: snap-a:snap-b").is_err());
        assert!(book.apply_record("pin:snap-b: yes").is_err());
        assert!(book.apply_record("tag:snap-b: weekly").is_err());
        assert!(
            RestoreComparePoint::parse_spec("snap-a|21000|4000|12000|0|0|0|weekly|yes").is_ok()
        );
    }
}
