//! Restore-point tagging and pinning (Leap-42): recorded
//! restore points with tags, pin state and a retention
//! plan (pinned points never expire in the model), shared
//! by the health dialog, the `--restore-tags` CLI and the
//! `restore_tags_plan` / `_record` agent verbs.
//!
//! Honest scope: a point whose id is a real snapshot id
//! of the job and is pinned is enforced by the retention
//! executor (`crate::apply_retention` never prunes it and
//! refuses fail-closed when this book is unreadable).
//! Pinning creates/deletes no snapshot; expiry of
//! unpinned points stays with the retention policy, and
//! the retention plan here still only names candidates.
//! Persistence is strict atomic owner-only
//! (0600); symlink / corrupt / oversized files are
//! refused and bounds refuse rather than clamp.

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
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("{what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text).ok_or_else(|| format!("{what} wants a number, got {text:?}"))
}
pub const RESTORE_TAGS_FILE: &str = "restore-tags.txt";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorePoint {
    pub point: String,
    pub day: u64,
    pub size_mb: u64,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub note: String,
}
impl RestorePoint {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.point, "restore point id", 80)?;
        if self.point.contains(char::is_whitespace) {
            return Err(format!(
                "restore point id {:?} holds whitespace; refusing",
                self.point
            ));
        }
        if self.size_mb > 10_000_000 {
            return Err("restore point size over 10000000 MB; refusing".into());
        }
        if self.tags.len() > 16 {
            return Err("restore point over 16 tags; refusing".into());
        }
        for tag in &self.tags {
            valid_text(tag, "restore point tag", 40)?;
            if tag.contains(char::is_whitespace) {
                return Err(format!(
                    "restore point tag {tag:?} holds whitespace; refusing"
                ));
            }
        }
        let mut seen: Vec<String> = self.tags.iter().map(|t| t.to_ascii_lowercase()).collect();
        seen.sort();
        seen.dedup();
        if seen.len() != self.tags.len() {
            return Err(format!(
                "restore point {:?} repeats a tag; refusing",
                self.point
            ));
        }
        if !self.note.is_empty() {
            valid_text(&self.note, "restore point note", 160)?;
        }
        Ok(())
    }
    /// Spec: `point|day|size-mb|tag,tag|pinned|note`
    /// (tags `-` for none, pinned 0|1, note may be `-`).
    pub fn parse_spec(spec: &str) -> Result<RestorePoint, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 6 {
            return Err(format!(
                "restore point spec {spec:?} wants point|day|size-mb|tags|pinned|note"
            ));
        }
        // Exact grammar (proof153): no trim repair; pinned is
        // the writer/decode 0|1 only and '-' is the only
        // none spelling for tags/note.
        let point = RestorePoint {
            point: p[0].into(),
            day: num(p[1], "restore point day")?,
            size_mb: num(p[2], "restore point size")?,
            tags: if p[3] == "-" {
                Vec::new()
            } else {
                p[3].split(',').map(str::to_string).collect()
            },
            pinned: match p[4] {
                "1" => true,
                "0" => false,
                other => {
                    return Err(format!(
                        "restore point pinned {other:?} wants 0|1; refusing"
                    ))
                }
            },
            note: match p[5] {
                "-" => String::new(),
                "" => return Err(format!("restore point spec {spec:?} wants a note or -")),
                other => other.into(),
            },
        };
        point.validate()?;
        Ok(point)
    }
    pub fn line(&self) -> String {
        format!(
            "point {:?} day {} {} MB tags [{}] {}{}",
            self.point,
            self.day,
            self.size_mb,
            if self.tags.is_empty() {
                "none".into()
            } else {
                self.tags.join(", ")
            },
            if self.pinned { "pinned" } else { "unpinned" },
            if self.note.is_empty() {
                String::new()
            } else {
                format!(" - {}", self.note)
            }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreTagsBook {
    pub points: Vec<RestorePoint>,
}
impl RestoreTagsBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.points.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} restore points; refusing"));
        }
        for (i, point) in self.points.iter().enumerate() {
            point.validate()?;
            if self.points[..i].iter().any(|p| p.point == point.point) {
                return Err(format!(
                    "restore point {:?} is recorded twice; refusing",
                    point.point
                ));
            }
        }
        Ok(())
    }
    pub fn parse_spec(entries: &str) -> Result<RestoreTagsBook, String> {
        let mut book = RestoreTagsBook::default();
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record(RestorePoint::parse_spec(part)?)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    pub fn record(&mut self, point: RestorePoint) -> Result<String, String> {
        point.validate()?;
        if self.points.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} restore points; refusing"));
        }
        if self.points.iter().any(|p| p.point == point.point) {
            return Err(format!(
                "restore point {:?} already recorded; refusing duplicate",
                point.point
            ));
        }
        let line = point.line();
        self.points.push(point);
        Ok(line)
    }
    /// Record an entry, or `pin:<point>`, `unpin:<point>`,
    /// `tag:<point>:<tag>`. Illegal repeats refuse.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let mut next = self.clone();
        let line = if let Some(point) = spec.strip_prefix("pin:") {
            let entry = next
                .points
                .iter_mut()
                .find(|p| p.point == point)
                .ok_or_else(|| format!("restore point {point:?} is not recorded; refusing"))?;
            if entry.pinned {
                return Err(format!(
                    "restore point {point:?} is already pinned; refusing"
                ));
            }
            entry.pinned = true;
            format!("pinned {}", entry.line())
        } else if let Some(point) = spec.strip_prefix("unpin:") {
            let entry = next
                .points
                .iter_mut()
                .find(|p| p.point == point)
                .ok_or_else(|| format!("restore point {point:?} is not recorded; refusing"))?;
            if !entry.pinned {
                return Err(format!("restore point {point:?} is not pinned; refusing"));
            }
            entry.pinned = false;
            format!("unpinned {}", entry.line())
        } else if let Some(rest) = spec.strip_prefix("tag:") {
            let (point, tag) = rest
                .split_once(':')
                .ok_or_else(|| format!("restore tag record {spec:?} wants tag:<point>:<tag>"))?;
            let entry = next
                .points
                .iter_mut()
                .find(|p| p.point == point)
                .ok_or_else(|| format!("restore point {point:?} is not recorded; refusing"))?;
            if entry.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                return Err(format!(
                    "restore point {point:?} already carries tag {tag:?}; refusing"
                ));
            }
            entry.tags.push(tag.into());
            format!("tagged {}", entry.line())
        } else {
            next.record(RestorePoint::parse_spec(spec)?)?
        };
        next.validate()?;
        *self = next;
        Ok(vec![
            format!("Recorded {line}."),
            "A pinned point naming a real snapshot id is enforced by retention (never pruned); recording creates/deletes no snapshot."
                .into(),
        ])
    }
    pub fn pinned_count(&self) -> usize {
        self.points.iter().filter(|p| p.pinned).count()
    }
    /// Snapshot ids this book pins. The retention executor
    /// matches these exactly against snapshot ids (which
    /// are canonical timestamp spellings), so a recorded
    /// point that names no real snapshot pins nothing and
    /// is reported as such by the pin path, never guessed.
    pub fn pinned_snapshot_ids(&self) -> Vec<String> {
        self.points
            .iter()
            .filter(|p| p.pinned)
            .map(|p| p.point.clone())
            .collect()
    }
    pub fn is_pinned(&self, snapshot_id: &str) -> bool {
        self.points
            .iter()
            .any(|p| p.pinned && p.point == snapshot_id)
    }
    /// Pin a real snapshot, deriving day/size from its
    /// manifest facts (caller-verified against the job
    /// catalog). An already-recorded point keeps its
    /// tags/note and gains the pin; a new point is recorded
    /// pinned. Size saturates at the book cap instead of
    /// refusing to pin a very large snapshot: the pin is
    /// the safety property, the size is informational.
    pub fn pin_snapshot(
        &mut self,
        snapshot_id: &str,
        created_unix: u64,
        total_bytes: u64,
    ) -> Result<String, String> {
        let mut next = self.clone();
        let day = created_unix / 86_400;
        let size_mb = total_bytes.div_ceil(1024 * 1024).min(10_000_000);
        let line = if let Some(entry) = next.points.iter_mut().find(|p| p.point == snapshot_id) {
            if entry.pinned {
                return Err(format!(
                    "snapshot {snapshot_id:?} is already pinned; refusing"
                ));
            }
            entry.pinned = true;
            entry.day = day;
            entry.size_mb = size_mb;
            format!("pinned {}", entry.line())
        } else {
            let point = RestorePoint {
                point: snapshot_id.to_string(),
                day,
                size_mb,
                tags: Vec::new(),
                pinned: true,
                note: String::new(),
            };
            point.validate()?;
            let line = point.line();
            next.record(point)?;
            format!("pinned {line}")
        };
        next.validate()?;
        *self = next;
        Ok(line)
    }
    /// Remove a pin. The point (and its tags) stays
    /// recorded; only the retention protection ends.
    pub fn unpin_snapshot(&mut self, snapshot_id: &str) -> Result<String, String> {
        let mut next = self.clone();
        let entry = next
            .points
            .iter_mut()
            .find(|p| p.point == snapshot_id)
            .ok_or_else(|| {
                format!("snapshot {snapshot_id:?} is not recorded; refusing to unpin")
            })?;
        if !entry.pinned {
            return Err(format!("snapshot {snapshot_id:?} is not pinned; refusing"));
        }
        entry.pinned = false;
        let line = format!("unpinned {}", entry.line());
        next.validate()?;
        *self = next;
        Ok(line)
    }
    pub fn findings(&self, today_day: u64) -> Vec<String> {
        let mut lines = Vec::new();
        if self.points.is_empty() {
            lines.push("empty: no restore points recorded".into());
        }
        for point in &self.points {
            if point.tags.is_empty() {
                lines.push(format!("untagged: point {:?} carries no tag", point.point));
            }
            if today_day > 0 {
                if point.day > today_day {
                    lines.push(format!(
                        "future: point {:?} is dated day {} after today day {today_day}",
                        point.point, point.day
                    ));
                } else if !point.pinned && today_day - point.day > 365 {
                    lines.push(format!(
                        "expiry-candidate: unpinned point {:?} is {} day(s) old",
                        point.point,
                        today_day - point.day
                    ));
                }
            }
        }
        if today_day == 0 && !self.points.is_empty() {
            lines.push("day checks skipped: no today day stated".into());
        }
        if lines.is_empty() {
            lines.push(
                "Restore points healthy: tagged, pinned where it matters, none expired.".into(),
            );
        }
        lines
    }
    /// Retention plan: pinned kept, old unpinned named.
    pub fn retention_plan(&self, today_day: u64) -> Vec<String> {
        let mut lines = vec![format!(
            "Retention plan: {} point(s), {} pinned (kept indefinitely in this model)",
            self.points.len(),
            self.pinned_count()
        )];
        for point in &self.points {
            if point.pinned {
                lines.push(format!("  keep {:?}: pinned", point.point));
            } else if today_day > 0 && today_day.saturating_sub(point.day) > 365 {
                lines.push(format!(
                    "  expire-candidate {:?}: unpinned, {} day(s) old, {} MB",
                    point.point,
                    today_day - point.day,
                    point.size_mb
                ));
            } else {
                lines.push(format!(
                    "  keep {:?}: unpinned, within retention",
                    point.point
                ));
            }
        }
        lines.push("Plan only here: pinned real snapshots are kept by the retention executor; expiry of unpinned points is the retention policy.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "restore tags: {} point(s), {} pinned, {} MB recorded",
            self.points.len(),
            self.pinned_count(),
            self.points.iter().map(|p| p.size_mb).sum::<u64>()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        self.lines_as_of(0, max)
    }
    pub fn lines_as_of(&self, today_day: u64, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.points
                .iter()
                .take(max)
                .map(|p| format!("  {}", p.line())),
        );
        lines.extend(self.findings(today_day).into_iter().take(max));
        lines.extend(self.retention_plan(today_day).into_iter().take(max));
        lines.push("Pinned points naming real snapshot ids are enforced by retention (never pruned); nothing here deletes a snapshot.".into());
        lines
    }
    pub fn demo() -> RestoreTagsBook {
        RestoreTagsBook::parse_spec(
            "snap-2026-01|100|4200|monthly,before-upgrade|1|pre-upgrade baseline;snap-2026-06|250|5100|monthly|0|-;snap-old|10|900|-|0|legacy")
            .expect("demo restore tags book is valid")
    }
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-restore-tags v1\n");
        for p in &self.points {
            out.push_str(&format!(
                "point: {}|{}|{}|{}|{}|{}\n",
                esc(&p.point),
                p.day,
                p.size_mb,
                if p.tags.is_empty() {
                    "-".into()
                } else {
                    p.tags.iter().map(|t| esc(t)).collect::<Vec<_>>().join(",")
                },
                if p.pinned { 1 } else { 0 },
                if p.note.is_empty() {
                    "-".into()
                } else {
                    esc(&p.note)
                }
            ));
        }
        out
    }
    pub fn decode(text: &str) -> Result<RestoreTagsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-restore-tags v1") {
            return Err("restore tags file has an unknown header".into());
        }
        let mut book = RestoreTagsBook::default();
        for line in lines {
            let rest = line
                .strip_prefix("point: ")
                .ok_or_else(|| format!("restore tags file has an unknown record {line:?}"))?;
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() != 6 {
                return Err(format!("restore tags record {line:?} is malformed"));
            }
            book.record(RestorePoint {
                point: unesc(p[0])?,
                day: crate::parse_canonical(p[1])
                    .ok_or_else(|| "restore point day is malformed".to_string())?,
                size_mb: crate::parse_canonical(p[2])
                    .ok_or_else(|| "restore point size is malformed".to_string())?,
                tags: if p[3] == "-" {
                    Vec::new()
                } else {
                    p[3].split(',').map(unesc).collect::<Result<_, _>>()?
                },
                pinned: match p[4] {
                    "1" => true,
                    "0" => false,
                    _ => return Err("restore point pinned is malformed".into()),
                },
                note: if p[5] == "-" {
                    String::new()
                } else {
                    unesc(p[5])?
                },
            })?;
        }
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
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%2C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of restore_tags file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in restore_tags file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}
pub fn restore_tags_path(dir: &Path) -> PathBuf {
    dir.join(RESTORE_TAGS_FILE)
}
pub fn load_restore_tags(dir: &Path) -> Result<Option<RestoreTagsBook>, String> {
    let path = restore_tags_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "restore-tags {} is not a regular non-symlink file; refusing",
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
        return Err(format!("restore-tags file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("restore-tags file {} is not UTF-8", path.display()))?;
    RestoreTagsBook::decode(&text).map(Some)
}
pub fn save_restore_tags(dir: &Path, book: &RestoreTagsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = restore_tags_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "restore-tags {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".restore-tags.tmp-{}-{}",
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
    fn tags_pin_and_retention() {
        let mut book = RestoreTagsBook::demo();
        assert_eq!(book.pinned_count(), 1);
        let f = book.findings(500).join("\n");
        assert!(f.contains("untagged: point \"snap-old\""), "{f}");
        assert!(
            f.contains("expiry-candidate: unpinned point \"snap-old\""),
            "{f}"
        );
        assert!(book
            .retention_plan(500)
            .join("\n")
            .contains("keep \"snap-2026-01\": pinned"));
        book.apply_record("pin:snap-2026-06").unwrap();
        assert_eq!(book.pinned_count(), 2);
        assert!(
            book.apply_record("pin:snap-2026-06").is_err(),
            "already pinned"
        );
        book.apply_record("tag:snap-old:archive").unwrap();
        assert!(
            book.apply_record("tag:snap-old:ARCHIVE").is_err(),
            "duplicate tag"
        );
        assert!(book.apply_record("unpin:snap-old").is_err(), "not pinned");
    }
    #[test]
    fn tags_bounds_and_duplicates_refuse() {
        assert!(RestoreTagsBook::parse_spec("a|1|1|x,x|0|-").is_err());
        assert!(RestoreTagsBook::parse_spec("a b|1|1|x|0|-").is_err());
        assert!(RestoreTagsBook::parse_spec("a|1|1|x|maybe|-").is_err());
        let mut book = RestoreTagsBook::demo();
        assert!(
            book.apply_record("snap-old|1|1|x|0|-").is_err(),
            "duplicate point"
        );
        assert!(book.apply_record("pin:missing").is_err());
        assert!(RestoreTagsBook::parse_spec("a|1|1|password=x|0|-").is_err());
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = RestoreTagsBook::demo();
        assert_eq!(RestoreTagsBook::decode(&book.encode()).unwrap(), book);
        assert!(RestoreTagsBook::decode("nope\n").is_err());
        assert!(RestoreTagsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-restore-tags-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_restore_tags(&dir).unwrap(), None);
        save_restore_tags(&dir, &book).unwrap();
        assert_eq!(load_restore_tags(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(restore_tags_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(restore_tags_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, restore_tags_path(&dir)).unwrap();
            assert!(load_restore_tags(&dir).is_err());
            assert!(save_restore_tags(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_restore_tags_spec_exact_no_trim_or_alias() {
        for bad in [
            " snap-a|100|4200|monthly|1|note",
            "snap-a| 100|4200|monthly|1|note",
            "snap-a|100|4200| monthly|1|note",
            "snap-a|100|4200|monthly| 1|note",
            "snap-a|100|4200|monthly|1| note",
            // Writer/decode grammar is 0|1 and '-' for none.
            "snap-a|100|4200|monthly|pinned|note",
            "snap-a|100|4200|monthly|unpinned|note",
            "snap-a|100|4200||1|note",
            "snap-a|100|4200|monthly|1|",
        ] {
            assert!(RestorePoint::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(RestoreTagsBook::parse_spec(
            "snap-a|100|4200|monthly|1|note;;snap-b|101|4200|-|0|-"
        )
        .is_err());
        let mut book = RestoreTagsBook::demo();
        assert!(book.apply_record(" pin:snap-2026-06").is_err());
        assert!(book.apply_record("pin: snap-2026-06").is_err());
        assert!(book.apply_record("tag:snap-2026-06: weekly").is_err());
        assert!(RestorePoint::parse_spec("snap-a|100|4200|monthly|1|note").is_ok());
        assert!(RestorePoint::parse_spec("snap-a|100|4200|-|0|-").is_ok());
    }

    #[test]
    fn pin_snapshot_derives_facts_and_unpin_keeps_record() {
        let mut book = RestoreTagsBook::default();
        // 2026-12-22T00:00:00Z-ish day boundary + 2.5 MiB.
        let line = book
            .pin_snapshot("20261222-010203", 20_800 * 86_400 + 3_723, 2_621_440)
            .unwrap();
        assert!(line.contains("pinned"), "{line}");
        assert!(book.is_pinned("20261222-010203"));
        assert_eq!(book.pinned_snapshot_ids(), vec!["20261222-010203"]);
        let point = &book.points[0];
        assert_eq!(point.day, 20_800);
        assert_eq!(point.size_mb, 3);
        // Already pinned refuses; unpin keeps the record/tags.
        assert!(book.pin_snapshot("20261222-010203", 0, 0).is_err());
        book.apply_record("tag:20261222-010203:keep").unwrap();
        book.unpin_snapshot("20261222-010203").unwrap();
        assert!(!book.is_pinned("20261222-010203"));
        assert_eq!(book.points[0].tags, vec!["keep"]);
        assert!(book.unpin_snapshot("20261222-010203").is_err());
        assert!(book.unpin_snapshot("missing").is_err());
        // Re-pin refreshes day/size, keeps tags; huge size
        // saturates instead of refusing the pin.
        book.pin_snapshot("20261222-010203", 20_801 * 86_400, u64::MAX)
            .unwrap();
        assert_eq!(book.points[0].day, 20_801);
        assert_eq!(book.points[0].size_mb, 10_000_000);
        assert_eq!(book.points[0].tags, vec!["keep"]);
        // Whitespace id can never be a snapshot id.
        assert!(book.pin_snapshot("a b", 0, 0).is_err());
    }
}
