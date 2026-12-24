//! Media rotation (Leap-40): recorded removable-media
//! pools for one backup job (tape / disk / USB items with
//! capacity, state, last-used day and offsite flag),
//! rotation cadence and retention, a next-media plan
//! (oldest available first, offsite-due warnings) and
//! legal state transitions, shared by the health dialog,
//! the `--media-rotation` CLI and the
//! `media_rotation_plan` / `media_rotation_record` agent
//! verbs.
//!
//! Honest scope: media are recorded facts only. No drive
//! is probed, nothing is mounted, labelled, written or
//! ejected, and capacity figures are recorded values, not
//! measurements. Persistence is strict atomic owner-only
//! (0600) beside one job; symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MEDIA_ROTATION_FILE: &str = "media-rotation.txt";
pub const MAX_MEDIA_ROTATION_BYTES: usize = 256 * 1024;
pub const MAX_MEDIA: usize = 200;
pub const MAX_CAPACITY_GB: u64 = 1_000_000;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("media rotation {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("media rotation {what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("media rotation {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "media rotation {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

fn valid_id(text: &str, what: &str) -> Result<(), String> {
    valid_text(text, what, 80)?;
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "media rotation {what} {text:?} wants letters, digits, '-', '_' or '.'; refusing"
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    Tape,
    Disk,
    Usb,
}

impl MediaKind {
    pub fn parse(text: &str) -> Result<MediaKind, String> {
        // Exact writer grammar (key()): no trim/case repair.
        match text {
            "tape" => Ok(MediaKind::Tape),
            "disk" => Ok(MediaKind::Disk),
            "usb" => Ok(MediaKind::Usb),
            other => Err(format!("media kind wants tape|disk|usb, got {other:?}")),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            MediaKind::Tape => "tape",
            MediaKind::Disk => "disk",
            MediaKind::Usb => "usb",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaState {
    Available,
    InUse,
    Offsite,
    Retired,
}

impl MediaState {
    pub fn parse(text: &str) -> Result<MediaState, String> {
        match text {
            "available" => Ok(MediaState::Available),
            "in-use" => Ok(MediaState::InUse),
            "offsite" => Ok(MediaState::Offsite),
            "retired" => Ok(MediaState::Retired),
            other => Err(format!(
                "media state wants available|in-use|offsite|retired, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            MediaState::Available => "available",
            MediaState::InUse => "in-use",
            MediaState::Offsite => "offsite",
            MediaState::Retired => "retired",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaItem {
    pub id: String,
    pub label: String,
    pub kind: MediaKind,
    pub capacity_gb: u64,
    pub state: MediaState,
    /// Day number (days since epoch) last written; 0 = never.
    pub last_used_day: u64,
    pub writes: u64,
}

impl MediaItem {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.id, "media id")?;
        valid_text(&self.label, "media label", 120)?;
        if self.capacity_gb == 0 || self.capacity_gb > MAX_CAPACITY_GB {
            return Err(format!(
                "media {:?} capacity {} GB out of 1..={MAX_CAPACITY_GB}; refusing, not clamping",
                self.id, self.capacity_gb
            ));
        }
        if self.writes > 1_000_000 {
            return Err(format!("media {:?} writes over bound; refusing", self.id));
        }
        Ok(())
    }
    /// Spec: `id|label|kind|capacity-gb|state|last-used-day|writes`.
    pub fn parse_spec(spec: &str) -> Result<MediaItem, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!(
                "media spec {spec:?} wants id|label|kind|capacity-gb|state|last-used-day|writes"
            ));
        }
        let num = |i: usize, what: &str| -> Result<u64, String> {
            crate::parse_canonical_u64(parts[i])
                .ok_or_else(|| format!("media {what} wants a whole number, got {:?}", parts[i]))
        };
        let item = MediaItem {
            id: parts[0].to_string(),
            label: parts[1].to_string(),
            kind: MediaKind::parse(parts[2])?,
            capacity_gb: num(3, "capacity")?,
            state: MediaState::parse(parts[4])?,
            last_used_day: num(5, "last-used day")?,
            writes: num(6, "writes")?,
        };
        item.validate()?;
        Ok(item)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: {:?} {} {} GB, {}, last used {}, {} write(s)",
            self.id,
            self.label,
            self.kind.key(),
            self.capacity_gb,
            self.state.key(),
            if self.last_used_day == 0 {
                "never".to_string()
            } else {
                format!("day {}", self.last_used_day)
            },
            self.writes
        )
    }
    /// Legal transitions: available -> in-use/offsite/retired,
    /// in-use -> available/offsite, offsite -> available/retired.
    /// Retired is final; everything else refuses.
    pub fn transition(&mut self, next: MediaState) -> Result<Vec<String>, String> {
        let legal = matches!(
            (self.state, next),
            (MediaState::Available, MediaState::InUse)
                | (MediaState::Available, MediaState::Offsite)
                | (MediaState::Available, MediaState::Retired)
                | (MediaState::InUse, MediaState::Available)
                | (MediaState::InUse, MediaState::Offsite)
                | (MediaState::Offsite, MediaState::Available)
                | (MediaState::Offsite, MediaState::Retired)
        );
        if !legal {
            return Err(format!(
                "media {:?} cannot go {} -> {}; refusing the illegal transition",
                self.id,
                self.state.key(),
                next.key()
            ));
        }
        let from = self.state;
        self.state = next;
        Ok(vec![
            format!(
                "Media {:?} ({:?}) moved {} -> {} in this recorded pool.",
                self.id,
                self.label,
                from.key(),
                next.key()
            ),
            "Recorded state only: nothing was mounted, written or ejected.".into(),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRotationBook {
    pub pool: String,
    /// Rotate to the next medium every N days.
    pub cadence_days: u64,
    /// A written medium should go offsite within N days.
    pub offsite_within_days: u64,
    pub items: Vec<MediaItem>,
}

impl Default for MediaRotationBook {
    fn default() -> Self {
        MediaRotationBook {
            pool: "pool".into(),
            cadence_days: 7,
            offsite_within_days: 2,
            items: Vec::new(),
        }
    }
}

impl MediaRotationBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.pool, "pool id")?;
        if self.cadence_days == 0 || self.cadence_days > 365 {
            return Err("rotation cadence out of 1..=365 days; refusing".into());
        }
        if self.offsite_within_days > 365 {
            return Err("offsite window over 365 days; refusing".into());
        }
        if self.items.len() > MAX_MEDIA {
            return Err(format!("already {MAX_MEDIA} media items; refusing"));
        }
        let mut seen: Vec<String> = Vec::new();
        for item in &self.items {
            item.validate()?;
            let key = item.id.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!("media {:?} repeats; refusing a duplicate", item.id));
            }
            seen.push(key);
        }
        Ok(())
    }

    pub fn record(&mut self, item: MediaItem) -> Result<String, String> {
        item.validate()?;
        if self
            .items
            .iter()
            .any(|i| i.id.eq_ignore_ascii_case(&item.id))
        {
            return Err(format!(
                "media {:?} is already recorded; refusing a duplicate",
                item.id
            ));
        }
        if self.items.len() >= MAX_MEDIA {
            return Err(format!("already {MAX_MEDIA} media items; refusing"));
        }
        let line = item.line();
        self.items.push(item);
        Ok(line)
    }

    pub fn transition(&mut self, id: &str, next: MediaState) -> Result<Vec<String>, String> {
        valid_id(id, "media id")?;
        let item = self
            .items
            .iter_mut()
            .find(|i| i.id.eq_ignore_ascii_case(id))
            .ok_or_else(|| format!("no media {id:?} recorded; refusing to guess one"))?;
        item.transition(next)
    }

    /// Next-media plan for a stated day: oldest available
    /// medium first (never-used first), offsite-due and
    /// no-available warnings named exactly. Plan only.
    pub fn next_plan(&self, today_day: u64) -> Vec<String> {
        let mut lines = vec![format!(
            "Media rotation plan for pool {:?} on day {today_day} (cadence {} day(s), offsite within {} day(s)):",
            self.pool, self.cadence_days, self.offsite_within_days
        )];
        let mut available: Vec<&MediaItem> = self
            .items
            .iter()
            .filter(|i| i.state == MediaState::Available)
            .collect();
        available.sort_by_key(|i| (i.last_used_day, i.writes));
        match available.first() {
            Some(next) => lines.push(format!(
                "Next medium: {} ({:?}, {} {} GB, last used {})",
                next.id,
                next.label,
                next.kind.key(),
                next.capacity_gb,
                if next.last_used_day == 0 {
                    "never".to_string()
                } else {
                    format!("day {}", next.last_used_day)
                }
            )),
            None => lines.push(
                "Blocked: no available medium in the pool; return an offsite medium or record a new one."
                    .into(),
            ),
        }
        if available.len() > 1 {
            lines.push(format!(
                "Then in order: {}",
                available[1..]
                    .iter()
                    .map(|i| i.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        for item in &self.items {
            if item.state == MediaState::InUse
                && item.last_used_day > 0
                && today_day.saturating_sub(item.last_used_day) > self.offsite_within_days
            {
                lines.push(format!(
                    "Offsite due: {} ({:?}) was written day {}, {} day(s) ago, over the {} day window.",
                    item.id,
                    item.label,
                    item.last_used_day,
                    today_day - item.last_used_day,
                    self.offsite_within_days
                ));
            }
        }
        let total_gb: u64 = self
            .items
            .iter()
            .filter(|i| i.state != MediaState::Retired)
            .map(|i| i.capacity_gb)
            .sum();
        lines.push(format!(
            "Pool capacity (recorded, retired excluded): {total_gb} GB across {} item(s).",
            self.items.len()
        ));
        lines.push(
            "Plan only: no drive was probed and nothing was mounted, written or ejected.".into(),
        );
        lines
    }

    pub fn summary(&self) -> String {
        format!(
            "media rotation: pool {:?} {} item(s) ({} available, {} in-use, {} offsite, {} retired), cadence {} day(s)",
            self.pool,
            self.items.len(),
            self.items.iter().filter(|i| i.state == MediaState::Available).count(),
            self.items.iter().filter(|i| i.state == MediaState::InUse).count(),
            self.items.iter().filter(|i| i.state == MediaState::Offsite).count(),
            self.items.iter().filter(|i| i.state == MediaState::Retired).count(),
            self.cadence_days
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.items.is_empty() {
            lines.push("No media recorded in this pool yet.".into());
        }
        for item in self.items.iter().take(max) {
            lines.push(item.line());
        }
        lines.push(
            "Recorded facts only: no drive is probed and capacities are recorded values.".into(),
        );
        lines
    }

    pub fn demo() -> MediaRotationBook {
        let mut book = MediaRotationBook {
            pool: "weekly".into(),
            cadence_days: 7,
            offsite_within_days: 2,
            items: Vec::new(),
        };
        for spec in [
            "tape-a|Weekly A|tape|400|available|19000|12",
            "tape-b|Weekly B|tape|400|available|0|0",
            "usb-c|Offsite USB|usb|256|offsite|18990|8",
            "disk-d|Shelf disk|disk|2000|in-use|19005|3",
        ] {
            let _ = book.record(MediaItem::parse_spec(spec).expect("demo media is valid"));
        }
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-media-rotation v1\n");
        out.push_str(&format!(
            "pool: {}|{}|{}\n",
            esc(&self.pool),
            self.cadence_days,
            self.offsite_within_days
        ));
        for i in &self.items {
            out.push_str(&format!(
                "media: {}|{}|{}|{}|{}|{}|{}\n",
                esc(&i.id),
                esc(&i.label),
                i.kind.key(),
                i.capacity_gb,
                i.state.key(),
                i.last_used_day,
                i.writes
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<MediaRotationBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-media-rotation v1") {
            return Err("media rotation file has an unknown header".into());
        }
        let mut book: Option<MediaRotationBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("pool: ") {
                if book.is_some() {
                    return Err("media rotation file repeats the pool record".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("media rotation record {line:?} is malformed"));
                }
                book = Some(MediaRotationBook {
                    pool: unesc(parts[0])?,
                    cadence_days: crate::parse_canonical(parts[1])
                        .ok_or_else(|| "media rotation cadence is malformed".to_string())?,
                    offsite_within_days: crate::parse_canonical(parts[2])
                        .ok_or_else(|| "media rotation offsite window is malformed".to_string())?,
                    items: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("media: ") {
                let book = book
                    .as_mut()
                    .ok_or("media rotation item before the pool record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 7 {
                    return Err(format!("media rotation record {line:?} is malformed"));
                }
                let num = |i: usize| -> Result<u64, String> {
                    crate::parse_canonical_u64(parts[i])
                        .ok_or_else(|| "media rotation number is malformed".to_string())
                };
                book.record(MediaItem {
                    id: unesc(parts[0])?,
                    label: unesc(parts[1])?,
                    kind: MediaKind::parse(parts[2])?,
                    capacity_gb: num(3)?,
                    state: MediaState::parse(parts[4])?,
                    last_used_day: num(5)?,
                    writes: num(6)?,
                })?;
            } else {
                return Err(format!(
                    "media rotation file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("media rotation file has no pool record")?;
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
            .ok_or_else(|| "bad escape at end of media_rotation file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in media_rotation file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn media_rotation_path(dir: &Path) -> PathBuf {
    dir.join(MEDIA_ROTATION_FILE)
}

pub fn load_media_rotation(dir: &Path) -> Result<Option<MediaRotationBook>, String> {
    let path = media_rotation_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "media_rotation {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_MEDIA_ROTATION_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_MEDIA_ROTATION_BYTES {
        return Err(format!(
            "media_rotation file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("media_rotation file {} is not UTF-8", path.display()))?;
    MediaRotationBook::decode(&text).map(Some)
}

pub fn save_media_rotation(dir: &Path, book: &MediaRotationBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = media_rotation_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "media_rotation {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".media_rotation.tmp-{}-{}",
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
    fn next_media_oldest_first_and_offsite_due() {
        let book = MediaRotationBook::demo();
        let plan = book.next_plan(19010).join("\n");
        assert!(
            plan.contains("Next medium: tape-b"),
            "never-used first: {plan}"
        );
        assert!(plan.contains("Then in order: tape-a"), "{plan}");
        assert!(plan.contains("Offsite due: disk-d"), "{plan}");
        assert!(plan.contains("Plan only"), "{plan}");
    }

    #[test]
    fn transitions_duplicates_and_bounds_refuse() {
        let mut book = MediaRotationBook::demo();
        assert!(book.transition("usb-c", MediaState::InUse).is_err());
        book.transition("usb-c", MediaState::Available).unwrap();
        book.transition("tape-a", MediaState::Retired).unwrap();
        assert!(
            book.transition("tape-a", MediaState::Available).is_err(),
            "retired is final"
        );
        assert!(book.transition("nope", MediaState::Available).is_err());
        let dup = book.items[0].clone();
        assert!(book.record(dup).is_err());
        assert!(MediaItem::parse_spec("x|L|tape|0|available|0|0").is_err());
        assert!(MediaItem::parse_spec("x|L|floppy|10|available|0|0").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = MediaRotationBook::demo();
        assert_eq!(MediaRotationBook::decode(&book.encode()).unwrap(), book);
        assert!(MediaRotationBook::decode("nope\n").is_err());
        assert!(MediaRotationBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-backup-media-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_media_rotation(&dir).unwrap(), None);
        save_media_rotation(&dir, &book).unwrap();
        assert_eq!(load_media_rotation(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(media_rotation_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(media_rotation_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, media_rotation_path(&dir)).unwrap();
            assert!(load_media_rotation(&dir).is_err());
            assert!(save_media_rotation(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof148_media_tokens_and_spec_exact_no_trim_repair() {
        for bad in ["TAPE", " tape", "usb "] {
            assert!(MediaKind::parse(bad).is_err(), "kind {bad:?}");
        }
        for bad in ["AVAILABLE", " in-use", "offsite\t"] {
            assert!(MediaState::parse(bad).is_err(), "state {bad:?}");
        }
        for bad in [
            " tape-a|Weekly A|tape|400|available|19000|12",
            "tape-a| Weekly A|tape|400|available|19000|12",
            "tape-a|Weekly A|tape| 400|available|19000|12",
            "tape-a|Weekly A|TAPE|400|available|19000|12",
        ] {
            assert!(MediaItem::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(MediaItem::parse_spec("tape-a|Weekly A|tape|400|available|19000|12").is_ok());
    }
}
