//! Slides presenter view depth (Leap-45): recorded
//! presenter notes/next-slide/timer model with a
//! rehearsal-timings audit and show plan, over the
//! existing presenter drawing and timing estimate.
//! Shared by the Slides panel, the `--presenter-view`
//! CLI and the `slides.presenter_view` / `_record`
//! agent verbs.
//!
//! Honest scope: recorded model only. Nothing is played;
//! rehearsal seconds are recorded facts, not a recording.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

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
    if text.chars().any(|c| c.is_control() || c == '|' || c == ';') {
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
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16).map_err(|_| format!("bad escape %{hex} in file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "file is not UTF-8".to_string())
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

pub const STATES: [&str; 3] = ["ready", "needs-notes", "skip"];
pub const MAX_SLIDE: u64 = 10_000;
pub const MAX_SEC: u64 = 86_400;
pub const MAX_WORDS: u64 = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresenterSlide {
    pub slide: u64,
    pub notes_words: u64,
    pub next: u64,
    pub timer_sec: u64,
    pub rehearsal_sec: u64,
    pub state: String,
}
impl PresenterSlide {
    pub fn validate(&self) -> Result<(), String> {
        if self.slide == 0 || self.slide > MAX_SLIDE {
            return Err(format!(
                "presenter slide {} wants 1..={MAX_SLIDE}; refusing",
                self.slide
            ));
        }
        bounded(self.notes_words, MAX_WORDS, "presenter notes words")?;
        bounded(self.next, MAX_SLIDE, "presenter next slide")?;
        bounded(self.timer_sec, MAX_SEC, "presenter timer seconds")?;
        bounded(self.rehearsal_sec, MAX_SEC, "presenter rehearsal seconds")?;
        one_of(&self.state, &STATES, "presenter state")?;
        if self.next == self.slide {
            return Err(format!(
                "presenter slide {} points at itself as next; refusing",
                self.slide
            ));
        }
        if self.state == "ready" && self.notes_words == 0 {
            return Err(format!(
                "presenter slide {} is ready with no notes; refusing",
                self.slide
            ));
        }
        if self.state == "skip" && self.timer_sec != 0 {
            return Err(format!(
                "presenter slide {} is skipped but carries a {}s timer; refusing",
                self.slide, self.timer_sec
            ));
        }
        Ok(())
    }
    /// Spec: `slide|notes-words|next|timer-sec|rehearsal-sec|state`.
    pub fn parse_spec(spec: &str) -> Result<PresenterSlide, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!("presenter spec {spec:?} wants slide|notes-words|next|timer-sec|rehearsal-sec|state"));
        }
        let entry = PresenterSlide {
            slide: num(parts[0], "presenter slide")?,
            notes_words: num(parts[1], "presenter notes-words")?,
            next: num(parts[2], "presenter next")?,
            timer_sec: num(parts[3], "presenter timer-sec")?,
            rehearsal_sec: num(parts[4], "presenter rehearsal-sec")?,
            state: parts[5].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.slide, self.notes_words, self.next, self.timer_sec, self.rehearsal_sec, self.state
        )
    }
    pub fn line(&self) -> String {
        let next = if self.next == 0 {
            "end".to_string()
        } else {
            self.next.to_string()
        };
        format!(
            "slide {} notes {} word(s), next {}, timer {}s, rehearsal {}s, {}",
            self.slide, self.notes_words, next, self.timer_sec, self.rehearsal_sec, self.state
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresenterViewBook {
    pub deck: String,
    pub slide_count: u64,
    pub entries: Vec<PresenterSlide>,
}
impl Default for PresenterViewBook {
    fn default() -> Self {
        PresenterViewBook {
            deck: "deck".into(),
            slide_count: 1,
            entries: Vec::new(),
        }
    }
}
impl PresenterViewBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.deck, "presenter deck", 120)?;
        if self.slide_count == 0 || self.slide_count > MAX_SLIDE {
            return Err(format!(
                "presenter slide count {} wants 1..={MAX_SLIDE}; refusing",
                self.slide_count
            ));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} presenter slides; refusing"));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.slide == e.slide) {
                return Err(format!(
                    "presenter slide {} is recorded twice; refusing duplicate",
                    e.slide
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.deck.clone(), self.slide_count.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<PresenterViewBook, String> {
        if parts.len() != 2 {
            return Err("presenter view book record is malformed".into());
        }
        Ok(PresenterViewBook {
            deck: parts[0].clone(),
            slide_count: num(&parts[1], "presenter slide-count")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = PresenterSlide::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} presenter slides; refusing"));
        }
        if self.entries.iter().any(|e| e.slide == entry.slide) {
            return Err(format!(
                "presenter slide {} already recorded; refusing duplicate",
                entry.slide
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Header: slide count.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<PresenterViewBook, String> {
        let mut book = PresenterViewBook {
            deck: owner.trim().into(),
            ..Default::default()
        };
        if !header.trim().is_empty() {
            book.slide_count = num(header, "presenter slide count")?;
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one slide, or `rehearse:<slide>:<sec>`,
    /// `timer:<slide>:<sec>`, `state:<slide>:<state>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        for (prefix, what) in [
            ("rehearse:", "rehearsal"),
            ("timer:", "timer"),
            ("state:", "state"),
        ] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let (slide, value) = rest.rsplit_once(':').ok_or_else(|| {
                    format!("presenter {what} step wants {prefix}<slide>:<value>")
                })?;
                let slide = num(slide, "presenter slide")?;
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.slide == slide)
                    .ok_or_else(|| format!("no presenter slide {slide} recorded; refusing"))?;
                let mut candidate = entry.clone();
                match what {
                    "rehearsal" => candidate.rehearsal_sec = num(value, "presenter rehearsal-sec")?,
                    "timer" => candidate.timer_sec = num(value, "presenter timer-sec")?,
                    _ => candidate.state = value.trim().into(),
                }
                candidate.validate()?;
                *entry = candidate;
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} in deck {:?}.", self.deck),
                    "Recorded presenter model only: nothing was played.".into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in deck {:?}.", self.deck),
            "Recorded presenter model only: nothing was played.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&PresenterSlide> {
        let mut v: Vec<&PresenterSlide> = self.entries.iter().collect();
        v.sort_by_key(|e| e.slide);
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no presenter slides recorded".into());
        }
        for e in self.ordered() {
            if e.slide > self.slide_count {
                lines.push(format!(
                    "beyond-deck: presenter slide {} of a {}-slide deck",
                    e.slide, self.slide_count
                ));
            }
            if e.state == "needs-notes" || e.notes_words == 0 {
                lines.push(format!(
                    "missing-notes: slide {} has {} notes word(s)",
                    e.slide, e.notes_words
                ));
            }
            if e.state != "skip" && e.next != 0 && e.next != e.slide + 1 {
                lines.push(format!(
                    "next-mismatch: slide {} points next at {} instead of {}",
                    e.slide,
                    e.next,
                    e.slide + 1
                ));
            }
            if e.state != "skip" && e.slide < self.slide_count && e.next == 0 {
                lines.push(format!(
                    "early-end: slide {} ends the show before slide {}",
                    e.slide, self.slide_count
                ));
            }
            if e.timer_sec > 0 && e.rehearsal_sec > e.timer_sec + e.timer_sec / 5 {
                lines.push(format!(
                    "rehearsal-over: slide {} rehearsed {}s against a {}s timer",
                    e.slide, e.rehearsal_sec, e.timer_sec
                ));
            }
            if e.timer_sec == 0 && e.state == "ready" {
                lines.push(format!("no-timer: ready slide {} has no timer", e.slide));
            }
        }
        let missing: Vec<String> = (1..=self.slide_count)
            .filter(|s| !self.entries.iter().any(|e| e.slide == *s))
            .take(12)
            .map(|s| s.to_string())
            .collect();
        if !missing.is_empty() {
            lines.push(format!(
                "missing-slide: slide(s) {} have no presenter record",
                missing.join(", ")
            ));
        }
        if lines.is_empty() {
            lines.push(format!(
                "Presenter audit clean: {} slide(s) ready.",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Presenter show plan for deck {:?} ({} slide(s)):",
            self.deck, self.slide_count
        )];
        let mut elapsed = 0u64;
        let mut rehearsal = 0u64;
        for e in self.ordered() {
            if e.state != "skip" {
                lines.push(format!("  at {}s {}", elapsed, e.line()));
                elapsed += e.timer_sec;
                rehearsal += e.rehearsal_sec;
            } else {
                lines.push(format!("  skipped {}", e.line()));
            }
        }
        lines.push(format!(
            "Plan only: timers total {elapsed}s, rehearsal total {rehearsal}s. Nothing was played."
        ));
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "presenter view: {:?}, {} slide(s), {} recorded",
            self.deck,
            self.slide_count,
            self.entries.len()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded presenter model only: nothing was played.".into());
        lines
    }
    pub fn demo() -> PresenterViewBook {
        PresenterViewBook::parse_spec(
            "Q1 Review",
            "4",
            "1|80|2|60|55|ready;2|0|4|45|70|needs-notes;4|40|0|30|0|ready",
        )
        .expect("demo presenter view book is valid")
    }
}

impl PresenterViewBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-presenter-view v1\n");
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
    pub fn decode(text: &str) -> Result<PresenterViewBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-presenter-view v1") {
            return Err("presenter_view file has an unknown header".into());
        }
        let mut book: Option<PresenterViewBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("presenter_view file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(PresenterViewBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("presenter_view entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "presenter_view file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("presenter_view file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const PRESENTER_VIEW_FILE: &str = "presenter-view.txt";
pub fn presenter_view_path(dir: &Path) -> PathBuf {
    dir.join(PRESENTER_VIEW_FILE)
}
pub fn load_presenter_view(dir: &Path) -> Result<Option<PresenterViewBook>, String> {
    let path = presenter_view_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "presenter_view {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "presenter_view file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("presenter_view file {} is not UTF-8", path.display()))?;
    PresenterViewBook::decode(&text).map(Some)
}
pub fn save_presenter_view(dir: &Path, book: &PresenterViewBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = presenter_view_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "presenter_view {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".presenter_view.tmp-{}-{}",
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
        let mut book = PresenterViewBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("missing-notes: slide 2"), "{f}");
        assert!(f.contains("next-mismatch: slide 2"), "{f}");
        assert!(f.contains("rehearsal-over: slide 2"), "{f}");
        assert!(f.contains("missing-slide: slide(s) 3"), "{f}");
        assert!(book.plan().join("\n").contains("timers total 135s"));
        book.apply_record("rehearse:4:28").unwrap();
        book.apply_record("timer:4:40").unwrap();
        assert!(
            book.apply_record("state:2:ready").is_err(),
            "ready needs notes"
        );
        assert!(book.apply_record("1|10|2|30|0|ready").is_err(), "duplicate");
    }
    #[test]
    fn bounds_refuse() {
        assert!(
            PresenterViewBook::parse_spec("D", "3", "1|10|1|30|0|ready").is_err(),
            "self next"
        );
        assert!(PresenterViewBook::parse_spec("D", "3", "1|0|2|30|0|ready").is_err());
        assert!(PresenterViewBook::parse_spec("D", "3", "1|10|2|30|0|skip").is_err());
        assert!(PresenterViewBook::parse_spec("D", "0", "").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = PresenterViewBook::demo();
        assert_eq!(PresenterViewBook::decode(&book.encode()).unwrap(), book);
        assert!(PresenterViewBook::decode("nope\n").is_err());
        assert!(PresenterViewBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(PresenterViewBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-presenter_view-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_presenter_view(&dir).unwrap(), None);
        save_presenter_view(&dir, &book).unwrap();
        assert_eq!(load_presenter_view(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(presenter_view_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(presenter_view_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, presenter_view_path(&dir)).unwrap();
            assert!(load_presenter_view(&dir).is_err());
            assert!(save_presenter_view(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
