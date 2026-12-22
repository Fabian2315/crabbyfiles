//! Slides custom shows (Leap-46): recorded named slide
//! subsets in show order (slides, loop, advance, state)
//! with a sequence audit and show plan, shared by the
//! Slides panel, the `--custom-shows` CLI and the
//! `slides.custom_shows` / `_record` agent verbs.
//! Fresh-audit surface: no custom-show model existed over
//! the deck/presenter/handout bases.
//!
//! Honest scope: recorded model only. Nothing is played;
//! slide numbers are recorded facts about a deck of the
//! stated size and the sequence is a plan.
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
fn yes_no(value: &str, what: &str) -> Result<bool, String> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{what} {value:?} wants yes|no; refusing")),
    }
}

pub const ADVANCES: [&str; 2] = ["manual", "timed"];
pub const STATES: [&str; 2] = ["draft", "ready"];
pub const MAX_SLIDE: u64 = 10_000;
pub const MAX_SHOW_SLIDES: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomShow {
    pub name: String,
    pub slides: String,
    pub looping: bool,
    pub advance: String,
    pub state: String,
}
impl CustomShow {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "custom show name", 80)?;
        if self.name.contains(':') {
            return Err("custom show name holds ':'; refusing".into());
        }
        one_of(&self.advance, &ADVANCES, "custom show advance")?;
        one_of(&self.state, &STATES, "custom show state")?;
        let slides = self.slide_list()?;
        if slides.len() > MAX_SHOW_SLIDES {
            return Err(format!(
                "custom show {:?} lists {} slides over {MAX_SHOW_SLIDES}; refusing",
                self.name,
                slides.len()
            ));
        }
        if self.state == "ready" && slides.is_empty() {
            return Err(format!(
                "custom show {:?} is ready with no slides; refusing",
                self.name
            ));
        }
        if self.looping && slides.len() < 2 {
            return Err(format!(
                "custom show {:?} loops fewer than two slides; refusing",
                self.name
            ));
        }
        Ok(())
    }
    /// Spec: `name|slides(dot-separated)|loop yes/no|advance|state`.
    pub fn parse_spec(spec: &str) -> Result<CustomShow, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 5 {
            return Err(format!("custom_shows spec {spec:?} wants name|slides(dot-separated)|loop yes/no|advance|state"));
        }
        let entry = CustomShow {
            name: parts[0].trim().into(),
            slides: parts[1].trim().into(),
            looping: yes_no(parts[2].trim(), "custom_shows looping")?,
            advance: parts[3].trim().into(),
            state: parts[4].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.name,
            self.slides,
            if self.looping { "yes" } else { "no" },
            self.advance,
            self.state
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} slides [{}], loop {}, {}, {}",
            self.name,
            self.slides.replace('.', ", "),
            if self.looping { "yes" } else { "no" },
            self.advance,
            self.state
        )
    }
    pub fn slide_list(&self) -> Result<Vec<u64>, String> {
        if self.slides.trim().is_empty() || self.slides == "-" {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for part in self.slides.split('.') {
            let n = num(part, "custom show slide")?;
            if n == 0 || n > MAX_SLIDE {
                return Err(format!(
                    "custom show slide {n} wants 1..={MAX_SLIDE}; refusing"
                ));
            }
            if out.contains(&n) {
                return Err(format!(
                    "custom show {:?} lists slide {n} twice; refusing duplicate",
                    self.name
                ));
            }
            out.push(n);
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomShowsBook {
    pub deck: String,
    pub slide_count: u64,
    pub entries: Vec<CustomShow>,
}
impl Default for CustomShowsBook {
    fn default() -> Self {
        CustomShowsBook {
            deck: "deck".into(),
            slide_count: 1,
            entries: Vec::new(),
        }
    }
}
impl CustomShowsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.deck, "custom-show deck", 120)?;
        if self.slide_count == 0 || self.slide_count > MAX_SLIDE {
            return Err(format!(
                "custom-show slide count {} wants 1..={MAX_SLIDE}; refusing",
                self.slide_count
            ));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} custom_shows entries; refusing"
            ));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.name == e.name) {
                return Err(format!(
                    "custom show {0:?} is recorded twice; refusing duplicate",
                    e.name
                ));
            }
        }

        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.deck.clone(), self.slide_count.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<CustomShowsBook, String> {
        if parts.len() != 2 {
            return Err("custom_shows book record is malformed".into());
        }
        Ok(CustomShowsBook {
            deck: parts[0].clone(),
            slide_count: num(&parts[1], "custom-show slide count")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = CustomShow::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} custom_shows entries; refusing"
            ));
        }
        if self.entries.iter().any(|e| e.name == entry.name) {
            return Err(format!(
                "custom show {0:?} already recorded; refusing duplicate",
                entry.name
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        self.validate()?;
        Ok(line)
    }
    /// Header: custom-show slide count.
    pub fn parse_spec(owner: &str, header: &str, entries: &str) -> Result<CustomShowsBook, String> {
        let mut book = CustomShowsBook {
            deck: owner.trim().into(),
            ..Default::default()
        };
        if !header.trim().is_empty() {
            book.slide_count = num(header, "custom-show slide count")?;
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a step: `state:<name>:<state>`, `add-slide:<name>:<n>` or `drop-slide:<name>:<n>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        for (prefix, what) in [
            ("state:", "state"),
            ("add-slide:", "add-slide"),
            ("drop-slide:", "drop-slide"),
        ] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let (name, value) = rest.rsplit_once(':').ok_or_else(|| {
                    format!("custom-show {what} step wants {prefix}<name>:<value>")
                })?;
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.name == name)
                    .ok_or_else(|| format!("no custom show {name:?} recorded; refusing"))?;
                let mut candidate = entry.clone();
                match what {
                    "state" => candidate.state = value.trim().into(),
                    "add-slide" => {
                        let n = num(value, "custom show slide")?;
                        let mut list = candidate.slide_list()?;
                        if list.contains(&n) {
                            return Err(format!(
                                "custom show {name:?} already lists slide {n}; refusing duplicate"
                            ));
                        }
                        list.push(n);
                        candidate.slides = list
                            .iter()
                            .map(|s| s.to_string())
                            .collect::<Vec<_>>()
                            .join(".");
                    }
                    _ => {
                        let n = num(value, "custom show slide")?;
                        let mut list = candidate.slide_list()?;
                        if !list.contains(&n) {
                            return Err(format!(
                                "custom show {name:?} does not list slide {n}; refusing"
                            ));
                        }
                        list.retain(|s| *s != n);
                        candidate.slides = if list.is_empty() {
                            "-".into()
                        } else {
                            list.iter()
                                .map(|s| s.to_string())
                                .collect::<Vec<_>>()
                                .join(".")
                        };
                    }
                }
                candidate.validate()?;
                *entry = candidate;
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} in deck {:?}.", self.deck),
                    "Recorded custom-show model only: nothing was played.".into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in {:?}.", self.deck),
            "Recorded custom-show model only: nothing was played.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&CustomShow> {
        let mut v: Vec<&CustomShow> = self.entries.iter().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no custom shows recorded".into());
        }
        for e in self.ordered() {
            let list = e.slide_list().unwrap_or_default();
            for n in &list {
                if *n > self.slide_count {
                    lines.push(format!(
                        "beyond-deck: show {:?} lists slide {n} of a {}-slide deck",
                        e.name, self.slide_count
                    ));
                }
            }
            if e.state == "draft" {
                lines.push(format!("draft: show {:?} is not ready", e.name));
            }
            if list.len() == 1 {
                lines.push(format!("single-slide: show {:?} shows one slide", e.name));
            }
            if e.advance == "timed" && !e.looping {
                lines.push(format!(
                    "timed-no-loop: show {:?} advances on timers but does not loop",
                    e.name
                ));
            }
        }
        let covered: Vec<u64> = self
            .entries
            .iter()
            .filter(|e| e.state == "ready")
            .flat_map(|e| e.slide_list().unwrap_or_default())
            .collect();
        let uncovered: Vec<String> = (1..=self.slide_count)
            .filter(|s| !covered.contains(s))
            .take(12)
            .map(|s| s.to_string())
            .collect();
        if !self.entries.is_empty() && !uncovered.is_empty() {
            lines.push(format!(
                "uncovered: slide(s) {} are in no ready custom show",
                uncovered.join(", ")
            ));
        }
        if lines.is_empty() {
            lines.push(format!(
                "Custom-show audit clean: {} show(s) ready.",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Custom-show plan for deck {:?} ({} slide(s)):",
            self.deck, self.slide_count
        )];
        for e in self.ordered() {
            let list = e.slide_list().unwrap_or_default();
            lines.push(format!(
                "  {}: {} slide(s) in order [{}]{}",
                e.name,
                list.len(),
                list.iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(" -> "),
                if e.looping { ", then loop" } else { "" }
            ));
        }
        lines.push("Plan only: nothing was played.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "custom shows: deck {:?}, {} slide(s), {} show(s)",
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
        lines.push("Recorded custom-show model only: nothing was played.".into());
        lines
    }
    pub fn demo() -> CustomShowsBook {
        CustomShowsBook::parse_spec("Q1 Review", "8", "Exec summary|1.2.5.8|no|manual|ready;Deep dive|3.4.6|yes|timed|ready;Appendix tour|7.9|no|timed|draft").expect("demo custom_shows book is valid")
    }
}

impl CustomShowsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-custom-shows v1\n");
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
    pub fn decode(text: &str) -> Result<CustomShowsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-custom-shows v1") {
            return Err("custom_shows file has an unknown header".into());
        }
        let mut book: Option<CustomShowsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("custom_shows file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(CustomShowsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("custom_shows entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("custom_shows file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("custom_shows file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const CUSTOM_SHOWS_FILE: &str = "custom-shows.txt";
pub fn custom_shows_path(dir: &Path) -> PathBuf {
    dir.join(CUSTOM_SHOWS_FILE)
}
pub fn load_custom_shows(dir: &Path) -> Result<Option<CustomShowsBook>, String> {
    let path = custom_shows_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "custom_shows {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("custom_shows file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("custom_shows file {} is not UTF-8", path.display()))?;
    CustomShowsBook::decode(&text).map(Some)
}
pub fn save_custom_shows(dir: &Path, book: &CustomShowsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = custom_shows_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "custom_shows {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".custom_shows.tmp-{}-{}",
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
        let mut book = CustomShowsBook::demo();
        let f = book.findings().join("\n");
        assert!(
            f.contains("beyond-deck: show \"Appendix tour\" lists slide 9"),
            "{f}"
        );
        assert!(f.contains("draft: show \"Appendix tour\""), "{f}");
        assert!(book.plan().join("\n").contains("1 -> 2 -> 5 -> 8"));
        book.apply_record("drop-slide:Appendix tour:9").unwrap();
        book.apply_record("add-slide:Appendix tour:8").unwrap();
        assert!(
            book.apply_record("add-slide:Appendix tour:8").is_err(),
            "duplicate slide"
        );
        assert!(
            book.apply_record("Exec summary|1|no|manual|ready").is_err(),
            "duplicate show"
        );
    }
    #[test]
    fn bounds_refuse() {
        assert!(CustomShowsBook::parse_spec("D", "8", "A|1.1|no|manual|ready").is_err());
        assert!(CustomShowsBook::parse_spec("D", "8", "A|-|no|manual|ready").is_err());
        assert!(CustomShowsBook::parse_spec("D", "8", "A|1|yes|manual|draft").is_err());
        assert!(CustomShowsBook::parse_spec("D", "0", "").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = CustomShowsBook::demo();
        assert_eq!(CustomShowsBook::decode(&book.encode()).unwrap(), book);
        assert!(CustomShowsBook::decode("nope\n").is_err());
        assert!(CustomShowsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(CustomShowsBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir = std::env::temp_dir().join(format!("crabby-custom_shows-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_custom_shows(&dir).unwrap(), None);
        save_custom_shows(&dir, &book).unwrap();
        assert_eq!(load_custom_shows(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(custom_shows_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(custom_shows_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, custom_shows_path(&dir)).unwrap();
            assert!(load_custom_shows(&dir).is_err());
            assert!(save_custom_shows(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
