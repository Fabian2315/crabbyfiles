//! Slides handouts (Leap-41): recorded handout layout for
//! a deck (slides per page, ruled notes lines, header and
//! footer, slide titles with speaker-notes word counts)
//! with a page plan and print-readiness findings, shared
//! by the Slides panel, the `--handouts` CLI and the
//! `slides_handouts` / `slides_handouts_record` agent verbs.
//!
//! Honest scope: recorded layout model over supplied slide
//! titles. No deck is read, no page is rendered or printed
//! and no PDF is produced here; the page plan is labelled
//! a preview. Persistence is strict atomic owner-only
//! (0600); symlink / corrupt / oversized files are refused
//! and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const HANDOUTS_FILE: &str = "handouts.txt";
pub const MAX_HANDOUTS_BYTES: usize = 256 * 1024;
pub const MAX_SLIDES: usize = 500;
pub const MAX_NOTES_LINES: u64 = 12;
pub const ALLOWED_PER_PAGE: [u64; 6] = [1, 2, 3, 4, 6, 9];

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("handouts {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("handouts {what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("handouts {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "handouts {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoutSlide {
    pub title: String,
    pub notes_words: u64,
}

impl HandoutSlide {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.title, "slide title", 160)?;
        if self.notes_words > 100_000 {
            return Err(format!(
                "handouts slide {:?} notes {} words over 100000; refusing",
                self.title, self.notes_words
            ));
        }
        Ok(())
    }
    /// Spec: `title|notes_words`.
    pub fn parse_spec(spec: &str) -> Result<HandoutSlide, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 2 {
            return Err(format!(
                "handout slide spec {spec:?} wants title|notes_words"
            ));
        }
        let slide = HandoutSlide {
            title: parts[0].trim().into(),
            notes_words: parts[1]
                .trim()
                .parse()
                .map_err(|_| format!("handout notes words wants a number, got {:?}", parts[1]))?,
        };
        slide.validate()?;
        Ok(slide)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoutsBook {
    pub deck: String,
    pub per_page: u64,
    pub notes_lines: u64,
    pub header: String,
    pub footer: String,
    pub slides: Vec<HandoutSlide>,
}

impl Default for HandoutsBook {
    fn default() -> Self {
        HandoutsBook {
            deck: "deck".into(),
            per_page: 3,
            notes_lines: 4,
            header: String::new(),
            footer: String::new(),
            slides: Vec::new(),
        }
    }
}

impl HandoutsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.deck, "deck", 120)?;
        if !ALLOWED_PER_PAGE.contains(&self.per_page) {
            return Err(format!(
                "handouts slides per page {} wants one of 1|2|3|4|6|9; refusing, not clamping",
                self.per_page
            ));
        }
        if self.notes_lines > MAX_NOTES_LINES {
            return Err(format!(
                "handouts notes lines {} over {MAX_NOTES_LINES}; refusing, not clamping",
                self.notes_lines
            ));
        }
        if !self.header.is_empty() {
            valid_text(&self.header, "header", 120)?;
        }
        if !self.footer.is_empty() {
            valid_text(&self.footer, "footer", 120)?;
        }
        if self.slides.len() > MAX_SLIDES {
            return Err(format!("already {MAX_SLIDES} slides; refusing"));
        }
        for slide in &self.slides {
            slide.validate()?;
        }
        Ok(())
    }

    /// Layout spec: `per_page:notes_lines:header:footer`
    /// (header/footer may be empty, no ':' inside them).
    /// Slides: `title|notes_words;...`.
    pub fn parse_spec(deck: &str, layout: &str, slides: &str) -> Result<HandoutsBook, String> {
        let mut book = HandoutsBook {
            deck: deck.trim().into(),
            ..HandoutsBook::default()
        };
        if !layout.trim().is_empty() {
            let parts: Vec<&str> = layout.split(':').collect();
            if parts.len() != 4 {
                return Err(format!(
                    "handout layout spec {layout:?} wants per_page:notes_lines:header:footer"
                ));
            }
            book.per_page = parts[0]
                .trim()
                .parse()
                .map_err(|_| format!("handout per-page wants a number, got {:?}", parts[0]))?;
            book.notes_lines = parts[1]
                .trim()
                .parse()
                .map_err(|_| format!("handout notes lines wants a number, got {:?}", parts[1]))?;
            book.header = parts[2].trim().into();
            book.footer = parts[3].trim().into();
        }
        for part in slides.split(';').filter(|p| !p.trim().is_empty()) {
            book.record(HandoutSlide::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }

    pub fn record(&mut self, slide: HandoutSlide) -> Result<String, String> {
        slide.validate()?;
        if self.slides.len() >= MAX_SLIDES {
            return Err(format!("already {MAX_SLIDES} slides; refusing"));
        }
        let line = format!(
            "slide {} {:?} ({} notes word(s))",
            self.slides.len() + 1,
            slide.title,
            slide.notes_words
        );
        self.slides.push(slide);
        Ok(line)
    }

    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let slide = HandoutSlide::parse_spec(spec)?;
        let line = self.record(slide)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in deck {:?}.", self.deck),
            "Layout model only: nothing was rendered or printed.".into(),
        ])
    }

    pub fn page_count(&self) -> usize {
        if self.slides.is_empty() {
            0
        } else {
            self.slides.len().div_ceil(self.per_page as usize)
        }
    }

    /// Preview page plan naming exact slide ranges.
    pub fn page_plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Handout preview for {:?}: {} slide(s), {} per page, {} notes line(s) each, {} page(s)",
            self.deck,
            self.slides.len(),
            self.per_page,
            self.notes_lines,
            self.page_count()
        )];
        if !self.header.is_empty() {
            lines.push(format!("  header: {:?}", self.header));
        }
        if !self.footer.is_empty() {
            lines.push(format!("  footer: {:?}", self.footer));
        }
        for page in 0..self.page_count() {
            let start = page * self.per_page as usize;
            let end = (start + self.per_page as usize).min(self.slides.len());
            let titles: Vec<String> = self.slides[start..end]
                .iter()
                .enumerate()
                .map(|(i, s)| format!("{}. {}", start + i + 1, s.title))
                .collect();
            lines.push(format!("  page {}: {}", page + 1, titles.join(" | ")));
        }
        lines.push("Preview only: no page was rendered, printed or exported.".into());
        lines
    }

    /// Print-readiness findings over the recorded layout.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.slides.is_empty() {
            lines.push("empty: no slides recorded, nothing to print".into());
        }
        for (i, slide) in self.slides.iter().enumerate() {
            if slide.notes_words == 0 {
                lines.push(format!(
                    "no-notes: slide {} {:?} has no speaker notes for the handout",
                    i + 1,
                    slide.title
                ));
            }
        }
        if self.notes_lines == 0 && self.per_page == 3 {
            lines.push("layout: 3-per-page with 0 notes lines wastes the notes column".into());
        }
        if self.header.is_empty() && self.footer.is_empty() && !self.slides.is_empty() {
            lines.push("layout: no header or footer recorded for page identification".into());
        }
        if lines.is_empty() {
            lines.push("Handout layout ready: notes present, header/footer set.".into());
        }
        lines
    }

    pub fn summary(&self) -> String {
        format!(
            "handouts: {:?} {} slide(s), {} per page, {} page(s), {} notes line(s)",
            self.deck,
            self.slides.len(),
            self.per_page,
            self.page_count(),
            self.notes_lines
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(self.page_plan().into_iter().skip(1).take(max));
        lines.extend(self.findings().into_iter().take(max));
        lines.push("Recorded layout model only: no deck was read and nothing was printed.".into());
        lines
    }

    pub fn demo() -> HandoutsBook {
        HandoutsBook::parse_spec(
            "Q1 Review",
            "3:4:Q1 Review handout:Page",
            "Welcome|42;Revenue|120;Costs|95;Roadmap|0;Questions|18",
        )
        .expect("demo handouts book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-handouts v1\n");
        out.push_str(&format!(
            "book: {}|{}|{}|{}|{}\n",
            esc(&self.deck),
            self.per_page,
            self.notes_lines,
            esc(&self.header),
            esc(&self.footer)
        ));
        for s in &self.slides {
            out.push_str(&format!("slide: {}|{}\n", esc(&s.title), s.notes_words));
        }
        out
    }

    pub fn decode(text: &str) -> Result<HandoutsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-handouts v1") {
            return Err("handouts file has an unknown header".into());
        }
        let mut book: Option<HandoutsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("handouts file repeats the book record".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 5 {
                    return Err(format!("handouts record {line:?} is malformed"));
                }
                book = Some(HandoutsBook {
                    deck: unesc(parts[0])?,
                    per_page: parts[1]
                        .parse()
                        .map_err(|_| "handouts per-page is malformed".to_string())?,
                    notes_lines: parts[2]
                        .parse()
                        .map_err(|_| "handouts notes lines is malformed".to_string())?,
                    header: unesc(parts[3])?,
                    footer: unesc(parts[4])?,
                    slides: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("slide: ") {
                let book = book
                    .as_mut()
                    .ok_or("handouts slide before the book record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err(format!("handouts record {line:?} is malformed"));
                }
                book.record(HandoutSlide {
                    title: unesc(parts[0])?,
                    notes_words: parts[1]
                        .parse()
                        .map_err(|_| "handouts notes words is malformed".to_string())?,
                })?;
            } else {
                return Err(format!("handouts file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("handouts file has no book record")?;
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
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of handouts file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in handouts file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in handouts file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "handouts file is not UTF-8".to_string())
}

pub fn handouts_path(dir: &Path) -> PathBuf {
    dir.join(HANDOUTS_FILE)
}

pub fn load_handouts(dir: &Path) -> Result<Option<HandoutsBook>, String> {
    let path = handouts_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "handouts {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_HANDOUTS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_HANDOUTS_BYTES {
        return Err(format!("handouts file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("handouts file {} is not UTF-8", path.display()))?;
    HandoutsBook::decode(&text).map(Some)
}

pub fn save_handouts(dir: &Path, book: &HandoutsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = handouts_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "handouts {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".handouts.tmp-{}-{}",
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
    fn handout_pages_and_findings() {
        let book = HandoutsBook::demo();
        assert_eq!(book.page_count(), 2);
        let plan = book.page_plan().join("\n");
        assert!(
            plan.contains("page 1: 1. Welcome | 2. Revenue | 3. Costs"),
            "{plan}"
        );
        assert!(plan.contains("page 2: 4. Roadmap | 5. Questions"), "{plan}");
        assert!(plan.contains("Preview only"), "{plan}");
        assert!(book.findings().join("\n").contains("no-notes: slide 4"));
        let nine = HandoutsBook::parse_spec("D", "9:0::", "A|1;B|2").unwrap();
        assert_eq!(nine.page_count(), 1);
    }

    #[test]
    fn layout_bounds_refuse_not_clamp() {
        assert!(
            HandoutsBook::parse_spec("D", "5:4::", "A|1").is_err(),
            "5 per page"
        );
        assert!(
            HandoutsBook::parse_spec("D", "3:99::", "A|1").is_err(),
            "notes lines"
        );
        assert!(HandoutsBook::parse_spec("D", "3:4:password=x:", "A|1").is_err());
        let mut book = HandoutsBook::demo();
        book.apply_record("Appendix|30").unwrap();
        assert_eq!(book.slides.len(), 6);
        assert!(book.apply_record("Bad|notanumber").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = HandoutsBook::demo();
        assert_eq!(HandoutsBook::decode(&book.encode()).unwrap(), book);
        assert!(HandoutsBook::decode("nope\n").is_err());
        assert!(HandoutsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-handouts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_handouts(&dir).unwrap(), None);
        save_handouts(&dir, &book).unwrap();
        assert_eq!(load_handouts(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(handouts_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(handouts_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, handouts_path(&dir)).unwrap();
            assert!(load_handouts(&dir).is_err());
            assert!(save_handouts(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
