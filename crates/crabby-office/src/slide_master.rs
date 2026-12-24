//! Slide master editor (Leap-42): recorded master layouts,
//! placeholders, theme colours and fonts over the existing
//! fixed export XML, with a layout audit (missing
//! placeholders, contrast) and an apply-to-slides plan,
//! shared by the Slides panel, the `--slide-master` CLI and
//! the `slides_slide_master` / `_record` agent verbs.
//!
//! Honest scope: recorded editor model only. No deck is
//! read, nothing is rendered or exported here and the
//! export writer still emits its fixed master; the plan
//! says what an apply would change. Persistence is strict
//! atomic owner-only (0600); symlink / corrupt / oversized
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
    if text.chars().any(|c| c.is_control()) {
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
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}
pub const SLIDE_MASTER_FILE: &str = "slide-master.txt";

pub const LAYOUT_KINDS: [&str; 6] = [
    "title",
    "title-content",
    "section",
    "two-content",
    "blank",
    "caption",
];
pub const PLACEHOLDERS: [&str; 6] = ["title", "body", "image", "footer", "date", "slide-number"];

fn valid_colour(text: &str, what: &str) -> Result<(), String> {
    let hex = text.strip_prefix('#').unwrap_or("");
    if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "slide master {what} colour {text:?} wants #RRGGBB; refusing"
        ));
    }
    Ok(())
}
fn luminance(colour: &str) -> f64 {
    let h = colour.trim_start_matches('#');
    let ch = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0) as f64 / 255.0;
    let lin = |v: f64| {
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(ch(0)) + 0.7152 * lin(ch(2)) + 0.0722 * lin(ch(4))
}
pub fn contrast_ratio(a: &str, b: &str) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterLayout {
    pub name: String,
    pub kind: String,
    pub placeholders: Vec<String>,
    pub slides_using: u64,
}
impl MasterLayout {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "slide master layout name", 80)?;
        if !LAYOUT_KINDS.contains(&self.kind.as_str()) {
            return Err(format!(
                "slide master layout kind {:?} wants one of {}; refusing",
                self.kind,
                LAYOUT_KINDS.join("|")
            ));
        }
        for p in &self.placeholders {
            if !PLACEHOLDERS.contains(&p.as_str()) {
                return Err(format!(
                    "slide master placeholder {p:?} wants one of {}; refusing",
                    PLACEHOLDERS.join("|")
                ));
            }
        }
        let mut seen = self.placeholders.clone();
        seen.sort();
        seen.dedup();
        if seen.len() != self.placeholders.len() {
            return Err(format!(
                "slide master layout {:?} repeats a placeholder; refusing",
                self.name
            ));
        }
        if self.kind == "blank" && !self.placeholders.is_empty() {
            return Err(format!(
                "slide master blank layout {:?} must hold no placeholders; refusing",
                self.name
            ));
        }
        if self.slides_using > 100_000 {
            return Err("slide master slides-using over 100000; refusing".into());
        }
        Ok(())
    }
    /// Spec: `name|kind|placeholder,placeholder|slides_using`
    /// (placeholders may be `-` for none).
    pub fn parse_spec(spec: &str) -> Result<MasterLayout, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 4 {
            return Err(format!(
                "slide master layout spec {spec:?} wants name|kind|placeholders|slides_using"
            ));
        }
        let placeholders = if parts[2].trim() == "-" || parts[2].trim().is_empty() {
            Vec::new()
        } else {
            parts[2].split(',').map(|p| p.trim().to_string()).collect()
        };
        let layout = MasterLayout {
            name: parts[0].trim().into(),
            kind: parts[1].trim().into(),
            placeholders,
            slides_using: num(parts[3], "slide master slides-using")?,
        };
        layout.validate()?;
        Ok(layout)
    }
    pub fn line(&self) -> String {
        format!(
            "layout {:?} ({}) placeholders [{}], {} slide(s) using it",
            self.name,
            self.kind,
            if self.placeholders.is_empty() {
                "none".into()
            } else {
                self.placeholders.join(", ")
            },
            self.slides_using
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideMasterBook {
    pub deck: String,
    pub theme: String,
    pub background: String,
    pub ink: String,
    pub accent: String,
    pub heading_font: String,
    pub body_font: String,
    pub layouts: Vec<MasterLayout>,
}
impl Default for SlideMasterBook {
    fn default() -> Self {
        SlideMasterBook {
            deck: "deck".into(),
            theme: "Crabby".into(),
            background: "#FFFFFF".into(),
            ink: "#1A1A1A".into(),
            accent: "#C2410C".into(),
            heading_font: "Sans".into(),
            body_font: "Sans".into(),
            layouts: Vec::new(),
        }
    }
}
impl SlideMasterBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.deck, "slide master deck", 120)?;
        valid_text(&self.theme, "slide master theme", 80)?;
        valid_colour(&self.background, "background")?;
        valid_colour(&self.ink, "ink")?;
        valid_colour(&self.accent, "accent")?;
        valid_text(&self.heading_font, "slide master heading font", 60)?;
        valid_text(&self.body_font, "slide master body font", 60)?;
        if self.layouts.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} layouts; refusing"));
        }
        for (i, layout) in self.layouts.iter().enumerate() {
            layout.validate()?;
            if self.layouts[..i]
                .iter()
                .any(|l| l.name.eq_ignore_ascii_case(&layout.name))
            {
                return Err(format!(
                    "slide master layout {:?} is recorded twice; refusing",
                    layout.name
                ));
            }
        }
        Ok(())
    }
    /// Theme spec: `theme|background|ink|accent|heading|body`;
    /// layouts: `name|kind|placeholders|using;...`.
    pub fn parse_spec(deck: &str, theme: &str, layouts: &str) -> Result<SlideMasterBook, String> {
        let mut book = SlideMasterBook {
            deck: deck.trim().into(),
            ..SlideMasterBook::default()
        };
        if !theme.trim().is_empty() {
            let parts: Vec<&str> = theme.split('|').collect();
            if parts.len() != 6 {
                return Err(format!("slide master theme spec {theme:?} wants theme|background|ink|accent|heading-font|body-font"));
            }
            book.theme = parts[0].trim().into();
            book.background = parts[1].trim().into();
            book.ink = parts[2].trim().into();
            book.accent = parts[3].trim().into();
            book.heading_font = parts[4].trim().into();
            book.body_font = parts[5].trim().into();
        }
        for part in layouts.split(';').filter(|p| !p.trim().is_empty()) {
            book.record(MasterLayout::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }
    pub fn record(&mut self, layout: MasterLayout) -> Result<String, String> {
        layout.validate()?;
        if self.layouts.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} layouts; refusing"));
        }
        if self
            .layouts
            .iter()
            .any(|l| l.name.eq_ignore_ascii_case(&layout.name))
        {
            return Err(format!(
                "slide master layout {:?} already recorded; refusing duplicate",
                layout.name
            ));
        }
        let line = layout.line();
        self.layouts.push(layout);
        Ok(line)
    }
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let line = self.record(MasterLayout::parse_spec(spec)?)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in deck {:?}.", self.deck),
            "Editor model only: no slide was rendered, changed or exported.".into(),
        ])
    }
    pub fn total_slides(&self) -> u64 {
        self.layouts.iter().map(|l| l.slides_using).sum()
    }
    /// Layout audit: missing placeholders, contrast, unused.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.layouts.is_empty() {
            lines.push("empty: no master layouts recorded".into());
        }
        let ratio = contrast_ratio(&self.background, &self.ink);
        if ratio < 4.5 {
            lines.push(format!(
                "contrast: ink {} on background {} is {ratio:.2}:1, under the 4.5:1 text floor",
                self.ink, self.background
            ));
        }
        if self.accent.eq_ignore_ascii_case(&self.background) {
            lines.push("contrast: accent equals the background, accents would be invisible".into());
        }
        for layout in &self.layouts {
            let needs_title = matches!(
                layout.kind.as_str(),
                "title" | "title-content" | "section" | "two-content" | "caption"
            );
            if needs_title && !layout.placeholders.iter().any(|p| p == "title") {
                lines.push(format!(
                    "missing-placeholder: layout {:?} ({}) has no title placeholder",
                    layout.name, layout.kind
                ));
            }
            if matches!(layout.kind.as_str(), "title-content" | "two-content")
                && !layout.placeholders.iter().any(|p| p == "body")
            {
                lines.push(format!(
                    "missing-placeholder: layout {:?} ({}) has no body placeholder",
                    layout.name, layout.kind
                ));
            }
            if layout.slides_using == 0 {
                lines.push(format!(
                    "unused: layout {:?} is used by no recorded slide",
                    layout.name
                ));
            }
        }
        if !self.layouts.is_empty()
            && !self
                .layouts
                .iter()
                .any(|l| l.placeholders.iter().any(|p| p == "slide-number"))
        {
            lines.push("missing-placeholder: no layout carries a slide-number placeholder".into());
        }
        if lines.is_empty() {
            lines.push(format!("Master audit clean: contrast {ratio:.2}:1, placeholders complete, every layout used."));
        }
        lines
    }
    /// What applying this master would change, per layout.
    pub fn apply_plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Apply plan for deck {:?}: theme {:?}, {} on {}, accent {}, fonts {}/{}",
            self.deck,
            self.theme,
            self.ink,
            self.background,
            self.accent,
            self.heading_font,
            self.body_font
        )];
        for layout in &self.layouts {
            lines.push(format!(
                "  {} slide(s) on {:?} would take placeholders [{}]",
                layout.slides_using,
                layout.name,
                if layout.placeholders.is_empty() {
                    "none".into()
                } else {
                    layout.placeholders.join(", ")
                }
            ));
        }
        lines.push(format!("Plan only: {} recorded slide(s) named; no slide was changed, rendered or exported, and the export writer still emits its fixed master.", self.total_slides()));
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "slide master: {:?} theme {:?}, {} layout(s), {} recorded slide(s), contrast {:.2}:1",
            self.deck,
            self.theme,
            self.layouts.len(),
            self.total_slides(),
            contrast_ratio(&self.background, &self.ink)
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.layouts
                .iter()
                .take(max)
                .map(|l| format!("  {}", l.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.apply_plan().into_iter().take(max));
        lines.push(
            "Recorded editor model only: no deck was read and nothing was rendered or exported."
                .into(),
        );
        lines
    }
    pub fn demo() -> SlideMasterBook {
        SlideMasterBook::parse_spec("Q1 Review",
            "Crabby Light|#FFFFFF|#1A1A1A|#C2410C|Sans Bold|Sans",
            "Title Slide|title|title,footer,slide-number|1;Title and Content|title-content|title,body,slide-number|9;Section|section|body|3;Blank|blank|-|0")
            .expect("demo slide master book is valid")
    }
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-slide-master v1\n");
        out.push_str(&format!(
            "book: {}|{}|{}|{}|{}|{}|{}\n",
            esc(&self.deck),
            esc(&self.theme),
            self.background,
            self.ink,
            self.accent,
            esc(&self.heading_font),
            esc(&self.body_font)
        ));
        for l in &self.layouts {
            out.push_str(&format!(
                "layout: {}|{}|{}|{}\n",
                esc(&l.name),
                l.kind,
                if l.placeholders.is_empty() {
                    "-".into()
                } else {
                    l.placeholders.join(",")
                },
                l.slides_using
            ));
        }
        out
    }
    pub fn decode(text: &str) -> Result<SlideMasterBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-slide-master v1") {
            return Err("slide master file has an unknown header".into());
        }
        let mut book: Option<SlideMasterBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("slide master file repeats the book record".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 7 {
                    return Err(format!("slide master record {line:?} is malformed"));
                }
                book = Some(SlideMasterBook {
                    deck: unesc(parts[0])?,
                    theme: unesc(parts[1])?,
                    background: parts[2].into(),
                    ink: parts[3].into(),
                    accent: parts[4].into(),
                    heading_font: unesc(parts[5])?,
                    body_font: unesc(parts[6])?,
                    layouts: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("layout: ") {
                let book = book
                    .as_mut()
                    .ok_or("slide master layout before the book record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 4 {
                    return Err(format!("slide master record {line:?} is malformed"));
                }
                book.record(MasterLayout {
                    name: unesc(parts[0])?,
                    kind: parts[1].into(),
                    placeholders: if parts[2] == "-" {
                        Vec::new()
                    } else {
                        parts[2].split(',').map(str::to_string).collect()
                    },
                    slides_using: parts[3]
                        .parse()
                        .map_err(|_| "slide master slides-using is malformed".to_string())?,
                })?;
            } else {
                return Err(format!("slide master file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("slide master file has no book record")?;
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
                return Err("bad escape at end of slide-master file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in slide-master file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in slide-master file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "slide-master file is not UTF-8".to_string())
}
pub fn slide_master_path(dir: &Path) -> PathBuf {
    dir.join(SLIDE_MASTER_FILE)
}
pub fn load_slide_master(dir: &Path) -> Result<Option<SlideMasterBook>, String> {
    let path = slide_master_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "slide-master {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("slide-master file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("slide-master file {} is not UTF-8", path.display()))?;
    SlideMasterBook::decode(&text).map(Some)
}
pub fn save_slide_master(dir: &Path, book: &SlideMasterBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = slide_master_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "slide-master {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".slide-master.tmp-{}-{}",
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
    fn master_audit_and_apply_plan() {
        let book = SlideMasterBook::demo();
        assert_eq!(book.total_slides(), 13);
        let findings = book.findings().join("\n");
        assert!(
            findings.contains("missing-placeholder: layout \"Section\""),
            "{findings}"
        );
        assert!(findings.contains("unused: layout \"Blank\""), "{findings}");
        assert!(book
            .apply_plan()
            .join("\n")
            .contains("9 slide(s) on \"Title and Content\""));
        assert!(contrast_ratio("#000000", "#FFFFFF") > 20.0);
        let low = SlideMasterBook::parse_spec(
            "D",
            "T|#FFFFFF|#EEEEEE|#FFFFFF|Sans|Sans",
            "A|title|title|1",
        )
        .unwrap();
        assert!(low.findings().join("\n").contains("contrast:"));
    }
    #[test]
    fn master_bounds_and_duplicates_refuse() {
        assert!(SlideMasterBook::parse_spec(
            "D",
            "T|red|#000000|#111111|Sans|Sans",
            "A|title|title|1"
        )
        .is_err());
        assert!(SlideMasterBook::parse_spec("D", "", "A|weird|title|1").is_err());
        assert!(SlideMasterBook::parse_spec("D", "", "A|blank|title|1").is_err());
        assert!(SlideMasterBook::parse_spec("D", "", "A|title|title,title|1").is_err());
        let mut book = SlideMasterBook::demo();
        assert!(
            book.apply_record("Title Slide|title|title|1").is_err(),
            "duplicate"
        );
        book.apply_record("Caption|caption|title,image,slide-number|2")
            .unwrap();
        assert_eq!(book.layouts.len(), 5);
        assert!(SlideMasterBook::parse_spec("password=x", "", "A|title|title|1").is_err());
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SlideMasterBook::demo();
        assert_eq!(SlideMasterBook::decode(&book.encode()).unwrap(), book);
        assert!(SlideMasterBook::decode("nope\n").is_err());
        assert!(SlideMasterBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-slide-master-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_slide_master(&dir).unwrap(), None);
        save_slide_master(&dir, &book).unwrap();
        assert_eq!(load_slide_master(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(slide_master_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(slide_master_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, slide_master_path(&dir)).unwrap();
            assert!(load_slide_master(&dir).is_err());
            assert!(save_slide_master(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
