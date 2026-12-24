//! Writer sections and headers/footers (Leap-44):
//! recorded sections with page ranges, orientation,
//! paper, header/footer text, page numbering and
//! columns, a coverage/overlap audit and a page-setup
//! plan, shared by the Writer panel, the
//! `--writer-sections` CLI and the `writer_sections` /
//! `_record` agent verbs.
//!
//! Honest scope: recorded model only. The source document is unchanged; nothing is paginated or exported.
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
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
#[allow(dead_code)]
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
#[allow(dead_code)]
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

pub const ORIENTATIONS: [&str; 2] = ["portrait", "landscape"];
pub const PAPERS: [&str; 5] = ["A4", "A5", "Letter", "Legal", "Tabloid"];
pub const NUMBERINGS: [&str; 3] = ["continue", "restart", "hidden"];
pub const MAX_PAGE: u64 = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterSection {
    pub name: String,
    pub start_page: u64,
    pub end_page: u64,
    pub orientation: String,
    pub paper: String,
    pub header_text: String,
    pub footer_text: String,
    pub numbering: String,
    pub columns: u64,
}
impl WriterSection {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "section name", 80)?;
        if self.start_page == 0 || self.end_page > MAX_PAGE || self.start_page > self.end_page {
            return Err(format!(
                "section {:?} pages {}-{} want 1..={MAX_PAGE} in order; refusing",
                self.name, self.start_page, self.end_page
            ));
        }
        one_of(&self.orientation, &ORIENTATIONS, "section orientation")?;
        one_of(&self.paper, &PAPERS, "section paper")?;
        if self.header_text != "-" {
            valid_text(&self.header_text, "section header", 120)?;
        }
        if self.footer_text != "-" {
            valid_text(&self.footer_text, "section footer", 120)?;
        }
        one_of(&self.numbering, &NUMBERINGS, "section numbering")?;
        if self.columns == 0 || self.columns > 4 {
            return Err(format!(
                "section {:?} columns {} wants 1..=4; refusing",
                self.name, self.columns
            ));
        }
        Ok(())
    }
    /// Spec: `name|start-page|end-page|orientation|paper|header|footer|numbering|columns`.
    pub fn parse_spec(spec: &str) -> Result<WriterSection, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 9 {
            return Err(format!(
                "writer section spec {spec:?} wants name|start-page|end-page|orientation|paper|header|footer|numbering|columns"
            ));
        }
        let entry = WriterSection {
            name: parts[0].trim().into(),
            start_page: num(parts[1], "writer section start-page")?,
            end_page: num(parts[2], "writer section end-page")?,
            orientation: parts[3].trim().into(),
            paper: parts[4].trim().into(),
            header_text: parts[5].trim().into(),
            footer_text: parts[6].trim().into(),
            numbering: parts[7].trim().into(),
            columns: num(parts[8], "writer section columns")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.name,
            self.start_page,
            self.end_page,
            self.orientation,
            self.paper,
            self.header_text,
            self.footer_text,
            self.numbering,
            self.columns
        )
    }
    pub fn line(&self) -> String {
        format!(
            "section {:?} pages {}-{} {} {} header {:?} footer {:?} numbering {} columns {}",
            self.name,
            self.start_page,
            self.end_page,
            self.orientation,
            self.paper,
            self.header_text,
            self.footer_text,
            self.numbering,
            self.columns
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterSectionsBook {
    pub document: String,
    pub page_count: u64,
    pub entries: Vec<WriterSection>,
}
impl Default for WriterSectionsBook {
    fn default() -> Self {
        WriterSectionsBook {
            document: "document".into(),
            page_count: 1,
            entries: Vec::new(),
        }
    }
}
impl WriterSectionsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.document, "writer section document", 120)?;
        if self.page_count == 0 || self.page_count > MAX_PAGE {
            return Err(format!(
                "section page count {} wants 1..={MAX_PAGE}; refusing",
                self.page_count
            ));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} sections; refusing"));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i]
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(&entry.name))
            {
                return Err(format!(
                    "section {:?} is recorded twice; refusing duplicate",
                    entry.name
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.document.clone(), self.page_count.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<WriterSectionsBook, String> {
        if parts.len() != 2 {
            return Err("writer section book record is malformed".into());
        }
        Ok(WriterSectionsBook {
            document: parts[0].clone(),
            page_count: num(&parts[1], "writer section page-count")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = WriterSection::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} sections; refusing"));
        }
        if self
            .entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(&entry.name))
        {
            return Err(format!(
                "section {:?} already recorded; refusing duplicate",
                entry.name
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Entries: `name|start-page|end-page|orientation|paper|header|footer|numbering|columns;...`.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<WriterSectionsBook, String> {
        let mut book = WriterSectionsBook {
            document: owner.trim().into(),
            ..WriterSectionsBook::default()
        };
        if !header.trim().is_empty() {
            book.page_count = num(header, "section page count")?;
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a named step (see module docs).
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("set-header:") {
            let Some((name, text)) = rest.split_once(':') else {
                return Err("section set-header wants set-header:<name>:<text>".into());
            };
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| format!("section {name:?} is not recorded; refusing"))?;
            let mut candidate = entry.clone();
            candidate.header_text = text.trim().into();
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Header set: {line} in document {:?}.", self.document),
                "Recorded editor model only: the source document is unchanged.".into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("set-footer:") {
            let Some((name, text)) = rest.split_once(':') else {
                return Err("section set-footer wants set-footer:<name>:<text>".into());
            };
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| format!("section {name:?} is not recorded; refusing"))?;
            let mut candidate = entry.clone();
            candidate.footer_text = text.trim().into();
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Footer set: {line} in document {:?}.", self.document),
                "Recorded editor model only: the source document is unchanged.".into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in document {:?}.", self.document),
            "Recorded editor model only: the source document is unchanged.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&WriterSection> {
        let mut entries: Vec<&WriterSection> = self.entries.iter().collect();
        entries.sort_by_key(|e| (e.start_page, e.end_page));
        entries
    }
    /// Coverage audit: beyond-document sections, page
    /// gaps, overlaps, missing header/footer, numbering
    /// restarts and landscape sections.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no writer sections recorded".into());
        }
        let ordered = self.ordered();
        for (i, e) in ordered.iter().enumerate() {
            if e.end_page > self.page_count {
                lines.push(format!(
                    "beyond-document: section {:?} ends at page {} of a {}-page document",
                    e.name, e.end_page, self.page_count
                ));
            }
            if e.header_text == "-" {
                lines.push(format!(
                    "missing-header: section {:?} has no header text",
                    e.name
                ));
            }
            if e.footer_text == "-" {
                lines.push(format!(
                    "missing-footer: section {:?} has no footer text",
                    e.name
                ));
            }
            if e.numbering == "restart" {
                lines.push(format!(
                    "numbering-restart: section {:?} restarts page numbering at page {}",
                    e.name, e.start_page
                ));
            }
            if e.orientation == "landscape" {
                lines.push(format!(
                    "landscape: section {:?} is landscape {} (pages {}-{})",
                    e.name, e.paper, e.start_page, e.end_page
                ));
            }
            if let Some(next) = ordered.get(i + 1) {
                if next.start_page <= e.end_page {
                    lines.push(format!(
                        "overlap: section {:?} (pages {}-{}) overlaps {:?} (pages {}-{})",
                        e.name, e.start_page, e.end_page, next.name, next.start_page, next.end_page
                    ));
                } else if next.start_page > e.end_page + 1 {
                    lines.push(format!(
                        "page-gap: pages {}-{} belong to no recorded section",
                        e.end_page + 1,
                        next.start_page - 1
                    ));
                }
            }
        }
        if let Some(first) = ordered.first() {
            if first.start_page > 1 {
                lines.push(format!(
                    "page-gap: pages 1-{} belong to no recorded section",
                    first.start_page - 1
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Section audit clean: {} section(s) over {} page(s).",
                self.entries.len(),
                self.page_count
            ));
        }
        lines
    }
    /// Page-setup plan in page order. A plan, never a
    /// pagination or export.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Page-setup plan for document {:?} ({} page(s)):",
            self.document, self.page_count
        )];
        for e in self.ordered() {
            lines.push(format!(
                "  pages {}-{}: {:?} {} {} {} column(s), numbering {}",
                e.start_page, e.end_page, e.name, e.orientation, e.paper, e.columns, e.numbering
            ));
        }
        lines.push(
            "Plan only: headers, footers and numbering are recorded text; nothing was paginated or exported."
                .into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "writer sections: {:?}, {} page(s), {} section(s)",
            self.document,
            self.page_count,
            self.entries.len()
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
        lines.push("Recorded editor model only: the source document is unchanged.".into());
        lines
    }
    pub fn demo() -> WriterSectionsBook {
        WriterSectionsBook::parse_spec("Annual Report", "16", "Front|1|2|portrait|A4|-|-|hidden|1;Body|3|10|portrait|A4|Annual Report|Page|restart|1;Appendix|12|14|landscape|A4|Appendix|Page|continue|2")
            .expect("demo writer section book is valid")
    }
}

impl WriterSectionsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-writer-sections v1\n");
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
    pub fn decode(text: &str) -> Result<WriterSectionsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-writer-sections v1") {
            return Err("writer section file has an unknown header".into());
        }
        let mut book: Option<WriterSectionsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("writer section file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(WriterSectionsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("writer section entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "writer section file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("writer section file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const WRITER_SECTIONS_FILE: &str = "writer-sections.txt";
pub fn writer_sections_path(dir: &Path) -> PathBuf {
    dir.join(WRITER_SECTIONS_FILE)
}
pub fn load_writer_sections(dir: &Path) -> Result<Option<WriterSectionsBook>, String> {
    let path = writer_sections_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "writer section {} is not a regular non-symlink file; refusing",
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
            "writer section file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("writer section file {} is not UTF-8", path.display()))?;
    WriterSectionsBook::decode(&text).map(Some)
}
pub fn save_writer_sections(dir: &Path, book: &WriterSectionsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = writer_sections_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "writer section {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".writer_sections.tmp-{}-{}",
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
    fn demo_audit_and_plan() {
        let book = WriterSectionsBook::demo();
        let findings = book.findings().join("\n");
        assert!(
            findings.contains("missing-header: section \"Front\""),
            "{findings}"
        );
        assert!(findings.contains("page-gap: pages 11-11"), "{findings}");
        assert!(
            findings.contains("numbering-restart: section \"Body\""),
            "{findings}"
        );
        assert!(book.plan().join("\n").contains("landscape"));
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(
            WriterSectionsBook::parse_spec("D", "9", "A|5|2|portrait|A4|H|F|continue|1").is_err()
        );
        assert!(
            WriterSectionsBook::parse_spec("D", "9", "A|1|2|sideways|A4|H|F|continue|1").is_err()
        );
        assert!(
            WriterSectionsBook::parse_spec("D", "9", "A|1|2|portrait|A4|H|F|continue|9").is_err()
        );
        assert!(WriterSectionsBook::parse_spec(
            "D",
            "9",
            "A|1|2|portrait|A4|password=x|F|continue|1"
        )
        .is_err());
        let mut book = WriterSectionsBook::demo();
        assert!(
            book.apply_record("body|15|16|portrait|A4|H|F|continue|1")
                .is_err(),
            "duplicate"
        );
        assert!(book.apply_record("set-header:Nope:Title").is_err());
        book.apply_record("set-header:Front:Annual Report").unwrap();
        assert!(!book.findings().join("\n").contains("missing-header:"));
        let overlap = WriterSectionsBook::parse_spec(
            "D",
            "9",
            "A|1|5|portrait|A4|H|F|continue|1;B|4|9|portrait|A4|H|F|continue|1",
        )
        .unwrap();
        assert!(overlap.findings().join("\n").contains("overlap:"));
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = WriterSectionsBook::demo();
        assert_eq!(WriterSectionsBook::decode(&book.encode()).unwrap(), book);
        assert!(WriterSectionsBook::decode("nope\n").is_err());
        assert!(WriterSectionsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-writer_sections-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_writer_sections(&dir).unwrap(), None);
        save_writer_sections(&dir, &book).unwrap();
        assert_eq!(load_writer_sections(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(writer_sections_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(writer_sections_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, writer_sections_path(&dir)).unwrap();
            assert!(load_writer_sections(&dir).is_err());
            assert!(save_writer_sections(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
