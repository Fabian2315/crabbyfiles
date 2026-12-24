//! Writer footnote/endnote manager (Leap-44): recorded
//! notes with kind, anchor page, marker, text and
//! state, an orphan/duplicate-marker/beyond-page audit
//! and a numbering plan, shared by the Writer panel,
//! the `--footnote-manager` CLI and the
//! `footnote_manager` / `_record` agent verbs.
//!
//! Honest scope: recorded model only. The source document is unchanged; no note is inserted or renumbered.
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

pub const KINDS: [&str; 2] = ["footnote", "endnote"];
pub const STATES: [&str; 3] = ["active", "orphaned", "resolved"];
pub const MAX_PAGE: u64 = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FootnoteEntry {
    pub id: String,
    pub kind: String,
    pub anchor_page: u64,
    pub marker: String,
    pub text: String,
    pub state: String,
}
impl FootnoteEntry {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.id, "note id", 60)?;
        one_of(&self.kind, &KINDS, "note kind")?;
        if self.anchor_page == 0 || self.anchor_page > MAX_PAGE {
            return Err(format!(
                "note {:?} anchor page {} wants 1..={MAX_PAGE}; refusing",
                self.id, self.anchor_page
            ));
        }
        valid_text(&self.marker, "note marker", 12)?;
        valid_text(&self.text, "note text", 300)?;
        one_of(&self.state, &STATES, "note state")?;
        Ok(())
    }
    /// Spec: `id|kind|anchor-page|marker|text|state`.
    pub fn parse_spec(spec: &str) -> Result<FootnoteEntry, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!(
                "footnote spec {spec:?} wants id|kind|anchor-page|marker|text|state"
            ));
        }
        let entry = FootnoteEntry {
            id: parts[0].trim().into(),
            kind: parts[1].trim().into(),
            anchor_page: num(parts[2], "footnote anchor-page")?,
            marker: parts[3].trim().into(),
            text: parts[4].trim().into(),
            state: parts[5].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.id, self.kind, self.anchor_page, self.marker, self.text, self.state
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {:?} marker {:?} page {} [{}] {:?}",
            self.kind, self.id, self.marker, self.anchor_page, self.state, self.text
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FootnoteManagerBook {
    pub document: String,
    pub page_count: u64,
    pub entries: Vec<FootnoteEntry>,
}
impl Default for FootnoteManagerBook {
    fn default() -> Self {
        FootnoteManagerBook {
            document: "document".into(),
            page_count: 1,
            entries: Vec::new(),
        }
    }
}
impl FootnoteManagerBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.document, "footnote document", 120)?;
        if self.page_count == 0 || self.page_count > MAX_PAGE {
            return Err(format!(
                "footnote page count {} wants 1..={MAX_PAGE}; refusing",
                self.page_count
            ));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} notes; refusing"));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i]
                .iter()
                .any(|e| e.id.eq_ignore_ascii_case(&entry.id))
            {
                return Err(format!(
                    "note {:?} is recorded twice; refusing duplicate",
                    entry.id
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.document.clone(), self.page_count.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<FootnoteManagerBook, String> {
        if parts.len() != 2 {
            return Err("footnote book record is malformed".into());
        }
        Ok(FootnoteManagerBook {
            document: parts[0].clone(),
            page_count: num(&parts[1], "footnote page-count")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = FootnoteEntry::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} notes; refusing"));
        }
        if self
            .entries
            .iter()
            .any(|e| e.id.eq_ignore_ascii_case(&entry.id))
        {
            return Err(format!(
                "note {:?} already recorded; refusing duplicate",
                entry.id
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Entries: `id|kind|anchor-page|marker|text|state;...`.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<FootnoteManagerBook, String> {
        let mut book = FootnoteManagerBook {
            document: owner.trim().into(),
            ..FootnoteManagerBook::default()
        };
        if !header.trim().is_empty() {
            book.page_count = num(header, "footnote page count")?;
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
        if let Some(rest) = spec.strip_prefix("reanchor:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 2 {
                return Err("note reanchor wants reanchor:<id>:<page>".into());
            }
            let page = num(parts[1], "note anchor page")?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.id.eq_ignore_ascii_case(parts[0].trim()))
                .ok_or_else(|| format!("note {:?} is not recorded; refusing", parts[0]))?;
            if entry.state != "orphaned" {
                return Err(format!(
                    "note {:?} is {}, only an orphaned note can be reanchored; refusing",
                    entry.id, entry.state
                ));
            }
            let mut candidate = entry.clone();
            candidate.anchor_page = page;
            candidate.state = "active".into();
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Reanchored {line} in document {:?}.", self.document),
                "Recorded editor model only: the source document is unchanged.".into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("resolve:") {
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.id.eq_ignore_ascii_case(rest.trim()))
                .ok_or_else(|| format!("note {rest:?} is not recorded; refusing"))?;
            if entry.state == "resolved" {
                return Err(format!("note {:?} is already resolved; refusing", entry.id));
            }
            entry.state = "resolved".into();
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Resolved {line} in document {:?}.", self.document),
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
    pub fn ordered(&self) -> Vec<&FootnoteEntry> {
        let mut entries: Vec<&FootnoteEntry> = self.entries.iter().collect();
        entries.sort_by(|a, b| {
            (a.kind.as_str(), a.anchor_page, a.id.as_str()).cmp(&(
                b.kind.as_str(),
                b.anchor_page,
                b.id.as_str(),
            ))
        });
        entries
    }
    /// Audit: orphaned notes, duplicate markers within a
    /// kind, anchors beyond the document, long notes and
    /// unresolved endnotes.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no footnotes or endnotes recorded".into());
        }
        let ordered = self.ordered();
        for (i, e) in ordered.iter().enumerate() {
            if e.state == "orphaned" {
                lines.push(format!(
                    "orphaned: {} {:?} lost its anchor (recorded page {})",
                    e.kind, e.id, e.anchor_page
                ));
            }
            if e.anchor_page > self.page_count {
                lines.push(format!(
                    "beyond-document: {} {:?} anchors at page {} of a {}-page document",
                    e.kind, e.id, e.anchor_page, self.page_count
                ));
            }
            if e.text.chars().count() > 200 {
                lines.push(format!(
                    "long-note: {} {:?} runs {} chars",
                    e.kind,
                    e.id,
                    e.text.chars().count()
                ));
            }
            for other in &ordered[i + 1..] {
                if e.kind == other.kind
                    && e.marker == other.marker
                    && e.state != "resolved"
                    && other.state != "resolved"
                {
                    lines.push(format!(
                        "duplicate-marker: {}s {:?} and {:?} share marker {:?}",
                        e.kind, e.id, other.id, e.marker
                    ));
                }
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Footnote audit clean: {} note(s) over {} page(s).",
                self.entries.len(),
                self.page_count
            ));
        }
        lines
    }
    /// Numbering plan: active notes in anchor order with
    /// their recorded markers. A plan, never an insertion.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Numbering plan for document {:?} ({} page(s)):",
            self.document, self.page_count
        )];
        for e in self.ordered() {
            if e.state == "active" {
                lines.push(format!(
                    "  {} {:?} page {} keeps marker {:?}",
                    e.kind, e.id, e.anchor_page, e.marker
                ));
            }
        }
        lines.push(
            "Plan only: markers are recorded text; nothing was inserted or renumbered.".into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        let footnotes = self.entries.iter().filter(|e| e.kind == "footnote").count();
        let endnotes = self.entries.len() - footnotes;
        format!(
            "footnotes: {:?}, {} page(s), {} footnote(s), {} endnote(s)",
            self.document, self.page_count, footnotes, endnotes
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
    pub fn demo() -> FootnoteManagerBook {
        FootnoteManagerBook::parse_spec("Annual Report", "16", "fn1|footnote|2|1|Source table 4|active;fn2|footnote|2|1|See appendix|active;en1|endnote|12|i|Method note|orphaned;fn3|footnote|99|2|Late addition|active")
            .expect("demo footnote book is valid")
    }
}

impl FootnoteManagerBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-footnote-manager v1\n");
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
    pub fn decode(text: &str) -> Result<FootnoteManagerBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-footnote-manager v1") {
            return Err("footnote file has an unknown header".into());
        }
        let mut book: Option<FootnoteManagerBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("footnote file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(FootnoteManagerBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("footnote entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("footnote file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("footnote file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const FOOTNOTE_MANAGER_FILE: &str = "footnote-manager.txt";
pub fn footnote_manager_path(dir: &Path) -> PathBuf {
    dir.join(FOOTNOTE_MANAGER_FILE)
}
pub fn load_footnote_manager(dir: &Path) -> Result<Option<FootnoteManagerBook>, String> {
    let path = footnote_manager_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "footnote {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("footnote file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("footnote file {} is not UTF-8", path.display()))?;
    FootnoteManagerBook::decode(&text).map(Some)
}
pub fn save_footnote_manager(dir: &Path, book: &FootnoteManagerBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = footnote_manager_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "footnote {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".footnote_manager.tmp-{}-{}",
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
        let book = FootnoteManagerBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("duplicate-marker:"), "{findings}");
        assert!(findings.contains("orphaned: endnote \"en1\""), "{findings}");
        assert!(
            findings.contains("beyond-document: footnote \"fn3\""),
            "{findings}"
        );
        assert!(book.plan().join("\n").contains("keeps marker"));
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(FootnoteManagerBook::parse_spec("D", "9", "a|side|1|1|Text|active").is_err());
        assert!(FootnoteManagerBook::parse_spec("D", "9", "a|footnote|0|1|Text|active").is_err());
        assert!(
            FootnoteManagerBook::parse_spec("D", "9", "a|footnote|1|1|password=x|active").is_err()
        );
        let mut book = FootnoteManagerBook::demo();
        assert!(
            book.apply_record("FN1|footnote|3|3|Text|active").is_err(),
            "duplicate"
        );
        assert!(book.apply_record("reanchor:fn1:3").is_err(), "not orphaned");
        book.apply_record("reanchor:en1:14").unwrap();
        assert!(!book.findings().join("\n").contains("orphaned:"));
        book.apply_record("resolve:fn2").unwrap();
        assert!(
            book.apply_record("resolve:fn2").is_err(),
            "already resolved"
        );
        assert!(!book.findings().join("\n").contains("duplicate-marker:"));
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = FootnoteManagerBook::demo();
        assert_eq!(FootnoteManagerBook::decode(&book.encode()).unwrap(), book);
        assert!(FootnoteManagerBook::decode("nope\n").is_err());
        assert!(FootnoteManagerBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-footnote_manager-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_footnote_manager(&dir).unwrap(), None);
        save_footnote_manager(&dir, &book).unwrap();
        assert_eq!(load_footnote_manager(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(footnote_manager_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(footnote_manager_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, footnote_manager_path(&dir)).unwrap();
            assert!(load_footnote_manager(&dir).is_err());
            assert!(save_footnote_manager(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
