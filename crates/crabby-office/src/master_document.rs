//! Writer master document (Leap-46): recorded subdocument
//! list (name, source label, order, pages, words, state)
//! with an expand-order plan and structure audit, shared
//! by the Writer panel, the `--master-document` CLI and
//! the `writer.master_document` / `_record` agent verbs.
//! Fresh-audit surface: no master/subdocument model existed
//! over the Writer document/section bases.
//!
//! Honest scope: recorded model only. No subdocument is
//! read, merged, expanded or written; page/word counts are
//! recorded facts and the expand order is a plan.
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

pub const STATES: [&str; 3] = ["included", "excluded", "locked"];
pub const MAX_ORDER: u64 = 10_000;
pub const MAX_PAGES: u64 = 100_000;
pub const MAX_WORDS: u64 = 100_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subdocument {
    pub name: String,
    pub source: String,
    pub order: u64,
    pub pages: u64,
    pub words: u64,
    pub state: String,
}
impl Subdocument {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "subdocument name", 80)?;
        valid_text(&self.source, "subdocument source", 160)?;
        if self.name.contains(':') {
            return Err("subdocument name holds ':'; refusing".into());
        }
        if self.order == 0 || self.order > MAX_ORDER {
            return Err(format!(
                "subdocument order {} wants 1..={MAX_ORDER}; refusing",
                self.order
            ));
        }
        bounded(self.pages, MAX_PAGES, "subdocument pages")?;
        bounded(self.words, MAX_WORDS, "subdocument words")?;
        one_of(&self.state, &STATES, "subdocument state")?;
        if self.state != "excluded" && self.pages == 0 {
            return Err(format!(
                "subdocument {:?} is {} with zero pages; refusing",
                self.name, self.state
            ));
        }
        Ok(())
    }
    /// Spec: `name|source|order|pages|words|state`.
    pub fn parse_spec(spec: &str) -> Result<Subdocument, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!(
                "master_document spec {spec:?} wants name|source|order|pages|words|state"
            ));
        }
        let entry = Subdocument {
            name: parts[0].trim().into(),
            source: parts[1].trim().into(),
            order: num(parts[2], "master_document order")?,
            pages: num(parts[3], "master_document pages")?,
            words: num(parts[4], "master_document words")?,
            state: parts[5].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.name, self.source, self.order, self.pages, self.words, self.state
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} ({}) order {}, {} page(s), {} word(s), {}",
            self.name, self.source, self.order, self.pages, self.words, self.state
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterDocumentBook {
    pub title: String,
    pub target_pages: u64,
    pub entries: Vec<Subdocument>,
}
impl Default for MasterDocumentBook {
    fn default() -> Self {
        MasterDocumentBook {
            title: "master".into(),
            target_pages: 0,
            entries: Vec::new(),
        }
    }
}
impl MasterDocumentBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.title, "master title", 120)?;
        bounded(self.target_pages, MAX_PAGES, "master target pages")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} master_document entries; refusing"
            ));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.name == e.name) {
                return Err(format!(
                    "master subdocument {0:?} is recorded twice; refusing duplicate",
                    e.name
                ));
            }
        }

        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.title.clone(), self.target_pages.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<MasterDocumentBook, String> {
        if parts.len() != 2 {
            return Err("master_document book record is malformed".into());
        }
        Ok(MasterDocumentBook {
            title: parts[0].clone(),
            target_pages: num(&parts[1], "master target pages")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = Subdocument::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} master_document entries; refusing"
            ));
        }
        if self.entries.iter().any(|e| e.name == entry.name) {
            return Err(format!(
                "subdocument {0:?} already recorded; refusing duplicate",
                entry.name
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        self.validate()?;
        Ok(line)
    }
    /// Header: master target pages.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<MasterDocumentBook, String> {
        let mut book = MasterDocumentBook {
            title: owner.trim().into(),
            ..Default::default()
        };
        if !header.trim().is_empty() {
            book.target_pages = num(header, "master target pages")?;
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a step: `state:<name>:<state>` or `order:<name>:<n>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        for (prefix, what) in [("state:", "state"), ("order:", "order")] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let (name, value) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| format!("master {what} step wants {prefix}<name>:<value>"))?;
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.name == name)
                    .ok_or_else(|| format!("no subdocument {name:?} recorded; refusing"))?;
                let mut candidate = entry.clone();
                match what {
                    "state" => candidate.state = value.trim().into(),
                    _ => candidate.order = num(value, "subdocument order")?,
                }
                candidate.validate()?;
                if what == "state"
                    && entry.state == "locked"
                    && candidate.state != "locked"
                    && candidate.state != "included"
                {
                    return Err(format!("locked subdocument {name:?} must unlock to included before it can be excluded; refusing illegal transition"));
                }
                *entry = candidate;
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} in {:?}.", self.title),
                    "Recorded master-document model only: nothing was read, merged or expanded."
                        .into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in {:?}.", self.title),
            "Recorded master-document model only: nothing was read, merged or expanded.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&Subdocument> {
        let mut v: Vec<&Subdocument> = self.entries.iter().collect();
        v.sort_by(|a, b| a.order.cmp(&b.order).then(a.name.cmp(&b.name)));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no subdocuments recorded".into());
        }
        let included: Vec<&Subdocument> = self
            .ordered()
            .into_iter()
            .filter(|e| e.state != "excluded")
            .collect();
        if !self.entries.is_empty() && included.is_empty() {
            lines.push("nothing-included: every subdocument is excluded".into());
        }
        for e in self.ordered() {
            if self.entries.iter().filter(|x| x.order == e.order).count() > 1
                && self
                    .ordered()
                    .iter()
                    .find(|x| x.order == e.order)
                    .map(|x| x.name.as_str())
                    == Some(e.name.as_str())
            {
                lines.push(format!(
                    "duplicate-order: order {} is claimed by more than one subdocument",
                    e.order
                ));
            }
            if e.state == "locked" {
                lines.push(format!(
                    "locked: {:?} cannot change until unlocked to included",
                    e.name
                ));
            }
            if e.state != "excluded" && e.words == 0 {
                lines.push(format!("no-words: {:?} records pages but no words", e.name));
            }
            if e.source == self.title {
                lines.push(format!(
                    "self-reference: {:?} names the master itself as source",
                    e.name
                ));
            }
        }
        let orders: Vec<u64> = included.iter().map(|e| e.order).collect();
        if let Some(max) = orders.iter().max() {
            let missing: Vec<String> = (1..=*max)
                .filter(|o| !orders.contains(o))
                .take(12)
                .map(|o| o.to_string())
                .collect();
            if !missing.is_empty() {
                lines.push(format!(
                    "order-gap: included order(s) {} are missing",
                    missing.join(", ")
                ));
            }
        }
        let pages: u64 = included.iter().map(|e| e.pages).sum();
        if self.target_pages > 0 && pages > self.target_pages {
            lines.push(format!(
                "over-target: included subdocuments total {pages} page(s) against a {}-page target",
                self.target_pages
            ));
        }
        if lines.is_empty() {
            lines.push(format!(
                "Master-document audit clean: {} subdocument(s), {pages} included page(s).",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!("Master expand plan for {:?}:", self.title)];
        let mut start = 1u64;
        for e in self.ordered() {
            if e.state == "excluded" {
                lines.push(format!("  excluded {}", e.line()));
            } else {
                lines.push(format!(
                    "  pages {}-{} {}",
                    start,
                    start + e.pages - 1,
                    e.line()
                ));
                start += e.pages;
            }
        }
        lines.push(format!(
            "Plan only: {} included page(s). Nothing was read, merged or expanded.",
            start - 1
        ));
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "master document: {:?}, {} subdocument(s), {} included page(s)",
            self.title,
            self.entries.len(),
            self.entries
                .iter()
                .filter(|e| e.state != "excluded")
                .map(|e| e.pages)
                .sum::<u64>()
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
        lines.push(
            "Recorded master-document model only: nothing was read, merged or expanded.".into(),
        );
        lines
    }
    pub fn demo() -> MasterDocumentBook {
        MasterDocumentBook::parse_spec("Harbor Handbook", "40", "Intro|intro.crabdoc|1|4|1800|included;Guide|guide.crabdoc|2|24|12000|locked;Appendix|appendix.crabdoc|4|6|0|included;Draft notes|notes.crabdoc|3|2|900|excluded").expect("demo master_document book is valid")
    }
}

impl MasterDocumentBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-master-document v1\n");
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
    pub fn decode(text: &str) -> Result<MasterDocumentBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-master-document v1") {
            return Err("master_document file has an unknown header".into());
        }
        let mut book: Option<MasterDocumentBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("master_document file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(MasterDocumentBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("master_document entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "master_document file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("master_document file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const MASTER_DOCUMENT_FILE: &str = "master-document.txt";
pub fn master_document_path(dir: &Path) -> PathBuf {
    dir.join(MASTER_DOCUMENT_FILE)
}
pub fn load_master_document(dir: &Path) -> Result<Option<MasterDocumentBook>, String> {
    let path = master_document_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "master_document {} is not a regular non-symlink file; refusing",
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
            "master_document file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("master_document file {} is not UTF-8", path.display()))?;
    MasterDocumentBook::decode(&text).map(Some)
}
pub fn save_master_document(dir: &Path, book: &MasterDocumentBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = master_document_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "master_document {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".master_document.tmp-{}-{}",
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
        let mut book = MasterDocumentBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("locked: \"Guide\""), "{f}");
        assert!(f.contains("no-words: \"Appendix\""), "{f}");
        assert!(f.contains("order-gap: included order(s) 3"), "{f}");
        assert!(book.plan().join("\n").contains("pages 29-34"));
        assert!(
            book.apply_record("state:Guide:excluded").is_err(),
            "locked must unlock first"
        );
        book.apply_record("state:Guide:included").unwrap();
        book.apply_record("order:Appendix:3").unwrap();
        assert!(
            book.apply_record("Intro|other.crabdoc|5|1|10|included")
                .is_err(),
            "duplicate"
        );
    }
    #[test]
    fn bounds_refuse() {
        assert!(MasterDocumentBook::parse_spec("M", "0", "A|a.crabdoc|0|1|10|included").is_err());
        assert!(MasterDocumentBook::parse_spec("M", "0", "A|a.crabdoc|1|0|10|included").is_err());
        assert!(MasterDocumentBook::parse_spec("M", "0", "A|a.crabdoc|1|1|10|merged").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = MasterDocumentBook::demo();
        assert_eq!(MasterDocumentBook::decode(&book.encode()).unwrap(), book);
        assert!(MasterDocumentBook::decode("nope\n").is_err());
        assert!(MasterDocumentBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(MasterDocumentBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-master_document-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_master_document(&dir).unwrap(), None);
        save_master_document(&dir, &book).unwrap();
        assert_eq!(load_master_document(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(master_document_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(master_document_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, master_document_path(&dir)).unwrap();
            assert!(load_master_document(&dir).is_err());
            assert!(save_master_document(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
