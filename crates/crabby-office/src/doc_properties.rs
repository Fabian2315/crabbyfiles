//! Office document properties and custom fields
//! (Leap-44): recorded standard/custom properties with
//! typed values and editable flags, a missing-standard
//! audit and a metadata plan, shared by the Writer
//! panel, the `--doc-properties` CLI and the
//! `doc_properties` / `_record` agent verbs.
//!
//! Honest scope: recorded model only. Nothing is written into any file; values are recorded text only.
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

pub const KINDS: [&str; 4] = ["text", "number", "date", "yes-no"];
pub const SCOPES: [&str; 2] = ["standard", "custom"];
pub const STANDARD: [&str; 4] = ["title", "author", "subject", "keywords"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocProperty {
    pub name: String,
    pub kind: String,
    pub value: String,
    pub scope: String,
    pub editable: String,
}
impl DocProperty {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "property name", 60)?;
        one_of(&self.kind, &KINDS, "property kind")?;
        valid_text(&self.value, "property value", 200)?;
        one_of(&self.scope, &SCOPES, "property scope")?;
        one_of(&self.editable, &["yes", "no"], "property editable")?;
        match self.kind.as_str() {
            "number" => {
                let ok = self.value.parse::<i64>().is_ok()
                    || self.value.parse::<f64>().is_ok_and(|v| v.is_finite());
                if !ok {
                    return Err(format!(
                        "property {:?} number value {:?} is not a number; refusing",
                        self.name, self.value
                    ));
                }
            }
            "date" => {
                let parts: Vec<&str> = self.value.split('-').collect();
                let ok = parts.len() == 3
                    && parts[0].len() == 4
                    && parts[0]
                        .parse::<u64>()
                        .is_ok_and(|y| (1900..=2200).contains(&y))
                    && parts[1].parse::<u64>().is_ok_and(|m| (1..=12).contains(&m))
                    && parts[2].parse::<u64>().is_ok_and(|d| (1..=31).contains(&d));
                if !ok {
                    return Err(format!(
                        "property {:?} date value {:?} wants YYYY-MM-DD; refusing",
                        self.name, self.value
                    ));
                }
            }
            "yes-no" => one_of(&self.value, &["yes", "no"], "property yes-no value")?,
            _ => {}
        }
        if self.scope == "standard"
            && !STANDARD.contains(&self.name.to_ascii_lowercase().as_str())
            && !["created", "modified", "version", "language"]
                .contains(&self.name.to_ascii_lowercase().as_str())
        {
            return Err(format!(
                "property {:?} is not a known standard property; record it as custom; refusing",
                self.name
            ));
        }
        Ok(())
    }
    /// Spec: `name|kind|value|scope|editable`.
    pub fn parse_spec(spec: &str) -> Result<DocProperty, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 5 {
            return Err(format!(
                "document property spec {spec:?} wants name|kind|value|scope|editable"
            ));
        }
        let entry = DocProperty {
            name: parts[0].trim().into(),
            kind: parts[1].trim().into(),
            value: parts[2].trim().into(),
            scope: parts[3].trim().into(),
            editable: parts[4].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.name, self.kind, self.value, self.scope, self.editable
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} property {:?} ({}) = {:?} editable {}",
            self.scope, self.name, self.kind, self.value, self.editable
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocPropertiesBook {
    pub document: String,
    pub category: String,
    pub entries: Vec<DocProperty>,
}
impl Default for DocPropertiesBook {
    fn default() -> Self {
        DocPropertiesBook {
            document: "document".into(),
            category: "general".into(),
            entries: Vec::new(),
        }
    }
}
impl DocPropertiesBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.document, "document property document", 120)?;
        valid_text(&self.category, "property category", 60)?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} properties; refusing"));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i]
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(&entry.name))
            {
                return Err(format!(
                    "property {:?} is recorded twice; refusing duplicate",
                    entry.name
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.document.clone(), self.category.clone()]
    }
    fn from_header(parts: Vec<String>) -> Result<DocPropertiesBook, String> {
        if parts.len() != 2 {
            return Err("document property book record is malformed".into());
        }
        Ok(DocPropertiesBook {
            document: parts[0].clone(),
            category: parts[1].clone(),
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = DocProperty::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} properties; refusing"));
        }
        if self
            .entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(&entry.name))
        {
            return Err(format!(
                "property {:?} already recorded; refusing duplicate",
                entry.name
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Entries: `name|kind|value|scope|editable;...`.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<DocPropertiesBook, String> {
        let mut book = DocPropertiesBook {
            document: owner.trim().into(),
            ..DocPropertiesBook::default()
        };
        if !header.trim().is_empty() {
            book.category = header.trim().into();
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a named step (see module docs).
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        // Transactional: run on a candidate clone and swap
        // in only on success, so a record (or set:) refused
        // by book-level validation leaves the book unchanged
        // instead of sticking the pushed/overwritten entry.
        let mut candidate = self.clone();
        let lines = candidate.apply_record_candidate(spec)?;
        *self = candidate;
        Ok(lines)
    }

    fn apply_record_candidate(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("set:") {
            let Some((name, value)) = rest.split_once(':') else {
                return Err("property set wants set:<name>:<value>".into());
            };
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| format!("property {name:?} is not recorded; refusing"))?;
            if entry.editable != "yes" {
                return Err(format!(
                    "property {:?} is not editable; refusing to change it",
                    entry.name
                ));
            }
            let mut candidate = entry.clone();
            candidate.value = value.trim().into();
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Set {line} in document {:?}.", self.document),
                "Recorded editor model only: nothing was written into any file.".into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in document {:?}.", self.document),
            "Recorded editor model only: nothing was written into any file.".into(),
        ])
    }
    /// Audit: missing standard properties, locked
    /// (non-editable) fields, custom-field count and
    /// empty-looking text values.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no document properties recorded".into());
        }
        for want in STANDARD {
            if !self
                .entries
                .iter()
                .any(|e| e.scope == "standard" && e.name.eq_ignore_ascii_case(want))
            {
                lines.push(format!(
                    "missing-standard: no standard {want} property recorded"
                ));
            }
        }
        for e in &self.entries {
            if e.editable == "no" {
                lines.push(format!(
                    "locked: {} property {:?} is not editable",
                    e.scope, e.name
                ));
            }
            if e.kind == "text" && e.value == "-" {
                lines.push(format!(
                    "blank-value: property {:?} records a blank value",
                    e.name
                ));
            }
        }
        let custom = self.entries.iter().filter(|e| e.scope == "custom").count();
        if custom > 0 {
            lines.push(format!("custom-fields: {custom} custom field(s) recorded"));
        }
        if lines.is_empty() {
            lines.push(format!(
                "Property audit clean: {} properties recorded.",
                self.entries.len()
            ));
        }
        lines
    }
    /// Metadata plan: exactly which recorded properties
    /// an export would carry. A plan, never a write.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Metadata plan for document {:?} (category {:?}):",
            self.document, self.category
        )];
        for e in &self.entries {
            lines.push(format!("  carry {} {:?} = {:?}", e.scope, e.name, e.value));
        }
        lines
            .push("Plan only: values are recorded text; nothing was written into any file.".into());
        lines
    }
    pub fn summary(&self) -> String {
        let custom = self.entries.iter().filter(|e| e.scope == "custom").count();
        format!(
            "document properties: {:?} category {:?}, {} properties, {} custom",
            self.document,
            self.category,
            self.entries.len(),
            custom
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
        lines.push("Recorded editor model only: nothing was written into any file.".into());
        lines
    }
    pub fn demo() -> DocPropertiesBook {
        DocPropertiesBook::parse_spec("Annual Report", "finance", "Title|text|Annual Report 2026|standard|yes;Author|text|Finance team|standard|yes;Subject|text|-|standard|yes;Created|date|2026-12-01|standard|no;Cost centre|text|CC-104|custom|yes;Reviewed|yes-no|no|custom|yes")
            .expect("demo document property book is valid")
    }
}

impl DocPropertiesBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-doc-properties v1\n");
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
    pub fn decode(text: &str) -> Result<DocPropertiesBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-doc-properties v1") {
            return Err("document property file has an unknown header".into());
        }
        let mut book: Option<DocPropertiesBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("document property file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(DocPropertiesBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("document property entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "document property file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("document property file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const DOC_PROPERTIES_FILE: &str = "doc-properties.txt";
pub fn doc_properties_path(dir: &Path) -> PathBuf {
    dir.join(DOC_PROPERTIES_FILE)
}
pub fn load_doc_properties(dir: &Path) -> Result<Option<DocPropertiesBook>, String> {
    let path = doc_properties_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "document property {} is not a regular non-symlink file; refusing",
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
            "document property file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("document property file {} is not UTF-8", path.display()))?;
    DocPropertiesBook::decode(&text).map(Some)
}
pub fn save_doc_properties(dir: &Path, book: &DocPropertiesBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = doc_properties_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "document property {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".doc_properties.tmp-{}-{}",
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
        let book = DocPropertiesBook::demo();
        let findings = book.findings().join("\n");
        assert!(
            findings.contains("missing-standard: no standard keywords"),
            "{findings}"
        );
        assert!(
            findings.contains("locked: standard property \"Created\""),
            "{findings}"
        );
        assert!(
            findings.contains("blank-value: property \"Subject\""),
            "{findings}"
        );
        assert!(book.plan().join("\n").contains("carry custom"));
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(DocPropertiesBook::parse_spec("D", "c", "Pages|number|many|custom|yes").is_err());
        assert!(
            DocPropertiesBook::parse_spec("D", "c", "When|date|01/12/2026|custom|yes").is_err()
        );
        assert!(DocPropertiesBook::parse_spec("D", "c", "Mood|text|calm|standard|yes").is_err());
        assert!(
            DocPropertiesBook::parse_spec("D", "c", "Note|text|password=x|custom|yes").is_err()
        );
        let mut book = DocPropertiesBook::demo();
        assert!(
            book.apply_record("title|text|Other|standard|yes").is_err(),
            "duplicate"
        );
        assert!(
            book.apply_record("set:Created:2026-12-02").is_err(),
            "locked"
        );
        assert!(book.apply_record("set:Nope:x").is_err());
        book.apply_record("Keywords|text|finance, annual|standard|yes")
            .unwrap();
        assert!(!book.findings().join("\n").contains("missing-standard:"));
        book.apply_record("set:Reviewed:yes").unwrap();
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = DocPropertiesBook::demo();
        assert_eq!(DocPropertiesBook::decode(&book.encode()).unwrap(), book);
        assert!(DocPropertiesBook::decode("nope\n").is_err());
        assert!(DocPropertiesBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-doc_properties-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_doc_properties(&dir).unwrap(), None);
        save_doc_properties(&dir, &book).unwrap();
        assert_eq!(load_doc_properties(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(doc_properties_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(doc_properties_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, doc_properties_path(&dir)).unwrap();
            assert!(load_doc_properties(&dir).is_err());
            assert!(save_doc_properties(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn refused_record_on_invalid_document_leaves_book_unchanged() {
        let mut book = DocPropertiesBook::demo();
        book.document = " Annual Report".into();
        let before = book.clone();
        assert!(
            book.apply_record("Keywords|text|finance|standard|yes")
                .is_err(),
            "padded document refuses at book validation"
        );
        assert_eq!(book, before, "refused record must not stick");
    }
    #[test]
    fn refused_set_on_invalid_document_leaves_book_unchanged() {
        let mut book = DocPropertiesBook::demo();
        book.category = "finance ".into();
        let before = book.clone();
        assert!(
            book.apply_record("set:Reviewed:yes").is_err(),
            "padded category refuses at book validation"
        );
        assert_eq!(book, before, "refused set must not stick");
    }
    #[test]
    fn refused_record_on_duplicate_book_leaves_book_unchanged() {
        let mut book = DocPropertiesBook::demo();
        let dup = book.entries[0].clone();
        book.entries.push(dup);
        let before = book.clone();
        assert!(
            book.apply_record("Keywords|text|finance|standard|yes")
                .is_err(),
            "pre-existing duplicate refuses at book validation"
        );
        assert_eq!(book, before, "refused record must not stick");
    }
}
