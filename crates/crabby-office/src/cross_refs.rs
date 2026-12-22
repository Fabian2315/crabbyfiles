//! Writer cross-references and bookmarks (Leap-43):
//! recorded bookmark/heading/figure/table/page targets
//! and the references pointing at them, with a dangling /
//! duplicate-label audit and an insert-reference plan,
//! shared by the Writer panel, the `--cross-refs` CLI and
//! the `cross_refs` / `_record` agent verbs.
//!
//! Honest scope: recorded editor model only. The source
//! document is unchanged and no reference is inserted;
//! the plan names the exact text an insert would add.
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

pub const TARGET_KINDS: [&str; 5] = ["heading", "figure", "table", "page", "bookmark"];
pub const MAX_PAGE: u64 = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrefTarget {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub page: u64,
}
impl XrefTarget {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.id, "cross-ref target id", 80)?;
        if !TARGET_KINDS.contains(&self.kind.as_str()) {
            return Err(format!(
                "cross-ref target kind {:?} wants one of {}; refusing",
                self.kind,
                TARGET_KINDS.join("|")
            ));
        }
        valid_text(&self.label, "cross-ref target label", 120)?;
        if self.page == 0 || self.page > MAX_PAGE {
            return Err(format!(
                "cross-ref target page {} wants 1..={MAX_PAGE}; refusing",
                self.page
            ));
        }
        Ok(())
    }
    /// Spec: `id|kind|label|page`.
    pub fn parse_spec(spec: &str) -> Result<XrefTarget, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 4 {
            return Err(format!(
                "cross-ref target spec {spec:?} wants id|kind|label|page"
            ));
        }
        let target = XrefTarget {
            id: parts[0].trim().into(),
            kind: parts[1].trim().into(),
            label: parts[2].trim().into(),
            page: num(parts[3], "cross-ref target page")?,
        };
        target.validate()?;
        Ok(target)
    }
    pub fn spec(&self) -> String {
        format!(
            "target|{}|{}|{}|{}",
            self.id, self.kind, self.label, self.page
        )
    }
    pub fn line(&self) -> String {
        format!(
            "target {:?} ({}) {:?} on page {}",
            self.id, self.kind, self.label, self.page
        )
    }
    pub fn reference_text(&self) -> String {
        match self.kind.as_str() {
            "figure" => format!("Figure {:?} on page {}", self.label, self.page),
            "table" => format!("Table {:?} on page {}", self.label, self.page),
            "heading" => format!("{:?} on page {}", self.label, self.page),
            "page" => format!("page {}", self.page),
            _ => format!("bookmark {:?} on page {}", self.label, self.page),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrefRef {
    pub source: String,
    pub target_id: String,
    pub page: u64,
}
impl XrefRef {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.source, "cross-ref source", 120)?;
        valid_text(&self.target_id, "cross-ref target id", 80)?;
        if self.page == 0 || self.page > MAX_PAGE {
            return Err(format!(
                "cross-ref source page {} wants 1..={MAX_PAGE}; refusing",
                self.page
            ));
        }
        Ok(())
    }
    /// Spec: `source|target-id|page`.
    pub fn parse_spec(spec: &str) -> Result<XrefRef, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 3 {
            return Err(format!(
                "cross-ref spec {spec:?} wants source|target-id|page"
            ));
        }
        let reference = XrefRef {
            source: parts[0].trim().into(),
            target_id: parts[1].trim().into(),
            page: num(parts[2], "cross-ref source page")?,
        };
        reference.validate()?;
        Ok(reference)
    }
    pub fn spec(&self) -> String {
        format!("ref|{}|{}|{}", self.source, self.target_id, self.page)
    }
    pub fn line(&self) -> String {
        format!(
            "reference in {:?} (page {}) to {:?}",
            self.source, self.page, self.target_id
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossRefsBook {
    pub document: String,
    pub targets: Vec<XrefTarget>,
    pub refs: Vec<XrefRef>,
}
impl Default for CrossRefsBook {
    fn default() -> Self {
        CrossRefsBook {
            document: "document".into(),
            targets: Vec::new(),
            refs: Vec::new(),
        }
    }
}
impl CrossRefsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.document, "cross-refs document", 120)?;
        if self.targets.len() + self.refs.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} entries; refusing"));
        }
        for (i, target) in self.targets.iter().enumerate() {
            target.validate()?;
            if self.targets[..i]
                .iter()
                .any(|t| t.id.eq_ignore_ascii_case(&target.id))
            {
                return Err(format!(
                    "cross-ref target {:?} is recorded twice; refusing",
                    target.id
                ));
            }
        }
        for reference in &self.refs {
            reference.validate()?;
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.document.clone()]
    }
    fn from_header(parts: Vec<String>) -> Result<CrossRefsBook, String> {
        if parts.len() != 1 {
            return Err("cross-refs book record is malformed".into());
        }
        Ok(CrossRefsBook {
            document: parts[0].clone(),
            targets: Vec::new(),
            refs: Vec::new(),
        })
    }
    fn entry_specs(&self) -> Vec<String> {
        self.targets
            .iter()
            .map(|t| t.spec())
            .chain(self.refs.iter().map(|r| r.spec()))
            .collect()
    }
    /// Entry spec: `target|id|kind|label|page` or
    /// `ref|source|target-id|page`. A reference to an
    /// unrecorded target is kept and flagged dangling by
    /// the audit (it may be recorded before its target);
    /// a duplicate target id refuses.
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        if self.targets.len() + self.refs.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} entries; refusing"));
        }
        if let Some(rest) = spec.trim().strip_prefix("target|") {
            let target = XrefTarget::parse_spec(rest)?;
            if self
                .targets
                .iter()
                .any(|t| t.id.eq_ignore_ascii_case(&target.id))
            {
                return Err(format!(
                    "cross-ref target {:?} already recorded; refusing duplicate",
                    target.id
                ));
            }
            let line = target.line();
            self.targets.push(target);
            Ok(line)
        } else if let Some(rest) = spec.trim().strip_prefix("ref|") {
            let reference = XrefRef::parse_spec(rest)?;
            if self.refs.iter().any(|r| {
                r.source.eq_ignore_ascii_case(&reference.source)
                    && r.target_id.eq_ignore_ascii_case(&reference.target_id)
                    && r.page == reference.page
            }) {
                return Err(format!(
                    "cross-reference {:?} to {:?} on page {} already recorded; refusing duplicate",
                    reference.source, reference.target_id, reference.page
                ));
            }
            let line = reference.line();
            self.refs.push(reference);
            Ok(line)
        } else {
            Err(format!(
                "cross-ref entry {spec:?} wants target|id|kind|label|page or ref|source|target-id|page; refusing"
            ))
        }
    }
    /// Targets: `id|kind|label|page;...`;
    /// refs: `source|target-id|page;...`.
    pub fn parse_spec(document: &str, targets: &str, refs: &str) -> Result<CrossRefsBook, String> {
        let mut book = CrossRefsBook {
            document: document.trim().into(),
            ..CrossRefsBook::default()
        };
        for part in targets.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(&format!("target|{}", part.trim()))?;
        }
        for part in refs.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(&format!("ref|{}", part.trim()))?;
        }
        book.validate()?;
        Ok(book)
    }
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in document {:?}.", self.document),
            "Editor model only: the source document is unchanged.".into(),
        ])
    }
    pub fn target(&self, id: &str) -> Option<&XrefTarget> {
        self.targets.iter().find(|t| t.id.eq_ignore_ascii_case(id))
    }
    /// Audit: dangling refs, duplicate labels, unreferenced
    /// targets, forward page jumps.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.targets.is_empty() && self.refs.is_empty() {
            lines.push("empty: no cross-reference targets or references recorded".into());
        }
        for reference in &self.refs {
            if self.target(&reference.target_id).is_none() {
                lines.push(format!(
                    "dangling: reference in {:?} (page {}) points at unrecorded target {:?}",
                    reference.source, reference.page, reference.target_id
                ));
            }
        }
        for (i, a) in self.targets.iter().enumerate() {
            for b in &self.targets[i + 1..] {
                if a.kind == b.kind && a.label.eq_ignore_ascii_case(&b.label) {
                    lines.push(format!(
                        "duplicate-label: targets {:?} and {:?} share the {} label {:?}",
                        a.id, b.id, a.kind, a.label
                    ));
                }
            }
            if !self
                .refs
                .iter()
                .any(|r| r.target_id.eq_ignore_ascii_case(&a.id))
            {
                lines.push(format!(
                    "unreferenced: target {:?} ({:?}) is pointed at by no reference",
                    a.id, a.label
                ));
            }
        }
        for reference in &self.refs {
            if let Some(target) = self.target(&reference.target_id) {
                if target.page > reference.page && target.kind != "heading" {
                    lines.push(format!(
                        "forward: reference in {:?} (page {}) points ahead to {:?} on page {}",
                        reference.source, reference.page, target.id, target.page
                    ));
                }
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Cross-reference audit clean: {} target(s), {} reference(s), none dangling.",
                self.targets.len(),
                self.refs.len()
            ));
        }
        lines
    }
    /// Insert-reference plan: exact text per reference;
    /// dangling references are named and excluded.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Insert-reference plan for document {:?}:",
            self.document
        )];
        for reference in &self.refs {
            match self.target(&reference.target_id) {
                Some(target) => lines.push(format!(
                    "  in {:?} (page {}) insert {:?}",
                    reference.source,
                    reference.page,
                    target.reference_text()
                )),
                None => lines.push(format!(
                    "  in {:?} (page {}) cannot insert: target {:?} is dangling",
                    reference.source, reference.page, reference.target_id
                )),
            }
        }
        if self.refs.is_empty() {
            lines.push("  no references recorded".into());
        }
        lines.push("Plan only: the source document is unchanged and nothing was inserted.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "cross-refs: {:?}, {} target(s), {} reference(s)",
            self.document,
            self.targets.len(),
            self.refs.len()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.targets
                .iter()
                .take(max)
                .map(|t| format!("  {}", t.line())),
        );
        lines.extend(
            self.refs
                .iter()
                .take(max)
                .map(|r| format!("  {}", r.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded editor model only: the source document is unchanged.".into());
        lines
    }
    pub fn demo() -> CrossRefsBook {
        CrossRefsBook::parse_spec(
            "Annual Report",
            "intro|heading|Introduction|1;fig-sales|figure|Sales by quarter|4;\
             fig-sales-2|figure|Sales by quarter|6;tab-costs|table|Costs|5;\
             bm-appendix|bookmark|Appendix|9",
            "Summary|fig-sales|2;Summary|tab-costs|2;Methods|fig-missing|3;Intro|intro|1",
        )
        .expect("demo cross-refs book is valid")
    }
}

impl CrossRefsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-cross-refs v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for spec in self.entry_specs() {
            out.push_str(&format!("entry: {}\n", esc(&spec)));
        }
        out
    }
    pub fn decode(text: &str) -> Result<CrossRefsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-cross-refs v1") {
            return Err("cross-refs file has an unknown header".into());
        }
        let mut book: Option<CrossRefsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("cross-refs file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(CrossRefsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("cross-refs entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("cross-refs file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("cross-refs file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const CROSS_REFS_FILE: &str = "cross-refs.txt";
pub fn cross_refs_path(dir: &Path) -> PathBuf {
    dir.join(CROSS_REFS_FILE)
}
pub fn load_cross_refs(dir: &Path) -> Result<Option<CrossRefsBook>, String> {
    let path = cross_refs_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "cross-refs {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("cross-refs file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("cross-refs file {} is not UTF-8", path.display()))?;
    CrossRefsBook::decode(&text).map(Some)
}
pub fn save_cross_refs(dir: &Path, book: &CrossRefsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = cross_refs_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "cross-refs {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".cross-refs.tmp-{}-{}",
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
        let book = CrossRefsBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("dangling: reference"), "{findings}");
        assert!(!book.plan().is_empty());
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(CrossRefsBook::parse_spec("D", "a|weird|L|1", "").is_err());
        assert!(CrossRefsBook::parse_spec("D", "a|heading|L|0", "").is_err());
        let mut book = CrossRefsBook::demo();
        assert!(
            book.apply_record("target|intro|heading|Again|2").is_err(),
            "duplicate target"
        );
        assert!(
            book.apply_record("ref|Summary|fig-sales|2").is_err(),
            "duplicate ref"
        );
        assert!(book.apply_record("bogus|x").is_err());
        book.apply_record("target|fig-missing|figure|Methods chart|3")
            .unwrap();
        assert!(
            !book.findings().join("\n").contains("dangling:"),
            "{}",
            book.findings().join("\n")
        );
        assert!(
            book.plan().join("\n").contains("Sales by quarter")
                && book.plan().join("\n").contains("on page 4")
        );
        assert!(CrossRefsBook::parse_spec("password=x", "a|heading|L|1", "").is_err());
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = CrossRefsBook::demo();
        assert_eq!(CrossRefsBook::decode(&book.encode()).unwrap(), book);
        assert!(CrossRefsBook::decode("nope\n").is_err());
        assert!(CrossRefsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-cross-refs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_cross_refs(&dir).unwrap(), None);
        save_cross_refs(&dir, &book).unwrap();
        assert_eq!(load_cross_refs(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(cross_refs_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(cross_refs_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, cross_refs_path(&dir)).unwrap();
            assert!(load_cross_refs(&dir).is_err());
            assert!(save_cross_refs(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
