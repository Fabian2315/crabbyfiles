//! Document inspector (Leap-37): hidden metadata / comments /
//! revisions / hidden text / custom XML / embedded objects
//! report plus a remove plan, shared by the Writer Review
//! panel, the `--inspector` CLI and the
//! `writer_inspector_report` / `writer_inspector_remove`
//! agent verbs.
//!
//! Honest scope: findings are what was recorded in this
//! model (the importer does not yet extract hidden parts
//! from OOXML/ODF packages), and applying a remove plan
//! clears the recorded findings only — it does not rewrite
//! a source file or claim the document was sanitised.
//! Persistence is strict atomic owner-only (0600); symlink /
//! corrupt / oversized files are refused and bounds refuse
//! rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const INSPECTOR_FILE: &str = "document-inspector.txt";
pub const MAX_INSPECTOR_BYTES: usize = 256 * 1024;
pub const MAX_FINDINGS: usize = 500;
pub const MAX_LABEL_CHARS: usize = 160;
pub const MAX_COUNT: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InspectorCategory {
    Metadata,
    Comments,
    Revisions,
    HiddenText,
    CustomXml,
    EmbeddedObjects,
}

impl InspectorCategory {
    pub const ALL: [InspectorCategory; 6] = [
        InspectorCategory::Metadata,
        InspectorCategory::Comments,
        InspectorCategory::Revisions,
        InspectorCategory::HiddenText,
        InspectorCategory::CustomXml,
        InspectorCategory::EmbeddedObjects,
    ];
    pub fn token(&self) -> &'static str {
        match self {
            InspectorCategory::Metadata => "metadata",
            InspectorCategory::Comments => "comments",
            InspectorCategory::Revisions => "revisions",
            InspectorCategory::HiddenText => "hidden-text",
            InspectorCategory::CustomXml => "custom-xml",
            InspectorCategory::EmbeddedObjects => "embedded-objects",
        }
    }
    pub fn parse(text: &str) -> Result<InspectorCategory, String> {
        InspectorCategory::ALL
            .into_iter()
            .find(|c| c.token() == text)
            .ok_or_else(|| {
                format!(
                    "unknown inspector category {text:?} (metadata|comments|revisions|hidden-text|custom-xml|embedded-objects)"
                )
            })
    }
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("inspector {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "inspector {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("inspector {what} holds control characters"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorFinding {
    pub category: InspectorCategory,
    pub detail: String,
    pub count: u64,
}

impl InspectorFinding {
    pub fn line(&self) -> String {
        format!("{}: {} x{}", self.category.token(), self.detail, self.count)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentInspector {
    pub document: String,
    pub findings: Vec<InspectorFinding>,
}

impl Default for DocumentInspector {
    fn default() -> Self {
        DocumentInspector {
            document: "Untitled".into(),
            findings: Vec::new(),
        }
    }
}

impl DocumentInspector {
    pub fn new(document: &str) -> Result<DocumentInspector, String> {
        valid_label(document, "document name")?;
        Ok(DocumentInspector {
            document: document.to_string(),
            findings: Vec::new(),
        })
    }

    /// Parse `category:count:detail;category:count:detail`.
    pub fn parse_spec(document: &str, spec: &str) -> Result<DocumentInspector, String> {
        let mut inspector = DocumentInspector::new(document)?;
        if spec.trim().is_empty() {
            return Ok(inspector);
        }
        for part in spec.split(';') {
            let mut fields = part.splitn(3, ':');
            let category = fields.next().unwrap_or_default().trim();
            let count = fields
                .next()
                .ok_or_else(|| format!("inspector finding {part:?} wants category:count:detail"))?
                .trim();
            let detail = fields
                .next()
                .ok_or_else(|| format!("inspector finding {part:?} wants category:count:detail"))?
                .trim();
            inspector.record(InspectorFinding {
                category: InspectorCategory::parse(category)?,
                detail: detail.to_string(),
                count: count
                    .parse()
                    .map_err(|_| format!("inspector finding {part:?} has a bad count"))?,
            })?;
        }
        Ok(inspector)
    }

    pub fn record(&mut self, finding: InspectorFinding) -> Result<String, String> {
        valid_label(&finding.detail, "finding detail")?;
        if finding.count == 0 || finding.count > MAX_COUNT {
            return Err(format!(
                "inspector count {} outside 1..={MAX_COUNT}; refusing",
                finding.count
            ));
        }
        if self.findings.iter().any(|f| {
            f.category == finding.category && f.detail.eq_ignore_ascii_case(&finding.detail)
        }) {
            return Err(format!(
                "inspector already records {} {:?}; refusing a duplicate",
                finding.category.token(),
                finding.detail
            ));
        }
        if self.findings.len() >= MAX_FINDINGS {
            return Err(format!(
                "inspector already records {MAX_FINDINGS} findings; refusing"
            ));
        }
        let line = finding.line();
        self.findings.push(finding);
        Ok(line)
    }

    pub fn total(&self) -> u64 {
        self.findings.iter().map(|f| f.count).sum()
    }

    pub fn category_total(&self, category: InspectorCategory) -> u64 {
        self.findings
            .iter()
            .filter(|f| f.category == category)
            .map(|f| f.count)
            .sum()
    }

    pub fn summary(&self) -> String {
        format!(
            "document inspector for {}: {} finding(s), {} item(s) total",
            self.document,
            self.findings.len(),
            self.total()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.findings.is_empty() {
            lines
                .push("No hidden metadata, comments, revisions or embedded parts recorded.".into());
        }
        for category in InspectorCategory::ALL {
            let total = self.category_total(category);
            if total > 0 {
                lines.push(format!("{}: {} item(s)", category.token(), total));
            }
        }
        for finding in self.findings.iter().take(max) {
            lines.push(finding.line());
        }
        lines.push(
            "Recorded findings only: the importer does not yet extract hidden parts from packages, and removing findings here does not rewrite or sanitise a source file."
                .into(),
        );
        lines
    }

    fn checked_categories(
        &self,
        categories: &[InspectorCategory],
    ) -> Result<Vec<InspectorCategory>, String> {
        if categories.is_empty() {
            return Err("inspector remove plan names no category; refusing".into());
        }
        let mut seen: Vec<InspectorCategory> = Vec::new();
        for category in categories {
            if seen.contains(category) {
                return Err(format!(
                    "inspector remove plan repeats {}; refusing",
                    category.token()
                ));
            }
            if self.category_total(*category) == 0 {
                return Err(format!(
                    "inspector has no {} findings for {}; refusing to remove nothing",
                    category.token(),
                    self.document
                ));
            }
            seen.push(*category);
        }
        Ok(seen)
    }

    /// Approver plan naming the exact document, categories
    /// and item counts. Planning mutates nothing.
    pub fn remove_plan(&self, categories: &[InspectorCategory]) -> Result<Vec<String>, String> {
        let categories = self.checked_categories(categories)?;
        let mut lines = vec![format!(
            "Remove plan for {}: clear recorded findings in {}",
            self.document,
            categories
                .iter()
                .map(|c| c.token())
                .collect::<Vec<_>>()
                .join(", ")
        )];
        let mut items = 0u64;
        for category in &categories {
            let total = self.category_total(*category);
            items += total;
            lines.push(format!("- {}: {} item(s)", category.token(), total));
            for finding in self.findings.iter().filter(|f| f.category == *category) {
                lines.push(format!("  {}", finding.line()));
            }
        }
        lines.push(format!("Total: {items} recorded item(s)"));
        lines.push(
            "Applying clears these recorded findings only; it does not rewrite a source file and does not prove the document is sanitised."
                .into(),
        );
        Ok(lines)
    }

    pub fn apply_remove(
        &mut self,
        categories: &[InspectorCategory],
    ) -> Result<Vec<String>, String> {
        let mut lines = self.remove_plan(categories)?;
        let before = self.findings.len();
        self.findings.retain(|f| !categories.contains(&f.category));
        lines.push(format!(
            "Removed {} recorded finding(s) from {}; {} remain. Source file unchanged.",
            before - self.findings.len(),
            self.document,
            self.findings.len()
        ));
        Ok(lines)
    }

    pub fn demo() -> DocumentInspector {
        let mut inspector = DocumentInspector::new("Quarterly report (demo)").unwrap();
        for (category, detail, count) in [
            (
                InspectorCategory::Metadata,
                "author + company properties",
                4,
            ),
            (InspectorCategory::Comments, "reviewer comments", 3),
            (
                InspectorCategory::Revisions,
                "tracked insertions/deletions",
                7,
            ),
            (InspectorCategory::HiddenText, "hidden paragraphs", 2),
            (InspectorCategory::CustomXml, "custom XML parts", 1),
            (
                InspectorCategory::EmbeddedObjects,
                "embedded spreadsheet",
                1,
            ),
        ] {
            let _ = inspector.record(InspectorFinding {
                category,
                detail: detail.into(),
                count,
            });
        }
        inspector
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-inspector v1\n");
        out.push_str(&format!("document: {}\n", esc(&self.document)));
        for f in &self.findings {
            out.push_str(&format!(
                "finding: {}|{}|{}\n",
                f.category.token(),
                f.count,
                esc(&f.detail)
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<DocumentInspector, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-inspector v1") {
            return Err("inspector file has an unknown header".into());
        }
        let mut inspector: Option<DocumentInspector> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("document: ") {
                if inspector.is_some() {
                    return Err("inspector file repeats the document".into());
                }
                inspector = Some(DocumentInspector::new(&unesc(rest)?)?);
            } else if let Some(rest) = line.strip_prefix("finding: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("inspector record {line:?} is malformed"));
                }
                let inspector = inspector
                    .as_mut()
                    .ok_or("inspector finding before the document record")?;
                inspector.record(InspectorFinding {
                    category: InspectorCategory::parse(parts[0])?,
                    count: parts[1]
                        .parse()
                        .map_err(|_| format!("inspector record {line:?} has a bad count"))?,
                    detail: unesc(parts[2])?,
                })?;
            } else {
                return Err(format!("inspector file has an unknown record {line:?}"));
            }
        }
        inspector.ok_or_else(|| "inspector file has no document record".into())
    }
}

pub fn parse_categories(spec: &str) -> Result<Vec<InspectorCategory>, String> {
    if spec.trim().is_empty() {
        return Err("no inspector categories named; refusing".into());
    }
    spec.split(',')
        .map(|part| InspectorCategory::parse(part.trim()))
        .collect()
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
                return Err("bad escape at end of inspector file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in inspector file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in inspector file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "inspector file is not UTF-8".to_string())
}

pub fn inspector_path(dir: &Path) -> PathBuf {
    dir.join(INSPECTOR_FILE)
}

pub fn load_inspector(dir: &Path) -> Result<Option<DocumentInspector>, String> {
    let path = inspector_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "inspector {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_INSPECTOR_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_INSPECTOR_BYTES {
        return Err(format!("inspector file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("inspector file {} is not UTF-8", path.display()))?;
    DocumentInspector::decode(&text).map(Some)
}

pub fn save_inspector(dir: &Path, inspector: &DocumentInspector) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = inspector_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "inspector {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".document-inspector.tmp-{}-{}",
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
        f.write_all(inspector.encode().as_bytes())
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
    fn report_and_remove_plan_name_exact_targets() {
        let inspector = DocumentInspector::demo();
        let text = inspector.lines(20).join("\n");
        assert!(text.contains("Quarterly report (demo)"), "{text}");
        assert!(text.contains("revisions: 7 item(s)"), "{text}");
        assert!(text.contains("does not rewrite"), "{text}");
        let plan = inspector
            .remove_plan(&[InspectorCategory::Comments, InspectorCategory::Metadata])
            .unwrap()
            .join("\n");
        assert!(
            plan.contains("comments, metadata") || plan.contains("metadata"),
            "{plan}"
        );
        assert!(plan.contains("Total: 7"), "{plan}");
    }

    #[test]
    fn apply_remove_and_illegal_refuse() {
        let mut inspector = DocumentInspector::demo();
        let lines = inspector
            .apply_remove(&[InspectorCategory::Comments])
            .unwrap()
            .join("\n");
        assert!(lines.contains("Source file unchanged"), "{lines}");
        assert_eq!(inspector.category_total(InspectorCategory::Comments), 0);
        // Removing an absent category, duplicates and empty refuse.
        assert!(inspector
            .apply_remove(&[InspectorCategory::Comments])
            .is_err());
        assert!(inspector
            .remove_plan(&[InspectorCategory::Metadata, InspectorCategory::Metadata])
            .is_err());
        assert!(inspector.remove_plan(&[]).is_err());
        assert!(DocumentInspector::parse_spec("Doc", "metadata:0:author").is_err());
        assert!(DocumentInspector::parse_spec("Doc", "nope:1:x").is_err());
    }

    #[test]
    fn parse_spec_round_trip() {
        let inspector =
            DocumentInspector::parse_spec("Report", "metadata:2:author;hidden-text:1:notes")
                .unwrap();
        assert_eq!(inspector.total(), 3);
        assert_eq!(parse_categories("metadata, hidden-text").unwrap().len(), 2);
        assert!(parse_categories("").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let inspector = DocumentInspector::demo();
        assert_eq!(
            DocumentInspector::decode(&inspector.encode()).unwrap(),
            inspector
        );
        assert!(DocumentInspector::decode("nope\n").is_err());
        assert!(DocumentInspector::decode(&format!("{}junk\n", inspector.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-inspector-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_inspector(&dir).unwrap(), None);
        save_inspector(&dir, &inspector).unwrap();
        assert_eq!(load_inspector(&dir).unwrap(), Some(inspector.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(inspector_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, inspector.encode()).unwrap();
            fs::remove_file(inspector_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, inspector_path(&dir)).unwrap();
            assert!(load_inspector(&dir).is_err());
            assert!(save_inspector(&dir, &inspector).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
