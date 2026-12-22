//! PDF export options (Leap-38): page range, document
//! metadata, tagged-structure and font-embedding plans,
//! image quality, grayscale, bookmarks and annotation
//! handling for the model PDF exporter, shared by the Writer
//! panel, the `--pdf-options` CLI and the
//! `writer_pdf_options` / `writer_pdf_options_set` agent
//! verbs.
//!
//! Honest scope: this records and validates the exact export
//! options and produces an approver plan naming the output;
//! the shipped model exporter writes core-Helvetica PDFs, so
//! tagged structure and embedded fonts are labelled plans,
//! never claimed as written. Password protection is refused
//! outright (no secret is ever accepted or stored), metadata
//! carrying credential material refuses, and recording
//! options exports nothing. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const PDF_OPTIONS_FILE: &str = "pdf-options.txt";
pub const MAX_PDF_OPTIONS_BYTES: usize = 64 * 1024;
pub const MAX_LABEL_CHARS: usize = 240;
pub const MAX_PAGES: u64 = 100_000;
pub const MIN_DPI: u64 = 36;
pub const MAX_DPI: u64 = 1200;

fn valid_label(text: &str, what: &str, allow_empty: bool) -> Result<(), String> {
    if text.is_empty() && allow_empty {
        return Ok(());
    }
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("pdf options {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "pdf options {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("pdf options {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "pdf options {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontEmbedding {
    /// Core Helvetica only; nothing embedded (shipped model).
    CoreOnly,
    /// Plan: embed a subset of each used font.
    SubsetPlan,
    /// Plan: embed each used font in full.
    FullPlan,
}

impl FontEmbedding {
    pub fn token(&self) -> &'static str {
        match self {
            FontEmbedding::CoreOnly => "core-only",
            FontEmbedding::SubsetPlan => "subset-plan",
            FontEmbedding::FullPlan => "full-plan",
        }
    }
    pub fn parse(text: &str) -> Result<FontEmbedding, String> {
        match text {
            "core-only" => Ok(FontEmbedding::CoreOnly),
            "subset-plan" => Ok(FontEmbedding::SubsetPlan),
            "full-plan" => Ok(FontEmbedding::FullPlan),
            _ => Err(format!(
                "unknown font embedding {text:?} (core-only|subset-plan|full-plan)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnotationHandling {
    Flatten,
    Include,
    Omit,
}

impl AnnotationHandling {
    pub fn token(&self) -> &'static str {
        match self {
            AnnotationHandling::Flatten => "flatten",
            AnnotationHandling::Include => "include",
            AnnotationHandling::Omit => "omit",
        }
    }
    pub fn parse(text: &str) -> Result<AnnotationHandling, String> {
        match text {
            "flatten" => Ok(AnnotationHandling::Flatten),
            "include" => Ok(AnnotationHandling::Include),
            "omit" => Ok(AnnotationHandling::Omit),
            _ => Err(format!(
                "unknown annotation handling {text:?} (flatten|include|omit)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdfOptions {
    pub document: String,
    pub page_count: u64,
    /// 1-based inclusive range; `None` means all pages.
    pub range: Option<(u64, u64)>,
    pub title: String,
    pub author: String,
    pub subject: String,
    pub keywords: String,
    pub tagged_structure: bool,
    pub fonts: FontEmbedding,
    pub image_dpi: u64,
    pub grayscale: bool,
    pub bookmarks: bool,
    pub annotations: AnnotationHandling,
}

impl PdfOptions {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.document, "document name", false)?;
        valid_label(&self.title, "title", true)?;
        valid_label(&self.author, "author", true)?;
        valid_label(&self.subject, "subject", true)?;
        valid_label(&self.keywords, "keywords", true)?;
        if self.page_count == 0 || self.page_count > MAX_PAGES {
            return Err(format!(
                "pdf options page count {} outside 1..={MAX_PAGES}; refusing",
                self.page_count
            ));
        }
        if let Some((first, last)) = self.range {
            if first == 0 || first > last || last > self.page_count {
                return Err(format!(
                    "pdf options range {first}-{last} outside 1..={} or reversed; refusing",
                    self.page_count
                ));
            }
        }
        if !(MIN_DPI..=MAX_DPI).contains(&self.image_dpi) {
            return Err(format!(
                "pdf options image dpi {} outside {MIN_DPI}..={MAX_DPI}; refusing",
                self.image_dpi
            ));
        }
        Ok(())
    }

    pub fn exported_pages(&self) -> u64 {
        match self.range {
            Some((first, last)) => last - first + 1,
            None => self.page_count,
        }
    }

    pub fn range_label(&self) -> String {
        match self.range {
            Some((first, last)) => format!("pages {first}-{last} of {}", self.page_count),
            None => format!("all {} page(s)", self.page_count),
        }
    }

    /// Spec: `pages|range|title|author|subject|keywords|tagged|fonts|dpi|grayscale|bookmarks|annotations`
    /// where range is `all` or `first-last`, booleans are
    /// `yes`/`no`, and empty metadata fields stay empty.
    /// A `password` field anywhere refuses: no secret is
    /// accepted by this surface.
    pub fn parse_spec(document: &str, spec: &str) -> Result<PdfOptions, String> {
        if spec.to_ascii_lowercase().contains("password") {
            return Err(
                "pdf options refuse password protection: no secret is accepted or stored".into(),
            );
        }
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 12 {
            return Err(format!(
                "pdf options spec {spec:?} wants pages|range|title|author|subject|keywords|tagged|fonts|dpi|grayscale|bookmarks|annotations"
            ));
        }
        let yes_no = |text: &str, what: &str| -> Result<bool, String> {
            match text.trim() {
                "yes" => Ok(true),
                "no" => Ok(false),
                _ => Err(format!("pdf options {what} wants yes or no, got {text:?}")),
            }
        };
        let range = match parts[1].trim() {
            "all" => None,
            other => {
                let (first, last) = other.split_once('-').ok_or_else(|| {
                    format!("pdf options range {other:?} wants all or first-last")
                })?;
                Some((
                    first
                        .trim()
                        .parse()
                        .map_err(|_| format!("pdf options range {other:?} has a bad first page"))?,
                    last.trim()
                        .parse()
                        .map_err(|_| format!("pdf options range {other:?} has a bad last page"))?,
                ))
            }
        };
        let options = PdfOptions {
            document: document.to_string(),
            page_count: parts[0]
                .trim()
                .parse()
                .map_err(|_| format!("pdf options spec {spec:?} has a bad page count"))?,
            range,
            title: parts[2].trim().to_string(),
            author: parts[3].trim().to_string(),
            subject: parts[4].trim().to_string(),
            keywords: parts[5].trim().to_string(),
            tagged_structure: yes_no(parts[6], "tagged")?,
            fonts: FontEmbedding::parse(parts[7].trim())?,
            image_dpi: parts[8]
                .trim()
                .parse()
                .map_err(|_| format!("pdf options spec {spec:?} has a bad image dpi"))?,
            grayscale: yes_no(parts[9], "grayscale")?,
            bookmarks: yes_no(parts[10], "bookmarks")?,
            annotations: AnnotationHandling::parse(parts[11].trim())?,
        };
        options.validate()?;
        Ok(options)
    }

    pub fn summary(&self) -> String {
        format!(
            "pdf options for {:?}: {}, {} exported page(s), tagged {}, fonts {}, {} dpi{}",
            self.document,
            self.range_label(),
            self.exported_pages(),
            if self.tagged_structure { "yes" } else { "no" },
            self.fonts.token(),
            self.image_dpi,
            if self.grayscale { ", grayscale" } else { "" }
        )
    }

    /// Export plan naming the exact output and every option.
    /// Plan only: recording options exports nothing, and
    /// tagged/embedded output is never claimed as written by
    /// the core-Helvetica model exporter.
    pub fn export_plan(&self, output: &str) -> Result<Vec<String>, String> {
        self.validate()?;
        valid_label(output, "output name", false)?;
        if !output.to_ascii_lowercase().ends_with(".pdf") {
            return Err(format!(
                "pdf options output {output:?} does not end in .pdf; refusing"
            ));
        }
        let mut lines = vec![
            format!(
                "Export plan: write {:?} from document {:?} ({})",
                output,
                self.document,
                self.range_label()
            ),
            format!(
                "Metadata: title {:?}, author {:?}, subject {:?}, keywords {:?}",
                self.title, self.author, self.subject, self.keywords
            ),
            format!(
                "Images {} dpi{}; bookmarks {}; annotations {}",
                self.image_dpi,
                if self.grayscale { ", grayscale" } else { "" },
                if self.bookmarks {
                    "from headings"
                } else {
                    "off"
                },
                self.annotations.token()
            ),
        ];
        if self.tagged_structure {
            lines.push(
                "Tagged structure: planned only; the model exporter does not yet write a structure tree, so accessibility tagging is not claimed."
                    .into(),
            );
        }
        match self.fonts {
            FontEmbedding::CoreOnly => lines.push(
                "Fonts: core Helvetica only, nothing embedded (shipped model behaviour).".into(),
            ),
            FontEmbedding::SubsetPlan => lines.push(
                "Fonts: subset embedding is a plan only; the model exporter embeds nothing yet."
                    .into(),
            ),
            FontEmbedding::FullPlan => lines.push(
                "Fonts: full embedding is a plan only; the model exporter embeds nothing yet."
                    .into(),
            ),
        }
        lines.push(
            "Plan only: recording these options exports nothing and no password is accepted or stored."
                .into(),
        );
        Ok(lines)
    }

    pub fn lines(&self, _max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if let Ok(plan) = self.export_plan("document.pdf") {
            lines.extend(plan);
        }
        lines
    }

    pub fn demo() -> PdfOptions {
        PdfOptions {
            document: "Quarterly report".into(),
            page_count: 24,
            range: Some((1, 12)),
            title: "Quarterly report".into(),
            author: "Example Author".into(),
            subject: "Local-first office suite".into(),
            keywords: "report, offline".into(),
            tagged_structure: true,
            fonts: FontEmbedding::SubsetPlan,
            image_dpi: 300,
            grayscale: false,
            bookmarks: true,
            annotations: AnnotationHandling::Flatten,
        }
    }

    pub fn encode(&self) -> String {
        format!(
            "crabby-office-pdf-options v1\ndocument: {}\npages: {}\nrange: {}\ntitle: {}\nauthor: {}\nsubject: {}\nkeywords: {}\ntagged: {}\nfonts: {}\ndpi: {}\ngrayscale: {}\nbookmarks: {}\nannotations: {}\n",
            esc(&self.document),
            self.page_count,
            match self.range {
                Some((first, last)) => format!("{first}-{last}"),
                None => "all".into(),
            },
            esc(&self.title),
            esc(&self.author),
            esc(&self.subject),
            esc(&self.keywords),
            if self.tagged_structure { "yes" } else { "no" },
            self.fonts.token(),
            self.image_dpi,
            if self.grayscale { "yes" } else { "no" },
            if self.bookmarks { "yes" } else { "no" },
            self.annotations.token()
        )
    }

    pub fn decode(text: &str) -> Result<PdfOptions, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-pdf-options v1") {
            return Err("pdf options file has an unknown header".into());
        }
        let mut field = |name: &str| -> Result<String, String> {
            lines
                .next()
                .and_then(|l| l.strip_prefix(&format!("{name}: ")))
                .map(|v| v.to_string())
                .ok_or_else(|| format!("pdf options file is missing its {name} record"))
        };
        let document = unesc(&field("document")?)?;
        let pages = field("pages")?;
        let range = field("range")?;
        let title = unesc(&field("title")?)?;
        let author = unesc(&field("author")?)?;
        let subject = unesc(&field("subject")?)?;
        let keywords = unesc(&field("keywords")?)?;
        let tagged = field("tagged")?;
        let fonts = field("fonts")?;
        let dpi = field("dpi")?;
        let grayscale = field("grayscale")?;
        let bookmarks = field("bookmarks")?;
        let annotations = field("annotations")?;
        if lines.next().is_some() {
            return Err("pdf options file has unknown trailing records".into());
        }
        PdfOptions::parse_spec(
            &document,
            &format!(
                "{pages}|{range}|{title}|{author}|{subject}|{keywords}|{tagged}|{fonts}|{dpi}|{grayscale}|{bookmarks}|{annotations}"
            ),
        )
    }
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
                return Err("bad escape at end of pdf options file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in pdf options file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in pdf options file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "pdf options file is not UTF-8".to_string())
}

pub fn pdf_options_path(dir: &Path) -> PathBuf {
    dir.join(PDF_OPTIONS_FILE)
}

pub fn load_pdf_options(dir: &Path) -> Result<Option<PdfOptions>, String> {
    let path = pdf_options_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "pdf options {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_PDF_OPTIONS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_PDF_OPTIONS_BYTES {
        return Err(format!("pdf options file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("pdf options file {} is not UTF-8", path.display()))?;
    PdfOptions::decode(&text).map(Some)
}

pub fn save_pdf_options(dir: &Path, options: &PdfOptions) -> Result<PathBuf, String> {
    options.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = pdf_options_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "pdf options {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".pdf-options.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options_file = fs::OpenOptions::new();
        options_file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options_file.mode(0o600);
        }
        let mut f = options_file.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(options.encode().as_bytes())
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
    fn plan_names_output_range_and_honest_limits() {
        let options = PdfOptions::demo();
        let plan = options.export_plan("quarterly.pdf").unwrap().join("\n");
        assert!(plan.contains("\"quarterly.pdf\""), "{plan}");
        assert!(plan.contains("pages 1-12 of 24"), "{plan}");
        assert!(plan.contains("not claimed"), "{plan}");
        assert!(
            plan.contains("plan only; the model exporter embeds nothing"),
            "{plan}"
        );
        assert_eq!(options.exported_pages(), 12);
    }

    #[test]
    fn bounds_password_and_secrets_refuse() {
        assert!(
            PdfOptions::parse_spec("Doc", "10|9-11|T|A|S|K|no|core-only|150|no|no|omit").is_err()
        );
        assert!(
            PdfOptions::parse_spec("Doc", "10|5-2|T|A|S|K|no|core-only|150|no|no|omit").is_err()
        );
        assert!(
            PdfOptions::parse_spec("Doc", "10|all|T|A|S|K|no|core-only|10|no|no|omit").is_err()
        );
        assert!(PdfOptions::parse_spec(
            "Doc",
            "10|all|password=hunter2|A|S|K|no|core-only|150|no|no|omit"
        )
        .is_err());
        assert!(PdfOptions::demo().export_plan("out.txt").is_err());
    }

    #[test]
    fn parse_spec_round_trip() {
        let options =
            PdfOptions::parse_spec("Doc", "10|all|||||yes|full-plan|600|yes|yes|include").unwrap();
        assert_eq!(options.exported_pages(), 10);
        assert!(options.grayscale);
        assert_eq!(options.fonts, FontEmbedding::FullPlan);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let options = PdfOptions::demo();
        assert_eq!(PdfOptions::decode(&options.encode()).unwrap(), options);
        assert!(PdfOptions::decode("nope\n").is_err());
        assert!(PdfOptions::decode(&format!("{}junk\n", options.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-pdf-options-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_pdf_options(&dir).unwrap(), None);
        save_pdf_options(&dir, &options).unwrap();
        assert_eq!(load_pdf_options(&dir).unwrap(), Some(options.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(pdf_options_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, options.encode()).unwrap();
            fs::remove_file(pdf_options_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, pdf_options_path(&dir)).unwrap();
            assert!(load_pdf_options(&dir).is_err());
            assert!(save_pdf_options(&dir, &options).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
