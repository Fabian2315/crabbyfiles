//! Bibliography / citations manager (Leap-38): recorded
//! sources with citation usage, style formatting (APA / MLA /
//! Chicago), uncited-source audit and insert-citation plans,
//! shared by the Writer panel, the `--bibliography` CLI and
//! the `writer_bibliography` / `writer_bibliography_add`
//! agent verbs.
//!
//! Honest scope: sources are what was recorded in this model
//! (the importer does not yet extract bibliography fields
//! from OOXML/ODF packages, and no DOI/URL is fetched or
//! verified). Inserting a citation is a plan naming the exact
//! marker; it does not rewrite a source file. Locator labels
//! carrying credential/token material refuse so secrets are
//! never stored. Persistence is strict atomic owner-only
//! (0600); symlink / corrupt / oversized files are refused
//! and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const BIBLIOGRAPHY_FILE: &str = "bibliography.txt";
pub const MAX_BIBLIOGRAPHY_BYTES: usize = 256 * 1024;
pub const MAX_SOURCES: usize = 500;
pub const MAX_LABEL_CHARS: usize = 240;
pub const MAX_CITATIONS: u64 = 100_000;
pub const MIN_YEAR: u64 = 1000;
pub const MAX_YEAR: u64 = 2100;

fn is_format_char(c: char) -> bool {
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded label must not visually impersonate another
    // or hide credential material from review.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    valid_label_max(text, what, MAX_LABEL_CHARS)
}

fn valid_label_max(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("bibliography {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("bibliography {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || (c.is_whitespace() && c != ' '))
    {
        return Err(format!(
            "bibliography {what} holds control or format characters"
        ));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so spaced or
    // fullwidth spellings cannot slip a secret into a
    // recorded label past the plain patterns.
    let lower: String = text
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for marker in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "bibliography {what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(p) = lower.find(marker) {
            let authority = lower[p + marker.len()..].split('/').next().unwrap_or("");
            if authority.contains('@') || authority.contains("%40") {
                return Err(format!(
                    "bibliography {what} carries URL credentials; refusing"
                ));
            }
        }
    }
    Ok(())
}

fn canonical_u64(text: &str) -> Option<u64> {
    // Canonical decimal only: no sign, no leading zeros --
    // "+7"/"007" are not shapes the writer emits and must
    // not alias the same value.
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Book,
    Article,
    Web,
    Report,
    Chapter,
}

impl SourceKind {
    pub const ALL: [SourceKind; 5] = [
        SourceKind::Book,
        SourceKind::Article,
        SourceKind::Web,
        SourceKind::Report,
        SourceKind::Chapter,
    ];
    pub fn token(&self) -> &'static str {
        match self {
            SourceKind::Book => "book",
            SourceKind::Article => "article",
            SourceKind::Web => "web",
            SourceKind::Report => "report",
            SourceKind::Chapter => "chapter",
        }
    }
    pub fn parse(text: &str) -> Result<SourceKind, String> {
        SourceKind::ALL
            .into_iter()
            .find(|k| k.token() == text)
            .ok_or_else(|| {
                format!(
                    "unknown bibliography source kind {text:?} (book|article|web|report|chapter)"
                )
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CitationStyle {
    Apa,
    Mla,
    Chicago,
}

impl CitationStyle {
    pub fn token(&self) -> &'static str {
        match self {
            CitationStyle::Apa => "apa",
            CitationStyle::Mla => "mla",
            CitationStyle::Chicago => "chicago",
        }
    }
    pub fn parse(text: &str) -> Result<CitationStyle, String> {
        match text {
            "apa" => Ok(CitationStyle::Apa),
            "mla" => Ok(CitationStyle::Mla),
            "chicago" => Ok(CitationStyle::Chicago),
            _ => Err(format!("unknown citation style {text:?} (apa|mla|chicago)")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub key: String,
    pub kind: SourceKind,
    pub authors: String,
    pub title: String,
    pub year: u64,
    pub locator: String,
    pub citations: u64,
}

impl Source {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.key, "key")?;
        if !self
            .key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "bibliography key {:?} wants letters, digits, '-', '_' or '.'; refusing",
                self.key
            ));
        }
        valid_label(&self.authors, "authors")?;
        valid_label(&self.title, "title")?;
        valid_label(&self.locator, "locator")?;
        if !(MIN_YEAR..=MAX_YEAR).contains(&self.year) {
            return Err(format!(
                "bibliography year {} outside {MIN_YEAR}..={MAX_YEAR}; refusing",
                self.year
            ));
        }
        if self.citations > MAX_CITATIONS {
            return Err(format!(
                "bibliography citation count {} over {MAX_CITATIONS}; refusing",
                self.citations
            ));
        }
        Ok(())
    }

    /// Formatted bibliography entry in the named style.
    /// Formatting is local text only; nothing is verified.
    pub fn entry(&self, style: CitationStyle) -> String {
        match style {
            CitationStyle::Apa => format!(
                "{} ({}). {}. {}",
                self.authors, self.year, self.title, self.locator
            ),
            CitationStyle::Mla => format!(
                "{}. \"{}.\" {}, {}.",
                self.authors, self.title, self.locator, self.year
            ),
            CitationStyle::Chicago => format!(
                "{}. {}. {}. {}.",
                self.authors, self.year, self.title, self.locator
            ),
        }
    }

    /// In-text citation marker in the named style.
    pub fn marker(&self, style: CitationStyle) -> String {
        let first = self
            .authors
            .split([',', ';'])
            .next()
            .unwrap_or(&self.authors)
            .trim();
        match style {
            CitationStyle::Apa => format!("({first}, {})", self.year),
            CitationStyle::Mla => format!("({first})"),
            CitationStyle::Chicago => format!("({first} {})", self.year),
        }
    }

    pub fn line(&self) -> String {
        format!(
            "[{}] {} {} ({}), {}, cited {} time(s)",
            self.key,
            self.kind.token(),
            self.title,
            self.year,
            self.authors,
            self.citations
        )
    }

    /// Spec: `key:kind:year:citations:authors:title:locator`
    /// (authors/title/locator may not contain ':' or ';').
    pub fn parse_spec(spec: &str) -> Result<Source, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() != 7 {
            return Err(format!(
                "bibliography source spec {spec:?} wants key:kind:year:citations:authors:title:locator"
            ));
        }
        let source = Source {
            key: parts[0].trim().to_string(),
            kind: SourceKind::parse(parts[1].trim())?,
            year: canonical_u64(parts[2].trim())
                .ok_or_else(|| format!("bibliography source spec {spec:?} has a bad year"))?,
            citations: canonical_u64(parts[3].trim()).ok_or_else(|| {
                format!("bibliography source spec {spec:?} has a bad citation count")
            })?,
            authors: parts[4].trim().to_string(),
            title: parts[5].trim().to_string(),
            locator: parts[6].trim().to_string(),
        };
        source.validate()?;
        Ok(source)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bibliography {
    pub document: String,
    pub style: CitationStyle,
    pub sources: Vec<Source>,
}

impl Default for Bibliography {
    fn default() -> Self {
        Bibliography {
            document: "Untitled".into(),
            style: CitationStyle::Apa,
            sources: Vec::new(),
        }
    }
}

impl Bibliography {
    pub fn new(document: &str, style: CitationStyle) -> Result<Bibliography, String> {
        valid_label(document, "document name")?;
        Ok(Bibliography {
            document: document.to_string(),
            style,
            sources: Vec::new(),
        })
    }

    /// Parse `source;source;...` specs for one document.
    pub fn parse_spec(
        document: &str,
        style: CitationStyle,
        spec: &str,
    ) -> Result<Bibliography, String> {
        let mut book = Bibliography::new(document, style)?;
        if spec.trim().is_empty() {
            return Ok(book);
        }
        for part in spec.split(';') {
            book.add(Source::parse_spec(part.trim())?)?;
        }
        Ok(book)
    }

    pub fn add(&mut self, source: Source) -> Result<String, String> {
        source.validate()?;
        if self
            .sources
            .iter()
            .any(|s| s.key.eq_ignore_ascii_case(&source.key))
        {
            return Err(format!(
                "bibliography already records key {:?}; refusing a duplicate",
                source.key
            ));
        }
        if self.sources.len() >= MAX_SOURCES {
            return Err(format!(
                "bibliography already records {MAX_SOURCES} sources; refusing"
            ));
        }
        let line = source.line();
        self.sources.push(source);
        Ok(line)
    }

    pub fn get(&self, key: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.key == key)
    }

    pub fn uncited(&self) -> Vec<&Source> {
        self.sources.iter().filter(|s| s.citations == 0).collect()
    }

    /// Insert-citation plan naming the exact marker and
    /// entry. Plan only: no document file is rewritten.
    pub fn cite_plan(&self, key: &str) -> Result<Vec<String>, String> {
        let source = self.get(key).ok_or_else(|| {
            format!("no bibliography source {key:?} recorded; refusing to cite a missing key")
        })?;
        Ok(vec![
            format!(
                "Cite plan: insert marker {} for source {:?} in document {:?}",
                source.marker(self.style),
                source.key,
                self.document
            ),
            format!(
                "Entry ({}): {}",
                self.style.token(),
                source.entry(self.style)
            ),
            format!(
                "Recorded citations for {:?}: {} (applying records one more)",
                source.key, source.citations
            ),
            "Plan only: no document file is rewritten and no locator is fetched or verified."
                .into(),
        ])
    }

    pub fn apply_cite(&mut self, key: &str) -> Result<Vec<String>, String> {
        let mut lines = self.cite_plan(key)?;
        let source = self
            .sources
            .iter_mut()
            .find(|s| s.key == key)
            .expect("cite_plan checked the key");
        if source.citations >= MAX_CITATIONS {
            return Err(format!(
                "bibliography citation count for {key:?} already at {MAX_CITATIONS}; refusing"
            ));
        }
        source.citations += 1;
        lines.push(format!(
            "Recorded citation {} for {:?}; document file unchanged.",
            source.citations, source.key
        ));
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "bibliography for {:?} ({}): {} source(s), {} uncited, {} citation(s)",
            self.document,
            self.style.token(),
            self.sources.len(),
            self.uncited().len(),
            self.sources.iter().map(|s| s.citations).sum::<u64>()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.sources.is_empty() {
            lines.push("No bibliography sources recorded yet.".into());
        }
        let mut sorted: Vec<&Source> = self.sources.iter().collect();
        sorted.sort_by(|a, b| {
            a.authors
                .to_ascii_lowercase()
                .cmp(&b.authors.to_ascii_lowercase())
                .then(a.year.cmp(&b.year))
        });
        for source in sorted.iter().take(max) {
            lines.push(source.line());
            lines.push(format!("  {}", source.entry(self.style)));
        }
        for source in self.uncited() {
            lines.push(format!(
                "Uncited source {:?} ({}): recorded but never cited.",
                source.key, source.title
            ));
        }
        lines.push(
            "Recorded sources only: no locator is fetched or verified and citing rewrites no document file."
                .into(),
        );
        lines
    }

    pub fn demo() -> Bibliography {
        let mut book = Bibliography::new("Quarterly report", CitationStyle::Apa)
            .expect("demo document is valid");
        let _ = book.add(Source {
            key: "smith2024".into(),
            kind: SourceKind::Article,
            authors: "Smith, J.".into(),
            title: "Local-first document tools".into(),
            year: 2024,
            locator: "Journal of Personal Computing".into(),
            citations: 3,
        });
        let _ = book.add(Source {
            key: "doe2023".into(),
            kind: SourceKind::Book,
            authors: "Doe, A.".into(),
            title: "The Offline Office".into(),
            year: 2023,
            locator: "Example Press".into(),
            citations: 1,
        });
        let _ = book.add(Source {
            key: "lee2025".into(),
            kind: SourceKind::Web,
            authors: "Lee, K.".into(),
            title: "Citation styles compared".into(),
            year: 2025,
            locator: "example.org/citations".into(),
            citations: 0,
        });
        book
    }

    pub fn encode(&self) -> String {
        let mut out = format!(
            "crabby-office-bibliography v1\ndocument: {}\nstyle: {}\n",
            esc(&self.document),
            self.style.token()
        );
        for s in &self.sources {
            out.push_str(&format!(
                "source: {}|{}|{}|{}|{}|{}|{}\n",
                esc(&s.key),
                s.kind.token(),
                s.year,
                s.citations,
                esc(&s.authors),
                esc(&s.title),
                esc(&s.locator)
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<Bibliography, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-bibliography v1") {
            return Err("bibliography file has an unknown header".into());
        }
        let document = lines
            .next()
            .and_then(|l| l.strip_prefix("document: "))
            .ok_or("bibliography file is missing its document record")?;
        let style = lines
            .next()
            .and_then(|l| l.strip_prefix("style: "))
            .ok_or("bibliography file is missing its style record")?;
        let mut book = Bibliography::new(&unesc(document)?, CitationStyle::parse(style)?)?;
        for line in lines {
            let Some(rest) = line.strip_prefix("source: ") else {
                return Err(format!("bibliography file has an unknown record {line:?}"));
            };
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 7 {
                return Err(format!("bibliography source record {line:?} is malformed"));
            }
            book.add(Source {
                key: unesc(parts[0])?,
                kind: SourceKind::parse(parts[1])?,
                year: canonical_u64(parts[2])
                    .ok_or_else(|| format!("bibliography source record {line:?} has a bad year"))?,
                citations: canonical_u64(parts[3]).ok_or_else(|| {
                    format!("bibliography source record {line:?} has a bad citation count")
                })?,
                authors: unesc(parts[4])?,
                title: unesc(parts[5])?,
                locator: unesc(parts[6])?,
            })?;
        }
        if !text.ends_with('\n') || text.contains('\r') || book.encode() != text {
            return Err("bibliography file has a non-canonical shape; refusing".into());
        }
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    // Only the escapes `esc` emits, in canonical uppercase:
    // identity ("%41"), lowercase ("%7c") and foreign
    // ("%C3%A9") escapes are not writer shapes and must not
    // alias the same recorded value.
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            out.push(match hex.as_str() {
                "25" => '%',
                "7C" => '|',
                "0A" => '\n',
                "0D" => '\r',
                _ => return Err(format!("bad escape %{hex} in bibliography file")),
            });
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

pub fn bibliography_path(dir: &Path) -> PathBuf {
    dir.join(BIBLIOGRAPHY_FILE)
}

pub fn load_bibliography(dir: &Path) -> Result<Option<Bibliography>, String> {
    let path = bibliography_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "bibliography {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BIBLIOGRAPHY_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BIBLIOGRAPHY_BYTES {
        return Err(format!("bibliography file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("bibliography file {} is not UTF-8", path.display()))?;
    Bibliography::decode(&text).map(Some)
}

pub fn save_bibliography(dir: &Path, book: &Bibliography) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = bibliography_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "bibliography {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".bibliography.tmp-{}-{}",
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
    fn styles_markers_and_uncited_audit() {
        let book = Bibliography::demo();
        let text = book.lines(10).join("\n");
        assert!(text.contains("Smith, J. (2024). Local-first"), "{text}");
        assert!(text.contains("Uncited source \"lee2025\""), "{text}");
        assert_eq!(
            book.get("smith2024").unwrap().marker(CitationStyle::Apa),
            "(Smith, 2024)"
        );
        assert_eq!(
            book.get("smith2024").unwrap().marker(CitationStyle::Mla),
            "(Smith)"
        );
        let plan = book.cite_plan("doe2023").unwrap().join("\n");
        assert!(plan.contains("(Doe, 2023)"), "{plan}");
        assert!(plan.contains("Plan only"), "{plan}");
    }

    #[test]
    fn duplicates_bounds_and_secrets_refuse() {
        let mut book = Bibliography::demo();
        assert!(book.cite_plan("missing").is_err());
        let dup = Source::parse_spec("SMITH2024:book:2020:0:X, Y.:T:Press").unwrap();
        assert!(book.add(dup).is_err());
        assert!(Source::parse_spec("k:book:999:0:X, Y.:T:Press").is_err());
        assert!(Source::parse_spec("k:book:2020:0:X, Y.:T:example.org?token=<redacted>").is_err());
        assert!(Source::parse_spec("bad key:book:2020:0:X, Y.:T:Press").is_err());
        assert!(CitationStyle::parse("vancouver").is_err());
        let before = book.get("doe2023").unwrap().citations;
        book.apply_cite("doe2023").unwrap();
        assert_eq!(book.get("doe2023").unwrap().citations, before + 1);
    }

    #[test]
    fn parse_spec_round_trip() {
        let book = Bibliography::parse_spec(
            "Report",
            CitationStyle::Chicago,
            "a2020:article:2020:2:Ann, A.:Title one:Journal; b2021:book:2021:0:Bob, B.:Title two:Press",
        )
        .unwrap();
        assert_eq!(book.sources.len(), 2);
        assert_eq!(book.uncited().len(), 1);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = Bibliography::demo();
        assert_eq!(Bibliography::decode(&book.encode()).unwrap(), book);
        assert!(Bibliography::decode("nope\n").is_err());
        assert!(Bibliography::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-bibliography-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_bibliography(&dir).unwrap(), None);
        save_bibliography(&dir, &book).unwrap();
        assert_eq!(load_bibliography(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(bibliography_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(bibliography_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, bibliography_path(&dir)).unwrap();
            assert!(load_bibliography(&dir).is_err());
            assert!(save_bibliography(&dir, &book).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof91_bibliography_hostile_false_ready() {
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check {
            ($cond:expr, $msg:expr) => {
                if !($cond) {
                    fails.push(format!($msg));
                }
            };
        }
        // Format-spoof and credential shapes the plain marker
        // list missed: bidi/zero-width, spaced/fullwidth/colon
        // credentials, URL userinfo in a locator.
        for spec in [
            "k:book:2020:0:X\u{202e}, Y.:T:Press",
            "k:book:2020:0:X, Y.:T\u{200b}itle:Press",
            "k:book:2020:0:X, Y.:T:password : hunter2",
            "k:book:2020:0:X, Y.:T:\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e}=abc",
            "k:web:2020:0:X, Y.:T:https://user:pass@example.org/x",
            "k:web:2020:0:X, Y.:T://user@example.org/x",
            "k:book:2020:0:X, Y.:T:Authorization: Bearer abc",
        ] {
            check!(Source::parse_spec(spec).is_err(), "spec accepts {spec:?}");
        }
        // Canonical numerics in specs, not parse() aliases.
        for spec in [
            "k:book:+2020:0:X, Y.:T:Press",
            "k:book:02020:0:X, Y.:T:Press",
            "k:book:2020:007:X, Y.:T:Press",
        ] {
            check!(Source::parse_spec(spec).is_err(), "spec accepts {spec:?}");
        }
        // Decode canonical-only: identity/lowercase/foreign
        // escapes, aliased numerics/kind, CRLF, no final LF.
        let book = Bibliography::demo();
        let good = book.encode();
        for bad in [
            good.replace("smith2024", "%73mith2024"),
            good.replace("Smith", "Smith%2c"),
            good.replace("2024", "02024"),
            good.replace("|article|", "|Article|"),
            good.replace("\n", "\r\n"),
            good.trim_end_matches("\n").to_string(),
        ] {
            check!(
                Bibliography::decode(&bad).is_err(),
                "decode accepts {bad:?}"
            );
        }
        assert!(fails.is_empty(), "proof91 failures: {fails:?}");
    }
}
