//! Table of figures + index generator (Leap-39): recorded
//! captions (figure/table/equation) and index entries over
//! one shared model for the Writer panel, the
//! `--figures-index` CLI and the `writer_figures_index` /
//! `writer_figures_index_insert` agent verbs.
//!
//! Honest scope: captions and page numbers are what was
//! recorded in this model. Nothing is scanned from the
//! document, no pagination is computed and inserting is a
//! labelled plan naming the exact section; the source file
//! is unchanged until a real document writer applies it.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const FIGURES_INDEX_FILE: &str = "figures-index.txt";
pub const MAX_FIGURES_INDEX_BYTES: usize = 256 * 1024;
pub const MAX_CAPTIONS: usize = 500;
pub const MAX_ENTRIES: usize = 1000;
pub const MAX_LABEL_CHARS: usize = 160;
pub const MAX_PAGE: u64 = 100_000;
pub const MAX_NUMBER: u64 = 10_000;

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
        return Err(format!("figures/index {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("figures/index {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || (c.is_whitespace() && c != ' '))
    {
        return Err(format!(
            "figures/index {what} holds control or format characters"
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
                "figures/index {what} carries credential-shaped material; refusing to store secrets"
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
                    "figures/index {what} carries URL credentials; refusing"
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaptionKind {
    Figure,
    Table,
    Equation,
}

impl CaptionKind {
    pub fn parse(text: &str) -> Result<CaptionKind, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "figure" | "fig" => Ok(CaptionKind::Figure),
            "table" => Ok(CaptionKind::Table),
            "equation" | "eq" => Ok(CaptionKind::Equation),
            other => Err(format!(
                "caption kind wants figure|table|equation, got {other:?}"
            )),
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            CaptionKind::Figure => "Figure",
            CaptionKind::Table => "Table",
            CaptionKind::Equation => "Equation",
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            CaptionKind::Figure => "figure",
            CaptionKind::Table => "table",
            CaptionKind::Equation => "equation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caption {
    pub kind: CaptionKind,
    pub number: u64,
    pub page: u64,
    pub title: String,
}

impl Caption {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.title, "caption title")?;
        if self.number == 0 || self.number > MAX_NUMBER {
            return Err(format!(
                "caption number {} outside 1..={MAX_NUMBER}; refusing",
                self.number
            ));
        }
        if self.page == 0 || self.page > MAX_PAGE {
            return Err(format!(
                "caption page {} outside 1..={MAX_PAGE}; refusing",
                self.page
            ));
        }
        Ok(())
    }
    /// Spec: `kind:number:page:title` (title may hold colons).
    pub fn parse_spec(spec: &str) -> Result<Caption, String> {
        let mut parts = spec.splitn(4, ':');
        let kind = CaptionKind::parse(parts.next().unwrap_or_default())?;
        let number: u64 = canonical_u64(
            parts
                .next()
                .ok_or_else(|| format!("caption spec {spec:?} wants kind:number:page:title"))?
                .trim(),
        )
        .ok_or_else(|| format!("caption spec {spec:?} has a bad number"))?;
        let page: u64 = canonical_u64(
            parts
                .next()
                .ok_or_else(|| format!("caption spec {spec:?} wants kind:number:page:title"))?
                .trim(),
        )
        .ok_or_else(|| format!("caption spec {spec:?} has a bad page"))?;
        let title = parts
            .next()
            .ok_or_else(|| format!("caption spec {spec:?} wants kind:number:page:title"))?
            .trim()
            .to_string();
        let caption = Caption {
            kind,
            number,
            page,
            title,
        };
        caption.validate()?;
        Ok(caption)
    }
    pub fn line(&self) -> String {
        format!(
            "{} {}: {} .... {}",
            self.kind.label(),
            self.number,
            self.title,
            self.page
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub term: String,
    pub pages: Vec<u64>,
    pub see_also: String,
}

impl IndexEntry {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.term, "index term")?;
        if !self.see_also.is_empty() {
            valid_label(&self.see_also, "see-also term")?;
            if self.see_also.eq_ignore_ascii_case(&self.term) {
                return Err(format!(
                    "index entry {:?} points at itself; refusing",
                    self.term
                ));
            }
        }
        if self.pages.is_empty() && self.see_also.is_empty() {
            return Err(format!(
                "index entry {:?} names no pages and no see-also; refusing",
                self.term
            ));
        }
        if self.pages.len() > 100 {
            return Err(format!(
                "index entry {:?} names {} pages; refusing (max 100)",
                self.term,
                self.pages.len()
            ));
        }
        let mut seen: Vec<u64> = Vec::new();
        for page in &self.pages {
            if *page == 0 || *page > MAX_PAGE {
                return Err(format!(
                    "index page {page} for {:?} outside 1..={MAX_PAGE}; refusing",
                    self.term
                ));
            }
            if seen.contains(page) {
                return Err(format!(
                    "index entry {:?} repeats page {page}; refusing",
                    self.term
                ));
            }
            seen.push(*page);
        }
        Ok(())
    }
    /// Spec: `term:page,page:see-also` (see-also may be empty).
    pub fn parse_spec(spec: &str) -> Result<IndexEntry, String> {
        let mut parts = spec.splitn(3, ':');
        let term = parts.next().unwrap_or_default().trim().to_string();
        let pages_text = parts
            .next()
            .ok_or_else(|| format!("index spec {spec:?} wants term:pages:see-also"))?;
        let mut pages: Vec<u64> = Vec::new();
        if !pages_text.trim().is_empty() {
            for part in pages_text.split(',') {
                pages.push(
                    canonical_u64(part.trim())
                        .ok_or_else(|| format!("index spec {spec:?} has a bad page"))?,
                );
            }
        }
        pages.sort_unstable();
        let entry = IndexEntry {
            term,
            pages,
            see_also: parts.next().unwrap_or_default().trim().to_string(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn line(&self) -> String {
        let pages = self
            .pages
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        if self.see_also.is_empty() {
            format!("{} .... {}", self.term, pages)
        } else if pages.is_empty() {
            format!("{}: see {}", self.term, self.see_also)
        } else {
            format!("{} .... {} (see also {})", self.term, pages, self.see_also)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiguresIndex {
    pub document: String,
    pub captions: Vec<Caption>,
    pub entries: Vec<IndexEntry>,
    pub inserted_tof: bool,
    pub inserted_index: bool,
}

impl FiguresIndex {
    pub fn new(document: &str) -> Result<FiguresIndex, String> {
        valid_label(document, "document")?;
        Ok(FiguresIndex {
            document: document.to_string(),
            captions: Vec::new(),
            entries: Vec::new(),
            inserted_tof: false,
            inserted_index: false,
        })
    }

    /// Captions spec `kind:number:page:title;...`, index spec
    /// `term:pages:see-also;...`; either may be empty, not both.
    pub fn parse_spec(
        document: &str,
        captions_spec: &str,
        index_spec: &str,
    ) -> Result<FiguresIndex, String> {
        if captions_spec.trim().is_empty() && index_spec.trim().is_empty() {
            return Err(
                "figures/index needs recorded captions or index entries; refusing to invent them"
                    .into(),
            );
        }
        let mut book = FiguresIndex::new(document)?;
        for part in captions_spec.split(';').filter(|s| !s.trim().is_empty()) {
            book.add_caption(Caption::parse_spec(part.trim())?)?;
        }
        for part in index_spec.split(';').filter(|s| !s.trim().is_empty()) {
            book.add_entry(IndexEntry::parse_spec(part.trim())?)?;
        }
        Ok(book)
    }

    pub fn add_caption(&mut self, caption: Caption) -> Result<String, String> {
        caption.validate()?;
        if self
            .captions
            .iter()
            .any(|c| c.kind == caption.kind && c.number == caption.number)
        {
            return Err(format!(
                "{} {} is already recorded; refusing a duplicate caption",
                caption.kind.label(),
                caption.number
            ));
        }
        if self.captions.len() >= MAX_CAPTIONS {
            return Err(format!("already {MAX_CAPTIONS} captions; refusing"));
        }
        let line = caption.line();
        self.captions.push(caption);
        self.captions.sort_by_key(|c| (c.kind, c.number, c.page));
        Ok(line)
    }

    pub fn add_entry(&mut self, entry: IndexEntry) -> Result<String, String> {
        entry.validate()?;
        if self
            .entries
            .iter()
            .any(|e| e.term.eq_ignore_ascii_case(&entry.term))
        {
            return Err(format!(
                "index term {:?} is already recorded; refusing a duplicate",
                entry.term
            ));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} index entries; refusing"));
        }
        let line = entry.line();
        self.entries.push(entry);
        self.entries.sort_by(|a, b| {
            a.term
                .to_ascii_lowercase()
                .cmp(&b.term.to_ascii_lowercase())
        });
        Ok(line)
    }

    /// Audit: numbering gaps per kind, page order that goes
    /// backwards within a kind, dangling see-also targets.
    pub fn audit_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for kind in [
            CaptionKind::Figure,
            CaptionKind::Table,
            CaptionKind::Equation,
        ] {
            let mut of_kind: Vec<&Caption> =
                self.captions.iter().filter(|c| c.kind == kind).collect();
            of_kind.sort_by_key(|c| c.number);
            if let Some(max) = of_kind.iter().map(|c| c.number).max() {
                let missing: Vec<String> = (1..=max)
                    .filter(|n| !of_kind.iter().any(|c| c.number == *n))
                    .map(|n| n.to_string())
                    .collect();
                if !missing.is_empty() {
                    lines.push(format!(
                        "Audit: {} numbering skips {} (recorded captions only).",
                        kind.label(),
                        missing.join(", ")
                    ));
                }
            }
            for pair in of_kind.windows(2) {
                if pair[1].page < pair[0].page {
                    lines.push(format!(
                        "Audit: {} {} is on page {} but {} {} is on earlier page {}; check recorded pages.",
                        kind.label(),
                        pair[0].number,
                        pair[0].page,
                        kind.label(),
                        pair[1].number,
                        pair[1].page
                    ));
                }
            }
        }
        for entry in &self.entries {
            if !entry.see_also.is_empty()
                && !self
                    .entries
                    .iter()
                    .any(|e| e.term.eq_ignore_ascii_case(&entry.see_also))
            {
                lines.push(format!(
                    "Audit: index term {:?} says see also {:?}, which is not recorded; dangling cross-reference.",
                    entry.term, entry.see_also
                ));
            }
        }
        if lines.is_empty() {
            lines.push(
                "Audit: numbering is contiguous, pages ascend and every see-also resolves on recorded facts."
                    .into(),
            );
        }
        lines
    }

    pub fn table_of_figures_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Table of figures for {:?} ({} caption(s)):",
            self.document,
            self.captions.len()
        )];
        if self.captions.is_empty() {
            lines.push("No captions recorded yet.".into());
        }
        for caption in &self.captions {
            lines.push(format!("  {}", caption.line()));
        }
        lines
    }

    pub fn index_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Index for {:?} ({} term(s)):",
            self.document,
            self.entries.len()
        )];
        if self.entries.is_empty() {
            lines.push("No index entries recorded yet.".into());
        }
        let mut letter = '\0';
        for entry in &self.entries {
            let first = entry
                .term
                .chars()
                .next()
                .unwrap_or('?')
                .to_ascii_uppercase();
            if first != letter {
                letter = first;
                lines.push(format!("  {letter}"));
            }
            lines.push(format!("    {}", entry.line()));
        }
        lines
    }

    /// Insert plan for `tof`, `index` or `both`, naming the
    /// exact document and section. Plan only.
    pub fn insert_plan(&self, section: &str) -> Result<Vec<String>, String> {
        let section = section.trim().to_ascii_lowercase();
        let mut lines: Vec<String> = Vec::new();
        match section.as_str() {
            "tof" | "figures" => {
                if self.captions.is_empty() {
                    return Err("no captions recorded; refusing an empty table of figures".into());
                }
                if self.inserted_tof {
                    return Err(
                        "table of figures already marked inserted in this model; refusing a second insert"
                            .into(),
                    );
                }
                lines.extend(self.table_of_figures_lines());
                lines.push(format!(
                    "Insert plan: place the table of figures ({} caption(s)) in document {:?}.",
                    self.captions.len(),
                    self.document
                ));
            }
            "index" => {
                if self.entries.is_empty() {
                    return Err("no index entries recorded; refusing an empty index".into());
                }
                if self.inserted_index {
                    return Err(
                        "index already marked inserted in this model; refusing a second insert"
                            .into(),
                    );
                }
                lines.extend(self.index_lines());
                lines.push(format!(
                    "Insert plan: place the index ({} term(s)) in document {:?}.",
                    self.entries.len(),
                    self.document
                ));
            }
            "both" => {
                lines.extend(self.insert_plan("tof")?);
                lines.extend(self.insert_plan("index")?);
                return Ok(lines);
            }
            other => {
                return Err(format!(
                    "figures/index section wants tof|index|both, got {other:?}"
                ))
            }
        }
        lines.extend(self.audit_lines());
        lines.push(
            "Plan only: captions and pages are recorded facts, nothing was scanned or paginated and the source file is unchanged."
                .into(),
        );
        Ok(lines)
    }

    /// Record the insert in this model (confirmation-gated by
    /// callers). Illegal repeats refuse.
    pub fn apply_insert(&mut self, section: &str) -> Result<Vec<String>, String> {
        let mut lines = self.insert_plan(section)?;
        match section.trim().to_ascii_lowercase().as_str() {
            "tof" | "figures" => self.inserted_tof = true,
            "index" => self.inserted_index = true,
            "both" => {
                self.inserted_tof = true;
                self.inserted_index = true;
            }
            _ => unreachable!("insert_plan validated the section"),
        }
        lines.push(format!(
            "Recorded insert of {section:?} for {:?} in this model; source file unchanged.",
            self.document
        ));
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "figures/index for {:?}: {} caption(s), {} index term(s), table of figures {}, index {}",
            self.document,
            self.captions.len(),
            self.entries.len(),
            if self.inserted_tof {
                "inserted (model)"
            } else {
                "not inserted"
            },
            if self.inserted_index {
                "inserted (model)"
            } else {
                "not inserted"
            }
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(self.table_of_figures_lines().into_iter().skip(1).take(max));
        lines.extend(self.index_lines().into_iter().skip(1).take(max));
        lines.extend(self.audit_lines());
        lines.push(
            "Recorded captions and pages only: nothing was scanned from the document and no pagination was computed."
                .into(),
        );
        lines
    }

    pub fn demo() -> FiguresIndex {
        FiguresIndex::parse_spec(
            "field-report.docx",
            "figure:1:3:Survey area overview;figure:2:7:Sensor placement;table:1:9:Readings by site;equation:1:11:Calibration curve",
            "calibration:11,14:sensor;sensor:7,11:;survey:3,7:",
        )
        .expect("demo figures/index is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-figures-index v1\n");
        out.push_str(&format!("document: {}\n", esc(&self.document)));
        out.push_str(&format!(
            "inserted: {}|{}\n",
            if self.inserted_tof { "yes" } else { "no" },
            if self.inserted_index { "yes" } else { "no" }
        ));
        for c in &self.captions {
            out.push_str(&format!(
                "caption: {}|{}|{}|{}\n",
                c.kind.key(),
                c.number,
                c.page,
                esc(&c.title)
            ));
        }
        for e in &self.entries {
            out.push_str(&format!(
                "entry: {}|{}|{}\n",
                esc(&e.term),
                e.pages
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                esc(&e.see_also)
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<FiguresIndex, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-figures-index v1") {
            return Err("figures/index file has an unknown header".into());
        }
        let mut book: Option<FiguresIndex> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("document: ") {
                if book.is_some() {
                    return Err("figures/index file records two documents; refusing".into());
                }
                book = Some(FiguresIndex::new(&unesc(rest)?)?);
            } else if let Some(rest) = line.strip_prefix("inserted: ") {
                let book = book
                    .as_mut()
                    .ok_or("figures/index file has inserted before document")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err("figures/index inserted record is malformed".into());
                }
                let flag = |s: &str| match s {
                    "yes" => Ok(true),
                    "no" => Ok(false),
                    other => Err(format!(
                        "figures/index inserted flag {other:?} is malformed"
                    )),
                };
                book.inserted_tof = flag(parts[0])?;
                book.inserted_index = flag(parts[1])?;
            } else if let Some(rest) = line.strip_prefix("caption: ") {
                let book = book
                    .as_mut()
                    .ok_or("figures/index file has a caption before document")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 4 {
                    return Err(format!(
                        "figures/index caption record {line:?} is malformed"
                    ));
                }
                book.add_caption(Caption::parse_spec(&format!(
                    "{}:{}:{}:{}",
                    parts[0],
                    parts[1],
                    parts[2],
                    unesc(parts[3])?
                ))?)?;
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("figures/index file has an entry before document")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("figures/index entry record {line:?} is malformed"));
                }
                book.add_entry(IndexEntry::parse_spec(&format!(
                    "{}:{}:{}",
                    unesc(parts[0])?,
                    parts[1],
                    unesc(parts[2])?
                ))?)?;
            } else {
                return Err(format!("figures/index file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or_else(|| "figures/index file records no document".to_string())?;
        if !text.ends_with('\n') || text.contains('\r') || book.encode() != text {
            return Err("figures/index file has a non-canonical shape; refusing".into());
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
                _ => return Err(format!("bad escape %{hex} in figures/index file")),
            });
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

pub fn figures_index_path(dir: &Path) -> PathBuf {
    dir.join(FIGURES_INDEX_FILE)
}

pub fn load_figures_index(dir: &Path) -> Result<Option<FiguresIndex>, String> {
    let path = figures_index_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "figures/index {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_FIGURES_INDEX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_FIGURES_INDEX_BYTES {
        return Err(format!(
            "figures/index file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("figures/index file {} is not UTF-8", path.display()))?;
    FiguresIndex::decode(&text).map(Some)
}

pub fn save_figures_index(dir: &Path, book: &FiguresIndex) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = figures_index_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "figures/index {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".figures-index.tmp-{}-{}",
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
    fn generates_tof_and_index_with_audit() {
        let book = FiguresIndex::demo();
        let text = book.lines(20).join("\n");
        assert!(
            text.contains("Figure 1: Survey area overview .... 3"),
            "{text}"
        );
        assert!(
            text.contains("calibration .... 11, 14 (see also sensor)"),
            "{text}"
        );
        assert!(text.contains("every see-also resolves"), "{text}");
        let plan = book.insert_plan("both").unwrap().join("\n");
        assert!(
            plan.contains("Insert plan: place the table of figures"),
            "{plan}"
        );
        assert!(plan.contains("Insert plan: place the index"), "{plan}");
        assert!(plan.contains("Plan only"), "{plan}");
    }

    #[test]
    fn gaps_dangling_duplicates_and_repeats_refuse() {
        let mut book =
            FiguresIndex::parse_spec("doc.docx", "figure:1:2:A;figure:3:5:C", "alpha:2:missing")
                .unwrap();
        let audit = book.audit_lines().join("\n");
        assert!(audit.contains("numbering skips 2"), "{audit}");
        assert!(audit.contains("dangling cross-reference"), "{audit}");
        assert!(book
            .add_caption(Caption::parse_spec("figure:1:9:Dup").unwrap())
            .is_err());
        assert!(book
            .add_entry(IndexEntry::parse_spec("ALPHA:4:").unwrap())
            .is_err());
        book.apply_insert("tof").unwrap();
        assert!(book.apply_insert("tof").is_err(), "repeat insert refuses");
        assert!(FiguresIndex::parse_spec("doc.docx", "", "").is_err());
        assert!(Caption::parse_spec("figure:0:1:X").is_err());
        assert!(IndexEntry::parse_spec("term:2,2:").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let mut book = FiguresIndex::demo();
        book.apply_insert("index").unwrap();
        assert_eq!(FiguresIndex::decode(&book.encode()).unwrap(), book);
        assert!(FiguresIndex::decode("nope\n").is_err());
        assert!(FiguresIndex::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-office-figures-index-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_figures_index(&dir).unwrap(), None);
        save_figures_index(&dir, &book).unwrap();
        assert_eq!(load_figures_index(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(figures_index_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(figures_index_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, figures_index_path(&dir)).unwrap();
            assert!(load_figures_index(&dir).is_err());
            assert!(save_figures_index(&dir, &book).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof91_figures_index_hostile_false_ready() {
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check {
            ($cond:expr, $msg:expr) => {
                if !($cond) {
                    fails.push(format!($msg));
                }
            };
        }
        for spec in ["figure:1:2:Sur\u{202e}vey", "figure:1:2:password : hunter2"] {
            check!(
                Caption::parse_spec(spec).is_err(),
                "caption accepts {spec:?}"
            );
        }
        check!(
            IndexEntry::parse_spec("term\u{200b}:2:").is_err(),
            "format-spoof index term"
        );
        for spec in ["figure:+1:2:X", "figure:01:2:X", "figure:1:02:X"] {
            check!(
                Caption::parse_spec(spec).is_err(),
                "caption accepts {spec:?}"
            );
        }
        check!(
            IndexEntry::parse_spec("term:02,5:").is_err(),
            "aliased index page"
        );
        // Decode canonical-only, incl. record order the writer
        // sorts, duplicate/missing inserted record, escapes.
        let book = FiguresIndex::demo();
        let good = book.encode();
        let mut lines: Vec<&str> = good.lines().collect();
        let cap_at = lines
            .iter()
            .position(|l| l.starts_with("caption: "))
            .unwrap();
        lines.swap(cap_at, cap_at + 1);
        let reordered = lines.join("\n") + "\n";
        for bad in [
            good.replace("Survey", "%53urvey"),
            good.replace("Survey", "Survey%20"),
            good.replace("|1|3|", "|01|3|"),
            good.replace("inserted: no|no\n", "inserted: no|no\ninserted: yes|yes\n"),
            good.replace("inserted: no|no\n", ""),
            good.replace("\n", "\r\n"),
            good.trim_end_matches("\n").to_string(),
            reordered,
        ] {
            check!(
                FiguresIndex::decode(&bad).is_err(),
                "decode accepts {bad:?}"
            );
        }
        assert!(fails.is_empty(), "proof91 failures: {fails:?}");
    }
}
