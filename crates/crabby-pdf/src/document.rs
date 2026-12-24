//! Document open model. Rendering is delegated to the existing
//! CrabbyFiles engine (`render::PdfDocument`, read-only path
//! dependency): xref streams, object streams, filters, fonts
//! and page rasterization are already solved there. This layer
//! adds what a reader app needs around it: file identity,
//! metadata, outline, searchable text and thumbnails.

use std::path::{Path, PathBuf};

use render::{Image, PdfDocument};

use crate::decrypt::{decrypt_pdf, DecryptError, EncryptionInfo};
use crate::forms::{parse_form, Form};
use crate::scan::{self, OutlineItem, Scan};

/// Hard cap on a PDF opened from disk or bytes. The document is
/// held in memory by the render engine and scanned for text, so
/// an unbounded read of a planted multi-GB "PDF" is a memory
/// DoS before any parser validation runs. 256 MiB is far above
/// real-world reader documents; larger files are refused with a
/// clear message instead of OOM-killing the app.
pub const MAX_PDF_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
pub enum OpenError {
    Io(std::io::Error),
    /// The render engine rejected the bytes (message from it).
    Parse(String),
    NotPdf,
    /// File exceeds [`MAX_PDF_BYTES`]; refused before reading it
    /// all into memory.
    TooLarge(u64),
    /// Encrypted with a non-empty user password; retry with
    /// [`Document::open_bytes_with_password`].
    PasswordRequired,
    /// The supplied password is neither user nor owner.
    WrongPassword,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Io(e) => write!(f, "{e}"),
            OpenError::Parse(m) => write!(f, "could not open PDF: {m}"),
            OpenError::NotPdf => write!(f, "not a PDF file"),
            OpenError::PasswordRequired => {
                write!(
                    f,
                    "PDF is password-protected (a password is required to open it)"
                )
            }
            OpenError::WrongPassword => write!(f, "wrong PDF password"),
            OpenError::TooLarge(n) => write!(
                f,
                "PDF is {} - larger than the {} in-memory limit",
                human_size(*n),
                human_size(MAX_PDF_BYTES)
            ),
        }
    }
}
impl std::error::Error for OpenError {}

pub struct Document {
    inner: PdfDocument,
    scan: Scan,
    pub path: Option<PathBuf>,
    /// Display title: Info /Title, else file name, else "Untitled".
    pub title: String,
    pub author: Option<String>,
    pub version: String,
    pub file_size: u64,
    /// AcroForm model parsed at open (empty when the document
    /// has no form). The GUI edits this model, exports XFDF,
    /// and writes values back into a filled copy (see `forms`
    /// module docs).
    pub form: Form,
    /// Set when the file was encrypted and has been decrypted
    /// in memory for reading (see [`crate::decrypt`]). The
    /// original bytes on disk are untouched, and write-back
    /// paths (bake/sign) still refuse the encrypted original.
    pub encryption: Option<EncryptionInfo>,
    /// Effective (decrypted when needed) bytes, retained
    /// only for layered documents so a Layers-panel toggle
    /// can re-run text extraction under the new visibility.
    /// `None` for documents without optional content, which
    /// never pay the second copy.
    layer_bytes: Option<Vec<u8>>,
}

impl Document {
    pub fn open_path(path: &Path) -> Result<Document, OpenError> {
        Self::open_path_with_password(path, b"")
    }

    /// Open a file with a password for encrypted PDFs (the
    /// password-prompt retry path). The file is re-read on
    /// each attempt, so a file replaced or removed while the
    /// prompt was open reports its current state honestly
    /// instead of opening stale bytes. The password is used
    /// for this call only and is not retained in the returned
    /// document.
    pub fn open_path_with_password(path: &Path, password: &[u8]) -> Result<Document, OpenError> {
        // Bounded regular-file read (shared helper): FIFO/
        // device paths are refused instead of blocking or
        // streaming forever, and growth past the cap is refused.
        let bytes = crate::read_file_capped(path, MAX_PDF_BYTES).map_err(|e| {
            if e.kind() == std::io::ErrorKind::FileTooLarge {
                let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                OpenError::TooLarge(len.max(MAX_PDF_BYTES + 1))
            } else {
                OpenError::Io(e)
            }
        })?;
        let mut doc = Self::open_bytes_with_password(&bytes, password)?;
        doc.path = Some(path.to_path_buf());
        if doc.scan.title.is_none() {
            if let Some(name) = path.file_name() {
                doc.title = name.to_string_lossy().into_owned();
            }
        }
        Ok(doc)
    }

    pub fn open_bytes(bytes: &[u8]) -> Result<Document, OpenError> {
        Self::open_bytes_with_password(bytes, b"")
    }

    /// Open with a password for encrypted PDFs. The empty
    /// password (owner-restricted files with no open password)
    /// is tried by [`Document::open_bytes`] automatically; a
    /// non-empty user/owner password can be supplied here.
    pub fn open_bytes_with_password(bytes: &[u8], password: &[u8]) -> Result<Document, OpenError> {
        if bytes.len() as u64 > MAX_PDF_BYTES {
            return Err(OpenError::TooLarge(bytes.len() as u64));
        }
        if !render::is_pdf(bytes) {
            return Err(OpenError::NotPdf);
        }
        // Encrypted files are decrypted in memory first; the
        // render/scan/form layers then read the rewrite exactly
        // like a plain PDF.
        let decrypted = decrypt_pdf(bytes, password).map_err(|e| match e {
            DecryptError::WrongPassword if password.is_empty() => OpenError::PasswordRequired,
            DecryptError::WrongPassword => OpenError::WrongPassword,
            other => OpenError::Parse(other.to_string()),
        })?;
        let (effective, encryption) = match &decrypted {
            Some(d) => (d.bytes.as_slice(), Some(d.info.clone())),
            None => (bytes, None),
        };
        let inner = PdfDocument::open(effective).map_err(|e| OpenError::Parse(format!("{e:?}")))?;
        let mut scan = scan::scan(effective);
        // An encrypted linearized file is scanned through its
        // decrypted rewrite, which drops the (stale)
        // linearization dictionary; validate the original
        // bytes so the report still describes the file the
        // user actually has.
        if scan.linearization.is_none() {
            if let Some(mut lin) = crate::linearized::validate_linearized(bytes) {
                lin.cross_check_pages(&scan.page_objects);
                scan.linearization = Some(lin);
            }
        }
        // Form parsing is best-effort at open: a malformed
        // AcroForm must not block reading the document. The
        // empty model + has_xfa flag keep the UI honest.
        let form = parse_form(effective).unwrap_or_default();
        let title = scan
            .title
            .clone()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "Untitled".into());
        let layer_bytes = if scan.optional_content.is_present() {
            Some(effective.to_vec())
        } else {
            None
        };
        Ok(Document {
            version: inner.version().to_string(),
            author: scan.author.clone(),
            inner,
            scan,
            layer_bytes,
            path: None,
            title,
            file_size: bytes.len() as u64,
            form,
            encryption,
        })
    }

    /// The generated first-run / QA sample document.
    pub fn sample() -> Document {
        Self::open_bytes(&crate::sample::sample_pdf()).expect("generated sample PDF must open")
    }

    pub fn page_count(&self) -> usize {
        self.inner.page_count()
    }

    /// Page size in points (crop box, page rotation applied).
    pub fn page_size(&self, index: usize) -> Option<(f32, f32)> {
        self.inner.page_size(index)
    }

    /// Render a page at `scale` px per point onto white.
    pub fn render_page(&self, index: usize, scale: f32) -> Result<Image, String> {
        self.inner
            .render_page(index, scale)
            .map_err(|e| format!("{e:?}"))
    }

    /// Render a page fit inside a box (thumbnails, previews).
    pub fn render_page_fit(&self, index: usize, max_w: u32, max_h: u32) -> Result<Image, String> {
        self.inner
            .render_page_fit(index, max_w, max_h)
            .map_err(|e| format!("{e:?}"))
    }

    /// Render a page as it would print: the selected
    /// configuration with Print-event `/AS` applications
    /// applied (session view toggles do not carry into
    /// print). The viewing render state is restored
    /// afterwards, even on error.
    pub fn render_page_for_print(&mut self, index: usize, scale: f32) -> Result<Image, String> {
        use crate::optional_content::LayerEvent;
        let oc = &self.scan.optional_content;
        if !oc.is_present() || !oc.event_changes_states(LayerEvent::Print) {
            return self.render_page(index, scale);
        }
        let states = oc.event_states(LayerEvent::Print);
        let intents = oc.configuration_intents().to_vec();
        self.inner
            .set_optional_content_session_config(Some(&states), &intents);
        self.inner.clear_optional_content_overrides();
        let rendered = self.render_page(index, scale);
        self.apply_layer_state();
        rendered
    }

    /// Embedded-file attachments (catalog name tree), in
    /// name-tree order. Entries whose stream did not decode
    /// carry `error` and empty data.
    pub fn embedded_files(&self) -> &[crate::scan::EmbeddedFile] {
        &self.scan.embedded_files
    }

    /// Full document properties (Info + catalog + XMP).
    pub fn properties(&self) -> &crate::scan::DocumentProperties {
        &self.scan.properties
    }

    /// Display label for a page (`/PageLabels`, else the
    /// physical 1-based number).
    pub fn page_label(&self, index: usize) -> String {
        // Compute the one label instead of building every
        // page's label: callers loop this per page
        // (list_pages, export_text, outline rows), so the
        // whole-vector build made them quadratic in page
        // count. Semantics mirror scan::page_labels
        // (empty label falls back to physical numbering).
        if index >= self.page_count() {
            // saturating: page_label(usize::MAX) panicked on
            // index + 1.
            return index.saturating_add(1).to_string();
        }
        // Scan output is sorted/deduped by start_page, so
        // binary-search it directly.
        let ranges = &self.scan.page_label_ranges;
        let idx = ranges.partition_point(|r| r.start_page <= index);
        let range = idx.checked_sub(1).map(|i| &ranges[i]);
        range
            .map(|r| r.label(index))
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| (index + 1).to_string())
    }

    /// Labels for every page, in order.
    pub fn page_labels(&self) -> Vec<String> {
        crate::scan::page_labels(&self.scan.page_label_ranges, self.page_count())
    }

    /// True when the document carries `/PageLabels` ranges
    /// that differ from physical numbering somewhere.
    pub fn has_page_labels(&self) -> bool {
        !self.scan.page_label_ranges.is_empty()
    }

    /// Resolve a typed page label to a zero-based page.
    pub fn page_for_label(&self, typed: &str) -> Option<usize> {
        crate::scan::page_for_label(&self.page_labels(), typed)
    }

    /// Named destinations (name, resolved page), sorted.
    pub fn named_destinations(&self) -> &[(String, Option<usize>)] {
        &self.scan.named_destinations
    }

    /// All link annotations, in page order.
    pub fn links(&self) -> &[crate::scan::LinkAnnotation] {
        &self.scan.links
    }

    /// Link annotations on one page.
    pub fn links_on_page(&self, page: usize) -> Vec<&crate::scan::LinkAnnotation> {
        self.scan.links.iter().filter(|l| l.page == page).collect()
    }

    pub fn outline(&self) -> &[OutlineItem] {
        &self.scan.outline
    }

    pub fn has_outline(&self) -> bool {
        !self.scan.outline.is_empty()
    }

    /// Extracted text for a page (empty when the page has no
    /// extractable text or the scan hit a structural error).
    pub fn page_text(&self, index: usize) -> &str {
        self.scan
            .page_texts
            .get(index)
            .map(|s| s.as_str())
            .unwrap_or("")
    }

    pub fn page_texts(&self) -> &[String] {
        &self.scan.page_texts
    }

    /// Positioned text runs for a page (drawing order, Form
    /// XObject text at page-space positions); empty when the
    /// page has no extractable text. Feed to
    /// `crate::extract::layout_lines` for reading order.
    pub fn page_runs(&self, index: usize) -> &[crate::extract::TextRun] {
        self.scan
            .page_runs
            .get(index)
            .map(|r| r.as_slice())
            .unwrap_or(&[])
    }

    /// On-page search match rectangles (page points,
    /// top-left origin) from the positioned runs. Matches
    /// split across runs have no rectangle; see
    /// [`crate::search::match_rects`].
    pub fn search_match_rects(
        &self,
        query: &str,
        options: crate::search::SearchOptions,
    ) -> Vec<crate::search::MatchRect> {
        self.search_match_rects_capped(query, options).0
    }

    /// [`Document::search_match_rects`] plus whether more
    /// rectangles exist past the cap (see
    /// [`crate::search::MAX_MATCH_RECTS`]).
    pub fn search_match_rects_capped(
        &self,
        query: &str,
        options: crate::search::SearchOptions,
    ) -> (Vec<crate::search::MatchRect>, bool) {
        let heights: Vec<f32> = (0..self.scan.page_runs.len())
            .map(|i| self.page_size(i).map(|(_, h)| h).unwrap_or(0.0))
            .collect();
        // Pages without a known height get no rectangles
        // rather than a guessed flip.
        let runs: Vec<Vec<crate::extract::TextRun>> = self
            .scan
            .page_runs
            .iter()
            .zip(&heights)
            .map(|(runs, h)| if *h > 0.0 { runs.clone() } else { Vec::new() })
            .collect();
        crate::search::match_rects_capped(&runs, &heights, query, options)
    }

    /// Reading-order text for a page: positioned runs grouped
    /// into lines (see [`crate::extract`]), falling back to
    /// the flat drawing-order extraction when no runs were
    /// recovered. Form XObject text (headers, imported pages)
    /// is included in both.
    pub fn page_layout_text(&self, index: usize) -> String {
        let runs = self.page_runs(index);
        if runs.is_empty() {
            self.page_text(index).to_string()
        } else {
            crate::extract::layout_text(runs)
        }
    }

    /// True when outline/text scanning reached the page tree
    /// without a structural error. Rendering works either way;
    /// the UI uses this (with [`Document::scan_error`]) to
    /// explain an empty outline/search honestly.
    pub fn scan_complete(&self) -> bool {
        self.scan.complete
    }

    /// Structural scan problem (corrupt xref or
    /// object stream), when one limited outline/search/forms.
    pub fn scan_error(&self) -> Option<&str> {
        self.scan.error.as_deref()
    }

    /// Optional-content (layer) model: registered groups
    /// with visibility under the configuration in effect
    /// (the default on open; see
    /// [`Document::select_layer_configuration`]). Hidden
    /// layer content is already excluded from page text,
    /// layout runs and rendering. See
    /// [`crate::optional_content`].
    pub fn optional_content(&self) -> &crate::optional_content::OptionalContent {
        &self.scan.optional_content
    }

    /// Toggle one layer's session visibility (Layers panel):
    /// updates the extraction model, re-extracts page text
    /// and runs under the new visibility, and pushes the
    /// same overrides into the render engine, so search,
    /// text export, thumbnails and page rendering all agree.
    /// The file is never modified; overrides last until
    /// [`Document::reset_layers`] or close. Returns false --
    /// changing nothing -- for an unregistered, `/Locked` or
    /// intent-exempt group.
    pub fn set_layer_visible(&mut self, object: u32, visible: bool) -> bool {
        if !self
            .scan
            .optional_content
            .set_override(object, Some(visible))
        {
            return false;
        }
        self.apply_layer_state();
        true
    }

    /// Apply an alternate layer configuration (`/Configs`
    /// entry; index 0 is the default `/D`) for this
    /// session: group states, `/Locked`, intent and
    /// `/Order` display rows all follow the selected
    /// configuration, session toggles from the previous
    /// configuration are dropped, and extraction, search,
    /// export, thumbnails and rendering re-derive from the
    /// new visibility. The file is never modified. Returns
    /// false -- changing nothing -- for an out-of-range
    /// index or the configuration already in effect.
    pub fn select_layer_configuration(&mut self, index: usize) -> bool {
        if !self.scan.optional_content.select_configuration(index) {
            return false;
        }
        self.apply_layer_state();
        true
    }

    /// Report the reader's zoom factor for Zoom `/AS`
    /// usage applications: groups the document marks
    /// zoom-managed turn ON/OFF as the factor crosses their
    /// `/Usage /Zoom` range, and extraction, search,
    /// thumbnails and rendering re-derive. Returns true
    /// when a group's state changed. The factor is reader
    /// state: it survives configuration switches and
    /// [`Document::reset_layers`].
    pub fn set_layer_zoom(&mut self, zoom: f64) -> bool {
        if !self.scan.optional_content.set_usage_zoom(zoom) {
            return false;
        }
        self.apply_layer_state();
        true
    }

    /// Select the reader locale for Language `/AS` usage
    /// applications (`None` = document default): matching
    /// language layers show, others hide, and extraction,
    /// search, thumbnails and rendering re-derive. Returns
    /// true when a group's state changed. Reader state:
    /// survives configuration switches and reset.
    pub fn set_layer_language(&mut self, language: Option<&str>) -> bool {
        if !self.scan.optional_content.set_usage_language(language) {
            return false;
        }
        self.apply_layer_state();
        true
    }

    /// Select the reader identity for User `/AS` usage
    /// applications (`None` = no identity): matching
    /// user-managed layers show, others hide, and
    /// extraction, search, thumbnails and rendering
    /// re-derive. Returns true when a state changed.
    pub fn set_layer_user(&mut self, user: Option<crate::optional_content::LayerUser>) -> bool {
        if !self.scan.optional_content.set_usage_user(user) {
            return false;
        }
        self.apply_layer_state();
        true
    }

    /// Drop every layer toggle and return to the document's
    /// default configuration. Returns true when anything
    /// was reset.
    pub fn reset_layers(&mut self) -> bool {
        if !self.scan.optional_content.reset_to_default() {
            return false;
        }
        self.apply_layer_state();
        true
    }

    /// Re-extract text under the current configuration +
    /// toggles and sync both into the render engine. A full
    /// re-scan per change keeps one extraction code path
    /// (no incremental layer bookkeeping to drift); the
    /// live model is carried into the re-scan so
    /// `/BaseState /Unchanged` configurations keep the
    /// states they were applied over. Outline/metadata/form
    /// state is untouched because only texts, runs and the
    /// optional-content model are adopted from the re-scan.
    fn apply_layer_state(&mut self) {
        let model = self.scan.optional_content.clone();
        let overrides: Vec<(u32, bool)> = model
            .groups()
            .iter()
            .filter_map(|g| model.override_for(g.object).map(|on| (g.object, on)))
            .collect();
        if let Some(bytes) = &self.layer_bytes {
            let rescan = scan::scan_with_model(bytes, model.clone());
            self.scan.page_texts = rescan.page_texts;
            self.scan.page_runs = rescan.page_runs;
            self.scan.optional_content = rescan.optional_content;
        }
        // The evaluated states (configuration + /AS usage
        // applications against the runtime context) are
        // pushed as a session configuration (raw states +
        // intents) so rendering agrees with extraction even
        // under the default configuration, where a Zoom
        // application can change states as the reader zooms;
        // session toggles then ride on top as overrides.
        // No groups: clear any earlier session config.
        if model.groups().is_empty() {
            self.inner.set_optional_content_session_config(None, &[]);
        } else {
            self.inner.set_optional_content_session_config(
                Some(&model.configuration_states()),
                model.configuration_intents(),
            );
        }
        self.inner.clear_optional_content_overrides();
        for (object, on) in &overrides {
            self.inner.set_optional_content_override(*object, Some(*on));
        }
    }

    /// Objects recovered from object streams (0 for plain PDFs).
    pub fn compressed_objects(&self) -> usize {
        self.scan.compressed_objects
    }

    /// Linearization dictionary validation, when the file
    /// claims to be linearized ("Fast Web View"). Warnings
    /// mean the dictionary no longer describes the file
    /// (usually an incremental update after linearization);
    /// the document still reads normally. See
    /// [`crate::linearized`].
    pub fn linearization(&self) -> Option<&crate::linearized::Linearization> {
        self.scan.linearization.as_ref()
    }

    pub fn searchable_pages(&self) -> usize {
        self.scan
            .page_texts
            .iter()
            .filter(|t| !t.trim().is_empty())
            .count()
    }

    pub fn has_form(&self) -> bool {
        !self.form.fields.is_empty() || self.form.has_xfa
    }

    /// Plain-text export of the extracted page text in
    /// reading order, with page markers. Export-event
    /// `/AS` applications are applied (a group the document
    /// marks `/ExportState /ON` exports even when hidden
    /// on screen, and vice versa; session view toggles do
    /// not carry into export). Pages with no extractable
    /// text are marked as such instead of silently blank,
    /// so the export never pretends to be complete when it
    /// is not.
    pub fn export_text(&self) -> String {
        use crate::optional_content::LayerEvent;
        // Re-extract under the Export event when it changes
        // any state; otherwise the viewing scan already is
        // the export scan.
        let export_scan;
        let (texts, runs): (&[String], &[Vec<crate::extract::TextRun>]) =
            if self.scan.optional_content.is_present()
                && self
                    .scan
                    .optional_content
                    .event_changes_states(LayerEvent::Export)
            {
                match &self.layer_bytes {
                    Some(bytes) => {
                        let model = self
                            .scan
                            .optional_content
                            .with_event_applied(LayerEvent::Export);
                        export_scan = scan::scan_with_model(bytes, model);
                        (&export_scan.page_texts, &export_scan.page_runs)
                    }
                    None => (&self.scan.page_texts, &self.scan.page_runs),
                }
            } else {
                (&self.scan.page_texts, &self.scan.page_runs)
            };
        let mut out = String::new();
        out.push_str(&self.title);
        out.push_str("\n");
        if let Some(author) = &self.author {
            out.push_str(&format!("by {author}\n"));
        }
        for i in 0..texts.len() {
            let text = match runs.get(i) {
                Some(runs) if !runs.is_empty() => crate::extract::layout_text(runs),
                _ => texts.get(i).cloned().unwrap_or_default(),
            };
            let label = self.page_label(i);
            if label == (i + 1).to_string() {
                out.push_str(&format!(
                    "\n----- Page {} of {} -----\n",
                    i + 1,
                    self.page_count()
                ));
            } else {
                out.push_str(&format!(
                    "\n----- Page {label} ({} of {}) -----\n",
                    i + 1,
                    self.page_count()
                ));
            }
            if text.trim().is_empty() {
                out.push_str("[no extractable text on this page]\n");
            } else {
                out.push_str(text.trim_end());
                out.push('\n');
            }
        }
        out
    }

    /// "3 pages - PDF 1.4 - 12 KB" style summary.
    pub fn summary(&self) -> String {
        let mut summary = format!(
            "{} page{} - PDF {} - {}",
            self.page_count(),
            if self.page_count() == 1 { "" } else { "s" },
            self.version,
            human_size(self.file_size),
        );
        if let Some(info) = &self.encryption {
            summary.push_str(&format!(" - decrypted ({})", info.label()));
        }
        if let Some(lin) = &self.scan.linearization {
            if lin.is_clean() {
                summary.push_str(" - linearized");
            } else {
                summary.push_str(&format!(
                    " - linearized ({} warning{})",
                    lin.warnings.len(),
                    if lin.warnings.len() == 1 { "" } else { "s" }
                ));
            }
        }
        summary
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// Filesystem-safe file name for saving an attachment:
/// path separators, control chars and leading dots are
/// stripped, so a hostile `/UF (../../etc/passwd)` can
/// never escape the destination directory. Empty results
/// become `attachment`.
pub fn safe_attachment_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .map(|c| {
            // Bidi/format spoofing chars (U+202E and friends)
            // reorder the displayed name/extension.
            let spoofing_format = matches!(c,
        '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}'
        | '\u{feff}');
            if c.is_control()
                || spoofing_format
                || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Trailing dots/spaces are stripped by Windows, which
    // would silently rename the saved file (and can turn
    // "name.txt..." into a different name than reported).
    let trimmed = cleaned
        .trim()
        .trim_start_matches('.')
        .trim()
        .trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return "attachment".to_string();
    }
    // Cap by bytes, not chars: 200 multibyte chars can
    // exceed the 255-byte filename limit and fail the save.
    let mut out = String::new();
    for c in trimmed.chars().take(200) {
        if out.len() + c.len_utf8() > 200 {
            break;
        }
        out.push(c);
    }
    let out = out.trim_end_matches(['.', ' ']).to_string();
    if out.is_empty() {
        return "attachment".to_string();
    }
    // Windows reserved device names (with or without an
    // extension) cannot be created there; prefix instead
    // of handing back a name the save will refuse.
    // "CON .txt": Windows strips the stem's trailing
    // space, so the reserved check must too.
    let stem = out
        .split('.')
        .next()
        .unwrap_or(&out)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
        "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
        "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        format!("_{out}")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_sample_end_to_end() {
        let doc = Document::sample();
        assert_eq!(doc.page_count(), 3);
        assert_eq!(doc.title, "Crabby PDF Sample");
        assert_eq!(doc.author.as_deref(), Some("Crabby suite"));
        assert_eq!(doc.page_size(0), Some((612.0, 792.0)));
        assert!(doc.has_outline());
        assert!(doc.scan_complete());
        assert_eq!(doc.searchable_pages(), 3);
        let img = doc.render_page(0, 0.5).unwrap();
        assert_eq!((img.width, img.height), (306, 396));
        // Navy header band is really rendered, not blank.
        let px = img.pixel(10, 10);
        assert_ne!(px & 0x00ff_ffff, 0x00ff_ffff);
        let thumb = doc.render_page_fit(1, 120, 160).unwrap();
        assert!(thumb.width <= 120 && thumb.height <= 160);
        assert!(doc.summary().contains("3 pages"));
        // Search rectangles land on the sample's first page,
        // inside the page box.
        let rects = doc.search_match_rects("crabby", crate::search::SearchOptions::default());
        assert!(!rects.is_empty(), "sample search rects");
        assert!(rects.iter().all(|r| r.x >= 0.0 && r.y >= 0.0 && r.w > 0.0));
    }

    #[test]
    fn opens_libreoffice_producer_fixture_end_to_end() {
        // Independent producer corpus: LibreOffice 24.2.7.2
        // Writer (PDF 1.7, tagged, subset TrueType fonts with
        // ToUnicode, outline, link annotation, structure tree).
        // Generated from an ODT with a title/author, H1/H2/H3
        // headings, a 3-column table, a hyperlink, Unicode text
        // and a page break, via:
        //   soffice --headless --convert-to pdf:"writer_pdf_Export" producer.odt
        // Cross-checked with poppler 24.02 (pdfinfo/pdftotext):
        // Title "CrabbyFiles Producer Corpus", Author
        // "CrabbyFiles QA", Producer "LibreOffice 24.2", 2 pages,
        // A4, tagged. Unlike the synthetic samples, metadata and
        // outline titles are UTF-16BE hex strings and the text is
        // drawn with subset-font glyph ids.
        let bytes = include_bytes!("../tests/fixtures/libreoffice-producer.pdf");
        assert!(
            String::from_utf8_lossy(bytes).contains("/Producer"),
            "producer fixture keeps its producer metadata"
        );
        let doc = Document::open_bytes(bytes).unwrap();
        assert_eq!(doc.title, "CrabbyFiles Producer Corpus");
        assert_eq!(doc.author.as_deref(), Some("CrabbyFiles QA"));
        assert_eq!(doc.page_count(), 2);
        let (w, h) = doc.page_size(0).expect("A4 page size");
        assert!(
            (w - 595.3).abs() < 1.0 && (h - 841.9).abs() < 1.0,
            "{w}x{h}"
        );
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        assert_eq!(doc.scan_error(), None);
        assert_eq!(doc.searchable_pages(), 2);
        assert!(doc.encryption.is_none());

        // Outline from the producer's headings, destinations
        // resolving to the right pages.
        let mut flat = Vec::new();
        OutlineItem::flatten(doc.outline(), &mut flat);
        let titles: Vec<&str> = flat.iter().map(|item| item.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "CrabbyFiles Producer Corpus",
                "Archive Results",
                "Second Page Notes",
                "Detail Heading"
            ]
        );
        assert_eq!(flat[0].page, Some(0));
        assert_eq!(flat[2].page, Some(1));
        assert_eq!(flat[3].page, Some(1));

        // Per-page text, matching pdftotext: body, table cells,
        // link text and Unicode on page 1; page-2 content only
        // on page 2.
        let page1 = doc.page_text(0);
        for needle in [
            "CrabbyFiles Producer Corpus",
            "Archive Results",
            "Format",
            "Entries",
            "Status",
            "ZIP",
            "Verified",
            "Stored only",
            "crabbyfiles.com",
            "café",
            "€42",
        ] {
            assert!(
                page1.contains(needle),
                "page 1 missing {needle:?}: {page1:?}"
            );
        }
        assert!(!page1.contains("Second Page Notes"), "{page1:?}");
        let page2 = doc.page_text(1);
        for needle in [
            "Second Page Notes",
            "quick brown fox",
            "Detail Heading",
            "Sphinx of black quartz",
        ] {
            assert!(
                page2.contains(needle),
                "page 2 missing {needle:?}: {page2:?}"
            );
        }

        // Both pages render non-blank through the render layer.
        for index in 0..2 {
            let img = doc.render_page(index, 0.5).unwrap();
            assert!(img.width > 200 && img.height > 200);
            let dark = img
                .pixels
                .iter()
                .filter(|px| *px & 0x00ff_ffff != 0x00ff_ffff)
                .count();
            assert!(dark > 100, "page {index} rendered blank ({dark} dark px)");
        }
        assert!(doc.summary().contains("2 pages"), "{}", doc.summary());
    }

    #[test]
    fn opens_qpdf_producer_corpus_end_to_end() {
        // qpdf producer corpus (Remaining #3): the LibreOffice
        // producer fixture rewritten by pikepdf 10.18.4 /
        // libqpdf 12.4.2 (fixture tool only, venv outside repo):
        //   qpdf-linearized.pdf        save(linearize=True,
        //                              deterministic_id=True)
        //   qpdf-aes256-r6.pdf         Encryption(owner=
        //     "crabby-owner", user="crabby-user", R=6, aes=True)
        //   qpdf-objstm.pdf            ObjectStreamMode.generate
        //   qpdf-linearized-aes256.pdf linearize + R6 as above
        // Cross-checked with poppler: pdfinfo reports 2 pages,
        // Optimized: yes for linearized, Encrypted AES-256 for
        // R6 with the user password; pdftotext extracts the
        // producer text from every shape. Acrobat itself is
        // still untested (no Acrobat on the VM).
        let lin = include_bytes!("../tests/fixtures/qpdf-linearized.pdf");
        let doc = Document::open_bytes(lin).unwrap();
        assert_eq!(doc.title, "CrabbyFiles Producer Corpus");
        assert_eq!(doc.page_count(), 2);
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        let lin_info = doc.linearization().expect("qpdf linearization reported");
        assert!(
            lin_info.warnings.is_empty(),
            "qpdf hint tables validate clean: {:?}",
            lin_info.warnings
        );
        assert!(doc.page_text(0).contains("Archive Results"));
        assert!(doc.page_text(1).contains("Second Page Notes"));

        let enc = include_bytes!("../tests/fixtures/qpdf-aes256-r6.pdf");
        assert!(matches!(
            Document::open_bytes(enc),
            Err(OpenError::PasswordRequired)
        ));
        assert!(matches!(
            Document::open_bytes_with_password(enc, b"nope"),
            Err(OpenError::WrongPassword)
        ));
        for (password, who) in [
            (b"crabby-user".as_slice(), "user password"),
            (b"crabby-owner".as_slice(), "owner password"),
        ] {
            let doc = Document::open_bytes_with_password(enc, password).unwrap();
            let info = doc.encryption.as_ref().expect("encryption reported");
            assert_eq!(info.revision, 6);
            assert_eq!(info.label(), "AES-256, R6");
            assert_eq!(info.authenticated_as, who);
            assert_eq!(doc.title, "CrabbyFiles Producer Corpus");
            assert_eq!(doc.page_count(), 2);
            assert!(doc.page_text(0).contains("café"), "{:?}", doc.page_text(0));
            assert!(doc.page_text(1).contains("Sphinx of black quartz"));
        }

        let objstm = include_bytes!("../tests/fixtures/qpdf-objstm.pdf");
        let doc = Document::open_bytes(objstm).unwrap();
        assert_eq!(doc.page_count(), 2);
        assert!(doc.compressed_objects() > 0, "qpdf object streams seen");
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        assert!(doc.page_text(0).contains("Archive Results"));

        let both = include_bytes!("../tests/fixtures/qpdf-linearized-aes256.pdf");
        let doc = Document::open_bytes_with_password(both, b"crabby-user").unwrap();
        assert_eq!(doc.encryption.as_ref().unwrap().revision, 6);
        assert!(doc.linearization().is_some(), "linearized R6 reported");
        assert_eq!(doc.page_count(), 2);
        assert!(doc.page_text(1).contains("Second Page Notes"));
    }

    #[test]
    fn opens_object_stream_document_end_to_end() {
        // Catalog/pages/outline/form/Info inside an ObjStm
        // behind an xref stream: render, outline, search text
        // and form all see through the compression.
        let doc = Document::open_bytes(&crate::sample::compressed_sample_pdf()).unwrap();
        assert_eq!(doc.page_count(), 2);
        assert_eq!(doc.title, "Compressed Crabby PDF");
        assert_eq!(doc.author.as_deref(), Some("Crabby suite"));
        assert!(doc.has_outline());
        assert_eq!(doc.outline()[0].title, "Compressed chapter");
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        assert_eq!(doc.scan_error(), None);
        assert_eq!(doc.compressed_objects(), 12);
        assert_eq!(doc.searchable_pages(), 2);
        assert!(doc.page_text(0).contains("quokka"));
        assert!(doc.has_form());
        assert!(doc.form.field("full_name").is_some());
        let img = doc.render_page(0, 0.5).unwrap();
        assert_eq!((img.width, img.height), (306, 396));
        let px = img.pixel(10, 10);
        assert_ne!(px & 0x00ff_ffff, 0x00ff_ffff, "header band rendered");
        assert!(doc.export_text().contains("quokka"));
    }

    #[test]
    fn opens_encrypted_sample_end_to_end() {
        // Owner-restricted RC4-128 (empty user password):
        // render, outline, search text and form all read the
        // decrypted in-memory rewrite.
        let bytes = crate::sample::encrypted_sample_pdf();
        let doc = Document::open_bytes(&bytes).unwrap();
        let info = doc.encryption.as_ref().expect("encryption reported");
        assert_eq!(info.revision, 3);
        assert_eq!(info.label(), "RC4-128, R3");
        assert_eq!(info.authenticated_as, "empty user password");
        assert_eq!(doc.title, "Encrypted Crabby PDF");
        assert_eq!(doc.page_count(), 1);
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        assert_eq!(doc.outline()[0].title, "Decrypted chapter");
        assert!(
            doc.page_text(0).contains("quokka"),
            "{:?}",
            doc.page_text(0)
        );
        assert!(doc.has_form());
        assert!(
            doc.summary().contains("decrypted (RC4-128, R3)"),
            "{}",
            doc.summary()
        );
        let img = doc.render_page(0, 0.5).unwrap();
        let px = img.pixel(10, 10);
        assert_ne!(px & 0x00ff_ffff, 0x00ff_ffff, "header band rendered");
        // Owner password also opens it.
        let doc = Document::open_bytes_with_password(&bytes, b"crabby-owner").unwrap();
        assert_eq!(
            doc.encryption.as_ref().unwrap().authenticated_as,
            "owner password"
        );
    }

    #[test]
    fn locked_sample_needs_a_password_end_to_end() {
        // Non-empty user password: empty open asks, wrong
        // password is rejected as such, user and owner
        // passwords both open the decrypted rewrite.
        let bytes = crate::sample::password_sample_pdf();
        assert!(matches!(
            Document::open_bytes(&bytes),
            Err(OpenError::PasswordRequired)
        ));
        assert!(matches!(
            Document::open_bytes_with_password(&bytes, b"nope"),
            Err(OpenError::WrongPassword)
        ));
        let doc = Document::open_bytes_with_password(&bytes, b"crabby-user").unwrap();
        let info = doc.encryption.as_ref().expect("encryption reported");
        assert_eq!(info.authenticated_as, "user password");
        assert_eq!(doc.title, "Password-protected Crabby PDF");
        assert_eq!(doc.outline()[0].title, "Unlocked chapter");
        assert!(
            doc.page_text(0).contains("quokka"),
            "{:?}",
            doc.page_text(0)
        );
        let doc = Document::open_bytes_with_password(&bytes, b"crabby-owner").unwrap();
        assert_eq!(
            doc.encryption.as_ref().unwrap().authenticated_as,
            "owner password"
        );
        // Path form (prompt retry): same classification, and
        // the opened document carries the path for recents /
        // annotation sidecars, never the password.
        let dir = std::env::temp_dir().join(format!("crabby-pdf-locked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("locked.pdf");
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            Document::open_path(&path),
            Err(OpenError::PasswordRequired)
        ));
        assert!(matches!(
            Document::open_path_with_password(&path, b"nope"),
            Err(OpenError::WrongPassword)
        ));
        let doc = Document::open_path_with_password(&path, b"crabby-user").unwrap();
        assert_eq!(doc.path.as_deref(), Some(path.as_path()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opens_linearized_sample_end_to_end() {
        // First-page xref + hint stream + main xref whose
        // /Prev points back: both sections must merge for the
        // second page and outline to resolve.
        let doc = Document::open_bytes(&crate::sample::linearized_sample_pdf()).unwrap();
        assert_eq!(doc.page_count(), 2);
        assert_eq!(doc.title, "Linearized Crabby PDF");
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        assert_eq!(doc.outline()[0].title, "Linearized chapter");
        assert!(
            doc.page_text(0).contains("First page first"),
            "{:?}",
            doc.page_text(0)
        );
        assert!(
            doc.page_text(1).contains("rendezvous"),
            "{:?}",
            doc.page_text(1)
        );
        assert!(doc.encryption.is_none());
        let img = doc.render_page(1, 0.5).unwrap();
        let px = img.pixel(10, 10);
        assert_ne!(px & 0x00ff_ffff, 0x00ff_ffff, "header band rendered");
    }

    #[test]
    fn opens_hybrid_reference_document_end_to_end() {
        // Word/Excel hybrid shape: classic table (plain
        // objects only) + /XRefStm stream (compressed only).
        // Render,
        // outline, search text and title must all resolve
        // through the stream entries.
        for bytes in [
            crate::sample::hybrid_sample_pdf(),
            crate::sample::hybrid_conflicting_sample_pdf(),
        ] {
            let doc = Document::open_bytes(&bytes).unwrap();
            assert_eq!(doc.page_count(), 2);
            assert_eq!(doc.title, "Hybrid Crabby PDF");
            assert!(doc.scan_complete(), "{:?}", doc.scan_error());
            assert_eq!(doc.compressed_objects(), 8);
            assert_eq!(doc.outline()[0].title, "Hybrid chapter");
            assert!(
                doc.page_text(0).contains("quokka"),
                "{:?}",
                doc.page_text(0)
            );
            assert!(!doc.page_text(0).contains("Stale"));
            assert!(doc.page_text(1).contains("rendezvous"));
            assert!(doc.linearization().is_none());
            let img = doc.render_page(0, 0.5).unwrap();
            let px = img.pixel(10, 10);
            assert_ne!(px & 0x00ff_ffff, 0x00ff_ffff, "header band rendered");
        }
    }

    #[test]
    fn opens_hybrid_with_corrupt_xref_stm_and_reports_defect() {
        // Corrupt /XRefStm companion (past EOF / negative /
        // self-pointer): the document still opens end to end —
        // table half plus plain-scan/object-stream recovery in
        // both render and scan layers — but the scan reports
        // the defect by name and does not claim completeness.
        // Recovered-but-defective, never fake-complete and
        // never a bare refusal when every object is present.
        let pdf = crate::sample::hybrid_sample_pdf();
        let table_at = {
            let text = String::from_utf8_lossy(&pdf);
            text.rfind("startxref")
                .and_then(|at| {
                    text[at + 9..]
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                })
                .unwrap()
        };
        for value in ["999999".to_string(), "-5".to_string(), table_at.to_string()] {
            let at = pdf.windows(9).position(|w| w == b"/XRefStm ").unwrap() + 9;
            let digits = pdf[at..].iter().take_while(|b| b.is_ascii_digit()).count();
            let mut bytes = pdf[..at].to_vec();
            bytes.extend_from_slice(value.as_bytes());
            bytes.extend_from_slice(&pdf[at + digits..]);

            let doc = Document::open_bytes(&bytes)
                .unwrap_or_else(|e| panic!("/XRefStm {value}: must recover: {e}"));
            assert_eq!(doc.page_count(), 2, "/XRefStm {value}");
            assert_eq!(doc.title, "Hybrid Crabby PDF", "/XRefStm {value}");
            assert!(
                doc.page_text(0).contains("quokka"),
                "/XRefStm {value}: {:?}",
                doc.page_text(0)
            );
            assert!(!doc.scan_complete(), "/XRefStm {value}");
            let error = doc.scan_error().expect("defect reported");
            assert!(
                error.contains("XRefStm"),
                "/XRefStm {value}: error names the pointer: {error:?}"
            );
            let img = doc.render_page(0, 0.5).unwrap();
            assert_ne!(img.pixel(10, 10) & 0x00ff_ffff, 0x00ff_ffff);
        }
    }

    #[test]
    fn linearized_validation_and_main_section_recovery_end_to_end() {
        let pdf = crate::sample::linearized_sample_pdf();
        let doc = Document::open_bytes(&pdf).unwrap();
        let lin = doc.linearization().expect("linearization reported");
        assert!(lin.is_clean(), "{:?}", lin.warnings);
        assert!(doc.summary().contains("linearized"), "{}", doc.summary());
        assert!(!doc.summary().contains("warning"), "{}", doc.summary());

        // First-page trailer /Prev blanked: both the render
        // engine and the scan must recover the main section
        // through /T in the linearization dictionary.
        let mut broken = pdf.clone();
        // Byte offsets: lossy string indices drift past the
        // binary header comment.
        let prev_at = broken.windows(5).rposition(|w| w == b"/Prev").unwrap();
        let dict_end = broken[prev_at..]
            .windows(2)
            .position(|w| w == b">>")
            .unwrap()
            + prev_at;
        for byte in &mut broken[prev_at..dict_end] {
            *byte = b' ';
        }
        let doc = Document::open_bytes(&broken).unwrap();
        assert_eq!(doc.page_count(), 2);
        assert_eq!(doc.title, "Linearized Crabby PDF");
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        assert!(doc.page_text(0).contains("First page first"));
        let lin = doc.linearization().unwrap();
        assert!(
            lin.warnings
                .iter()
                .any(|w| w.contains("did not reach the main")),
            "{:?}",
            lin.warnings
        );
        assert!(doc.summary().contains("warning"), "{}", doc.summary());
        let img = doc.render_page(0, 0.5).unwrap();
        assert_ne!(img.pixel(10, 10) & 0x00ff_ffff, 0x00ff_ffff);
    }

    #[test]
    fn stale_linearization_warns_but_document_opens() {
        // Incremental update after linearization: new Info
        // wins, /L and startxref are stale, warnings say so,
        // and the document still opens completely.
        let mut pdf = crate::sample::linearized_sample_pdf();
        let text = String::from_utf8_lossy(&pdf).into_owned();
        let prev: usize = text
            .rfind("startxref")
            .and_then(|at| {
                text[at + 9..]
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
            })
            .unwrap();
        let obj_at = pdf.len();
        pdf.extend_from_slice(
            b"5 0 obj\n<< /Title (Updated linearized title) /Author (Crabby suite) >>\nendobj\n",
        );
        let xref_at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n5 1\n{obj_at:010} 00000 n \n\
                 trailer\n<< /Size 13 /Root 7 0 R /Info 5 0 R /Prev {prev} >>\n\
                 startxref\n{xref_at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let doc = Document::open_bytes(&pdf).unwrap();
        assert_eq!(doc.title, "Updated linearized title");
        assert_eq!(doc.page_count(), 2);
        assert!(doc.scan_complete(), "{:?}", doc.scan_error());
        let lin = doc.linearization().unwrap();
        assert!(!lin.is_clean());
        assert!(
            lin.warnings.iter().any(|w| w.contains("/L declares")),
            "{:?}",
            lin.warnings
        );
    }

    #[test]
    fn layered_sample_toggles_drive_extraction_and_rendering() {
        let mut doc = Document::open_bytes(&crate::sample::layered_sample_pdf()).unwrap();
        assert_eq!(doc.title, "Layered Crabby PDF");
        let oc = doc.optional_content();
        assert!(oc.is_present());
        let names: Vec<&str> = oc.groups().iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Base artwork",
                "Annotations",
                "Draft watermark",
                "Locked frame",
                "Print marks"
            ]
        );
        let eff: Vec<bool> = oc
            .groups()
            .iter()
            .map(|g| oc.effective_visible(g))
            .collect();
        // Draft OFF by default; Print marks OFF but Design
        // intent, so visible on screen.
        assert_eq!(eff, [true, true, false, true, true]);
        assert!(oc.groups()[3].locked);
        let object = |doc: &Document, name: &str| {
            doc.optional_content()
                .groups()
                .iter()
                .find(|g| g.name == name)
                .unwrap()
                .object
        };
        let draft = object(&doc, "Draft watermark");
        let base = object(&doc, "Base artwork");
        let frame = object(&doc, "Locked frame");
        let marks = object(&doc, "Print marks");

        // Default extraction/rendering: no draft text.
        let text = doc.page_text(0).to_string();
        assert!(text.contains("Base layer"), "{text:?}");
        assert!(text.contains("Annotation layer"), "{text:?}");
        assert!(text.contains("Locked frame"), "{text:?}");
        assert!(text.contains("Print marks"), "{text:?}");
        assert!(!text.contains("Draft layer secret"), "{text:?}");
        // Export /AS: draft exports despite being hidden on
        // screen; annotations do not export.
        assert!(doc.export_text().contains("Draft layer secret"));
        assert!(!doc.export_text().contains("Annotation layer"));
        let before = doc.render_page(0, 1.0).unwrap();

        // Locked and intent-exempt layers refuse toggles.
        assert!(!doc.set_layer_visible(frame, false));
        assert!(!doc.set_layer_visible(marks, false));
        assert!(!doc.optional_content().has_overrides());

        // Draft on: extraction, export and pixels all follow.
        assert!(doc.set_layer_visible(draft, true));
        assert!(doc.page_text(0).contains("Draft layer secret"));
        assert!(doc.page_layout_text(0).contains("Draft layer secret"));
        assert!(doc.export_text().contains("Draft layer secret"));
        let after = doc.render_page(0, 1.0).unwrap();
        assert_ne!(before.pixels, after.pixels, "draft watermark rendered");

        // Base off hides its text; draft stays on.
        assert!(doc.set_layer_visible(base, false));
        assert!(!doc.page_text(0).contains("Base layer"));
        assert!(doc.page_text(0).contains("Draft layer secret"));

        // Reset restores the default configuration exactly.
        assert!(doc.reset_layers());
        assert!(!doc.reset_layers(), "nothing left to reset");
        assert!(doc.page_text(0).contains("Base layer"));
        assert!(!doc.page_text(0).contains("Draft layer secret"));
        let reset = doc.render_page(0, 1.0).unwrap();
        assert_eq!(before.pixels, reset.pixels, "render back to default");
    }

    #[test]
    fn layered_sample_alternate_configs_drive_extraction_and_rendering() {
        let mut doc = Document::open_bytes(&crate::sample::layered_sample_pdf()).unwrap();
        let configs = doc.optional_content().configurations();
        assert_eq!(
            configs
                .iter()
                .map(|c| (c.name.as_str(), c.is_default))
                .collect::<Vec<_>>(),
            [
                ("Working view", true),
                ("Print proof", false),
                ("Review only", false),
                ("Print proof", false)
            ]
        );
        // Duplicate names disambiguate by /Creator.
        let displays: Vec<&str> = configs.iter().map(|c| c.display_name.as_str()).collect();
        assert_eq!(
            displays,
            [
                "Working view",
                "Print proof \u{2014} Crabby suite",
                "Review only",
                "Print proof \u{2014} Acme CAD"
            ]
        );
        assert_eq!(configs[3].creator.as_deref(), Some("Acme CAD"));
        let default_render = doc.render_page(0, 1.0).unwrap();
        assert!(!doc.select_layer_configuration(0), "already in effect");
        assert!(!doc.select_layer_configuration(99), "out of range");

        // Print proof: annotations and draft hidden, print
        // marks shown and (Design intent in scope) toggleable.
        assert!(doc.select_layer_configuration(1));
        let text = doc.page_text(0).to_string();
        assert!(text.contains("Base layer"), "{text:?}");
        assert!(!text.contains("Annotation layer"), "{text:?}");
        assert!(!text.contains("Draft layer secret"), "{text:?}");
        assert!(text.contains("Print marks"), "{text:?}");
        assert!(!doc.export_text().contains("Annotation layer"));
        let proof_render = doc.render_page(0, 1.0).unwrap();
        assert_ne!(default_render.pixels, proof_render.pixels);
        let marks = doc
            .optional_content()
            .groups()
            .iter()
            .find(|g| g.name == "Print marks")
            .unwrap()
            .object;
        assert!(doc.set_layer_visible(marks, false));
        assert!(!doc.page_text(0).contains("Print marks"));

        // Review only, chained from Print proof: /Unchanged
        // keeps annotations hidden, draft shows, base is
        // turned off by the View /AS application, and the
        // print-marks toggle does not carry across.
        assert!(doc.select_layer_configuration(2));
        let text = doc.page_text(0).to_string();
        assert!(!text.contains("Base layer"), "{text:?}");
        assert!(!text.contains("Annotation layer"), "{text:?}");
        assert!(text.contains("Draft layer secret"), "{text:?}");
        assert!(text.contains("Print marks"), "{text:?}");
        assert!(!doc.optional_content().has_overrides());

        // Reset returns to the default configuration exactly,
        // pixels included.
        assert!(doc.reset_layers());
        assert_eq!(doc.optional_content().selected_configuration(), 0);
        assert!(doc.page_text(0).contains("Annotation layer"));
        assert!(!doc.page_text(0).contains("Draft layer secret"));
        let reset_render = doc.render_page(0, 1.0).unwrap();
        assert_eq!(default_render.pixels, reset_render.pixels);
        assert!(!doc.reset_layers(), "nothing left to reset");
    }

    #[test]
    fn context_sample_zoom_drives_extraction_and_rendering() {
        let mut doc = Document::open_bytes(&crate::sample::context_sample_pdf()).unwrap();
        assert!(doc.optional_content().has_zoom_applications());
        let text = doc.page_text(0).to_string();
        assert!(text.contains("Base layer"), "{text}");
        assert!(!text.contains("Zoom detail"), "hidden at 100%: {text}");
        assert!(doc.set_layer_zoom(2.0));
        let text = doc.page_text(0).to_string();
        assert!(text.contains("Zoom detail layer"), "{text}");
        assert!(!doc.set_layer_zoom(2.5), "still in range");
        assert!(doc.set_layer_zoom(4.0), "max exclusive");
        let text = doc.page_text(0).to_string();
        assert!(!text.contains("Zoom detail"), "{text}");
        assert!(doc.set_layer_zoom(1.5), "min inclusive");
        let text = doc.page_text(0).to_string();
        assert!(text.contains("Zoom detail layer"), "{text}");
        // Language: French is not preferred, so it hides
        // under the document default and shows for fr/fr-CA.
        assert!(doc.optional_content().has_language_applications());
        assert_eq!(doc.optional_content().available_languages(), ["fr"]);
        assert!(!text.contains("French layer"), "{text}");
        assert!(doc.set_layer_language(Some("fr-CA")));
        let text = doc.page_text(0).to_string();
        assert!(text.contains("French layer"), "{text}");
        assert!(doc.set_layer_language(Some("de")));
        assert!(!doc.page_text(0).contains("French layer"));
        // de -> default flips nothing (French is not
        // preferred), so no state change is reported.
        assert!(!doc.set_layer_language(None));
        assert!(!doc.page_text(0).contains("French layer"));
        // User: reviewer notes show only for a named
        // individual identity.
        use crate::optional_content::{LayerUser, LayerUserType};
        assert!(doc.optional_content().has_user_applications());
        assert_eq!(doc.optional_content().available_users().len(), 2);
        assert!(!doc.page_text(0).contains("Reviewer layer"));
        assert!(doc.set_layer_user(Some(LayerUser {
            user_type: LayerUserType::Individual,
            name: "ada lovelace".into(),
        })));
        assert!(doc.page_text(0).contains("Reviewer layer"));
        assert!(doc.set_layer_user(Some(LayerUser {
            user_type: LayerUserType::Title,
            name: "Ada Lovelace".into(),
        })));
        assert!(!doc.page_text(0).contains("Reviewer layer"));
        assert!(!doc.set_layer_user(None), "already hidden");
        assert!(!doc.page_text(0).contains("Reviewer layer"));
    }

    #[test]
    fn layered_sample_print_export_as_events() {
        use crate::optional_content::LayerEvent;
        let mut doc = Document::open_bytes(&crate::sample::layered_sample_pdf()).unwrap();
        let oc = doc.optional_content();
        let state = |event: LayerEvent, name: &str| {
            let object = oc.groups().iter().find(|g| g.name == name).unwrap().object;
            oc.event_states(event)
                .into_iter()
                .find(|(o, _)| *o == object)
                .unwrap()
                .1
        };
        // Print: annotations off, marks on; draft stays off.
        assert!(!state(LayerEvent::Print, "Annotations"));
        assert!(state(LayerEvent::Print, "Print marks"));
        assert!(!state(LayerEvent::Print, "Draft watermark"));
        // Export: draft on, annotations off.
        assert!(state(LayerEvent::Export, "Draft watermark"));
        assert!(!state(LayerEvent::Export, "Annotations"));
        assert!(oc.event_changes_states(LayerEvent::Print));
        assert!(oc.event_changes_states(LayerEvent::Export));
        assert!(!oc.event_changes_states(LayerEvent::View));
        // No warnings about Print/Export applications now.
        assert!(
            !oc.warnings().iter().any(|w| w.contains("not applied")),
            "{:?}",
            oc.warnings()
        );
        // Print render differs from screen render, and the
        // viewing state is restored afterwards.
        let screen = doc.render_page(0, 1.0).unwrap();
        let printed = doc.render_page_for_print(0, 1.0).unwrap();
        assert_ne!(
            screen.pixels, printed.pixels,
            "annotations dropped for print"
        );
        assert_eq!(screen.pixels, doc.render_page(0, 1.0).unwrap().pixels);
        // Session view toggles do not carry into export:
        // showing draft on screen does not change its
        // export state, and annotations stay unexported.
        let notes = doc
            .optional_content()
            .groups()
            .iter()
            .find(|g| g.name == "Annotations")
            .unwrap()
            .object;
        assert!(doc.set_layer_visible(notes, false));
        assert!(!doc.page_text(0).contains("Annotation layer"));
        assert!(!doc.export_text().contains("Annotation layer"));
        assert!(doc.export_text().contains("Draft layer secret"));
    }

    #[test]
    fn rejects_non_pdf() {
        assert!(matches!(
            Document::open_bytes(b"hello world, not a pdf"),
            Err(OpenError::NotPdf)
        ));
    }

    #[test]
    fn sample_form_and_text_export() {
        let doc = Document::sample();
        assert!(doc.has_form(), "sample carries an AcroForm");
        assert!(doc.form.field("full_name").is_some());
        assert!(doc.form.field("agree").is_some());
        assert!(doc.form.field("color").is_some());
        let text = doc.export_text();
        assert!(text.contains("Page 1 of 3"), "{text}");
        assert!(text.contains("Welcome"), "{text}");
    }

    #[test]
    fn rejects_oversized_bytes_before_parsing() {
        // Length check runs before is_pdf, so a sparse-looking
        // oversized buffer is refused without a parse attempt.
        let big = vec![0u8; (MAX_PDF_BYTES + 1) as usize];
        assert!(matches!(
            Document::open_bytes(&big),
            Err(OpenError::TooLarge(_))
        ));
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(2048), "2.0 KB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn embedded_files_from_name_tree() {
        let doc = Document::open_bytes(&crate::sample::attachments_sample_pdf()).unwrap();
        let files = doc.embedded_files();
        assert_eq!(files.len(), 3, "{files:?}");
        let notes = files.iter().find(|f| f.name == "notes.txt").unwrap();
        assert_eq!(notes.description.as_deref(), Some("Release notes"));
        assert_eq!(notes.mime.as_deref(), Some("text/plain"));
        assert_eq!(notes.declared_size, Some(notes.data.len()));
        assert!(String::from_utf8_lossy(&notes.data).contains("attachment notes"));
        assert!(notes.error.is_none());
        // Nested /Kids entry, raw (unfiltered) stream.
        let csv = files.iter().find(|f| f.name == "data.csv").unwrap();
        assert_eq!(csv.mime.as_deref(), Some("text/csv"));
        assert_eq!(csv.data, b"item,count\ncrabs,3\n");
        let inline = files.iter().find(|f| f.name == "inline.txt").unwrap();
        assert_eq!(inline.data, b"inline attachment\n");
        assert!(inline.error.is_none());
        // Plain sample has none.
        assert!(Document::sample().embedded_files().is_empty());
    }

    #[test]
    fn safe_attachment_names_cannot_escape() {
        assert_eq!(safe_attachment_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_attachment_name("..\\evil.txt"), "evil.txt");
        assert_eq!(safe_attachment_name(".hidden"), "hidden");
        assert_eq!(safe_attachment_name(""), "attachment");
        assert_eq!(safe_attachment_name("a/b/c.txt"), "c.txt");
        assert_eq!(
            safe_attachment_name("report (final).pdf"),
            "report (final).pdf"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_page_label_huge_index_does_not_panic() {
        let doc = Document::sample();
        let label = doc.page_label(usize::MAX);
        assert!(!label.is_empty());
    }

    #[test]
    fn proof19_safe_attachment_name_reserved_trailing_and_bytes() {
        assert_ne!(
            safe_attachment_name("CON.txt").to_ascii_uppercase(),
            "CON.TXT"
        );
        assert_ne!(safe_attachment_name("nul").to_ascii_uppercase(), "NUL");
        let trailing = safe_attachment_name("report.txt...   ");
        assert!(
            !trailing.ends_with('.') && !trailing.ends_with(' '),
            "{trailing:?}"
        );
        let wide = safe_attachment_name(&"é".repeat(200));
        assert!(
            wide.len() <= 255,
            "filename {} bytes exceeds filesystem limit",
            wide.len()
        );
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_attachment_name_spoofing_and_reserved() {
        let spoof = safe_attachment_name("report\u{202e}fdp.exe");
        assert!(!spoof.contains('\u{202e}'), "{spoof:?}");
        assert_eq!(safe_attachment_name("CONIN$.txt"), "_CONIN$.txt");
        assert_eq!(safe_attachment_name("COM0.txt"), "_COM0.txt");
        assert_eq!(safe_attachment_name("CON .txt"), "_CON .txt");
    }
}
