//! Lightweight PDF structure scan for the parts the render
//! crate's `PdfDocument` does not expose: outline/bookmarks,
//! Info metadata and extractable page text for search.
//!
//! File structure (ISO 32000 §7.5): cross-reference tables
//! *and* cross-reference streams (`/W` field widths, entry
//! types 0 free / 1 uncompressed / 2 compressed, `/Index`
//! subsections, `/Prev` chains and hybrid `/XRefStm` — where
//! the stream entries win over the classic table inside one
//! revision, per ISO 32000 §7.5.8.4, because the table omits
//! compressed objects or marks them free for pre-1.5
//! readers), plus
//! FlateDecode object streams (`/ObjStm`, `/N` + `/First`
//! header) whose contained objects are exposed to outline,
//! search, forms and the other scan consumers exactly like
//! uncompressed indirect objects. Newest revision wins: an
//! object redefined by a later incremental update (plain or
//! compressed) shadows the older copy, and a type-0 entry
//! deletes it. A scan-for-objects fallback fills in numbers
//! the xref does not claim, so broken-xref files keep working
//! the way they did before xref parsing existed here.
//!
//! Honest scope:
//! - Encrypted PDFs (`/Encrypt` in any trailer) are reported
//!   via `Scan::error` when scanned directly; the document
//!   layer decrypts them first (see [`crate::decrypt`]) and
//!   scans the decrypted rewrite. Corrupt xref/object
//!   streams are likewise reported via `Scan::error` with
//!   `complete == false`; the scan never fakes an empty
//!   outline/form for a document it could not actually read.
//!   Stream filters decoded here are FlateDecode (with
//!   PNG/TIFF predictors), LZWDecode, ASCIIHexDecode,
//!   ASCII85Decode and RunLengthDecode, chained in declared
//!   order, for xref/object/content/embedded-file streams;
//!   an unsupported (image-codec) filter there is an honest
//!   error or empty extraction, not a silent skip. Page
//!   rendering itself
//!   is delegated to `render::PdfDocument`.
//! - Text extraction reads literal/hex strings in content
//!   streams (filter chain decoded as above)
//!   and applies each font's `/ToUnicode` CMap (see
//!   [`crate::cmap`]), so CID-keyed subset fonts extract as real
//!   Unicode; fonts without a CMap fall back to WinAnsi-ish
//!   byte decoding. Font resources are resolved through the
//!   page's `/Resources` (inline or referenced, inherited from
//!   page-tree parents). Form XObjects (`/Subtype /Form` invoked
//!   with `Do` — where producers put repeated headers, logos and
//!   whole imported pages) are entered recursively in drawing
//!   order, with the form's own `/Resources` shadowing the
//!   page's by name; image/PS XObjects carry no extractable
//!   text and are skipped. Recursion is depth-, cycle- and
//!   total-size-capped so a self-referencing or fan-out form
//!   cannot hang or blow up extraction; a form past a cap is
//!   skipped, never half-faked. Optional-content (layer)
//!   visibility is evaluated under the catalog default
//!   configuration (see [`crate::optional_content`]): text in
//!   a hidden `/OC … BDC … EMC` sequence, or in a Form
//!   XObject whose `/OC` entry is hidden, is excluded from
//!   both flat and layout extraction, exactly as rendering
//!   excludes it.

use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OutlineItem {
    pub title: String,
    /// Zero-based page index, when the destination resolves.
    pub page: Option<usize>,
    pub depth: usize,
    pub children: Vec<OutlineItem>,
}

impl OutlineItem {
    /// Flatten depth-first (sidebar display order).
    pub fn flatten<'a>(items: &'a [OutlineItem], out: &mut Vec<&'a OutlineItem>) {
        for item in items {
            out.push(item);
            Self::flatten(&item.children, out);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub title: Option<String>,
    pub author: Option<String>,
    pub outline: Vec<OutlineItem>,
    /// Extracted text per page, in page order (may be shorter
    /// than the rendered page count when the scan hit a
    /// structural error; see `error`).
    pub page_texts: Vec<String>,
    /// Positioned text runs per page, in page order and
    /// drawing order within a page (Form XObject text at its
    /// page-space position). Same length as `page_texts`;
    /// feed to `crate::extract::layout_lines`/`layout_text`
    /// for reading-order text. See [`crate::extract`].
    pub page_runs: Vec<Vec<crate::extract::TextRun>>,
    /// Page object numbers in display order.
    pub page_objects: Vec<u32>,
    /// True when the scan found a catalog and a page tree and
    /// hit no structural error on the way.
    pub complete: bool,
    /// Objects recovered from object streams (0 for plain
    /// uncompressed-object PDFs).
    pub compressed_objects: usize,
    /// Structural problem that limited the scan (encrypted
    /// document, corrupt xref stream / object stream, ...).
    /// `None` means everything the xref claimed was readable.
    pub error: Option<String>,
    /// Linearization dictionary validation (Annex F), when
    /// the file claims to be linearized. Warnings here do not
    /// make the scan incomplete: a stale dictionary (the
    /// usual result of an incremental update) still leaves a
    /// fully readable document, it just breaks fast-web-view
    /// byte-range readers. See [`crate::linearized`].
    pub linearization: Option<crate::linearized::Linearization>,
    /// Optional-content (layer) model from the catalog
    /// `/OCProperties`: registered groups with their
    /// default-configuration visibility, and warnings for
    /// unsupported/malformed visibility expressions. Hidden
    /// layer text is already excluded from `page_texts` and
    /// `page_runs`. See [`crate::optional_content`].
    pub optional_content: crate::optional_content::OptionalContent,
    /// Embedded-file attachments from the catalog
    /// `/Names /EmbeddedFiles` name tree (ISO 32000
    /// §7.11.4), in name-tree order. Decoded bytes are
    /// carried only when the stream decoded cleanly and
    /// under the size cap; otherwise `error` names why and
    /// `data` is empty -- never a partial fake file.
    pub embedded_files: Vec<EmbeddedFile>,
    /// Full document properties (Info + catalog + XMP).
    pub properties: DocumentProperties,
    /// `/PageLabels` ranges (empty = physical numbering).
    pub page_label_ranges: Vec<PageLabelRange>,
    /// Named destinations, sorted by name; `None` page =
    /// defined but pointing outside the scanned page tree.
    pub named_destinations: Vec<(String, Option<usize>)>,
    /// Link annotations in page order.
    pub links: Vec<LinkAnnotation>,
}

/// One embedded-file attachment (filespec + EF stream).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EmbeddedFile {
    /// Display name (`/UF` preferred, else `/F`, else the
    /// name-tree key).
    pub name: String,
    pub description: Option<String>,
    /// `/Subtype` of the EF stream, `#xx` escapes decoded
    /// (e.g. `text/plain`), when present.
    pub mime: Option<String>,
    /// Declared `/Params /Size`, when present.
    pub declared_size: Option<usize>,
    /// `/Params /ModDate` verbatim, when present.
    pub modified: Option<String>,
    /// Decoded bytes (empty when `error` is set).
    pub data: Vec<u8>,
    pub error: Option<String>,
}

struct Object {
    dict: String,
    stream: Option<Vec<u8>>,
}

pub fn scan(data: &[u8]) -> Scan {
    scan_with_overrides(data, &[])
}

/// [`scan`] with Layers-panel session overrides applied to
/// the optional-content model before page text extraction,
/// so extracted text/runs reflect the toggled visibility.
/// Overrides for unregistered/locked/intent-exempt groups
/// are refused by the model and simply have no effect.
pub fn scan_with_overrides(data: &[u8], overrides: &[(u32, bool)]) -> Scan {
    scan_inner(data, None, overrides)
}

/// [`scan`] under an existing optional-content model (a
/// selected alternate configuration plus session toggles),
/// cloned in place of re-parsing the catalog. Carrying the
/// live model matters for `/BaseState /Unchanged`
/// configurations, whose states depend on the configuration
/// in effect when they were applied.
pub(crate) fn scan_with_model(
    data: &[u8],
    model: crate::optional_content::OptionalContent,
) -> Scan {
    scan_inner(data, Some(model), &[])
}

fn scan_inner(
    data: &[u8],
    model: Option<crate::optional_content::OptionalContent>,
    overrides: &[(u32, bool)],
) -> Scan {
    let mut parsed = parse_document(data);
    let objects = &parsed.objects;
    let mut out = Scan {
        compressed_objects: parsed.compressed_objects,
        error: parsed.error.clone(),
        linearization: parsed.linearization.take(),
        ..Scan::default()
    };

    // Info metadata from the trailer (newest trailer wins).
    if let Some(info_ref) = trailer_ref(&parsed.trailers, "Info") {
        if let Some(obj) = objects.get(&info_ref) {
            out.title = dict_string(&obj.dict, "Title");
            out.author = dict_string(&obj.dict, "Author");
            out.properties.title = out.title.clone();
            out.properties.author = out.author.clone();
            out.properties.subject = dict_string(&obj.dict, "Subject");
            out.properties.keywords = dict_string(&obj.dict, "Keywords");
            out.properties.creator = dict_string(&obj.dict, "Creator");
            out.properties.producer = dict_string(&obj.dict, "Producer");
            out.properties.creation_date =
                dict_string(&obj.dict, "CreationDate").map(|d| format_pdf_date(&d));
            out.properties.modification_date =
                dict_string(&obj.dict, "ModDate").map(|d| format_pdf_date(&d));
            out.properties.trapped = dict_name(&obj.dict, "Trapped");
        }
    }

    let catalog = trailer_ref(&parsed.trailers, "Root")
        .and_then(|r| objects.get(&r).map(|o| (r, o)))
        .or_else(|| {
            objects
                .iter()
                .find(|(_, o)| has_type(&o.dict, "Catalog"))
                .map(|(n, o)| (*n, o))
        });
    let Some((_, catalog)) = catalog else {
        return out;
    };
    out.optional_content = match model {
        Some(model) => model,
        None => {
            let mut model =
                crate::optional_content::OptionalContent::from_catalog(&catalog.dict, &|num| {
                    objects.get(&num).map(|o| o.dict.clone())
                });
            for (object, on) in overrides {
                model.set_override(*object, Some(*on));
            }
            model
        }
    };
    if out.title.is_none() {
        // Some producers put Title on the catalog-adjacent Info
        // only; nothing else sensible to fall back to here.
    }

    if let Some(pages_ref) = dict_ref(&catalog.dict, "Pages") {
        let mut visited = HashSet::new();
        let mut page_warnings: Vec<String> = Vec::new();
        collect_pages(
            pages_ref,
            objects,
            &mut visited,
            &mut out.page_objects,
            0,
            MAX_SCANNED_PAGES,
            &mut page_warnings,
        );
        if !page_warnings.is_empty() {
            let msg = page_warnings.join("; ");
            out.error = Some(match out.error.take() {
                Some(prev) => format!("{prev}; {msg}"),
                None => msg,
            });
        }
    }
    out.complete = !out.page_objects.is_empty() && out.error.is_none();
    if let Some(lin) = &mut out.linearization {
        lin.cross_check_pages(&out.page_objects);
    }

    let page_index: HashMap<u32, usize> = out
        .page_objects
        .iter()
        .enumerate()
        .map(|(i, n)| (*n, i))
        .collect();

    out.properties.language = top_string(&catalog.dict, "Lang");
    out.properties.page_mode = top_name(&catalog.dict, "PageMode");
    out.properties.xmp = xmp_metadata(&catalog.dict, objects);
    // Navigation surfaces (labels, named destinations, links,
    // outline) are capped for hostile files; a cap that drops
    // entries must say so instead of scanning `complete` over
    // a silently shortened navigation model.
    let mut nav_warnings: Vec<String> = Vec::new();
    let (ranges, ranges_truncated) = page_label_ranges(&catalog.dict, objects);
    out.page_label_ranges = ranges;
    if ranges_truncated {
        nav_warnings.push(
            "page-label number tree was truncated (cap, depth, cycle or              malformed entry); later page-label ranges were not retained"
                .into(),
        );
    }
    let (dests, dests_truncated) = named_destinations(&catalog.dict, objects, &page_index);
    out.named_destinations = dests;
    if dests_truncated {
        nav_warnings.push(
            "named destination tree was truncated (cap, depth, cycle or              malformed entry); later named destinations were not retained"
                .into(),
        );
    }
    let named_map: HashMap<String, Option<usize>> =
        out.named_destinations.iter().cloned().collect();
    let (links, links_truncated) =
        link_annotations(&out.page_objects, objects, &page_index, &named_map);
    out.links = links;
    if links_truncated {
        nav_warnings.push(
            "link annotations were truncated at the retained cap;              later links were not retained"
                .into(),
        );
    }

    if let Some(outlines_ref) = dict_ref(&catalog.dict, "Outlines") {
        if let Some(root) = objects.get(&outlines_ref) {
            if let Some(first) = dict_ref(&root.dict, "First") {
                let mut visited = HashSet::new();
                out.outline = walk_outline(
                    first,
                    0,
                    objects,
                    &page_index,
                    &named_map,
                    &mut visited,
                    &mut nav_warnings,
                );
            }
        }
    }
    if !nav_warnings.is_empty() {
        let msg = nav_warnings.join("; ");
        out.error = Some(match out.error.take() {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
        out.complete = false;
    }

    let (embedded, embedded_truncated) = embedded_files(&catalog.dict, objects);
    out.embedded_files = embedded;
    if embedded_truncated {
        // Attachments past the retained cap were dropped:
        // the scan must not claim complete over them.
        let msg = "embedded-file name tree was truncated (more than 256 \
                   files, excessive depth, a cycle or a missing node); \
                   later attachments were not retained"
            .to_string();
        out.error = Some(match out.error.take() {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
        out.complete = false;
    }

    // Take the model out while pages accumulate evaluation
    // warnings into it, then put it back.
    let optional_content = std::mem::take(&mut out.optional_content);
    let mut text_budget = MAX_TOTAL_EXTRACTED_TEXT_BYTES;
    let mut text_budget_exhausted = false;
    let mut page_text_capped = false;
    for page_obj in &out.page_objects {
        if text_budget == 0 {
            text_budget_exhausted = true;
            out.page_texts.push(String::new());
            out.page_runs.push(Vec::new());
            continue;
        }
        let (mut text, mut runs, page_truncated) = objects
            .get(page_obj)
            .map(|o| page_text_and_runs(*page_obj, o, objects, &optional_content))
            .unwrap_or_default();
        page_text_capped |= page_truncated;
        let runs_bytes: usize = runs.iter().map(|r| r.text.len() + 64).sum();
        if text.len() > text_budget {
            // Truncate on a char boundary; runs no longer match
            // the retained text, so they drop for this page.
            let mut end = text_budget;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            runs = Vec::new();
            text_budget_exhausted = true;
        } else if runs_bytes > text_budget - text.len() {
            runs = Vec::new();
            text_budget_exhausted = true;
        }
        text_budget -= text.len() + runs.iter().map(|r| r.text.len() + 64).sum::<usize>();
        out.page_texts.push(text);
        out.page_runs.push(runs);
    }
    if text_budget_exhausted {
        let msg = format!(
            "extracted text stopped at the {MAX_TOTAL_EXTRACTED_TEXT_BYTES}-byte \
             aggregate budget; later pages have no searchable text"
        );
        out.error = Some(match out.error.take() {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
        out.complete = false;
    }
    if page_text_capped {
        // A per-page cap (CMap decoded-text, page-text, run,
        // TJ-array or form-expansion) dropped visible text:
        // the retained prefix is not the complete page text.
        let msg = "extracted page text hit a per-page cap; \
                   some visible text was not retained"
            .to_string();
        out.error = Some(match out.error.take() {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
        out.complete = false;
    }
    out.optional_content = optional_content;
    out
}

/// Per-file embedded-data cap and aggregate retained cap:
/// 256 files at the per-file cap would otherwise retain
/// 16 GiB from one hostile document.
pub const MAX_EMBEDDED_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_EMBEDDED_TOTAL_BYTES: usize = 128 * 1024 * 1024;
/// Scanned-page cap: page-tree leaves past this are not
/// collected or text-extracted, and `Scan::error` says so.
pub const MAX_SCANNED_PAGES: usize = 100_000;
/// Aggregate retained extracted-text budget (page texts +
/// positioned runs) across the whole document. Per-page caps
/// alone do not bound a document whose many pages share one
/// large content stream: each page would retain its own copy.
/// Past the budget, later pages keep their page slot with
/// empty text/runs and `Scan::error` says extraction stopped.
pub const MAX_TOTAL_EXTRACTED_TEXT_BYTES: usize = 128 * 1024 * 1024;

/// Embedded files from catalog `/Names /EmbeddedFiles`.
/// Name-tree `/Kids` are walked depth-first with cycle and
/// count caps; `/Names` pairs are (key, filespec ref).
/// Inline filespecs (dict value in the name tree) resolve
/// like referenced ones; unsupported EF filters are reported
/// per-file in `error`, never silently dropped or faked.
/// `(files, truncated)`: `truncated` when the name tree
/// held more pairs than the retained cap.
fn embedded_files(catalog: &str, objects: &HashMap<u32, Object>) -> (Vec<EmbeddedFile>, bool) {
    embedded_files_with_budgets(
        catalog,
        objects,
        MAX_EMBEDDED_FILE_BYTES,
        MAX_EMBEDDED_TOTAL_BYTES,
    )
}

fn embedded_files_with_budgets(
    catalog: &str,
    objects: &HashMap<u32, Object>,
    max_per_file: usize,
    max_total: usize,
) -> (Vec<EmbeddedFile>, bool) {
    const MAX_FILES: usize = 256;
    let Some(names) = subdict(catalog, "Names", objects) else {
        return (Vec::new(), false);
    };
    let Some(tree) = subdict(&names, "EmbeddedFiles", objects) else {
        return (Vec::new(), false);
    };
    let mut pairs: Vec<(String, Option<u32>, Option<String>)> = Vec::new();
    fn walk(
        dict: &str,
        objects: &HashMap<u32, Object>,
        visited: &mut HashSet<u32>,
        pairs: &mut Vec<(String, Option<u32>, Option<String>)>,
        depth: usize,
        truncated: &mut bool,
    ) {
        // One pair past the cap is the truncation sentinel:
        // collecting every pair of a flooded name tree before
        // truncating is the alloc escape, and dropping the
        // excess silently is the false-complete. Depth, cycle
        // and missing-node exits are truncation too: files
        // under them were not retained.
        if pairs.len() > MAX_FILES {
            return;
        }
        if depth > 16 {
            *truncated = true;
            return;
        }
        if let Some(arr) = array_text(dict, "Names") {
            let room = (MAX_FILES + 1).saturating_sub(pairs.len());
            pairs.extend(name_tree_pairs(&arr, room));
        }
        for kid in dict_ref_list(dict, "Kids") {
            if visited.insert(kid) {
                match objects.get(&kid) {
                    Some(obj) => walk(&obj.dict, objects, visited, pairs, depth + 1, truncated),
                    None => *truncated = true,
                }
            } else {
                *truncated = true;
            }
        }
    }
    let mut walk_truncated = false;
    walk(
        &tree,
        objects,
        &mut HashSet::new(),
        &mut pairs,
        0,
        &mut walk_truncated,
    );
    let truncated = walk_truncated || pairs.len() > MAX_FILES;
    pairs.truncate(MAX_FILES);
    // Aggregate budget across every retained file, in
    // name-tree order: once it is spent, later files get a
    // per-file error and no retained bytes.
    let mut retained_total: usize = 0;
    let files: Vec<EmbeddedFile> = pairs
        .into_iter()
        .map(|(key, spec_ref, inline)| {
            let mut file = EmbeddedFile {
                name: key.clone(),
                ..EmbeddedFile::default()
            };
            let spec_owned;
            let spec = match (&inline, spec_ref) {
                (Some(dict), _) => {
                    spec_owned = Object {
                        dict: dict.clone(),
                        stream: None,
                    };
                    &spec_owned
                }
                (None, Some(r)) => match objects.get(&r) {
                    Some(o) => o,
                    None => {
                        file.error = Some("filespec object missing".into());
                        return file;
                    }
                },
                (None, None) => {
                    file.error = Some("filespec missing".into());
                    return file;
                }
            };
            file.name = cap_chars(
                &dict_string(&spec.dict, "UF")
                    .or_else(|| dict_string(&spec.dict, "F"))
                    .unwrap_or(key),
                4096,
            );
            file.description = dict_string(&spec.dict, "Desc").map(|d| cap_chars(&d, 8192));
            let Some(ef) = subdict(&spec.dict, "EF", objects) else {
                file.error = Some("filespec has no /EF stream".into());
                return file;
            };
            let Some(stream_ref) = dict_ref(&ef, "UF").or_else(|| dict_ref(&ef, "F")) else {
                file.error = Some("filespec /EF has no stream reference".into());
                return file;
            };
            let Some(stream_obj) = objects.get(&stream_ref) else {
                file.error = Some("embedded-file stream object missing".into());
                return file;
            };
            file.mime = dict_name(&stream_obj.dict, "Subtype").map(|m| cap_chars(&m, 256));
            if let Some(params) = subdict(&stream_obj.dict, "Params", objects) {
                file.declared_size = dict_number(&params, "Size");
                file.modified = dict_string(&params, "ModDate").map(|d| cap_chars(&d, 256));
            }
            let Some(raw) = &stream_obj.stream else {
                file.error = Some("embedded-file object has no stream".into());
                return file;
            };
            // Decode under the tighter of the per-file cap and
            // the remaining aggregate budget: decoding every
            // file to the full per-file cap first would let 256
            // planted streams each expand to 64 MiB of CPU work
            // long after the retained budget was spent.
            let decode_cap = max_per_file.min(max_total.saturating_sub(retained_total));
            match decode_stream_strict_capped(&stream_obj.dict, raw, decode_cap) {
                Ok(data) => {
                    retained_total += data.len();
                    file.data = data;
                }
                Err(e) if e.contains("exceeds the") => {
                    file.error = Some(format!(
                        "embedded file exceeds the {max_per_file}-byte cap (per-file) \
                         or the remaining {} bytes of the {max_total}-byte \
                         aggregate embedded-file budget; not retained",
                        max_total.saturating_sub(retained_total)
                    ))
                }
                Err(e) => file.error = Some(e),
            }
            file
        })
        .collect();
    (files, truncated)
}

fn cap_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// `/Key << ... >>` inline sub-dictionary text, or the
/// referenced object's dictionary for `/Key N G R`.
fn subdict(dict: &str, key: &str, objects: &HashMap<u32, Object>) -> Option<String> {
    if let Some(r) = dict_ref(dict, key) {
        return objects.get(&r).map(|o| o.dict.clone());
    }
    let rest = key_value_rest(dict, key)?.trim_start();
    let inner = rest.strip_prefix("<<")?;
    // Balanced << >> scan, literal strings skipped.
    let bytes = inner.as_bytes();
    let mut depth = 1usize;
    let mut i = 0;
    while i + 1 < bytes.len() {
        match (bytes[i], bytes[i + 1]) {
            (b'(', _) => {
                let (_, used) = read_literal(bytes, i + 1);
                i += 1 + used;
                continue;
            }
            (b'<', b'<') => {
                depth += 1;
                i += 2;
            }
            (b'>', b'>') => {
                depth -= 1;
                if depth == 0 {
                    return Some(inner[..i].to_string());
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    None
}

/// `/Key [ ... ]` array text (balanced brackets, literal
/// strings skipped).
fn array_text(dict: &str, key: &str) -> Option<String> {
    let rest = key_value_rest(dict, key)?.trim_start();
    let inner = rest.strip_prefix('[')?;
    let bytes = inner.as_bytes();
    let mut depth = 1usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let (_, used) = read_literal(bytes, i + 1);
                i += 1 + used;
                continue;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(inner[..i].to_string());
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Name-tree `/Names` pairs: alternating string keys and
/// filespec refs or inline filespec dicts.
fn name_tree_pairs(arr: &str, limit: usize) -> Vec<(String, Option<u32>, Option<String>)> {
    let bytes: Vec<u8> = arr.chars().map(|c| c as u32 as u8).collect();
    // Collected once: per-inline-dict collection made a
    // flooded name tree quadratic.
    let mut chars: Option<Vec<char>> = None;
    let mut pairs = Vec::new();
    let mut i = 0;
    let mut pending_key: Option<String> = None;
    while i < bytes.len() && pairs.len() < limit {
        match bytes[i] {
            b'(' => {
                let (raw, used) = read_literal(&bytes, i + 1);
                pending_key = Some(cap_chars(&decode_pdf_string(&raw), 4096));
                i += 1 + used;
            }
            b'<' if bytes.get(i + 1) != Some(&b'<') => {
                if let Some(end) = arr[i..].find('>') {
                    pending_key = Some(cap_chars(
                        &decode_pdf_string(&decode_hex(&arr[i + 1..i + end])),
                        4096,
                    ));
                    i += end + 1;
                } else {
                    break;
                }
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                // Inline filespec dict: balanced << >> scan.
                let mut depth = 0usize;
                let mut j = i;
                while j + 1 < bytes.len() {
                    match (bytes[j], bytes[j + 1]) {
                        (b'(', _) => {
                            let (_, used) = read_literal(&bytes, j + 1);
                            j += 1 + used;
                            continue;
                        }
                        (b'<', b'<') => {
                            depth += 1;
                            j += 2;
                        }
                        (b'>', b'>') => {
                            depth -= 1;
                            j += 2;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => j += 1,
                    }
                }
                if let Some(key) = pending_key.take() {
                    // Only a balanced, closed dict resolves; a
                    // truncated `<<` is reported missing rather
                    // than slicing out of bounds. Slice by chars:
                    // `bytes` is one entry per char, so byte
                    // indices into `arr` diverge on non-ASCII.
                    let inline = if depth == 0 && j >= i + 4 && j - i <= 65_536 {
                        let chars = chars.get_or_insert_with(|| arr.chars().collect());
                        Some(chars[i + 2..j - 2].iter().collect())
                    } else {
                        None
                    };
                    pairs.push((key, None, inline));
                }
                i = j.max(i + 2);
            }
            b'0'..=b'9' => {
                if let Some((num, used)) = parse_ref_len(&arr[i..]) {
                    if let Some(key) = pending_key.take() {
                        pairs.push((key, Some(num), None));
                    }
                    i += used;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    pairs
}

/// `/Key /Name` value with `#xx` escapes decoded.
fn dict_name(dict: &str, key: &str) -> Option<String> {
    let rest = key_value_rest(dict, key)?.trim_start();
    let name = rest.strip_prefix('/')?;
    let token: String = name
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')'))
        .collect();
    if token.is_empty() {
        return None;
    }
    let bytes = token.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&token[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Collect page leaves under `node`; returns how many leaves
/// this subtree contributed. A node's declared `/Count` is
/// cross-checked against that: `/Count 5` over one kid means
/// four pages are missing, and reporting the scan complete
/// would fake a whole document. A leaf declaring a non-page
/// `/Type` (a font, the catalog, ...) is corrupt, not a page.
fn collect_pages(
    node: u32,
    objects: &HashMap<u32, Object>,
    visited: &mut HashSet<u32>,
    pages: &mut Vec<u32>,
    depth: usize,
    cap: usize,
    warnings: &mut Vec<String>,
) -> usize {
    // Every early exit is reported: a silently dropped subtree
    // would leave `Scan::complete` claiming a whole document
    // was scanned when pages are missing.
    let warn = |warnings: &mut Vec<String>, msg: String| {
        if warnings.len() < 8 && !warnings.contains(&msg) {
            warnings.push(msg);
        }
    };
    if pages.len() >= cap {
        warn(
            warnings,
            format!(
                "page tree exceeds the {cap}-page scan cap; \
                 only the first {} pages were scanned",
                pages.len()
            ),
        );
        return 0;
    }
    if depth > 32 {
        warn(
            warnings,
            format!("page tree nested deeper than 32 levels at object {node}; subtree not scanned"),
        );
        return 0;
    }
    if !visited.insert(node) {
        warn(
            warnings,
            format!(
                "page tree revisits object {node} (cycle or shared node); second visit not scanned"
            ),
        );
        return 0;
    }
    let Some(obj) = objects.get(&node) else {
        warn(
            warnings,
            format!("page tree node {node} is missing; its pages were not scanned"),
        );
        return 0;
    };
    let kids = dict_ref_list(&obj.dict, "Kids");
    if kids.is_empty() {
        if has_type(&obj.dict, "Pages") {
            warn(
                warnings,
                format!("page tree node {node} is /Type /Pages with no readable /Kids; not counted as a page"),
            );
            return 0;
        }
        if let Some(kind) = dict_name(&obj.dict, "Type") {
            if kind != "Page" {
                warn(
                    warnings,
                    format!(
                        "page tree leaf {node} declares /Type /{kind}, not /Page; \
                         not counted as a page"
                    ),
                );
                return 0;
            }
        }
        pages.push(node);
        return 1;
    }
    let mut collected = 0usize;
    for kid in kids {
        if pages.len() >= cap {
            warn(
                warnings,
                format!(
                    "page tree exceeds the {cap}-page scan cap; \
                     only the first {} pages were scanned",
                    pages.len()
                ),
            );
            break;
        }
        collected += collect_pages(kid, objects, visited, pages, depth + 1, cap, warnings);
    }
    // /Count is required on page-tree nodes and must equal the
    // leaf count beneath them (ISO 32000 \u{a7}7.7.3). Only
    // check a plain-integer /Count, and only when the scan cap
    // did not truncate this subtree (that warning already
    // names the shortfall).
    if pages.len() < cap {
        if let Some(declared) = dict_number(&obj.dict, "Count") {
            if declared != collected {
                warn(
                    warnings,
                    format!(
                        "page tree node {node} declares /Count {declared} but \
                         {collected} page(s) were found beneath it; \
                         pages are missing or the count is corrupt"
                    ),
                );
            }
        }
    }
    collected
}

fn walk_outline(
    first: u32,
    depth: usize,
    objects: &HashMap<u32, Object>,
    page_index: &HashMap<u32, usize>,
    named: &HashMap<String, Option<usize>>,
    visited: &mut HashSet<u32>,
    warnings: &mut Vec<String>,
) -> Vec<OutlineItem> {
    // Every early exit is reported (bounded, deduped): a
    // silently shortened outline under a `complete` scan
    // fakes the document's whole navigation.
    fn warn(warnings: &mut Vec<String>, msg: String) {
        if warnings.len() < 8 && !warnings.contains(&msg) {
            warnings.push(msg);
        }
    }
    let mut items = Vec::new();
    let mut current = Some(first);
    while let Some(num) = current {
        if depth > 16 {
            warn(
                warnings,
                "outline nested deeper than 16 levels; deeper outline                  entries were not retained"
                    .into(),
            );
            break;
        }
        if items.len() > 4096 {
            warn(
                warnings,
                "outline level holds more than 4096 entries; later                  outline entries were not retained"
                    .into(),
            );
            break;
        }
        if !visited.insert(num) {
            warn(
                warnings,
                format!(
                    "outline revisits object {num} (cycle or shared node);                      second visit not retained"
                ),
            );
            break;
        }
        let Some(obj) = objects.get(&num) else {
            warn(
                warnings,
                format!("outline entry object {num} is missing; outline truncated there"),
            );
            break;
        };
        let title = dict_string(&obj.dict, "Title").unwrap_or_default();
        let page = dest_page(&obj.dict, objects, page_index, named);
        let children = match dict_ref(&obj.dict, "First") {
            Some(child) => walk_outline(
                child,
                depth + 1,
                objects,
                page_index,
                named,
                visited,
                warnings,
            ),
            None => Vec::new(),
        };
        items.push(OutlineItem {
            title,
            page,
            depth,
            children,
        });
        current = dict_ref(&obj.dict, "Next");
    }
    items
}

/// Destination page: `/Dest [N G R ...]`, an action
/// `/A << /S /GoTo /D ... >>`, or a named destination
/// (`/Dest /Name`, `/Dest (name)`) resolved through the
/// catalog name tree / `/Dests` dict.
fn dest_page(
    dict: &str,
    objects: &HashMap<u32, Object>,
    page_index: &HashMap<u32, usize>,
    named: &HashMap<String, Option<usize>>,
) -> Option<usize> {
    // /A action first (its /D), then a bare /Dest. Searching
    // for "/D" alone would also match "/Dest" itself, so the
    // action dict is extracted properly.
    if let Some(action) = top_subdict(dict, "A", objects) {
        if let Some(d) = top_first_value(&action, "D") {
            if let Some(page) = dest_value_page(&d, page_index, named) {
                return Some(page);
            }
        }
    }
    top_first_value(dict, "Dest").and_then(|d| dest_value_page(&d, page_index, named))
}

// ---------------------------------------------------------- objects

/// Inverse of [`latin1`] for dict text taken from
/// `object_set`: characters U+0000..=U+00FF map back to the
/// single byte they came from, so rewriting a dictionary
/// never mangles non-UTF-8 bytes (a lossy UTF-8 conversion
/// would). Genuinely non-latin1 characters (generated text)
/// are written as UTF-8.
pub(crate) fn latin1_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if (c as u32) <= 0xFF {
            out.push(c as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

pub(crate) fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Scan-for-objects fallback: every uncompressed
/// `N G obj ... endobj` in file order (later revisions win).
fn parse_objects_plain(data: &[u8]) -> HashMap<u32, Object> {
    let mut objects = HashMap::new();
    let mut i = 0;
    while i < data.len() {
        // Look for "<num> <gen> obj" at a line boundary. Working
        // on raw bytes keeps binary (FlateDecode) streams intact.
        if data[i].is_ascii_digit() && (i == 0 || matches!(data[i - 1], b'\n' | b'\r')) {
            if let Some((num, body_start)) = parse_obj_header(&data[i..]) {
                let body = &data[i + body_start..];
                match find_bytes(body, b"endobj") {
                    Some(end) => {
                        objects.insert(num, split_stream(&body[..end]));
                        i += body_start + end + "endobj".len();
                        continue;
                    }
                    // No `endobj` remains in the file, so no
                    // later header can complete either.
                    // Without this break every fake header line
                    // rescans to EOF: quadratic CPU on a hostile
                    // file full of `N G obj` lines.
                    None => break,
                }
            }
        }
        i += 1;
    }
    objects
}

fn parse_obj_header(s: &[u8]) -> Option<(u32, usize)> {
    let text = latin1(&s[..s.len().min(64)]);
    let mut parts = text.split_whitespace();
    let num: u32 = parts.next()?.parse().ok()?;
    let _gen: u32 = parts.next()?.parse().ok()?;
    if parts.next()? != "obj" {
        return None;
    }
    // Byte offset just past "obj" and following whitespace.
    let pos = find_bytes(s, b"obj")? + 3;
    let mut idx = pos;
    while idx < s.len() && matches!(s[idx], b' ' | b'\t' | b'\r' | b'\n') {
        idx += 1;
    }
    Some((num, idx))
}

fn split_stream(raw: &[u8]) -> Object {
    if let Some(spos) = find_bytes(raw, b"stream") {
        // "endstream" contains "stream"; the opener comes first
        // in any well-formed object, and dict text before it must
        // not contain the word, which holds for real producers.
        let dict = latin1(&raw[..spos]);
        let mut start = spos + "stream".len();
        if raw.get(start) == Some(&b'\r') {
            start += 1;
        }
        if raw.get(start) == Some(&b'\n') {
            start += 1;
        }
        // Prefer a direct /Length for an exact slice; fall back
        // to the endstream marker. /Length may be an indirect
        // reference (`/Length 3 0 R`, common from LibreOffice and
        // Ghostscript): the object number is not a byte count,
        // and treating it as one truncates the stream to a few
        // bytes, so indirect lengths take the fallback.
        let direct_length = match key_value_rest(&dict, "Length") {
            Some(rest) if parse_ref(rest.trim_start()).is_some() => None,
            _ => dict_number(&dict, "Length"),
        };
        let data = match direct_length {
            Some(len) if start.checked_add(len).is_some_and(|end| end <= raw.len()) => {
                raw[start..start + len].to_vec()
            }
            _ => {
                let end = find_bytes(&raw[start..], b"endstream")
                    .map(|e| start + e)
                    .unwrap_or(raw.len());
                let mut slice = raw[start..end].to_vec();
                while matches!(slice.last(), Some(b'\n' | b'\r')) {
                    slice.pop();
                }
                slice
            }
        };
        Object {
            dict,
            stream: Some(data),
        }
    } else {
        Object {
            dict: latin1(raw),
            stream: None,
        }
    }
}

// ---------------------------------------------------------- file structure

/// Cap on one decoded stream (xref/object/embedded/content).
/// Real object streams hold at most a few hundred small
/// dictionaries; 64 MiB is far beyond that and bounds a
/// hostile FlateDecode expansion: the render crate's limited
/// inflate refuses past the cap instead of allocating first
/// and checking after.
const MAX_DECODED_STREAM: usize = 64 * 1024 * 1024;
/// Cap on xref entries honoured from one chain, so a corrupt
/// `/Size`/`/Index` cannot make the scan allocate unboundedly.
const MAX_XREF_ENTRIES: usize = 4_000_000;
/// Global object-stream budgets across one document. The
/// per-stream decoded cap alone does not bound a file carrying
/// many small FlateDecode object streams that each expand
/// toward 64 MiB: retained contained objects would grow far
/// past the input size (a decompression bomb in aggregate).
const MAX_TOTAL_OBJSTM_DECODED: usize = 128 * 1024 * 1024;
const MAX_CONTAINED_OBJECTS: usize = 1_000_000;
/// Structural errors retained for the scan report. A hostile
/// file can fail millions of objects; the report keeps the
/// first errors plus a suppressed count, never an unbounded
/// joined string.
const MAX_SCAN_ERRORS: usize = 32;
/// Trailer dictionaries retained from the broken-xref fallback.
const MAX_RECOVERED_TRAILERS: usize = 64;

fn push_scan_error(errors: &mut Vec<String>, suppressed: &mut usize, error: String) {
    if errors.len() < MAX_SCAN_ERRORS {
        errors.push(error);
    } else {
        *suppressed += 1;
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum XrefEntry {
    /// Type 0: free/deleted in this revision.
    Free,
    /// Type 1: uncompressed, byte offset of `N G obj`.
    Normal(usize),
    /// Type 2: compressed in object stream `stm` at `index`.
    Compressed(u32, u32),
}

/// Everything the scan layer needs from the file structure:
/// resolved objects (uncompressed + object-stream-contained),
/// trailer dictionaries newest-first, and an honest structural
/// error when part of the file could not be read.
struct Parsed {
    objects: HashMap<u32, Object>,
    trailers: Vec<String>,
    compressed_objects: usize,
    error: Option<String>,
    linearization: Option<crate::linearized::Linearization>,
}

/// Object dictionaries for the sibling modules (forms, bake,
/// sign): same resolution as [`scan`], so a catalog/page/field
/// dictionary inside an object stream is visible there too.
/// Stream bodies are excluded; values are dict/body text.
pub(crate) struct ObjectSet {
    pub dicts: BTreeMap<u32, String>,
    /// Trailer `/Root`, when the trailer chain names one.
    pub root: Option<u32>,
    pub error: Option<String>,
}

/// Trailer / xref-stream dictionaries from the actual xref
/// chain (newest first), with the broken-xref recovery as
/// fallback. Writers must read `/Root`, `/Size`, `/Encrypt`,
/// `/Info` and `/ID` from here, never by searching the whole
/// file: the same tokens inside a content stream, metadata
/// string or embedded file are document content, and treating
/// them as trailer entries both refuses unencrypted files
/// that merely mention `/Encrypt` and lets planted content
/// forge the root/size an incremental update chains to.
pub(crate) fn trailer_dicts(data: &[u8]) -> Vec<String> {
    // Xref chain only (no object expansion): entries are
    // collected just to know a chain parsed, then dropped.
    let mut entries: BTreeMap<u32, XrefEntry> = BTreeMap::new();
    let mut trailers: Vec<String> = Vec::new();
    let mut visited_offsets: HashSet<usize> = HashSet::new();
    for offset in startxref_candidates(data) {
        let mut visited = HashSet::new();
        let _ = read_xref_chain(data, offset, &mut entries, &mut trailers, &mut visited);
        if !entries.is_empty() || !trailers.is_empty() {
            visited_offsets = visited;
            break;
        }
    }
    if let Some(lin) = crate::linearized::validate_linearized(data) {
        for section in [lin.first_xref_offset, lin.main_section_offset]
            .into_iter()
            .flatten()
        {
            if !visited_offsets.contains(&section) {
                let _ = read_xref_chain(
                    data,
                    section,
                    &mut entries,
                    &mut trailers,
                    &mut visited_offsets,
                );
            }
        }
    }
    if trailers.is_empty() {
        trailers = recover_trailers(data);
    }
    trailers
}

/// Newest `startxref` offset that actually points at an xref
/// table or xref stream, for an incremental update's `/Prev`.
/// A stray `startxref` token inside page content (after the
/// real trailer) must not become the chain target: the update
/// would point `/Prev` into a content stream and corrupt the
/// file while reporting success.
pub(crate) fn prev_xref_offset(data: &[u8]) -> Option<u64> {
    for offset in startxref_candidates(data) {
        let mut pos = offset;
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if data[pos..].starts_with(b"xref") {
            return Some(offset as u64);
        }
        if let Some((_, obj)) = parse_indirect_at(data, pos) {
            if obj.stream.is_some()
                && (has_type(&obj.dict, "XRef") || find_key(&obj.dict, "/W").is_some())
            {
                return Some(offset as u64);
            }
        }
    }
    None
}

pub(crate) fn object_set(data: &[u8]) -> ObjectSet {
    let parsed = parse_document(data);
    ObjectSet {
        root: trailer_ref(&parsed.trailers, "Root"),
        dicts: parsed
            .objects
            .iter()
            .map(|(n, o)| (*n, o.dict.trim().to_string()))
            .collect(),
        error: parsed.error,
    }
}

fn parse_document(data: &[u8]) -> Parsed {
    let mut errors: Vec<String> = Vec::new();
    let mut suppressed_errors = 0usize;
    let mut entries: BTreeMap<u32, XrefEntry> = BTreeMap::new();
    let mut trailers: Vec<String> = Vec::new();
    let mut linearization = crate::linearized::validate_linearized(data);
    let mut visited_offsets: HashSet<usize> = HashSet::new();

    // Follow the xref chain from the newest startxref that
    // actually parses. Candidates are tried newest-first so a
    // stray "startxref" inside a content stream cannot shadow
    // the real one at the end of the file.
    for offset in startxref_candidates(data) {
        let mut visited = HashSet::new();
        match read_xref_chain(data, offset, &mut entries, &mut trailers, &mut visited) {
            Ok(()) if !entries.is_empty() || !trailers.is_empty() => {
                // A working chain supersedes errors from stray
                // startxref candidates tried before it.
                errors.clear();
                suppressed_errors = 0;
                visited_offsets = visited;
                break;
            }
            Ok(()) => {}
            Err(e) => {
                push_scan_error(&mut errors, &mut suppressed_errors, e);
                if !entries.is_empty() || !trailers.is_empty() {
                    // Partial chain (e.g. corrupt /Prev): keep
                    // what the newer sections gave us.
                    visited_offsets = visited;
                    break;
                }
                // Nothing recovered; try an older startxref.
            }
        }
    }

    // Linearized file whose xref chain never reached one of
    // its two sections (missing/broken /Prev, or startxref
    // pointing at the main section only): read the missing
    // section directly via the linearization dictionary, as
    // an older section filling only numbers the chain did not
    // claim. Reported as a warning, not silently: the file's
    // own chain is defective even though the document recovers.
    if let Some(lin) = &mut linearization {
        for (name, section) in [
            ("first-page", lin.first_xref_offset),
            ("main", lin.main_section_offset),
        ] {
            if let Some(section) = section {
                if !visited_offsets.contains(&section) {
                    lin.warnings.push(format!(
                        "cross-reference chain did not reach the {name} \
                         section; recovered it via the linearization dictionary"
                    ));
                    let entries_before = entries.len();
                    if let Err(e) = read_xref_chain(
                        data,
                        section,
                        &mut entries,
                        &mut trailers,
                        &mut visited_offsets,
                    ) {
                        if entries.len() > entries_before {
                            lin.warnings.push(format!(
                                "{name} cross-reference section recovered, \
                                 but its /Prev chain failed: {e}"
                            ));
                        } else {
                            lin.warnings
                                .push(format!("{name} cross-reference section is unreadable: {e}"));
                        }
                    }
                }
            }
        }
        // /O must sit inside the first-page section (/E): a
        // first page past /E defeats the whole layout.
        if let (Some(o), Some(end)) = (lin.first_page_object, lin.first_page_end) {
            match entries.get(&o) {
                Some(XrefEntry::Normal(offset)) if *offset >= end => {
                    lin.warnings.push(format!(
                        "linearization /O object {o} is at byte {offset}, \
                         past the first-page section end /E {end}"
                    ));
                }
                Some(XrefEntry::Free) => {
                    lin.warnings.push(format!(
                        "linearization /O object {o} is marked free in the \
                         cross-reference"
                    ));
                }
                _ => {}
            }
        }
    }

    // Encrypted: object strings/streams are ciphertext. Report
    // it instead of exposing garbage as an empty document.
    // `/Encrypt null` is how some producers spell "not
    // encrypted", and the key may be hex-escaped (`/Encry#70t`
    // is the same name), so detection goes through the shared
    // trailer-value reader rather than a raw token search.
    if trailers
        .iter()
        .any(|t| crate::bake::trailer_dict_value(t, "Encrypt").is_some())
    {
        return Parsed {
            objects: HashMap::new(),
            trailers,
            compressed_objects: 0,
            error: Some(
                "encrypted PDF: outline, search and form fields need the \
                 decrypted rewrite from crate::decrypt (Document decrypts on open)"
                    .into(),
            ),
            linearization,
        };
    }

    let mut objects: HashMap<u32, Object> = HashMap::new();
    // Numbers the xref claims (any type): the plain-scan
    // fallback must not resurrect a stale copy of one of these.
    let claimed: HashSet<u32> = entries.keys().copied().collect();
    let mut compressed_wanted: Vec<(u32, u32, u32)> = Vec::new(); // (num, stm, index)
    let mut failed_offsets: Vec<u32> = Vec::new();
    for (num, entry) in &entries {
        match *entry {
            XrefEntry::Free => {}
            XrefEntry::Normal(offset) => match parse_indirect_at(data, offset) {
                Some((found, obj)) if found == *num => {
                    objects.insert(*num, obj);
                }
                _ => failed_offsets.push(*num),
            },
            XrefEntry::Compressed(stm, index) => compressed_wanted.push((*num, stm, index)),
        }
    }

    // Plain-scan fallback: fills numbers the xref does not
    // claim (broken/absent xref, hybrid files whose table only
    // lists the plain objects) and retries claimed numbers
    // whose xref offset did not parse (a common producer bug).
    // Later plain revisions win within the fallback itself.
    let plain = parse_objects_plain(data);
    let failed_set: HashSet<u32> = failed_offsets.iter().copied().collect();
    for (num, obj) in plain {
        if !claimed.contains(&num) || failed_set.contains(&num) {
            objects.entry(num).or_insert(obj);
        }
    }
    for num in &failed_offsets {
        if !objects.contains_key(num) {
            push_scan_error(
                &mut errors,
                &mut suppressed_errors,
                format!("object {num}: xref offset does not point at a readable object"),
            );
        }
    }
    // No usable trailer (broken xref): recover trailer dicts
    // from the raw text the way the pre-xref scan did, so
    // /Root and /Info still resolve.
    if trailers.is_empty() {
        trailers = recover_trailers(data);
        // A broken-xref encrypted file only reveals /Encrypt in
        // the recovered trailer; without this second check its
        // ciphertext strings/streams were exposed as a plain
        // (garbage) document with no error.
        if trailers
            .iter()
            .any(|t| crate::bake::trailer_dict_value(t, "Encrypt").is_some())
        {
            return Parsed {
                objects: HashMap::new(),
                trailers,
                compressed_objects: 0,
                error: Some(
                    "encrypted PDF: outline, search and form fields need the \
                     decrypted rewrite from crate::decrypt (Document decrypts on open)"
                        .into(),
                ),
                linearization,
            };
        }
    }

    // Expand object streams. Every /ObjStm object we can see is
    // expanded (hybrid files may not mark contained objects in
    // a table xref at all); contained objects only fill numbers
    // not already resolved by a newer revision.
    let mut compressed_objects = 0usize;
    let mut objstm_decoded_total = 0usize;
    let mut objstm_budget_exhausted = false;
    // Group type-2 claims by stream once: scanning every claim
    // per stream is quadratic on a hostile xref.
    let mut wanted_by_stream: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
    for (num, stm, index) in &compressed_wanted {
        wanted_by_stream
            .entry(*stm)
            .or_default()
            .push((*num, *index));
    }
    let objstm_nums: Vec<u32> = {
        let mut seen: HashSet<u32> = HashSet::new();
        let mut nums: Vec<u32> = Vec::new();
        for (n, o) in &objects {
            if o.stream.is_some() && has_type(&o.dict, "ObjStm") && seen.insert(*n) {
                nums.push(*n);
            }
        }
        for stm in wanted_by_stream.keys() {
            if seen.insert(*stm) {
                nums.push(*stm);
            }
        }
        nums.sort_unstable();
        nums
    };
    let mut reported_streams: HashSet<u32> = HashSet::new();
    for stm in objstm_nums {
        if objstm_budget_exhausted {
            break;
        }
        let Some(obj) = objects.get(&stm) else {
            reported_streams.insert(stm);
            push_scan_error(
                &mut errors,
                &mut suppressed_errors,
                format!("object stream {stm} is referenced by the xref but missing"),
            );
            continue;
        };
        let Some(stream) = &obj.stream else {
            reported_streams.insert(stm);
            push_scan_error(
                &mut errors,
                &mut suppressed_errors,
                format!("object stream {stm} has no stream body"),
            );
            continue;
        };
        // Decode under the remaining global budget, not just
        // the per-stream cap, so aggregate expansion is bounded
        // before allocation.
        let remaining = MAX_TOTAL_OBJSTM_DECODED.saturating_sub(objstm_decoded_total);
        if remaining == 0 {
            objstm_budget_exhausted = true;
            break;
        }
        let decoded =
            match decode_stream_strict_capped(&obj.dict, stream, remaining.min(MAX_DECODED_STREAM))
            {
                Ok(d) => d,
                Err(e) => {
                    reported_streams.insert(stm);
                    let over_budget = e.contains("exceeds the");
                    push_scan_error(
                        &mut errors,
                        &mut suppressed_errors,
                        format!("object stream {stm}: {e}"),
                    );
                    if over_budget {
                        objstm_budget_exhausted = true;
                    }
                    continue;
                }
            };
        objstm_decoded_total += decoded.len();
        match parse_object_stream(&obj.dict, &decoded) {
            Ok(contained) => {
                // Cross-check the xref's type-2 claims against
                // the stream header: a mismatch means the file
                // is corrupt, and the header identity wins.
                if let Some(claims) = wanted_by_stream.get(&stm) {
                    for (num, index) in claims {
                        match contained.get(*index as usize) {
                            Some((header_num, _)) if header_num == num => {}
                            Some((header_num, _)) => push_scan_error(
                                &mut errors,
                                &mut suppressed_errors,
                                format!(
                                    "object {num}: xref says object stream {stm} index \
                                     {index}, but that slot holds object {header_num}"
                                ),
                            ),
                            None => push_scan_error(
                                &mut errors,
                                &mut suppressed_errors,
                                format!("object {num}: object stream {stm} has no index {index}"),
                            ),
                        }
                    }
                }
                for (num, body) in contained {
                    if compressed_objects >= MAX_CONTAINED_OBJECTS {
                        objstm_budget_exhausted = true;
                        break;
                    }
                    if !objects.contains_key(&num)
                        && !matches!(entries.get(&num), Some(XrefEntry::Free))
                    {
                        objects.insert(num, split_stream(&body));
                        compressed_objects += 1;
                    }
                }
            }
            Err(e) => {
                reported_streams.insert(stm);
                push_scan_error(
                    &mut errors,
                    &mut suppressed_errors,
                    format!("object stream {stm}: {e}"),
                );
            }
        }
    }
    if objstm_budget_exhausted {
        push_scan_error(
            &mut errors,
            &mut suppressed_errors,
            format!(
                "object-stream expansion stopped at the global budget \
                 ({MAX_TOTAL_OBJSTM_DECODED} decoded bytes / \
                 {MAX_CONTAINED_OBJECTS} contained objects); later \
                 object streams were not expanded"
            ),
        );
    }
    // Type-2 objects whose stream was never expanded above
    // (missing stream object already reported per stream).
    for (num, stm, _) in &compressed_wanted {
        if !objects.contains_key(num) && !reported_streams.contains(stm) {
            push_scan_error(
                &mut errors,
                &mut suppressed_errors,
                format!("object {num}: compressed in object stream {stm} but not recovered"),
            );
        }
    }
    if suppressed_errors > 0 {
        errors.push(format!(
            "({suppressed_errors} further structural errors suppressed)"
        ));
    }

    Parsed {
        objects,
        trailers,
        compressed_objects,
        error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
        linearization,
    }
}

/// `startxref` offsets, last occurrence in the file first.
fn startxref_candidates(data: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = find_bytes(&data[from..], b"startxref") {
        let at = from + rel + "startxref".len();
        let text = latin1(&data[at..data.len().min(at + 32)]);
        if let Some(tok) = text.split_whitespace().next() {
            if let Ok(offset) = tok.parse::<usize>() {
                if offset < data.len() {
                    out.push(offset);
                    // Only the last candidates are ever tried;
                    // a file full of `startxref` tokens must not
                    // materialise millions of offsets first.
                    if out.len() > 16 {
                        out.remove(0);
                    }
                }
            }
        }
        from = at;
    }
    out.reverse();
    out.dedup();
    out.truncate(8);
    out
}

/// Read one xref section (table or stream) plus its `/XRefStm`
/// hybrid companion and `/Prev` chain. Entries already present
/// (from a newer revision) win; trailers accumulate newest
/// first.
///
/// Hybrid merge rule (ISO 32000 §7.5.8.4): inside one
/// revision the `/XRefStm` stream entries win over the
/// classic table, because the table omits compressed objects
/// (or marks them free, `f`) for pre-1.5 readers and only the
/// stream locates them. So this section's entries are buffered, the
/// companion stream is merged into the shared map first
/// (still losing to any newer revision already there), and
/// only then do the buffered table entries fill the gaps.
/// The companion is read as a single section, not a chain:
/// its own `/Prev`, when present, names an older revision and
/// must not shadow this revision's table, so it is followed
/// after the merge, alongside this section's `/Prev`.
///
/// Corrupt hybrid pointers are reported, never silently
/// ignored: a `/XRefStm` that is not a non-negative integer
/// byte offset, points back at its own section (or cycles),
/// points at a classic table instead of a stream (merging it
/// would let stale table entries beat this revision's), or
/// points at anything unreadable yields an error naming
/// `/XRefStm`, while the table entries already read still
/// merge so the plain-scan/object-stream fallback can recover
/// what it can. A companion already read from a newer
/// revision is the one silent case: its entries are merged
/// already, so re-reading it would change nothing.
fn read_xref_chain(
    data: &[u8],
    offset: usize,
    entries: &mut BTreeMap<u32, XrefEntry>,
    trailers: &mut Vec<String>,
    visited: &mut HashSet<usize>,
) -> Result<(), String> {
    if !visited.insert(offset) || visited.len() > 64 {
        return Ok(());
    }
    let mut local: BTreeMap<u32, XrefEntry> = BTreeMap::new();
    let trailer = read_xref_section(data, offset, &mut local)?;
    let mut first_error: Option<String> = None;
    let mut xref_stm = match trailer_offset(&trailer, "XRefStm") {
        Ok(v) => v,
        Err(e) => {
            first_error.get_or_insert(e);
            None
        }
    };
    let prev = match trailer_offset(&trailer, "Prev") {
        Ok(v) => v,
        Err(e) => {
            first_error.get_or_insert(e);
            None
        }
    };
    trailers.push(trailer);
    let mut companion_prev = None;
    // Offsets this section's companion chain has named,
    // starting with the section itself: a `/XRefStm` naming
    // one of them again is a self-pointer/cycle, not the
    // legitimate already-merged-from-a-newer-revision case.
    let mut companion_seen: HashSet<usize> = HashSet::from([offset]);
    while let Some(at) = xref_stm.take() {
        if companion_seen.contains(&at) {
            first_error.get_or_insert(format!(
                "hybrid /XRefStm at byte {at} points back at a section \
                 already in this revision (self-pointer or cycle)"
            ));
            break;
        }
        if visited.contains(&at) || visited.len() > 64 {
            break;
        }
        companion_seen.insert(at);
        visited.insert(at);
        if points_at_xref_table(data, at) {
            first_error.get_or_insert(format!(
                "hybrid /XRefStm at byte {at} points at a classic \
                 cross-reference table, not a cross-reference stream"
            ));
            break;
        }
        match read_xref_section(data, at, entries) {
            Ok(companion) => {
                match trailer_offset(&companion, "XRefStm") {
                    Ok(v) => xref_stm = v,
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
                match trailer_offset(&companion, "Prev") {
                    Ok(v) => companion_prev = companion_prev.or(v),
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
                trailers.push(companion);
            }
            Err(e) => {
                first_error.get_or_insert(format!("hybrid /XRefStm at byte {at}: {e}"));
                break;
            }
        }
    }
    for (num, entry) in local {
        entries.entry(num).or_insert(entry);
    }
    // The per-section cap does not bound a 64-section chain of
    // distinct object numbers; the retained map is capped as a
    // whole (older sections past the cap are refused, newer
    // entries already merged stay usable).
    if entries.len() > MAX_XREF_ENTRIES {
        first_error.get_or_insert("cross-reference chain claims too many entries in total".into());
        return Err(first_error.unwrap());
    }
    for next in [prev, companion_prev].into_iter().flatten() {
        if let Err(e) = read_xref_chain(data, next, entries, trailers, visited) {
            first_error.get_or_insert(e);
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Read a single xref section (table or stream) at `offset`
/// into `entries` (first entry for a number wins) and return
/// its trailer dictionary.
fn read_xref_section(
    data: &[u8],
    offset: usize,
    entries: &mut BTreeMap<u32, XrefEntry>,
) -> Result<String, String> {
    let mut pos = offset;
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= data.len() {
        return Err("cross-reference offset is past the end of the file".into());
    }
    if data[pos..].starts_with(b"xref") {
        read_xref_table(data, pos + 4, entries)
    } else {
        read_xref_stream(data, pos, entries)
    }
}

fn read_xref_table(
    data: &[u8],
    mut pos: usize,
    entries: &mut BTreeMap<u32, XrefEntry>,
) -> Result<String, String> {
    // Object numbers claimed by this section: a duplicate
    // (overlapping subsections) is corrupt, not first-wins.
    // Numbers already in `entries` from a newer revision are
    // the legitimate shadow case and stay silent.
    let mut claimed_here: HashSet<u32> = HashSet::new();
    loop {
        let (tok, next) = next_token(data, pos).ok_or("xref table truncated")?;
        pos = next;
        if tok == "trailer" {
            // Bounded window: latin1-ifying the rest of the
            // file (up to 256 MiB, more after UTF-8 expansion)
            // for one trailer dict is a memory amplifier, and
            // searching unboundedly for `<<` would adopt some
            // later object's dictionary as the trailer when
            // this one is missing.
            const MAX_TRAILER_BYTES: usize = 1024 * 1024;
            let window = &data[pos..data.len().min(pos + MAX_TRAILER_BYTES)];
            let text = latin1(window);
            let dict_at = text
                .find("<<")
                .filter(|&at| text[..at].trim().is_empty())
                .ok_or("xref trailer dictionary missing")?;
            let (dict, _) = extract_balanced_dict(&text[dict_at..])
                .ok_or("xref trailer dictionary unterminated or over the 1 MiB cap")?;
            return Ok(dict.to_string());
        }
        let first: u32 = tok
            .parse()
            .map_err(|_| format!("bad xref section start {tok:?}"))?;
        let (count_tok, next) = next_token(data, pos).ok_or("xref table truncated")?;
        pos = next;
        let count: u32 = count_tok
            .parse()
            .map_err(|_| format!("bad xref section count {count_tok:?}"))?;
        if entries.len().saturating_add(count as usize) > MAX_XREF_ENTRIES {
            return Err("xref table claims too many entries".into());
        }
        if first.checked_add(count).is_none() {
            return Err("xref table section overflows the object-number space".into());
        }
        for i in 0..count {
            let (off_tok, n1) = next_token(data, pos).ok_or("xref entry truncated")?;
            let (_gen_tok, n2) = next_token(data, n1).ok_or("xref entry truncated")?;
            let (kind_tok, n3) = next_token(data, n2).ok_or("xref entry truncated")?;
            pos = n3;
            let entry = match kind_tok.as_str() {
                "n" => off_tok
                    .parse::<usize>()
                    .map(XrefEntry::Normal)
                    .map_err(|_| format!("bad xref offset {off_tok:?}"))?,
                "f" => XrefEntry::Free,
                other => return Err(format!("bad xref entry kind {other:?}")),
            };
            if !claimed_here.insert(first + i) {
                return Err(format!(
                    "xref table lists object {} twice in one section",
                    first + i
                ));
            }
            entries.entry(first + i).or_insert(entry);
        }
    }
}

fn read_xref_stream(
    data: &[u8],
    pos: usize,
    entries: &mut BTreeMap<u32, XrefEntry>,
) -> Result<String, String> {
    let (_num, obj) = parse_indirect_at(data, pos)
        .ok_or_else(|| "startxref does not point at an xref table or stream".to_string())?;
    let stream = obj
        .stream
        .as_ref()
        .ok_or("xref stream object has no stream body")?;
    if !has_type(&obj.dict, "XRef") && find_key(&obj.dict, "/W").is_none() {
        return Err("startxref object is not a cross-reference stream".into());
    }
    let w = dict_int_list(&obj.dict, "W")?.ok_or_else(|| "xref stream missing /W".to_string())?;
    if w.len() != 3 || w.iter().any(|&width| width > 8) {
        return Err(format!("xref stream has invalid /W {w:?}"));
    }
    let entry_len: usize = w.iter().sum();
    if entry_len == 0 {
        return Err("xref stream has zero-width entries".into());
    }
    // /Size is required and must be a plain integer; a
    // fractional/reference/negative spelling is corrupt, not
    // a truncated size to guess entries from.
    let size = match key_value_rest(&obj.dict, "Size") {
        Some(_) => dict_number(&obj.dict, "Size")
            .ok_or_else(|| "xref stream /Size is not a non-negative integer".to_string())?,
        None => return Err("xref stream missing /Size".into()),
    };
    let index = match dict_int_list(&obj.dict, "Index")? {
        Some(list) if list.len() % 2 == 0 && !list.is_empty() => list
            .chunks_exact(2)
            .map(|p| (p[0], p[1]))
            .collect::<Vec<_>>(),
        Some(_) => return Err("xref stream has invalid /Index".into()),
        None => vec![(0, size)],
    };
    // Checked arithmetic throughout: `/Index` counts are
    // producer-controlled usize values, and an unchecked sum
    // or `first + i` panics (debug) / wraps (release) instead
    // of being refused.
    let mut total: usize = 0;
    for (first, count) in &index {
        total = total
            .checked_add(*count)
            .ok_or("xref stream /Index counts overflow")?;
        if first
            .checked_add(*count)
            .is_none_or(|end| end > u32::MAX as usize + 1)
        {
            return Err("xref stream /Index overflows the object-number space".into());
        }
    }
    if total > MAX_XREF_ENTRIES || entries.len().saturating_add(total) > MAX_XREF_ENTRIES {
        return Err("xref stream claims too many entries".into());
    }
    let needed = total
        .checked_mul(entry_len)
        .ok_or("xref stream size overflows")?;
    let decoded =
        decode_stream_strict(&obj.dict, stream).map_err(|e| format!("xref stream: {e}"))?;
    if decoded.len() < needed {
        return Err(format!(
            "xref stream truncated: {} entries of {entry_len} bytes claimed, \
             {} bytes decoded",
            total,
            decoded.len()
        ));
    }
    let field = |bytes: &[u8], width: usize, default: u64| -> u64 {
        if width == 0 {
            return default;
        }
        bytes[..width]
            .iter()
            .fold(0u64, |v, &b| (v << 8) | b as u64)
    };
    let mut claimed_here: HashSet<u32> = HashSet::new();
    let mut at = 0usize;
    for (first, count) in index {
        for i in 0..count {
            let e = &decoded[at..at + entry_len];
            at += entry_len;
            // A zero-width type field defaults to type 1.
            let kind = field(e, w[0], 1);
            let f2 = field(&e[w[0]..], w[1], 0);
            let f3 = field(&e[w[0] + w[1]..], w[2], 0);
            // Field widths may be up to 8 bytes: casting a
            // type-2 stream/index (or a type-1 offset on a
            // 32-bit target) straight to u32/usize would wrap
            // a hostile value onto a different object instead
            // of refusing the entry.
            let entry = match kind {
                0 => XrefEntry::Free,
                1 => XrefEntry::Normal(usize::try_from(f2).map_err(|_| {
                    format!("xref stream offset for object {} is too large", first + i)
                })?),
                2 => XrefEntry::Compressed(
                    u32::try_from(f2).map_err(|_| {
                        format!(
                            "xref stream object-stream number for object {} is too large",
                            first + i
                        )
                    })?,
                    u32::try_from(f3).map_err(|_| {
                        format!("xref stream index for object {} is too large", first + i)
                    })?,
                ),
                other => {
                    return Err(format!(
                        "xref stream entry for object {} has unknown type {other}",
                        first + i
                    ))
                }
            };
            if !claimed_here.insert((first + i) as u32) {
                return Err(format!(
                    "xref stream lists object {} twice in one section",
                    first + i
                ));
            }
            entries.entry((first + i) as u32).or_insert(entry);
        }
    }
    Ok(obj.dict.clone())
}

/// Parse `N G obj ... endobj` at an exact byte offset (the
/// xref type-1 / xref-stream case, where the header need not
/// sit at a line boundary the plain scan would recognise).
fn parse_indirect_at(data: &[u8], offset: usize) -> Option<(u32, Object)> {
    // Xref offsets are producer-controlled and can point past
    // EOF (or near usize::MAX from a wide /W field): refuse,
    // never slice-panic. Found by the hostile-input sweep.
    let (num, body_start) = parse_obj_header(data.get(offset..)?)?;
    let body = data.get(offset.checked_add(body_start)?..)?;
    let end = find_bytes(body, b"endobj")?;
    Some((num, split_stream(&body[..end])))
}

/// Contained objects of a decoded object stream: `/N` header
/// pairs `(num, offset)` in the first `/First` bytes, bodies
/// after that (ISO 32000 §7.5.7). Bodies never contain streams.
fn parse_object_stream(dict: &str, decoded: &[u8]) -> Result<Vec<(u32, Vec<u8>)>, String> {
    let count = dict_number(dict, "N").ok_or("missing /N")?;
    let first = dict_number(dict, "First").ok_or("missing /First")?;
    if first > decoded.len() {
        return Err(format!(
            "/First {first} is past the {} decoded bytes",
            decoded.len()
        ));
    }
    if count > MAX_CONTAINED_OBJECTS {
        // Past the global contained-object budget the stream
        // cannot be retained whole anyway; refuse before
        // reserving per-object vectors sized by /N.
        return Err(format!("/N {count} is implausibly large"));
    }
    let header = latin1(&decoded[..first]);
    let tokens: Vec<&str> = header.split_whitespace().collect();
    if tokens.len() < count * 2 {
        return Err(format!(
            "header holds {} numbers, /N {count} needs {}",
            tokens.len(),
            count * 2
        ));
    }
    let mut pairs: Vec<(u32, usize)> = Vec::with_capacity(count.min(65_536));
    for i in 0..count {
        let num: u32 = tokens[i * 2]
            .parse()
            .map_err(|_| format!("bad object number {:?} in header", tokens[i * 2]))?;
        let off: usize = tokens[i * 2 + 1]
            .parse()
            .map_err(|_| format!("bad offset {:?} in header", tokens[i * 2 + 1]))?;
        if first.checked_add(off).is_none_or(|end| end > decoded.len()) {
            return Err(format!(
                "object {num} offset {off} is past the {} decoded bytes",
                decoded.len()
            ));
        }
        pairs.push((num, off));
    }
    {
        let mut seen = HashSet::new();
        for (num, _) in &pairs {
            if !seen.insert(*num) {
                return Err(format!(
                    "object stream header lists object {num} twice; refusing to guess which body wins"
                ));
            }
        }
    }
    let mut out = Vec::with_capacity(count.min(65_536));
    for (i, (num, off)) in pairs.iter().enumerate() {
        let start = first + off;
        let end = pairs
            .get(i + 1)
            .map(|(_, next_off)| first + next_off)
            .unwrap_or(decoded.len());
        if end < start {
            return Err(format!("object {num} has a backwards offset range"));
        }
        out.push((*num, decoded[start..end].to_vec()));
    }
    Ok(out)
}

/// Trailer dictionaries recovered from raw text (broken-xref
/// fallback): every `trailer << ... >>`, newest (last in file)
/// first.
fn recover_trailers(data: &[u8]) -> Vec<String> {
    // Byte-wise search with a bounded window per candidate:
    // latin1-ifying the whole file first doubles a 256 MiB
    // input, and an unbounded `<<` search after every planted
    // `trailer` token is quadratic.
    const MAX_TRAILER_BYTES: usize = 1024 * 1024;
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = find_bytes(&data[from..], b"trailer") {
        let start = from + rel + "trailer".len();
        let window = &data[start..data.len().min(start + MAX_TRAILER_BYTES)];
        let text = latin1(window);
        if let Some(dict_at) = text.find("<<").filter(|&at| text[..at].trim().is_empty()) {
            if let Some((dict, _)) = extract_balanced_dict(&text[dict_at..]) {
                out.push(dict.to_string());
            }
        }
        from = start;
        // Keep only the newest dictionaries: a file full of
        // `trailer <<>>` tokens must not materialise them all.
        if out.len() > MAX_RECOVERED_TRAILERS {
            out.remove(0);
        }
    }
    out.reverse();
    out
}
/// Whitespace-delimited token at/after `pos` (PDF comments
/// skipped). Returns the token and the offset just past it.
fn next_token(data: &[u8], mut pos: usize) -> Option<(String, usize)> {
    loop {
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < data.len() && data[pos] == b'%' {
            while pos < data.len() && data[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        break;
    }
    if pos >= data.len() {
        return None;
    }
    let start = pos;
    while pos < data.len() && !data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    // Tokens here are xref numbers/kinds; cap the retained
    // text so a megabyte-long token cannot end up whole in an
    // error string (the offset still advances past it).
    Some((latin1(&data[start..pos.min(start + 128)]), pos))
}

/// Integers in `/Key [a b c]` (the `/W` and `/Index` arrays).
/// `Ok(None)` = key absent; a present key whose value is not
/// an array of non-negative integers is an error, never a
/// silent default: `/Index [0 bogus]` falling back to
/// `[0 /Size]` reads xref entries the producer never declared
/// and reports the document complete.
fn dict_int_list(dict: &str, key: &str) -> Result<Option<Vec<usize>>, String> {
    let Some(rest) = key_value_rest(dict, key) else {
        return Ok(None);
    };
    let rest = rest.trim_start();
    let Some(arr) = rest.strip_prefix('[') else {
        return Err(format!("/{key} is not an array of integers"));
    };
    let Some(end) = arr.find(']') else {
        return Err(format!("/{key} array is unterminated"));
    };
    arr[..end]
        .split_whitespace()
        .map(|t| {
            t.parse::<usize>()
                .map_err(|_| format!("/{key} entry {t:?} is not a non-negative integer"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Strict stream decode for xref/object streams and embedded
/// files: FlateDecode (render crate inflate), LZWDecode,
/// ASCIIHexDecode, ASCII85Decode and RunLengthDecode, chained
/// in declared order, with PNG/TIFF predictors after
/// Flate/LZW. An unsupported filter — or corrupt data — is an
/// error the
/// caller reports, never a raw pass-through pretending to be
/// decoded. (Content streams keep the lenient path in
/// [`decode_stream`].)
pub(crate) fn decode_stream_strict(dict: &str, stream: &[u8]) -> Result<Vec<u8>, String> {
    decode_stream_strict_capped(dict, stream, MAX_DECODED_STREAM)
}

pub(crate) fn decode_stream_strict_capped(
    dict: &str,
    stream: &[u8],
    cap: usize,
) -> Result<Vec<u8>, String> {
    let filters = filter_names(dict)?;
    let parms = decode_parms_list(dict)?;
    let over_cap = || format!("decoded stream exceeds the {cap}-byte cap");
    // DecodeParms entries past the filter list have no stage
    // to apply to: misalignment is corruption, and a
    // predictor with no filter must not invent a transform
    // on raw bytes.
    if parms.iter().skip(filters.len()).any(|p| p.is_some()) {
        return Err("/DecodeParms has entries with no matching /Filter stage".into());
    }
    if filters.is_empty() {
        if stream.len() > cap {
            return Err(over_cap());
        }
        return Ok(stream.to_vec());
    }
    if filters.len() > MAX_STREAM_FILTERS {
        return Err(format!(
            "stream declares {} filters (cap {MAX_STREAM_FILTERS})",
            filters.len()
        ));
    }
    let mut data = stream.to_vec();
    for (i, filter) in filters.iter().enumerate() {
        let parm = parms.get(i).and_then(|p| p.as_deref());
        data = decode_one_filter(filter, &data, cap, parm)?;
        if data.len() > cap {
            return Err(over_cap());
        }
    }
    Ok(data)
}

/// Filter-chain cap: real producers chain at most two or three
/// (e.g. ASCII85 + Flate); a longer declared chain is a CPU
/// amplification attempt, refused before any decoding.
const MAX_STREAM_FILTERS: usize = 8;

/// True for filters [`decode_one_filter`] actually decodes
/// (ISO 32000 §7.4, incl. the inline-image abbreviations).
/// Image-only filters (DCT/JPX/CCITT/JBIG2) are deliberately
/// absent: their bytes are not text/object data and decoding
/// them here would invent content.
fn filter_supported(name: &str) -> bool {
    matches!(
        name,
        "FlateDecode"
            | "Fl"
            | "LZWDecode"
            | "LZW"
            | "ASCIIHexDecode"
            | "AHx"
            | "ASCII85Decode"
            | "A85"
            | "RunLengthDecode"
            | "RL"
    )
}

/// Decode one filter stage, output capped at `cap` bytes.
/// Predictor parameters apply after Flate/LZW (the only
/// filters §7.4.4.3 defines them for); `EarlyChange` is read
/// from the same parameter dict for LZW.
fn decode_one_filter(
    filter: &str,
    data: &[u8],
    cap: usize,
    parm: Option<&str>,
) -> Result<Vec<u8>, String> {
    let over_cap = || format!("decoded stream exceeds the {cap}-byte cap");
    let mut out = match filter {
        "FlateDecode" | "Fl" => match render::image::inflate_zlib_limited(data, cap) {
            Ok(d) => d,
            Err(e) if format!("{e:?}").contains("exceeds limit") => {
                return Err(over_cap());
            }
            Err(_) => {
                // Some producers emit raw DEFLATE without the
                // zlib wrapper; the render crate accepts that
                // too (behind a synthesized header).
                match render::image::inflate_zlib_limited(&[&[0x78, 0x9c], data].concat(), cap) {
                    Ok(d) => d,
                    Err(e) if format!("{e:?}").contains("exceeds limit") => {
                        return Err(over_cap());
                    }
                    Err(e) => return Err(format!("FlateDecode failed ({e:?})")),
                }
            }
        },
        "LZWDecode" | "LZW" => {
            let early_change = parm
                .and_then(|p| dict_number(p, "EarlyChange"))
                .unwrap_or(1);
            if early_change > 1 {
                return Err(format!(
                    "LZWDecode EarlyChange {early_change} is not 0 or 1"
                ));
            }
            lzw_decode(data, cap, early_change == 1)?
        }
        "ASCIIHexDecode" | "AHx" => ascii_hex_decode(data, cap)?,
        "ASCII85Decode" | "A85" => ascii85_decode(data, cap)?,
        "RunLengthDecode" | "RL" => run_length_decode(data, cap)?,
        other => return Err(format!("unsupported stream filter /{other}")),
    };
    if matches!(filter, "FlateDecode" | "Fl" | "LZWDecode" | "LZW") {
        if let Some(parm) = parm {
            out = apply_predictor(out, parm)?;
            if out.len() > cap {
                return Err(over_cap());
            }
        }
    } else if let Some(parm) = parm {
        // Predictors are defined only after Flate/LZW
        // (§7.4.4.3); one declared on another filter would
        // otherwise be silently dropped, passing transformed
        // bytes off as the decoded stream.
        if key_value_rest(parm, "Predictor").is_some() && dict_number(parm, "Predictor") != Some(1)
        {
            return Err(format!(
                "/Predictor declared on /{filter}, which has no predictor stage"
            ));
        }
    }
    Ok(out)
}

/// ASCIIHexDecode (§7.4.2): hex digits, whitespace ignored,
/// `>` ends the data, an odd final nibble is padded with 0.
/// Any other byte is corruption, reported — not skipped, so a
/// mislabeled binary stream cannot silently decode to a
/// shorter plausible-looking prefix.
fn ascii_hex_decode(data: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((data.len() / 2).min(cap));
    let mut hi: Option<u8> = None;
    for &b in data {
        match b {
            b'>' => break,
            b if b.is_ascii_whitespace() => {}
            b if b.is_ascii_hexdigit() => {
                let v = (b as char).to_digit(16).unwrap() as u8;
                match hi.take() {
                    None => hi = Some(v),
                    Some(h) => {
                        if out.len() >= cap {
                            return Err(format!("decoded stream exceeds the {cap}-byte cap"));
                        }
                        out.push(h * 16 + v);
                    }
                }
            }
            _ => return Err(format!("ASCIIHexDecode: byte 0x{b:02x} is not a hex digit")),
        }
    }
    if let Some(h) = hi {
        if out.len() >= cap {
            return Err(format!("decoded stream exceeds the {cap}-byte cap"));
        }
        out.push(h * 16);
    }
    Ok(out)
}

/// ASCII85Decode (§7.4.3): groups of five `!`..=`u` chars to
/// four bytes, `z` for four zero bytes, optional `<~`/`~>`
/// framing, a final partial group of 2-4 chars padded with
/// `u`. Overflow past u32 and out-of-range chars are errors.
fn ascii85_decode(data: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut body = data;
    // Optional Adobe framing; whitespace may precede it.
    let trimmed = {
        let mut s = body;
        while s.first().is_some_and(|b| b.is_ascii_whitespace()) {
            s = &s[1..];
        }
        s
    };
    if trimmed.starts_with(b"<~") {
        body = &trimmed[2..];
    }
    let mut out = Vec::with_capacity((body.len() * 4 / 5).min(cap));
    let mut group: [u8; 5] = [0; 5];
    let mut group_len = 0usize;
    let push = |out: &mut Vec<u8>, bytes: &[u8]| -> Result<(), String> {
        if out.len() + bytes.len() > cap {
            return Err(format!("decoded stream exceeds the {cap}-byte cap"));
        }
        out.extend_from_slice(bytes);
        Ok(())
    };
    let mut i = 0;
    while i < body.len() {
        let b = body[i];
        i += 1;
        match b {
            b if b.is_ascii_whitespace() => {}
            b'~' => {
                // `~>` ends the data; a lone `~` is corruption.
                if body.get(i) == Some(&b'>') {
                    break;
                }
                return Err("ASCII85Decode: '~' not followed by '>'".into());
            }
            b'z' if group_len == 0 => push(&mut out, &[0, 0, 0, 0])?,
            b'!'..=b'u' => {
                group[group_len] = b - b'!';
                group_len += 1;
                if group_len == 5 {
                    let value = group.iter().fold(0u64, |acc, &d| acc * 85 + d as u64);
                    if value > u32::MAX as u64 {
                        return Err("ASCII85Decode: group value overflows 32 bits".into());
                    }
                    push(&mut out, &(value as u32).to_be_bytes())?;
                    group_len = 0;
                }
            }
            _ => {
                return Err(format!(
                    "ASCII85Decode: byte 0x{b:02x} is outside '!'..='u'"
                ))
            }
        }
    }
    if group_len == 1 {
        return Err("ASCII85Decode: final group of one character".into());
    }
    if group_len > 1 {
        for slot in &mut group[group_len..] {
            *slot = 84; // pad with 'u'
        }
        let value = group.iter().fold(0u64, |acc, &d| acc * 85 + d as u64);
        if value > u32::MAX as u64 {
            return Err("ASCII85Decode: final group value overflows 32 bits".into());
        }
        push(&mut out, &(value as u32).to_be_bytes()[..group_len - 1])?;
    }
    Ok(out)
}

/// RunLengthDecode (§7.4.5): length byte 0-127 copies that
/// many + 1 literal bytes, 129-255 repeats the next byte
/// 257-length times, 128 is end-of-data. Truncated runs are
/// errors, never short reads.
fn run_length_decode(data: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let len = data[i];
        i += 1;
        match len {
            128 => break,
            0..=127 => {
                let n = len as usize + 1;
                if i + n > data.len() {
                    return Err("RunLengthDecode: literal run past end of stream".into());
                }
                if out.len() + n > cap {
                    return Err(format!("decoded stream exceeds the {cap}-byte cap"));
                }
                out.extend_from_slice(&data[i..i + n]);
                i += n;
            }
            _ => {
                let n = 257 - len as usize;
                let Some(&byte) = data.get(i) else {
                    return Err("RunLengthDecode: repeat run missing its byte".into());
                };
                i += 1;
                if out.len() + n > cap {
                    return Err(format!("decoded stream exceeds the {cap}-byte cap"));
                }
                out.resize(out.len() + n, byte);
            }
        }
    }
    Ok(out)
}

/// LZWDecode (§7.4.4): MSB-first variable-width codes, 256 =
/// clear table, 257 = end of data, dictionary codes from 258,
/// width growing 9 -> 12 bits. `early_change` selects whether
/// the width grows one code early (the PDF default) or at the
/// TIFF boundary. Output is capped; a code past the dictionary
/// (other than the KwKwK next-code case) is corruption.
fn lzw_decode(data: &[u8], cap: usize, early_change: bool) -> Result<Vec<u8>, String> {
    const CLEAR: u32 = 256;
    const EOD: u32 = 257;
    // Dictionary as (prefix code, trailing byte); codes
    // 0..=255 are single bytes, 256/257 are control codes.
    let mut table: Vec<(u32, u8)> = Vec::with_capacity(4096);
    let reset = |table: &mut Vec<(u32, u8)>| {
        table.clear();
        for b in 0..256u32 {
            table.push((u32::MAX, b as u8));
        }
        table.push((u32::MAX, 0)); // CLEAR
        table.push((u32::MAX, 0)); // EOD
    };
    reset(&mut table);
    let mut out: Vec<u8> = Vec::new();
    let mut bit_pos = 0usize;
    let total_bits = data.len() * 8;
    let mut prev: Option<u32> = None;
    // Reused expansion stack (a 12-bit dictionary string can
    // be up to ~4096 bytes; bounded by the table size).
    let mut stack: Vec<u8> = Vec::new();
    loop {
        // Width: smallest w in 9..=12 whose code space holds
        // the next dictionary code, grown one code early when
        // EarlyChange=1 (grow when next code reaches 2^w - 1
        // instead of 2^w).
        let next_code = table.len() as u32;
        let limit = if early_change { 1 } else { 0 };
        let mut width = 9u32;
        while width < 12 && next_code + limit >= (1u32 << width) {
            width += 1;
        }
        if bit_pos + width as usize > total_bits {
            // Running out of bits without EOD: some producers
            // truncate the final padding; accept only when
            // nothing but zero padding bits remain.
            let remaining = total_bits - bit_pos;
            let mut pad = 0u32;
            for k in 0..remaining {
                let byte = data[(bit_pos + k) / 8];
                pad = (pad << 1) | ((byte >> (7 - (bit_pos + k) % 8)) & 1) as u32;
            }
            if pad == 0 && prev.is_some() {
                return Ok(out);
            }
            return Err("LZWDecode: stream ends without end-of-data code".into());
        }
        let mut code = 0u32;
        for k in 0..width as usize {
            let byte = data[(bit_pos + k) / 8];
            code = (code << 1) | ((byte >> (7 - (bit_pos + k) % 8)) & 1) as u32;
        }
        bit_pos += width as usize;
        if code == CLEAR {
            reset(&mut table);
            prev = None;
            continue;
        }
        if code == EOD {
            return Ok(out);
        }
        let Some(prev_code) = prev else {
            if code > 255 {
                return Err(format!(
                    "LZWDecode: first code {code} is not a literal byte"
                ));
            }
            if out.len() >= cap {
                return Err(format!("decoded stream exceeds the {cap}-byte cap"));
            }
            out.push(code as u8);
            prev = Some(code);
            continue;
        };
        // Expand `code` (or the KwKwK case code == next_code,
        // whose string is prev's string + its first byte).
        stack.clear();
        let first_byte: u8;
        if code < next_code {
            let mut c = code;
            loop {
                let (prefix, byte) = table[c as usize];
                stack.push(byte);
                if prefix == u32::MAX {
                    first_byte = byte;
                    break;
                }
                c = prefix;
                if stack.len() > 8192 {
                    return Err("LZWDecode: dictionary string too long".into());
                }
            }
        } else if code == next_code {
            let mut c = prev_code;
            loop {
                let (prefix, byte) = table[c as usize];
                stack.push(byte);
                if prefix == u32::MAX {
                    first_byte = byte;
                    break;
                }
                c = prefix;
                if stack.len() > 8192 {
                    return Err("LZWDecode: dictionary string too long".into());
                }
            }
            // KwKwK: output is prev string + its first byte;
            // in stack (reverse) order the extra byte goes
            // first.
            stack.insert(0, first_byte);
        } else {
            return Err(format!(
                "LZWDecode: code {code} past dictionary size {next_code}"
            ));
        }
        if out.len() + stack.len() > cap {
            return Err(format!("decoded stream exceeds the {cap}-byte cap"));
        }
        out.extend(stack.iter().rev());
        if table.len() < 4096 {
            table.push((prev_code, first_byte));
        }
        prev = Some(code);
    }
}

/// `/Filter /Name` or `/Filter [/A /B]` names, in order,
/// `#xx` escapes decoded. `Ok(vec![])` only when `/Filter` is
/// absent: a present filter this layer cannot read as names
/// (an indirect reference, a string, a number) is an error,
/// never "no filter" -- treating `/Filter 9 0 R` as unfiltered
/// passes ciphertext/compressed bytes through as if decoded.
fn filter_names(dict: &str) -> Result<Vec<String>, String> {
    let Some(rest) = key_value_rest(dict, "Filter") else {
        return Ok(Vec::new());
    };
    let rest = rest.trim_start();
    if let Some(arr) = rest.strip_prefix('[') {
        let Some(end) = arr.find(']') else {
            return Err("/Filter array is unterminated".into());
        };
        // Names are delimiter-separated, not necessarily
        // whitespace-separated: [/ASCIIHexDecode/RunLengthDecode]
        // is two names.
        let body = &arr[..end];
        let bytes = body.as_bytes();
        let mut names = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b if b.is_ascii_whitespace() => i += 1,
                b'%' => {
                    while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                        i += 1;
                    }
                }
                b'/' => {
                    let start = i + 1;
                    i = start;
                    while i < bytes.len() && !is_name_delimiter(bytes[i]) {
                        i += 1;
                    }
                    if i == start {
                        return Err("/Filter array entry is an empty name".into());
                    }
                    names.push(unescape_name(&body[start..i]));
                }
                _ => {
                    return Err("/Filter array entry is not a filter name".into());
                }
            }
        }
        return Ok(names);
    }
    match rest.strip_prefix('/') {
        Some(name) => {
            let token: String = name
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && !matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')')
                })
                .collect();
            if token.is_empty() {
                return Err("/Filter name is empty".into());
            }
            Ok(vec![unescape_name(&token)])
        }
        None => Err("/Filter value is not a name or name array                      (indirect filter references are not resolved here)"
            .into()),
    }
}

/// `/DecodeParms` (or `/DP`) as a per-filter list: a single
/// dict, `null`, or an array of dict/`null` entries aligned
/// with the `/Filter` array. A present-but-unreadable value
/// (indirect reference, string, number) is an error: silently
/// ignoring it drops the predictor and decodes garbage as if
/// it were the stream. `null` is the producer spelling of
/// "no parameters" for that stage.
fn decode_parms_list(dict: &str) -> Result<Vec<Option<String>>, String> {
    for key in ["DecodeParms", "DP"] {
        let Some(rest) = key_value_rest(dict, key) else {
            continue;
        };
        let rest = rest.trim_start();
        if let Some(array) = rest.strip_prefix('[') {
            let mut out = Vec::new();
            let mut rest = array.trim_start();
            loop {
                if rest.starts_with(']') {
                    return Ok(out);
                }
                if out.len() > MAX_STREAM_FILTERS {
                    return Err(format!(
                        "/{key} array has more than {MAX_STREAM_FILTERS} entries"
                    ));
                }
                if rest.starts_with("<<") {
                    let Some((text, used)) = extract_balanced_dict(rest) else {
                        return Err(format!("/{key} dictionary is unterminated"));
                    };
                    out.push(Some(text.to_string()));
                    rest = rest[used..].trim_start();
                } else if rest.starts_with("null")
                    && rest[4..]
                        .chars()
                        .next()
                        .is_none_or(|c| c.is_ascii_whitespace() || c == ']')
                {
                    out.push(None);
                    rest = rest[4..].trim_start();
                } else {
                    return Err(format!(
                        "/{key} array entry is not a dictionary or null \
                         (indirect decode parameters are not resolved here)"
                    ));
                }
            }
        }
        if rest.starts_with("<<") {
            return match extract_balanced_dict(rest) {
                Some((text, _)) => Ok(vec![Some(text.to_string())]),
                None => Err(format!("/{key} dictionary is unterminated")),
            };
        }
        if rest.starts_with("null")
            && rest[4..]
                .chars()
                .next()
                .is_none_or(|c| c.is_ascii_whitespace() || matches!(c, '/' | '>' | ']'))
        {
            return Ok(vec![None]);
        }
        return Err(format!(
            "/{key} value is not a dictionary \
             (indirect decode parameters are not resolved here)"
        ));
    }
    Ok(Vec::new())
}

/// PNG/TIFF predictors (ISO 32000 §7.4.4.3): xref streams from
/// real producers commonly use predictor 12 with `/Columns`
/// equal to the entry length.
fn apply_predictor(data: Vec<u8>, parms: &str) -> Result<Vec<u8>, String> {
    // A present-but-unreadable parameter (negative, fraction,
    // indirect reference) is corruption: defaulting it to
    // "no predictor" / 1 column decodes garbage as the stream.
    let parm_number = |key: &str, default: usize| -> Result<usize, String> {
        if key_value_rest(parms, key).is_none() {
            return Ok(default);
        }
        dict_number(parms, key).ok_or_else(|| format!("/{key} is not a non-negative integer"))
    };
    let predictor = parm_number("Predictor", 1)?;
    if predictor == 1 {
        return Ok(data);
    }
    if predictor != 2 && !(10..=15).contains(&predictor) {
        return Err(format!("unknown predictor {predictor}"));
    }
    let columns = parm_number("Columns", 1)?;
    let colors = parm_number("Colors", 1)?;
    let bpc = parm_number("BitsPerComponent", 8)?;
    if columns == 0 {
        return Err("/Columns is zero".into());
    }
    if colors == 0 || colors > 64 {
        return Err(format!("/Colors {colors} is out of range"));
    }
    if !matches!(bpc, 1 | 2 | 4 | 8 | 16) {
        return Err(format!("/BitsPerComponent {bpc} is not 1/2/4/8/16"));
    }
    if data.is_empty() {
        // Zero rows decode to zero bytes whatever the row
        // width claims.
        return Ok(data);
    }
    // Hostile /Columns etc. must not overflow the row-size
    // arithmetic (panic in debug, wrap in release) or make
    // the PNG branch allocate a `prev` row far larger than
    // the decoded data itself.
    let row_bits = columns
        .checked_mul(colors)
        .and_then(|n| n.checked_mul(bpc))
        .ok_or_else(|| "predictor row size overflow".to_string())?;
    let row_bytes = row_bits.div_ceil(8);
    if row_bytes > data.len() {
        return Err(format!(
            "predictor row of {row_bytes} bytes exceeds {} decoded bytes",
            data.len()
        ));
    }
    let bpp = colors
        .checked_mul(bpc)
        .map(|n| n.div_ceil(8).max(1))
        .ok_or_else(|| "predictor row size overflow".to_string())?;
    if predictor == 2 {
        // TIFF horizontal differencing.
        if bpc != 8 {
            return Err(format!("TIFF predictor with {bpc} bits per component"));
        }
        if !data.len().is_multiple_of(row_bytes) {
            return Err(format!(
                "TIFF predictor rows of {row_bytes} bytes do not divide {} decoded bytes",
                data.len()
            ));
        }
        let mut out = data;
        for row in out.chunks_mut(row_bytes) {
            for i in bpp..row.len() {
                row[i] = row[i].wrapping_add(row[i - bpp]);
            }
        }
        return Ok(out);
    }
    // PNG: each row is prefixed with a filter-type byte.
    if !data.len().is_multiple_of(row_bytes + 1) {
        return Err(format!(
            "predictor rows of {row_bytes} bytes do not divide {} decoded bytes",
            data.len()
        ));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = vec![0u8; row_bytes];
    for chunk in data.chunks_exact(row_bytes + 1) {
        let (filter, row) = chunk.split_first().unwrap();
        let mut row = row.to_vec();
        match filter {
            0 => {}
            1 => {
                for i in bpp..row_bytes {
                    row[i] = row[i].wrapping_add(row[i - bpp]);
                }
            }
            2 => {
                for i in 0..row_bytes {
                    row[i] = row[i].wrapping_add(prev[i]);
                }
            }
            3 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { row[i - bpp] as u16 } else { 0 };
                    row[i] = row[i].wrapping_add(((left + prev[i] as u16) / 2) as u8);
                }
            }
            4 => {
                for i in 0..row_bytes {
                    let a = if i >= bpp { row[i - bpp] as i32 } else { 0 };
                    let b = prev[i] as i32;
                    let c = if i >= bpp { prev[i - bpp] as i32 } else { 0 };
                    let p = a + b - c;
                    let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
                    let pred = if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    };
                    row[i] = row[i].wrapping_add(pred as u8);
                }
            }
            other => return Err(format!("unknown PNG row filter {other}")),
        }
        out.extend_from_slice(&row);
        prev = row;
    }
    Ok(out)
}

// ---------------------------------------------------------- dict access

/// Name-token delimiters (ISO 32000 \u{a7}7.2.2): whitespace
/// plus the delimiter characters that end a name.
fn is_name_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

/// Walk the name tokens of dictionary text, skipping literal
/// strings, hex strings and comments (a `/Key` mentioned
/// inside a string is content, not a key). Calls `f` with
/// (token start, token end, unescaped name) for each `/Name`;
/// stops and returns the position when `f` returns true.
fn scan_name_tokens(dict: &str, mut f: impl FnMut(usize, usize, &str) -> bool) -> Option<usize> {
    let bytes = dict.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let (_, used) = read_literal(bytes, i + 1);
                i += 1 + used;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                i = (i + 1).min(bytes.len());
            }
            b'%' => {
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            b'/' => {
                let start = i;
                i += 1;
                let name_start = i;
                while i < bytes.len() && !is_name_delimiter(bytes[i]) {
                    i += 1;
                }
                if i > name_start {
                    let name = unescape_name(&dict[name_start..i]);
                    if f(start, i, &name) {
                        return Some(start);
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// True when dictionary text carries the name token `/name`
/// (any `#xx` spelling) outside strings/comments. This is the
/// signature/encryption detection primitive: a raw substring
/// search both misses escaped spellings (`/Byte#52ange`) and
/// fires on string content that merely mentions the name.
pub(crate) fn has_name_token(dict: &str, name: &str) -> bool {
    scan_name_tokens(dict, |_, _, token| token == name).is_some()
}

/// Byte span of `/Key` as a whole name token, `#xx` escapes
/// included (`/Pag#65s` is `/Pages`): (token start, token end).
/// Callers must slice values from the token end, never from
/// `start + key.len()`, which lands inside an escaped token.
pub(crate) fn find_key_span(dict: &str, key: &str) -> Option<(usize, usize)> {
    let want = key.strip_prefix('/').unwrap_or(key);
    let mut span = None;
    scan_name_tokens(dict, |start, end, token| {
        if token == want {
            span = Some((start, end));
            true
        } else {
            false
        }
    });
    span
}

/// Byte offset of `/Key` as a whole name token.
pub(crate) fn find_key(dict: &str, key: &str) -> Option<usize> {
    find_key_span(dict, key).map(|(start, _)| start)
}

/// Text after the `/key` name token (value side), when present.
pub(crate) fn key_value_rest<'a>(dict: &'a str, key: &str) -> Option<&'a str> {
    let (_, end) = find_key_span(dict, &format!("/{key}"))?;
    Some(&dict[end..])
}

/// `/Type` value is exactly `/name` (any `#xx` spelling):
/// `/Type /CatalogEvil` is not a catalog and `/Type /ObjStmEvil`
/// is not an object stream, however the prefix reads.
pub(crate) fn has_type(dict: &str, name: &str) -> bool {
    dict_name(dict, "Type").as_deref() == Some(name)
}

/// `N G R` at the start of `s` -> N. The `R` need not be
/// whitespace-delimited: real producers (LibreOffice) write
/// `61 0 R/Last` and `/Contents 2 0 R>>`, where a delimiter
/// directly follows the keyword (ISO 32000 §7.2.2).
pub(crate) fn parse_ref(s: &str) -> Option<u32> {
    parse_ref_len(s).map(|(num, _)| num)
}

/// [`parse_ref`] plus bytes consumed, for scanning ref arrays.
fn parse_ref_len(s: &str) -> Option<(u32, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let number = |i: &mut usize| -> Option<u32> {
        while bytes.get(*i).is_some_and(|b| b.is_ascii_whitespace()) {
            *i += 1;
        }
        let start = *i;
        while bytes.get(*i).is_some_and(|b| b.is_ascii_digit()) {
            *i += 1;
        }
        if *i == start {
            return None;
        }
        s[start..*i].parse().ok()
    };
    let num = number(&mut i)?;
    // Object and generation numbers are separate tokens.
    if !bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let _gen = number(&mut i)?;
    if !bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
        return None;
    }
    while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
        i += 1;
    }
    if bytes.get(i) != Some(&b'R') {
        return None;
    }
    i += 1;
    match bytes.get(i) {
        None => Some((num, i)),
        Some(b)
            if b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'/' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'%'
                ) =>
        {
            Some((num, i))
        }
        _ => None,
    }
}

fn dict_ref(dict: &str, key: &str) -> Option<u32> {
    parse_ref(key_value_rest(dict, key)?.trim_start())
}

/// All refs inside `/Key [N G R M G R ...]`.
fn dict_ref_list(dict: &str, key: &str) -> Vec<u32> {
    let Some(rest) = key_value_rest(dict, key) else {
        return Vec::new();
    };
    let rest = rest.trim_start();
    let Some(arr) = rest.strip_prefix('[') else {
        return Vec::new();
    };
    let end = arr.find(']').unwrap_or(arr.len());
    let arr = &arr[..end];
    let bytes = arr.as_bytes();
    let mut refs = Vec::new();
    let mut i = 0;
    // Cap retained refs (page Kids at the scanned-page cap
    // is the largest legitimate list); a flooded array must
    // not materialise millions of refs first.
    while i < bytes.len() && refs.len() < 100_000 {
        // Refs may butt against the next token (`1 0 R/XYZ`),
        // so scan for the pattern instead of splitting on
        // whitespace.
        if bytes[i].is_ascii_digit()
            && (i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'[')
        {
            if let Some((num, used)) = parse_ref_len(&arr[i..]) {
                refs.push(num);
                i += used;
                continue;
            }
        }
        i += 1;
    }
    refs
}

/// Plain non-negative integer value for `/Key`, or `None`
/// when absent *or* not exactly that: `/N 1.9` is not 1,
/// `/N 5 0 R` is a reference (not the count 5), `/N -3` and
/// `/N 12abc` are corrupt. Callers that must distinguish
/// absent from corrupt check `key_value_rest` first.
pub(crate) fn dict_number(dict: &str, key: &str) -> Option<usize> {
    let rest = key_value_rest(dict, key)?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    // The token must end at a delimiter: a fraction point, a
    // letter, or a following `gen R` makes it not this number.
    let after = &rest[digits.len()..];
    match after.chars().next() {
        None => {}
        Some(c) if c.is_whitespace() || matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')') => {
            if parse_ref(rest).is_some() {
                return None;
            }
        }
        Some(_) => return None,
    }
    digits.parse().ok()
}

/// Trailer byte-offset value (`/Prev`, `/XRefStm`): `Ok(None)`
/// when the key is absent, an error when it is present but is
/// not a plain non-negative integer — negative, fractional, a
/// name/string, or an indirect reference (`12 0 R`) are all
/// corrupt here, and silently treating them as absent would
/// drop a revision (or the whole hybrid companion) without
/// saying so.
fn trailer_offset(dict: &str, key: &str) -> Result<Option<usize>, String> {
    let Some(rest) = key_value_rest(dict, key) else {
        return Ok(None);
    };
    let rest = rest.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let after = rest[digits.len()..].trim_start();
    // `12 0 R` is a reference, not the offset 12; `12.5` is not
    // the offset 12 either.
    let reference = {
        let mut parts = after.split_whitespace();
        matches!(
            (parts.next(), parts.next()),
            (Some(gen), Some("R")) if gen.chars().all(|c| c.is_ascii_digit())
        )
    };
    if digits.is_empty() || after.starts_with('.') || reference {
        return Err(format!(
            "trailer /{key} is not a non-negative integer byte offset"
        ));
    }
    digits
        .parse()
        .map(Some)
        .map_err(|_| format!("trailer /{key} byte offset is out of range"))
}

/// True when `offset` lands on a classic `xref` table keyword
/// (after whitespace). A hybrid `/XRefStm` must name a stream;
/// see [`read_xref_chain`].
fn points_at_xref_table(data: &[u8], offset: usize) -> bool {
    let mut pos = offset;
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    data[pos.min(data.len())..].starts_with(b"xref")
}

/// String value for `/Key (literal)` or `/Key <hex>`.
fn dict_string(dict: &str, key: &str) -> Option<String> {
    // Every caller is metadata (Info fields, outline titles,
    // attachment names/descriptions): cap the retained string
    // so a multi-megabyte /Title cannot ride into the UI,
    // recent-files JSON and audit details.
    dict_string_uncapped(dict, key).map(|s| s.chars().take(8192).collect())
}

fn dict_string_uncapped(dict: &str, key: &str) -> Option<String> {
    let rest = key_value_rest(dict, key)?.trim_start();
    if let Some(stripped) = rest.strip_prefix('(') {
        // Find the literal's end by byte scan first (parens and
        // escapes are ASCII, so UTF-8 content cannot fake a
        // delimiter), then map only the literal's own chars
        // back to latin-1 bytes. Collecting the whole rest of
        // the dict per string made large dicts quadratic.
        let (_, used) = read_literal(stripped.as_bytes(), 0);
        let literal = &stripped[..used.min(stripped.len())];
        let raw: Vec<u8> = literal.chars().map(|c| c as u32 as u8).collect();
        let (bytes, _) = read_literal(&raw, 0);
        Some(decode_pdf_string(&bytes))
    } else if rest.starts_with('<') && !rest.starts_with("<<") {
        let end = rest.find('>')?;
        Some(decode_pdf_string(&decode_hex(&rest[1..end])))
    } else {
        None
    }
}

/// `/Key N G R` from the trailer chain, newest trailer first
/// (xref-stream dictionaries are trailers too, so /Root and
/// /Info resolve for compressed files exactly like plain ones).
fn trailer_ref(trailers: &[String], key: &str) -> Option<u32> {
    trailers.iter().find_map(|t| dict_ref(t, key))
}

// ---------------------------------------------------------- strings

/// Read a PDF literal string body (after the opening paren).
/// Returns decoded bytes and bytes consumed including ')'.
pub(crate) fn read_literal(bytes: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'(' => out.push(b'('),
                    b')' => out.push(b')'),
                    b'\\' => out.push(b'\\'),
                    b'\n' => {}
                    b'\r' => {
                        if bytes.get(i + 1) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    d @ b'0'..=b'7' => {
                        let mut val = (d - b'0') as u32;
                        for _ in 0..2 {
                            match bytes.get(i + 1) {
                                Some(n @ b'0'..=b'7') => {
                                    val = val * 8 + (n - b'0') as u32;
                                    i += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push(val as u8);
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            b'(' => {
                depth += 1;
                out.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    break;
                }
                out.push(b')');
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    (out, i - start)
}

fn decode_hex(hex: &str) -> Vec<u8> {
    decode_hex_bytes(hex.as_bytes())
}

pub(crate) fn decode_hex_bytes(hex: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .iter()
        .copied()
        .filter(|b| b.is_ascii_hexdigit())
        .collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < digits.len() {
        let hi = (digits[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = if i + 1 < digits.len() {
            (digits[i + 1] as char).to_digit(16).unwrap_or(0) as u8
        } else {
            0
        };
        out.push(hi * 16 + lo);
        i += 2;
    }
    out
}

/// PDFDocEncoding/WinAnsi approximation: UTF-16BE when BOM'd,
/// otherwise byte-per-char with the common WinAnsi punctuation
/// range mapped. Good enough for titles and search text.
pub fn decode_pdf_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    bytes
        .iter()
        .map(|&b| match b {
            0x91 => '\u{2018}',
            0x92 => '\u{2019}',
            0x93 => '\u{201c}',
            0x94 => '\u{201d}',
            0x96 => '\u{2013}',
            0x97 => '\u{2014}',
            _ => b as char,
        })
        .collect()
}

// ---------------------------------------------------------- page text

fn page_text_and_runs(
    page_num: u32,
    page: &Object,
    objects: &HashMap<u32, Object>,
    optional_content: &crate::optional_content::OptionalContent,
) -> (String, Vec<crate::extract::TextRun>, bool) {
    let mut refs = dict_ref_list(&page.dict, "Contents");
    if refs.is_empty() {
        if let Some(r) = dict_ref(&page.dict, "Contents") {
            refs.push(r);
        }
    }
    // A Contents array is one logical stream: concatenate before
    // extracting so font state (Tf) carries across the pieces.
    let mut content = Vec::new();
    let mut truncated = false;
    for r in refs {
        if content.len() >= MAX_DECODED_STREAM {
            truncated = true;
            break;
        }
        if let Some(obj) = objects.get(&r) {
            if let Some(stream) = &obj.stream {
                // Each piece is individually capped; the
                // concatenation is capped too, so a Contents
                // array of many large streams stays bounded.
                let piece = decode_stream(obj, stream);
                let room = MAX_DECODED_STREAM - content.len();
                if piece.len() > room {
                    truncated = true;
                }
                content.extend_from_slice(&piece[..piece.len().min(room)]);
                content.push(b'\n');
            }
        }
    }
    let resources = page_resources(page_num, page, objects, optional_content);
    let mut out = String::new();
    let mut budget = MAX_FORM_EXPANSION_BYTES;
    extract_content(
        &content,
        &resources,
        &resources,
        objects,
        optional_content,
        0,
        &mut Vec::new(),
        &mut budget,
        None,
        &mut out,
        &mut truncated,
    );
    // Layout runs over the same content/resources, entering
    // Form XObjects through the same resolution the flat text
    // uses. Resource names are scoped to the executing stream:
    // inside form F they resolve against F's resources plus the
    // page's (`for_form`), never an enclosing form's.
    let page_res = resources.clone();
    let mut resolve = |enclosing: Option<u32>, name: &str| {
        let scope = match enclosing {
            None => page_res.clone(),
            Some(id) => page_res.for_form(&objects.get(&id)?.dict, objects, optional_content),
        };
        let (num, dict, decoded) = resolve_form(name, &scope, objects)?;
        let form_resources = page_res.for_form(&dict, objects, optional_content);
        let hidden = !optional_content
            .visibility_of_dict_oc_entry(&dict, &|n| objects.get(&n).map(|o| o.dict.clone()));
        Some(crate::extract::ResolvedForm {
            id: num,
            content: decoded,
            fonts: form_resources.fonts,
            matrix: form_matrix(&dict, objects),
            properties: form_resources.properties,
            hidden,
        })
    };
    let (runs, runs_truncated) = crate::extract::extract_runs_with_optional_content_capped(
        &content,
        &resources.fonts,
        &resources.properties,
        &mut resolve,
        &mut |dict| {
            optional_content.visibility_of_property_dict_text(dict, &|n| {
                objects.get(&n).map(|o| o.dict.clone())
            })
        },
    );
    (out.trim().to_string(), runs, truncated || runs_truncated)
}

/// A form's `/Matrix [a b c d e f]` (direct array or indirect
/// reference to one); identity when absent or malformed — a
/// bad matrix must not move text to garbage coordinates.
fn form_matrix(dict: &str, objects: &HashMap<u32, Object>) -> [f32; 6] {
    const IDENTITY: [f32; 6] = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
    let Some(rest) = key_value_rest(dict, "Matrix") else {
        return IDENTITY;
    };
    let rest = rest.trim_start();
    let array_text;
    let text = if rest.starts_with('[') {
        rest
    } else if let Some(num) = parse_ref(rest) {
        match objects.get(&num) {
            Some(obj) => {
                array_text = obj.dict.clone();
                &array_text
            }
            None => return IDENTITY,
        }
    } else {
        return IDENTITY;
    };
    let Some(end) = text.find(']') else {
        return IDENTITY;
    };
    let nums: Vec<f32> = text[..end]
        .trim_start_matches('[')
        .split_whitespace()
        .filter_map(|t| t.parse::<f32>().ok())
        .collect();
    if nums.len() == 6 && nums.iter().all(|v| v.is_finite()) {
        [nums[0], nums[1], nums[2], nums[3], nums[4], nums[5]]
    } else {
        IDENTITY
    }
}

/// Filter-decode a stream for text extraction: the same
/// filter chain as the strict path (Flate/LZW/ASCIIHex/
/// ASCII85/RunLength, predictors after Flate/LZW), unfiltered
/// streams pass through, and an unsupported filter (image
/// codecs, an indirect reference) yields no bytes rather than
/// raw garbage extracted as text.
///
/// Capped at [`MAX_DECODED_STREAM`] like the strict path: a
/// stream that expands past the cap is refused (empty, so no
/// text is extracted from it) rather than allocated whole or
/// silently truncated mid-content, and an over-cap raw stream
/// is refused the same way. A merely corrupt FlateDecode
/// stream keeps the lenient raw fallback, bounded by the
/// input size.
fn decode_stream(obj: &Object, stream: &[u8]) -> Vec<u8> {
    decode_stream_capped(obj, stream, MAX_DECODED_STREAM)
}

fn decode_stream_capped(obj: &Object, stream: &[u8], cap: usize) -> Vec<u8> {
    // The filter list decides, not a substring: a /Note string
    // mentioning FlateDecode must not trigger inflation, an
    // escaped /Flate#44ecode must, and a stream behind an
    // unsupported filter yields no bytes rather than raw
    // garbage extracted as text.
    let filters = match filter_names(&obj.dict) {
        Ok(filters) => filters,
        Err(_) => return Vec::new(),
    };
    if filters.is_empty() {
        return if stream.len() <= cap {
            stream.to_vec()
        } else {
            Vec::new()
        };
    }
    if filters.len() > MAX_STREAM_FILTERS || !filters.iter().all(|f| filter_supported(f)) {
        return Vec::new();
    }
    // Predictor parameters, when readable, apply after the
    // Flate/LZW stage exactly as on the strict path; an
    // unreadable /DecodeParms refuses the stream.
    let parms = match decode_parms_list(&obj.dict) {
        Ok(parms) => parms,
        Err(_) => return Vec::new(),
    };
    let mut data = stream.to_vec();
    for (i, filter) in filters.iter().enumerate() {
        let parm = parms.get(i).and_then(|p| p.as_deref());
        data = match decode_one_filter(filter, &data, cap, parm) {
            Ok(decoded) => decoded,
            Err(e) if e.contains("exceeds the") => return Vec::new(),
            // Lenient fallback: a corrupt FlateDecode stream
            // keeps its raw bytes (some producers store plain
            // content under the name), bounded by the cap.
            // Only the first filter gets this grace; a chained
            // second filter over raw bytes would be garbage.
            Err(_)
                if i == 0
                    && matches!(filter.as_str(), "FlateDecode" | "Fl")
                    && data.len() <= cap =>
            {
                return data;
            }
            Err(_) => return Vec::new(),
        };
    }
    data
}

// ---------------------------------------------------------- font / ToUnicode resolution

/// Fonts + XObjects visible to one content stream (a page, or
/// a Form XObject entered from it). `font_names` tracks every
/// defined font name, including ones without a ToUnicode map,
/// so a closer definition shadows a caller's same-named font
/// instead of silently inheriting its CMap.
#[derive(Clone, Default)]
struct TextResources {
    fonts: HashMap<String, crate::cmap::ToUnicode>,
    font_names: HashSet<String>,
    xobjects: HashMap<String, u32>,
    /// `/Properties` marked-content visibility verdicts
    /// (optional-content groups/memberships evaluated under
    /// the default configuration). `property_names` tracks
    /// every defined name for shadowing, like `font_names`.
    properties: HashMap<String, bool>,
    property_names: HashSet<String>,
}

impl TextResources {
    /// Merge one dict's `/Resources` (page, page-tree node or
    /// form dict) into `self`; names already present win, so
    /// callers merge closest-first.
    fn merge_resources(
        &mut self,
        dict: &str,
        objects: &HashMap<u32, Object>,
        optional_content: &crate::optional_content::OptionalContent,
    ) {
        if let Some(font_dict) = resources_category_dict(dict, objects, "Font") {
            for (name, font_dict_text) in font_entries(&font_dict, objects) {
                if !self.font_names.insert(name.clone()) {
                    continue;
                }
                if let Some(cmap) = font_tounicode(&font_dict_text, objects) {
                    self.fonts.insert(name, cmap);
                } else if matches!(
                    dict_name(&font_dict_text, "Subtype").as_deref(),
                    Some("Type1" | "MMType1" | "TrueType" | "Type3") | None
                ) {
                    // Simple font without ToUnicode: its
                    // /Encoding (base + /Differences) is the
                    // exact code->glyph mapping; byte fallback
                    // would extract subset-remapped codes as
                    // gibberish. Type0/CID fonts are excluded:
                    // their codes are not single bytes.
                    if let Some(cmap) = font_encoding_map(&font_dict_text, objects) {
                        self.fonts.insert(name, cmap);
                    }
                }
            }
        }
        if let Some(xobj_dict) = resources_category_dict(dict, objects, "XObject") {
            for (name, num) in xobject_entries(&xobj_dict) {
                self.xobjects.entry(name).or_insert(num);
            }
        }
        if let Some(prop_dict) = resources_category_dict(dict, objects, "Properties") {
            if let Some(crate::optional_content::Value::Dict(entries)) =
                crate::optional_content::parse_value(&prop_dict)
            {
                for (name, value) in entries {
                    if !self.property_names.insert(name.clone()) {
                        continue;
                    }
                    let visible = optional_content
                        .visibility_of_value(&value, &|n| objects.get(&n).map(|o| o.dict.clone()));
                    self.properties.insert(name, visible);
                }
            }
        }
    }

    /// Resources for entering a Form XObject, called on the
    /// *page* resources: the form's own `/Resources` shadow the
    /// page's by name, the page's fill the gaps (a form with no
    /// `/Resources` at all uses the page's, per ISO 32000
    /// \u{00a7}8.10.1 — notably not an enclosing form's, whose
    /// same-named fonts must not leak into a nested form).
    fn for_form(
        &self,
        form_dict: &str,
        objects: &HashMap<u32, Object>,
        optional_content: &crate::optional_content::OptionalContent,
    ) -> TextResources {
        let mut out = TextResources::default();
        out.merge_resources(form_dict, objects, optional_content);
        for (name, cmap) in &self.fonts {
            if !out.font_names.contains(name) {
                out.fonts.insert(name.clone(), cmap.clone());
            }
        }
        out.font_names.extend(self.font_names.iter().cloned());
        for (name, num) in &self.xobjects {
            out.xobjects.entry(name.clone()).or_insert(*num);
        }
        for (name, visible) in &self.properties {
            if !out.property_names.contains(name) {
                out.properties.insert(name.clone(), *visible);
            }
        }
        out.property_names
            .extend(self.property_names.iter().cloned());
        out
    }
}

/// Entries of an `/XObject` dict: (resource name, object
/// number). XObjects are streams, hence always indirect; an
/// inline dict value is malformed and skipped.
fn xobject_entries(xobj_dict: &str) -> Vec<(String, u32)> {
    let bytes = xobj_dict.as_bytes();
    let mut entries = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'/' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(
                bytes[end],
                b'/' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'%'
            )
        {
            end += 1;
        }
        if end == start {
            i += 1;
            continue;
        }
        let name = unescape_name(&xobj_dict[start..end]);
        let rest = xobj_dict[end..].trim_start();
        if rest.starts_with("<<") {
            match extract_balanced_dict(rest) {
                Some((_, used)) => i = xobj_dict.len() - rest.len() + used,
                None => break,
            }
        } else {
            if let Some(num) = parse_ref(rest) {
                entries.push((name, num));
            }
            i = end;
        }
    }
    entries
}

/// Fonts + XObjects for a page: its own `/Resources`, then the
/// `/Parent` chain (Resources are inheritable); a name defined
/// closer to the page shadows the same name on an ancestor,
/// even when the closer font has no CMap. `/Resources`, `/Font`
/// and `/XObject` may each be an indirect reference or an
/// inline dict, and a font entry may itself be inline. Font
/// dictionaries inside object streams resolve through the same
/// object map as everything else.
fn page_resources(
    page_num: u32,
    page: &Object,
    objects: &HashMap<u32, Object>,
    optional_content: &crate::optional_content::OptionalContent,
) -> TextResources {
    let mut resources = TextResources::default();
    let mut visited: HashSet<u32> = HashSet::new();
    visited.insert(page_num);
    let mut dict = page.dict.clone();
    for _ in 0..32 {
        resources.merge_resources(&dict, objects, optional_content);
        match dict_ref(&dict, "Parent") {
            Some(parent) if visited.insert(parent) => match objects.get(&parent) {
                Some(obj) => dict = obj.dict.clone(),
                None => break,
            },
            _ => break,
        }
    }
    resources
}

/// The `/Font` or `/XObject` dictionary text inside a dict's
/// `/Resources`, resolving references and inline dicts.
fn resources_category_dict(
    dict: &str,
    objects: &HashMap<u32, Object>,
    category: &str,
) -> Option<String> {
    let resources = dict_value_dict(dict, "Resources", objects)?;
    dict_value_dict(&resources, category, objects)
}

/// Value of `/Key` as dictionary text: `N G R` resolves through
/// `objects`, `<< ... >>` is returned balanced-verbatim.
fn dict_value_dict(dict: &str, key: &str, objects: &HashMap<u32, Object>) -> Option<String> {
    let rest = key_value_rest(dict, key)?.trim_start();
    if rest.starts_with("<<") {
        extract_balanced_dict(rest).map(|(text, _)| text.to_string())
    } else {
        let num = parse_ref(rest)?;
        objects.get(&num).map(|o| o.dict.clone())
    }
}

/// Balanced `<< ... >>` at the start of `s`: returns the dict
/// text and bytes consumed. Literal strings inside are skipped
/// as units so a `>>` inside a string cannot close the dict.
fn extract_balanced_dict(s: &str) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if !s.starts_with("<<") {
        return None;
    }
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                // Dict text is a latin-1 view; parens/escapes are
                // ASCII, so byte scanning is exact.
                let (_, used) = read_literal(bytes, i + 1);
                i += 1 + used;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some((&s[..i], i));
                }
            }
            b'<' => {
                // Hex string: skip to its closing '>'.
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// PDF name unescaping: `#XX` hex escapes (e.g. `/F#31` is `F1`).
/// Applied to resource names and content-stream `Tf` names alike
/// so the two sides always meet.
pub(crate) fn unescape_name(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap_or(0) as u8;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Entries of a `/Font` dict: (resource name, font dict text).
/// Values may be references or inline font dicts (skipped over
/// as a unit so their inner names are not mistaken for fonts).
fn font_entries(font_dict: &str, objects: &HashMap<u32, Object>) -> Vec<(String, String)> {
    let bytes = font_dict.as_bytes();
    let mut entries = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'/' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(
                bytes[end],
                b'/' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'%'
            )
        {
            end += 1;
        }
        if end == start {
            i += 1;
            continue;
        }
        let name = unescape_name(&font_dict[start..end]);
        let rest = font_dict[end..].trim_start();
        if rest.starts_with("<<") {
            match extract_balanced_dict(rest) {
                Some((text, used)) => {
                    entries.push((name, text.to_string()));
                    i = font_dict.len() - rest.len() + used;
                }
                None => break,
            }
        } else if let Some(num) = parse_ref(rest) {
            if let Some(obj) = objects.get(&num) {
                entries.push((name, obj.dict.clone()));
            }
            i = end;
        } else {
            i = end;
        }
    }
    entries
}

/// A font dict's `/ToUnicode` CMap, if it has a usable one.
/// Type0 fonts carry it on the parent dict; a few producers put
/// it on the descendant CIDFont, so that is checked too.
/// WinAnsiEncoding (CP1252) code -> Unicode, the base a
/// `/Differences` array remaps. Undefined CP1252 slots map to
/// the C1 control of the same value (what byte-fallback
/// extraction produced before), never to invented text.
fn winansi_char(code: u8) -> char {
    match code {
        0x80 => '\u{20ac}',
        0x82 => '\u{201a}',
        0x83 => '\u{0192}',
        0x84 => '\u{201e}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02c6}',
        0x89 => '\u{2030}',
        0x8a => '\u{0160}',
        0x8b => '\u{2039}',
        0x8c => '\u{0152}',
        0x8e => '\u{017d}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201c}',
        0x94 => '\u{201d}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02dc}',
        0x99 => '\u{2122}',
        0x9a => '\u{0161}',
        0x9b => '\u{203a}',
        0x9c => '\u{0153}',
        0x9e => '\u{017e}',
        0x9f => '\u{0178}',
        _ => code as char,
    }
}

/// Adobe Glyph List name -> Unicode text, for the names a
/// `/Differences` array realistically carries: ASCII,
/// Latin-1, common punctuation/symbols, Greek, ligatures,
/// plus the algorithmic `uniXXXX`/`uXXXXX` forms and
/// `.suffix` variants (`A.swash` -> `A`). Unknown names
/// return `None` and the code keeps its base mapping rather
/// than inventing a character.
fn glyph_name_unicode(name: &str) -> Option<String> {
    let name = name.split('.').next().unwrap_or(name);
    if name.len() == 1 {
        let c = name.chars().next().unwrap();
        return (!c.is_control()).then(|| name.to_string());
    }
    if let Some(hex) = name.strip_prefix("uni") {
        if !hex.is_empty() && hex.len() % 4 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = String::new();
            for chunk in hex.as_bytes().chunks(4) {
                let v = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                let c = char::from_u32(v)?;
                // A Differences entry must not inject NUL /
                // control characters into extracted text.
                if c.is_control() {
                    return None;
                }
                out.push(c);
            }
            return Some(out);
        }
        return None;
    }
    if let Some(hex) = name.strip_prefix('u') {
        if (4..=6).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let v = u32::from_str_radix(hex, 16).ok()?;
            return char::from_u32(v)
                .filter(|c| !c.is_control())
                .map(|c| c.to_string());
        }
    }
    // Latin-1 supplement names in codepoint order 0xC0..=0xFF.
    const LATIN1_NAMES: &[&str] = &[
        "Agrave",
        "Aacute",
        "Acircumflex",
        "Atilde",
        "Adieresis",
        "Aring",
        "AE",
        "Ccedilla",
        "Egrave",
        "Eacute",
        "Ecircumflex",
        "Edieresis",
        "Igrave",
        "Iacute",
        "Icircumflex",
        "Idieresis",
        "Eth",
        "Ntilde",
        "Ograve",
        "Oacute",
        "Ocircumflex",
        "Otilde",
        "Odieresis",
        "multiply",
        "Oslash",
        "Ugrave",
        "Uacute",
        "Ucircumflex",
        "Udieresis",
        "Yacute",
        "Thorn",
        "germandbls",
        "agrave",
        "aacute",
        "acircumflex",
        "atilde",
        "adieresis",
        "aring",
        "ae",
        "ccedilla",
        "egrave",
        "eacute",
        "ecircumflex",
        "edieresis",
        "igrave",
        "iacute",
        "icircumflex",
        "idieresis",
        "eth",
        "ntilde",
        "ograve",
        "oacute",
        "ocircumflex",
        "otilde",
        "odieresis",
        "divide",
        "oslash",
        "ugrave",
        "uacute",
        "ucircumflex",
        "udieresis",
        "yacute",
        "thorn",
        "ydieresis",
    ];
    if let Some(i) = LATIN1_NAMES.iter().position(|&n| n == name) {
        return char::from_u32(0xC0 + i as u32).map(|c| c.to_string());
    }
    let cp: u32 = match name {
        "space" => 0x20,
        "exclam" => 0x21,
        "quotedbl" => 0x22,
        "numbersign" => 0x23,
        "dollar" => 0x24,
        "percent" => 0x25,
        "ampersand" => 0x26,
        "quotesingle" => 0x27,
        "parenleft" => 0x28,
        "parenright" => 0x29,
        "asterisk" => 0x2A,
        "plus" => 0x2B,
        "comma" => 0x2C,
        "hyphen" | "minus" => 0x2D,
        "period" => 0x2E,
        "slash" => 0x2F,
        "zero" => 0x30,
        "one" => 0x31,
        "two" => 0x32,
        "three" => 0x33,
        "four" => 0x34,
        "five" => 0x35,
        "six" => 0x36,
        "seven" => 0x37,
        "eight" => 0x38,
        "nine" => 0x39,
        "colon" => 0x3A,
        "semicolon" => 0x3B,
        "less" => 0x3C,
        "equal" => 0x3D,
        "greater" => 0x3E,
        "question" => 0x3F,
        "at" => 0x40,
        "bracketleft" => 0x5B,
        "backslash" => 0x5C,
        "bracketright" => 0x5D,
        "asciicircum" => 0x5E,
        "underscore" => 0x5F,
        "grave" => 0x60,
        "braceleft" => 0x7B,
        "bar" => 0x7C,
        "braceright" => 0x7D,
        "asciitilde" => 0x7E,
        "exclamdown" => 0xA1,
        "cent" => 0xA2,
        "sterling" => 0xA3,
        "currency" => 0xA4,
        "yen" => 0xA5,
        "brokenbar" => 0xA6,
        "section" => 0xA7,
        "dieresis" => 0xA8,
        "copyright" => 0xA9,
        "ordfeminine" => 0xAA,
        "guillemotleft" => 0xAB,
        "logicalnot" => 0xAC,
        "registered" => 0xAE,
        "macron" => 0xAF,
        "degree" => 0xB0,
        "plusminus" => 0xB1,
        "twosuperior" => 0xB2,
        "threesuperior" => 0xB3,
        "acute" => 0xB4,
        "mu" => 0xB5,
        "paragraph" => 0xB6,
        "periodcentered" => 0xB7,
        "cedilla" => 0xB8,
        "onesuperior" => 0xB9,
        "ordmasculine" => 0xBA,
        "guillemotright" => 0xBB,
        "onequarter" => 0xBC,
        "onehalf" => 0xBD,
        "threequarters" => 0xBE,
        "questiondown" => 0xBF,
        "Euro" => 0x20AC,
        "bullet" => 0x2022,
        "ellipsis" => 0x2026,
        "endash" => 0x2013,
        "emdash" => 0x2014,
        "quoteleft" => 0x2018,
        "quoteright" => 0x2019,
        "quotedblleft" => 0x201C,
        "quotedblright" => 0x201D,
        "dagger" => 0x2020,
        "daggerdbl" => 0x2021,
        "perthousand" => 0x2030,
        "guilsinglleft" => 0x2039,
        "guilsinglright" => 0x203A,
        "trademark" => 0x2122,
        "fi" => 0xFB01,
        "fl" => 0xFB02,
        "ff" => 0xFB00,
        "ffi" => 0xFB03,
        "ffl" => 0xFB04,
        "OE" => 0x0152,
        "oe" => 0x0153,
        "Scaron" => 0x0160,
        "scaron" => 0x0161,
        "Ydieresis" => 0x0178,
        "Zcaron" => 0x017D,
        "zcaron" => 0x017E,
        "florin" => 0x0192,
        "circumflex" => 0x02C6,
        "tilde" => 0x02DC,
        "Alpha" => 0x0391,
        "Beta" => 0x0392,
        "Gamma" => 0x0393,
        "Delta" => 0x0394,
        "Epsilon" => 0x0395,
        "Zeta" => 0x0396,
        "Eta" => 0x0397,
        "Theta" => 0x0398,
        "Iota" => 0x0399,
        "Kappa" => 0x039A,
        "Lambda" => 0x039B,
        "Mu" => 0x039C,
        "Nu" => 0x039D,
        "Xi" => 0x039E,
        "Omicron" => 0x039F,
        "Pi" => 0x03A0,
        "Rho" => 0x03A1,
        "Sigma" => 0x03A3,
        "Tau" => 0x03A4,
        "Upsilon" => 0x03A5,
        "Phi" => 0x03A6,
        "Chi" => 0x03A7,
        "Psi" => 0x03A8,
        "Omega" => 0x03A9,
        "alpha" => 0x03B1,
        "beta" => 0x03B2,
        "gamma" => 0x03B3,
        "delta" => 0x03B4,
        "epsilon" => 0x03B5,
        "zeta" => 0x03B6,
        "eta" => 0x03B7,
        "theta" => 0x03B8,
        "iota" => 0x03B9,
        "kappa" => 0x03BA,
        "lambda" => 0x03BB,
        "nu" => 0x03BD,
        "xi" => 0x03BE,
        "omicron" => 0x03BF,
        "pi" => 0x03C0,
        "rho" => 0x03C1,
        "sigma1" => 0x03C2,
        "sigma" => 0x03C3,
        "tau" => 0x03C4,
        "upsilon" => 0x03C5,
        "phi" => 0x03C6,
        "chi" => 0x03C7,
        "psi" => 0x03C8,
        "omega" => 0x03C9,
        _ => return None,
    };
    char::from_u32(cp).map(|c| c.to_string())
}

/// Single-byte encoding map for a simple font without a
/// `/ToUnicode` CMap, from its `/Encoding`: a named base
/// (WinAnsiEncoding fully; MacRoman/Standard/PDFDoc bases are
/// approximated by WinAnsi only when a `/Differences` array
/// is present, since the differences are then the exact
/// part) plus `/Differences` glyph-name remappings
/// (ISO 32000 §9.6.5.1). `None` when there is no usable
/// `/Encoding`, keeping the byte fallback. Type0/CID fonts
/// are excluded by the caller: their codes are not bytes.
fn font_encoding_map(
    font_dict: &str,
    objects: &HashMap<u32, Object>,
) -> Option<crate::cmap::ToUnicode> {
    let rest = key_value_rest(font_dict, "Encoding")?.trim_start();
    let (base_name, differences): (Option<String>, Option<String>) =
        if let Some(name) = rest.strip_prefix('/') {
            let token: String = name
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && !matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')')
                })
                .collect();
            (Some(unescape_name(&token)), None)
        } else {
            // Inline dict or referenced encoding dict.
            let dict_text;
            let dict: &str = if rest.starts_with("<<") {
                dict_text = extract_balanced_dict(rest)?.0.to_string();
                &dict_text
            } else if let Some(r) = parse_ref(rest) {
                dict_text = objects.get(&r)?.dict.clone();
                &dict_text
            } else {
                return None;
            };
            let base = dict_name(dict, "BaseEncoding");
            let diffs = match key_value_rest(dict, "Differences") {
                Some(d) => {
                    let d = d.trim_start();
                    if let Some(arr) = d.strip_prefix('[') {
                        // Balanced bracket scan (names/numbers
                        // only, no strings to skip in practice,
                        // but cap the scan anyway).
                        let end = arr.find(']').unwrap_or(arr.len());
                        Some(arr[..end.min(64 * 1024)].to_string())
                    } else if let Some(r) = parse_ref(d) {
                        objects.get(&r).map(|o| {
                            o.dict
                                .trim()
                                .trim_start_matches('[')
                                .trim_end_matches(']')
                                .chars()
                                .take(64 * 1024)
                                .collect()
                        })
                    } else {
                        None
                    }
                }
                None => None,
            };
            (base, diffs)
        };
    let has_differences = differences.as_deref().is_some_and(|d| d.contains('/'));
    match base_name.as_deref() {
        Some("WinAnsiEncoding") | None if has_differences => {}
        Some("WinAnsiEncoding") => {}
        Some(_) if has_differences => {}
        // A named non-WinAnsi base with no differences: keep
        // the byte fallback rather than claiming a table we
        // do not carry exactly.
        _ => return None,
    }
    let mut entries: Vec<(u8, String)> = (0u16..=255)
        .map(|c| (c as u8, winansi_char(c as u8).to_string()))
        .collect();
    if let Some(diffs) = &differences {
        // Tokens are delimiter-separated, not necessarily
        // whitespace-separated: [65/Alpha/Beta] remaps too.
        // The running code saturates instead of overflowing
        // on a hostile starting code near u32::MAX.
        let bytes = diffs.as_bytes();
        let mut code: Option<u32> = None;
        let mut i = 0;
        let mut tokens = 0usize;
        while i < bytes.len() && tokens < 4096 {
            match bytes[i] {
                b if b.is_ascii_whitespace() => i += 1,
                b'/' => {
                    tokens += 1;
                    let start = i + 1;
                    i = start;
                    while i < bytes.len() && !is_name_delimiter(bytes[i]) {
                        i += 1;
                    }
                    if let Some(c) = code {
                        if c <= 255 {
                            if let Some(text) = glyph_name_unicode(&unescape_name(&diffs[start..i]))
                            {
                                entries[c as usize].1 = text;
                            }
                        }
                        code = Some(c.saturating_add(1));
                    }
                }
                b if b.is_ascii_digit() => {
                    tokens += 1;
                    let start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    // A digit run glued to junk (65abc) is not
                    // a starting code.
                    if i >= bytes.len() || is_name_delimiter(bytes[i]) {
                        // Out-of-range code: park past the
                        // byte range so names are skipped.
                        code = Some(diffs[start..i].parse::<u32>().unwrap_or(u32::MAX));
                    }
                }
                _ => i += 1,
            }
        }
    }
    Some(crate::cmap::ToUnicode::from_single_byte(&entries))
}

fn font_tounicode(
    font_dict: &str,
    objects: &HashMap<u32, Object>,
) -> Option<crate::cmap::ToUnicode> {
    let mut dicts = vec![font_dict.to_string()];
    for descendant in dict_ref_list(font_dict, "DescendantFonts") {
        if let Some(obj) = objects.get(&descendant) {
            dicts.push(obj.dict.clone());
        }
    }
    for dict in &dicts {
        if let Some(num) = dict_ref(dict, "ToUnicode") {
            if let Some(obj) = objects.get(&num) {
                if let Some(stream) = &obj.stream {
                    let cmap = crate::cmap::parse_cmap(&decode_stream(obj, stream));
                    if !cmap.is_empty() {
                        return Some(cmap);
                    }
                }
            }
        }
    }
    None
}

/// Extract shown text from a content stream: Tj, TJ, ' and "
/// operators; line breaks on Td/TD/T*/ET. Positioning is not
/// reconstructed (search + snippets only, honestly scoped).
pub fn extract_text(content: &[u8]) -> String {
    extract_text_with_fonts(content, &HashMap::new())
}

/// As [`extract_text`], decoding each string through the
/// ToUnicode CMap of the font selected by the most recent `Tf`
/// operator (resource name -> map). Fonts without a map — and
/// text shown before any `Tf` — fall back to WinAnsi-ish byte
/// decoding, as before. This entry point has no object map, so
/// `Do` cannot be resolved here; page extraction
/// (page extraction) enters Form XObjects.
pub fn extract_text_with_fonts(
    content: &[u8],
    fonts: &HashMap<String, crate::cmap::ToUnicode>,
) -> String {
    extract_text_with_fonts_capped(content, fonts).0
}

/// [`extract_text_with_fonts`] plus a truncation flag:
/// `true` when a cap (CMap decoded-text, page-text, TJ
/// array items, form expansion, marked-content stack)
/// dropped visible text, so the string must not be
/// presented as the complete shown text.
pub fn extract_text_with_fonts_capped(
    content: &[u8],
    fonts: &HashMap<String, crate::cmap::ToUnicode>,
) -> (String, bool) {
    let resources = TextResources {
        fonts: fonts.clone(),
        font_names: fonts.keys().cloned().collect(),
        ..TextResources::default()
    };
    let mut out = String::new();
    // No object map here, so `Do` resolves to nothing; the
    // budget only matters on the page path.
    let mut budget = MAX_FORM_EXPANSION_BYTES;
    let mut truncated = false;
    extract_content(
        content,
        &resources,
        &resources,
        &HashMap::new(),
        &crate::optional_content::OptionalContent::default(),
        0,
        &mut Vec::new(),
        &mut budget,
        None,
        &mut out,
        &mut truncated,
    );
    (out, truncated)
}

/// Deepest Form XObject nesting entered (real producers nest a
/// handful deep; the cap only stops pathological files).
const MAX_FORM_DEPTH: usize = 16;
/// Total decoded Form XObject bytes entered per page. A header
/// form reused on a page is kilobytes; 16 MiB is far past any
/// legitimate page while bounding fan-out bombs (one form
/// invoking many copies of another).
const MAX_FORM_EXPANSION_BYTES: usize = 16 * 1024 * 1024;

/// Extract shown text from one content stream into `out`,
/// entering Form XObjects at `Do` in drawing order. `stack`
/// holds the form object numbers currently open (a form that
/// invokes itself, directly or through a cycle, is entered
/// once and the recursive invocation skipped); `budget` is the
/// remaining decoded-form bytes for the page. The caller's
/// font selection is inherited into the form (text state is
/// part of the graphics state `Do` saves/restores) and is
/// unaffected by whatever the form selects.
#[allow(clippy::too_many_arguments)]
fn extract_content(
    content: &[u8],
    resources: &TextResources,
    page_resources: &TextResources,
    objects: &HashMap<u32, Object>,
    optional_content: &crate::optional_content::OptionalContent,
    depth: usize,
    stack: &mut Vec<u32>,
    budget: &mut usize,
    inherited_font: Option<String>,
    out: &mut String,
    truncated: &mut bool,
) {
    use crate::extract::Tok;
    // Output cap: a CMap destination can expand one source
    // byte to 32 UTF-16 units, so decoded text is not bounded
    // by content size. Past the cap, further shown text is
    // dropped and `truncated` is set, so no caller presents
    // the retained prefix as the complete text.
    const MAX_PAGE_TEXT_BYTES: usize = 16 * 1024 * 1024;
    fn push_capped(out: &mut String, text: &str, truncated: &mut bool) {
        if out.len() >= MAX_PAGE_TEXT_BYTES {
            if !text.is_empty() {
                *truncated = true;
            }
            return;
        }
        let room = MAX_PAGE_TEXT_BYTES - out.len();
        if text.len() <= room {
            out.push_str(text);
        } else {
            *truncated = true;
            let mut end = room;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            out.push_str(&text[..end]);
        }
    }

    let decode = |bytes: &[u8], font: &Option<String>| -> (String, bool) {
        match font.as_ref().and_then(|name| resources.fonts.get(name)) {
            Some(cmap) => cmap.decode_capped(bytes),
            None => (decode_pdf_string(bytes), false),
        }
    };

    let mut last_str: Option<Vec<u8>> = None;
    let mut names: Vec<String> = Vec::new();
    let mut last_dict: Option<String> = None;
    let mut current_font: Option<String> = inherited_font;
    let mut array: Vec<Tok> = Vec::new();
    let mut in_array = false;
    // Marked-content visibility stack (cumulative AND). A
    // form's stack starts visible: a hidden `Do` never enters.
    let mut marked: Vec<bool> = Vec::new();
    let visible = |marked: &[bool]| marked.last().copied().unwrap_or(true);
    for tok in crate::extract::Tokenizer::new(content) {
        match tok {
            Tok::Open => {
                in_array = true;
                array.clear();
            }
            Tok::Close => in_array = false,
            Tok::Str(s) if in_array => {
                if array.len() < crate::extract::MAX_ARRAY_ITEMS {
                    array.push(Tok::Str(s));
                } else {
                    *truncated = true;
                }
            }
            Tok::Num(n) if in_array => {
                if array.len() < crate::extract::MAX_ARRAY_ITEMS {
                    array.push(Tok::Num(n));
                } else {
                    *truncated = true;
                }
            }
            Tok::Str(s) => last_str = Some(s),
            Tok::Name(n) if !in_array => crate::extract::push_name_capped(&mut names, n),
            Tok::Name(_) => {}
            Tok::Dict(d) if !in_array => last_dict = Some(d),
            Tok::Dict(_) => {}
            Tok::Num(_) => {}
            Tok::Word(w) => {
                match w.as_str() {
                    "Tf" => current_font = names.last().cloned(),
                    "BDC" => {
                        let parent = visible(&marked);
                        let own = if names.first().map(String::as_str) == Some("OC") {
                            match (names.get(1), &last_dict) {
                                (Some(name), _) => match resources.properties.get(name) {
                                    Some(visible) => *visible,
                                    None => {
                                        optional_content.warn(format!(
                                            "marked content /OC /{name} has no /Properties entry; treated as visible"
                                        ));
                                        true
                                    }
                                },
                                (None, Some(dict)) => optional_content
                                    .visibility_of_property_dict_text(dict, &|n| {
                                        objects.get(&n).map(|o| o.dict.clone())
                                    }),
                                (None, None) => true,
                            }
                        } else if let Some(dict) = &last_dict {
                            optional_content.visibility_of_property_dict_text(dict, &|n| {
                                objects.get(&n).map(|o| o.dict.clone())
                            })
                        } else {
                            true
                        };
                        if marked.len() < 1024 {
                            marked.push(parent && own);
                        } else {
                            *truncated = true;
                        }
                    }
                    "BMC" => {
                        let parent = visible(&marked);
                        if marked.len() < 1024 {
                            marked.push(parent);
                        } else {
                            *truncated = true;
                        }
                    }
                    "EMC" => {
                        if marked.pop().is_none() {
                            optional_content.warn("unmatched EMC in content stream".to_string());
                        }
                    }
                    "Tj" => {
                        if let Some(s) = last_str.take() {
                            if visible(&marked) {
                                let (text, capped) = decode(&s, &current_font);
                                if capped {
                                    *truncated = true;
                                }
                                push_capped(out, &text, truncated);
                            }
                        }
                    }
                    "TJ" => {
                        for item in array.drain(..) {
                            if !visible(&marked) {
                                continue;
                            }
                            match item {
                                Tok::Str(s) => {
                                    let (text, capped) = decode(&s, &current_font);
                                    if capped {
                                        *truncated = true;
                                    }
                                    push_capped(out, &text, truncated);
                                }
                                // Large negative kern = word gap.
                                Tok::Num(n) if n < -250.0 => push_capped(out, " ", truncated),
                                _ => {}
                            }
                        }
                    }
                    "'" | "\"" => {
                        if visible(&marked) {
                            push_capped(out, "\n", truncated);
                        }
                        if let Some(s) = last_str.take() {
                            if visible(&marked) {
                                let (text, capped) = decode(&s, &current_font);
                                if capped {
                                    *truncated = true;
                                }
                                push_capped(out, &text, truncated);
                            }
                        }
                    }
                    "Td" | "TD" | "T*" | "ET" => {
                        if visible(&marked) && !out.is_empty() && !out.ends_with('\n') {
                            push_capped(out, "\n", truncated);
                        }
                    }
                    "Do" => {
                        if visible(&marked) {
                            if let Some(name) = names.last().cloned() {
                                enter_form(
                                    &name,
                                    resources,
                                    page_resources,
                                    objects,
                                    optional_content,
                                    depth,
                                    stack,
                                    budget,
                                    &current_font,
                                    out,
                                    truncated,
                                );
                            }
                        }
                    }
                    _ => {}
                }
                names.clear();
                last_dict = None;
            }
        }
    }
}

/// Resolve a `Do` name to a readable Form XObject: object
/// number, dictionary text and decoded content stream.
/// Unknown names, image/PS XObjects, missing/truncated
/// streams and unsupported stream filters all return `None`:
/// the page simply lacks that form, exactly as it did before
/// forms were entered, and never contains garbage decoded
/// from a stream we cannot read. Shared by flat text
/// extraction and layout-run extraction so both enter exactly
/// the same forms.
fn resolve_form(
    name: &str,
    resources: &TextResources,
    objects: &HashMap<u32, Object>,
) -> Option<(u32, String, Vec<u8>)> {
    let &num = resources.xobjects.get(name)?;
    let obj = objects.get(&num)?;
    // Only Form XObjects carry a content stream of text. The
    // subtype value must be exactly /Form (not /FormSomething).
    let is_form = dict_name(&obj.dict, "Subtype").as_deref() == Some("Form");
    if !is_form {
        return None;
    }
    // decode_stream decodes the full supported filter chain
    // and yields no bytes for an unsupported filter (image
    // codecs, indirect references): such a form extracts as
    // empty, never as garbage, so skip it instead.
    let stream = obj.stream.as_ref()?;
    let decoded = decode_stream(obj, stream);
    if decoded.is_empty() && !stream.is_empty() {
        return None;
    }
    Some((num, obj.dict.clone(), decoded))
}

/// Enter the Form XObject named `name` at a `Do`, appending its
/// text to `out` between newline separators (a form is a
/// self-contained drawing — header, logo block, imported page —
/// so its text must not fuse with the caller's words). Cycles
/// and cap overruns are skipped silently (see [`resolve_form`]
/// for the unreadable-form cases).
#[allow(clippy::too_many_arguments)]
fn enter_form(
    name: &str,
    resources: &TextResources,
    page_resources: &TextResources,
    objects: &HashMap<u32, Object>,
    optional_content: &crate::optional_content::OptionalContent,
    depth: usize,
    stack: &mut Vec<u32>,
    budget: &mut usize,
    current_font: &Option<String>,
    out: &mut String,
    truncated: &mut bool,
) {
    if depth >= MAX_FORM_DEPTH || *budget == 0 {
        *truncated = true;
        return;
    }
    let Some((num, dict, decoded)) = resolve_form(name, resources, objects) else {
        return;
    };
    // A form whose own /OC entry is hidden contributes no
    // text, exactly as it paints nothing -- and its size
    // must not count as truncated visible text either.
    if !optional_content
        .visibility_of_dict_oc_entry(&dict, &|n| objects.get(&n).map(|o| o.dict.clone()))
    {
        return;
    }
    if stack.contains(&num) || decoded.len() > *budget {
        *truncated = true;
        return;
    }
    *budget -= decoded.len();
    let form_resources = page_resources.for_form(&dict, objects, optional_content);
    let before = out.len();
    if !out.is_empty() && !out.ends_with(|c: char| c.is_whitespace()) {
        if out.len() < 16 * 1024 * 1024 {
            out.push('\n');
        } else {
            *truncated = true;
        }
    }
    stack.push(num);
    extract_content(
        &decoded,
        &form_resources,
        page_resources,
        objects,
        optional_content,
        depth + 1,
        stack,
        budget,
        current_font.clone(),
        out,
        truncated,
    );
    stack.pop();
    if out.len() == before {
        // Form carried no text; drop the separator we added.
        out.truncate(before);
    } else if !out.ends_with(|c: char| c.is_whitespace()) {
        if out.len() < 16 * 1024 * 1024 {
            out.push('\n');
        } else {
            *truncated = true;
        }
    }
}

// ---------------------------------------------------------- navigation & properties (Leap-2)

/// Byte offset of `/Key` as a top-level dictionary *key*
/// (not nested, not a value). Producers write
/// `/S/URI/URI(...)` and catalogs nest `/Names<</Dests...>>`
/// beside a legacy `/Dests`; a naive search finds the value
/// or nested occurrence first and reads garbage. This walks
/// the top-level key/value token pairs instead.
fn find_top_key(dict: &str, key: &str) -> Option<usize> {
    // One top-level token: (start, end, kind) where kind is
    // b'/' name, b'(' string, b'<' dict/hex, b'[' array,
    // b'w' word/number.
    fn token(dict: &str, mut i: usize) -> Option<(usize, usize, u8)> {
        let bytes = dict.as_bytes();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let start = i;
        match bytes[i] {
            b'(' => {
                // Byte scan: delimiters/escapes are ASCII, and
                // `used` is then a byte count into `dict`
                // (collecting chars made it a char count that
                // could land mid-char, and copied the whole
                // rest of the dict per string token).
                let (_, used) = read_literal(&bytes[i + 1..], 0);
                Some((start, (i + 1 + used).min(bytes.len()), b'('))
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                let mut depth = 0i32;
                while i + 1 < bytes.len() {
                    match (bytes[i], bytes[i + 1]) {
                        (b'(', _) => {
                            let (_, used) = read_literal(&bytes[i + 1..], 0);
                            i += 1 + used;
                            continue;
                        }
                        (b'<', b'<') => {
                            depth += 1;
                            i += 2;
                        }
                        (b'>', b'>') => {
                            depth -= 1;
                            i += 2;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => i += 1,
                    }
                }
                Some((start, i.min(bytes.len()), b'<'))
            }
            b'<' => {
                let end = dict[i..]
                    .find('>')
                    .map(|e| i + e + 1)
                    .unwrap_or(bytes.len());
                Some((start, end, b'<'))
            }
            b'[' => {
                let mut depth = 0i32;
                while i < bytes.len() {
                    match bytes[i] {
                        b'(' => {
                            let (_, used) = read_literal(&bytes[i + 1..], 0);
                            i += 1 + used;
                            continue;
                        }
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            i += 1;
                            if depth == 0 {
                                break;
                            }
                            continue;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                Some((start, i.min(bytes.len()), b'['))
            }
            b'/' => {
                i += 1;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'/' | b'<' | b'>' | b'[' | b']' | b'(' | b')')
                {
                    i += 1;
                }
                Some((start, i, b'/'))
            }
            _ => {
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'/' | b'<' | b'>' | b'[' | b']' | b'(' | b')')
                {
                    i += 1;
                }
                if i == start {
                    i += 1;
                }
                Some((start, i, b'w'))
            }
        }
    }
    let mut i = 0usize;
    // Skip the outer << of a full object dict.
    let trimmed = dict.len() - dict.trim_start().len();
    if dict[trimmed..].starts_with("<<") {
        i = trimmed + 2;
    }
    loop {
        let (kstart, kend, kind) = token(dict, i)?;
        if kind != b'/' {
            // Not a key (stray value / closing >>): stop
            // rather than guess alignment.
            return None;
        }
        if unescape_name(&dict[kstart + 1..kend]) == key.strip_prefix('/').unwrap_or(key) {
            return Some(kstart);
        }
        // Skip one value; an indirect reference is three
        // tokens (N G R).
        let (vstart, vend, vkind) = token(dict, kend)?;
        i = vend;
        if vkind == b'w' && dict[vstart..vend].chars().all(|c| c.is_ascii_digit()) {
            if let Some((gstart, gend, gkind)) = token(dict, vend) {
                if gkind == b'w' && dict[gstart..gend].chars().all(|c| c.is_ascii_digit()) {
                    if let Some((rstart, rend, rkind)) = token(dict, gend) {
                        if rkind == b'w' && &dict[rstart..rend] == "R" {
                            i = rend;
                        }
                    }
                }
            }
        }
    }
}

fn top_string(dict: &str, key: &str) -> Option<String> {
    let pos = find_top_key(dict, &format!("/{key}"))?;
    dict_string(&dict[pos..], key)
}
fn top_string_uncapped(dict: &str, key: &str) -> Option<String> {
    let pos = find_top_key(dict, &format!("/{key}"))?;
    dict_string_uncapped(&dict[pos..], key)
}
fn top_name(dict: &str, key: &str) -> Option<String> {
    let pos = find_top_key(dict, &format!("/{key}"))?;
    dict_name(&dict[pos..], key)
}
fn top_ref(dict: &str, key: &str) -> Option<u32> {
    let pos = find_top_key(dict, &format!("/{key}"))?;
    // Slice from the actual name-token end: an escaped key
    // spelling is longer than the plain key.
    let (_, end) = find_key_span(&dict[pos..], &format!("/{key}"))?;
    parse_ref(dict[pos + end..].trim_start())
}
fn top_subdict(dict: &str, key: &str, objects: &HashMap<u32, Object>) -> Option<String> {
    if let Some(r) = top_ref(dict, key) {
        return objects.get(&r).map(|o| o.dict.clone());
    }
    let pos = find_top_key(dict, &format!("/{key}"))?;
    subdict(&dict[pos..], key, objects)
}
fn top_first_value(dict: &str, key: &str) -> Option<String> {
    let pos = find_top_key(dict, &format!("/{key}"))?;
    first_value(&dict[pos..], key)
}

/// Page-numbering style from a `/PageLabels` range
/// (ISO 32000 §12.4.2, Table 159).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageLabelStyle {
    Decimal,
    RomanUpper,
    RomanLower,
    AlphaUpper,
    AlphaLower,
}

/// One `/PageLabels` number-tree range: from `start_page`
/// (zero-based) until the next range, labels are
/// `prefix` + the styled counter beginning at `start_number`.
/// `style: None` means prefix-only labels (front-matter
/// covers, plates).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageLabelRange {
    pub start_page: usize,
    pub style: Option<PageLabelStyle>,
    pub prefix: String,
    pub start_number: u32,
}

fn roman(mut n: u32) -> String {
    if n == 0 || n > 4999 {
        return n.to_string();
    }
    let mut out = String::new();
    for (value, glyph) in [
        (1000, "M"),
        (900, "CM"),
        (500, "D"),
        (400, "CD"),
        (100, "C"),
        (90, "XC"),
        (50, "L"),
        (40, "XL"),
        (10, "X"),
        (9, "IX"),
        (5, "V"),
        (4, "IV"),
        (1, "I"),
    ] {
        while n >= value {
            out.push_str(glyph);
            n -= value;
        }
    }
    out
}

fn alpha_label(n: u32, upper: bool) -> String {
    // ISO 32000: A..Z, AA..ZZ, AAA... (repetition, not base-26).
    // A hostile /St near u32::MAX would repeat the letter
    // ~165M times per label (and page_labels builds one per
    // page); past a generous repetition cap fall back to the
    // decimal counter, like roman() past 4999.
    if n == 0 {
        return String::new();
    }
    if (n - 1) / 26 + 1 > 64 {
        return n.to_string();
    }
    let letter = (b'A' + ((n - 1) % 26) as u8) as char;
    let repeats = ((n - 1) / 26 + 1) as usize;
    let s: String = std::iter::repeat_n(letter, repeats).collect();
    if upper {
        s
    } else {
        s.to_ascii_lowercase()
    }
}

impl PageLabelRange {
    pub fn label(&self, page: usize) -> String {
        let n = self
            .start_number
            .saturating_add(page.saturating_sub(self.start_page) as u32);
        let counter = match self.style {
            None => String::new(),
            Some(PageLabelStyle::Decimal) => n.to_string(),
            Some(PageLabelStyle::RomanUpper) => roman(n),
            Some(PageLabelStyle::RomanLower) => roman(n).to_ascii_lowercase(),
            Some(PageLabelStyle::AlphaUpper) => alpha_label(n, true),
            Some(PageLabelStyle::AlphaLower) => alpha_label(n, false),
        };
        // Prefix is producer text repeated on every label;
        // cap it so a multi-KB /P cannot multiply by page count.
        let prefix: String = self.prefix.chars().take(256).collect();
        format!("{prefix}{counter}")
    }
}

/// Display label for every page. Documents without
/// `/PageLabels` (or whose first range starts late) fall back
/// to the physical 1-based number, exactly like Acrobat.
pub fn page_labels(ranges: &[PageLabelRange], page_count: usize) -> Vec<String> {
    // Scan output is sorted by start_page: binary-search it
    // (4096 ranges x 100k pages was a quadratic rev-scan).
    // Unsorted caller input keeps the last-match semantics.
    let sorted = ranges
        .windows(2)
        .all(|w| w[0].start_page <= w[1].start_page);
    (0..page_count)
        .map(|page| {
            let range = if sorted {
                let idx = ranges.partition_point(|r| r.start_page <= page);
                idx.checked_sub(1).map(|i| &ranges[i])
            } else {
                ranges.iter().rev().find(|r| r.start_page <= page)
            };
            range
                .map(|r| r.label(page))
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| (page + 1).to_string())
        })
        .collect()
}

/// Resolve a typed label ("iii", "A-3", "12") to a page.
/// Exact match first, then case-insensitive (roman/alpha
/// labels are commonly typed in the other case); duplicate
/// labels resolve to the first page carrying them.
pub fn page_for_label(labels: &[String], typed: &str) -> Option<usize> {
    let typed = typed.trim();
    if typed.is_empty() {
        return None;
    }
    labels
        .iter()
        .position(|l| l == typed)
        .or_else(|| labels.iter().position(|l| l.eq_ignore_ascii_case(typed)))
}

/// Where a link annotation points. External targets are
/// reported, never followed implicitly: opening a URI or a
/// remote file is the host's explicit decision.
#[derive(Clone, Debug, PartialEq)]
pub enum LinkTarget {
    /// Internal destination, zero-based page.
    Page(usize),
    /// `/URI` action target, verbatim.
    Uri(String),
    /// `/GoToR` remote document: file name plus the
    /// destination page number or named destination inside it.
    Remote { file: String, destination: String },
    /// Named destination that did not resolve in this file.
    NamedUnresolved(String),
    /// Any other action kind (`Launch`, `Named`, `JavaScript`,
    /// `SubmitForm`, ...): named honestly, never executed.
    Action(String),
    /// Malformed link (no `/Dest` and no `/A`, bad rect...).
    Unresolved(String),
}

impl LinkTarget {
    pub fn describe(&self, labels: &[String]) -> String {
        match self {
            LinkTarget::Page(p) => format!(
                "page {}",
                labels
                    .get(*p)
                    .cloned()
                    .unwrap_or_else(|| (p + 1).to_string())
            ),
            LinkTarget::Uri(uri) => uri.clone(),
            LinkTarget::Remote { file, destination } => {
                format!("{file} ({destination})")
            }
            LinkTarget::NamedUnresolved(name) => {
                format!("named destination \"{name}\" (not defined in this file)")
            }
            LinkTarget::Action(kind) => format!("{kind} action (not executed)"),
            LinkTarget::Unresolved(why) => format!("unresolved link: {why}"),
        }
    }
}

/// One `/Subtype /Link` annotation.
#[derive(Clone, Debug, PartialEq)]
pub struct LinkAnnotation {
    /// Zero-based page carrying the link.
    pub page: usize,
    /// `/Rect` in PDF points, normalized (llx, lly, urx, ury),
    /// bottom-left origin like every PDF rect.
    pub rect: [f32; 4],
    /// `/QuadPoints` quadrilaterals (8 numbers each) when the
    /// producer supplied them; empty otherwise.
    pub quad_points: Vec<[f32; 8]>,
    /// `/Contents` alternate description (accessibility text
    /// producers put on links), when present.
    pub contents: Option<String>,
    pub target: LinkTarget,
}

impl LinkAnnotation {
    /// Screen-reader / status label: contents text first,
    /// else the destination description.
    pub fn label(&self, labels: &[String]) -> String {
        match &self.contents {
            Some(text) if !text.trim().is_empty() => {
                format!("{text} — {}", self.target.describe(labels))
            }
            _ => format!("Link to {}", self.target.describe(labels)),
        }
    }
}

/// XMP metadata packet fields Crabby surfaces (catalog
/// `/Metadata`, ISO 32000 §14.3.2). Values are verbatim
/// packet text (XML entities decoded); absence is `None`,
/// never synthesized from the Info dictionary.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct XmpMetadata {
    pub title: Option<String>,
    pub creators: Vec<String>,
    pub description: Option<String>,
    pub keywords: Option<String>,
    pub producer: Option<String>,
    pub create_date: Option<String>,
    pub modify_date: Option<String>,
    pub metadata_date: Option<String>,
}

impl XmpMetadata {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.creators.is_empty()
            && self.description.is_none()
            && self.keywords.is_none()
            && self.producer.is_none()
            && self.create_date.is_none()
            && self.modify_date.is_none()
            && self.metadata_date.is_none()
    }
}

/// Document properties: the Info dictionary, catalog
/// `/Lang` + `/PageMode`, and the XMP packet, each kept in
/// its own field so the UI can show provenance instead of
/// silently merging conflicting producer claims.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DocumentProperties {
    pub title: Option<String>,
    pub author: Option<String>,
    pub subject: Option<String>,
    pub keywords: Option<String>,
    pub creator: Option<String>,
    pub producer: Option<String>,
    /// `/CreationDate` / `/ModDate`, formatted when they parse
    /// as PDF dates, verbatim otherwise.
    pub creation_date: Option<String>,
    pub modification_date: Option<String>,
    pub trapped: Option<String>,
    /// Catalog `/Lang` language tag.
    pub language: Option<String>,
    /// Catalog `/PageMode` name (UseOutlines, UseThumbs, ...).
    pub page_mode: Option<String>,
    pub xmp: Option<XmpMetadata>,
}

/// Format a PDF date (`D:20261217210000-05'00'`) as
/// `2026-12-17 21:00:00 -05:00`; partial dates keep the
/// precision the producer wrote. Unparseable input returns
/// verbatim — never a guessed date.
pub fn format_pdf_date(raw: &str) -> String {
    let s = raw.trim().strip_prefix("D:").unwrap_or(raw.trim());
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    // YYYY[MM[DD[HH[mm[SS]]]]] only, with in-range fields:
    // formatting D:20269999 as "2026-99-99" presents a corrupt
    // date as a real one; verbatim is the honest answer.
    if digits.len() < 4 || digits.len() > 14 || digits.len() % 2 != 0 {
        return raw.trim().to_string();
    }
    let field = |a: usize| -> u32 {
        digits
            .get(a..a + 2)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    let in_range = (digits.len() < 6 || (1..=12).contains(&field(4)))
        && (digits.len() < 8 || (1..=31).contains(&field(6)))
        && (digits.len() < 10 || field(8) <= 23)
        && (digits.len() < 12 || field(10) <= 59)
        && (digits.len() < 14 || field(12) <= 59);
    if !in_range {
        return raw.trim().to_string();
    }
    let part = |a: usize, b: usize| digits.get(a..b).unwrap_or("");
    let mut out = part(0, 4).to_string();
    if digits.len() >= 6 {
        out.push_str(&format!("-{}", part(4, 6)));
    }
    if digits.len() >= 8 {
        out.push_str(&format!("-{}", part(6, 8)));
    }
    if digits.len() >= 10 {
        out.push_str(&format!(" {}", part(8, 10)));
    }
    if digits.len() >= 12 {
        out.push_str(&format!(":{}", part(10, 12)));
    }
    if digits.len() >= 14 {
        out.push_str(&format!(":{}", part(12, 14)));
    }
    let tz = s[digits.len()..].trim();
    if tz == "Z" {
        out.push_str(" UTC");
    } else if (tz.starts_with('+') || tz.starts_with('-')) && tz.len() >= 3 {
        let sign = &tz[..1];
        let rest: String = tz[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        let tz_hour: u32 = rest.get(..2).and_then(|v| v.parse().ok()).unwrap_or(99);
        let tz_min: u32 = rest.get(2..4).and_then(|v| v.parse().ok()).unwrap_or(0);
        if tz_hour > 14 || tz_min > 59 {
            return raw.trim().to_string();
        }
        if rest.len() >= 4 {
            out.push_str(&format!(" {sign}{}:{}", &rest[..2], &rest[2..4]));
        } else if rest.len() >= 2 {
            out.push_str(&format!(" {sign}{}:00", &rest[..2]));
        }
    } else if !tz.is_empty() {
        // Trailing garbage after the digits is not a date we
        // understand; keep it verbatim rather than dropping it.
        return raw.trim().to_string();
    }
    out
}

/// Signed integer value for `/Key -3`.
fn dict_int(dict: &str, key: &str) -> Option<i64> {
    let rest = key_value_rest(dict, key)?.trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    token.parse().ok()
}

/// Floats inside `/Key [a b c ...]` (direct array, or an
/// indirect reference to an array object).
fn dict_float_array(dict: &str, key: &str, objects: &HashMap<u32, Object>) -> Option<Vec<f32>> {
    let text = match array_text(dict, key) {
        Some(t) => t,
        None => {
            let num = dict_ref(dict, key)?;
            let body = objects.get(&num)?.dict.clone();
            body.trim()
                .strip_prefix('[')?
                .strip_suffix(']')?
                .to_string()
        }
    };
    // Strict: a non-numeric or non-finite token must not be
    // dropped, shifting every later coordinate into the wrong
    // slot ([0 0 bogus 100 200] is not the rect 0,0,100,200).
    // Capped: a flooded array is refused, not materialised.
    let mut nums: Vec<f32> = Vec::new();
    for token in text.split_whitespace() {
        if nums.len() >= 8192 {
            return None;
        }
        match token.parse::<f32>() {
            Ok(v) if v.is_finite() => nums.push(v),
            _ => return None,
        }
    }
    Some(nums)
}

/// Destination value (array text, name, or string) to a page:
/// `[pageRef /XYZ ...]`, `[pageNumber /Fit]`, `/Name` and
/// `(name)` resolve through the named-destination map.
fn dest_value_page(
    value: &str,
    page_index: &HashMap<u32, usize>,
    named: &HashMap<String, Option<usize>>,
) -> Option<usize> {
    let value = value.trim();
    if let Some(arr) = value.strip_prefix('[') {
        let arr = arr.trim_start();
        if let Some(num) = parse_ref(arr) {
            return page_index.get(&num).copied();
        }
        // Remote-style page number inside this file.
        let n: i64 = arr.split_whitespace().next()?.parse().ok()?;
        return usize::try_from(n).ok().filter(|p| *p < page_index.len());
    }
    if let Some(name) = value.strip_prefix('/') {
        let token: String = name
            .chars()
            .take_while(|c| {
                !c.is_whitespace() && !matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')')
            })
            .collect();
        // /chap#74er is the name "chapter" (ISO 32000 #xx).
        return named.get(&unescape_name(&token)).copied().flatten();
    }
    if let Some(stripped) = value.strip_prefix('(') {
        let raw: Vec<u8> = stripped.chars().map(|c| c as u32 as u8).collect();
        let (bytes, _) = read_literal(&raw, 0);
        return named.get(&decode_pdf_string(&bytes)).copied().flatten();
    }
    None
}

/// Raw value text after `/Key` up to the next key at the same
/// level is unreliable in general; destinations/actions only
/// need the first value, so capture an array, dict, name,
/// string or reference token.
fn first_value(dict: &str, key: &str) -> Option<String> {
    first_value_at(key_value_rest(dict, key)?)
}

/// First value at the start of `rest` (see [`first_value`]).
/// Direct form for array/tree walkers: faking a `/V {rest}`
/// prefix copied the whole remaining array per entry, which
/// made flooded name/number trees quadratic. Values past
/// 64 KiB are refused (`None`) rather than cloned whole:
/// destinations, actions, label ranges and inline annots are
/// small, and a huge one is hostile padding.
fn first_value_at(rest: &str) -> Option<String> {
    const MAX_VALUE_BYTES: usize = 65_536;
    let rest = rest.trim_start();
    if rest.starts_with('[') || rest.starts_with("<<") {
        let (open, close) = if rest.starts_with('[') {
            ('[', ']')
        } else {
            ('<', '>')
        };
        let bytes = rest.as_bytes();
        let mut depth = 0i32;
        let mut i = 0;
        while i < bytes.len() {
            if i > MAX_VALUE_BYTES {
                return None;
            }
            match bytes[i] {
                b'(' => {
                    // Byte scan: ASCII delimiters, `used` is a
                    // byte count (char-collecting the rest made
                    // it a char count landing mid-char on
                    // non-ASCII strings, and copied O(rest)).
                    let (_, used) = read_literal(&bytes[i + 1..], 0);
                    i += 1 + used;
                    continue;
                }
                b if b == open as u8 => depth += 1,
                b if b == close as u8 => {
                    depth -= 1;
                    if depth == 0 {
                        // Dict close is `>>`; include both.
                        let end = if close == '>' { i + 2 } else { i + 1 };
                        return Some(rest[..end.min(rest.len())].to_string());
                    }
                }
                _ => {}
            }
            i += 1;
        }
        return (rest.len() <= MAX_VALUE_BYTES).then(|| rest.to_string());
    }
    if rest.starts_with('(') {
        let (_, used) = read_literal(&rest.as_bytes()[1..], 0);
        let end = (1 + used).min(rest.len());
        return (end <= MAX_VALUE_BYTES).then(|| rest[..end].to_string());
    }
    if let Some(name) = rest.strip_prefix('/') {
        let token: String = name
            .chars()
            .take_while(|c| {
                !c.is_whitespace() && !matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')')
            })
            .collect();
        return (!token.is_empty() && token.len() <= MAX_VALUE_BYTES).then(|| format!("/{token}"));
    }
    let token: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, '/' | '>' | ']'))
        .collect();
    if token.is_empty() || token.len() > MAX_VALUE_BYTES {
        None
    } else {
        Some(token)
    }
}

/// Named destinations: catalog `/Names /Dests` name tree plus
/// the legacy catalog `/Dests` dictionary. Values may be a
/// destination array, a `<< /D [...] >>` dict, or a reference
/// to either. Sorted by name; capped. The bool is `truncated`:
/// cap/depth/cycle/missing/malformed exits dropped entries and
/// the scan must not claim complete over them.
fn named_destinations(
    catalog: &str,
    objects: &HashMap<u32, Object>,
    page_index: &HashMap<u32, usize>,
) -> (Vec<(String, Option<usize>)>, bool) {
    const MAX_DESTS: usize = 4096;
    let mut raw: Vec<(String, String)> = Vec::new(); // name -> dest value text
    let mut truncated = false;
    let resolve_value = |value: &str, objects: &HashMap<u32, Object>| -> Option<String> {
        let value = value.trim();
        if let Some(num) = parse_ref(value) {
            let body = objects.get(&num)?.dict.trim().to_string();
            if body.starts_with('[') {
                return Some(body);
            }
            return top_first_value(&body, "D");
        }
        if value.starts_with("<<") {
            return top_first_value(value, "D");
        }
        Some(value.to_string())
    };
    // Name tree: alternating (key) value pairs; values are
    // arrays, dicts or references (name_tree_pairs only
    // carries refs/inline dicts, so scan pairs directly).
    if let Some(names) = top_subdict(catalog, "Names", objects) {
        if let Some(tree) = top_subdict(&names, "Dests", objects) {
            fn walk(
                dict: &str,
                objects: &HashMap<u32, Object>,
                visited: &mut HashSet<u32>,
                raw: &mut Vec<(String, String)>,
                depth: usize,
                truncated: &mut bool,
            ) {
                if depth > 16 {
                    *truncated = true;
                    return;
                }
                if let Some(arr) = array_text(dict, "Names") {
                    // Char-indexed scan, collected once: slicing
                    // the string by a literal's char count lands
                    // mid-char on non-ASCII keys (panic), and
                    // re-collecting the remaining array per pair
                    // made a flooded tree quadratic (~97s for
                    // 5000 pairs in a debug build).
                    let chars: Vec<char> = arr.chars().collect();
                    let bytes: Vec<u8> = chars.iter().map(|c| *c as u32 as u8).collect();
                    let mut i = 0usize;
                    let skip_ws = |mut i: usize| {
                        while i < chars.len() && chars[i].is_whitespace() {
                            i += 1;
                        }
                        i
                    };
                    loop {
                        i = skip_ws(i);
                        if i >= chars.len() {
                            break;
                        }
                        if raw.len() >= MAX_DESTS {
                            *truncated = true;
                            break;
                        }
                        if chars[i] != '(' {
                            *truncated = true;
                            break;
                        }
                        let (key_bytes, used) = read_literal(&bytes, i + 1);
                        let key = decode_pdf_string(&key_bytes);
                        i = skip_ws(i + 1 + used);
                        if i >= chars.len() {
                            *truncated = true;
                            break;
                        }
                        let value = if chars[i] == '['
                            || (chars[i] == '<' && chars.get(i + 1) == Some(&'<'))
                        {
                            let (open, close) = if chars[i] == '[' {
                                (b'[', b']')
                            } else {
                                (b'<', b'>')
                            };
                            let mut d = 0i32;
                            let mut j = i;
                            let mut closed = false;
                            while j < bytes.len() {
                                match bytes[j] {
                                    b'(' => {
                                        let (_, u) = read_literal(&bytes, j + 1);
                                        j += 1 + u;
                                        continue;
                                    }
                                    x if x == open => d += 1,
                                    x if x == close => {
                                        d -= 1;
                                        if d == 0 {
                                            closed = true;
                                            break;
                                        }
                                    }
                                    _ => {}
                                }
                                j += 1;
                            }
                            if !closed || j - i > 65_536 {
                                *truncated = true;
                                break;
                            }
                            let end = (j + if close == b'>' { 2 } else { 1 }).min(chars.len());
                            let v: String = chars[i..end].iter().collect();
                            i = end;
                            v
                        } else {
                            // Reference token within a bounded
                            // window (digits/spaces/R are ASCII,
                            // so byte and char counts agree).
                            let window: String = chars[i..chars.len().min(i + 32)].iter().collect();
                            match parse_ref_len(&window) {
                                Some((num, used)) => {
                                    i += used;
                                    format!("{num} 0 R")
                                }
                                None => {
                                    *truncated = true;
                                    break;
                                }
                            }
                        };
                        raw.push((key, value));
                    }
                }
                for kid in dict_ref_list(dict, "Kids") {
                    if visited.insert(kid) {
                        match objects.get(&kid) {
                            Some(obj) => {
                                walk(&obj.dict, objects, visited, raw, depth + 1, truncated)
                            }
                            None => *truncated = true,
                        }
                    } else {
                        *truncated = true;
                    }
                }
            }
            walk(
                &tree,
                objects,
                &mut HashSet::new(),
                &mut raw,
                0,
                &mut truncated,
            );
        }
    }
    // Legacy /Dests dict: /Name value entries.
    if let Some(dests) = top_subdict(catalog, "Dests", objects) {
        let mut seen: HashSet<String> = raw.iter().map(|(n, _)| n.clone()).collect();
        let mut rest = dests.trim();
        while raw.len() < MAX_DESTS {
            let Some(slash) = rest.find('/') else { break };
            rest = &rest[slash + 1..];
            let raw_name: String = rest
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '/' | '<' | '>' | '[' | '('))
                .collect();
            if raw_name.is_empty() {
                break;
            }
            // /chap#74er in /Dests is the destination "chapter".
            let name = unescape_name(&raw_name);
            rest = rest[raw_name.len()..].trim_start();
            let Some(value) = first_value_at(rest) else {
                truncated = true;
                break;
            };
            // A reference value needs its full `N G R`.
            let value = if let Some((num, used)) = parse_ref_len(rest) {
                let v = format!("{num} 0 R");
                rest = rest[used..].trim_start();
                v
            } else {
                rest = rest[value.len().min(rest.len())..].trim_start();
                value
            };
            if seen.insert(name.clone()) {
                raw.push((name, value));
            }
        }
        if raw.len() >= MAX_DESTS && rest.contains('/') {
            truncated = true;
        }
    }
    let mut out: Vec<(String, Option<usize>)> = raw
        .into_iter()
        .map(|(name, value)| {
            let page = resolve_value(&value, objects)
                .and_then(|v| dest_value_page(&v, page_index, &HashMap::new()));
            (name, page)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out.truncate(MAX_DESTS);
    (out, truncated)
}

/// `/PageLabels` number tree: `/Nums [pageIndex <<...>> ...]`
/// with `/Kids` subtrees; range dicts may be references.
/// The bool is `truncated` (cap/depth/cycle/missing/malformed).
fn page_label_ranges(catalog: &str, objects: &HashMap<u32, Object>) -> (Vec<PageLabelRange>, bool) {
    let Some(tree) = top_subdict(catalog, "PageLabels", objects) else {
        return (Vec::new(), false);
    };
    let mut ranges = Vec::new();
    let mut truncated = false;
    fn walk(
        dict: &str,
        objects: &HashMap<u32, Object>,
        visited: &mut HashSet<u32>,
        ranges: &mut Vec<PageLabelRange>,
        depth: usize,
        truncated: &mut bool,
    ) {
        if depth > 16 {
            *truncated = true;
            return;
        }
        if let Some(nums) = array_text(dict, "Nums") {
            let mut rest = nums.trim();
            while !rest.is_empty() {
                if ranges.len() >= 4096 {
                    *truncated = true;
                    break;
                }
                let token: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
                let Ok(start_page) = token.parse::<usize>() else {
                    *truncated = true;
                    break;
                };
                rest = rest[token.len()..].trim_start();
                let range_dict = if rest.starts_with("<<") {
                    let Some(v) = first_value_at(rest) else {
                        *truncated = true;
                        break;
                    };
                    rest = rest[v.len().min(rest.len())..].trim_start();
                    v.trim_start_matches("<<")
                        .trim_end_matches(">>")
                        .to_string()
                } else if let Some((num, used)) = parse_ref_len(rest) {
                    rest = rest[used..].trim_start();
                    match objects.get(&num) {
                        Some(o) => o.dict.clone(),
                        None => {
                            *truncated = true;
                            continue;
                        }
                    }
                } else {
                    *truncated = true;
                    break;
                };
                let style = top_name(&range_dict, "S").and_then(|s| match s.as_str() {
                    "D" => Some(PageLabelStyle::Decimal),
                    "R" => Some(PageLabelStyle::RomanUpper),
                    "r" => Some(PageLabelStyle::RomanLower),
                    "A" => Some(PageLabelStyle::AlphaUpper),
                    "a" => Some(PageLabelStyle::AlphaLower),
                    _ => None,
                });
                ranges.push(PageLabelRange {
                    start_page,
                    style,
                    // Prefix repeats on every label; cap it.
                    prefix: top_string(&range_dict, "P")
                        .map(|p| p.chars().take(256).collect())
                        .unwrap_or_default(),
                    // Clamp, never wrap: /St 4294967297 is not 1.
                    start_number: dict_int(&range_dict, "St")
                        .filter(|n| *n > 0)
                        .map(|n| n.min(u32::MAX as i64) as u32)
                        .unwrap_or(1),
                });
            }
        }
        for kid in dict_ref_list(dict, "Kids") {
            if visited.insert(kid) {
                match objects.get(&kid) {
                    Some(obj) => walk(&obj.dict, objects, visited, ranges, depth + 1, truncated),
                    None => *truncated = true,
                }
            } else {
                *truncated = true;
            }
        }
    }
    walk(
        &tree,
        objects,
        &mut HashSet::new(),
        &mut ranges,
        0,
        &mut truncated,
    );
    ranges.sort_by_key(|r| r.start_page);
    ranges.dedup_by_key(|r| r.start_page);
    (ranges, truncated)
}

/// Link annotations from every page's `/Annots` (references
/// and inline dicts). Capped; malformed links are kept with
/// an `Unresolved` target so the count stays honest. The bool
/// is `truncated`: the retained-link cap, the examined-annot
/// budget, or the quad-point cap dropped entries.
fn link_annotations(
    page_objects: &[u32],
    objects: &HashMap<u32, Object>,
    page_index: &HashMap<u32, usize>,
    named: &HashMap<String, Option<usize>>,
) -> (Vec<LinkAnnotation>, bool) {
    const MAX_LINKS: usize = 10_000;
    // Annot dicts cloned/examined across the whole document:
    // collecting every inline annot of a flooded page before
    // applying the link cap was the alloc escape.
    const MAX_ANNOTS_EXAMINED: usize = 100_000;
    let mut out = Vec::new();
    let mut truncated = false;
    let mut examined = 0usize;
    'pages: for (page, page_obj) in page_objects.iter().enumerate() {
        let Some(page_dict) = objects.get(page_obj).map(|o| o.dict.clone()) else {
            continue;
        };
        let mut annot_dicts: Vec<String> = Vec::new();
        for n in dict_ref_list(&page_dict, "Annots") {
            if examined + annot_dicts.len() >= MAX_ANNOTS_EXAMINED {
                truncated = true;
                break;
            }
            if let Some(o) = objects.get(&n) {
                annot_dicts.push(o.dict.clone());
            }
        }
        if annot_dicts.is_empty() {
            if let Some(single) = dict_ref(&page_dict, "Annots") {
                if let Some(o) = objects.get(&single) {
                    annot_dicts.push(o.dict.clone());
                }
            }
        }
        // Inline annot dicts inside the /Annots array.
        if let Some(arr) = array_text(&page_dict, "Annots") {
            let mut rest = arr.trim();
            while let Some(at) = rest.find("<<") {
                if examined + annot_dicts.len() >= MAX_ANNOTS_EXAMINED {
                    truncated = true;
                    break;
                }
                let Some(v) = first_value_at(&rest[at..]) else {
                    // Oversize/unbalanced inline annot: dropped,
                    // and the scan says so.
                    truncated = true;
                    break;
                };
                annot_dicts.push(
                    v.trim_start_matches("<<")
                        .trim_end_matches(">>")
                        .to_string(),
                );
                rest = rest[at + v.len().min(rest.len() - at)..].trim_start();
            }
        }
        examined += annot_dicts.len();
        for dict in annot_dicts {
            if top_name(&dict, "Subtype").as_deref() != Some("Link") {
                continue;
            }
            if out.len() >= MAX_LINKS {
                truncated = true;
                break 'pages;
            }
            let rect_nums = dict_float_array(&dict, "Rect", objects).unwrap_or_default();
            let rect = if rect_nums.len() >= 4 {
                [
                    rect_nums[0].min(rect_nums[2]),
                    rect_nums[1].min(rect_nums[3]),
                    rect_nums[0].max(rect_nums[2]),
                    rect_nums[1].max(rect_nums[3]),
                ]
            } else {
                [0.0, 0.0, 0.0, 0.0]
            };
            let quad_points = dict_float_array(&dict, "QuadPoints", objects)
                .map(|nums| {
                    if nums.len() > 64 * 8 {
                        truncated = true;
                    }
                    nums.chunks_exact(8)
                        .take(64)
                        .map(|c| [c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])
                        .collect()
                })
                .unwrap_or_default();
            let target = link_target(&dict, objects, page_index, named);
            out.push(LinkAnnotation {
                page,
                rect,
                quad_points,
                contents: top_string(&dict, "Contents").map(|c| c.chars().take(2048).collect()),
                target,
            });
        }
    }
    (out, truncated)
}

fn link_target(
    dict: &str,
    objects: &HashMap<u32, Object>,
    page_index: &HashMap<u32, usize>,
    named: &HashMap<String, Option<usize>>,
) -> LinkTarget {
    // Display form of a destination name: #xx unescaped, capped.
    let dest_name = |d: &str| -> String {
        let d = d.trim();
        let name = match d.strip_prefix('/') {
            Some(token) => unescape_name(token),
            None => d.trim_matches(['(', ')']).to_string(),
        };
        name.chars().take(1024).collect()
    };
    // Explicit /Dest wins over /A when both are present
    // (ISO 32000 Table 173: Dest is ignored if A present in
    // some readers; producers rarely write both — prefer the
    // action when it exists to match Acrobat).
    if let Some(action) = top_subdict(dict, "A", objects) {
        let kind = top_name(&action, "S").unwrap_or_default();
        match kind.as_str() {
            "GoTo" => {
                if let Some(d) = top_first_value(&action, "D") {
                    if let Some(page) = dest_value_page(&d, page_index, named) {
                        return LinkTarget::Page(page);
                    }
                    return LinkTarget::NamedUnresolved(dest_name(&d));
                }
                return LinkTarget::Unresolved("GoTo action without /D".into());
            }
            "URI" => {
                // Never hand back a silently truncated URI: a
                // capped target is a different destination.
                return match top_string_uncapped(&action, "URI") {
                    Some(uri) if uri.chars().count() <= 8192 => LinkTarget::Uri(uri),
                    Some(_) => LinkTarget::Unresolved("URI action target too long".into()),
                    None => LinkTarget::Unresolved("URI action without /URI".into()),
                };
            }
            "GoToR" | "GoToE" => {
                let file = top_string(&action, "F")
                    .or_else(|| {
                        top_subdict(&action, "F", objects)
                            .and_then(|f| dict_string(&f, "F").or_else(|| dict_string(&f, "UF")))
                    })
                    .unwrap_or_else(|| "(unnamed file)".into());
                let destination = top_first_value(&action, "D")
                    .map(|d| d.trim().trim_matches(['[', ']']).trim().to_string())
                    .unwrap_or_else(|| "first page".into());
                return LinkTarget::Remote { file, destination };
            }
            "" => return LinkTarget::Unresolved("action without /S".into()),
            other => return LinkTarget::Action(other.chars().take(256).collect()),
        }
    }
    if let Some(dest) = top_first_value(dict, "Dest") {
        if let Some(page) = dest_value_page(&dest, page_index, named) {
            return LinkTarget::Page(page);
        }
        return LinkTarget::NamedUnresolved(dest_name(&dest));
    }
    LinkTarget::Unresolved("no /Dest and no /A".into())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Byte index of `<tag` where the next char ends the tag
/// name (whitespace, `>` or `/`): `<dc:titleXYZ>` is not
/// `dc:title`, and `<rdf:link>` is not an `rdf:li`.
fn xmp_find_tag(xml: &str, tag: &str) -> Option<usize> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(rel) = xml[from..].find(&open) {
        let at = from + rel;
        match xml[at + open.len()..].chars().next() {
            Some(c) if c.is_whitespace() || c == '>' || c == '/' => return Some(at),
            _ => from = at + open.len(),
        }
    }
    None
}

/// Text of the first `<tag ...>text</tag>` (or its first
/// `rdf:li` child for Alt/Seq/Bag containers).
fn xmp_element(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let at = xmp_find_tag(xml, tag)?;
    let after = &xml[at + open.len()..];
    let gt = after.find('>')?;
    if after[..gt].ends_with('/') {
        return None;
    }
    let body = &after[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    let inner = &body[..end];
    if let Some(li) = xmp_find_tag(inner, "rdf:li") {
        let li_after = &inner[li..];
        let li_gt = li_after.find('>')?;
        let li_body = &li_after[li_gt + 1..];
        let li_end = li_body.find("</rdf:li>")?;
        let text = xml_unescape(li_body[..li_end].trim());
        return (!text.is_empty()).then_some(text);
    }
    let text = xml_unescape(inner.trim());
    (!text.is_empty() && !text.contains('<')).then_some(text)
}

fn xmp_list(xml: &str, tag: &str) -> Vec<String> {
    let Some(at) = xmp_find_tag(xml, tag) else {
        return Vec::new();
    };
    let after = &xml[at..];
    let close = format!("</{tag}>");
    let Some(end) = after.find(&close) else {
        return Vec::new();
    };
    let inner = &after[..end];
    let mut out = Vec::new();
    let mut rest = inner;
    while let Some(li) = xmp_find_tag(rest, "rdf:li") {
        let li_after = &rest[li..];
        let Some(gt) = li_after.find('>') else { break };
        let body = &li_after[gt + 1..];
        let Some(li_end) = body.find("</rdf:li>") else {
            break;
        };
        let text = xml_unescape(body[..li_end].trim());
        if !text.is_empty() {
            // Same per-field cap as every other XMP field.
            out.push(text.chars().take(4096).collect());
        }
        rest = &body[li_end + 9..];
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// Catalog `/Metadata` XMP packet, decoded (FlateDecode or
/// raw) and capped; a packet that does not decode or parse
/// yields `None`, never fabricated fields.
fn xmp_metadata(catalog: &str, objects: &HashMap<u32, Object>) -> Option<XmpMetadata> {
    let num = top_ref(catalog, "Metadata")?;
    let obj = objects.get(&num)?;
    let raw = obj.stream.as_ref()?;
    let bytes = decode_stream_strict_capped(&obj.dict, raw, 4 * 1024 * 1024).ok()?;
    let xml = String::from_utf8_lossy(&bytes);
    if !xml.contains("xmpmeta") && !xml.contains("RDF") {
        return None;
    }
    // Strip XML comments first: a commented-out
    // `<dc:title>Fake</dc:title>` ahead of the real element
    // must not spoof the document title. An unterminated
    // comment swallows the rest of the packet.
    let mut xml = xml.into_owned();
    while let Some(at) = xml.find("<!--") {
        match xml[at + 4..].find("-->") {
            Some(rel) => xml.replace_range(at..at + 4 + rel + 3, ""),
            None => {
                xml.truncate(at);
                break;
            }
        }
    }
    let xml = &xml;
    let cap = |s: Option<String>| s.map(|v| v.chars().take(4096).collect());
    let xmp = XmpMetadata {
        title: cap(xmp_element(&xml, "dc:title")),
        creators: xmp_list(&xml, "dc:creator"),
        description: cap(xmp_element(&xml, "dc:description")),
        keywords: cap(xmp_element(&xml, "pdf:Keywords")),
        producer: cap(xmp_element(&xml, "pdf:Producer")),
        create_date: cap(xmp_element(&xml, "xmp:CreateDate")),
        modify_date: cap(xmp_element(&xml, "xmp:ModifyDate")),
        metadata_date: cap(xmp_element(&xml, "xmp:MetadataDate")),
    };
    (!xmp.is_empty()).then_some(xmp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::sample_pdf;

    #[test]
    fn page_label_styles_and_lookup() {
        let ranges = vec![
            PageLabelRange {
                start_page: 0,
                style: Some(PageLabelStyle::RomanLower),
                prefix: String::new(),
                start_number: 1,
            },
            PageLabelRange {
                start_page: 2,
                style: Some(PageLabelStyle::Decimal),
                prefix: "A-".into(),
                start_number: 1,
            },
            PageLabelRange {
                start_page: 4,
                style: None,
                prefix: "Plate ".into(),
                start_number: 1,
            },
            PageLabelRange {
                start_page: 5,
                style: Some(PageLabelStyle::AlphaUpper),
                prefix: String::new(),
                start_number: 27,
            },
        ];
        let labels = page_labels(&ranges, 7);
        assert_eq!(labels, ["i", "ii", "A-1", "A-2", "Plate ", "AA", "BB"]);
        assert_eq!(page_for_label(&labels, "II"), Some(1));
        assert_eq!(page_for_label(&labels, "a-2"), Some(3));
        assert_eq!(page_for_label(&labels, "nope"), None);
        assert_eq!(page_labels(&[], 3), ["1", "2", "3"]);
        assert_eq!(roman(1994), "MCMXCIV");
    }

    #[test]
    fn links_sample_labels_dests_links_properties() {
        let scan = scan(&crate::sample::links_sample_pdf());
        assert!(scan.complete, "{:?}", scan.error);
        assert_eq!(
            page_labels(&scan.page_label_ranges, 4),
            ["i", "ii", "1", "2"]
        );
        assert_eq!(
            scan.named_destinations,
            vec![
                ("chapter-one".to_string(), Some(2)),
                ("chapter-two".to_string(), Some(3)),
                ("preface".to_string(), Some(1)),
            ]
        );
        // Outline destinations written as names resolve.
        let pages: Vec<Option<usize>> = scan.outline.iter().map(|o| o.page).collect();
        assert_eq!(pages, [Some(1), Some(2)]);
        assert_eq!(scan.links.len(), 5);
        assert!(scan.links.iter().all(|l| l.page == 0));
        assert_eq!(scan.links[0].target, LinkTarget::Page(2));
        assert_eq!(
            scan.links[0].contents.as_deref(),
            Some("Jump to chapter one")
        );
        assert_eq!(
            scan.links[1].target,
            LinkTarget::Uri("https://crabbyfiles.com".into())
        );
        assert!(
            matches!(&scan.links[2].target, LinkTarget::Remote { file, .. } if file == "companion.pdf")
        );
        assert_eq!(
            scan.links[3].target,
            LinkTarget::Action("JavaScript".into())
        );
        assert_eq!(
            scan.links[4].target,
            LinkTarget::NamedUnresolved("no-such-place".into())
        );
        let p = &scan.properties;
        assert_eq!(
            p.subject.as_deref(),
            Some("Page labels, links and properties")
        );
        assert_eq!(p.producer.as_deref(), Some("crabby-pdf sample generator"));
        assert_eq!(
            p.creation_date.as_deref(),
            Some("2026-12-17 21:00:00 -05:00")
        );
        assert_eq!(p.language.as_deref(), Some("en"));
        assert_eq!(p.page_mode.as_deref(), Some("UseOutlines"));
        let xmp = p.xmp.as_ref().expect("xmp packet parsed");
        assert_eq!(xmp.title.as_deref(), Some("Crabby Navigation Sample"));
        assert_eq!(xmp.creators, ["Crabby suite", "Leap-2 QA"]);
        assert_eq!(
            xmp.keywords.as_deref(),
            Some("navigation; links; page labels")
        );
    }

    #[test]
    fn pdf_date_formatting_keeps_precision_and_verbatim_garbage() {
        assert_eq!(format_pdf_date("D:20261217"), "2026-12-17");
        assert_eq!(
            format_pdf_date("D:20261217210000Z"),
            "2026-12-17 21:00:00 UTC"
        );
        assert_eq!(format_pdf_date("not a date"), "not a date");
        assert_eq!(format_pdf_date("D:2026"), "2026");
    }

    #[test]
    fn libreoffice_producer_link_annotation_parses() {
        // Real producer file: LibreOffice writes a /Link annot
        // for the document hyperlink (see fixtures README).
        let bytes = include_bytes!("../tests/fixtures/libreoffice-producer.pdf");
        let scan = scan(bytes);
        assert!(
            scan.links
                .iter()
                .any(|l| matches!(l.target, LinkTarget::Uri(_))),
            "expected a URI link, got {:?}",
            scan.links.iter().map(|l| &l.target).collect::<Vec<_>>()
        );
    }

    #[test]
    fn name_tree_truncated_inline_filespec_no_panic() {
        let pairs = name_tree_pairs("(a.txt) <<", 256);
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].2.is_none(), "{pairs:?}");
        let pairs = name_tree_pairs("(a.txt) <</Type /Filespec /F (caf\u{e9}.txt)", 256);
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].2.is_none(), "{pairs:?}");
    }

    #[test]
    fn name_tree_inline_filespec_non_ascii() {
        let pairs = name_tree_pairs("(a.txt) <</Type /Filespec /F (caf\u{e9}.txt)>>", 256);
        assert_eq!(pairs.len(), 1);
        let inline = pairs[0].2.as_deref().unwrap();
        assert!(inline.contains("caf\u{e9}.txt"), "{inline}");
    }

    #[test]
    fn refs_may_butt_against_delimiters() {
        // LibreOffice writes `61 0 R/Last`, `/Contents 2 0 R>>`
        // and `/Dest[1 0 R/XYZ ...]` with no whitespace after
        // the R keyword; a whitespace-token parser reads those
        // as no reference at all (empty outline, no page text).
        assert_eq!(parse_ref("61 0 R/Last 61 0 R"), Some(61));
        assert_eq!(parse_ref("2 0 R>>"), Some(2));
        assert_eq!(parse_ref("1 0 R/XYZ 56.7 773.189 0"), Some(1));
        assert_eq!(parse_ref("47 0 R/Resources 59 0 R"), Some(47));
        assert_eq!(parse_ref("5 0 R"), Some(5));
        assert_eq!(parse_ref("5 0 Rect"), None);
        assert_eq!(parse_ref("5 0"), None);
        assert_eq!(
            dict_ref_list("<</Kids[1 0 R 39 0 R]>>", "Kids"),
            vec![1, 39]
        );
        // Indirect /Length is an object reference, not a byte
        // count: the stream body must survive whole.
        let obj =
            split_stream(b"<</Length 3 0 R/Filter/FlateDecode>>\nstream\nabcdef\nendstream\n");
        assert_eq!(obj.stream.as_deref(), Some(b"abcdef".as_slice()));
        let obj = split_stream(b"<</Length 3>>\nstream\nabcdef\nendstream\n");
        assert_eq!(obj.stream.as_deref(), Some(b"abc".as_slice()));
    }

    #[test]
    fn scans_sample_outline_metadata_text() {
        let s = scan(&sample_pdf());
        assert!(s.complete);
        assert_eq!(s.title.as_deref(), Some("Crabby PDF Sample"));
        assert_eq!(s.author.as_deref(), Some("Crabby suite"));
        assert_eq!(s.page_objects.len(), 3);
        let mut flat = Vec::new();
        OutlineItem::flatten(&s.outline, &mut flat);
        assert_eq!(flat.len(), 3);
        assert_eq!(flat[0].title, "Welcome");
        assert_eq!(flat[0].page, Some(0));
        assert_eq!(flat[1].page, Some(1));
        assert_eq!(flat[2].page, Some(2));
        assert_eq!(s.page_texts.len(), 3);
        assert!(s.page_texts[0].contains("Crabby PDF"));
        assert!(s.page_texts[0].contains("Welcome"));
        assert!(s.page_texts[1].contains("crabby"));
        assert!(s.page_texts[2].contains("Print setup"));
    }

    #[test]
    fn xref_stream_and_object_stream_scan() {
        // Catalog/pages/outline/Info/font are inside the ObjStm;
        // the xref is a predictor-encoded stream with type
        // 0/1/2 entries. Everything must be visible.
        let s = scan(&crate::sample::compressed_sample_pdf());
        assert_eq!(s.error, None);
        assert!(s.complete, "{s:?}");
        assert_eq!(s.compressed_objects, 12);
        assert_eq!(s.title.as_deref(), Some("Compressed Crabby PDF"));
        assert_eq!(s.author.as_deref(), Some("Crabby suite"));
        assert_eq!(s.page_objects, vec![3, 4]);
        let mut flat = Vec::new();
        OutlineItem::flatten(&s.outline, &mut flat);
        assert_eq!(flat.len(), 2);
        assert_eq!(flat[0].title, "Compressed chapter");
        assert_eq!(flat[0].page, Some(0));
        assert_eq!(flat[1].title, "Form chapter");
        assert_eq!(flat[1].page, Some(1));
        assert_eq!(s.page_texts.len(), 2);
        assert!(s.page_texts[0].contains("quokka"), "{:?}", s.page_texts[0]);
        assert!(s.page_texts[1].contains("crabby"), "{:?}", s.page_texts[1]);
        // Search over the extracted text finds ObjStm-page text.
        let hits = crate::search::find_all(
            &s.page_texts,
            "quokka",
            crate::search::SearchOptions::default(),
        );
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|h| h.page == 0));
    }

    #[test]
    fn plain_xref_regression() {
        // The pre-existing plain-table sample still scans with
        // no compressed objects and no error.
        let s = scan(&sample_pdf());
        assert!(s.complete);
        assert_eq!(s.error, None);
        assert_eq!(s.compressed_objects, 0);
        assert_eq!(s.page_objects.len(), 3);
    }

    #[test]
    fn incremental_update_shadows_object_stream_copy() {
        // Append a plain revision of outline item 9 plus a
        // plain xref section whose /Prev points at the original
        // xref stream: newest wins for 9, the rest of the
        // object stream stays visible.
        let mut pdf = crate::sample::compressed_sample_pdf();
        let text = latin1(&pdf);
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
            b"9 0 obj\n<< /Title (Renamed chapter) /Parent 8 0 R /Next 10 0 R \
              /Dest [3 0 R /XYZ 0 792 0] >>\nendobj\n",
        );
        let xref_at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n9 1\n{obj_at:010} 00000 n \n\
                 trailer\n<< /Size 17 /Root 1 0 R /Info 14 0 R /Prev {prev} >>\n\
                 startxref\n{xref_at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let s = scan(&pdf);
        assert_eq!(s.error, None);
        assert!(s.complete, "{s:?}");
        assert_eq!(s.outline[0].title, "Renamed chapter");
        assert_eq!(s.outline[1].title, "Form chapter");
        assert_eq!(s.page_objects, vec![3, 4]);
    }

    #[test]
    fn object_stream_behind_plain_xref_table() {
        // Hybrid shape: replace the xref stream with a plain
        // table listing only the plain objects (5, 6, 15). The
        // contained catalog/pages must still be recovered by
        // expanding the object stream.
        let pdf = crate::sample::compressed_sample_pdf();
        let text = latin1(&pdf);
        let cut = text.find("\n16 0 obj").unwrap() + 1;
        let mut out = pdf[..cut].to_vec();
        let offset_of = |num: u32| text.find(&format!("\n{num} 0 obj")).unwrap() + 1;
        let xref_at = out.len();
        out.extend_from_slice(b"xref\n5 2\n");
        for num in [5, 6] {
            out.extend_from_slice(format!("{:010} 00000 n \n", offset_of(num)).as_bytes());
        }
        out.extend_from_slice(b"15 1\n");
        out.extend_from_slice(format!("{:010} 00000 n \n", offset_of(15)).as_bytes());
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size 17 /Root 1 0 R /Info 14 0 R >>\n\
                 startxref\n{xref_at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let s = scan(&out);
        assert_eq!(s.error, None);
        assert!(s.complete, "{s:?}");
        assert_eq!(s.title.as_deref(), Some("Compressed Crabby PDF"));
        assert_eq!(s.page_objects, vec![3, 4]);
        assert!(s.page_texts[0].contains("quokka"));
    }

    #[test]
    fn hybrid_reference_table_plus_stream_scan() {
        // Word/Excel hybrid shape: table subsections cover
        // only plain objects, /XRefStm stream subsections
        // only the compressed type-2 entries. Both halves
        // must merge or catalog/pages/Info are lost.
        let s = scan(&crate::sample::hybrid_sample_pdf());
        assert_eq!(s.error, None);
        assert!(s.complete, "{s:?}");
        assert_eq!(s.title.as_deref(), Some("Hybrid Crabby PDF"));
        assert_eq!(s.page_objects, vec![3, 4]);
        assert_eq!(s.compressed_objects, 8);
        assert_eq!(s.outline[0].title, "Hybrid chapter");
        assert!(s.page_texts[0].contains("quokka"), "{:?}", s.page_texts[0]);
        assert!(s.page_texts[1].contains("rendezvous"));
    }

    #[test]
    fn hybrid_conflicting_entries_stream_wins() {
        // Table vs stream conflicts (see sample builder):
        // stale decoy content/Info in the table, a table-`f`
        // plain object, and a table-`n` object the stream
        // frees. Every one must resolve the stream's way.
        let pdf = crate::sample::hybrid_conflicting_sample_pdf();
        let s = scan(&pdf);
        assert_eq!(s.error, None);
        assert!(s.complete, "{s:?}");
        assert_eq!(s.title.as_deref(), Some("Hybrid Crabby PDF"));
        assert_eq!(s.author.as_deref(), Some("Crabby suite"));
        assert!(s.page_texts[0].contains("quokka"), "{:?}", s.page_texts[0]);
        assert!(
            !s.page_texts[0].contains("Stale"),
            "table decoy content must not win: {:?}",
            s.page_texts[0]
        );
        assert!(s.page_texts[1].contains("rendezvous"));
        let parsed = parse_document(&pdf);
        assert!(
            !parsed.objects.contains_key(&13),
            "stream type-0 must delete table-`n` object 13"
        );
    }

    #[test]
    fn hybrid_newer_revision_wins_over_stream() {
        // An incremental update on top of a hybrid file: the
        // update's plain Info (10) must shadow the hybrid
        // stream's type-2 entry, even though the stream wins
        // over its own revision's table.
        let mut pdf = crate::sample::hybrid_sample_pdf();
        let text = latin1(&pdf);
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
            b"10 0 obj\n<< /Title (Updated hybrid title) /Author (Crabby suite) >>\nendobj\n",
        );
        let xref_at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n10 1\n{obj_at:010} 00000 n \n\
                 trailer\n<< /Size 13 /Root 1 0 R /Info 10 0 R /Prev {prev} >>\n\
                 startxref\n{xref_at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let s = scan(&pdf);
        assert_eq!(s.error, None);
        assert!(s.complete, "{s:?}");
        assert_eq!(s.title.as_deref(), Some("Updated hybrid title"));
        assert_eq!(s.page_objects, vec![3, 4]);
    }

    /// Hybrid sample with the trailer `/XRefStm` value replaced.
    /// The trailer sits after every object and the table, so
    /// changing its length moves nothing the offsets name.
    fn hybrid_with_xref_stm(value: &str) -> Vec<u8> {
        let pdf = crate::sample::hybrid_sample_pdf();
        let at = pdf
            .windows(9)
            .position(|w| w == b"/XRefStm ")
            .expect("hybrid trailer has /XRefStm")
            + 9;
        let digits = pdf[at..].iter().take_while(|b| b.is_ascii_digit()).count();
        let mut out = pdf[..at].to_vec();
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(&pdf[at + digits..]);
        out
    }

    #[test]
    fn hybrid_corrupt_xref_stm_pointers_report_honestly() {
        // Every corrupt companion pointer must surface in
        // `error` (scan incomplete), never be silently ignored
        // as if the file were a plain table-only document —
        // while the table half plus the plain-scan/object-
        // stream fallback still recovers the document, so the
        // reader is told "recovered, but defective", not handed
        // a fake-empty or fake-complete result.
        let pdf = crate::sample::hybrid_sample_pdf();
        let table_at = {
            let text = latin1(&pdf);
            text.rfind("startxref")
                .and_then(|at| {
                    text[at + 9..]
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                })
                .unwrap()
        };
        let plain_obj_at = pdf.windows(7).position(|w| w == b"5 0 obj").unwrap();
        let objstm_at = pdf.windows(8).position(|w| w == b"11 0 obj").unwrap();
        let mid_object_at = pdf.windows(12).position(|w| w == b"(Hybrid PDF)").unwrap();
        // A stale classic table appended after %%EOF: pointing
        // /XRefStm at it must not merge it with companion
        // (stream-wins) precedence over this revision's table.
        let mut stale_table = pdf.clone();
        let stale_at = stale_table.len();
        stale_table.extend_from_slice(
            b"xref\n10 1\n0000000000 65535 f \n\
              trailer\n<< /Size 13 /Root 1 0 R /Info 10 0 R >>\n",
        );
        let stale_table = {
            let at = stale_table
                .windows(9)
                .position(|w| w == b"/XRefStm ")
                .unwrap()
                + 9;
            let digits = stale_table[at..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let mut out = stale_table[..at].to_vec();
            out.extend_from_slice(stale_at.to_string().as_bytes());
            out.extend_from_slice(&stale_table[at + digits..]);
            out
        };
        // Companion stream present but its /W is corrupt.
        let mut bad_w = pdf.clone();
        let w_at = bad_w.windows(9).position(|w| w == b"/W [1 4 2").unwrap();
        bad_w[w_at + 8] = b'9';

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("past end of file", hybrid_with_xref_stm("999999")),
            (
                "plain content object",
                hybrid_with_xref_stm(&plain_obj_at.to_string()),
            ),
            (
                "object stream, not xref stream",
                hybrid_with_xref_stm(&objstm_at.to_string()),
            ),
            (
                "middle of an object",
                hybrid_with_xref_stm(&mid_object_at.to_string()),
            ),
            ("negative offset", hybrid_with_xref_stm("-5")),
            ("name value", hybrid_with_xref_stm("/Nowhere")),
            ("indirect reference", hybrid_with_xref_stm("12 0 R")),
            ("fractional offset", hybrid_with_xref_stm("12.5")),
            (
                "self-pointer at own table",
                hybrid_with_xref_stm(&table_at.to_string()),
            ),
            ("classic table, not stream", stale_table),
            ("corrupt companion /W", bad_w),
        ];
        for (name, bytes) in cases {
            let s = scan(&bytes);
            let error = s
                .error
                .as_deref()
                .unwrap_or_else(|| panic!("{name}: corrupt /XRefStm must be reported"));
            assert!(
                error.contains("XRefStm"),
                "{name}: error must name /XRefStm, got {error:?}"
            );
            assert!(!s.complete, "{name}: scan must not claim complete");
            assert_eq!(
                s.title.as_deref(),
                Some("Hybrid Crabby PDF"),
                "{name}: table half + fallback still recovers Info"
            );
            assert_eq!(s.page_objects, vec![3, 4], "{name}: pages recover");
            assert!(
                s.page_texts[0].contains("quokka"),
                "{name}: page text recovers: {:?}",
                s.page_texts
            );
        }
    }

    #[test]
    fn incremental_free_entry_shadows_older_object() {
        // Update section frees Info (10) and the first outline
        // item (12): neither the older xref entries nor the
        // plain-scan fallback may resurrect them.
        let mut pdf = sample_pdf();
        let text = latin1(&pdf);
        let prev: usize = text
            .rfind("startxref")
            .and_then(|at| {
                text[at + 9..]
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
            })
            .unwrap();
        let xref_at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n10 1\n0000000000 65535 f \n12 1\n0000000000 65535 f \n\
                 trailer\n<< /Size 21 /Root 1 0 R /Info 10 0 R /Prev {prev} >>\n\
                 startxref\n{xref_at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let s = scan(&pdf);
        // The freed outline item is not resurrected, and the
        // dangling /First reference it leaves behind is a
        // structural defect the scan reports (proof7): the
        // outline is empty because its entry is gone, not
        // because the document has no outline.
        assert!(
            s.error
                .as_deref()
                .is_some_and(|e| e.contains("outline entry object 12 is missing")),
            "error: {:?}",
            s.error
        );
        assert!(!s.complete, "{s:?}");
        assert_eq!(s.title, None, "freed Info must stay deleted");
        assert!(s.outline.is_empty(), "freed outline item must stay deleted");
        assert_eq!(s.page_objects.len(), 3);
    }

    #[test]
    fn linearized_scan_validates_and_recovers_main_section() {
        let pdf = crate::sample::linearized_sample_pdf();
        let s = scan(&pdf);
        assert!(s.complete, "{s:?}");
        let lin = s.linearization.expect("linearization reported");
        assert!(lin.is_clean(), "{:?}", lin.warnings);

        // Blank the first-page trailer's /Prev (same byte
        // length): the chain from startxref then reaches only
        // the first-page section, so the main section must be
        // recovered through /T in the linearization
        // dictionary, with a warning.
        let mut broken = pdf.clone();
        // Byte offsets: latin-1 string indices drift past the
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
        let s = scan(&broken);
        assert_eq!(s.error, None);
        assert!(s.complete, "{s:?}");
        assert_eq!(s.title.as_deref(), Some("Linearized Crabby PDF"));
        assert_eq!(s.page_objects, vec![9, 1]);
        assert!(s.page_texts[0].contains("First page first"));
        assert!(s.page_texts[1].contains("rendezvous"));
        let lin = s.linearization.unwrap();
        assert!(
            lin.warnings
                .iter()
                .any(|w| w.contains("did not reach the main")),
            "{:?}",
            lin.warnings
        );
    }

    #[test]
    fn corrupt_object_stream_is_an_honest_error() {
        // Flip bytes inside the ObjStm FlateDecode payload: the
        // scan must report the failure, not a fake empty doc.
        let mut pdf = crate::sample::compressed_sample_pdf();
        let text = latin1(&pdf);
        let dict_at = text.find("/Type /ObjStm").unwrap();
        let stream_at = text[dict_at..].find("stream\n").unwrap() + dict_at + 7;
        for i in 0..16 {
            pdf[stream_at + 4 + i] ^= 0xff;
        }
        let s = scan(&pdf);
        assert!(!s.complete);
        let error = s.error.expect("corrupt ObjStm must be reported");
        assert!(error.contains("object stream 15"), "{error}");
        assert!(s.page_objects.is_empty());
    }

    #[test]
    fn corrupt_xref_stream_is_an_honest_error() {
        // /W with two fields instead of three.
        let pdf = crate::sample::compressed_sample_pdf();
        let text = latin1(&pdf);
        let at = text.find("/W [1 4 2]").unwrap();
        let mut out = pdf[..at].to_vec();
        out.extend_from_slice(b"/W [1 4]");
        out.extend_from_slice(&pdf[at + "/W [1 4 2]".len()..]);
        let s = scan(&out);
        assert!(!s.complete);
        let error = s.error.expect("corrupt xref stream must be reported");
        assert!(error.contains("/W"), "{error}");
    }

    #[test]
    fn encrypted_pdf_is_an_honest_error() {
        // /Encrypt in the xref stream dictionary.
        let pdf = crate::sample::compressed_sample_pdf();
        let text = latin1(&pdf);
        let at = text.find("/Root 1 0 R").unwrap();
        let mut out = pdf[..at].to_vec();
        out.extend_from_slice(b"/Encrypt 99 0 R ");
        out.extend_from_slice(&pdf[at..]);
        let s = scan(&out);
        assert!(!s.complete);
        let error = s.error.expect("encryption must be reported");
        assert!(error.contains("encrypted"), "{error}");
        assert!(s.outline.is_empty() && s.page_texts.is_empty());
    }

    #[test]
    fn extract_text_operators() {
        let content = b"BT (Hello) Tj [(wor) -300 (ld)] TJ (again) ' ET";
        let text = extract_text(content);
        assert!(text.contains("Hello"));
        assert!(text.contains("wor ld"));
        assert!(text.contains("again"));
    }

    #[test]
    fn literal_escapes_and_utf16() {
        assert_eq!(decode_pdf_string(b"a\\(b"), "a\\(b"); // raw bytes
        let (bytes, _) = read_literal(b"a\\(b\\051c)", 0);
        assert_eq!(decode_pdf_string(&bytes), "a(b)c");
        assert_eq!(decode_pdf_string(&[0xfe, 0xff, 0, b'H', 0, b'i']), "Hi");
    }

    #[test]
    fn garbage_scans_empty() {
        let s = scan(b"not a pdf at all");
        assert!(!s.complete);
        assert!(s.outline.is_empty());
    }

    /// zlib stream using stored (uncompressed) DEFLATE blocks —
    /// enough to exercise the FlateDecode path without a
    /// compressor dependency.
    fn zlib_stored(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        for (idx, chunk) in data.chunks(65535).enumerate() {
            let last = (idx + 1) * 65535 >= data.len();
            out.push(u8::from(last));
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend_from_slice(&((b << 16) | a).to_be_bytes());
        out
    }

    fn make_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut pdf = b"%PDF-1.5\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    fn stream_obj(dict_extra: &str, data: &[u8]) -> Vec<u8> {
        let mut out = format!("<< /Length {} {dict_extra} >>\nstream\n", data.len()).into_bytes();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\nendstream");
        out
    }

    #[test]
    fn simple_font_differences_encoding_extracts_real_text() {
        // Subset simple font: codes 1..6 remapped by
        // /Differences to C r a b fi Euro; code 65 keeps the
        // WinAnsi base. Byte fallback would extract controls.
        let content = b"BT /F1 12 Tf <01020304050641> Tj ET";
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /Font << /F1 6 0 R /F2 7 0 R >> >> \
               /Contents 5 0 R >>"
                .to_vec(),
            b"<< >>".to_vec(),
            stream_obj("", content),
            b"<< /Type /Font /Subtype /TrueType /BaseFont /Subset \
               /Encoding << /Type /Encoding \
               /BaseEncoding /WinAnsiEncoding \
               /Differences [1 /C /r /a /b /fi /Euro] >> >>"
                .to_vec(),
            // Referenced encoding dict with uniXXXX names.
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Other \
               /Encoding 8 0 R >>"
                .to_vec(),
            b"<< /Differences [65 /uni03B1 /u03B2 /Omega.swash] >>".to_vec(),
        ];
        let s = scan(&make_pdf(&objects));
        assert!(
            s.page_texts[0].contains("Crab\u{fb01}\u{20ac}A"),
            "Differences remap: {:?}",
            s.page_texts[0]
        );
        // Direct map checks: referenced dict, uni/u forms,
        // suffix stripping, unknown name keeps base.
        let mut objs: HashMap<u32, Object> = HashMap::new();
        objs.insert(
            8,
            Object {
                dict: "<< /Differences [65 /uni03B1 /u03B2 /Omega.swash \
                       /nosuchglyph] >>"
                    .into(),
                stream: None,
            },
        );
        let map = font_encoding_map("<< /Subtype /Type1 /Encoding 8 0 R >>", &objs).unwrap();
        assert_eq!(map.decode(&[65, 66, 67, 68]), "\u{3b1}\u{3b2}\u{3a9}D");
        // Named non-WinAnsi base without differences: no map
        // claimed (byte fallback stays).
        assert!(
            font_encoding_map("<< /Subtype /Type1 /Encoding /MacRomanEncoding >>", &objs).is_none()
        );
        assert_eq!(glyph_name_unicode("Eacute").as_deref(), Some("\u{c9}"));
        assert_eq!(glyph_name_unicode("uni00410042").as_deref(), Some("AB"));
        assert_eq!(glyph_name_unicode("nosuchglyph"), None);
    }

    #[test]
    fn cid_font_text_extracts_via_tounicode() {
        // F2: Type0 CID font, FlateDecode ToUnicode, resources
        // inherited from the Pages node; content selects it via
        // the escaped name /F#32. F1: plain WinAnsi, no CMap.
        // F3: inline font dict inside a referenced Resources
        // dict, selected in the first Contents stream and used
        // in the second (font state carries across the array).
        let cmap_f2 = b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
            6 beginbfchar <0001> <0043> <0002> <0072> <0003> <0061> \
            <0004> <0062> <0005> <0078> <0006> <0079> endbfchar";
        let cmap_f3 = b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
            2 beginbfchar <0001> <005A> <0002> <0071> endbfchar";
        let content1 = b"BT /F#32 12 Tf <0001000200030004> Tj \
            [<0005> -300 <0006>] TJ ET BT /F1 12 Tf ( plain) Tj ET";
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 \
               /Resources << /Font << /F2 7 0 R /F1 8 0 R >> >> >>"
                .to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources 9 0 R /Contents [6 0 R 10 0 R] >>"
                .to_vec(),
            stream_obj("", content1),
            stream_obj("", b"BT /F3 12 Tf"),
            b"<< /Type /Font /Subtype /Type0 /BaseFont /ABCDEE+Subset \
               /DescendantFonts [12 0 R] /ToUnicode 13 0 R >>"
                .to_vec(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
               /Encoding /WinAnsiEncoding >>"
                .to_vec(),
            b"<< /Font << /F3 << /Type /Font /Subtype /Type0 /ToUnicode 11 0 R >> >> >>".to_vec(),
            stream_obj("", b"<00010002> Tj ET"),
            stream_obj("", cmap_f3),
            b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /ABCDEE+Subset >>".to_vec(),
            stream_obj("/Filter /FlateDecode", &zlib_stored(cmap_f2)),
        ];
        let s = scan(&make_pdf(&objects));
        assert!(s.complete);
        assert_eq!(s.page_texts.len(), 2);
        assert!(
            s.page_texts[0].contains("Crab"),
            "CID codes via inherited-resource ToUnicode: {:?}",
            s.page_texts[0]
        );
        assert!(
            s.page_texts[0].contains("x y"),
            "TJ array: {:?}",
            s.page_texts[0]
        );
        assert!(
            s.page_texts[0].contains("plain"),
            "WinAnsi fallback font: {:?}",
            s.page_texts[0]
        );
        assert!(
            !s.page_texts[0].contains('\u{fffd}'),
            "no unknown glyphs: {:?}",
            s.page_texts[0]
        );
        assert_eq!(s.page_texts[1], "Zq", "inline font + contents-array carry");
    }

    #[test]
    fn extract_switches_fonts_mid_stream() {
        let mut fonts = HashMap::new();
        fonts.insert(
            "F2".to_string(),
            crate::cmap::parse_cmap(
                b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
                  1 beginbfchar <0001> <03A9> endbfchar",
            ),
        );
        let text = extract_text_with_fonts(
            b"BT /F2 12 Tf <0001> Tj /F9 12 Tf (raw) Tj /F2 12 Tf <0001> Tj ET",
            &fonts,
        );
        assert_eq!(text.trim(), "\u{3a9}raw\u{3a9}");
    }

    #[test]
    fn form_xobject_text_extracted_in_drawing_order() {
        // Header-style form with its own resources: its /F1 is a
        // CID font with ToUnicode (the page /F1 is plain
        // Helvetica — same name, different font, must not leak
        // either way). The form invokes a nested form with no
        // /Resources of its own, which therefore resolves /F1
        // against the page (Helvetica), not the enclosing form's
        // CID font. The page also draws
        // an image XObject whose stream bytes contain fake text
        // operators, and selects the form by an escaped name.
        let cmap = b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
            1 beginbfchar <0001> <03A9> endbfchar";
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /Font << /F1 7 0 R >> \
                              /XObject << /Fm1 5 0 R /Im1 8 0 R >> >> \
               /Contents 4 0 R >>"
                .to_vec(),
            stream_obj(
                "",
                b"BT /F1 12 Tf (Before) Tj ET q /Fm#31 Do Q /Im1 Do \
                  /Nope Do BT (After) Tj ET",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 200 50] \
                 /Resources << /Font << /F1 6 0 R >> \
                                /XObject << /Inner 9 0 R >> >>",
                b"BT /F1 12 Tf <0001> Tj ET /Inner Do",
            ),
            b"<< /Type /Font /Subtype /Type0 /BaseFont /ABCDEE+Subset \
               /ToUnicode 10 0 R >>"
                .to_vec(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            stream_obj(
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 \
                 /ColorSpace /DeviceGray /BitsPerComponent 8",
                b"BT (fake image text) Tj ET",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 20]",
                b"BT /F1 12 Tf (inner) Tj ET",
            ),
            stream_obj("", cmap),
        ];
        let s = scan(&make_pdf(&objects));
        assert!(s.complete, "{:?}", s.error);
        let text = &s.page_texts[0];
        let pos = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle:?} missing from {text:?}"))
        };
        assert!(pos("Before") < pos("\u{3a9}"), "{text:?}");
        assert!(pos("\u{3a9}") < pos("inner"), "{text:?}");
        assert!(pos("inner") < pos("After"), "{text:?}");
        assert!(!text.contains("fake image text"), "{text:?}");
    }

    #[test]
    fn form_cycles_terminate_and_repeats_still_extract() {
        // A invokes B, B invokes A and itself: the recursive
        // invocations are skipped, but invoking A a second time
        // from the page (a repeated header) extracts again.
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /XObject << /A 5 0 R /B 6 0 R >> >> \
               /Contents 4 0 R >>"
                .to_vec(),
            stream_obj("", b"/A Do /A Do"),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 20]",
                b"BT (alpha) Tj ET /B Do",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 20]",
                b"BT (beta) Tj ET /A Do /B Do",
            ),
        ];
        let s = scan(&make_pdf(&objects));
        assert_eq!(
            s.page_texts[0].matches("alpha").count(),
            2,
            "{:?}",
            s.page_texts
        );
        assert_eq!(
            s.page_texts[0].matches("beta").count(),
            2,
            "{:?}",
            s.page_texts
        );
    }

    #[test]
    fn form_font_shadowing_filter_and_malformed_forms() {
        // Page /F1 has a ToUnicode map (<0001> -> Omega). Form
        // /Shadow redefines /F1 as a plain font with no map: its
        // <0001> must NOT decode through the page map. Form
        // /Inherit defines no fonts: the page map applies. An
        // LZW-filtered form, a /FormX subtype and a form with an
        // unterminated literal are skipped/handled without
        // garbage or a hang.
        let cmap = b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
            1 beginbfchar <0001> <03A9> endbfchar";
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /Font << /F1 11 0 R >> \
                              /XObject << /Shadow 5 0 R /Inherit 6 0 R \
                                          /Lzw 7 0 R /NotForm 8 0 R \
                                          /Broken 9 0 R >> >> \
               /Contents 4 0 R >>"
                .to_vec(),
            stream_obj(
                "",
                b"BT (start) Tj ET /Shadow Do /Inherit Do /Lzw Do \
                  /NotForm Do /Broken Do BT (end) Tj ET",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 20] \
                 /Resources << /Font << /F1 10 0 R >> >>",
                b"BT /F1 12 Tf <0001> Tj (shadow) Tj ET",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 20]",
                b"BT /F1 12 Tf <0001> Tj ET",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 20] \
                 /Filter /LZWDecode",
                b"BT (lzw garbage) Tj ET",
            ),
            stream_obj(
                "/Type /XObject /Subtype /FormX /BBox [0 0 100 20]",
                b"BT (not a form) Tj ET",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 20]",
                b"BT (unterminated",
            ),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            b"<< /Type /Font /Subtype /Type0 /ToUnicode 12 0 R >>".to_vec(),
            stream_obj("", cmap),
        ];
        let pdf = make_pdf(&objects);
        let s = scan(&pdf);
        let text = &s.page_texts[0];
        assert_eq!(
            text.matches("\u{3a9}").count(),
            1,
            "only inherited: {text:?}"
        );
        assert!(text.contains("shadow"), "{text:?}");
        assert!(!text.contains("lzw garbage"), "{text:?}");
        assert!(!text.contains("not a form"), "{text:?}");
        assert!(text.contains("start") && text.contains("end"), "{text:?}");
        // Every truncation of the whole file scans without panic.
        for cut in (0..pdf.len()).step_by(7) {
            let _ = scan(&pdf[..cut]);
        }
    }

    #[test]
    fn form_nesting_depth_is_capped() {
        // A 24-deep chain of forms, each invoking the next:
        // extraction enters MAX_FORM_DEPTH levels and stops,
        // rather than following a pathological producer file
        // arbitrarily deep.
        let depth = 24usize;
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /XObject << /Next 5 0 R >> >> \
               /Contents 4 0 R >>"
                .to_vec(),
            stream_obj("", b"/Next Do"),
        ];
        for level in 0..depth {
            let next = 6 + level;
            objects.push(stream_obj(
                &format!(
                    "/Type /XObject /Subtype /Form /BBox [0 0 100 20] \
                     /Resources << /XObject << /Next {next} 0 R >> >>"
                ),
                format!("BT (level{level}) Tj ET /Next Do").as_bytes(),
            ));
        }
        let s = scan(&make_pdf(&objects));
        let text = &s.page_texts[0];
        assert!(text.contains("level0"), "{text:?}");
        assert!(
            text.contains(&format!("level{}", MAX_FORM_DEPTH - 1)),
            "{text:?}"
        );
        assert!(
            !text.contains(&format!("level{MAX_FORM_DEPTH}")),
            "past the cap: {text:?}"
        );
    }

    #[test]
    fn page_runs_enter_forms_at_matrix_position() {
        // Header form drawn last, internal origin (0,0), placed
        // at the top by /Matrix (indirect reference form): its
        // run must sit at y=720 and read first in layout order,
        // while flat page text keeps drawing order. An image
        // XObject and an unknown name contribute no runs.
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /Font << /F1 7 0 R >> \
                              /XObject << /Head 5 0 R /Im1 8 0 R >> >> \
               /Contents 4 0 R >>"
                .to_vec(),
            stream_obj(
                "",
                b"BT /F1 12 Tf 72 700 Td (body line) Tj ET /Im1 Do /Nope Do \
                  q 1 0 0 1 0 0 cm /Head Do Q",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 612 20] /Matrix 9 0 R",
                b"BT /F1 12 Tf 72 0 Td (page header) Tj ET",
            ),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            stream_obj(
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 \
                 /ColorSpace /DeviceGray /BitsPerComponent 8",
                b"BT (fake image text) Tj ET",
            ),
            b"[1 0 0 1 0 720]".to_vec(),
        ];
        let s = scan(&make_pdf(&objects));
        assert!(s.complete, "{:?}", s.error);
        assert_eq!(s.page_runs.len(), 1);
        let runs = &s.page_runs[0];
        let texts: Vec<&str> = runs.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["body line", "page header"], "{runs:?}");
        assert_eq!((runs[1].x, runs[1].y), (72.0, 720.0));
        assert_eq!(crate::extract::layout_text(runs), "page header\nbody line");
        // Flat text is unchanged: drawing order, form included.
        assert!(s.page_texts[0].find("body line") < s.page_texts[0].find("page header"));
    }
    #[test]
    fn optional_content_visibility_in_flat_and_layout_text() {
        // Synthetic spec-built fixture (ISO 32000 \u{00a7}8.11),
        // cross-checked with Poppler 24.02 pdftotext/pdftoppm:
        // BaseState/ON/OFF, OCMD AnyOn/AllOn, /VE And/Not and
        // nesting agree. Two deliberate divergences, both
        // Acrobat/PDFium behaviour Poppler ignores: the
        // /Design-intent group listed in /OFF still shows, and
        // the /AS View application applies the group's
        // /Usage /ViewState /OFF. An unsupported /VE operator
        // hides its content and warns.
        let content = b"BT /F1 12 Tf 72 720 Td (Always) Tj ET \
            /OC /On BDC BT /F1 12 Tf 72 700 Td (OnGroup) Tj ET EMC \
            /OC /Off BDC BT /F1 12 Tf 72 680 Td (OffGroup) Tj ET EMC \
            /OC /Design BDC BT /F1 12 Tf 72 660 Td (DesignGroup) Tj ET EMC \
            /OC /Usage BDC BT /F1 12 Tf 72 640 Td (UsageGroup) Tj ET EMC \
            /OC /AnyOn BDC BT /F1 12 Tf 72 620 Td (AnyOnMember) Tj ET EMC \
            /OC /AllOn BDC BT /F1 12 Tf 72 600 Td (AllOnMember) Tj ET EMC \
            /OC /VE BDC BT /F1 12 Tf 72 580 Td (VEExpression) Tj ET EMC \
            /OC /BadVE BDC BT /F1 12 Tf 72 560 Td (BadExpression) Tj ET EMC \
            /OC /On BDC /OC /Off BDC BT /F1 12 Tf 72 540 Td (NestedHidden) Tj ET EMC \
            BT /F1 12 Tf 72 520 Td (NestedVisible) Tj ET EMC \
            /OC << /Type /OCMD /OCGs [6 0 R 7 0 R] /P /AllOn >> BDC \
            BT /F1 12 Tf 72 500 Td (InlineHidden) Tj ET EMC \
            /HiddenForm Do /VisibleForm Do";
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R] \
               /D << /BaseState /ON /ON [6 0 R 9 0 R] /OFF [7 0 R 8 0 R] \
                     /AS [<< /Event /View /Category [/View] /OCGs [9 0 R] >>] >> >> >>"
                .to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /Font << /F1 5 0 R >> \
                             /Properties << /On 6 0 R /Off 7 0 R /Design 8 0 R /Usage 9 0 R \
                                            /AnyOn 10 0 R /AllOn 11 0 R /VE 12 0 R /BadVE 13 0 R >> \
                             /XObject << /HiddenForm 14 0 R /VisibleForm 15 0 R >> >> \
               /Contents 4 0 R >>"
                .to_vec(),
            stream_obj("", content),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            b"<< /Type /OCG /Name (On layer) >>".to_vec(),
            b"<< /Type /OCG /Name (Off layer) >>".to_vec(),
            b"<< /Type /OCG /Name (Design layer) /Intent /Design >>".to_vec(),
            b"<< /Type /OCG /Name (Usage layer) \
               /Usage << /View << /ViewState /OFF >> >> >>"
                .to_vec(),
            b"<< /Type /OCMD /OCGs [6 0 R 7 0 R] /P /AnyOn >>".to_vec(),
            b"<< /Type /OCMD /OCGs [6 0 R 7 0 R] /P /AllOn >>".to_vec(),
            b"<< /Type /OCMD /VE [/And 6 0 R [/Not 7 0 R]] >>".to_vec(),
            b"<< /Type /OCMD /VE [/Xor 6 0 R 7 0 R] >>".to_vec(),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 200 20] /OC 7 0 R",
                b"BT /F1 12 Tf 72 480 Td (FormSecret) Tj ET",
            ),
            // Visible form (own /OC is the ON group) whose
            // /Properties shadow the page's: its /Off names the
            // ON group and its /On names the OFF group.
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 612 792] /OC 6 0 R \
                 /Resources << /Properties << /Off 6 0 R /On 7 0 R >> >>",
                b"/OC /Off BDC BT /F1 12 Tf 72 460 Td (FormShown) Tj ET EMC \
                  /OC /On BDC BT /F1 12 Tf 72 440 Td (FormHidden) Tj ET EMC",
            ),
        ];
        let s = scan(&make_pdf(&objects));
        assert!(s.complete, "{:?}", s.error);
        let shown = [
            "Always",
            "OnGroup",
            "DesignGroup",
            "AnyOnMember",
            "VEExpression",
            "NestedVisible",
            "FormShown",
        ];
        let hidden = [
            "OffGroup",
            "UsageGroup",
            "AllOnMember",
            "BadExpression",
            "NestedHidden",
            "InlineHidden",
            "FormSecret",
            "FormHidden",
        ];
        for needle in shown {
            assert!(
                s.page_texts[0].contains(needle),
                "flat missing {needle}: {:?}",
                s.page_texts[0]
            );
        }
        for needle in hidden {
            assert!(
                !s.page_texts[0].contains(needle),
                "flat leaked {needle}: {:?}",
                s.page_texts[0]
            );
        }
        let layout = crate::extract::layout_text(&s.page_runs[0]);
        for needle in shown {
            assert!(
                layout.contains(needle),
                "layout missing {needle}: {layout:?}"
            );
        }
        for needle in hidden {
            assert!(
                !layout.contains(needle),
                "layout leaked {needle}: {layout:?}"
            );
        }
        let oc = &s.optional_content;
        assert!(oc.is_present());
        let visible: Vec<bool> = oc.groups().iter().map(|g| g.visible).collect();
        assert_eq!(visible, [true, false, true, false]);
        assert_eq!(oc.groups()[1].name, "Off layer");
        assert!(
            oc.warnings().iter().any(|w| w.contains("/Xor")),
            "{:?}",
            oc.warnings()
        );
    }

    #[test]
    fn embedded_files_aggregate_budget() {
        // Three 60-byte files, per-file cap 100, aggregate 128:
        // the first two are retained (120), the third gets a
        // per-file aggregate error and no bytes. A fourth file
        // over the per-file cap errors on that ground instead.
        let mut objects: HashMap<u32, Object> = HashMap::new();
        let mut add = |num: u32, dict: &str, stream: Option<Vec<u8>>| {
            objects.insert(
                num,
                Object {
                    dict: dict.to_string(),
                    stream,
                },
            );
        };
        add(5, "<< /EmbeddedFiles 6 0 R >>", None);
        add(
            6,
            "<< /Names [(a.bin) 10 0 R (b.bin) 11 0 R (c.bin) 12 0 R (d.bin) 13 0 R] >>",
            None,
        );
        for (i, spec) in [10u32, 11, 12, 13].iter().enumerate() {
            let stream_ref = 20 + i as u32;
            add(
                *spec,
                &format!("<< /Type /Filespec /F (f{i}.bin) /EF << /F {stream_ref} 0 R >> >>"),
                None,
            );
            let size = if i == 3 { 101 } else { 60 };
            add(stream_ref, "<< /Length 60 >>", Some(vec![b'x'; size]));
        }
        let catalog = "<< /Type /Catalog /Pages 2 0 R /Names 5 0 R >>";
        let (files, truncated) = embedded_files_with_budgets(catalog, &objects, 100, 128);
        assert!(!truncated);
        assert_eq!(files.len(), 4, "{files:?}");
        assert_eq!(files[0].data.len(), 60);
        assert_eq!(files[0].error, None);
        assert_eq!(files[1].data.len(), 60);
        assert_eq!(files[1].error, None);
        assert!(files[2].data.is_empty());
        assert!(
            files[2]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("aggregate") && e.contains("128")),
            "{:?}",
            files[2].error
        );
        assert!(files[3].data.is_empty());
        assert!(
            files[3]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("100-byte cap")),
            "{:?}",
            files[3].error
        );
        let retained: usize = files.iter().map(|f| f.data.len()).sum();
        assert!(retained <= 128);
    }

    #[test]
    fn lenient_decode_stream_bomb_refused_not_allocated() {
        // Valid zlib stream expanding to 10_000 bytes, cap 100:
        // refused empty (not the raw compressed bytes, not a
        // truncated prefix). Under the cap it decodes normally;
        // a corrupt stream keeps the raw fallback; an over-cap
        // raw stream is refused too.
        let payload = vec![b'A'; 10_000];
        let compressed = zlib_stored(&payload);
        let obj = Object {
            dict: "<< /Filter /FlateDecode >>".into(),
            stream: None,
        };
        assert!(decode_stream_capped(&obj, &compressed, 100).is_empty());
        assert_eq!(
            decode_stream_capped(&obj, &compressed, 20_000).len(),
            10_000
        );
        let corrupt = b"not zlib at all";
        assert_eq!(decode_stream_capped(&obj, corrupt, 100), corrupt);
        let raw_obj = Object {
            dict: "<< >>".into(),
            stream: None,
        };
        assert!(decode_stream_capped(&raw_obj, &payload, 100).is_empty());
        assert_eq!(decode_stream_capped(&raw_obj, b"small", 100), b"small");
        // Strict path: same bomb is an honest cap error, and an
        // over-cap unfiltered stream errors before copying.
        let err = decode_stream_strict_capped("<< /Filter /FlateDecode >>", &compressed, 100)
            .unwrap_err();
        assert!(err.contains("exceeds the 100-byte cap"), "{err}");
        let err = decode_stream_strict_capped("<< >>", &payload, 100).unwrap_err();
        assert!(err.contains("exceeds the 100-byte cap"), "{err}");
        assert_eq!(
            decode_stream_strict_capped("<< /Filter /FlateDecode >>", &compressed, 20_000)
                .unwrap()
                .len(),
            10_000
        );
    }

    const EARLY1_HEX: &str = "80150d065101c4ea69319ac4062391bcee6e10198de78101a8ea6d381cc406f3b194e4203a40c406c309e8f220321bcce2e1040a09068442a190e8844a29168c46a391e9048a4926944aa592e82c1e130b86c3e23138ac5e331b8ec7e43049fc9e532b96c8a614799d2a6d4d9cd42795391c96ad42accbe8d32a4cd69938a7ceea53eb3506b144addb2694b9bd3a75519ed52eb57a1d6ad748bdd7ee17fb1dd28184b4d166388af5befd62b9e0b1f68bc61ebb6ebed86e581b2e6eef86c9e7ef960b8e02c955bb616d5a9b6eaf1798d26c3219dda6272da2d763acfa7d9d736b8acbe8f5f83ce6a38dbed0eb71b9ae1ecb25cfcaf471999d2f572379ca68359dbdcf3389d7bd767c7b8e5e9bade0d572381d3eeec7bf9ee3effa5dcdd7378af4bc4dbb94e13ecde3b100b92e0ba902b9d0036d04be8febcef83f2ed3d90237706bc307be6fe3ccf7bf0e83d701c170cbff0dbe4fdbcaf73eedebd501414fac4cf4450fd3c8f6bbd0341d14c6f0c3fd1a3e31b42f12c7f0a445184230fc5b03c39154710644f20c2d1246522c4317c210f4591d46b29c6309441174110ec571cc35294472fc952e4d1244b5334a30acd324cb733ce5374cafb00000804018080280c0381004814058180681c0782008824098280a82c0b8300c8340d8380e83c0f84010844118481284c1385014854158581685c1786018864198681a86c1b8701c8741d8781e87c1f88020884218882288c2389024894258982689c278a0288a4298a82a8ac2b8b02c8b42d8b82e8bc2f8c0308c4318c8328cc338d0348d4358d8368dc378e0388e4398e83a8ec3b8f03c8f43d8f83e8fc3f90040904419084290c4391044914459184691c4792048924499284a92c4b9304c9344d9384e93c4f94050944519485294c5395054954559585695c5796058964599685a96c5b9705c9745d9785e97c5f98060984619886298c6399064994659986699c679a0689a4699a86a9ac6b9b06c9b46d9b86e9bc6f9c0709c4719c8729cc739d0749d4759d8769dc779e0789e4799e87a9ec7b9f07c9f47d9f87e9fc7fcf73ecff40d0742d0f44d1746d1f48d274ad2f4cd374ed3f50d4752d4f54d5756d5f58d675ad6f5cd775ed7f60d8762d8f64d9766d9f68da76adaf6cdb76edbf70dc772dcf74dd776ddf78de77adef7cdf77edff80e0782e0f84e1786e1f88e278ae2f8ce378ee3f90e4792e4f94e5796e5f98e679ae6f9ce779ee7fa0e87a2e8fa4e97a6e9fa8ea7aaeafaceb7aeebfb0ec7b2ecfb4ed7b6edfb8ee7baeefbcef73f50141508a194428a518a3948292528a594c29a538a79502a2548a99542aa558ab9582b2568ad95c2ba578af9602c2588b19642ca598b39682d25a8b596c2da5b8b79702e25c8b99742ea5d8bb9782f25e8bd97c2fa5f8bf980302608c198430a618c3988312628c598c31a638c7990322648c999432a658cb998332668cd99c33a678cf9a0342688d19a434a698d39a83526a8d59ac35a6b8d79b03626c8d99b436a6d8db9b83726e8dd9bc0ff2020";
    const EARLY0_HEX: &str = "80150d065101c4ea69319ac4062391bcee6e10198de78101a8ea6d381cc406f3b194e4203a40c406c309e8f220321bcce2e1040a09068442a190e8844a29168c46a391e9048a4926944aa592e82c1e130b86c3e23138ac5e331b8ec7e43049fc9e532b96c8a614799d2a6d4d9cd42795391c96ad42accbe8d32a4cd69938a7ceea53eb3506b144addb2694b9bd3a75519ed52eb57a1d6ad748bdd7ee17fb1dd28184b4d166388af5befd62b9e0b1f68bc61ebb6ebed86e581b2e6eef86c9e7ef960b8e02c955bb616d5a9b6eaf1798d26c3219dda6272da2d763acfa7d9d736b8acbe8f5f83ce6a38dbed0eb71b9ae1ecb25cfcaf471999d2f572379ca68359dbdcf3389d7bd767c7b8e5e9bade0d572381d3eeec7bf9ee3effa5dcdd7378be9789b7729c27d9bc76201725c17520573a006da097d1fd79df07e5da7b2046ee0d7860f7cdfc799ef7e1d07ae0382e197fe1b7c9fb795ee7ddbd7aa02829f5899e88a1fa791ed77a0683a298de187fa347c63685e258fe1488a308461f8b6078722a8e20c89e4185a248ca458862f8421e8b23a8d6538c6128822e8221d8ae3986a5288e5f92a5c9a24896a66946159a64996e679ca6e995f600001008030100501807020090280b0300d0380f04011048130501505817060190681b0701d0781f080210882309025098270a0290a82b0b02d0b82f0c0310c8330d0350d8370e0390e83b0f03d0f83f10041108431104511847120491284b1304d1384f14051148531505515857160591685b1705d1785f180611886319065198671a0691a86b1b06d1b86f1c0711c8731d0751d8771e0791e87b1f07d1f87f20081208832108521887220892288b2308d2388f24091248932509525897260992689b2709d2789f280a1288a3290a5298a72a0a92a8ab2b0ad2b8af2c0b12c8b32d0b52d8b72e0b92e8bb2f0bd2f8bf300c1308c3310c5318c7320c9328cb330cd338cf340d1348d3350d5358d7360d9368db370dd378df380e1388e3390e5398e73a0e93a8eb3b0ed3b8ef3c0f13c8f33d0f53d8f73e0f93e8fb3f0fd3f8ff9ee7d9fe81a0e85a1e89a2e8da3e91a4e95a5e99a6e9da7ea1a8ea5a9ea9aaeadabeb1aceb5adeb9aeebdafec1b0ec5b1ec9b2ecdb3ed1b4ed5b5ed9b6eddb7ee1b8ee5b9ee9baeedbbef1bcef5bdef9beefdbff01c0f05c1f09c2f0dc3f11c4f15c5f19c6f1dc7f21c8f25c9f29caf2dcbf31ccf35cdf39cef3dcff41d0f45d1f49d2f4dd3f51d4f55d5f59d6f5dd7f61d8f65d9f69daf6ddbf71dcf75ddf79dee7ea0282a1286510a294628e520a494a296530a694e29e540a89522a6550aa9562ae560ac95a2b6570ae95e2be580b09622c6590b29662ce5a0b496a2d65b0b696e2de5c0b89722e65d0ba9762ee5e0bc97a2f65f0be97e2fe600c0982306610c298630e620c498a316630c698e31e640c8992326650ca99632e660cc99a336670ce99e33e680d09a2346690d29a634e6a0d49aa3566b0d69ae35e6c0d89b23666d0da9b636e6e0dc9ba3766f03fc8080";

    #[test]
    fn ascii_hex_85_runlength_filters_decode_and_refuse_corruption() {
        // ASCIIHex: whitespace, odd nibble, `>` terminator.
        assert_eq!(
            decode_stream_strict("<< /Filter /ASCIIHexDecode >>", b"48 65 6c6c 6f>").unwrap(),
            b"Hello"
        );
        assert_eq!(
            decode_stream_strict("<< /Filter /AHx >>", b"48656c6c6f2").unwrap(),
            b"Hello\x20"
        );
        assert!(
            decode_stream_strict("<< /Filter /ASCIIHexDecode >>", b"48zz")
                .unwrap_err()
                .contains("not a hex digit")
        );
        // ASCII85 vectors from Python's base64.a85encode
        // (independent implementation), Adobe framing and bare.
        assert_eq!(
            decode_stream_strict("<< /Filter /ASCII85Decode >>", b"<~9jqo^F*2M7~>").unwrap(),
            b"Man sure"
        );
        assert_eq!(
            decode_stream_strict("<< /Filter /A85 >>", b"87cURD_*#-6q/;2Bl%m&EcWB").unwrap(),
            b"Hello, PDF filters!"
        );
        // `z` shorthand and a partial final group.
        assert_eq!(
            decode_stream_strict("<< /Filter /ASCII85Decode >>", b"z9jqo^").unwrap(),
            b"\0\0\0\0Man "
        );
        assert!(
            decode_stream_strict("<< /Filter /ASCII85Decode >>", b"uuuuu")
                .unwrap_err()
                .contains("overflows")
        );
        assert!(decode_stream_strict("<< /Filter /ASCII85Decode >>", b"9")
            .unwrap_err()
            .contains("one character"));
        // RunLength: literal run, repeat run, EOD, truncation.
        assert_eq!(
            decode_stream_strict(
                "<< /Filter /RunLengthDecode >>",
                &[2, b'a', b'b', b'c', 253, b'x', 128, 0, b'z']
            )
            .unwrap(),
            b"abcxxxx"
        );
        assert!(decode_stream_strict("<< /Filter /RL >>", &[5, b'a'])
            .unwrap_err()
            .contains("past end"));
        assert!(decode_stream_strict("<< /Filter /RL >>", &[200])
            .unwrap_err()
            .contains("missing its byte"));
        // Caps bind on every filter, not just Flate.
        let err = decode_stream_strict_capped("<< /Filter /RL >>", &[129, b'x'], 100).unwrap_err();
        assert!(err.contains("exceeds the 100-byte cap"), "{err}");
        // Chained filters decode in declared order with
        // per-stage DecodeParms (ASCII85 over RunLength).
        let rl: &[u8] = &[4, b'H', b'e', b'l', b'l', b'o', 128];
        let chained = decode_stream_strict(
            "<< /Filter [/ASCIIHexDecode /RunLengthDecode] \
             /DecodeParms [null null] >>",
            b"0448656c6c6f80",
        )
        .unwrap();
        assert_eq!(chained, b"Hello");
        assert_eq!(
            decode_stream_strict("<< /Filter /RunLengthDecode >>", rl).unwrap(),
            b"Hello"
        );
        // An over-long declared chain is refused up front.
        let many = format!(
            "<< /Filter [{}] >>",
            "/ASCIIHexDecode ".repeat(MAX_STREAM_FILTERS + 1)
        );
        assert!(decode_stream_strict(&many, b"")
            .unwrap_err()
            .contains("filters"));
        // Image filters stay honestly unsupported.
        assert!(
            decode_stream_strict("<< /Filter /DCTDecode >>", b"\xff\xd8")
                .unwrap_err()
                .contains("unsupported stream filter /DCTDecode")
        );
    }

    #[test]
    fn lzw_filter_decodes_early_change_both_ways() {
        // Small hand-derived vector: codes
        // 256,45,258,258,65,259,66,257 at 9 bits decode to
        // "-----A---B" (dictionary: 258="--", 259="---").
        assert_eq!(
            decode_stream_strict(
                "<< /Filter /LZWDecode >>",
                &[0x80, 0x0b, 0x60, 0x50, 0x22, 0x0c, 0x0c, 0x85, 0x01]
            )
            .unwrap(),
            b"-----A---B"
        );
        // Long vectors crossing the 9->10 bit width boundary,
        // generated by an independent Python encoder that
        // simulates the decoder's dictionary growth; the two
        // EarlyChange settings genuinely differ on the wire.
        let mut expected = Vec::new();
        for _ in 0..40 {
            expected.extend_from_slice(b"The quick brown fox jumps over the lazy dog. ");
        }
        for _ in 0..3 {
            expected.extend(0u8..=255);
        }
        let early1 = decode_hex(EARLY1_HEX);
        let early0 = decode_hex(EARLY0_HEX);
        assert_ne!(early1, early0);
        assert_eq!(
            decode_stream_strict("<< /Filter /LZWDecode >>", &early1).unwrap(),
            expected
        );
        assert_eq!(
            decode_stream_strict(
                "<< /Filter /LZWDecode \
                 /DecodeParms << /EarlyChange 0 >> >>",
                &early0
            )
            .unwrap(),
            expected
        );
        // The wrong EarlyChange does not silently produce the
        // same bytes.
        assert_ne!(
            decode_stream_strict("<< /Filter /LZWDecode >>", &early0).unwrap_or_default(),
            expected
        );
        // Corruption: code past the dictionary, bad EarlyChange.
        assert!(decode_stream_strict("<< /Filter /LZWDecode >>", &[0x80, 0x40]).is_err());
        assert!(decode_stream_strict(
            "<< /Filter /LZWDecode /DecodeParms << /EarlyChange 2 >> >>",
            &early1
        )
        .unwrap_err()
        .contains("EarlyChange"));
        // Cap binds mid-expansion.
        let err =
            decode_stream_strict_capped("<< /Filter /LZWDecode >>", &early1, 100).unwrap_err();
        assert!(err.contains("exceeds the 100-byte cap"), "{err}");
    }

    #[test]
    fn lenient_content_decode_uses_full_filter_chain() {
        // Content behind ASCII85+Flate-style chains extracts;
        // behind an image filter it extracts nothing.
        let obj = Object {
            dict: "<< /Filter /ASCII85Decode >>".into(),
            stream: None,
        };
        assert_eq!(
            decode_stream_capped(&obj, b"87cURD_*#-6q/;2Bl%m&EcWB", 1024),
            b"Hello, PDF filters!"
        );
        let obj = Object {
            dict: "<< /Filter /DCTDecode >>".into(),
            stream: None,
        };
        assert!(decode_stream_capped(&obj, b"\xff\xd8\xff", 1024).is_empty());
        let obj = Object {
            dict: "<< /Filter /LZWDecode >>".into(),
            stream: None,
        };
        assert!(decode_stream_capped(&obj, &[0x80, 0x40], 1024).is_empty());
    }

    #[test]
    fn predictor_hostile_row_size_refused_not_overflow() {
        // /Columns near usize::MAX: checked arithmetic refuses
        // instead of overflowing (debug panic / release wrap),
        // and a merely huge row is refused before allocating a
        // `prev` row larger than the decoded data.
        let huge = format!(
            "<< /Predictor 12 /Columns {} /Colors 3 /BitsPerComponent 8 >>",
            usize::MAX / 2
        );
        assert!(apply_predictor(vec![0u8; 16], &huge).is_err());
        let wide = "<< /Predictor 12 /Columns 1000000 /Colors 1 /BitsPerComponent 8 >>";
        assert!(apply_predictor(vec![0u8; 16], wide).is_err());
        // A sane PNG predictor row still decodes.
        let ok = "<< /Predictor 12 /Columns 2 /Colors 1 /BitsPerComponent 8 >>";
        assert_eq!(
            apply_predictor(vec![0, 10, 20, 0, 30, 40], ok).unwrap(),
            vec![10, 20, 30, 40]
        );
    }

    #[test]
    fn proof_filter_parms_and_predictor_validation() {
        // Predictor parms on a non-Flate/LZW filter must not be
        // silently dropped (decoded bytes would be garbage
        // claimed as the stream).
        assert!(decode_stream_strict(
            "<< /Filter /ASCIIHexDecode /DecodeParms << /Predictor 12 /Columns 2 >> >>",
            b"00010203>"
        )
        .is_err());
        // More DecodeParms entries than filters: misalignment
        // is corruption, not extra decoration.
        assert!(decode_stream_strict(
            "<< /Filter /ASCIIHexDecode /DecodeParms [null << /Predictor 12 >>] >>",
            b"4869>"
        )
        .is_err());
        // DecodeParms with no Filter at all: strict path must
        // not invent a predictor transform on raw bytes.
        assert!(decode_stream_strict(
            "<< /DecodeParms << /Predictor 12 /Columns 2 >> >>",
            &[0, 10, 20]
        )
        .is_err());
        // Filter array names need no whitespace separators.
        assert_eq!(
            decode_stream_strict(
                "<< /Filter [/ASCIIHexDecode/RunLengthDecode] >>",
                b"0448656c6c6f80"
            )
            .unwrap(),
            b"Hello"
        );
        // Present-but-invalid predictor parameters refuse
        // instead of defaulting to "no predictor"/1 column.
        for parms in [
            "<< /Predictor 0 /Columns 2 >>",
            "<< /Predictor 3 /Columns 2 >>",
            "<< /Predictor 16 /Columns 2 >>",
            "<< /Predictor -12 /Columns 2 >>",
            "<< /Predictor 12.0 /Columns 2 >>",
            "<< /Predictor 12 /Columns 0 >>",
            "<< /Predictor 12 /Columns -2 >>",
            "<< /Predictor 12 /Columns 2 /Colors 0 >>",
            "<< /Predictor 12 /Columns 2 /BitsPerComponent 3 >>",
            "<< /Predictor 12 /Columns 2 /BitsPerComponent 0 >>",
        ] {
            assert!(apply_predictor(vec![0, 10, 20], parms).is_err(), "{parms}");
        }
        // TIFF predictor: a partial final row is truncation.
        assert!(apply_predictor(
            vec![1, 2, 3],
            "<< /Predictor 2 /Columns 2 /Colors 1 /BitsPerComponent 8 >>"
        )
        .is_err());
        assert_eq!(
            apply_predictor(
                vec![1, 2, 3, 4],
                "<< /Predictor 2 /Columns 2 /Colors 1 /BitsPerComponent 8 >>"
            )
            .unwrap(),
            vec![1, 3, 3, 7]
        );
        // Empty decoded data has zero rows: valid, not refused
        // for a row wider than the (empty) data.
        assert_eq!(
            apply_predictor(
                Vec::new(),
                "<< /Predictor 12 /Columns 7 /Colors 1 /BitsPerComponent 8 >>"
            )
            .unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn proof_differences_hostile_codes_and_spacing() {
        // No-whitespace Differences tokens still remap.
        let objs: HashMap<u32, Object> = HashMap::new();
        let map = font_encoding_map(
            "<< /Subtype /Type1 /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [65/Alpha/Beta] >> >>",
            &objs,
        ).unwrap();
        assert_eq!(map.decode(&[65, 66]), "\u{391}\u{392}");
        // A starting code at u32::MAX must not overflow the
        // running code counter (debug panic).
        let map = font_encoding_map(
            "<< /Subtype /Type1 /Encoding << /Differences [4294967295 /Alpha /Beta] >> >>",
            &objs,
        )
        .unwrap();
        assert_eq!(map.decode(&[65]), "A");
        // Control/NUL glyph names do not inject controls into
        // extracted text; the base mapping is kept.
        assert_eq!(glyph_name_unicode("uni0000"), None);
        assert_eq!(glyph_name_unicode("u0001"), None);
        assert_eq!(glyph_name_unicode("uni00410000"), None);
    }

    #[test]
    fn collect_pages_cap_signals_truncation() {
        // Root with 5 leaf kids, cap 3: first 3 collected and
        // truncation signalled (scan_inner turns this into
        // Scan::error and complete == false).
        let mut objects: HashMap<u32, Object> = HashMap::new();
        objects.insert(
            1,
            Object {
                dict: "<< /Type /Pages /Kids [2 0 R 3 0 R 4 0 R 5 0 R 6 0 R] /Count 5 >>".into(),
                stream: None,
            },
        );
        for n in 2..=6u32 {
            objects.insert(
                n,
                Object {
                    dict: "<< /Type /Page >>".into(),
                    stream: None,
                },
            );
        }
        let mut pages = Vec::new();
        let mut truncated: Vec<String> = Vec::new();
        collect_pages(
            1,
            &objects,
            &mut HashSet::new(),
            &mut pages,
            0,
            3,
            &mut truncated,
        );
        assert_eq!(pages, vec![2, 3, 4]);
        assert!(!truncated.is_empty());
        // Exactly at the cap: no truncation.
        let mut pages = Vec::new();
        let mut truncated: Vec<String> = Vec::new();
        collect_pages(
            1,
            &objects,
            &mut HashSet::new(),
            &mut pages,
            0,
            5,
            &mut truncated,
        );
        assert_eq!(pages.len(), 5);
        assert!(truncated.is_empty());
        assert_eq!(MAX_SCANNED_PAGES, 100_000);
        assert_eq!(MAX_EMBEDDED_TOTAL_BYTES, 128 * 1024 * 1024);
    }

    #[test]
    fn hostile_counts_overflow_is_refused_not_panicking() {
        // /Length near usize::MAX: checked, falls back to the
        // endstream slice instead of overflowing start+len.
        let obj = split_stream(b"<< /Length 18446744073709551615 >>\nstream\nabc\nendstream");
        assert_eq!(obj.stream.as_deref(), Some(&b"abc"[..]));
        // Object-stream header offset near usize::MAX.
        let header = "1 18446744073709551615 ";
        let mut decoded = header.as_bytes().to_vec();
        decoded.extend_from_slice(b"<<>>");
        let dict = format!("<< /N 1 /First {} >>", header.len());
        assert!(parse_object_stream(&dict, &decoded).is_err());
        // Xref table section overflowing the u32 object space.
        let mut entries = BTreeMap::new();
        let table = b"4294967295 2\n0000000000 65535 f \n0000000000 65535 f \ntrailer <<>>";
        assert!(read_xref_table(table, 0, &mut entries).is_err());
        // Scan-error report is capped with a suppressed count.
        let mut errors = Vec::new();
        let mut suppressed = 0;
        for i in 0..100 {
            push_scan_error(&mut errors, &mut suppressed, format!("e{i}"));
        }
        assert_eq!(errors.len(), MAX_SCAN_ERRORS);
        assert_eq!(suppressed, 100 - MAX_SCAN_ERRORS);
    }

    #[test]
    fn plain_scan_without_endobj_terminates() {
        // Many fake headers, no endobj anywhere: the scan must
        // stop at the first uncompletable header instead of
        // rescanning to EOF per line (quadratic).
        let mut data = Vec::new();
        for i in 0..5000 {
            data.extend_from_slice(format!("{i} 0 obj\n<<>>\n").as_bytes());
        }
        assert!(parse_objects_plain(&data).is_empty());
    }

    #[test]
    fn broken_xref_encrypted_trailer_is_an_honest_error() {
        // No usable xref chain: /Encrypt only appears in the
        // recovered trailer. Ciphertext must not be exposed as
        // a plain garbage document.
        let pdf = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n\
            trailer\n<< /Size 3 /Root 1 0 R /Encrypt 9 0 R >>\n%%EOF\n";
        let s = scan(pdf);
        assert!(!s.complete);
        assert!(
            s.error.as_deref().is_some_and(|e| e.contains("encrypted")),
            "{:?}",
            s.error
        );
        // Hex-escaped key is the same name.
        let pdf2 = String::from_utf8_lossy(pdf).replace("/Encrypt", "/Encry#70t");
        let s2 = scan(pdf2.as_bytes());
        assert!(
            s2.error.as_deref().is_some_and(|e| e.contains("encrypted")),
            "{:?}",
            s2.error
        );
        // /Encrypt null means not encrypted.
        let pdf3 = String::from_utf8_lossy(pdf).replace("/Encrypt 9 0 R", "/Encrypt null");
        let s3 = scan(pdf3.as_bytes());
        assert!(
            !s3.error.as_deref().unwrap_or("").contains("encrypted"),
            "{:?}",
            s3.error
        );
    }

    #[test]
    fn page_tree_cycle_and_missing_node_are_not_silent() {
        // Pages root lists itself and a missing node beside a
        // real page: the scan must not claim completeness.
        let pdf = make_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 2 0 R 99 0 R] /Count 3 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        ]);
        let s = scan(&pdf);
        assert_eq!(s.page_objects, vec![3]);
        assert!(!s.complete, "{:?}", s.error);
        let error = s.error.unwrap_or_default();
        assert!(error.contains("revisits"), "{error}");
        assert!(error.contains("missing"), "{error}");
    }

    #[test]
    fn content_tokens_are_not_trailer_entries() {
        // /Encrypt, /Root, /Size and startxref inside page
        // content (after the real trailer, as appended junk)
        // must not be read as trailer entries.
        let mut pdf = sample_pdf();
        pdf.extend_from_slice(b"\n% /Encrypt 9 0 R /Root 99 0 R /Size 99999\nstartxref\n0\n");
        assert!(crate::bake::trailer_value(&pdf, "Encrypt").is_none());
        assert_ne!(
            crate::bake::trailer_value(&pdf, "Root").and_then(|v| crate::bake::parse_ref(&v)),
            Some(99)
        );
        assert!(prev_xref_offset(&pdf).is_some_and(|at| at > 0));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    fn expanding_font() -> HashMap<String, crate::cmap::ToUnicode> {
        let mut fonts = HashMap::new();
        fonts.insert(
            "F1".to_string(),
            crate::cmap::ToUnicode::from_single_byte(&[(65, "x".repeat(32))]),
        );
        fonts
    }

    #[test]
    fn proof3_flat_decode_cap_is_signalled_not_silent() {
        // 600k codes x 32 chars = 19.2M decoded, past the cap.
        let mut content = b"BT /F1 12 Tf (".to_vec();
        content.extend(std::iter::repeat(b'A').take(600_000));
        content.extend_from_slice(b") Tj ET");
        let (text, truncated) = extract_text_with_fonts_capped(&content, &expanding_font());
        assert!(truncated, "capped decode must be signalled");
        assert!(text.len() <= 16 * 1024 * 1024, "len {}", text.len());
        let (text, truncated) =
            extract_text_with_fonts_capped(b"BT /F1 12 Tf (AA) Tj ET", &expanding_font());
        assert!(!truncated && text.trim().len() == 64, "{text:?}");
    }

    #[test]
    fn proof3_tj_array_honours_page_text_cap() {
        // TJ fragments previously bypassed push_capped entirely.
        let mut content = b"BT /F1 12 Tf [".to_vec();
        for _ in 0..40 {
            content.push(b'(');
            content.extend(std::iter::repeat(b'A').take(20_000));
            content.extend_from_slice(b") -300 ");
        }
        content.extend_from_slice(b"] TJ ET");
        let (text, truncated) = extract_text_with_fonts_capped(&content, &expanding_font());
        assert!(truncated);
        assert!(text.len() <= 16 * 1024 * 1024, "len {}", text.len());
    }

    #[test]
    fn proof3_scan_reports_capped_page_text_incomplete() {
        // Whole-document path: a capped page must not scan
        // `complete` with no error (false-ready).
        let cmap = {
            let mut dst = String::new();
            for _ in 0..32 {
                dst.push_str("0078");
            }
            format!(
                "1 begincodespacerange <00> <FF> endcodespacerange \
                 1 beginbfchar <41> <{dst}> endbfchar"
            )
        };
        let mut content = b"BT /F1 12 Tf (".to_vec();
        content.extend(std::iter::repeat(b'A').take(600_000));
        content.extend_from_slice(b") Tj ET");
        let stream = |data: &[u8]| {
            let mut out = format!("<< /Length {} >>\nstream\n", data.len()).into_bytes();
            out.extend_from_slice(data);
            out.extend_from_slice(b"\nendstream");
            out
        };
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /Font << /F1 6 0 R >> >> /Contents 5 0 R >>"
                .to_vec(),
            b"<< >>".to_vec(),
            stream(&content),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /X /ToUnicode 7 0 R >>".to_vec(),
            stream(cmap.as_bytes()),
        ];
        let mut pdf = b"%PDF-1.5\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        let s = scan(&pdf);
        assert!(!s.complete, "capped text must not scan complete");
        assert!(
            s.error.as_deref().is_some_and(|e| e.contains("cap")),
            "error: {:?}",
            s.error
        );
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;

    fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut pdf = b"%PDF-1.5\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    fn base_catalog(extra: &str) -> Vec<Vec<u8>> {
        vec![
            format!("<< /Type /Catalog /Pages 2 0 R {extra} >>").into_bytes(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        ]
    }

    #[test]
    fn proof7_nonascii_named_dest_key_no_panic_and_resolves() {
        // Latin-1 bytes 0xE9 0xE9 in the name-tree key: the
        // latin-1 dict view makes each a 2-byte UTF-8 char, so
        // slicing the string by the literal's char count lands
        // mid-char (panic) or mid-key (lost destination).
        let mut catalog = b"<< /Type /Catalog /Pages 2 0 R /Names << /Dests << /Names [(".to_vec();
        catalog.extend_from_slice(&[0xe9, 0xe9]);
        catalog.extend_from_slice(b") [3 0 R /Fit] (plain) [3 0 R /Fit]] >> >> >>");
        let objects = vec![
            catalog,
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        ];
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.named_destinations.len(), 2, "{:?}", s.named_destinations);
        assert!(s
            .named_destinations
            .iter()
            .any(|(n, p)| n == "plain" && *p == Some(0)));
    }

    #[test]
    fn proof7_outline_depth_truncation_is_signalled() {
        // 24-deep First chain: past the depth cap the rest of
        // the outline must not vanish under a complete scan.
        let mut objects = base_catalog("/Outlines 4 0 R");
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 24 >>".to_vec());
        for i in 0..24u32 {
            let num = 5 + i;
            let first = if i < 23 {
                format!(" /First {} 0 R", num + 1)
            } else {
                String::new()
            };
            objects.push(
                format!("<< /Title (Level {i}) /Parent 4 0 R /Dest [3 0 R /Fit]{first} >>")
                    .into_bytes(),
            );
        }
        let s = scan(&build_pdf(&objects));
        assert!(!s.complete, "truncated outline scanned complete");
        assert!(
            s.error.as_deref().is_some_and(|e| e.contains("outline")),
            "error: {:?}",
            s.error
        );
    }

    #[test]
    fn proof7_link_cap_truncation_is_signalled() {
        let mut annots = String::from("[");
        for _ in 0..10_001 {
            annots.push_str(
                "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /Dest [3 0 R /Fit] >> ",
            );
        }
        annots.push(']');
        let mut objects = base_catalog("");
        objects[2] =
            format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots {annots} >>")
                .into_bytes();
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.links.len(), 10_000);
        assert!(!s.complete, "capped links scanned complete");
        assert!(
            s.error.as_deref().is_some_and(|e| e.contains("link")),
            "error: {:?}",
            s.error
        );
    }

    #[test]
    fn proof7_named_dest_and_label_range_caps_are_signalled() {
        let mut names = String::from("[");
        for i in 0..5_000 {
            names.push_str(&format!("(d{i}) [3 0 R /Fit] "));
        }
        names.push(']');
        let objects = base_catalog(&format!("/Names << /Dests << /Names {names} >> >>"));
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.named_destinations.len(), 4096);
        assert!(!s.complete, "capped named dests scanned complete");
        assert!(
            s.error
                .as_deref()
                .is_some_and(|e| e.contains("named destination")),
            "error: {:?}",
            s.error
        );

        let mut nums = String::from("[");
        for i in 0..5_000 {
            nums.push_str(&format!("{i} << /S /D >> "));
        }
        nums.push(']');
        let objects = base_catalog(&format!("/PageLabels << /Nums {nums} >>"));
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.page_label_ranges.len(), 4096);
        assert!(!s.complete, "capped label ranges scanned complete");
        assert!(
            s.error.as_deref().is_some_and(|e| e.contains("page-label")),
            "error: {:?}",
            s.error
        );
    }

    #[test]
    fn proof7_alpha_label_and_start_number_do_not_wrap_or_allocate() {
        let range = PageLabelRange {
            start_page: 0,
            style: Some(PageLabelStyle::AlphaUpper),
            prefix: String::new(),
            start_number: u32::MAX,
        };
        assert!(
            range.label(0).len() <= 64,
            "label len {}",
            range.label(0).len()
        );
        // /St past u32 must clamp, not wrap to 1.
        let objects = base_catalog("/PageLabels << /Nums [0 << /S /D /St 4294967297 >>] >>");
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.page_label_ranges[0].start_number, u32::MAX);
    }

    #[test]
    fn proof7_invalid_pdf_dates_are_verbatim_not_formatted() {
        for raw in [
            "D:20269917210000",
            "D:20261299210000",
            "D:20261217246000",
            "D:2026121721000099",
            "D:20261217210000+99'99'",
        ] {
            assert_eq!(format_pdf_date(raw), raw, "{raw}");
        }
        assert_eq!(
            format_pdf_date("D:20261217210000-05'00'"),
            "2026-12-17 21:00:00 -05:00"
        );
    }

    #[test]
    fn proof7_escaped_dest_names_resolve() {
        // /chap#74er is the name "chapter" (ISO 32000 #xx).
        let mut objects = base_catalog(
            "/Outlines 4 0 R /Names << /Dests << /Names [(chapter) [3 0 R /Fit]] >> >>",
        );
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 1 >>".to_vec());
        objects.push(b"<< /Title (Ch) /Parent 4 0 R /Dest /chap#74er >>".to_vec());
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.outline[0].page, Some(0), "outline: {:?}", s.outline);
    }

    #[test]
    fn proof7_link_rect_non_numeric_token_does_not_shift() {
        let mut objects = base_catalog("");
        objects[2] = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
            /Annots [<< /Type /Annot /Subtype /Link /Rect [0 0 bogus 100 200] \
            /QuadPoints [0 0 bogus 1 2 3 4 5 6 7] /Dest [3 0 R /Fit] >>] >>"
            .to_vec();
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.links.len(), 1);
        assert_eq!(s.links[0].rect, [0.0, 0.0, 0.0, 0.0]);
        assert!(s.links[0].quad_points.is_empty());
    }

    #[test]
    fn proof7_xmp_comment_cannot_spoof_title() {
        let packet = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF \
            xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
            xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
            <!-- <dc:title>Fake</dc:title> -->\
            <rdf:Description><dc:title><rdf:Alt><rdf:li>Real</rdf:li></rdf:Alt></dc:title>\
            </rdf:Description></rdf:RDF></x:xmpmeta>";
        let mut objects = base_catalog("/Metadata 4 0 R");
        objects.push(
            format!(
                "<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{packet}\nendstream",
                packet.len()
            )
            .into_bytes(),
        );
        let s = scan(&build_pdf(&objects));
        let xmp = s.properties.xmp.expect("xmp");
        assert_eq!(xmp.title.as_deref(), Some("Real"));
    }

    #[test]
    fn proof7_embedded_name_tree_depth_truncation_is_signalled() {
        // Kids chain 20 deep with the only file at the bottom:
        // past the depth cap it must not vanish silently.
        let mut objects = base_catalog("/Names << /EmbeddedFiles 4 0 R >>");
        // 4 = root tree, 5..24 = kid nodes, 25 = filespec, 26 = EF stream
        objects.push(b"<< /Kids [5 0 R] >>".to_vec());
        for i in 0..20u32 {
            let num = 5 + i;
            if i < 19 {
                objects.push(format!("<< /Kids [{} 0 R] >>", num + 1).into_bytes());
            } else {
                objects.push(b"<< /Names [(a.txt) 25 0 R] >>".to_vec());
            }
        }
        objects.push(b"<< /Type /Filespec /F (a.txt) /EF << /F 26 0 R >> >>".to_vec());
        objects.push(b"<< /Length 2 >>\nstream\nhi\nendstream".to_vec());
        let s = scan(&build_pdf(&objects));
        assert!(
            !s.complete,
            "depth-truncated embedded tree scanned complete"
        );
        assert!(
            s.error
                .as_deref()
                .is_some_and(|e| e.contains("embedded-file")),
            "error: {:?}",
            s.error
        );
    }

    #[test]
    fn proof7_overlong_uri_is_refused_not_truncated() {
        let uri = "https://example.invalid/".to_string() + &"a".repeat(9000);
        let mut objects = base_catalog("");
        objects[2] = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
             /Annots [<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] \
             /A << /S /URI /URI ({uri}) >> >>] >>"
        )
        .into_bytes();
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.links.len(), 1);
        assert!(
            matches!(&s.links[0].target, LinkTarget::Unresolved(_)),
            "target: {:?}",
            s.links[0].target
        );
    }
}
