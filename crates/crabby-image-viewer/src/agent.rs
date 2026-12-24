//! Semantic agent API: a UI-free facade over the gallery and
//! view state for agents and automation, following the suite
//! pattern (crabby-clock / crabby-clipboard / crabby-notes):
//! explicit permissions, confirmation for state-changing
//! control actions, and an audit entry for every control
//! attempt and every sensitive read, allowed or refused.
//!
//! Privacy: gallery metadata (file names, sizes, position,
//! view transform) needs only `can_read`. EXIF is the
//! sensitive surface — camera serials, timestamps, artist and
//! description fields — so it needs the separate default-off
//! `can_read_exif` grant and every EXIF read is audited with
//! the file name and field count only, never field values.
//! GPS coordinates are more sensitive still: the `GPS` field
//! is withheld unless the caller also holds the separate
//! default-off `can_read_location` grant.
//!
//! Control (`can_control`) is navigation and view state
//! (next/previous/select, view rotation, scale, fit mode, the
//! slideshow flag the host window applies), plus two
//! always-confirm file verbs: `rename_image` (basename-only,
//! never overwrites) and `edit_image`, which writes only the
//! non-destructive `<photo>.crabbyedit` sidecar the GUI editor
//! uses — the original pixels are never modified, and an
//! identity edit removes the sidecar. `copy_to_clipboard`
//! authorizes copying the image's path text; the host owns
//! the clipboard history it lands in (image bytes are never
//! copied). Rotation is view-only and never writes the file.
//! `health`/`search_images` are plain metadata reads;
//! `read_metadata` (XMP) and `analyze_image` (aggregate
//! palette/sharpness/hashes, never pixels) share the EXIF
//! grant and audit trail, as does `find_duplicates` (hashes,
//! never pixels, deletes nothing). `batch_export` and
//! `contact_sheet` are always-confirm file verbs writing new
//! files only into a `crabby-export` subfolder. Opening a gallery scans the
//! filesystem, so it always
//! confirms. There is no delete/trash, wallpaper or share
//! verb, and no pixel/OCR read: the facade does not expose
//! image contents.
//!
//! Library facade only, not a network service or MCP endpoint.

use crate::analysis::{analyze, ImageAnalysis};
use crate::color::{color_info, ColorInfo};
use crate::edit::EditStack;
use crate::exif::{format_name, parse_exif_fields, Fields};
use crate::gallery::{is_image_path, scan_gallery_capped, Gallery};
use crate::hostile::{audit_image, AuditReport};
use crate::library::{PhotoEntry, PhotoLibrary};
use crate::metadata::{
    embed_xmp, iptc_metadata, strip_metadata, xmp_metadata, EmbedReport, IptcMetadata, StripReport,
    XmpMetadata,
};
use crate::safeio;
use crate::tools::{
    ensure_export_dir, export_batch_paths, load_for_export, scan_paths, write_contact_sheet,
    BatchReport, BatchScope, BatchSettings, DuplicateScan, DEFAULT_MAX_DISTANCE,
};
use crate::view::{Rotation, ViewTransform, MAX_SCALE, MIN_SCALE};
use std::path::Path;

/// Display text for agent reports/listings/errors: a
/// bidi-override or control-bearing filename must not
/// spoof its extension or inject lines. Exact path
/// text is copy_path_to_clipboard's contract only.
fn clean_display(value: String) -> String {
    value
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}'
                        | '\u{200F}' | '\u{2028}' | '\u{2029}'
                        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
        .take(4096)
        .collect()
}

fn display_name(path: &Path) -> String {
    clean_display(
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    )
}

/// Cap on gallery entries returned by one list read.
pub const MAX_RESULTS: usize = 200;
/// Cap on paths held from one gallery scan.
pub const MAX_GALLERY: usize = 5000;
/// EXIF lives in file headers; only this prefix is read.
pub const MAX_EXIF_PREFIX_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// Gallery metadata and view state.
    pub can_read: bool,
    /// EXIF fields (except GPS). Separate from `can_read` on
    /// purpose; every EXIF read is audited.
    pub can_read_exif: bool,
    /// The GPS field inside EXIF. Separate from
    /// `can_read_exif`; both grants are needed for coordinates.
    pub can_read_location: bool,
    /// Navigation, view transform, slideshow flag, open gallery.
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_exif: false,
            can_read_location: false,
            can_control: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ImageSummary {
    pub index: usize,
    pub current: bool,
    pub name: String,
    pub path: String,
    /// Lowercase extension, empty when none.
    pub extension: String,
    /// File size when the path is a readable file.
    pub size_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ViewState {
    pub index: usize,
    pub total: usize,
    pub current_name: String,
    pub scale: f32,
    pub rotation_degrees: u16,
    pub fit_mode: bool,
    pub slideshow: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExifReport {
    pub name: String,
    /// Container format from magic bytes (JPEG, PNG, ...).
    pub format: &'static str,
    pub size_bytes: Option<u64>,
    /// Label/value fields; GPS present only with the location
    /// grant.
    pub fields: Fields,
    /// True when a GPS field existed but was withheld.
    pub location_withheld: bool,
    /// True when only a bounded prefix was examined: an
    /// empty field list is then "not seen in the prefix",
    /// not "no metadata / no GPS in the file".
    pub prefix_truncated: bool,
}

/// Result of one `edit_image` call: the sidecar written (or
/// removed, for an identity edit) and its previous contents,
/// so the host can undo exactly.
#[derive(Clone, Debug, PartialEq)]
pub struct EditOutcome {
    pub path: std::path::PathBuf,
    pub sidecar: std::path::PathBuf,
    pub stack: EditStack,
    /// Sidecar text before the edit; `None` = no sidecar.
    pub previous_sidecar: Option<String>,
    /// Sidecar text after the edit; `None` = removed (identity).
    pub applied_sidecar: Option<String>,
}

/// Counts/flags-only health snapshot (no names, paths or
/// pixels), following the suite `*.health` pattern.
#[derive(Clone, Debug, PartialEq)]
pub struct HealthReport {
    pub total: usize,
    pub index: usize,
    pub has_current: bool,
    pub scale: f32,
    pub rotation_degrees: u16,
    pub fit_mode: bool,
    pub slideshow: bool,
    pub audit_entries: usize,
    pub can_read: bool,
    pub can_read_exif: bool,
    pub can_read_location: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
    pub consistent: bool,
}

/// XMP metadata report for one image. Sensitive like EXIF
/// (titles/keywords/creator are personal), audited by name and
/// field count only; GPS is never read through this path.
#[derive(Clone, Debug, PartialEq)]
pub struct MetadataReport {
    pub name: String,
    pub format: &'static str,
    pub metadata: XmpMetadata,
    pub iptc: IptcMetadata,
    /// True when only a bounded prefix was examined.
    pub prefix_truncated: bool,
}

/// Result of `strip_metadata_copy`: the new file written and
/// what was removed from it (original untouched).
#[derive(Clone, Debug, PartialEq)]
pub struct StripOutcome {
    pub path: std::path::PathBuf,
    pub report: StripReport,
}

/// Result of `write_metadata_copy`: the new file written with
/// the XMP packet embedded (original untouched).
#[derive(Clone, Debug, PartialEq)]
pub struct EmbedOutcome {
    pub path: std::path::PathBuf,
    pub report: EmbedReport,
}

/// Aggregate analysis report: palette/sharpness/hashes, never
/// pixels. Content-derived, so it shares the EXIF grant.
#[derive(Clone, Debug, PartialEq)]
pub struct AnalysisReport {
    pub name: String,
    pub format: &'static str,
    pub analysis: ImageAnalysis,
}

pub struct AgentApi {
    pub gallery: Gallery,
    pub transform: ViewTransform,
    pub fit_mode: bool,
    pub slideshow: bool,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
}

/// File name for an agent-written copy (`<stem>-clean.<ext>` /
/// `-tagged.`): byte-capped so the component fits the 255-byte
/// filename limit. The old char cap let 62 four-byte chars
/// through, and the extension was not capped at all, so the
/// copy failed ENAMETOOLONG after a successful strip/embed.
fn copy_file_name(stem: &str, suffix: &str, ext: &str) -> String {
    // A hostile stem must not create the bidi/control
    // filename rename_image refuses: strip the same set.
    let sanitize = |text: &str| -> String {
        text.chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(
                        c,
                        '/' | '\\'
                            | '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}'
                            | '\u{200E}'
                            | '\u{200F}'
                            | '\u{2028}'
                            | '\u{2029}'
                            | '\u{202A}'..='\u{202E}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{FEFF}'
                    )
            })
            .collect()
    };
    let stem = sanitize(stem);
    let ext = sanitize(ext);
    let (stem, ext) = (stem.as_str(), ext.as_str());
    let truncate_bytes = |text: &str, cap: usize| -> String {
        let mut out = String::new();
        for c in text.chars() {
            if out.len() + c.len_utf8() > cap {
                break;
            }
            out.push(c);
        }
        out
    };
    let ext = truncate_bytes(ext, 32);
    let stem_cap = 255usize
        .saturating_sub(suffix.len() + 1 + ext.len())
        .min(180);
    let stem = truncate_bytes(stem, stem_cap);
    let stem = if stem.is_empty() { "image" } else { &stem };
    format!("{stem}{suffix}.{ext}")
}

/// Forged transform scale reported as a usable value.
fn sane_scale(scale: f32) -> f32 {
    // Fit of a huge image is legitimately below the
    // interactive MIN_SCALE floor; reporting the floor
    // disagreed with the transform actually applied.
    if scale.is_finite() && scale > 0.0 {
        scale.clamp(f32::MIN_POSITIVE, MAX_SCALE)
    } else {
        1.0
    }
}

impl AgentApi {
    pub fn new(gallery: Gallery, permissions: AgentPermissions) -> Self {
        // The facade caps what it holds, whatever the
        // caller constructed — through Gallery::new, so
        // dedupe/selection preservation apply: truncating
        // the raw vec first lost a selected unique photo
        // sitting after cap-many duplicates/empties.
        let gallery = Gallery::new(gallery.paths, gallery.index);
        Self {
            gallery,
            transform: ViewTransform::default(),
            fit_mode: true,
            slideshow: false,
            permissions,
            audit: Vec::new(),
        }
    }

    pub fn empty(permissions: AgentPermissions) -> Self {
        Self::new(Gallery::default(), permissions)
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Bounded audit: oldest entries drop past the cap so a
        // long-lived host cannot grow without limit, and each
        // detail is truncated (file names inside it are
        // caller/filesystem-controlled).
        if self.audit.len() >= 1024 {
            self.audit.drain(..256);
        }
        // Details embed filesystem-controlled names:
        // strip control/bidi injection, not just length.
        let detail: String = detail
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(
                        c,
                        '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}'
                            | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}'
                            | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                    )
            })
            .take(512)
            .collect();
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    /// Gallery length the facade will act on: the public
    /// vec can grow past the cap after `new`, and verbs
    /// must not follow it there.
    fn capped_total(&self) -> usize {
        // Effective gallery (distinct, capped, selected
        // preserved): raw forged length counted
        // duplicates/empties navigation disowns.
        self.gallery.effective_paths().len()
    }

    /// The one current index every verb/report agrees on:
    /// Gallery::current/navigation wrap modulo, so a
    /// forged index normalises the same way here (health
    /// clamped to last, list marked nothing current, and
    /// sensitive verbs errored on a phantom index).
    fn current_index(&self) -> usize {
        self.gallery.current_pos()
    }

    fn capped_paths(&self) -> Vec<std::path::PathBuf> {
        self.gallery.effective_paths()
    }

    fn capped_paths_and_current(&self) -> (Vec<std::path::PathBuf>, usize) {
        self.gallery.effective_paths_and_current()
    }

    fn gallery_path(&self, index: usize) -> Option<std::path::PathBuf> {
        if index >= MAX_GALLERY {
            return None;
        }
        self.gallery.effective_paths().get(index).cloned()
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read gallery state".into())
        }
    }

    fn summary(&self, index: usize, path: &Path, current: usize) -> ImageSummary {
        // Name/path are display text for agent/panel:
        // a bidi-override filename spoofed its extension
        // in every listing. (copy_path returns the exact
        // path text; summaries never did promise that.)
        // No gallery.is_empty() here: it re-collected the
        // effective gallery per summary, quadratic over a
        // duplicate-heavy forged vec. Callers only
        // summarise paths from the effective list, so
        // index == current already implies non-empty.
        let clean = clean_display;
        ImageSummary {
            index,
            current: index == current,
            name: clean(
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            ),
            path: clean(path.display().to_string()),
            extension: clean(
                path.extension()
                    .map(|e| e.to_string_lossy().to_ascii_lowercase())
                    .or_else(|| {
                        // A file literally named ".jpg".
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .and_then(|n| n.strip_prefix('.'))
                            .map(|e| e.to_ascii_lowercase())
                    })
                    .unwrap_or_default(),
            ),
            size_bytes: std::fs::metadata(path)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len()),
        }
    }

    pub fn list_images(&self, limit: usize) -> Result<Vec<ImageSummary>, String> {
        self.read_gate()?;
        let (paths, current) = self.capped_paths_and_current();
        Ok(paths
            .iter()
            .take(limit.min(MAX_RESULTS))
            .enumerate()
            .map(|(i, p)| self.summary(i, p, current))
            .collect())
    }

    /// Counts/flags-only health; needs `can_read`.
    pub fn health(&self) -> Result<HealthReport, String> {
        self.read_gate()?;
        let (paths, index) = self.capped_paths_and_current();
        let total = paths.len();
        Ok(HealthReport {
            total,
            index,
            has_current: total > 0,
            scale: sane_scale(self.transform.scale),
            rotation_degrees: match self.transform.rotation {
                Rotation::Deg0 => 0,
                Rotation::Deg90 => 90,
                Rotation::Deg180 => 180,
                Rotation::Deg270 => 270,
            },
            fit_mode: self.fit_mode,
            slideshow: self.slideshow,
            audit_entries: self.audit.len(),
            can_read: self.permissions.can_read,
            can_read_exif: self.permissions.can_read_exif,
            can_read_location: self.permissions.can_read_location,
            can_control: self.permissions.can_control,
            require_confirmation: self.permissions.require_confirmation,
            consistent: self.gallery.paths.len() == total
                && (total == 0 || self.gallery.index < total),
        })
    }

    /// Search gallery metadata by whitespace tokens (name, path,
    /// extension; case-insensitive, all tokens must match).
    /// Read-only, bounded to [`MAX_RESULTS`].
    pub fn search_images(&self, query: &str, limit: usize) -> Result<Vec<ImageSummary>, String> {
        self.read_gate()?;
        if query.chars().count() > 256 {
            return Err("search query too long (256 chars max)".into());
        }
        // Token cap: each token is a substring scan over every
        // gallery path, so token count is the complexity knob.
        let tokens: Vec<String> = query.split_whitespace().map(|t| t.to_lowercase()).collect();
        if tokens.len() > 16 {
            return Err("search query has too many tokens (16 max)".into());
        }
        let limit = limit.min(MAX_RESULTS);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let (paths, current) = self.capped_paths_and_current();
        // Forged gallery growth past the cap is not scanned.
        for (i, path) in paths.iter().enumerate() {
            // Match on the path text only; summary() stats the
            // file, which only matched entries (<= MAX_RESULTS)
            // should pay for.
            let haystack = path.display().to_string().to_lowercase();
            if tokens.iter().all(|t| haystack.contains(t.as_str())) {
                out.push(self.summary(i, path, current));
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn sensitive_path(
        &mut self,
        action: &str,
        index: Option<usize>,
        now: i64,
    ) -> Result<(usize, std::path::PathBuf, String), String> {
        let index = index.unwrap_or_else(|| self.current_index());
        // Grants nest: EXIF alone (no can_read) yielded
        // name/format/fields/analysis/audit.
        if !self.permissions.can_read || !self.permissions.can_read_exif {
            self.log(
                now,
                action,
                format!("refused {action} of image {index}: no EXIF permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: content metadata needs the EXIF grant".into());
        }
        let Some(path) = self.gallery_path(index) else {
            self.log(
                now,
                action,
                format!("no image {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no image with index {index}"));
        };
        let name = display_name(&path);
        Ok((index, path, name))
    }

    /// XMP title/description/keywords/rating for one image.
    /// Sensitive: `can_read_exif`, audited name + field count.
    pub fn read_metadata(
        &mut self,
        index: Option<usize>,
        now: i64,
    ) -> Result<MetadataReport, String> {
        let (_, path, name) = self.sensitive_path("read_metadata", index, now)?;
        let prefix = match safeio::read_prefix_bounded(&path, MAX_EXIF_PREFIX_BYTES, "image file") {
            Ok(prefix) => prefix,
            Err(e) => {
                self.log(
                    now,
                    "read_metadata",
                    format!("XMP read of {name:?} failed"),
                    false,
                    "read-only",
                );
                return Err(format!(
                    "cannot read {}: {e}",
                    safeio::display_sanitized(&path)
                ));
            }
        };
        let metadata = xmp_metadata(&prefix);
        let mut iptc = iptc_metadata(&prefix);
        // City/country are location data: EXIF GPS sits behind
        // can_read_location, and IPTC location in the same
        // report must not walk around that grant.
        if !self.permissions.can_read_location {
            iptc.city = None;
            iptc.country = None;
        }
        self.log(
            now,
            "read_metadata",
            format!(
                "read XMP of {name:?} ({} fields, {} keywords)",
                metadata.fields().len(),
                metadata.keywords.len()
            ),
            true,
            "read-only",
        );
        Ok(MetadataReport {
            name,
            format: format_name(&prefix),
            metadata,
            iptc,
            prefix_truncated: std::fs::metadata(&path)
                .map(|m| m.len() > prefix.len() as u64)
                .unwrap_or(false),
        })
    }

    /// Aggregate palette/sharpness/hash analysis for one image.
    /// Sensitive: `can_read_exif`, audited name only; the result
    /// carries statistics, never pixels.
    pub fn analyze_image(
        &mut self,
        index: Option<usize>,
        now: i64,
    ) -> Result<AnalysisReport, String> {
        let (_, path, name) = self.sensitive_path("analyze_image", index, now)?;
        let data = match safeio::read_bounded(&path, safeio::MAX_IMAGE_BYTES, "image file") {
            Ok(data) => data,
            Err(e) => {
                self.log(
                    now,
                    "analyze_image",
                    format!("analysis of {name:?} failed"),
                    false,
                    "read-only",
                );
                return Err(format!(
                    "cannot read {}: {e}",
                    safeio::display_sanitized(&path)
                ));
            }
        };
        let format = format_name(&data);
        let img = match crate::decode_still(&data) {
            Ok(img) => img,
            Err(e) => {
                self.log(
                    now,
                    "analyze_image",
                    format!("analysis of {name:?} failed"),
                    false,
                    "read-only",
                );
                return Err(format!("cannot decode {name}: {e}"));
            }
        };
        let analysis = analyze(&img);
        self.log(
            now,
            "analyze_image",
            format!("analysed {name:?} ({}x{})", analysis.width, analysis.height),
            true,
            "read-only",
        );
        Ok(AnalysisReport {
            name,
            format,
            analysis,
        })
    }

    /// Strict structural audit of one image (container walks,
    /// CRCs, declared-vs-actual sizes; see [`crate::hostile`]).
    /// Findings can reveal metadata presence, so this shares
    /// the EXIF grant and audit trail; the report carries
    /// finding codes/messages, never pixels or field values.
    pub fn audit_image(&mut self, index: Option<usize>, now: i64) -> Result<AuditReport, String> {
        let (_, path, name) = self.sensitive_path("audit_image", index, now)?;
        let data = match safeio::read_bounded(&path, safeio::MAX_IMAGE_BYTES, "image file") {
            Ok(data) => data,
            Err(e) => {
                self.log(
                    now,
                    "audit_image",
                    format!("audit of {name:?} failed"),
                    false,
                    "read-only",
                );
                return Err(format!(
                    "cannot read {}: {e}",
                    safeio::display_sanitized(&path)
                ));
            }
        };
        let report = audit_image(&data);
        self.log(
            now,
            "audit_image",
            format!(
                "audited {name:?}: {} error(s), {} warning(s)",
                report.error_count(),
                report.warning_count()
            ),
            true,
            "read-only",
        );
        Ok(report)
    }

    pub fn view_state(&self) -> Result<ViewState, String> {
        self.read_gate()?;
        let (paths, index) = self.capped_paths_and_current();
        Ok(ViewState {
            index,
            total: paths.len(),
            // Name the capped index's photo: gallery.current()
            // wraps over the uncapped forged vec and named
            // a photo past the cap view_state disowns.
            current_name: paths
                .get(index)
                .and_then(|p| p.file_name())
                .map(|n| {
                    // Display text: no bidi/control spoofing.
                    n.to_string_lossy()
                        .chars()
                        .filter(|c| {
                            !c.is_control()
                                && !matches!(
                                    c,
                                    '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}'
                                        | '\u{200E}' | '\u{200F}' | '\u{2028}'
                                        | '\u{2029}' | '\u{202A}'..='\u{202E}'
                                        | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                                )
                        })
                        .take(512)
                        .collect()
                })
                .unwrap_or_default(),
            scale: sane_scale(self.transform.scale),
            rotation_degrees: match self.transform.rotation {
                Rotation::Deg0 => 0,
                Rotation::Deg90 => 90,
                Rotation::Deg180 => 180,
                Rotation::Deg270 => 270,
            },
            fit_mode: self.fit_mode,
            slideshow: self.slideshow,
        })
    }

    /// Read EXIF for one image (`None` = current). Sensitive:
    /// needs `can_read_exif`, audited either way; GPS also
    /// needs `can_read_location`. Audit detail carries the
    /// file name and field count, never values.
    pub fn read_exif(&mut self, index: Option<usize>, now: i64) -> Result<ExifReport, String> {
        let index = index.unwrap_or_else(|| self.current_index());
        if !self.permissions.can_read || !self.permissions.can_read_exif {
            self.log(
                now,
                "read_exif",
                format!("refused EXIF read of image {index}: no EXIF permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read EXIF".into());
        }
        let Some(path) = self.gallery_path(index) else {
            self.log(
                now,
                "read_exif",
                format!("no image {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no image with index {index}"));
        };
        let name = display_name(&path);
        let read = safeio::read_prefix_bounded(&path, MAX_EXIF_PREFIX_BYTES, "image file");
        let prefix = match read {
            Ok(prefix) => prefix,
            Err(e) => {
                self.log(
                    now,
                    "read_exif",
                    format!("EXIF read of {name:?} failed"),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "cannot read {}: {e}",
                    safeio::display_sanitized(&path)
                ));
            }
        };
        let mut fields = parse_exif_fields(&prefix);
        // Altitude is GPS-IFD data too: withholding only the
        // "GPS" label leaked it past the location grant.
        let has_gps = fields
            .iter()
            .any(|(label, _)| label == "GPS" || label == "Altitude");
        let location_withheld = has_gps && !self.permissions.can_read_location;
        if location_withheld {
            fields.retain(|(label, _)| label != "GPS" && label != "Altitude");
        }
        let report = ExifReport {
            name: name.clone(),
            format: format_name(&prefix),
            size_bytes: std::fs::metadata(&path).ok().map(|m| m.len()),
            fields,
            location_withheld,
            prefix_truncated: std::fs::metadata(&path)
                .map(|m| m.len() > prefix.len() as u64)
                .unwrap_or(false),
        };
        self.log(
            now,
            "read_exif",
            format!(
                "read EXIF of {name:?} ({} fields, location_withheld={location_withheld})",
                report.fields.len()
            ),
            true,
            "read-only",
        );
        Ok(report)
    }

    /// Embedded colour profile summary for one image. Plain
    /// metadata (profile name/conversion), so `can_read` is
    /// enough; audited like other reads of file headers.
    pub fn read_color_profile(
        &mut self,
        index: Option<usize>,
        now: i64,
    ) -> Result<Option<ColorInfo>, String> {
        let index = index.unwrap_or_else(|| self.current_index());
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "read_color_profile",
                format!("refused colour profile read of image {index}: no read permission"),
                false,
                "read-only",
            );
            return Err(e);
        }
        let Some(path) = self.gallery_path(index) else {
            self.log(
                now,
                "read_color_profile",
                format!("no image {index}"),
                false,
                "read-only",
            );
            return Err(format!("no image with index {index}"));
        };
        let prefix = match safeio::read_prefix_bounded(&path, MAX_EXIF_PREFIX_BYTES, "image file") {
            Ok(prefix) => prefix,
            Err(e) => {
                self.log(
                    now,
                    "read_color_profile",
                    format!("colour profile read of image {index} failed"),
                    false,
                    "read-only",
                );
                return Err(format!(
                    "cannot read {}: {e}",
                    safeio::display_sanitized(&path)
                ));
            }
        };
        let info = color_info(&prefix);
        self.log(
            now,
            "read_color_profile",
            format!(
                "read colour profile of image {index}: {}",
                info.as_ref().map(|i| i.name.as_str()).unwrap_or("none")
            ),
            true,
            "read-only",
        );
        Ok(info)
    }

    /// Scan the gallery for duplicate groups. Content-derived
    /// (perceptual hashes), so it shares the EXIF grant and
    /// audit trail; the result carries names/hashes/statistics,
    /// never pixels, and nothing is deleted.
    pub fn find_duplicates(
        &mut self,
        max_distance: Option<u32>,
        now: i64,
    ) -> Result<DuplicateScan, String> {
        if !self.permissions.can_read || !self.permissions.can_read_exif {
            self.log(
                now,
                "find_duplicates",
                "refused: no EXIF permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: content metadata needs the EXIF grant".into());
        }
        let scan = scan_paths(
            &self.capped_paths(),
            max_distance.unwrap_or(DEFAULT_MAX_DISTANCE).min(20),
        );
        self.log(
            now,
            "find_duplicates",
            format!(
                "scanned {} photos: {} duplicate group(s), {} unreadable",
                scan.facts.len(),
                scan.groups.len(),
                scan.failures.len()
            ),
            true,
            "read-only",
        );
        Ok(scan)
    }

    fn always_confirm_gate(
        &mut self,
        action: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                action,
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: file verbs need the read grant".into());
        }
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    fn export_dir(&self) -> Result<std::path::PathBuf, String> {
        // Effective first path, like every other verb: a
        // forged empty first entry has no parent and
        // reported "no gallery open" over a real gallery.
        let base = self
            .capped_paths()
            .first()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .ok_or("no gallery open")?;
        ensure_export_dir(&base).map_err(|e| format!("export folder: {e}"))
    }

    /// Gallery paths marked favorite in the folder's
    /// `.crabby-library` sidecar (the GUI's curation file).
    /// Missing sidecar = no favorites; present-but-corrupt or
    /// symlinked = error, mirroring the GUI's no-clobber rule.
    fn favorite_paths(&self) -> Result<Vec<std::path::PathBuf>, String> {
        let Some(base) = self
            .capped_paths()
            .first()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        else {
            return Ok(Vec::new());
        };
        let sidecar = base.join(".crabby-library");
        let text = match safeio::read_text_bounded_nofollow(
            &sidecar,
            safeio::MAX_LIBRARY_SIDECAR_BYTES,
            "library sidecar",
        ) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("library sidecar unreadable: {e}")),
        };
        let mut library = PhotoLibrary::new();
        for path in &self.capped_paths() {
            library.insert(PhotoEntry::new(path.clone(), 0));
        }
        library
            .apply_sidecar_checked(&text)
            .map_err(|e| format!("library sidecar corrupt: {e}"))?;
        Ok(library
            .photos()
            .iter()
            .filter(|e| e.favorite)
            .map(|e| e.path.clone())
            .collect())
    }

    /// Resolve a batch scope to paths, enforcing the scope's
    /// EXIF gate. Shared by batch export and contact sheet:
    /// the sheet used to ignore `settings.scope` entirely,
    /// so a Favorites/Keepers sheet silently contained the
    /// whole gallery and walked around the gate batch
    /// export enforces. Returns (paths, scan-failure notes).
    fn scoped_paths(
        &mut self,
        action: &str,
        settings: &BatchSettings,
        now: i64,
    ) -> Result<(Vec<std::path::PathBuf>, Vec<String>), String> {
        if settings.scope != BatchScope::All && !self.permissions.can_read_exif {
            // Keepers runs the duplicate scan and Favorites
            // reads curation: both are the content-metadata
            // surface find_duplicates gates behind EXIF.
            self.log(
                now,
                action,
                "refused: keepers/favorites scope needs the EXIF grant".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: keepers/favorites scope needs the EXIF grant".into());
        }
        match settings.scope {
            BatchScope::Favorites => match self.favorite_paths() {
                Ok(paths) if !paths.is_empty() => Ok((paths, Vec::new())),
                Ok(_) => {
                    self.log(
                        now,
                        action,
                        "refused: no favorite photos in the library sidecar".into(),
                        false,
                        "no state changed",
                    );
                    Err("no favorite photos (mark favorites in the GUI first)".into())
                }
                Err(e) => {
                    self.log(
                        now,
                        action,
                        format!("refused: {e}"),
                        false,
                        "no state changed",
                    );
                    Err(e)
                }
            },
            BatchScope::Keepers => {
                let scan = scan_paths(&self.capped_paths(), DEFAULT_MAX_DISTANCE);
                // Incomplete scan (cap/budget/unreadable) must
                // not silently claim keepers-only: unscanned
                // photos are included, and the notes say so.
                let failures = scan
                    .failures
                    .iter()
                    .map(|f| format!("duplicate scan incomplete: {f}"))
                    .collect();
                let non = scan.non_keepers();
                let paths = self
                    .capped_paths()
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !non.contains(i))
                    .map(|(_, p)| p.clone())
                    .collect();
                Ok((paths, failures))
            }
            BatchScope::All => Ok((self.capped_paths(), Vec::new())),
        }
    }

    /// Batch-export the gallery (all photos, duplicate
    /// keepers, or favorites) into `crabby-export/` beside the
    /// photos. Always-confirm; writes new files only,
    /// originals and edit sidecars untouched. Favorites come
    /// from the same `.crabby-library` sidecar the GUI writes
    /// (bounded no-follow read, checked apply); a corrupt
    /// sidecar refuses rather than exporting an empty guess,
    /// and no favorites is a named refusal, not a silent
    /// zero-file success.
    pub fn batch_export(
        &mut self,
        settings: BatchSettings,
        confirmed: bool,
        now: i64,
    ) -> Result<BatchReport, String> {
        self.always_confirm_gate("batch_export", confirmed, now)?;
        let (paths, scan_failures) = self.scoped_paths("batch_export", &settings, now)?;
        let dir = match self.export_dir() {
            Ok(dir) => dir,
            Err(e) => {
                self.log(
                    now,
                    "batch_export",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let mut report = export_batch_paths(&paths, &dir, &settings.clamped());
        report.failures.splice(0..0, scan_failures);
        self.log(
            now,
            "batch_export",
            format!(
                "batch export ({}): {}",
                settings.scope.label(),
                report.summary()
            ),
            report.failures.is_empty(),
            "delete the exported copies to undo; originals untouched",
        );
        Ok(report)
    }

    /// Write a labelled contact sheet of the scoped gallery
    /// (first 120 photos in scope) into `crabby-export/`.
    /// Always-confirm; Keepers/Favorites scope needs the
    /// EXIF grant, exactly like batch export.
    pub fn contact_sheet(
        &mut self,
        settings: BatchSettings,
        confirmed: bool,
        now: i64,
    ) -> Result<std::path::PathBuf, String> {
        self.always_confirm_gate("contact_sheet", confirmed, now)?;
        let (paths, scan_failures) = self.scoped_paths("contact_sheet", &settings, now)?;
        let dir = match self.export_dir() {
            Ok(dir) => dir,
            Err(e) => {
                self.log(
                    now,
                    "contact_sheet",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let mut entries = Vec::new();
        let mut unreadable = 0usize;
        // Keep scanning until 120 readable photos:
        // unreadable entries must not crowd out the
        // readable scope behind them.
        for path in paths.iter() {
            if entries.len() >= 120 {
                break;
            }
            match load_for_export(path) {
                Ok(img) => entries.push((display_name(path), img.thumbnail(320, 240))),
                Err(_) => unreadable += 1,
            }
        }
        let out = match write_contact_sheet(&entries, &dir, &settings.clamped()) {
            Ok(out) => out,
            Err(e) => {
                self.log(
                    now,
                    "contact_sheet",
                    format!("contact sheet failed: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        self.log(
            now,
            "contact_sheet",
            format!(
                "contact sheet ({}) of {} photos written{}{}{}",
                settings.scope.label(),
                entries.len(),
                if entries.len() >= 120 && paths.len() > entries.len() + unreadable {
                    format!(" (first 120 readable of {})", paths.len())
                } else {
                    String::new()
                },
                if unreadable > 0 {
                    format!("; {unreadable} unreadable skipped")
                } else {
                    String::new()
                },
                if scan_failures.is_empty() {
                    String::new()
                } else {
                    format!("; {}", scan_failures.join("; "))
                }
            ),
            unreadable == 0 && scan_failures.is_empty(),
            "delete the contact sheet to undo",
        );
        Ok(out)
    }

    /// Write a metadata-stripped copy (EXIF/XMP/IPTC/comments
    /// removed, image data untouched) of one gallery photo
    /// into `crabby-export/`, for privacy-safe sharing.
    /// Always-confirm; new file only (never overwrites, the
    /// original is untouched); JPEG/PNG/WebP only.
    pub fn strip_metadata_copy(
        &mut self,
        index: Option<usize>,
        strip_icc: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<StripOutcome, String> {
        // Destroying metadata the agent may not even read
        // needs the EXIF grant, not just read+control.
        if !self.permissions.can_read_exif {
            self.log(
                now,
                "strip_metadata_copy",
                "refused: no EXIF permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: metadata verbs need the EXIF grant".into());
        }
        self.always_confirm_gate("strip_metadata_copy", confirmed, now)?;
        let index = index.unwrap_or_else(|| self.current_index());
        let Some(path) = self.gallery_path(index) else {
            self.log(
                now,
                "strip_metadata_copy",
                format!("no image {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no image with index {index}"));
        };
        let name = display_name(&path);
        let data = match safeio::read_bounded(&path, safeio::MAX_IMAGE_BYTES, "image file") {
            Ok(data) => data,
            Err(e) => {
                self.log(
                    now,
                    "strip_metadata_copy",
                    format!("read of {name:?} failed"),
                    false,
                    "no state changed",
                );
                return Err(format!("cannot read {name}: {e}"));
            }
        };
        let (clean, report) = match strip_metadata(&data, strip_icc) {
            Ok(pair) => pair,
            Err(e) => {
                self.log(
                    now,
                    "strip_metadata_copy",
                    format!("refused {name:?}: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let dir = match self.export_dir() {
            Ok(dir) => dir,
            Err(e) => {
                self.log(
                    now,
                    "strip_metadata_copy",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let stem = path
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "image".into());
        // Name by detected container, not filename: JPEG
        // bytes in a .png produced a mislabelled "clean"
        // copy downstream tools trust by extension.
        let ext = match report.format {
            "JPEG" => "jpg",
            "PNG" => "png",
            "WebP" => "webp",
            _ => "img",
        };
        let desired = dir.join(copy_file_name(&stem, "-clean", ext));
        let written = match crate::edit::write_export_new(&desired, &clean) {
            Ok(written) => written,
            Err(e) => {
                self.log(
                    now,
                    "strip_metadata_copy",
                    "write of stripped copy failed".into(),
                    false,
                    "no state changed",
                );
                return Err(format!("write stripped copy: {e}"));
            }
        };
        self.log(
            now,
            "strip_metadata_copy",
            format!(
                "stripped copy of {name:?} written (removed: {}; {} -> {} bytes)",
                if report.removed.is_empty() {
                    "nothing".to_string()
                } else {
                    report.removed.join(", ")
                },
                report.bytes_before,
                report.bytes_after
            ),
            true,
            "delete the stripped copy to undo; original untouched",
        );
        Ok(StripOutcome {
            path: written,
            report,
        })
    }

    /// Write a copy of one gallery photo with the given XMP
    /// metadata embedded (title/description/creator/keywords/
    /// rating/label), replacing any existing XMP packet while
    /// preserving image data, EXIF and ICC. Always-confirm;
    /// new file only into `crabby-export/` (original
    /// untouched); JPEG/PNG/WebP(VP8X) only. Audit records
    /// field counts, never the values themselves.
    pub fn write_metadata_copy(
        &mut self,
        index: Option<usize>,
        metadata: &XmpMetadata,
        confirmed: bool,
        now: i64,
    ) -> Result<EmbedOutcome, String> {
        if !self.permissions.can_read_exif {
            self.log(
                now,
                "write_metadata_copy",
                "refused: no EXIF permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: metadata verbs need the EXIF grant".into());
        }
        self.always_confirm_gate("write_metadata_copy", confirmed, now)?;
        let index = index.unwrap_or_else(|| self.current_index());
        let Some(path) = self.gallery_path(index) else {
            self.log(
                now,
                "write_metadata_copy",
                format!("no image {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no image with index {index}"));
        };
        let name = display_name(&path);
        let data = match safeio::read_bounded(&path, safeio::MAX_IMAGE_BYTES, "image file") {
            Ok(data) => data,
            Err(e) => {
                self.log(
                    now,
                    "write_metadata_copy",
                    format!("read of {name:?} failed"),
                    false,
                    "no state changed",
                );
                return Err(format!("cannot read {name}: {e}"));
            }
        };
        let (embedded, report) = match embed_xmp(&data, metadata) {
            Ok(pair) => pair,
            Err(e) => {
                self.log(
                    now,
                    "write_metadata_copy",
                    format!("refused {name:?}: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let dir = match self.export_dir() {
            Ok(dir) => dir,
            Err(e) => {
                self.log(
                    now,
                    "write_metadata_copy",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let stem = path
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "image".into());
        let ext = match report.format {
            "JPEG" => "jpg",
            "PNG" => "png",
            "WebP" => "webp",
            _ => "img",
        };
        let desired = dir.join(copy_file_name(&stem, "-tagged", ext));
        let written = match crate::edit::write_export_new(&desired, &embedded) {
            Ok(written) => written,
            Err(e) => {
                self.log(
                    now,
                    "write_metadata_copy",
                    "write of tagged copy failed".into(),
                    false,
                    "no state changed",
                );
                return Err(format!("write tagged copy: {e}"));
            }
        };
        let field_count = metadata.fields().len();
        self.log(
            now,
            "write_metadata_copy",
            format!(
                "tagged copy of {name:?} written ({field_count} field(s), replaced_existing={}, {} -> {} bytes)",
                report.replaced_existing, report.bytes_before, report.bytes_after
            ),
            true,
            "delete the tagged copy to undo; original untouched",
        );
        Ok(EmbedOutcome {
            path: written,
            report,
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let exif_reason = if !p.can_read {
            // Grants nest: EXIF without read is not
            // "allowed except GPS".
            "permission denied: content metadata needs the read grant and the EXIF grant"
                .to_string()
        } else if p.can_read_exif {
            if p.can_read_location {
                "allowed including GPS; every EXIF read is audited".to_string()
            } else {
                "allowed except GPS (needs its own grant); audited".to_string()
            }
        } else {
            "permission denied: EXIF needs its own grant".to_string()
        };
        let control_reason = if !p.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let info = |name, description, allowed, requires_confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
        };
        vec![
            info(
                "list_images",
                "List gallery image metadata",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "view_state",
                "Current index, scale, rotation, fit/slideshow",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "read_exif",
                "Read EXIF fields (audited; GPS needs location grant)",
                p.can_read && p.can_read_exif,
                false,
                exif_reason.clone(),
            ),
            info(
                "read_color_profile",
                "Embedded ICC profile name + display conversion",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "health",
                "Counts/flags-only viewer health (no names or pixels)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "search_images",
                "Search gallery metadata by name/path/extension tokens",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "read_metadata",
                "Read XMP title/keywords/rating (audited; needs EXIF grant)",
                p.can_read && p.can_read_exif,
                false,
                exif_reason.clone(),
            ),
            info(
                "analyze_image",
                "Aggregate palette/sharpness/hash analysis (audited; needs EXIF grant, never pixels)",
                p.can_read && p.can_read_exif,
                false,
                exif_reason.clone(),
            ),
            info(
                "audit_image",
                "Strict structural audit findings for one image (audited; needs EXIF grant, never pixels)",
                p.can_read && p.can_read_exif,
                false,
                exif_reason.clone(),
            ),
            info(
                "next_image",
                "Advance to the next image (wraps)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "previous_image",
                "Go to the previous image (wraps)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "select_image",
                "Select an image by index",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "rotate_view",
                "Rotate the view 90 degrees (never writes the file)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_scale",
                "Set view scale (1.0 = 100%)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_fit_mode",
                "Fit whole image / actual size mode",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_slideshow",
                "Start/stop slideshow (host window applies it in tick)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "open_gallery",
                "Open a photo/folder as the gallery (scans the filesystem)",
                p.can_control && p.can_read,
                true,
                if p.can_control && p.can_read {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "find_duplicates",
                "Scan gallery for exact/near-duplicate groups with keeper recommendation (audited; needs EXIF grant, never pixels, deletes nothing)",
                p.can_read && p.can_read_exif,
                false,
                exif_reason.clone(),
            ),
            info(
                "batch_export",
                "Batch-export gallery photos (all, duplicate keepers, or favorites from .crabby-library) to a crabby-export subfolder; new files only, originals untouched",
                p.can_control && p.can_read,
                true,
                if p.can_control && p.can_read {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "contact_sheet",
                "Write a labelled contact-sheet image of the gallery to a crabby-export subfolder; new file only",
                p.can_control && p.can_read,
                true,
                if p.can_control && p.can_read {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "strip_metadata_copy",
                "Write a metadata-stripped copy (EXIF/XMP/IPTC removed) of one photo to crabby-export; new file only, original untouched",
                p.can_control && p.can_read && p.can_read_exif,
                true,
                if p.can_control && p.can_read && p.can_read_exif {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control && p.can_read {
                    "permission denied: metadata verbs need the EXIF grant".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "write_metadata_copy",
                "Write a copy of one photo with XMP title/description/keywords/rating embedded to crabby-export; new file only, original untouched",
                p.can_control && p.can_read && p.can_read_exif,
                true,
                if p.can_control && p.can_read && p.can_read_exif {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control && p.can_read {
                    "permission denied: metadata verbs need the EXIF grant".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "delete_image",
                "Delete/trash the current image",
                false,
                false,
                "not available to agents: file deletion is user-only".into(),
            ),
            info(
                "rename_image",
                "Rename an image file within its own directory (never overwrites)",
                p.can_control && p.can_read,
                true,
                if p.can_control && p.can_read {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "edit_image",
                "Apply a non-destructive edit (crop/turns/flips/adjustments) via the .crabbyedit sidecar; original never modified",
                p.can_control && p.can_read,
                true,
                if p.can_control && p.can_read {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "current_edit",
                "Read the current non-destructive edit stack for one image",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "restore_edit",
                "Undo an agent edit by restoring the previous .crabbyedit sidecar text exactly",
                p.can_control && p.can_read,
                true,
                if p.can_control && p.can_read {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "copy_to_clipboard",
                "Copy the image path text to the host clipboard history",
                p.can_control && p.can_read,
                true,
                if p.can_control && p.can_read {
                    "allowed with explicit confirmation on every call".into()
                } else if p.can_control {
                    "permission denied: file verbs need the read grant".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "set_wallpaper",
                "Set the desktop wallpaper",
                false,
                false,
                "not available to agents: no wallpaper machinery in this app".into(),
            ),
            info(
                "read_pixels",
                "Read image pixels / OCR text",
                false,
                false,
                "not available to agents: image contents are not exposed by this facade".into(),
            ),
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    fn reset_view(&mut self) {
        self.transform = ViewTransform::default();
        self.fit_mode = true;
    }

    fn navigated(&mut self, action: &str, changed: bool, now: i64) -> Result<bool, String> {
        if changed {
            self.reset_view();
        }
        let state = self.view_state().unwrap_or(ViewState {
            index: self.current_index(),
            total: self.capped_total(),
            current_name: String::new(),
            scale: self.transform.scale,
            rotation_degrees: 0,
            fit_mode: self.fit_mode,
            slideshow: self.slideshow,
        });
        self.log(
            now,
            action,
            format!(
                "index {} of {} (changed={changed})",
                state.index, state.total
            ),
            true,
            "navigate back to undo",
        );
        Ok(changed)
    }

    pub fn next_image(&mut self, confirmed: bool, now: i64) -> Result<bool, String> {
        self.gate("next_image", confirmed, now)?;
        let changed = self.gallery.next();
        self.navigated("next_image", changed, now)
    }

    pub fn previous_image(&mut self, confirmed: bool, now: i64) -> Result<bool, String> {
        self.gate("previous_image", confirmed, now)?;
        let changed = self.gallery.prev();
        self.navigated("previous_image", changed, now)
    }

    pub fn select_image(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("select_image", confirmed, now)?;
        if index >= self.capped_total() {
            self.log(
                now,
                "select_image",
                format!("no image {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no image with index {index}"));
        }
        let changed = self.gallery.select(index);
        self.navigated("select_image", changed, now)
    }

    /// Rotate the view only; the file is never written.
    pub fn rotate_view(&mut self, confirmed: bool, now: i64) -> Result<u16, String> {
        self.gate("rotate_view", confirmed, now)?;
        self.transform.rotation = self.transform.rotation.turned();
        // Report the rotation actually applied, not 0 when
        // the read grant (which view_state needs) is absent.
        let degrees = match self.transform.rotation {
            Rotation::Deg0 => 0,
            Rotation::Deg90 => 90,
            Rotation::Deg180 => 180,
            Rotation::Deg270 => 270,
        };
        self.log(
            now,
            "rotate_view",
            format!("view rotation {degrees} degrees"),
            true,
            "rotate again to undo",
        );
        Ok(degrees)
    }

    pub fn set_scale(&mut self, scale: f32, confirmed: bool, now: i64) -> Result<f32, String> {
        self.gate("set_scale", confirmed, now)?;
        if !scale.is_finite() || scale <= 0.0 {
            self.log(
                now,
                "set_scale",
                "refused non-positive scale".into(),
                false,
                "no state changed",
            );
            return Err("scale must be a positive number".into());
        }
        self.transform.scale = scale.clamp(MIN_SCALE, MAX_SCALE);
        self.fit_mode = false;
        let applied = self.transform.scale;
        self.log(
            now,
            "set_scale",
            format!("view scale {applied:.3}"),
            true,
            "set fit mode to undo",
        );
        Ok(applied)
    }

    pub fn set_fit_mode(&mut self, fit: bool, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("set_fit_mode", confirmed, now)?;
        self.fit_mode = fit;
        if fit {
            self.transform.pan = foundation::Point::ZERO;
        }
        self.log(
            now,
            "set_fit_mode",
            format!("fit_mode={fit}"),
            true,
            "toggle fit mode to undo",
        );
        Ok(())
    }

    pub fn set_slideshow(&mut self, on: bool, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("set_slideshow", confirmed, now)?;
        self.slideshow = on;
        self.log(
            now,
            "set_slideshow",
            format!("slideshow={on}"),
            true,
            "toggle slideshow to undo",
        );
        Ok(())
    }

    /// Open a photo or folder as the gallery. Scans the
    /// filesystem: needs `can_control` and always confirms.
    /// Returns `(total, index)`.
    pub fn open_gallery(
        &mut self,
        target: &Path,
        confirmed: bool,
        now: i64,
    ) -> Result<(usize, usize), String> {
        if !self.permissions.can_read || !self.permissions.can_control {
            self.log(
                now,
                "open_gallery",
                "refused: needs read + control grants".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: open_gallery needs read + control grants".into());
        }
        if !confirmed {
            self.log(
                now,
                "open_gallery",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        if !target.exists() {
            self.log(
                now,
                "open_gallery",
                "refused: target does not exist".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "no such photo or folder: {}",
                safeio::display_sanitized(target)
            ));
        }
        if target.is_file() && !is_image_path(target) {
            // The GUI honours an explicit open of an unusual
            // extension, but the agent facade must not turn
            // an arbitrary regular file (a key, a sidecar)
            // into a gallery its file verbs then rename/edit.
            self.log(
                now,
                "open_gallery",
                "refused: target is not an image file".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "not an image file: {}",
                safeio::display_sanitized(target)
            ));
        }
        // An unreadable folder (or unreadable parent of a
        // file) scans as an empty/shrunk gallery; replacing
        // the current gallery with that false success hid
        // the error. Refuse and preserve instead.
        let scan_dir = if target.is_dir() {
            Some(target.to_path_buf())
        } else if target.is_file() {
            Some(
                target
                    .parent()
                    .filter(|d| !d.as_os_str().is_empty())
                    .map(|d| d.to_path_buf())
                    .unwrap_or_else(|| std::path::PathBuf::from(".")),
            )
        } else {
            None
        };
        if let Some(dir) = scan_dir {
            if let Err(e) = std::fs::read_dir(&dir) {
                self.log(
                    now,
                    "open_gallery",
                    "refused: folder is not readable".into(),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "cannot scan folder {}: {e}",
                    safeio::display_sanitized(&dir)
                ));
            }
        }
        if !target.is_dir() && !target.is_file() {
            // FIFO/device/socket: scan would yield an empty
            // gallery and Ok((0,0)), replacing the previous
            // gallery with a false success.
            self.log(
                now,
                "open_gallery",
                "refused: target is not a photo or folder".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "not a photo or folder: {}",
                safeio::display_sanitized(target)
            ));
        }
        // Capped scan preserves the explicitly opened file
        // in the last slot; truncating the uncapped scan
        // silently selected a different photo at index
        // MAX_GALLERY-1.
        let (paths, index, truncated) = scan_gallery_capped(target);
        debug_assert!(paths.len() <= MAX_GALLERY);
        self.gallery = Gallery::new(paths, index);
        self.reset_view();
        self.slideshow = false;
        let total = self.gallery.len();
        self.log(
            now,
            "open_gallery",
            format!(
                "opened gallery of {total} images at index {index}{}",
                if truncated {
                    " (folder truncated at gallery cap)"
                } else {
                    ""
                }
            ),
            true,
            "open the previous gallery to undo",
        );
        Ok((total, index))
    }
    /// Rename one gallery image within its own directory.
    /// `new_name` must be a plain basename, the target must not
    /// exist, and confirmation is required on every call.
    /// Returns `(old, new)` paths so the host can issue an undo
    /// that renames back. The gallery entry is updated in
    /// place; selection and view state are untouched.
    pub fn rename_image(
        &mut self,
        index: usize,
        new_name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
        if !self.permissions.can_read || !self.permissions.can_control {
            self.log(
                now,
                "rename_image",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if !confirmed {
            self.log(
                now,
                "rename_image",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "rename_image", detail, false, "no state changed");
            err
        };
        if !valid_basename(new_name) {
            return Err(refuse(
                self,
                format!("refused rename of image {index}: not a plain file name"),
                "invalid new_name: must be a plain file name (no separators or illegal characters)"
                    .into(),
            ));
        }
        let Some(old) = self.gallery_path(index) else {
            return Err(refuse(
                self,
                format!("no image {index}"),
                format!("no image with index {index}"),
            ));
        };
        // Rename must not become a sidecar-injection or
        // format-relabelling vector: the source must be an
        // image and the new name must keep its extension
        // (so `victim.jpg.crabbyedit`, `.crabby-library`
        // and `photo.png` for a JPEG all refuse).
        // A file literally named ".jpg" has no
        // Path::extension but a known format, as
        // is_image_path/summary already treat it.
        let ext_of = |path: &Path| -> Option<String> {
            path.extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .or_else(|| {
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .and_then(|n| n.strip_prefix('.'))
                        .filter(|rest| !rest.contains('.'))
                        .map(|e| e.to_ascii_lowercase())
                })
        };
        let old_ext = ext_of(&old);
        let new_ext = ext_of(std::path::Path::new(new_name));
        // A directory/FIFO named like a photo is not a
        // photo: rename must not move it as one.
        if !old.is_file() || !is_image_path(&old) || old_ext.is_none() || old_ext != new_ext {
            return Err(refuse(
                self,
                format!("refused rename of image {index}: not an image rename"),
                "rename must keep the image format extension".into(),
            ));
        }
        let new = old.with_file_name(new_name);
        // A stale gallery entry at the target name (file
        // deleted) is still a gallery identity: renaming
        // onto it duplicated the entry and health/list
        // disagreed with the raw gallery afterwards.
        let new_norm = crate::library::normalized_path(&new);
        let old_norm = crate::library::normalized_path(&old);
        if new_norm != old_norm
            && self
                .capped_paths()
                .iter()
                .any(|p| crate::library::normalized_path(p) == new_norm)
        {
            return Err(refuse(
                self,
                format!("refused rename of image {index}: target is a gallery entry"),
                "target name is another gallery entry; rename never duplicates it".into(),
            ));
        }
        if new == old {
            return Err(refuse(
                self,
                format!("refused rename of image {index}: same name"),
                "new_name is the current file name".into(),
            ));
        }
        // symlink_metadata, not exists(): a dangling symlink at
        // the target is still an entry rename would replace.
        if std::fs::symlink_metadata(&new).is_ok() {
            return Err(refuse(
                self,
                format!("refused rename of image {index}: target exists"),
                "target file already exists; rename never overwrites".into(),
            ));
        }
        // The edit sidecar travels with the photo; a target
        // sidecar already present refuses the rename rather
        // than orphaning or overwriting either edit — and
        // rather than adopting a pre-planted target sidecar
        // when the photo itself has none.
        let old_sidecar = Self::sidecar_path(&old);
        let new_sidecar = Self::sidecar_path(&new);
        // A present sidecar must be a regular file: a
        // directory/FIFO/symlink named *.crabbyedit was
        // moved as if it were the edit (current_edit
        // already refuses to read one). Refuse before
        // touching the photo.
        let has_sidecar = match std::fs::symlink_metadata(&old_sidecar) {
            Ok(meta) if meta.is_file() => true,
            Ok(_) => {
                return Err(refuse(
                    self,
                    format!("refused rename of image {index}: edit sidecar not a regular file"),
                    "edit sidecar is not a regular file; rename refused, nothing moved".into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(refuse(
                    self,
                    format!("refused rename of image {index}: edit sidecar unreadable"),
                    format!("edit sidecar unreadable; rename refused, nothing moved: {e}"),
                ));
            }
        };
        if std::fs::symlink_metadata(&new_sidecar).is_ok() {
            return Err(refuse(
                self,
                format!("refused rename of image {index}: target edit sidecar exists"),
                "target edit sidecar already exists; rename would orphan an edit".into(),
            ));
        }
        // Library curation travels with the photo too: the
        // edit sidecar moved, but .crabby-library records
        // stayed under the old path, orphaning favorite/
        // rating/tags/album membership. Preflight the
        // sidecar (corrupt = refuse, preserved) and prepare
        // the rewritten text before moving anything.
        let library_sidecar = old
            .parent()
            .map(|d| d.join(".crabby-library"))
            .unwrap_or_else(|| std::path::PathBuf::from(".crabby-library"));
        let library_update: Option<String> = match safeio::read_text_bounded_nofollow(
            &library_sidecar,
            safeio::MAX_LIBRARY_SIDECAR_BYTES,
            "library sidecar",
        ) {
            Ok(text) => {
                if let Err(e) = PhotoLibrary::validate_sidecar_text(&text) {
                    return Err(refuse(
                        self,
                        format!("refused rename of image {index}: library sidecar corrupt"),
                        format!("library sidecar is corrupt/unsupported and was preserved: {e}"),
                    ));
                }
                let rewritten = rewrite_library_paths(&text, &old, &new);
                // The rewritten sidecar must itself load:
                // a longer basename can push an escaped
                // path field past the loader cap, and
                // reporting success left curation corrupt.
                if let Some(rewritten) = &rewritten {
                    if let Err(e) = PhotoLibrary::validate_sidecar_text(rewritten) {
                        return Err(refuse(
                            self,
                            format!("refused rename of image {index}: library rewrite unloadable"),
                            format!("rewritten library sidecar would not load: {e}"),
                        ));
                    }
                }
                rewritten
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(refuse(
                    self,
                    format!("refused rename of image {index}: library sidecar unreadable"),
                    format!("library sidecar unreadable and was preserved: {e}"),
                ));
            }
        };
        if let Err(e) = rename_no_replace(&old, &new) {
            return Err(refuse(
                self,
                format!("rename of image {index} failed"),
                format!("rename failed: {e}"),
            ));
        }
        if has_sidecar {
            if let Err(e) = rename_no_replace(&old_sidecar, &new_sidecar) {
                // Roll the photo back so name and edit stay
                // together; report either way.
                let _ = rename_no_replace(&new, &old);
                return Err(refuse(
                    self,
                    format!("rename of image {index} failed moving edit sidecar"),
                    format!("rename edit sidecar failed: {e}"),
                ));
            }
        }
        if let Some(text) = &library_update {
            if let Err(e) = safeio::write_sidecar_atomic(&library_sidecar, text) {
                if has_sidecar {
                    let _ = rename_no_replace(&new_sidecar, &old_sidecar);
                }
                let _ = rename_no_replace(&new, &old);
                return Err(refuse(
                    self,
                    format!("rename of image {index} failed updating library sidecar"),
                    format!("rename library sidecar failed: {e}"),
                ));
            }
        }
        self.gallery.normalize();
        self.gallery.paths[index] = new.clone();
        self.log(
            now,
            "rename_image",
            format!(
                "renamed image {index} {:?} to {:?}",
                old.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                new_name
            ),
            true,
            "rename back to undo",
        );
        Ok((old, new))
    }
    fn sidecar_path(path: &Path) -> std::path::PathBuf {
        let mut os = path.as_os_str().to_os_string();
        os.push(".crabbyedit");
        std::path::PathBuf::from(os)
    }

    /// Current non-destructive edit stack for one image, parsed
    /// from its sidecar (identity when absent). A present but
    /// corrupt/unreadable sidecar is an error, not the
    /// identity edit: reporting "no edit" hid exactly the
    /// corruption `edit_image` refuses to clobber.
    pub fn current_edit(&self, index: usize) -> Result<EditStack, String> {
        self.read_gate()?;
        let Some(path) = self.gallery_path(index) else {
            return Err(format!("no image with index {index}"));
        };
        let sidecar = Self::sidecar_path(&path);
        match safeio::read_text_bounded_nofollow(
            &sidecar,
            safeio::MAX_EDIT_SIDECAR_BYTES,
            "edit sidecar",
        ) {
            Ok(text) => EditStack::from_sidecar(&text)
                .ok_or_else(|| "existing edit sidecar is corrupt/unsupported".to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(EditStack::default()),
            Err(e) => Err(format!("edit sidecar unreadable: {e}")),
        }
    }

    /// Apply a non-destructive edit: writes the clamped stack
    /// to `<photo>.crabbyedit` (the same sidecar the GUI editor
    /// reads), or removes the sidecar for an identity stack.
    /// The original file is never touched. Always confirms.
    /// Returns the previous/applied sidecar text for exact undo.
    pub fn edit_image(
        &mut self,
        index: usize,
        stack: EditStack,
        confirmed: bool,
        now: i64,
    ) -> Result<EditOutcome, String> {
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "edit_image", detail, false, "no state changed");
            err
        };
        if !self.permissions.can_read || !self.permissions.can_control {
            return Err(refuse(
                self,
                format!("refused edit of image {index}: needs read + control grants"),
                "permission denied: agent has read-only access".into(),
            ));
        }
        if !confirmed {
            return Err(refuse(
                self,
                format!("refused edit of image {index}: confirmation required"),
                "confirmation required for this action".into(),
            ));
        }
        let finite = [
            stack.crop.x,
            stack.crop.y,
            stack.crop.w,
            stack.crop.h,
            stack.straighten_deg,
            stack.adj.exposure_ev,
            stack.adj.brightness,
            stack.adj.contrast,
            stack.adj.highlights,
            stack.adj.shadows,
            stack.adj.saturation,
            stack.adj.temperature,
            stack.adj.tint,
            stack.adj.vignette,
            stack.adj.blacks,
            stack.adj.whites,
            stack.adj.hue_degrees,
            stack.adj.grayscale,
            stack.adj.sepia,
        ]
        .iter()
        .all(|v| v.is_finite());
        if !finite {
            return Err(refuse(
                self,
                format!("refused edit of image {index}: non-finite value"),
                "edit values must be finite numbers".into(),
            ));
        }
        let Some(path) = self.gallery_path(index) else {
            return Err(refuse(
                self,
                format!("no image {index}"),
                format!("no image with index {index}"),
            ));
        };
        // No orphan sidecars: editing a missing (or
        // non-image) gallery entry wrote `<path>.crabbyedit`
        // for a photo that does not exist, and an identity
        // edit on it reported success.
        if !is_image_path(&path) || !path.is_file() {
            return Err(refuse(
                self,
                format!("refused edit of image {index}: photo file missing"),
                "photo file does not exist; refusing to write an orphan edit sidecar".into(),
            ));
        }
        let stack = stack.clamped();
        let sidecar = Self::sidecar_path(&path);
        // No-clobber: a present-but-corrupt/oversized/symlinked
        // sidecar is preserved and the edit refused. The old
        // `.ok()` turned it into "no previous sidecar", so an
        // identity edit deleted it and undo could not restore
        // what was never read.
        let previous_sidecar = match safeio::read_text_bounded_nofollow(
            &sidecar,
            safeio::MAX_EDIT_SIDECAR_BYTES,
            "edit sidecar",
        ) {
            Ok(text) => {
                if EditStack::from_sidecar(&text).is_none() {
                    return Err(refuse(
                        self,
                        format!("refused edit of image {index}: existing sidecar corrupt"),
                        "existing edit sidecar is corrupt/unsupported and was preserved".into(),
                    ));
                }
                Some(text)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(refuse(
                    self,
                    format!("refused edit of image {index}: existing sidecar unreadable"),
                    format!("existing edit sidecar unreadable and was preserved: {e}"),
                ));
            }
        };
        // The GUI's filter rides in the same sidecar; an agent
        // stack edit must not silently drop it.
        // `filter None` is semantically no filter: it
        // must not keep an identity sidecar alive.
        let filter_line = previous_sidecar.as_ref().and_then(|text| {
            crate::edit::sidecar_filter_label(text)
                .filter(|label| *label != "None")
                .map(|label| format!("filter {label}"))
        });
        let applied_sidecar = if stack.is_identity() && filter_line.is_none() {
            match std::fs::remove_file(&sidecar) {
                Ok(()) => None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(refuse(
                        self,
                        format!("edit of image {index} failed"),
                        format!(
                            "remove sidecar {}: {e}",
                            safeio::display_sanitized(&sidecar)
                        ),
                    ))
                }
            }
        } else {
            let mut text = stack.to_sidecar();
            if let Some(filter_line) = &filter_line {
                text.push_str(filter_line);
                text.push('\n');
            }
            if let Err(e) = safeio::write_edit_sidecar_atomic(&sidecar, &text) {
                return Err(refuse(
                    self,
                    format!("edit of image {index} failed"),
                    format!("write sidecar {}: {e}", safeio::display_sanitized(&sidecar)),
                ));
            }
            Some(text)
        };
        self.log(
            now,
            "edit_image",
            format!(
                "edited image {index} {:?} (sidecar {})",
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                if applied_sidecar.is_some() {
                    "written"
                } else {
                    "removed (identity)"
                }
            ),
            true,
            "restore the previous sidecar to undo",
        );
        Ok(EditOutcome {
            path,
            sidecar,
            stack,
            previous_sidecar,
            applied_sidecar,
        })
    }

    /// Undo one `edit_image`: restore `previous_sidecar`, but
    /// only if the sidecar still holds exactly `expected`
    /// (the applied text) — if the user edited since, refuse
    /// rather than clobber their edit. Not a catalog verb.
    pub fn restore_edit(
        &mut self,
        index: usize,
        expected: Option<&str>,
        previous: Option<&str>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        if !self.permissions.can_read || !self.permissions.can_control {
            self.log(
                now,
                "restore_edit",
                format!("refused edit undo of image {index}: needs read + control grants"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if !confirmed {
            self.log(
                now,
                "restore_edit",
                format!("refused edit undo of image {index}: confirmation required"),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        // Caller-supplied sidecar texts are bounded by the same
        // cap the load enforces; anything larger could only
        // persist an unloadable sidecar.
        if [expected, previous]
            .iter()
            .any(|t| t.is_some_and(|t| t.len() as u64 > safeio::MAX_EDIT_SIDECAR_BYTES))
        {
            self.log(
                now,
                "restore_edit",
                format!("refused edit undo of image {index}: sidecar text over cap"),
                false,
                "no state changed",
            );
            return Err("sidecar text exceeds the edit-sidecar cap".into());
        }
        // Caller-supplied texts must be structurally valid
        // sidecars; restoring arbitrary text would persist a
        // file the next load rejects (and then blocks on).
        for text in [expected, previous].into_iter().flatten() {
            if EditStack::from_sidecar(text).is_none() {
                self.log(
                    now,
                    "restore_edit",
                    format!("refused edit undo of image {index}: invalid sidecar text"),
                    false,
                    "no state changed",
                );
                return Err("sidecar text is not a valid edit sidecar".into());
            }
        }
        let Some(path) = self.gallery_path(index) else {
            self.log(
                now,
                "restore_edit",
                format!("no image {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no image with index {index}"));
        };
        // Same no-orphan guard as edit_image: undo for a
        // missing (or non-image) gallery entry wrote a ghost
        // sidecar, or deleted one, and reported success.
        if !is_image_path(&path) || !path.is_file() {
            self.log(
                now,
                "restore_edit",
                format!("refused edit undo of image {index}: photo file missing"),
                false,
                "no state changed",
            );
            return Err(
                "photo file does not exist; refusing to write an orphan edit sidecar".into(),
            );
        }
        let sidecar = Self::sidecar_path(&path);
        // Unreadable current sidecar is not "absent": refusing
        // here keeps an oversized/symlinked file from being
        // clobbered by an undo expecting None.
        let current = match safeio::read_text_bounded_nofollow(
            &sidecar,
            safeio::MAX_EDIT_SIDECAR_BYTES,
            "edit sidecar",
        ) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                self.log(
                    now,
                    "restore_edit",
                    format!("refused edit undo of image {index}: sidecar unreadable"),
                    false,
                    "no state changed",
                );
                return Err(format!("edit sidecar unreadable and was preserved: {e}"));
            }
        };
        if current.as_deref() != expected {
            self.log(
                now,
                "restore_edit",
                format!("refused edit undo of image {index}: sidecar changed since"),
                false,
                "no state changed",
            );
            return Err(
                "edit sidecar changed since the agent edit; refusing to overwrite it".into(),
            );
        }
        let restore_result = match previous {
            Some(text) => safeio::write_edit_sidecar_atomic(&sidecar, text).map_err(|e| {
                format!(
                    "restore sidecar {}: {e}",
                    safeio::display_sanitized(&sidecar)
                )
            }),
            None => match std::fs::remove_file(&sidecar) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!(
                    "remove sidecar {}: {e}",
                    safeio::display_sanitized(&sidecar)
                )),
            },
        };
        if let Err(e) = restore_result {
            self.log(
                now,
                "restore_edit",
                format!("edit undo of image {index} failed"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        self.log(
            now,
            "restore_edit",
            format!("restored previous edit sidecar of image {index}"),
            true,
            "re-apply the edit to redo",
        );
        Ok(())
    }

    /// Authorize copying one image's path text to the host
    /// clipboard history. The facade owns no clipboard; it
    /// gates, audits (file name only, never the full path) and
    /// returns the path text for the host to insert. Image
    /// bytes are never copied. Always confirms.
    pub fn copy_path_to_clipboard(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "copy_to_clipboard", detail, false, "no state changed");
            err
        };
        if !self.permissions.can_read || !self.permissions.can_control {
            return Err(refuse(
                self,
                format!("refused clipboard copy of image {index}: needs read + control grants"),
                "permission denied: agent has read-only access".into(),
            ));
        }
        if !confirmed {
            return Err(refuse(
                self,
                format!("refused clipboard copy of image {index}: confirmation required"),
                "confirmation required for this action".into(),
            ));
        }
        let Some(path) = self.gallery_path(index) else {
            return Err(refuse(
                self,
                format!("no image {index}"),
                format!("no image with index {index}"),
            ));
        };
        // Clipboard history gets exact path text or
        // nothing: a non-image entry, a non-UTF8 path
        // (lossy display names a different file) or
        // control/bidi characters (history injection)
        // must not report a successful copy. (A missing
        // image's path text is still exact.)
        let exact = path.to_str().filter(|t| {
            !t.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}'
                            | '\u{200F}' | '\u{2028}' | '\u{2029}'
                            | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                            | '\u{FEFF}'
                    )
            })
        });
        if !is_image_path(&path) || exact.is_none() {
            return Err(refuse(
                self,
                format!("refused clipboard copy of image {index}: not a copyable photo path"),
                "path is not an image path or not exact clipboard text".into(),
            ));
        }
        self.log(
            now,
            "copy_to_clipboard",
            format!(
                "copied path of image {index} {:?} to clipboard history",
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
            true,
            "delete the clipboard entry to undo",
        );
        Ok(path.display().to_string())
    }
}

/// Rewrite `.crabby-library` path fields naming `old`
/// (photo records and album members, any normalized
/// spelling) to `new`, preserving every other record
/// verbatim. `None` when nothing names `old`.
fn rewrite_library_paths(text: &str, old: &Path, new: &Path) -> Option<String> {
    fn unesc_path(field: &str) -> Option<std::path::PathBuf> {
        let mut bytes: Vec<u8> = Vec::with_capacity(field.len());
        let mut chars = field.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('t') => bytes.push(b'\t'),
                    Some('n') => bytes.push(b'\n'),
                    Some('r') => bytes.push(b'\r'),
                    Some('\\') => bytes.push(b'\\'),
                    Some('x') => {
                        let hi = chars.next().and_then(|c| c.to_digit(16))?;
                        let lo = chars.next().and_then(|c| c.to_digit(16))?;
                        bytes.push((hi * 16 + lo) as u8);
                    }
                    _ => return None,
                }
            } else {
                let mut buf = [0u8; 4];
                bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            Some(std::path::PathBuf::from(std::ffi::OsString::from_vec(
                bytes,
            )))
        }
        #[cfg(not(unix))]
        {
            String::from_utf8(bytes).ok().map(std::path::PathBuf::from)
        }
    }
    fn esc_path(path: &Path) -> Option<String> {
        // Mirror the library writer: control/bidi chars
        // escape byte-wise, never ride raw into the
        // sidecar (rename in a bidi folder wrote the raw
        // form the loader now refuses).
        if let Some(text) = path.to_str() {
            let mut out = String::new();
            for c in text.chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '\t' => out.push_str("\\t"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    c if c.is_control()
                        || matches!(
                            c,
                            '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}'
                                | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                                | '\u{FEFF}'
                        ) =>
                    {
                        let mut buf = [0u8; 4];
                        for &b in c.encode_utf8(&mut buf).as_bytes() {
                            out.push_str(&format!("\\x{b:02x}"));
                        }
                    }
                    c => out.push(c),
                }
            }
            return Some(out);
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let mut out = String::new();
            for &b in path.as_os_str().as_bytes() {
                match b {
                    b'\\' => out.push_str("\\\\"),
                    b'\t' => out.push_str("\\t"),
                    b'\n' => out.push_str("\\n"),
                    b'\r' => out.push_str("\\r"),
                    0x20..=0x7e => out.push(b as char),
                    _ => out.push_str(&format!("\\x{b:02x}")),
                }
            }
            Some(out)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
    let new_field = esc_path(new)?;
    let old_norm = crate::library::normalized_path(old);
    let mut changed = false;
    let mut out_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut fields: Vec<&str> = line.split('\t').collect();
        let path_fields: Vec<usize> = match fields.first().copied() {
            Some("photo") if fields.len() >= 2 => vec![1],
            Some("album") => (2..fields.len()).collect(),
            _ => Vec::new(),
        };
        for i in path_fields {
            if unesc_path(fields[i])
                .is_some_and(|p| crate::library::normalized_path(&p) == old_norm)
            {
                fields[i] = &new_field;
                changed = true;
            }
        }
        out_lines.push(fields.join("\t"));
    }
    changed.then(|| out_lines.join("\n") + "\n")
}

/// Rename that never replaces an existing entry, even one
/// created after the caller's existence check: hard-link +
/// unlink for regular files (link fails if the target
/// appeared), recreate for symlinks, plain rename only as
/// a last resort for other types within the same folder.
fn rename_no_replace(old: &Path, new: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(old)?;
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(old)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, new)?;
        #[cfg(not(unix))]
        std::fs::rename(old, new)?;
        #[cfg(unix)]
        std::fs::remove_file(old)?;
        return Ok(());
    }
    if meta.is_file() {
        std::fs::hard_link(old, new)?;
        if let Err(e) = std::fs::remove_file(old) {
            let _ = std::fs::remove_file(new);
            return Err(e);
        }
        return Ok(());
    }
    if std::fs::symlink_metadata(new).is_ok() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "target already exists",
        ));
    }
    std::fs::rename(old, new)
}

/// Plain-basename check for rename: non-empty, no separators
/// or Windows-illegal characters, not `.`/`..`, no trailing
/// dot/space (Windows would strip them silently).
fn valid_basename(name: &str) -> bool {
    // Windows device names (stem before the first dot)
    // are not files there, whatever the extension.
    let stem = name.split('.').next().unwrap_or(name);
    let reserved = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
    ) || (stem.len() == 4
        && stem.is_ascii()
        && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
        && stem[3..].chars().all(|c| ('1'..='9').contains(&c)));
    !reserved
        && !name.is_empty()
        // The edit sidecar is "<name>.crabbyedit" (+11):
        // a 255-byte name leaves it uncreatable.
        && name.len() <= 244
        && name != "."
        && name != ".."
        && !name.starts_with(' ')
        && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '/' | '\\'
                        | ':'
                        | '*'
                        | '?'
                        | '"'
                        | '<'
                        | '>'
                        | '|'
                        // Bidi controls/marks spoof the
                        // extension in every listing.
                        | '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn gallery() -> Gallery {
        Gallery::new(
            vec![
                PathBuf::from("/photos/img1.jpg"),
                PathBuf::from("/photos/img2.png"),
            ],
            0,
        )
    }

    #[test]
    fn default_grant_is_read_only_metadata() {
        let mut api = AgentApi::new(gallery(), AgentPermissions::default());
        let now = 1_700_000_100;
        let images = api.list_images(10).unwrap();
        assert_eq!(images.len(), 2);
        assert_eq!(images[0].name, "img1.jpg");
        assert!(images[0].current);
        assert_eq!(api.view_state().unwrap().total, 2);
        assert!(api.read_exif(None, now).is_err());
        assert!(api.next_image(true, now).is_err());
        assert!(api.rotate_view(true, now).is_err());
        assert!(api.open_gallery(Path::new("/photos"), true, now).is_err());
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn navigation_and_view_control_are_audited() {
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(gallery(), perms);
        let now = 1_700_000_100;
        assert!(api.next_image(false, now).is_err());
        assert!(api.next_image(true, now).unwrap());
        assert_eq!(api.view_state().unwrap().index, 1);
        assert!(api.next_image(true, now).unwrap()); // wraps
        assert_eq!(api.view_state().unwrap().index, 0);
        assert_eq!(api.rotate_view(true, now).unwrap(), 90);
        assert_eq!(api.set_scale(2.0, true, now).unwrap(), 2.0);
        assert!(!api.view_state().unwrap().fit_mode);
        api.set_fit_mode(true, true, now).unwrap();
        api.set_slideshow(true, true, now).unwrap();
        assert!(api.select_image(9, true, now).is_err());
        assert!(api.audit().iter().filter(|e| e.ok).count() >= 6);
    }

    /// Little-endian TIFF (IFD0 -> GPS IFD) in a JPEG APP1,
    /// same layout style as the exif.rs fixture.
    fn gps_jpeg() -> Vec<u8> {
        let mut t: Vec<u8> = Vec::new();
        let u16le = |v: &mut Vec<u8>, x: u16| v.extend_from_slice(&x.to_le_bytes());
        let u32le = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
        t.extend_from_slice(b"II");
        u16le(&mut t, 42);
        u32le(&mut t, 8);
        // IFD0 at 8: one entry (GPS pointer), ends at 26.
        u16le(&mut t, 1);
        u16le(&mut t, 0x8825);
        u16le(&mut t, 4);
        u32le(&mut t, 1);
        u32le(&mut t, 26);
        u32le(&mut t, 0);
        assert_eq!(t.len(), 26);
        // GPS IFD at 26: 4 entries, ends at 80; rationals follow.
        u16le(&mut t, 4);
        for (tag, reference) in [(1u16, b'N'), (3u16, b'W')] {
            u16le(&mut t, tag);
            u16le(&mut t, 2); // ascii
            u32le(&mut t, 2);
            t.extend_from_slice(&[reference, 0, 0, 0]);
            // lat/lon rational entries interleaved below by tag order
            let (rtag, off) = if tag == 1 {
                (2u16, 80u32)
            } else {
                (4u16, 104u32)
            };
            u16le(&mut t, rtag);
            u16le(&mut t, 5); // rational
            u32le(&mut t, 3);
            u32le(&mut t, off);
        }
        u32le(&mut t, 0);
        assert_eq!(t.len(), 80);
        for (n, d) in [(40u32, 1u32), (36, 1), (0, 1), (75, 1), (12, 1), (0, 1)] {
            u32le(&mut t, n);
            u32le(&mut t, d);
        }
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        jpeg.extend_from_slice(&((2 + 6 + t.len()) as u16).to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&t);
        jpeg.extend_from_slice(&[
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        jpeg
    }

    #[test]
    fn exif_gps_withheld_without_location_grant() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-agent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let photo = dir.join("gps.jpg");
        std::fs::write(&photo, gps_jpeg()).unwrap();
        let now = 1_700_000_100;
        // EXIF grant alone: GPS withheld, audit has no coordinates.
        let perms = AgentPermissions {
            can_read_exif: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(Gallery::new(vec![photo.clone()], 0), perms);
        let report = api.read_exif(None, now).unwrap();
        assert_eq!(report.format, "JPEG");
        assert!(report.location_withheld);
        assert!(report.fields.iter().all(|(l, _)| l != "GPS"));
        assert!(api.audit().iter().all(|e| !e.detail.contains("40.6")));
        // Both grants: coordinates present.
        api.permissions.can_read_location = true;
        let report = api.read_exif(None, now).unwrap();
        assert!(!report.location_withheld);
        let gps = report.fields.iter().find(|(l, _)| l == "GPS").unwrap();
        assert!(gps.1.starts_with("40.600000, -75.200000"), "{}", gps.1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn open_gallery_scans_and_always_confirms() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-open-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("b.jpg"), [0xFFu8, 0xD8]).unwrap();
        std::fs::write(dir.join("a.png"), [137u8, 80, 78, 71]).unwrap();
        std::fs::write(dir.join("notes.txt"), b"no").unwrap();
        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut api = AgentApi::empty(perms);
        let now = 1_700_000_100;
        assert!(api.open_gallery(&dir, false, now).is_err());
        let (total, index) = api.open_gallery(&dir, true, now).unwrap();
        assert_eq!((total, index), (2, 0));
        assert_eq!(api.list_images(10).unwrap()[0].name, "a.png");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn actions_catalog_marks_unavailable_verbs() {
        let api = AgentApi::new(gallery(), AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(find("list_images").allowed);
        assert!(find("read_color_profile").allowed);
        assert!(!find("read_exif").allowed);
        assert!(!find("delete_image").allowed);
        assert!(!find("edit_image").allowed && find("edit_image").requires_confirmation);
        assert!(!find("copy_to_clipboard").allowed);
        assert!(!find("read_pixels").allowed);
        assert!(!find("write_metadata_copy").allowed);
        assert!(find("write_metadata_copy").requires_confirmation);
    }

    #[test]
    fn write_metadata_copy_embeds_xmp_new_file_only() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-tagged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let photo = dir.join("shot.jpg");
        let original = crate::jpeg_encode::encode_jpeg(&crate::synthetic_photo(1, 16, 12), 90);
        std::fs::write(&photo, &original).unwrap();
        let perms = AgentPermissions {
            can_read_exif: true,
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(Gallery::new(vec![photo.clone()], 0), perms);
        let meta = XmpMetadata {
            title: Some("Harbour".into()),
            keywords: vec!["boats".into()],
            rating: Some(4),
            ..Default::default()
        };
        // Always-confirm: unconfirmed call refuses, writes nothing.
        assert!(api.write_metadata_copy(None, &meta, false, 100).is_err());
        let outcome = api.write_metadata_copy(None, &meta, true, 101).unwrap();
        assert_eq!(outcome.report.format, "JPEG");
        assert!(!outcome.report.replaced_existing);
        let written = std::fs::read(&outcome.path).unwrap();
        let read = crate::metadata::xmp_metadata(&written);
        assert_eq!(read.title.as_deref(), Some("Harbour"));
        assert_eq!(read.rating, Some(4));
        // Original untouched; audit carries counts, not values.
        assert_eq!(std::fs::read(&photo).unwrap(), original);
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("Harbour") && !e.detail.contains("boats")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn duplicates_batch_and_contact_sheet_verbs() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Two identical PNGs + one different photo.
        let png = |seed: u32| {
            let img = crate::synthetic_photo(seed, 120, 80);
            crate::edit::ExportFormat::Png.encode(&img)
        };
        std::fs::write(dir.join("a.png"), png(1)).unwrap();
        std::fs::write(dir.join("a-copy.png"), png(1)).unwrap();
        std::fs::write(dir.join("b.png"), png(4)).unwrap();
        let paths = vec![dir.join("a.png"), dir.join("a-copy.png"), dir.join("b.png")];
        let now = 1_700_000_100;
        // find_duplicates needs the EXIF grant.
        let mut api = AgentApi::new(
            Gallery::new(paths.clone(), 0),
            AgentPermissions {
                can_control: true,
                ..Default::default()
            },
        );
        assert!(api.find_duplicates(None, now).is_err());
        let mut api = AgentApi::new(
            Gallery::new(paths.clone(), 0),
            AgentPermissions {
                can_control: true,
                can_read_exif: true,
                ..Default::default()
            },
        );
        let scan = api.find_duplicates(None, now).unwrap();
        assert_eq!(scan.groups.len(), 1);
        assert_eq!(scan.groups[0].members, vec![0, 1]);
        // Batch/contact always confirm.
        let settings = BatchSettings {
            format: crate::edit::ExportFormat::Png,
            max_dim: 60,
            scope: BatchScope::Keepers,
            ..BatchSettings::default()
        };
        assert!(api.batch_export(settings, false, now).is_err());
        assert!(api.contact_sheet(settings, false, now).is_err());
        let report = api.batch_export(settings, true, now).unwrap();
        assert_eq!(
            report.written.len(),
            2,
            "keepers only: {:?}",
            report.failures
        );
        assert!(report.written.iter().all(|p| p.exists()));
        // Originals untouched.
        assert_eq!(std::fs::read(dir.join("a.png")).unwrap(), png(1));
        let sheet = api.contact_sheet(settings, true, now).unwrap();
        assert!(sheet.exists());
        // Favorites scope reads the GUI's .crabby-library
        // sidecar: none marked yet is a named refusal; marking
        // a.png exports exactly it; a corrupt sidecar refuses.
        let fav = BatchSettings {
            scope: BatchScope::Favorites,
            ..settings
        };
        assert!(api.batch_export(fav, true, now).is_err());
        std::fs::write(
            dir.join(".crabby-library"),
            format!(
                "crabby-library 1\nphoto\t{}\t1\t5\n",
                // Sidecar fields are backslash-escaped; a raw
                // Windows path would read as invalid escapes.
                dir.join("a.png")
                    .display()
                    .to_string()
                    .replace('\\', "\\\\")
            ),
        )
        .unwrap();
        let report = api.batch_export(fav, true, now).unwrap();
        assert_eq!(
            report.written.len(),
            1,
            "favorites only: {:?}",
            report.failures
        );
        assert!(report.written[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("a"));
        std::fs::write(
            dir.join(".crabby-library"),
            "crabby-library 1\nfuture\trecord\n",
        )
        .unwrap();
        assert!(api.batch_export(fav, true, now).is_err());
        std::fs::remove_file(dir.join(".crabby-library")).unwrap();
        // audit_image shares the EXIF grant and is catalogued
        // with current_edit/restore_edit.
        let report = api.audit_image(Some(0), now).unwrap();
        assert_eq!(report.format, "PNG");
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "audit_image" && e.ok));
        let actions = api.actions();
        for name in [
            "find_duplicates",
            "batch_export",
            "contact_sheet",
            "audit_image",
            "current_edit",
            "restore_edit",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rename_image_basename_only_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-rename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("img1.jpg");
        std::fs::write(&old, b"jpeg").unwrap();
        std::fs::write(dir.join("taken.jpg"), b"keep").unwrap();
        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(Gallery::new(vec![old.clone()], 0), perms);
        let now = 1_700_000_100;
        assert!(api.rename_image(0, "new.jpg", false, now).is_err());
        for bad in ["../evil.jpg", "sub/new.jpg", "taken.jpg", "img1.jpg", ""] {
            assert!(api.rename_image(0, bad, true, now).is_err(), "{bad}");
        }
        assert!(api.rename_image(9, "new.jpg", true, now).is_err());
        let (from, to) = api.rename_image(0, "new.jpg", true, now).unwrap();
        assert_eq!(from, old);
        assert_eq!(to, dir.join("new.jpg"));
        assert!(!old.exists() && to.exists());
        assert_eq!(api.gallery.paths[0], to);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn edit_image_writes_sidecar_only_and_undo_restores() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-edit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let photo = dir.join("img1.jpg");
        std::fs::write(&photo, b"jpeg-bytes").unwrap();
        let sidecar = dir.join("img1.jpg.crabbyedit");
        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: false, // edit must still confirm
            ..Default::default()
        };
        let mut api = AgentApi::new(Gallery::new(vec![photo.clone()], 0), perms);
        let now = 1_700_000_100;
        let mut stack = EditStack::default();
        stack.adj.brightness = 0.25;
        stack.quarter_turns = 1;
        assert!(api.edit_image(0, stack, false, now).is_err());
        assert!(api.edit_image(9, stack, true, now).is_err());
        let mut bad = stack;
        bad.adj.contrast = f32::NAN;
        assert!(api.edit_image(0, bad, true, now).is_err());
        assert!(!sidecar.exists());
        let outcome = api.edit_image(0, stack, true, now).unwrap();
        assert_eq!(outcome.previous_sidecar, None);
        assert!(outcome.applied_sidecar.is_some());
        // Original untouched; sidecar round-trips.
        assert_eq!(std::fs::read(&photo).unwrap(), b"jpeg-bytes");
        assert_eq!(api.current_edit(0).unwrap().adj.brightness, 0.25);
        assert_eq!(api.current_edit(0).unwrap().quarter_turns, 1);
        // Undo refuses if the sidecar changed since, then
        // restores exactly (removing the created sidecar).
        std::fs::write(&sidecar, "crabby-edit 1\nbrightness 0.5000\n").unwrap();
        assert!(api
            .restore_edit(
                0,
                outcome.applied_sidecar.as_deref(),
                outcome.previous_sidecar.as_deref(),
                true,
                now
            )
            .is_err());
        std::fs::write(&sidecar, outcome.applied_sidecar.as_ref().unwrap()).unwrap();
        api.restore_edit(
            0,
            outcome.applied_sidecar.as_deref(),
            outcome.previous_sidecar.as_deref(),
            true,
            now,
        )
        .unwrap();
        assert!(!sidecar.exists());
        // Identity edit removes an existing sidecar.
        api.edit_image(0, stack, true, now).unwrap();
        assert!(sidecar.exists());
        let reset = api.edit_image(0, EditStack::default(), true, now).unwrap();
        assert!(reset.previous_sidecar.is_some() && reset.applied_sidecar.is_none());
        assert!(!sidecar.exists());
        // Read-only facade refuses; copy path gates the same way.
        let mut ro = AgentApi::new(
            Gallery::new(vec![photo.clone()], 0),
            AgentPermissions::default(),
        );
        assert!(ro.edit_image(0, stack, true, now).is_err());
        assert!(ro.copy_path_to_clipboard(0, true, now).is_err());
        assert!(api.copy_path_to_clipboard(0, false, now).is_err());
        assert_eq!(
            api.copy_path_to_clipboard(0, true, now).unwrap(),
            photo.display().to_string()
        );
        // Corrupt existing sidecar: edit (even identity) and
        // undo refuse, file preserved byte-for-byte.
        std::fs::write(&sidecar, "crabby-edit 99\nbrightness 0.5\n").unwrap();
        assert!(api.edit_image(0, stack, true, now).is_err());
        assert!(api.edit_image(0, EditStack::default(), true, now).is_err());
        assert!(api.restore_edit(0, None, None, true, now).is_err());
        assert_eq!(
            std::fs::read_to_string(&sidecar).unwrap(),
            "crabby-edit 99\nbrightness 0.5\n"
        );
        // GUI filter line survives an agent stack edit, and an
        // identity stack keeps a filter-only sidecar.
        std::fs::write(&sidecar, "crabby-edit 1\nbrightness 0.1000\nfilter Blur\n").unwrap();
        let outcome = api.edit_image(0, stack, true, now).unwrap();
        assert!(
            outcome
                .applied_sidecar
                .as_deref()
                .is_some_and(|t| t.contains("filter Blur")),
            "{:?}",
            outcome.applied_sidecar
        );
        let reset = api.edit_image(0, EditStack::default(), true, now).unwrap();
        assert!(
            reset
                .applied_sidecar
                .as_deref()
                .is_some_and(|t| t.contains("filter Blur")),
            "filter-only sidecar kept"
        );
        assert!(sidecar.exists());
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn health_search_metadata_analyze() {
        let dir =
            std::env::temp_dir().join(format!("crabby-viewer-agent-leap2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Two real PNGs via the export encoder + XMP JPEG-ish file.
        let img = crate::synthetic_photo(1, 64, 48);
        let png = crate::edit::ExportFormat::Png.encode(&img);
        std::fs::write(dir.join("coast-dusk.png"), &png).unwrap();
        std::fs::write(dir.join("alpine.png"), &png).unwrap();
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let packet = "<dc:title><rdf:Alt><rdf:li>Harbour</rdf:li></rdf:Alt></dc:title>";
        let payload = [
            b"http://ns.adobe.com/xap/1.0/\0".as_slice(),
            packet.as_bytes(),
        ]
        .concat();
        jpeg.extend(((payload.len() + 2) as u16).to_be_bytes());
        jpeg.extend(&payload);
        jpeg.extend([
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        std::fs::write(dir.join("harbour.jpg"), &jpeg).unwrap();

        let gallery = Gallery::new(
            vec![
                dir.join("coast-dusk.png"),
                dir.join("alpine.png"),
                dir.join("harbour.jpg"),
            ],
            0,
        );
        let mut api = AgentApi::new(
            gallery,
            AgentPermissions {
                can_read: true,
                can_read_exif: false,
                can_read_location: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        let health = api.health().unwrap();
        assert_eq!(health.total, 3);
        assert!(health.has_current && health.consistent);
        assert!(!health.can_read_exif);
        assert_eq!(api.search_images("coast png", 10).unwrap().len(), 1);
        assert_eq!(api.search_images("png", 10).unwrap().len(), 2);
        assert_eq!(api.search_images("", 2).unwrap().len(), 2);
        assert!(api.search_images(&"x".repeat(300), 10).is_err());
        // Sensitive verbs refuse without the EXIF grant, audited.
        assert!(api.read_metadata(Some(2), 1).is_err());
        assert!(api.analyze_image(Some(0), 2).is_err());
        assert!(api.audit().iter().any(|e| !e.ok));
        api.permissions.can_read_exif = true;
        let meta = api.read_metadata(Some(2), 3).unwrap();
        assert_eq!(meta.metadata.title.as_deref(), Some("Harbour"));
        let report = api.analyze_image(Some(0), 4).unwrap();
        assert_eq!((report.analysis.width, report.analysis.height), (64, 48));
        assert!(!report.analysis.palette.is_empty());
        // Audit details never carry the XMP title value.
        assert!(api.audit().iter().all(|e| !e.detail.contains("Harbour")));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in ["health", "search_images", "read_metadata", "analyze_image"] {
            assert!(names.contains(&verb), "missing {verb}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn search_token_cap_and_audit_truncation() {
        let api = AgentApi::new(gallery(), AgentPermissions::default());
        let many = vec!["img"; 17].join(" ");
        assert!(api.search_images(&many, 10).is_err());
        assert_eq!(api.search_images("img1", 10).unwrap().len(), 1);
        // Audit details truncate at 512 chars however long the
        // file name inside them is.
        let long_name = format!("{}.jpg", "x".repeat(600));
        let mut api = AgentApi::new(
            Gallery::new(vec![PathBuf::from(format!("/photos/{long_name}"))], 0),
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        api.copy_path_to_clipboard(0, true, 1).unwrap();
        assert!(api.audit().iter().all(|e| e.detail.chars().count() <= 512));
    }

    #[cfg(unix)]
    #[test]
    fn rename_refuses_dangling_symlink_target() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-dangle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("a.jpg");
        std::fs::write(&old, b"jpeg").unwrap();
        std::os::unix::fs::symlink(dir.join("gone.jpg"), dir.join("b.jpg")).unwrap();
        let mut api = AgentApi::new(
            Gallery::new(vec![old.clone()], 0),
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        assert!(api.rename_image(0, "b.jpg", true, 1).is_err());
        assert!(old.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
