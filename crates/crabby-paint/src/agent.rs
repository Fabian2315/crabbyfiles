//! Semantic agent API: a UI-free facade over the canvas for
//! agents and automation, following the suite pattern
//! (crabby-services / crabby-calculator): explicit permissions,
//! confirmation for state-changing control actions (including
//! file export), and an audit entry for every control attempt.
//!
//! Library facade only, not a network service; see README.
//! `can_read` is full disclosure of the canvas (info/pick
//! are unaudited reads; pick in a loop reconstructs every
//! pixel) — grant it only where that is intended. Export
//! path confinement is the host's job (the facade writes
//! create-new owner-only to the path it is given).

use std::path::Path;

use crate::access::{self, ContrastAudit};
use crate::analyze::{self, PaperSize, PrintFit, PrintPlan};
use crate::brush_engine::BrushPreset;
use crate::canonical::is_format_control;
use crate::canvas::{encode_bmp, Canvas, Histogram, History};
use crate::cmyk::{self, InkCoverage};
use crate::color_mgmt::{self, GamutReport};
use crate::contour::{self, ContourReport};
use crate::frequency::{self, SpectrumReport};
use crate::hough::{self, LineReport, SymmetryReport};
use crate::imaging::{self, FillMetric, ImageStats, WandReport};
use crate::leap14::{self, DctReport, WaveletKind, WaveletReport};
use crate::leap15::{self, GaborReport, GuidedReport, SampleReport, StegoAudit};
use crate::leap16::{self, CannyReport, DistanceReport, GlcmReport};
use crate::leap17::{self, HogReport, KeypointReport, SaliencyReport};
use crate::leap18::{self, ForensicReport, PerceptualReport};
use crate::png::encode_png_rgba;
use crate::pro_tools::{
    self, DitherMethod, DitherPreview, MeasureUnit, Measurement, PathStats, SeamScore,
};
use crate::procedural::{self, FieldStats, PatternKind, PatternSpec};
use crate::quantize::{self, KMeansResult};
use crate::register::{self, Corner};
use crate::restore;
use crate::segment::{self, ComponentMap, Connectivity};
use crate::studio::{self, ArrowHeads, SymmetryMode, TrimMode};
use crate::superpixels;
use crate::surface_maps::{self, HeightSource, SurfaceReport};
use crate::text_layout::{self, BlockSpec};
use crate::tone_curve::{self, WhiteBalanceMethod};
use crate::triangulate;
use crate::warp_mesh::MeshWarp;

/// Audit trail bound: refusal spam must not grow memory
/// without limit. Oldest entries drop first; see
/// [`AgentApi::audit_dropped`].
pub const MAX_AUDIT_ENTRIES: usize = 1024;
/// Per-axis canvas cap the facade enforces (matches
/// `Canvas::new`); a hand-built canvas past it is refused
/// rather than encoded/cloned at hostile geometry.
pub const MAX_AGENT_CANVAS_DIM: u32 = 8192;
const MAX_AUDIT_DETAIL_CHARS: usize = 256;
const MAX_PATH_DISPLAY_CHARS: usize = 128;
/// Caller-supplied strings are capped before any allocation or
/// filesystem work: the longest canonical filter name is 15
/// bytes, and no real export path approaches PATH_MAX.
const MAX_FILTER_NAME_BYTES: usize = 64;
const MAX_EXPORT_PATH_BYTES: usize = 4096;

/// Strip control characters (ESC above all: export paths and
/// filter names are caller-supplied and land in host logs)
/// and cap length, for audit details and error messages.
fn sanitize(text: &str, max_chars: usize) -> String {
    let mut out: String = text
        .chars()
        .take(max_chars)
        .map(|c| {
            if c.is_control() || is_format_control(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    if text.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn display_path(path: &Path) -> String {
    sanitize(&path.display().to_string(), MAX_PATH_DISPLAY_CHARS)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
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

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CanvasInfo {
    pub width: u32,
    pub height: u32,
    pub undo_depth: usize,
    pub can_undo: bool,
    pub can_redo: bool,
}

/// Counts and flags only: no pixel content, no paths. Safe to
/// surface wherever `info` is, and readable even when the
/// canvas is inconsistent (that is what `consistent` reports;
/// health never indexes the pixel buffer).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CanvasHealth {
    pub width: u32,
    pub height: u32,
    pub pixels: usize,
    pub undo_depth: usize,
    pub redo_depth: usize,
    pub can_undo: bool,
    pub can_redo: bool,
    pub audit_entries: usize,
    pub audit_dropped: usize,
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
    pub consistent: bool,
}

pub struct AgentApi {
    pub canvas: Canvas,
    pub history: History,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
    /// Mirror of the history redo stack depth (`History`
    /// exposes no redo depth), maintained by every facade
    /// verb that pushes/undoes/redoes. Driving `history`
    /// directly around the facade can desync it.
    redo_depth: usize,
}

/// The canvas invariant every facade verb relies on. `Canvas`
/// fields are public, so a host (or a hand-built canvas) can
/// present dimensions that disagree with the pixel buffer;
/// encoders and filters index by dimension and would panic
/// or overflow on such a canvas.
fn canvas_consistent(canvas: &Canvas) -> bool {
    canvas.width >= 1
        && canvas.height >= 1
        && canvas.width <= MAX_AGENT_CANVAS_DIM
        && canvas.height <= MAX_AGENT_CANVAS_DIM
        && canvas.pixels.len() as u64 == canvas.width as u64 * canvas.height as u64
}

/// Pixel cap for agent canvas work.
pub const MAX_AGENT_CANVAS_PIXELS: u64 = 16_777_216;

impl AgentApi {
    /// Wrap `canvas` as given (proof21): a hostile/inconsistent
    /// canvas is preserved and reported by `health`, with
    /// verbs refusing through `require_consistent`, instead
    /// of being clamped/truncated/padded into a different
    /// canvas that then reports healthy.
    pub fn new(canvas: Canvas, permissions: AgentPermissions) -> Self {
        Self {
            canvas,
            history: History::default(),
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
            redo_depth: 0,
        }
    }

    /// Snapshot before a change; a fresh change clears redo.
    fn push_history(&mut self) {
        self.history.push(&self.canvas);
        self.redo_depth = 0;
    }

    /// Commit a probe canvas only if it actually differs.
    /// A no-op verb must neither push a phantom undo step
    /// nor clear the redo stack (proof round 5); deciding
    /// on a probe, as `trim` already did, is the only way
    /// to know before `push_history` destroys redo.
    fn commit_if_changed(&mut self, probe: Canvas) -> bool {
        if probe == self.canvas {
            return false;
        }
        self.push_history();
        self.canvas = probe;
        true
    }

    fn undo_note(changed: bool) -> &'static str {
        if changed {
            "undo restores the previous canvas"
        } else {
            "no state changed"
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Refusal spam must not evict the record of a
            // successful action (proof round 11): a
            // refused entry evicts the oldest refusal, or
            // is itself dropped when the trail holds only
            // successes. Successful entries evict oldest.
            if !ok {
                match self.audit.iter().position(|e| !e.ok) {
                    Some(pos) => {
                        self.audit.remove(pos);
                    }
                    None => {
                        self.audit_dropped = self.audit_dropped.saturating_add(1);
                        return;
                    }
                }
            } else {
                self.audit.remove(0);
            }
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail: sanitize(&detail, MAX_AUDIT_DETAIL_CHARS),
            ok,
            undo_note: undo.to_string(),
        });
    }

    /// Entries dropped from the head of the bounded audit
    /// trail, so hosts can tell the trail is incomplete.
    /// Read-gated like [`AgentApi::audit`] (proof round
    /// 12): the count alone reveals how much audited
    /// activity happened, so a caller without `can_read`
    /// sees 0.
    pub fn audit_dropped(&self) -> usize {
        if self.permissions.can_read {
            self.audit_dropped
        } else {
            0
        }
    }

    fn require_consistent(&self) -> Result<(), String> {
        if canvas_consistent(&self.canvas) {
            Ok(())
        } else {
            Err("canvas dimensions do not match its pixel buffer".into())
        }
    }

    pub fn info(&self) -> Result<CanvasInfo, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        Ok(CanvasInfo {
            width: self.canvas.width,
            height: self.canvas.height,
            undo_depth: self.history.undo_depth(),
            can_undo: self.history.can_undo(),
            can_redo: self.history.can_redo(),
        })
    }

    /// Read-gated like `info`, but unlike `info` an
    /// inconsistent canvas is reported (`consistent: false`),
    /// not refused: health is the diagnostic for that state.
    /// Counts/flags only, never pixel content or paths.
    pub fn health(&self) -> Result<CanvasHealth, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        Ok(CanvasHealth {
            width: self.canvas.width,
            height: self.canvas.height,
            pixels: self.canvas.pixels.len(),
            undo_depth: self.history.undo_depth(),
            redo_depth: self.redo_depth,
            can_undo: self.history.can_undo(),
            can_redo: self.history.can_redo(),
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
            can_read: self.permissions.can_read,
            can_control: self.permissions.can_control,
            require_confirmation: self.permissions.require_confirmation,
            consistent: canvas_consistent(&self.canvas),
        })
    }

    pub fn pick(&self, x: i32, y: i32) -> Result<u32, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        // Gate before the bounds answer, and never index a
        // canvas whose buffer disagrees with its dimensions.
        self.require_consistent()?;
        self.canvas
            .get(x, y)
            .ok_or_else(|| format!("({x}, {y}) is outside the canvas"))
    }

    /// Tone histogram of the canvas (read-gated like `pick`;
    /// bin counts reveal the image's tonal distribution, so
    /// it needs the same full-disclosure grant).
    pub fn histogram(&self) -> Result<Histogram, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        Ok(self.canvas.histogram())
    }

    /// CMYK gamut report at a total-ink limit (read-gated
    /// like `histogram`: it summarises the canvas's colours).
    pub fn gamut_report(&self, ink_limit: f32) -> Result<GamutReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        Ok(color_mgmt::gamut_report(&self.canvas, ink_limit))
    }

    /// Built-in brush preset names (read-gated for a uniform
    /// verb surface; the names themselves are not private).
    pub fn brush_presets(&self) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        Ok(BrushPreset::builtins()
            .into_iter()
            .map(|p| p.name)
            .collect())
    }

    /// Image statistics (entropy, percentiles, dominant
    /// colours): read-gated like `histogram`, since dominant
    /// colours disclose image content. Read-only.
    pub fn image_stats(&self, top_n: usize) -> Result<ImageStats, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        imaging::image_stats(&self.canvas, top_n)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// Magic-wand preview: what a fill at (`x`, `y`) would
    /// select, without changing anything. Read-gated like
    /// `pick`; the report reveals region shape/colour.
    pub fn wand_probe(
        &self,
        x: i32,
        y: i32,
        tolerance: u16,
        metric: FillMetric,
        contiguous: bool,
    ) -> Result<WandReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        imaging::wand_report(&self.canvas, x, y, tolerance, metric, contiguous)
            .ok_or_else(|| format!("({x}, {y}) is outside the canvas"))
    }

    /// Tile-seam score of the canvas (read-only): how visible
    /// the edges would be if the canvas were tiled. Read-gated
    /// like `histogram`; edge colours reveal image content.
    pub fn seam_score(&self) -> Result<SeamScore, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        pro_tools::seam_score(&self.canvas)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// Measure between two canvas points in a physical unit
    /// at `dpi` (read-only; pure geometry, but gated like the
    /// other reads so the verb surface stays uniform).
    pub fn measure(
        &self,
        a: (f32, f32),
        b: (f32, f32),
        dpi: f32,
        unit: MeasureUnit,
    ) -> Result<Measurement, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        pro_tools::measure_points(a, b, dpi, unit)
            .ok_or_else(|| "measurement points must be finite canvas coordinates".into())
    }

    /// What dithering to `palette` with `method` would change,
    /// without changing it (read-only). The palette is capped
    /// inside `pro_tools`; an empty one is refused.
    pub fn dither_preview(
        &self,
        palette: &[u32],
        method: DitherMethod,
        strength: f32,
    ) -> Result<DitherPreview, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        pro_tools::dither_preview(&self.canvas, palette, method, strength)
            .ok_or_else(|| "palette must be non-empty and canvas consistent".into())
    }

    /// Path summary (length, bounds, simplified count, area,
    /// centroid) for caller-supplied points (read-only; the
    /// points are the caller's, but the verb stays read-gated
    /// like the rest of the read surface).
    pub fn path_stats(&self, points: &[(f32, f32)], epsilon: f32) -> Result<PathStats, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        let stats = pro_tools::path_stats(points, epsilon);
        if stats.length_px.is_nan() {
            return Err("path points or epsilon out of range".into());
        }
        Ok(stats)
    }

    /// 64-bit perceptual hash of the canvas (read-only).
    /// A hash is a fingerprint of image content, so it is
    /// read-gated like `pick`.
    pub fn perceptual_hash(&self) -> Result<u64, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        analyze::perceptual_hash(&self.canvas)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// WCAG contrast audit of a caller-supplied palette
    /// (read-only; gated like the other reads for a uniform
    /// verb surface). Palette is capped inside `access`.
    pub fn contrast_audit(&self, palette: &[u32]) -> Result<ContrastAudit, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        if palette.len() < 2 {
            return Err("contrast audit needs at least two colours".into());
        }
        // Over the audit cap the report would describe
        // only a prefix palette while reading as a
        // complete audit (proof round 12): refuse.
        if palette.len() > access::MAX_AUDIT_COLORS {
            return Err(format!(
                "contrast audit palette exceeds {} colours",
                access::MAX_AUDIT_COLORS
            ));
        }
        Ok(access::audit_palette_contrast(palette))
    }

    /// Print plan for the canvas on named paper
    /// ("a5"/"a4"/"a3"/"letter"/"legal"/"tabloid"),
    /// fit mode "fit"/"fill"/"stretch" (read-only).
    pub fn print_plan(
        &self,
        paper: &str,
        landscape: bool,
        margin_mm: f32,
        fit: &str,
    ) -> Result<PrintPlan, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if paper.len() > 16 || fit.len() > 16 {
            return Err("paper/fit name is too long".into());
        }
        let paper = match paper.trim().to_ascii_lowercase().as_str() {
            "a5" => PaperSize::A5,
            "a4" => PaperSize::A4,
            "a3" => PaperSize::A3,
            "letter" => PaperSize::Letter,
            "legal" => PaperSize::Legal,
            "tabloid" => PaperSize::Tabloid,
            _ => return Err(format!("unknown paper size {:?}", sanitize(paper, 16))),
        };
        let fit = match fit.trim().to_ascii_lowercase().as_str() {
            "fit" => PrintFit::Fit,
            "fill" => PrintFit::Fill,
            "stretch" => PrintFit::Stretch,
            _ => return Err(format!("unknown print fit {:?}", sanitize(fit, 16))),
        };
        analyze::plan_print(
            self.canvas.width,
            self.canvas.height,
            paper,
            landscape,
            margin_mm,
            fit,
        )
        .ok_or_else(|| "canvas size cannot be print-planned".into())
    }

    /// Otsu threshold + effectiveness for the canvas
    /// (read-only; Leap-8 segmentation).
    pub fn otsu_threshold(&self) -> Result<(u8, f32), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        segment::otsu_threshold(&self.canvas)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// Connected-component map of the foreground at
    /// `threshold` (read-only; stats capped inside
    /// `segment`, count exact).
    pub fn components(
        &self,
        threshold: u8,
        dark_foreground: bool,
        eight_connected: bool,
    ) -> Result<ComponentMap, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        let connectivity = if eight_connected {
            Connectivity::Eight
        } else {
            Connectivity::Four
        };
        segment::connected_components(&self.canvas, threshold, dark_foreground, connectivity)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// CMYK ink coverage at `gcr` (0..=1) with a total-ink
    /// limit (read-only; Leap-8 print colour).
    pub fn ink_coverage(&self, gcr: f32, max_total_ink: f32) -> Result<InkCoverage, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        cmyk::separate(&self.canvas, gcr, max_total_ink)
            .map(|sep| sep.coverage)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// Frequency-domain summary of the canvas (read-only;
    /// Leap-10): band energies, spectral entropy and the
    /// dominant periodic-pattern period, if any.
    pub fn spectrum_report(&self) -> Result<SpectrumReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        frequency::spectrum_report(&self.canvas)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// Implied-surface summary (read-only; Leap-10): height,
    /// slope and occlusion statistics of the canvas treated
    /// as a relief. `strength` is the normal strength.
    pub fn surface_report(&self, strength: f32) -> Result<SurfaceReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        surface_maps::surface_report(&self.canvas, HeightSource::Luma, strength)
            .ok_or_else(|| "canvas dimensions do not match its pixel buffer".into())
    }

    /// Statistics of a procedural pattern field at canvas
    /// size (read-only; Leap-10), without rendering it.
    /// Canvases past 256px on either axis refuse rather
    /// than reporting preview-size statistics (proof21).
    /// `pattern` is a `PatternKind` name ("clouds", "marble",
    /// "wood", "checker", "bricks", "cells", "cracks",
    /// "ridged", "warped").
    pub fn pattern_stats(
        &self,
        pattern: &str,
        seed: u64,
        scale: f32,
    ) -> Result<FieldStats, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if pattern.len() > 16 {
            return Err("pattern name is too long".into());
        }
        let kind = PatternKind::from_name(pattern)
            .ok_or_else(|| format!("unknown pattern {:?}", sanitize(pattern, 16)))?;
        if self.canvas.width > 256 || self.canvas.height > 256 {
            return Err("canvas too large for pattern stats".into());
        }
        let mut spec = PatternSpec::new(kind, seed);
        spec.scale = scale;
        let field = procedural::pattern_field(&spec, self.canvas.width, self.canvas.height)
            .ok_or_else(|| String::from("canvas size cannot be pattern-planned"))?;
        procedural::field_stats(&field).ok_or_else(|| "pattern field has no finite samples".into())
    }

    /// Mesh-warp summary for caller-supplied displacements
    /// (read-only; Leap-10): `(energy, max displacement,
    /// folded cell count)` against the canvas size.
    pub fn mesh_report(
        &self,
        cols: usize,
        rows: usize,
        displacements: Vec<(f32, f32)>,
    ) -> Result<(f32, f32, usize), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        let mesh = MeshWarp::from_displacements(cols, rows, displacements)
            .ok_or_else(|| String::from("displacement count does not match the mesh grid"))?;
        let folded = mesh.folded_cells(self.canvas.width, self.canvas.height);
        if folded == [(usize::MAX, usize::MAX)] {
            return Err("mesh does not span the canvas".into());
        }
        Ok((mesh.energy(), mesh.max_displacement(), folded.len()))
    }

    /// Harris corners of the canvas (read-only; Leap-11
    /// registration anchors), strongest first.
    pub fn corners(&self, threshold: f32, max_corners: usize) -> Result<Vec<Corner>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if !(0.0..=1.0).contains(&threshold) || !(1..=register::MAX_CORNERS).contains(&max_corners)
        {
            return Err("corner threshold/count out of range".into());
        }
        Ok(register::harris_corners(
            &self.canvas,
            threshold,
            max_corners,
        ))
    }

    /// Deterministic k-means palette of the canvas
    /// (read-only; Leap-11): centres, counts and inertia at
    /// palette size `k` for `seed`.
    pub fn kmeans_palette(&self, k: usize, seed: u64) -> Result<KMeansResult, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        quantize::kmeans_palette(&self.canvas, k, seed, 32)
            .ok_or_else(|| "canvas has no sufficiently opaque pixels".into())
    }

    /// SLIC superpixel summary (read-only; Leap-11):
    /// `(regions, adjacency edges, regions after merging
    /// similar neighbours at distance 30)`.
    pub fn superpixel_report(&self, k: usize) -> Result<(usize, usize, usize), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        // Bound the work: report on at most a 512x512 view by
        // refusing larger canvases rather than downscaling
        // silently (labels would not map back).
        if self.canvas.width > 512 || self.canvas.height > 512 {
            return Err("canvas too large for superpixel report".into());
        }
        let map = superpixels::slic(&self.canvas, k, 10.0, 10)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))?;
        let edges = superpixels::region_adjacency(&map).len();
        let merged = superpixels::merge_similar(&map, 30.0).region_count();
        Ok((map.region_count(), edges, merged))
    }

    /// Text block layout plan for caller text under a
    /// monospace metric estimate (read-only; Leap-11):
    /// `(line count, widest line, block height)`.
    pub fn text_layout_report(
        &self,
        text: &str,
        max_width: f32,
        font_size: f32,
    ) -> Result<(usize, f32, f32), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if text.len() > 10_000 {
            return Err("text is too long".into());
        }
        let advance = text_layout::monospace_advance(font_size);
        let layout =
            text_layout::layout_block(text, BlockSpec::new(max_width, font_size), &advance);
        Ok((layout.lines.len(), layout.width, layout.height))
    }

    /// Grey-world white-balance gains for the canvas
    /// (read-only; Leap-12): green-normalised `[r, g, b]`
    /// gains that would neutralise the average colour.
    pub fn white_balance_gains(&self) -> Result<[f32; 3], String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        tone_curve::estimate_white_balance(&self.canvas, WhiteBalanceMethod::GreyWorld)
            .ok_or_else(|| "canvas has no opaque pixels to measure".into())
    }

    /// Luma iso-contour summary at `iso` in `0.0..=1.0`
    /// (read-only; Leap-12): closed/open counts, total
    /// length, largest enclosed area, nesting depth.
    pub fn contour_report(&self, iso: f32) -> Result<ContourReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for contour report".into());
        }
        let contours = contour::canvas_contours(&self.canvas, iso)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))?;
        Ok(contour::contour_report(&contours))
    }

    /// Delaunay triangulation summary over the canvas's
    /// Harris corners (read-only; Leap-12): `(corners,
    /// triangles, minimum angle in degrees)`.
    pub fn triangulation_report(&self, max_corners: usize) -> Result<(usize, usize, f32), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if !(1..=512).contains(&max_corners) {
            return Err("max_corners out of range".into());
        }
        let corners = register::harris_corners(&self.canvas, 0.01, max_corners);
        let points: Vec<(f32, f32)> = corners.iter().map(|c| (c.x as f32, c.y as f32)).collect();
        let tri = triangulate::delaunay(&points)
            .ok_or_else(|| String::from("corner set is not triangulable"))?;
        // No triangles means no minimum angle; reporting
        // 0.0 fabricated a degenerate triangulation.
        let min_angle = tri
            .min_angle_degrees()
            .ok_or_else(|| String::from("corner set has no triangles"))?;
        Ok((tri.points.len(), tri.triangles.len(), min_angle))
    }

    /// Noise and sharpness summary (read-only; Leap-13):
    /// `(Immerkaer noise sigma, mean gradient sharpness)`,
    /// both in `0..=1`-ish luma units.
    pub fn noise_report(&self) -> Result<(f32, f32), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        let sigma = restore::estimate_noise_sigma(&self.canvas)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))?;
        let sharp = restore::sharpness(&self.canvas)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))?;
        Ok((sigma, sharp))
    }

    /// Hough line summary (read-only; Leap-13): detected
    /// line count, strongest votes, dominant direction and
    /// vanishing point at the given edge threshold / vote
    /// floor.
    pub fn hough_line_report(
        &self,
        edge_threshold: f32,
        min_votes: u32,
    ) -> Result<LineReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for hough line report".into());
        }
        hough::line_report(&self.canvas, edge_threshold, min_votes)
            .ok_or_else(|| String::from("invalid edge threshold or canvas"))
    }

    /// Best mirror-symmetry axis (read-only; Leap-13):
    /// orientation, axis position and normalised mirrored
    /// difference (0 = perfect symmetry).
    pub fn symmetry_report(&self) -> Result<SymmetryReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for symmetry report".into());
        }
        hough::symmetry_axis(&self.canvas)
            .ok_or_else(|| String::from("canvas too small for symmetry report"))
    }

    /// Wavelet analysis summary (read-only; Leap-14):
    /// approximation energy fraction, MAD noise sigma,
    /// universal threshold, significant/total detail counts
    /// for the luma DWT at `levels`.
    pub fn wavelet_report(&self, levels: usize) -> Result<WaveletReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for wavelet report".into());
        }
        leap14::wavelet_report(&self.canvas, WaveletKind::Daubechies4, levels)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Block-DCT codec summary at JPEG `quality`
    /// (read-only; Leap-14): non-zero coefficient count,
    /// estimated bytes/bits-per-pixel, reconstruction PSNR.
    pub fn dct_report(&self, quality: u32) -> Result<DctReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for dct report".into());
        }
        leap14::dct_report(&self.canvas, quality)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// GrabCut segmentation summary (read-only; Leap-14):
    /// foreground seeded by the centred half-size rectangle;
    /// returns `(foreground pixels, total pixels, energy)`.
    pub fn grabcut_report(&self) -> Result<(usize, usize, f64), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 256 || self.canvas.height > 256 {
            return Err("canvas too large for grabcut report".into());
        }
        let (w, h) = (self.canvas.width, self.canvas.height);
        let rect = (
            (w / 4) as i32,
            (h / 4) as i32,
            (w / 2).max(1),
            (h / 2).max(1),
        );
        let result = leap14::grabcut_rect(&self.canvas, rect, 3, 5)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))?;
        Ok((
            result.foreground_count,
            result.foreground.len(),
            result.energy,
        ))
    }

    /// Guided-filter detail summary (read-only; Leap-15):
    /// mean absolute detail, detail energy fraction, and
    /// strong-detail fraction of the guided base layer.
    pub fn guided_report(&self, radius: u32, eps: f32) -> Result<GuidedReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for guided report".into());
        }
        leap15::guided_report(&self.canvas, radius, eps)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Gabor texture summary (read-only; Leap-15): dominant
    /// wavelength/orientation and orientation coherence over
    /// a 4/8/16-pixel, 4-orientation bank.
    pub fn texture_report(&self) -> Result<GaborReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 512 || self.canvas.height > 512 {
            return Err("canvas too large for texture report".into());
        }
        leap15::gabor_bank_report(&self.canvas, &[4.0, 8.0, 16.0], 4)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Weighted-stipple summary (read-only; Leap-15):
    /// Lloyd-relaxed stipple points under the canvas darkness
    /// density, summarised by neighbour spacing/coverage.
    pub fn stipple_report(&self, count: usize) -> Result<SampleReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 256 || self.canvas.height > 256 {
            return Err("canvas too large for stipple report".into());
        }
        if !(1..=512).contains(&count) {
            return Err("stipple count out of range".into());
        }
        let points = leap15::stipple_points(&self.canvas, count, 16, 1.0, 42)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))?;
        leap15::sample_report(
            &points,
            self.canvas.width as f32,
            self.canvas.height as f32,
            8.0,
        )
        .ok_or_else(|| String::from("stipple produced no points"))
    }

    /// LSB steganography audit (read-only; Leap-15):
    /// chi-square pairs-of-values suspicion, payload
    /// capacity, and whether a framed payload is present.
    pub fn stego_audit(&self) -> Result<StegoAudit, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for stego audit".into());
        }
        leap15::stego_audit(&self.canvas)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Canny edge summary (read-only; Leap-16): thinned,
    /// hysteresis-linked edge count/fraction and longest chain.
    pub fn canny_report(&self, sigma: f32) -> Result<CannyReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for canny report".into());
        }
        leap16::canny_report(&self.canvas, sigma, 0.05, 0.15)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Distance-transform summary (read-only; Leap-16):
    /// foreground fraction at mid-luma, deepest interior point
    /// and medial-axis size from the exact EDT.
    pub fn distance_report(&self) -> Result<DistanceReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for distance report".into());
        }
        leap16::distance_report(&self.canvas, 0.5)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// GLCM texture summary (read-only; Leap-16): Haralick
    /// features averaged over four directions at distance 1.
    pub fn glcm_report(&self) -> Result<GlcmReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for glcm report".into());
        }
        leap16::glcm_report(&self.canvas, 16, 1)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Scale-space keypoint summary (read-only; Leap-17):
    /// DoG keypoint count, mean scale, strongest response and
    /// per-octave distribution.
    pub fn keypoint_report(&self) -> Result<KeypointReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for keypoint report".into());
        }
        leap17::keypoint_report(&self.canvas)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// HOG shape descriptor summary (read-only; Leap-17):
    /// descriptor size, dominant gradient orientation and
    /// orientation entropy.
    pub fn hog_report(&self) -> Result<HogReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for hog report".into());
        }
        leap17::hog_report(&self.canvas)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Visual saliency summary (read-only; Leap-17): combined
    /// spectral-residual/centre-surround peak, coverage,
    /// weighted centroid and suggested crop window.
    pub fn saliency_report(&self) -> Result<SaliencyReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for saliency report".into());
        }
        leap17::saliency_report(&self.canvas)
            .ok_or_else(|| String::from("canvas dimensions do not match its pixel buffer"))
    }

    /// Perceptual colour summary (read-only; Leap-18): mean
    /// OKLab, chroma/lightness spread, achromatic fraction and
    /// hue histogram.
    pub fn perceptual_report(&self) -> Result<PerceptualReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for perceptual report".into());
        }
        leap18::perceptual_report(&self.canvas)
            .ok_or_else(|| String::from("no opaque pixels to report on"))
    }

    /// Image-forensics audit summary (read-only; Leap-18):
    /// noise inconsistency, JPEG blockiness, error level,
    /// copy-move pairs, double-quantisation score and a
    /// heuristic suspicion triage value.
    pub fn forensic_report(&self) -> Result<ForensicReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the canvas".into());
        }
        self.require_consistent()?;
        if self.canvas.width > 1024 || self.canvas.height > 1024 {
            return Err("canvas too large for forensic report".into());
        }
        leap18::forensic_report(&self.canvas)
            .ok_or_else(|| String::from("canvas too small for forensic report"))
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        // Confirmation is only the barrier when control is
        // granted at all; a denied verb must not report it.
        let control_confirmation =
            self.permissions.can_control && self.permissions.require_confirmation;
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        vec![
            ActionInfo {
                name: "info",
                description: "Canvas size and undo state",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "pick",
                description: "Read one pixel colour (ARGB)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "health",
                description:
                    "Canvas/history/audit counts and permission flags (no pixels or paths)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "histogram",
                description: "Per-channel/luma tone histogram bin counts",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "image_stats",
                description: "Entropy, luma percentiles and dominant colours (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "wand_probe",
                description: "Preview a magic-wand/fill region without changing it (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "seam_score",
                description: "Tile edge-seam score of the canvas (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "measure",
                description: "Distance/angle between two points in a physical unit (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "dither_preview",
                description: "Preview dithering to a palette without changing it (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "path_stats",
                description: "Length/bounds/simplified count of a caller path (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "perceptual_hash",
                description: "64-bit perceptual hash of the canvas (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "contrast_audit",
                description: "WCAG contrast audit of a palette (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "print_plan",
                description: "Print layout/DPI plan for the canvas (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "otsu_threshold",
                description: "Otsu binarisation threshold and effectiveness (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "components",
                description: "Connected-component regions and stats at a threshold (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "ink_coverage",
                description: "CMYK ink coverage with GCR and total-ink limit (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "gamut_report",
                description: "Out-of-gamut pixel count at a total-ink limit (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "spectrum_report",
                description: "Frequency band energies and dominant period (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "surface_report",
                description: "Height/slope/occlusion relief summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "pattern_stats",
                description: "Procedural pattern field statistics (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "mesh_report",
                description: "Mesh-warp energy and fold count (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "corners",
                description: "Harris corner anchors of the canvas (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "kmeans_palette",
                description: "Deterministic k-means palette and inertia (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "superpixel_report",
                description: "SLIC superpixel region/adjacency/merge counts (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "text_layout_report",
                description: "Wrapped text block line count and size plan (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "white_balance_gains",
                description: "Grey-world white-balance gains (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "contour_report",
                description: "Luma iso-contour counts, length and nesting (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "triangulation_report",
                description: "Delaunay triangulation of Harris corners (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "noise_report",
                description: "Noise sigma and sharpness estimate (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "hough_line_report",
                description: "Hough line count, dominant direction, vanishing point (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "symmetry_report",
                description: "Best mirror-symmetry axis and score (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "wavelet_report",
                description: "Wavelet energy/noise/detail counts (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "dct_report",
                description: "Block-DCT coefficient/rate/PSNR summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "grabcut_report",
                description: "GrabCut foreground count and energy (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "guided_report",
                description: "Guided-filter detail summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "texture_report",
                description: "Gabor texture dominant scale/orientation (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "stipple_report",
                description: "Weighted stipple spacing/coverage (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "stego_audit",
                description: "LSB steganography chi-square audit (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "canny_report",
                description: "Canny edge count/fraction/longest chain (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "distance_report",
                description: "Exact distance-transform foreground/depth summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "glcm_report",
                description: "GLCM Haralick texture features (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "keypoint_report",
                description: "Scale-space keypoint count/scale summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "hog_report",
                description: "HOG gradient-orientation shape summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "saliency_report",
                description: "Visual saliency peak/centroid/crop summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "perceptual_report",
                description: "OKLab perceptual colour summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "forensic_report",
                description: "Image-forensics audit summary (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "audit",
                description: "Audit trail entries (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "audit_dropped",
                description: "Count of audit entries dropped past the trail cap (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "brush_presets",
                description: "Built-in brush preset names (read-only)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason,
            },
            ActionInfo {
                name: "export",
                description: "Write the canvas to a PNG or BMP file",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "clear",
                description: "Clear the canvas to a colour (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "undo",
                description: "Undo the last agent canvas change",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "redo",
                description: "Redo the last undone agent canvas change",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "draw_rect",
                description: "Fill/outline a rectangle (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "draw_line",
                description: "Draw a line segment (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "flood_fill",
                description: "Flood-fill a region (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "resize",
                description: "Resize the canvas, centre or top-left anchored (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "draw_arrow",
                description: "Draw an arrow with filled head(s) (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "draw_bezier",
                description: "Stroke a quadratic Bezier curve (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "stamp_symmetric",
                description: "Brush stamp mirrored/rotated about an axis point (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "clone_stamp",
                description: "Clone-stamp a disc from a source point (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "trim",
                description: "Autocrop to content bounds, transparent or colour margin (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "add_border",
                description: "Add a solid border around the canvas (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "apply_filter",
                description:
                    "invert / grayscale / sepia / blur / gaussian-blur / median / vignette / sharpen / emboss / edge-detect / pixelate / posterize / threshold / auto-levels / flip / rotate (undoable)",
                allowed: self.permissions.can_control,
                requires_confirmation: control_confirmation,
                reason: control_reason,
            },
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
        // After the permission gate (no probing by refused
        // callers), before any indexing/encoding/cloning.
        if let Err(e) = self.require_consistent() {
            self.log(
                now,
                action,
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        Ok(())
    }

    /// Export by file extension (.png or .bmp). Writing a file
    /// is a control action: permission + confirmation + audit.
    /// The target must not already exist (`create_new`): an
    /// agent export never overwrites a user's file and never
    /// follows a pre-planted symlink at the target path. Pick
    /// a fresh name to re-export. The file is created
    /// owner-only on Unix (the canvas may be private), the
    /// target is claimed before encoding (an existing target
    /// refuses without encoding a huge canvas first), and a
    /// failed write removes the partial file instead of
    /// leaving it behind while claiming nothing was written.
    pub fn export(&mut self, path: &Path, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("export", confirmed, now)?;
        if path.as_os_str().len() > MAX_EXPORT_PATH_BYTES {
            self.log(
                now,
                "export",
                "refused: path too long".into(),
                false,
                "no file written",
            );
            return Err("export path too long".into());
        }
        if path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_format_control(c))
        {
            self.log(
                now,
                "export",
                "refused: control character in path".into(),
                false,
                "no file written",
            );
            return Err("export path must not contain control characters".into());
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "png" | "bmp") {
            self.log(
                now,
                "export",
                format!("bad extension {}", sanitize(&ext, 32)),
                false,
                "no file written",
            );
            return Err("export path must end in .png or .bmp".into());
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(path) {
            Ok(f) => f,
            Err(e) => {
                self.log(
                    now,
                    "export",
                    format!("{}: {e}", display_path(path)),
                    false,
                    "no file written",
                );
                return Err(format!("cannot write {}: {e}", display_path(path)));
            }
        };
        let bytes = match ext.as_str() {
            "png" => encode_png_rgba(&self.canvas.pixels, self.canvas.width, self.canvas.height),
            _ => encode_bmp(&self.canvas),
        };
        let written = {
            use std::io::Write;
            file.write_all(&bytes).and_then(|()| file.sync_all())
        };
        drop(file);
        match written {
            Ok(()) => {
                self.log(
                    now,
                    "export",
                    format!("wrote {} ({} bytes)", display_path(path), bytes.len()),
                    true,
                    "delete the exported file to undo",
                );
                Ok(bytes.len())
            }
            Err(e) => {
                let _ = std::fs::remove_file(path);
                self.log(
                    now,
                    "export",
                    format!("{}: {e}", display_path(path)),
                    false,
                    "partial file removed",
                );
                Err(format!("cannot write {}: {e}", display_path(path)))
            }
        }
    }

    /// Clear to `color`; `Ok(true)` when the canvas changed
    /// (a history snapshot was pushed), `Ok(false)` for the
    /// already-that-colour no-op. Callers must use this, not
    /// an undo-depth delta: at the history byte cap a push
    /// trims the oldest snapshot, so depth can stay flat
    /// across a real change.
    pub fn clear(&mut self, color: u32, confirmed: bool, now: i64) -> Result<bool, String> {
        self.gate("clear", confirmed, now)?;
        if self.canvas.pixels.iter().all(|&px| px == color) {
            self.log(
                now,
                "clear",
                format!("already #{:08x}", color),
                true,
                "no state changed",
            );
            return Ok(false);
        }
        self.push_history();
        self.canvas.clear(color);
        self.log(
            now,
            "clear",
            format!("cleared to #{:08x}", color),
            true,
            "undo restores the previous canvas",
        );
        Ok(true)
    }

    /// Undo the last agent canvas change. A control action
    /// like the change it reverses: permission + confirmation
    /// + audit, so hosts need not (and should not) drive
    /// `history`/`canvas` directly around the facade.
    pub fn undo(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("undo", confirmed, now)?;
        if !self.history.undo(&mut self.canvas) {
            self.log(
                now,
                "undo",
                "nothing to undo".into(),
                false,
                "no state changed",
            );
            return Err("nothing to undo".into());
        }
        // History refuses inconsistent snapshots/current
        // canvases, so no repair is needed here (proof21).
        self.redo_depth = self.redo_depth.saturating_add(1);
        self.log(
            now,
            "undo",
            format!("canvas {}x{}", self.canvas.width, self.canvas.height),
            true,
            "redo reapplies the change",
        );
        Ok(())
    }

    pub fn redo(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("redo", confirmed, now)?;
        if !self.history.redo(&mut self.canvas) {
            self.log(
                now,
                "redo",
                "nothing to redo".into(),
                false,
                "no state changed",
            );
            return Err("nothing to redo".into());
        }
        self.redo_depth = self.redo_depth.saturating_sub(1);
        self.log(
            now,
            "redo",
            format!("canvas {}x{}", self.canvas.width, self.canvas.height),
            true,
            "undo reverses the change",
        );
        Ok(())
    }

    pub fn apply_filter(&mut self, name: &str, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("apply_filter", confirmed, now)?;
        if name.len() > MAX_FILTER_NAME_BYTES {
            self.log(
                now,
                "apply_filter",
                "refused: filter name too long".into(),
                false,
                "no state changed",
            );
            return Err("filter name too long".into());
        }
        // Normalise spelling only; the canonical name is what
        // is audited. Unknown names are refused with a capped,
        // sanitised echo (a hostile name must not bloat or
        // inject into the audit trail / host logs).
        let canonical = name.trim().to_ascii_lowercase().replace('_', "-");
        if !matches!(
            canonical.as_str(),
            "invert"
                | "grayscale"
                | "sepia"
                | "blur"
                | "sharpen"
                | "flip-horizontal"
                | "flip-vertical"
                | "rotate-90"
                | "rotate-90-ccw"
                | "emboss"
                | "edge-detect"
                | "pixelate"
                | "posterize"
                | "threshold"
                | "auto-levels"
                | "gaussian-blur"
                | "median"
                | "vignette"
        ) {
            let shown = sanitize(name, 64);
            self.log(
                now,
                "apply_filter",
                format!("unknown filter {shown}"),
                false,
                "no state changed",
            );
            return Err(format!("unknown filter {shown}"));
        }
        let mut probe = self.canvas.clone();
        match canonical.as_str() {
            "invert" => probe.invert(),
            "grayscale" => probe.grayscale(),
            "sepia" => probe.sepia(),
            "blur" => probe.blur(),
            "sharpen" => probe.sharpen(),
            "flip-horizontal" => probe.flip_horizontal(),
            "flip-vertical" => probe.flip_vertical(),
            "rotate-90-ccw" => probe.rotate_90_ccw(),
            "emboss" => probe.emboss(),
            "edge-detect" => probe.edge_detect(),
            // Fixed presets: the verb takes a name only, so
            // the parameters are part of the documented
            // meaning (8px tiles, 4 posterize levels, luma
            // threshold 128, 0.1% tail clip for auto-levels).
            "pixelate" => probe.pixelate(8),
            "posterize" => probe.posterize(4),
            "threshold" => probe.threshold(128),
            "auto-levels" => {
                probe.auto_levels(0.001);
            }
            // Fixed presets, as above: sigma 2 Gaussian,
            // radius-1 median despeckle, half-strength
            // vignette feathered from mid-radius.
            "gaussian-blur" => probe.gaussian_blur(2.0),
            "median" => probe.median_filter(1),
            "vignette" => probe.vignette(0.5, 0.5),
            _ => probe.rotate_90_cw(),
        }
        let changed = self.commit_if_changed(probe);
        self.log(
            now,
            "apply_filter",
            canonical,
            true,
            Self::undo_note(changed),
        );
        Ok(())
    }

    /// Host undo-token path: same gate/audit as `undo`, for
    /// hosts reversing a change they confirmed earlier. The
    /// host adapter should call this instead of driving
    /// `history`/`canvas` fields directly (which bypasses
    /// confirmation and audit).
    pub fn host_undo(&mut self, now: i64) -> Result<(), String> {
        self.undo(true, now)
    }

    pub fn draw_rect(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        color: u32,
        filled: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("draw_rect", confirmed, now)?;
        let mut probe = self.canvas.clone();
        probe.rect_shape(x0, y0, x1, y1, 1.0, color, filled);
        let changed = self.commit_if_changed(probe);
        self.log(
            now,
            "draw_rect",
            format!("({x0},{y0})-({x1},{y1}) #{color:08x} filled={filled}"),
            true,
            Self::undo_note(changed),
        );
        Ok(())
    }

    pub fn draw_line(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        width: f32,
        color: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("draw_line", confirmed, now)?;
        if !width.is_finite() || width < 0.5 || width > 512.0 {
            self.log(
                now,
                "draw_line",
                "refused: width out of range".into(),
                false,
                "no state changed",
            );
            return Err("line width must be finite and within 0.5..=512".into());
        }
        let mut probe = self.canvas.clone();
        probe.line_shape(x0 as f32, y0 as f32, x1 as f32, y1 as f32, width, color);
        let changed = self.commit_if_changed(probe);
        self.log(
            now,
            "draw_line",
            format!("({x0},{y0})-({x1},{y1}) w={width} #{color:08x}"),
            true,
            Self::undo_note(changed),
        );
        Ok(())
    }

    /// Returns pixels changed.
    pub fn flood_fill(
        &mut self,
        x: i32,
        y: i32,
        color: u32,
        tolerance: u8,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("flood_fill", confirmed, now)?;
        if self.canvas.get(x, y).is_none() {
            self.log(
                now,
                "flood_fill",
                format!("refused: ({x},{y}) outside"),
                false,
                "no state changed",
            );
            return Err(format!("({x}, {y}) is outside the canvas"));
        }
        let mut probe = self.canvas.clone();
        let changed = probe.flood_fill(x, y, color, tolerance);
        let committed = self.commit_if_changed(probe);
        self.log(
            now,
            "flood_fill",
            format!("({x},{y}) #{color:08x} tol={tolerance} changed={changed}"),
            true,
            Self::undo_note(committed),
        );
        Ok(changed)
    }

    pub fn resize(
        &mut self,
        width: u32,
        height: u32,
        centre: bool,
        background: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("resize", confirmed, now)?;
        if width == 0
            || height == 0
            || width > MAX_AGENT_CANVAS_DIM
            || height > MAX_AGENT_CANVAS_DIM
        {
            self.log(
                now,
                "resize",
                format!("refused: {width}x{height}"),
                false,
                "no state changed",
            );
            return Err(format!(
                "canvas size {width}x{height} out of range (1..={MAX_AGENT_CANVAS_DIM})"
            ));
        }
        let (ow, oh) = (self.canvas.width, self.canvas.height);
        let (ox, oy) = if centre {
            (
                (width as i32 - ow as i32) / 2,
                (height as i32 - oh as i32) / 2,
            )
        } else {
            (0, 0)
        };
        let mut probe = self.canvas.clone();
        probe.resize_anchored(width, height, background, ox, oy);
        let changed = self.commit_if_changed(probe);
        self.log(
            now,
            "resize",
            format!("{ow}x{oh} -> {width}x{height} centre={centre}"),
            true,
            Self::undo_note(changed),
        );
        Ok(())
    }

    /// Draw an arrow (studio tool). `heads` is "end", "start"
    /// or "both" (case-insensitive); anything else refuses.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_arrow(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        width: f32,
        heads: &str,
        color: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("draw_arrow", confirmed, now)?;
        let heads = match heads.trim().to_ascii_lowercase().as_str() {
            "end" => ArrowHeads::End,
            "start" => ArrowHeads::Start,
            "both" => ArrowHeads::Both,
            _ => {
                self.log(
                    now,
                    "draw_arrow",
                    format!("refused: heads={}", sanitize(heads, 32)),
                    false,
                    "no state changed",
                );
                return Err("heads must be \"end\", \"start\" or \"both\"".into());
            }
        };
        if !(0.5..=256.0).contains(&width) {
            self.log(
                now,
                "draw_arrow",
                "refused: width out of range".into(),
                false,
                "no state changed",
            );
            return Err("arrow width must be finite and within 0.5..=256".into());
        }
        if x0 == x1 && y0 == y1 {
            self.log(
                now,
                "draw_arrow",
                "refused: degenerate arrow".into(),
                false,
                "no state changed",
            );
            return Err("arrow start and end must differ".into());
        }
        let mut probe = self.canvas.clone();
        // Explicit default head size; a shaft too short for
        // it refuses instead of drawing a clamped head and
        // reporting success (proof21).
        let head_len = (width * 4.0).max(10.0);
        let head_half = (width * 2.0).max(5.0);
        if !studio::arrow_shape(
            &mut probe, x0 as f32, y0 as f32, x1 as f32, y1 as f32, width, head_len, head_half,
            heads, color,
        ) {
            self.log(
                now,
                "draw_arrow",
                "refused: arrow head does not fit the shaft".into(),
                false,
                "no state changed",
            );
            return Err("arrow head does not fit the shaft".into());
        }
        let changed = self.commit_if_changed(probe);
        self.log(
            now,
            "draw_arrow",
            format!("({x0},{y0})->({x1},{y1}) w={width} heads={heads:?} #{color:08x}"),
            true,
            Self::undo_note(changed),
        );
        Ok(())
    }

    /// Stroke a quadratic Bezier curve through a control point.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_bezier(
        &mut self,
        x0: i32,
        y0: i32,
        cx: i32,
        cy: i32,
        x1: i32,
        y1: i32,
        width: f32,
        color: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("draw_bezier", confirmed, now)?;
        if !(0.5..=256.0).contains(&width) {
            self.log(
                now,
                "draw_bezier",
                "refused: width out of range".into(),
                false,
                "no state changed",
            );
            return Err("curve width must be finite and within 0.5..=256".into());
        }
        let mut probe = self.canvas.clone();
        let segments = studio::draw_quadratic_bezier(
            &mut probe,
            (x0 as f32, y0 as f32),
            (cx as f32, cy as f32),
            (x1 as f32, y1 as f32),
            width,
            color,
            0,
        );
        let changed = self.commit_if_changed(probe);
        self.log(
            now,
            "draw_bezier",
            format!(
                "({x0},{y0}) c=({cx},{cy}) ({x1},{y1}) w={width} #{color:08x} segments={segments}"
            ),
            true,
            Self::undo_note(changed),
        );
        Ok(segments)
    }

    /// Brush stamp with symmetry about an axis point. `mode` is
    /// "off", "vertical", "horizontal", "quad" or "radial"
    /// (with `sectors` for radial); anything else refuses.
    /// Returns stamps laid.
    #[allow(clippy::too_many_arguments)]
    pub fn stamp_symmetric(
        &mut self,
        mode: &str,
        sectors: u8,
        axis_x: i32,
        axis_y: i32,
        x: i32,
        y: i32,
        radius: f32,
        color: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("stamp_symmetric", confirmed, now)?;
        let mode = match mode.trim().to_ascii_lowercase().as_str() {
            "off" => SymmetryMode::Off,
            "vertical" => SymmetryMode::Vertical,
            "horizontal" => SymmetryMode::Horizontal,
            "quad" => SymmetryMode::Quad,
            "radial" => SymmetryMode::Radial(sectors),
            _ => {
                self.log(
                    now,
                    "stamp_symmetric",
                    format!("refused: mode={}", sanitize(mode, 32)),
                    false,
                    "no state changed",
                );
                return Err(
                    "mode must be \"off\", \"vertical\", \"horizontal\", \"quad\" or \"radial\""
                        .into(),
                );
            }
        };
        if !mode.is_valid() {
            self.log(
                now,
                "stamp_symmetric",
                "refused: radial sectors out of range".into(),
                false,
                "no state changed",
            );
            return Err("radial sectors must be within 2..=16".into());
        }
        if !(0.5..=studio::MAX_STUDIO_RADIUS).contains(&radius) {
            self.log(
                now,
                "stamp_symmetric",
                "refused: radius out of range".into(),
                false,
                "no state changed",
            );
            return Err("stamp radius must be finite and within 0.5..=256".into());
        }
        let mut probe = self.canvas.clone();
        let stamps = studio::stamp_symmetric(
            &mut probe,
            mode,
            axis_x as f32,
            axis_y as f32,
            x as f32,
            y as f32,
            radius,
            color,
            1.0,
        );
        let changed = self.commit_if_changed(probe);
        self.log(
            now,
            "stamp_symmetric",
            format!("mode={mode:?} axis=({axis_x},{axis_y}) at=({x},{y}) r={radius} #{color:08x} stamps={stamps}"),
            true,
            Self::undo_note(changed),
        );
        Ok(stamps)
    }

    /// Clone-stamp a disc from `(src_x, src_y)` to
    /// `(dst_x, dst_y)`. Returns pixels changed; a no-change
    /// stamp drops its phantom undo step, like flood fill.
    #[allow(clippy::too_many_arguments)]
    pub fn clone_stamp(
        &mut self,
        src_x: i32,
        src_y: i32,
        dst_x: i32,
        dst_y: i32,
        radius: f32,
        opacity: f32,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("clone_stamp", confirmed, now)?;
        if !radius.is_finite()
            || radius < 0.5
            || radius > studio::MAX_STUDIO_RADIUS
            || !opacity.is_finite()
            || !(0.0..=1.0).contains(&opacity)
        {
            self.log(
                now,
                "clone_stamp",
                "refused: radius/opacity out of range".into(),
                false,
                "no state changed",
            );
            return Err("clone radius must be within 0.5..=256 and opacity within 0..=1".into());
        }
        let mut probe = self.canvas.clone();
        let changed = studio::clone_stamp(
            &mut probe,
            src_x as f32,
            src_y as f32,
            dst_x as f32,
            dst_y as f32,
            radius,
            opacity,
            1.0,
        );
        let committed = self.commit_if_changed(probe);
        self.log(
            now,
            "clone_stamp",
            format!("src=({src_x},{src_y}) dst=({dst_x},{dst_y}) r={radius} opacity={opacity} changed={changed}"),
            true,
            Self::undo_note(committed),
        );
        Ok(changed)
    }

    /// Autocrop to content. `background` of `None` trims
    /// transparent margins; `Some(color)` trims margins within
    /// `tolerance` of that colour. Returns whether the canvas
    /// changed size (an all-empty or already-tight canvas is a
    /// no-op and pushes no undo step).
    pub fn trim(
        &mut self,
        background: Option<u32>,
        tolerance: u8,
        padding: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("trim", confirmed, now)?;
        if padding > studio::MAX_TRIM_PADDING {
            self.log(
                now,
                "trim",
                format!("refused: padding={padding}"),
                false,
                "no state changed",
            );
            return Err(format!(
                "trim padding must be within 0..={}",
                studio::MAX_TRIM_PADDING
            ));
        }
        let mode = match background {
            None => TrimMode::Transparent,
            Some(color) => TrimMode::Color { color, tolerance },
        };
        // Decide before pushing history: only a real size
        // change earns an undo step.
        let (ow, oh) = (self.canvas.width, self.canvas.height);
        let mut probe = self.canvas.clone();
        let changed = studio::trim(&mut probe, mode, padding);
        if changed {
            self.push_history();
            self.canvas = probe;
        }
        self.log(
            now,
            "trim",
            format!(
                "{ow}x{oh} -> {}x{} background={background:?} tol={tolerance} padding={padding} changed={changed}",
                self.canvas.width, self.canvas.height
            ),
            true,
            "undo restores the previous canvas",
        );
        Ok(changed)
    }

    /// Add a solid border. Refuses (no state change) when the
    /// result would exceed the canvas dimension cap.
    pub fn add_border(
        &mut self,
        top: u32,
        right: u32,
        bottom: u32,
        left: u32,
        color: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("add_border", confirmed, now)?;
        let mut probe = self.canvas.clone();
        if !studio::add_border(&mut probe, top, right, bottom, left, color) {
            self.log(
                now,
                "add_border",
                format!("refused: border t={top} r={right} b={bottom} l={left}"),
                false,
                "no state changed",
            );
            return Err("border is all-zero or would exceed the canvas size cap".into());
        }
        let (ow, oh) = (self.canvas.width, self.canvas.height);
        self.push_history();
        self.canvas = probe;
        self.log(
            now,
            "add_border",
            format!(
                "{ow}x{oh} -> {}x{} t={top} r={right} b={bottom} l={left} #{color:08x}",
                self.canvas.width, self.canvas.height
            ),
            true,
            "undo restores the previous canvas",
        );
        Ok(())
    }

    /// The audit trail, read-gated like every other read
    /// verb: entries carry export paths and permission
    /// outcomes, so a caller without `can_read` sees an
    /// empty trail (proof round 11).
    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::demo_artwork;

    #[test]
    fn leap9_read_verbs_are_read_gated() {
        let api = AgentApi::new(Canvas::new(4, 4, 0xffff_0000), AgentPermissions::default());
        let report = api.gamut_report(1.5).unwrap();
        assert_eq!(report.out_of_gamut, 16);
        assert!(api.brush_presets().unwrap().iter().any(|n| n == "Round"));
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"gamut_report"));
        assert!(names.contains(&"brush_presets"));

        let denied = AgentApi::new(
            Canvas::new(4, 4, 0xffff_0000),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.gamut_report(1.5).is_err());
        assert!(denied.brush_presets().is_err());
        assert!(denied
            .actions()
            .iter()
            .filter(|a| a.name == "gamut_report" || a.name == "brush_presets")
            .all(|a| !a.allowed && !a.requires_confirmation));
    }

    #[test]
    fn read_only_default() {
        let mut api = AgentApi::new(demo_artwork(), AgentPermissions::default());
        let info = api.info().unwrap();
        assert_eq!((info.width, info.height), (960, 640));
        assert!(api.pick(0, 0).is_ok());
        assert!(api.pick(-1, 0).is_err());
        assert!(api.clear(0xffffffff, true, 100).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
    }

    #[test]
    fn control_flow_and_export() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(demo_artwork(), perms);
        assert!(api.apply_filter("invert", false, 200).is_err());
        assert!(api.apply_filter("watercolour", true, 201).is_err());
        api.apply_filter("invert", true, 202).unwrap();
        assert!(api.info().unwrap().can_undo);
        // Under the target dir, not the system temp dir: the
        // exported PNG may be large and temp may be small.
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap());
        let dir = base.join("crabby-paint-agent-test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("out.png");
        let n = api.export(&path, true, 203).unwrap();
        assert!(n > 1000);
        assert_eq!(&std::fs::read(&path).unwrap()[..4], &[137, 80, 78, 71]);
        assert!(api.export(&dir.join("out.gif"), true, 204).is_err());
        // Re-export over the existing file is refused, not an
        // overwrite; the original bytes survive.
        let before = std::fs::read(&path).unwrap();
        assert!(api.export(&path, true, 205).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(api.audit().len(), 6);
    }

    fn control_api() -> AgentApi {
        AgentApi::new(
            Canvas::new(4, 3, 0xff10_2030),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
    }

    #[test]
    fn actions_matrix_and_undo_redo_verbs() {
        let denied = AgentApi::new(demo_artwork(), AgentPermissions::default());
        for a in denied.actions() {
            if !a.allowed {
                assert!(!a.requires_confirmation, "{}", a.name);
            }
        }
        assert!(denied.actions().iter().any(|a| a.name == "undo"));
        let mut api = control_api();
        assert!(api.undo(true, 1).is_err());
        assert!(api.undo(false, 2).is_err());
        let before = api.pick(0, 0).unwrap();
        assert!(api.clear(0xffff_ffff, true, 3).unwrap(), "changed");
        assert_ne!(api.pick(0, 0).unwrap(), before);
        api.undo(true, 4).unwrap();
        assert_eq!(api.pick(0, 0).unwrap(), before);
        api.redo(true, 5).unwrap();
        assert_eq!(api.pick(0, 0).unwrap(), 0xffff_ffff);
        // Clear to the current colour is a no-op: reports
        // unchanged and pushes no new undo step. (The bool,
        // not a depth delta, is the signal hosts must use:
        // depth stays flat at the history byte cap.)
        let depth = api.info().unwrap().undo_depth;
        assert!(!api.clear(0xffff_ffff, true, 6).unwrap(), "no-op");
        assert_eq!(api.info().unwrap().undo_depth, depth);
    }

    #[test]
    fn inconsistent_canvas_never_panics() {
        // Hand-built hostile geometry is preserved and
        // reported, not repaired into a healthy canvas
        // (proof21).
        let hostile = Canvas {
            width: 65_536,
            height: 65_536,
            pixels: Vec::new(),
        };
        let api = AgentApi::new(hostile, AgentPermissions::default());
        assert!(!api.health().unwrap().consistent);
        assert!(api.info().is_err());
        // ...and post-construction mutation via public fields
        // is refused on every verb instead of indexing panics.
        let mut api = control_api();
        api.canvas.width = 65_536;
        api.canvas.height = 65_536;
        assert!(api.info().is_err());
        assert!(api.pick(0, 0).is_err());
        assert!(api.clear(0, true, 1).is_err());
        assert!(api.apply_filter("flip-horizontal", true, 2).is_err());
        assert!(api.export(Path::new("x.png"), true, 3).is_err());
        assert_eq!(api.audit().len(), 3);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn audit_bounded_and_sanitized() {
        let mut api = control_api();
        let hostile = format!("bad\u{1b}[31m{}", "x".repeat(5000));
        for i in 0..(MAX_AUDIT_ENTRIES + 5) {
            assert!(api.apply_filter(&hostile, true, i as i64).is_err());
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 5);
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains('\u{1b}') && e.detail.chars().count() <= 259));
        // Normalised spellings and the newly exposed filters work.
        api.apply_filter(" Sepia ", true, 9_999).unwrap();
        api.apply_filter("rotate_90_ccw", true, 10_000).unwrap();
        assert_eq!(api.audit().last().unwrap().detail, "rotate-90-ccw");
    }

    #[test]
    fn export_refuses_control_path_and_is_owner_only() {
        let mut api = control_api();
        assert!(api.export(Path::new("bad\nname.png"), true, 1).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-paint-agent-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("small.bmp");
        let _ = std::fs::remove_file(&path);
        api.export(&path, true, 2).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn draw_fill_resize_verbs_are_gated_audited_undoable() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Canvas::new(10, 10, 0xffff_ffff), perms);
        assert!(api
            .draw_rect(1, 1, 3, 3, 0xffff_0000, true, false, 1)
            .is_err());
        api.draw_rect(1, 1, 3, 3, 0xffff_0000, true, true, 2)
            .unwrap();
        assert_eq!(api.pick(2, 2).unwrap(), 0xffff_0000);
        api.draw_line(0, 9, 9, 9, 1.0, 0xff00_00ff, true, 3)
            .unwrap();
        assert!(api.draw_line(0, 0, 1, 1, f32::NAN, 0, true, 4).is_err());
        let changed = api.flood_fill(9, 0, 0xff00_ff00, 0, true, 5).unwrap();
        assert!(changed > 0);
        assert_eq!(api.pick(9, 0).unwrap(), 0xff00_ff00);
        api.resize(20, 6, true, 0xffff_ffff, true, 6).unwrap();
        assert_eq!(
            (api.info().unwrap().width, api.info().unwrap().height),
            (20, 6)
        );
        assert!(api.resize(0, 6, true, 0, true, 7).is_err());
        // Host undo goes through gate + audit.
        let audit_before = api.audit().len();
        api.host_undo(8).unwrap();
        assert_eq!(
            (api.info().unwrap().width, api.info().unwrap().height),
            (10, 10)
        );
        assert_eq!(api.audit().len(), audit_before + 1);
        assert!(api.actions().iter().any(|a| a.name == "draw_rect"));
    }

    #[test]
    fn health_counts_flags_and_gating() {
        let mut api = control_api(); // 4x3
        let h = api.health().unwrap();
        assert_eq!((h.width, h.height, h.pixels), (4, 3, 12));
        assert_eq!((h.undo_depth, h.redo_depth), (0, 0));
        assert!(!h.can_undo && !h.can_redo);
        assert_eq!((h.audit_entries, h.audit_dropped), (0, 0));
        assert!(h.can_read && h.can_control && h.require_confirmation);
        assert!(h.consistent);
        // Depth tracking follows push/undo/redo/a fresh push.
        api.clear(0xffff_ffff, true, 1).unwrap();
        api.clear(0xff00_0000, true, 2).unwrap();
        assert_eq!(api.health().unwrap().undo_depth, 2);
        api.undo(true, 3).unwrap();
        let h = api.health().unwrap();
        assert_eq!((h.undo_depth, h.redo_depth), (1, 1));
        assert!(h.can_undo && h.can_redo);
        assert_eq!(h.audit_entries, 3);
        api.redo(true, 4).unwrap();
        assert_eq!(api.health().unwrap().redo_depth, 0);
        api.undo(true, 5).unwrap();
        api.clear(0xff00_ff00, true, 6).unwrap();
        let h = api.health().unwrap();
        assert_eq!(h.redo_depth, 0);
        assert!(!h.can_redo);
        // Listed as a read action, no confirmation.
        let a = api
            .actions()
            .into_iter()
            .find(|a| a.name == "health")
            .unwrap();
        assert!(a.allowed && !a.requires_confirmation);
        // can_read=false refuses, like info/pick.
        let denied = AgentApi::new(
            Canvas::new(2, 2, 0),
            AgentPermissions {
                can_read: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        assert!(denied.health().is_err());
        assert!(
            !denied
                .actions()
                .iter()
                .find(|a| a.name == "health")
                .unwrap()
                .allowed
        );
        // Inconsistent canvas: reported, not refused, no panic.
        let mut api = control_api();
        api.canvas.width = 65_536;
        let h = api.health().unwrap();
        assert!(!h.consistent);
        assert_eq!(h.pixels, 12);
    }

    #[test]
    fn oversized_filter_and_export_path_refused() {
        let mut api = control_api();
        let long_filter = "x".repeat(MAX_FILTER_NAME_BYTES + 1);
        let err = api.apply_filter(&long_filter, true, 1).unwrap_err();
        assert!(err.contains("too long"), "{err}");
        // The hostile name is not echoed into audit or error.
        assert!(!api.audit().last().unwrap().detail.contains(&long_filter));
        let long_path = format!("{}.png", "a".repeat(MAX_EXPORT_PATH_BYTES));
        let err = api.export(Path::new(&long_path), true, 2).unwrap_err();
        assert!(err.contains("too long"), "{err}");
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn image_stats_and_wand_probe_are_read_gated() {
        let api = control_api(); // 4x3
        let stats = api.image_stats(4).unwrap();
        assert_eq!(stats.counted, 12);
        let probe = api
            .wand_probe(0, 0, 0, crate::imaging::FillMetric::Chebyshev, true)
            .unwrap();
        assert!(probe.matched >= 1 && probe.changed == 0);
        assert!(api
            .wand_probe(99, 0, 0, crate::imaging::FillMetric::Chebyshev, true)
            .is_err());
        for name in ["image_stats", "wand_probe"] {
            let a = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(a.allowed && !a.requires_confirmation, "{name}");
        }
        let denied = AgentApi::new(
            Canvas::new(2, 2, 0xff000000),
            AgentPermissions {
                can_read: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        assert!(denied.image_stats(4).is_err());
        assert!(denied
            .wand_probe(0, 0, 0, crate::imaging::FillMetric::Luma, false)
            .is_err());
    }

    #[test]
    fn pro_tool_verbs_are_read_gated_and_read_only() {
        let api = AgentApi::new(Canvas::new(8, 8, 0xff80_8080), AgentPermissions::default());
        let before = api.canvas.pixels.clone();
        let seam = api.seam_score().unwrap();
        assert_eq!(seam.overall, 0.0, "uniform canvas tiles perfectly");
        let m = api
            .measure((0.0, 0.0), (96.0, 0.0), 96.0, MeasureUnit::Inches)
            .unwrap();
        assert!((m.distance - 1.0).abs() < 1e-4);
        assert!(api
            .measure((f32::NAN, 0.0), (1.0, 1.0), 96.0, MeasureUnit::Pixels)
            .is_err());
        let preview = api
            .dither_preview(&[0xff00_0000, 0xffff_ffff], DitherMethod::Bayer4, 1.0)
            .unwrap();
        assert_eq!(preview.opaque_pixels, 64);
        assert!(api.dither_preview(&[], DitherMethod::Bayer4, 1.0).is_err());
        let stats = api
            .path_stats(&[(0.0, 0.0), (10.0, 0.0), (10.0, 10.0)], 0.1)
            .unwrap();
        assert_eq!(stats.length_px, 20.0);
        assert_eq!(api.canvas.pixels, before, "read verbs never mutate");
        for name in ["seam_score", "measure", "dither_preview", "path_stats"] {
            let a = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(a.allowed && !a.requires_confirmation, "{name}");
        }
        let denied = AgentApi::new(
            Canvas::new(2, 2, 0xff000000),
            AgentPermissions {
                can_read: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        assert!(denied.seam_score().is_err());
        assert!(denied
            .measure((0.0, 0.0), (1.0, 1.0), 96.0, MeasureUnit::Pixels)
            .is_err());
        assert!(denied
            .dither_preview(&[0xff00_0000], DitherMethod::Bayer2, 1.0)
            .is_err());
        assert!(denied.path_stats(&[(0.0, 0.0)], 0.1).is_err());
    }

    #[test]
    fn histogram_read_gate_and_new_filters() {
        // Read-only grant can read the histogram, not filter.
        let mut api = AgentApi::new(
            Canvas::from_pixels(2, 1, vec![0xff40_4040, 0xff80_8080]).unwrap(),
            AgentPermissions {
                can_read: true,
                can_control: false,
                require_confirmation: false,
            },
        );
        let hist = api.histogram().unwrap();
        assert_eq!(hist.counted, 2);
        assert_eq!(hist.luma_range(), Some((0x40, 0x80)));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "histogram" && a.allowed));
        assert!(api.apply_filter("posterize", true, 1).is_err());
        // No read grant: histogram refused, action says so.
        let api = AgentApi::new(
            Canvas::new(1, 1, 0xff00_0000),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: false,
            },
        );
        assert!(api.histogram().is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "histogram" && !a.allowed));
        // New filter names apply (undoably) with confirmation.
        for name in [
            "emboss",
            "edge-detect",
            "pixelate",
            "posterize",
            "threshold",
            "auto-levels",
            "gaussian-blur",
            "median",
            "vignette",
        ] {
            // Patterned canvas: on a uniform canvas several
            // of these are genuine no-ops and correctly push
            // no undo step (proof round 5).
            let pixels: Vec<u32> = (0..12u32)
                .map(|i| {
                    0xff00_0000 | ((i * 37 % 256) << 16) | ((i * 91 % 256) << 8) | (i * 53 % 256)
                })
                .collect();
            let mut api = AgentApi::new(
                Canvas::from_pixels(4, 3, pixels).unwrap(),
                AgentPermissions {
                    can_read: true,
                    can_control: true,
                    require_confirmation: true,
                },
            );
            api.apply_filter(name, true, 7).unwrap();
            assert!(api.info().unwrap().can_undo, "{name} undoable");
            assert_eq!(api.audit().last().unwrap().detail, name);
        }
    }
    #[test]
    fn studio_verbs_draw_trim_border_and_undo() {
        let mut api = AgentApi::new(
            Canvas::new(101, 101, 0xffff_ffff),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        api.draw_arrow(10, 50, 90, 50, 4.0, "both", 0xffff_0000, true, 1)
            .unwrap();
        assert_eq!(api.pick(50, 50).unwrap(), 0xffff_0000);
        assert!(api
            .draw_arrow(10, 50, 90, 50, 4.0, "sideways", 0, true, 2)
            .is_err());
        assert!(api
            .draw_arrow(10, 50, 10, 50, 4.0, "end", 0, true, 3)
            .is_err());
        let segments = api
            .draw_bezier(0, 100, 50, 0, 100, 100, 3.0, 0xff00_00ff, true, 4)
            .unwrap();
        assert!(segments > 0);
        assert_eq!(api.pick(50, 50).unwrap(), 0xff00_00ff);
        let stamps = api
            .stamp_symmetric("quad", 0, 50, 50, 70, 30, 3.0, 0xff00_ff00, true, 5)
            .unwrap();
        assert_eq!(stamps, 4);
        assert_eq!(api.pick(30, 70).unwrap(), 0xff00_ff00);
        assert!(api
            .stamp_symmetric("diagonal", 0, 50, 50, 70, 30, 3.0, 0, true, 6)
            .is_err());
        let changed = api.clone_stamp(70, 30, 20, 85, 4.0, 1.0, true, 7).unwrap();
        assert!(changed > 0);
        assert_eq!(api.pick(20, 85).unwrap(), 0xff00_ff00);
        for name in [
            "draw_arrow",
            "draw_bezier",
            "stamp_symmetric",
            "clone_stamp",
            "trim",
            "add_border",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name} listed"
            );
        }
        api.undo(true, 8).unwrap();
    }

    #[test]
    fn studio_trim_and_border_gate_and_refuse() {
        let mut canvas = Canvas::new(50, 40, 0);
        canvas.rect_shape(10, 8, 29, 27, 1.0, 0xffff_0000, true);
        let mut api = AgentApi::new(
            canvas,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        assert!(api.trim(None, 0, 0, true, 1).unwrap());
        assert_eq!((api.canvas.width, api.canvas.height), (20, 20));
        // Already tight: no-op, no extra undo step.
        let depth = api.info().unwrap().undo_depth;
        assert!(!api.trim(None, 0, 0, true, 2).unwrap());
        assert_eq!(api.info().unwrap().undo_depth, depth);
        assert!(api.trim(None, 0, u32::MAX, true, 3).is_err());
        api.add_border(2, 2, 2, 2, 0xff00_00ff, true, 4).unwrap();
        assert_eq!((api.canvas.width, api.canvas.height), (24, 24));
        assert!(api.add_border(0, 0, 0, 0, 0, true, 5).is_err());
        assert!(api.add_border(u32::MAX, 0, 0, 0, 0, true, 6).is_err());
        assert_eq!((api.canvas.width, api.canvas.height), (24, 24));
        api.undo(true, 7).unwrap();
        assert_eq!((api.canvas.width, api.canvas.height), (20, 20));
        // Read-only: every studio verb refuses before mutating.
        let mut denied = AgentApi::new(Canvas::new(10, 10, 0), AgentPermissions::default());
        assert!(denied
            .draw_arrow(0, 0, 9, 9, 2.0, "end", 0, true, 1)
            .is_err());
        assert!(denied.trim(None, 0, 0, true, 2).is_err());
        assert!(denied.add_border(1, 1, 1, 1, 0, true, 3).is_err());
        assert_eq!((denied.canvas.width, denied.canvas.height), (10, 10));
    }

    #[test]
    fn leap7_read_verbs_are_gated() {
        let api = AgentApi::new(
            Canvas::new(64, 64, 0xff33_6699),
            AgentPermissions::default(),
        );
        assert!(api.perceptual_hash().is_ok());
        let audit = api.contrast_audit(&[0xff00_0000, 0xffff_ffff]).unwrap();
        assert_eq!(audit.total_pairs, 1);
        assert!(api.contrast_audit(&[0]).is_err());
        let plan = api.print_plan("a4", false, 10.0, "fit").unwrap();
        assert_eq!(plan.paper.label(), "A4");
        assert!(api.print_plan("b2", false, 10.0, "fit").is_err());
        assert!(api.print_plan("a4", false, 10.0, "zoom").is_err());
        for name in ["perceptual_hash", "contrast_audit", "print_plan"] {
            assert!(api.actions().iter().any(|a| a.name == name && a.allowed));
        }
        let denied = AgentApi::new(
            Canvas::new(8, 8, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.perceptual_hash().is_err());
        assert!(denied.contrast_audit(&[0, 0xffff_ffff]).is_err());
        assert!(denied.print_plan("a4", false, 10.0, "fit").is_err());
    }

    #[test]
    fn leap8_read_verbs_are_gated() {
        let mut canvas = Canvas::new(20, 10, 0xff1e_1e1e);
        for y in 0..10usize {
            for x in 10..20usize {
                canvas.pixels[y * 20 + x] = 0xffdc_dcdc;
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let (t, eta) = api.otsu_threshold().unwrap();
        assert!(t >= 30 && t < 220 && eta > 0.9);
        let map = api.components(128, false, false).unwrap();
        assert_eq!(map.count, 1);
        assert_eq!(map.components[0].area, 100);
        let ink = api.ink_coverage(1.0, 3.0).unwrap();
        assert!(ink.max_total <= 3.0 && ink.mean_total > 0.0);
        for name in ["otsu_threshold", "components", "ink_coverage"] {
            assert!(api.actions().iter().any(|a| a.name == name && a.allowed));
        }
        let denied = AgentApi::new(
            Canvas::new(8, 8, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.otsu_threshold().is_err());
        assert!(denied.components(128, false, false).is_err());
        assert!(denied.ink_coverage(1.0, 3.0).is_err());
    }

    #[test]
    fn leap10_read_verbs_gated_and_listed() {
        let mut canvas = Canvas::new(64, 64, 0xff80_8080);
        for y in 0..64usize {
            for x in 0..64usize {
                let v = if x % 8 < 4 { 40u32 } else { 215 };
                canvas.pixels[y * 64 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let spectrum = api.spectrum_report().unwrap();
        assert!(spectrum.dc_fraction < 1.0);
        let surface = api.surface_report(2.0).unwrap();
        assert_eq!((surface.width, surface.height), (64, 64));
        let stats = api.pattern_stats("marble", 7, 4.0).unwrap();
        assert!(stats.std_dev > 0.0);
        assert!(api.pattern_stats("nope", 7, 4.0).is_err());
        let (energy, max_disp, folds) = api.mesh_report(3, 3, vec![(0.0, 0.0); 9]).unwrap();
        assert_eq!((energy, max_disp, folds), (0.0, 0.0, 0));
        assert!(api.mesh_report(3, 3, vec![(0.0, 0.0); 8]).is_err());
        for name in [
            "spectrum_report",
            "surface_report",
            "pattern_stats",
            "mesh_report",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let denied = AgentApi::new(
            Canvas::new(8, 8, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.spectrum_report().is_err());
        assert!(denied.surface_report(1.0).is_err());
        assert!(denied.pattern_stats("clouds", 1, 4.0).is_err());
        assert!(denied.mesh_report(2, 2, vec![(0.0, 0.0); 4]).is_err());
    }
    #[test]
    fn leap11_read_verbs_gated_and_listed() {
        let mut canvas = Canvas::new(48, 48, 0xff00_0000);
        for y in 24..48usize {
            for x in 24..48usize {
                canvas.pixels[y * 48 + x] = 0xffff_ffff;
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let corners = api.corners(0.01, 8).unwrap();
        assert!(!corners.is_empty());
        let palette = api.kmeans_palette(2, 42).unwrap();
        assert_eq!(palette.palette.len(), 2);
        let (regions, edges, merged) = api.superpixel_report(16).unwrap();
        assert!(regions >= 4 && edges >= 1 && merged <= regions);
        let (lines, width, height) = api
            .text_layout_report("hello world from paint", 60.0, 10.0)
            .unwrap();
        assert!(lines >= 2 && width <= 60.0 && height > 0.0);
        assert!(api
            .text_layout_report(&"x".repeat(10_001), 60.0, 10.0)
            .is_err());
        for name in [
            "corners",
            "kmeans_palette",
            "superpixel_report",
            "text_layout_report",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let denied = AgentApi::new(
            Canvas::new(8, 8, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.corners(0.01, 4).is_err());
        assert!(denied.kmeans_palette(2, 1).is_err());
        assert!(denied.superpixel_report(4).is_err());
        assert!(denied.text_layout_report("hi", 60.0, 10.0).is_err());
    }
    #[test]
    fn leap12_read_verbs_gated_and_listed() {
        // Warm-cast canvas with a bright disc: white balance
        // wants blue gain up, contours find the disc loop,
        // corners triangulate.
        let mut canvas = Canvas::new(48, 48, 0xffc0_8040);
        for y in 0..48i32 {
            for x in 0..48i32 {
                if (x - 24).pow(2) + (y - 24).pow(2) < 144 {
                    canvas.pixels[(y * 48 + x) as usize] = 0xffff_ffff;
                }
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let gains = api.white_balance_gains().unwrap();
        assert_eq!(gains[1], 1.0);
        assert!(gains[2] > 1.0, "blue gain {gains:?}");
        let report = api.contour_report(0.75).unwrap();
        assert_eq!(report.closed, 1, "{report:?}");
        assert!(report.largest_area > 300.0);
        let (corners, triangles, min_angle) = api.triangulation_report(64).unwrap();
        assert!(corners >= 3 && triangles >= 1 && min_angle > 0.0);
        for name in [
            "white_balance_gains",
            "contour_report",
            "triangulation_report",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let denied = AgentApi::new(
            Canvas::new(8, 8, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.white_balance_gains().is_err());
        assert!(denied.contour_report(0.5).is_err());
        assert!(denied.triangulation_report(8).is_err());
    }

    #[test]
    fn leap13_read_verbs_gated_and_listed() {
        // Symmetric canvas with strong straight edges: a
        // white frame on black, mirrored about the centre.
        let mut canvas = Canvas::new(64, 64, 0xff00_0000);
        for i in 8..56 {
            for t in 0..2 {
                canvas.pixels[(8 + t) * 64 + i] = 0xffff_ffff;
                canvas.pixels[(54 + t) * 64 + i] = 0xffff_ffff;
                canvas.pixels[i * 64 + 8 + t] = 0xffff_ffff;
                canvas.pixels[i * 64 + 54 + t] = 0xffff_ffff;
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let (sigma, sharp) = api.noise_report().unwrap();
        assert!(sigma >= 0.0 && sharp > 0.0, "sigma {sigma} sharp {sharp}");
        let lines = api.hough_line_report(0.5, 30).unwrap();
        assert!(lines.lines >= 2, "{lines:?}");
        assert!(lines.strongest_votes >= 30);
        let symmetry = api.symmetry_report().unwrap();
        assert!(symmetry.score < 0.02, "{symmetry:?}");
        assert!((symmetry.axis - 32.0).abs() <= 1.0, "{symmetry:?}");
        for name in ["noise_report", "hough_line_report", "symmetry_report"] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let denied = AgentApi::new(
            Canvas::new(16, 16, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.noise_report().is_err());
        assert!(denied.hough_line_report(0.5, 10).is_err());
        assert!(denied.symmetry_report().is_err());
    }

    #[test]
    fn leap15_read_verbs_gated_and_listed() {
        // Striped canvas: Gabor sees texture, guided filter
        // sees detail, stipples land, stego audit runs.
        let mut canvas = Canvas::new(64, 64, 0xff00_0000);
        for y in 0..64usize {
            for x in 0..64usize {
                let v = if (x / 4) % 2 == 0 { 255 } else { 0 };
                canvas.pixels[y * 64 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let guided = api.guided_report(4, 0.01).unwrap();
        assert!(guided.mean_abs_detail > 0.0, "{guided:?}");
        let texture = api.texture_report().unwrap();
        assert!(texture.total_energy > 0.0, "{texture:?}");
        assert_eq!(texture.dominant_wavelength, 8.0);
        let stipple = api.stipple_report(64).unwrap();
        assert_eq!(stipple.count, 64);
        assert!(stipple.mean_neighbour > 0.0);
        let audit = api.stego_audit().unwrap();
        assert!(audit.capacity_bytes > 0);
        assert!(!audit.framed_payload);
        for name in [
            "guided_report",
            "texture_report",
            "stipple_report",
            "stego_audit",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let denied = AgentApi::new(
            Canvas::new(16, 16, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.guided_report(4, 0.01).is_err());
        assert!(denied.texture_report().is_err());
        assert!(denied.stipple_report(8).is_err());
        assert!(denied.stego_audit().is_err());
    }

    #[test]
    fn leap16_read_verbs_gated_and_listed() {
        // Bright disc on black: Canny finds the rim, the EDT
        // finds a deep interior, GLCM sees contrast.
        let mut canvas = Canvas::new(64, 64, 0xff00_0000);
        for y in 0..64usize {
            for x in 0..64usize {
                if (x as f32 - 32.0).hypot(y as f32 - 32.0) <= 18.0 {
                    canvas.pixels[y * 64 + x] = 0xffff_ffff;
                }
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let canny = api.canny_report(1.0).unwrap();
        assert!(canny.edge_count > 40, "{canny:?}");
        assert!(canny.longest_chain > 40);
        let distance = api.distance_report().unwrap();
        assert!(distance.max_inside_distance > 12.0, "{distance:?}");
        assert!(distance.deepest.is_some());
        let glcm = api.glcm_report().unwrap();
        assert!(glcm.mean.contrast > 0.0, "{glcm:?}");
        for name in ["canny_report", "distance_report", "glcm_report"] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let denied = AgentApi::new(
            Canvas::new(16, 16, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.canny_report(1.0).is_err());
        assert!(denied.distance_report().is_err());
        assert!(denied.glcm_report().is_err());
    }

    #[test]
    fn leap17_read_verbs_gated_and_listed() {
        // Textured canvas: discs on a dark ground give DoG
        // keypoints, gradient orientations and a saliency peak.
        let mut canvas = Canvas::new(96, 96, 0xff20_2020);
        for (cx, cy, r) in [
            (24.0f32, 24.0f32, 9.0f32),
            (64.0, 30.0, 7.0),
            (44.0, 68.0, 11.0),
            (76.0, 76.0, 6.0),
        ] {
            for y in 0..96usize {
                for x in 0..96usize {
                    if (x as f32 - cx).hypot(y as f32 - cy) <= r {
                        canvas.pixels[y * 96 + x] = 0xffff_ffff;
                    }
                }
            }
        }
        let api = AgentApi::new(canvas, AgentPermissions::default());
        let keypoints = api.keypoint_report().unwrap();
        assert!(keypoints.count > 0, "{keypoints:?}");
        let hog = api.hog_report().unwrap();
        assert!(hog.descriptor_dim > 0, "{hog:?}");
        assert!(hog.mean_magnitude > 0.0, "{hog:?}");
        let saliency = api.saliency_report().unwrap();
        // Proof round 11 (chief-call): no renormalised
        // fabricated peak; honest max clears 0.5.
        assert!(saliency.max > 0.5, "{saliency:?}");
        let perceptual = api.perceptual_report().unwrap();
        assert!(perceptual.counted > 0, "{perceptual:?}");
        let forensic = api.forensic_report().unwrap();
        assert!((0.0..=1.0).contains(&forensic.suspicion), "{forensic:?}");
        for name in [
            "keypoint_report",
            "hog_report",
            "saliency_report",
            "perceptual_report",
            "forensic_report",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let denied = AgentApi::new(
            Canvas::new(16, 16, 0),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.keypoint_report().is_err());
        assert!(denied.hog_report().is_err());
        assert!(denied.saliency_report().is_err());
        assert!(denied.perceptual_report().is_err());
        assert!(denied.forensic_report().is_err());
    }
}
