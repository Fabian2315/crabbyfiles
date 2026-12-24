//! Crabby Backup - standalone app on the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis).
//!
//! With a jobs file (`--jobs`, `$CRABBY_BACKUP_JOBS`, or
//! `~/.config/crabby/backup-jobs.txt`; create one with
//! `--add-job`) the window shows real jobs and Back up / Verify /
//! Restore / Health act on the selected job's real snapshots and
//! history log. Without one, the job list is clearly labeled demo
//! data and "Run demo backup" performs a real incremental backup
//! of sample files under the system temp folder only.
//!
//!   crabby-backup [--theme light|dark|glass]
//!   crabby-backup --render out.png   (headless screenshot;
//!     CRABBY_BACKUP_RENDER_JOB=<index> selects that job first,
//!     for paging screenshot QA;
//!     CRABBY_BACKUP_RENDER_STATE=health|restore-plan|
//!     restore-empty|verified|restored|restore-conflict|
//!     jobs-error|editor-new|editor-edit|editor-error|
//!     backup-progress|bundle|manage-keys|manage-shared|
//!     manage-orch|rotate|timeline|shared|orchestration|
//!     service|verify-schedule picks the rendered state,
//!     defaulting to the legacy health-dialog demo render)
//!   crabby-backup --once             (demo job table, then exit)
//!
//! The job list shows three jobs at a time and pages/scrolls past
//! them: Previous/Next buttons, mouse wheel over the list,
//! Up/Down, PageUp/PageDown and Home/End.
//!
//! Keyboard / assistive tech (issue #9): every control registers
//! a name/role/state via `push_semantic`, so one registry serves
//! pointer, keyboard and AT. Tab/Shift+Tab traverse with a
//! visible focus ring, arrows move within the theme / job-list /
//! conflict-policy roving groups (selection follows focus),
//! Alt+B/V/R/H/P/N are mnemonics, Enter/Space activates, and
//! the audited tree is published to the AT-SPI bridge on Unix.
//! Restore/Health dialogs are modal in the registry. Not yet
//! verified with a real screen reader.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use crabby_backup::i18n::{locale_from_env, parse_locale_tag, tr, tr_count, BackupLocale};
use crabby_backup::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);

/// Canonical GUI action index (chief0025): action ids are
/// generated as `job:<n>` with plain decimal, so `job:+1` /
/// `job:01` are second spellings of one action and refuse,
/// matching the canonical numerics everywhere else.
fn parse_action_index(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}
const GREEN: Color = Color::rgb(0x1e, 0x9e, 0x63);

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, right - self.width(s, size), baseline, size, color);
    }
    fn draw_center(
        &self,
        p: &mut Painter,
        s: &str,
        cx: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, color);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("...", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push_str("...");
        out
    }
}

// ---------- palette: navy / crab / paper ----------
#[derive(Clone, Copy)]
struct Palette {
    kind: ThemeKind,
    panel: Color,
    panel_alt: Color,
    border: Color,
    text: Color,
    muted: Color,
    faint: Color,
    chip: Color,
    dialog: Color,
}
#[cfg(test)]
fn palette(kind: ThemeKind) -> Palette {
    palette_from(suite::palette(kind), kind)
}
fn palette_from(pal: suite::Pal, kind: ThemeKind) -> Palette {
    // Suite design-system tokens (harbor navy / crab / warm paper),
    // resolved through SuiteA11y so high contrast / reduced
    // transparency apply.
    Palette {
        kind,
        panel: if kind == ThemeKind::Glass {
            pal.paper.with_alpha(208)
        } else {
            pal.paper
        },
        panel_alt: pal.chip,
        border: pal.border,
        text: pal.ink,
        muted: pal.muted,
        faint: pal.faint,
        chip: pal.chip,
        dialog: pal.paper, // opaque, always
    }
}

// ---------- app state ----------

/// One row/detail view, built either from a real persisted job
/// (snapshots + history on disk) or from labeled demo data.
struct JobView {
    job: BackupJob,
    status: String,
    last_run: String,
    last_snapshot: String,
    files: usize,
    links: usize,
    size_bytes: u64,
    diff: Diff,
    /// Restore-drill cadence line (Leap-15 GUI wiring),
    /// computed once per load/refresh from the recorded
    /// drill history — never IO per frame.
    drill: String,
}

fn demo_views(locale: &BackupLocale) -> Vec<JobView> {
    demo_jobs()
        .into_iter()
        .map(|d| JobView {
            job: d.job,
            status: d.status.to_string(),
            last_run: d.last_run.to_string(),
            last_snapshot: d.last_snapshot.to_string(),
            files: d.files,
            links: d.links,
            size_bytes: d.size_bytes,
            diff: d.diff,
            drill: tr(locale, "detail.drill_demo", &[]),
        })
        .collect()
}

/// One-line drill state for the detail panel: cadence from
/// the job's recorded drill history (same planner + points
/// as `--drill-plan` and the agent verb), the rotation-
/// selected point and its scratch budget. Plan only.
fn drill_summary(job: &BackupJob, snapshots: &[SnapshotInfo]) -> String {
    let mut points: Vec<DrillPoint> = snapshots
        .iter()
        .map(|s| DrillPoint {
            id: s.id.clone(),
            created_unix: s.manifest.created_unix,
            logical_bytes: s.manifest.total_bytes(),
            file_count: s.manifest.files.len() as u64,
            verified: None,
            location: LocationClass::Unknown,
            last_drill_unix: None,
            last_drill_ok: None,
        })
        .collect();
    apply_drill_history(&mut points, &load_drill_history(&job.job_dir()));
    match plan_drill(&points, &DrillPolicy::default(), now_unix()) {
        Ok(plan) => {
            let due = match plan.due {
                DrillDue::NeverDrilled => "never drilled".to_string(),
                DrillDue::RetryAfterFailure { failed_unix } => format!(
                    "retry due after failed drill {}",
                    &format_unix(failed_unix)[..16]
                ),
                DrillDue::Due { since_unix } => {
                    format!("due since {}", &format_unix(since_unix)[..16])
                }
                DrillDue::Overdue { since_unix, .. } => {
                    format!("overdue since {}", &format_unix(since_unix)[..16])
                }
                DrillDue::NotDue { next_due_unix } => {
                    format!("not due until {}", &format_unix(next_due_unix)[..16])
                }
            };
            match (&plan.selected_id, plan.verdict) {
                (Some(id), _) => format!(
                    "{due} - next point {id}, scratch {} (plan only; --drill-plan for the checklist)",
                    human_bytes(plan.scratch_needed_bytes)
                ),
                (None, _) => format!("{due} - no eligible snapshot to drill yet"),
            }
        }
        Err(e) => format!("drill plan unavailable: {e}"),
    }
}

fn real_view(job: BackupJob, locale: &BackupLocale) -> JobView {
    let snapshots = list_snapshots(&job);
    let history = load_history(&job.job_dir());
    let last = snapshots.last();
    let verified = last.is_some_and(|snap| {
        history
            .iter()
            .any(|e| e.event == HistoryEvent::Verified && e.snapshot_id == snap.id)
    });
    let status = if !job.enabled {
        tr(locale, "job.disabled", &[])
    } else if verified {
        tr(locale, "job.verified_ok", &[])
    } else {
        let last_success = last_success_from_history(&history, &job.id);
        assess_job(&job, last_success, now_unix(), 3600).label()
    };
    let diff = match (snapshots.len(), last) {
        (n, Some(snap)) if n >= 2 => diff_against_with_dirs(
            Some(&snapshots[n - 2].manifest),
            &snap.manifest.files,
            &snap.manifest.empty_dirs,
            &snap.manifest.symlinks,
            &snap.manifest.dirs,
        ),
        (_, Some(snap)) => diff_against_with_dirs(
            None,
            &snap.manifest.files,
            &snap.manifest.empty_dirs,
            &snap.manifest.symlinks,
            &snap.manifest.dirs,
        ),
        _ => Diff::default(),
    };
    JobView {
        last_run: last
            .map(|snap| format_unix(snap.manifest.created_unix)[..16].to_string())
            .unwrap_or_else(|| tr(locale, "job.never", &[])),
        last_snapshot: last
            .map(|snap| snap.id.clone())
            .unwrap_or_else(|| tr(locale, "job.none_yet", &[])),
        files: last.map(|snap| snap.manifest.files.len()).unwrap_or(0),
        links: last.map(|snap| snap.manifest.symlinks.len()).unwrap_or(0),
        size_bytes: last.map(|snap| snap.manifest.total_bytes()).unwrap_or(0),
        drill: drill_summary(&job, &snapshots),
        job,
        status,
        diff,
    }
}

/// In-window job editor state: text fields over a JobDraft.
/// Caret is end-of-field only (no selection model yet); AT
/// SetText replaces a whole field.
struct EditorState {
    editing_id: Option<String>,
    name: String,
    sources: String,
    destination: String,
    excludes: String,
    schedule: String,
    retention: String,
    enabled: bool,
    error: Option<String>,
    confirm_delete: bool,
    /// Orchestration as editable text (Leap-22 settings,
    /// editor::orchestration_text grammar; empty = default).
    orchestration: String,
    /// Auto-sign seed path as editable text (Leap-25 custody;
    /// empty = no auto-sign). Saving never drops either field
    /// silently: both round-trip through the draft.
    signing_key_file: String,
}

impl EditorState {
    fn blank() -> Self {
        let draft = JobDraft::default();
        Self {
            editing_id: None,
            name: String::new(),
            sources: String::new(),
            destination: String::new(),
            excludes: draft.excludes.join(", "),
            schedule: schedule_text(draft.schedule),
            retention: retention_text(draft.retention),
            enabled: true,
            error: None,
            confirm_delete: false,
            orchestration: String::new(),
            signing_key_file: String::new(),
        }
    }
    fn from_job(job: &BackupJob) -> Self {
        let draft = JobDraft::from_job(job);
        Self {
            editing_id: draft.editing_id.clone(),
            name: draft.name.clone(),
            sources: draft
                .sources
                .iter()
                .map(|s| s.display().to_string())
                .collect::<Vec<_>>()
                .join("; "),
            destination: draft.destination.display().to_string(),
            excludes: draft.excludes.join(", "),
            schedule: schedule_text(draft.schedule),
            retention: retention_text(draft.retention),
            enabled: draft.enabled,
            error: None,
            confirm_delete: false,
            orchestration: orchestration_text(&draft.orchestration),
            signing_key_file: draft
                .signing_key_file
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        }
    }
    fn field_mut(&mut self, id: &str) -> Option<&mut String> {
        match id {
            "editor-field:name" => Some(&mut self.name),
            "editor-field:sources" => Some(&mut self.sources),
            "editor-field:destination" => Some(&mut self.destination),
            "editor-field:excludes" => Some(&mut self.excludes),
            "editor-field:schedule" => Some(&mut self.schedule),
            "editor-field:retention" => Some(&mut self.retention),
            "editor-field:orchestration" => Some(&mut self.orchestration),
            "editor-field:signing-key" => Some(&mut self.signing_key_file),
            _ => None,
        }
    }
    fn to_draft(&self) -> std::result::Result<JobDraft, String> {
        Ok(JobDraft {
            editing_id: self.editing_id.clone(),
            name: self.name.trim().to_string(),
            sources: parse_sources_field(&self.sources),
            destination: PathBuf::from(self.destination.trim()),
            schedule: parse_schedule_text(&self.schedule).map_err(|e| e.to_string())?,
            retention: parse_retention_text(&self.retention).map_err(|e| e.to_string())?,
            enabled: self.enabled,
            excludes: parse_excludes_field(&self.excludes),
            orchestration: parse_orchestration_text(&self.orchestration)
                .map_err(|e| e.to_string())?,
            signing_key_file: {
                let path = self.signing_key_file.trim();
                if path.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(path))
                }
            },
        })
    }
}

enum BackupMsg {
    Progress(BackupProgress),
    Done(std::result::Result<RunReport, String>),
}

/// A backup running on a worker thread (window mode only;
/// render/tests keep the synchronous path).
struct BackupTask {
    rx: mpsc::Receiver<BackupMsg>,
    cancel: Arc<AtomicBool>,
    progress: BackupProgress,
    job_name: String,
    demo: bool,
}

/// Status suffix naming the auto-sign key (Leap-25), empty
/// when the job does not auto-sign.
fn resumed_suffix(report: &RunReport) -> String {
    match &report.resumed_from_snapshot_id {
        Some(id) => format!(
            "; resumed interrupted backup {id}: {} file(s) ({} bytes) reused from checkpoint",
            report.resumed_files, report.resumed_bytes
        ),
        None => String::new(),
    }
}

fn signed_suffix(report: &RunReport) -> String {
    match &report.signed_key_id {
        Some(id) => format!("; manifest signed (key {id})"),
        None => String::new(),
    }
}

/// Localized Leap-29 compression suffix, empty when this run
/// stored no compressible new chunk.
fn compression_suffix(locale: &BackupLocale, report: &RunReport) -> String {
    if report.compression_saved_bytes == 0 {
        return String::new();
    }
    format!(
        "; {}",
        tr(
            locale,
            "status.compression_saved",
            &[
                ("saved", &human_bytes(report.compression_saved_bytes)),
                ("stored", &human_bytes(report.stored_chunk_bytes)),
            ],
        )
    )
}

fn compression_suffix_en(report: &RunReport) -> String {
    if report.compression_saved_bytes == 0 {
        String::new()
    } else {
        format!(
            "; chunk compression saved {}; new chunks stored as {}",
            human_bytes(report.compression_saved_bytes),
            human_bytes(report.stored_chunk_bytes)
        )
    }
}

/// Manage dialog tabs (Leap-26): signing-key custody,
/// cross-job shared store, and orchestration waves — the
/// three GUI surfaces Leap-25 left owed, in one modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManageTab {
    Keys,
    Shared,
    Orchestration,
}

/// A manage action planned and awaiting its confirming
/// second press, bound to exactly what was reviewed (job +
/// new seed path, or a plan fingerprint). Any path/tab/job
/// change discards it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ManagePending {
    Rotate {
        job_id: String,
        new_path: String,
    },
    SharedMigrate {
        path: String,
        fingerprint: String,
        retire: bool,
    },
    SharedGc {
        path: String,
        fingerprint: String,
    },
    OrchRun {
        fingerprint: String,
    },
}

/// A reviewed shared-store plan awaiting its confirming
/// second press, bound to the exact path (and retire choice)
/// it was planned for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SharedPending {
    Migrate {
        path: String,
        fingerprint: String,
        retire: bool,
    },
    Gc {
        path: String,
        fingerprint: String,
    },
}

struct App {
    pal: Palette,
    jobs: Vec<JobView>,
    /// True when `jobs` came from a persisted jobs file.
    real: bool,
    jobs_path: Option<PathBuf>,
    selected: usize,
    /// First visible job index; the list shows JOBS_PER_PAGE rows.
    job_scroll: usize,
    hover: Point,
    status: String,
    dialog: bool,
    health_dialog: bool,
    /// Leap-40: health-dialog line scroll (wheel /
    /// PageUp / PageDown); sections past the fold stay
    /// reachable instead of truncated.
    health_scroll: usize,
    policy: ConflictPolicy,
    /// Real demo snapshot (temp folder), once the user runs one.
    demo_snapshot: Option<PathBuf>,
    demo_summary: Option<String>,
    /// Repair plan awaiting the confirming second press
    /// (Leap-17 GUI wiring): (job id, plan). Cleared on job
    /// selection change; execution re-plans fresh under the
    /// job lock and runs only the intersection.
    pending_repair: Option<(String, integrity::RepairPlan)>,
    /// Snapshot-bundle dialog (Leap-25): export the latest
    /// snapshot / inspect / two-step import, all through the
    /// same engine calls as the CLI bundle flags.
    bundle_dialog: bool,
    bundle_path: String,
    bundle_note: String,
    /// Import plan awaiting the confirming second press:
    /// (bundle path, plan). Cleared when the path text or the
    /// selected job changes; execution re-inspects fresh.
    bundle_pending_import: Option<(String, BundleImportPlan)>,
    /// Manage dialog (Leap-26): key rotation ceremony,
    /// shared-store migration/GC, orchestration plan/run.
    manage_dialog: bool,
    manage_tab: ManageTab,
    manage_path: String,
    manage_note: String,
    manage_pending: Option<ManagePending>,
    manage_retire: bool,
    /// Signing-key rotation dialog (Swoop-D): generate or
    /// point at a new seed file, plan, then confirm exactly
    /// that plan's fingerprint (CLI parity).
    rotate_dialog: bool,
    rotate_path: String,
    rotate_note: String,
    rotate_pending: Option<(String, String)>,
    /// Cross-snapshot timeline dialog (Leap-27 GUI wiring of
    /// the Leap-4..7 timeline engine): read-only report over
    /// the selected job's snapshots, with an optional
    /// file-history path. Nothing is restored from here.
    timeline_dialog: bool,
    timeline_file: String,
    /// Shared chunk-store dialog (Leap-29 GUI wiring of the
    /// Leap-20/21 engine): plan migration / plan GC over all
    /// loaded jobs, then confirm exactly that fingerprint.
    shared_dialog: bool,
    shared_path: String,
    shared_note: String,
    shared_retire: bool,
    shared_pending: Option<SharedPending>,
    /// Orchestration dialog (Leap-30 GUI wiring of the
    /// Leap-19/22 planner): wave plan over all loaded jobs,
    /// parallel stepper, failure-policy toggle, what-if
    /// simulation for the selected job, and a two-step
    /// confirmed tick for real jobs only.
    orch_dialog: bool,
    orch_parallel: usize,
    orch_run_dependents: bool,
    orch_simulate: bool,
    orch_pending_run: Option<String>,
    orch_note: String,
    /// OS service plan dialog (Leap-31 GUI wiring of the
    /// Leap-19 planner): scheduler kind + tick interval
    /// cycle, generated files/steps shown, nothing written
    /// or installed from here.
    service_dialog: bool,
    /// Verification schedule dialog (Leap-33): schedule
    /// cycle + two-step verify-latest-and-record over the
    /// selected job's persisted integrity history. Demo
    /// jobs show a labelled in-memory preview and refuse.
    verify_dialog: bool,
    verify_demo: bool,
    verify_pending_record: bool,
    verify_note: String,
    /// Recovery-kit dialog (Leap-34): printable summary
    /// of the selected job's recorded kit plan, escrow
    /// cycle + two-step re-record. Demo jobs show a
    /// labelled in-memory preview and refuse. The GUI
    /// never accepts secret material; first recording
    /// with a fingerprint is CLI/agent.
    kit_dialog: bool,
    kit_demo: bool,
    kit_escrow_idx: usize,
    kit_pending_record: bool,
    kit_note: String,
    /// Transfer-window dialog (Leap-35): preset cycle +
    /// two-step record over the selected job's policy.
    /// Demo jobs show a labelled in-memory preview and
    /// refuse. Assessment only; daemon enforcement owed.
    window_dialog: bool,
    window_demo: bool,
    window_preset_idx: usize,
    window_pending_record: bool,
    window_note: String,
    /// Stated-zone daemon tick (Leap-36) in the service
    /// dialog: two-step confirmed run; demo jobs refuse.
    zone_tick_pending: bool,
    zone_tick_note: String,
    /// Target health (Leap-36) in the health dialog:
    /// two-step local probe of the selected job's
    /// destination; demo jobs show the labelled fixture.
    target_pending: bool,
    target_note: String,
    /// Job templates (Leap-37) in the health dialog:
    /// two-step clone of the selected job; demo refuses.
    template_pending: bool,
    template_note: String,
    /// Backup sets (Leap-38) in the health dialog:
    /// two-step record of the selected job as a portable
    /// set; demo refuses.
    set_pending: bool,
    set_note: String,
    /// Alternate-location restore (Leap-39) in the health
    /// dialog: two-step record of a remap plan for the
    /// selected job; demo refuses, restores nothing.
    remap_pending: bool,
    remap_note: String,
    /// Job dependency order (Leap-39) in the health
    /// dialog: two-step record of the selected job as a
    /// graph node; demo refuses, runs nothing.
    deps_pending: bool,
    deps_note: String,
    /// Job hooks (Leap-40) in the health dialog: two-step
    /// record of a pre-job hook; demo refuses, runs nothing.
    hooks_pending: bool,
    hooks_note: String,
    /// Media rotation (Leap-40) in the health dialog:
    /// two-step record of one media item; demo refuses.
    media_pending: bool,
    media_note: String,
    /// Encryption audit (Leap-41) in the health dialog:
    /// two-step record of posture for the selected job;
    /// demo refuses, no key material accepted.
    audit_pending: bool,
    audit_note: String,
    /// Restore tags/pins (Leap-42) in the health dialog:
    /// two-step pin record; demo refuses.
    tags_pending: bool,
    tags_note: String,
    /// Job priority/queue (Leap-42) in the health dialog:
    /// two-step priority record; demo refuses.
    priority_pending: bool,
    priority_note: String,
    /// Job health scoring (Leap-44) in the health
    /// dialog: two-step health record; demo refuses.
    job_health_pending: bool,
    job_health_note: String,
    /// Restore-point comparison (Leap-45) in the health
    /// dialog: two-step compare record; demo refuses.
    restore_compare_pending: bool,
    restore_compare_note: String,
    /// Notification rules (Leap-46) in the health
    /// dialog: two-step rule record; demo refuses.
    notification_rules_pending: bool,
    notification_rules_note: String,
    catalog_search_pending: bool,
    catalog_search_note: String,
    service_kind_idx: usize,
    service_interval_idx: usize,
    /// Stated zone for the local due lines (Leap-32).
    service_zone_idx: usize,
    /// Semantic hit registry rebuilt each frame (Tab order).
    hits: suite::Hits,
    a11y: SuiteA11y,
    a11y_shared: ui::A11yShared,
    /// Focus to apply after the next registry sync (dialog
    /// open/close, paging past the visible job rows).
    pending_focus: Option<String>,
    locale: BackupLocale,
    editor: Option<EditorState>,
    backup_task: Option<BackupTask>,
    /// Window mode runs backups on a worker thread with
    /// progress/cancel; render + tests stay synchronous.
    async_backup: bool,
}

impl App {
    fn with_jobs_path(kind: ThemeKind, jobs_path: Option<PathBuf>) -> Self {
        Self::with_jobs_path_locale(kind, jobs_path, locale_from_env())
    }

    fn with_jobs_path_locale(
        kind: ThemeKind,
        jobs_path: Option<PathBuf>,
        locale: BackupLocale,
    ) -> Self {
        let mut real = false;
        let mut jobs = demo_views(&locale);
        let mut status = tr(&locale, "status.demo_shown", &[]);
        if let Some(path) = &jobs_path {
            if path.is_file() {
                match load_jobs_file(path) {
                    Ok(loaded) if !loaded.is_empty() => {
                        jobs = loaded.into_iter().map(|j| real_view(j, &locale)).collect();
                        real = true;
                        status = tr(
                            &locale,
                            "status.real_jobs",
                            &[("path", &path.display().to_string())],
                        );
                    }
                    Ok(_) => {
                        status = tr(
                            &locale,
                            "status.jobs_empty",
                            &[("path", &path.display().to_string())],
                        );
                    }
                    Err(e) => {
                        // Fail closed and say so: never silently
                        // fall back as if the file did not exist.
                        status = tr(
                            &locale,
                            "status.jobs_error",
                            &[
                                ("path", &path.display().to_string()),
                                ("error", &e.to_string()),
                            ],
                        );
                    }
                }
            }
        }
        let a11y = SuiteA11y::load();
        Self {
            pal: palette_from(a11y.palette(kind), kind),
            jobs,
            real,
            jobs_path,
            selected: 0,
            job_scroll: 0,
            hover: Point::new(-100.0, -100.0),
            status,
            dialog: false,
            health_dialog: false,
            health_scroll: 0,
            policy: ConflictPolicy::KeepBoth,
            demo_snapshot: None,
            demo_summary: None,
            pending_repair: None,
            bundle_dialog: false,
            bundle_path: String::new(),
            bundle_note: String::new(),
            bundle_pending_import: None,
            manage_dialog: false,
            manage_tab: ManageTab::Keys,
            manage_path: String::new(),
            manage_note: String::new(),
            manage_pending: None,
            manage_retire: false,
            rotate_dialog: false,
            rotate_path: String::new(),
            rotate_note: String::new(),
            rotate_pending: None,
            timeline_dialog: false,
            timeline_file: String::new(),
            shared_dialog: false,
            shared_path: String::new(),
            shared_note: String::new(),
            shared_retire: false,
            shared_pending: None,
            orch_dialog: false,
            orch_parallel: 2,
            orch_run_dependents: false,
            orch_simulate: false,
            orch_pending_run: None,
            orch_note: String::new(),
            service_dialog: false,
            verify_dialog: false,
            verify_demo: false,
            verify_pending_record: false,
            verify_note: String::new(),
            kit_dialog: false,
            kit_demo: false,
            kit_escrow_idx: 0,
            kit_pending_record: false,
            kit_note: String::new(),
            window_dialog: false,
            window_demo: false,
            window_preset_idx: 0,
            window_pending_record: false,
            window_note: String::new(),
            zone_tick_pending: false,
            zone_tick_note: String::new(),
            target_pending: false,
            target_note: String::new(),
            template_pending: false,
            template_note: String::new(),
            set_pending: false,
            set_note: String::new(),
            remap_pending: false,
            remap_note: String::new(),
            deps_pending: false,
            deps_note: String::new(),
            hooks_pending: false,
            hooks_note: String::new(),
            media_pending: false,
            media_note: String::new(),
            audit_pending: false,
            audit_note: String::new(),
            tags_pending: false,
            tags_note: String::new(),
            priority_pending: false,
            priority_note: String::new(),
            job_health_pending: false,
            job_health_note: String::new(),
            restore_compare_pending: false,
            restore_compare_note: String::new(),
            notification_rules_pending: false,
            notification_rules_note: String::new(),
            catalog_search_pending: false,
            catalog_search_note: String::new(),
            service_kind_idx: 0,
            service_interval_idx: 1,
            service_zone_idx: 0,
            hits: suite::Hits::default(),
            a11y,
            a11y_shared: ui::A11yShared::new(),
            pending_focus: None,
            locale,
            editor: None,
            backup_task: None,
            async_backup: false,
        }
    }

    fn selected_job(&self) -> BackupJob {
        self.jobs[self.selected.min(self.jobs.len() - 1)]
            .job
            .clone()
    }

    /// Largest legal first-visible index (last page stays full
    /// when there are more jobs than fit).
    fn max_job_scroll(&self) -> usize {
        self.jobs.len().saturating_sub(JOBS_PER_PAGE)
    }

    fn clamp_job_scroll(&mut self) {
        self.job_scroll = self.job_scroll.min(self.max_job_scroll());
        if !self.jobs.is_empty() {
            self.selected = self.selected.min(self.jobs.len() - 1);
        }
    }

    fn ensure_selected_visible(&mut self) {
        self.clamp_job_scroll();
        if self.selected < self.job_scroll {
            self.job_scroll = self.selected;
        } else if self.selected >= self.job_scroll + JOBS_PER_PAGE {
            self.job_scroll = self.selected + 1 - JOBS_PER_PAGE;
        }
        self.clamp_job_scroll();
    }

    fn select_job(&mut self, index: usize) {
        if self.jobs.is_empty() {
            return;
        }
        self.selected = index.min(self.jobs.len() - 1);
        // A repair plan is bound to its job; changing the
        // selection discards it rather than confirming blind.
        self.pending_repair = None;
        self.bundle_pending_import = None;
        self.manage_pending = None;
        self.ensure_selected_visible();
    }

    fn move_selection(&mut self, delta: isize) {
        if self.jobs.is_empty() {
            return;
        }
        let next = (self.selected as isize + delta).clamp(0, self.jobs.len() as isize - 1) as usize;
        self.select_job(next);
    }

    /// PageUp/PageDown and the Previous/Next buttons: move the
    /// selection a page and align the viewport to that page, so
    /// the visible range is always a whole page where possible.
    fn page_selection(&mut self, pages: isize) {
        if self.jobs.is_empty() {
            return;
        }
        let next = (self.selected as isize + pages * JOBS_PER_PAGE as isize)
            .clamp(0, self.jobs.len() as isize - 1) as usize;
        self.selected = next;
        self.job_scroll = (next / JOBS_PER_PAGE) * JOBS_PER_PAGE;
        self.clamp_job_scroll();
        self.ensure_selected_visible();
    }

    /// Mouse wheel over the job list: scroll the viewport one job
    /// per notch without changing the selection.
    fn scroll_jobs(&mut self, delta_y: f32) {
        if delta_y > 0.0 {
            self.job_scroll = (self.job_scroll + 1).min(self.max_job_scroll());
        } else if delta_y < 0.0 {
            self.job_scroll = self.job_scroll.saturating_sub(1);
        }
    }

    fn refresh_real(&mut self) {
        if !self.real {
            return;
        }
        let selected_id = self.selected_job().id;
        let Some(path) = self.jobs_path.clone() else {
            return;
        };
        if let Ok(loaded) = load_jobs_file(&path) {
            if !loaded.is_empty() {
                let locale = self.locale.clone();
                self.jobs = loaded.into_iter().map(|j| real_view(j, &locale)).collect();
                self.selected = self
                    .jobs
                    .iter()
                    .position(|j| j.job.id == selected_id)
                    .unwrap_or(0);
                self.ensure_selected_visible();
            }
        }
    }

    /// Reload jobs from the jobs file after an editor mutation.
    /// An empty/missing file returns to labeled demo mode.
    fn reload_jobs(&mut self, select_id: Option<&str>) {
        let Some(path) = self.jobs_path.clone() else {
            return;
        };
        match load_jobs_file(&path) {
            Ok(loaded) if !loaded.is_empty() => {
                let locale = self.locale.clone();
                self.jobs = loaded.into_iter().map(|j| real_view(j, &locale)).collect();
                self.real = true;
                self.selected = select_id
                    .and_then(|id| self.jobs.iter().position(|j| j.job.id == id))
                    .unwrap_or(0);
            }
            _ => {
                self.jobs = demo_views(&self.locale.clone());
                self.real = false;
                self.selected = 0;
            }
        }
        self.job_scroll = 0;
        self.ensure_selected_visible();
    }

    fn open_editor_new(&mut self) {
        if self.jobs_path.is_none() {
            self.status = tr(&self.locale, "status.no_jobs_location", &[]);
            return;
        }
        self.editor = Some(EditorState::blank());
        self.pending_focus = Some("editor-field:name".into());
    }

    fn open_editor_edit(&mut self) {
        if !self.real {
            self.status = tr(&self.locale, "status.demo_no_edit", &[]);
            return;
        }
        self.editor = Some(EditorState::from_job(&self.selected_job()));
        self.pending_focus = Some("editor-field:name".into());
    }

    fn save_editor(&mut self) {
        let Some(editor) = &self.editor else { return };
        let Some(path) = self.jobs_path.clone() else {
            return;
        };
        let draft = match editor.to_draft() {
            Ok(d) => d,
            Err(e) => {
                if let Some(editor) = &mut self.editor {
                    editor.error = Some(e);
                }
                return;
            }
        };
        let result = match &draft.editing_id {
            Some(id) => update_job_in_file(&path, id, &draft),
            None => create_job_in_file(&path, &draft),
        };
        match result {
            Ok(job) => {
                self.editor = None;
                self.reload_jobs(Some(&job.id));
                self.status = tr(&self.locale, "status.job_saved", &[("name", &job.name)]);
                self.pending_focus = Some("edit-job".into());
            }
            Err(e) => {
                if let Some(editor) = &mut self.editor {
                    editor.error = Some(e.to_string());
                    editor.confirm_delete = false;
                }
            }
        }
    }

    /// Two-step delete inside the editor: first click arms the
    /// confirmation (note + Confirm label), second executes the
    /// plan-first delete. Snapshot data is never removed.
    fn delete_editor_job(&mut self) {
        let Some(editor) = &mut self.editor else {
            return;
        };
        let Some(id) = editor.editing_id.clone() else {
            return;
        };
        if !editor.confirm_delete {
            editor.confirm_delete = true;
            editor.error = None;
            self.pending_focus = Some("editor-delete".into());
            return;
        }
        let Some(path) = self.jobs_path.clone() else {
            return;
        };
        match plan_delete_job(&path, &id).and_then(|plan| execute_delete_job(&path, &plan)) {
            Ok(removed) => {
                self.editor = None;
                self.reload_jobs(None);
                self.status = tr(
                    &self.locale,
                    "status.job_deleted",
                    &[("name", &removed.name)],
                );
                self.pending_focus = Some("new-job".into());
            }
            Err(e) => {
                if let Some(editor) = &mut self.editor {
                    editor.error = Some(e.to_string());
                    editor.confirm_delete = false;
                }
            }
        }
    }

    fn toggle_selected_enabled(&mut self) {
        if !self.real {
            self.status = tr(&self.locale, "status.demo_no_toggle", &[]);
            return;
        }
        let Some(path) = self.jobs_path.clone() else {
            return;
        };
        let job = self.selected_job();
        match set_job_enabled_in_file(&path, &job.id, !job.enabled) {
            Ok(updated) => {
                let key = if updated.enabled {
                    "status.job_enabled"
                } else {
                    "status.job_disabled"
                };
                self.reload_jobs(Some(&updated.id));
                self.status = tr(&self.locale, key, &[("name", &updated.name)]);
            }
            Err(e) => {
                self.status = tr(
                    &self.locale,
                    "status.update_failed",
                    &[("name", &job.name), ("error", &e.to_string())],
                )
            }
        }
    }

    /// Start a backup on a worker thread with progress/cancel.
    fn start_backup_async(&mut self) {
        if self.backup_task.is_some() {
            return;
        }
        let (job, demo) = if self.real {
            (self.selected_job(), false)
        } else {
            // Demo setup (temp files) stays synchronous; the
            // backup itself runs on the worker.
            self.run_demo_setup();
            (Self::demo_job(), true)
        };
        let (tx, rx) = mpsc::channel::<BackupMsg>();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let worker_job = job.clone();
        std::thread::spawn(move || {
            let mut last_sent = -1.0f64;
            let result = run_backup_with_progress(&worker_job, now_unix(), &mut |p| {
                if worker_cancel.load(Ordering::SeqCst) {
                    return false;
                }
                let fraction = p.fraction();
                if p.phase != BackupPhase::Ingesting
                    || (fraction - last_sent).abs() >= 0.01
                    || p.files_done % 25 == 0
                {
                    last_sent = fraction;
                    let _ = tx.send(BackupMsg::Progress(p.clone()));
                }
                true
            });
            let _ = tx.send(BackupMsg::Done(result.map_err(|e| e.to_string())));
        });
        self.status = tr(&self.locale, "status.backing_up", &[("name", &job.name)]);
        self.backup_task = Some(BackupTask {
            rx,
            cancel,
            progress: BackupProgress {
                phase: BackupPhase::Scanning,
                files_done: 0,
                files_total: 0,
                bytes_done: 0,
                bytes_total: 0,
                current: String::new(),
            },
            job_name: job.name.clone(),
            demo,
        });
    }

    /// Drain worker messages; returns true when state changed.
    fn poll_backup_task(&mut self) -> bool {
        let Some(task) = &mut self.backup_task else {
            return false;
        };
        let mut changed = false;
        let mut done: Option<std::result::Result<RunReport, String>> = None;
        loop {
            match task.rx.try_recv() {
                Ok(BackupMsg::Progress(p)) => {
                    task.progress = p;
                    changed = true;
                }
                Ok(BackupMsg::Done(result)) => {
                    done = Some(result);
                    changed = true;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    done = Some(Err("backup worker stopped unexpectedly".into()));
                    changed = true;
                    break;
                }
            }
        }
        let Some(result) = done else { return changed };
        let task = self.backup_task.take().unwrap();
        match result {
            Ok(report) => {
                if task.demo {
                    self.status = tr(
                        &self.locale,
                        "status.demo_snapshot_done",
                        &[
                            ("id", &report.snapshot_id),
                            ("copied", &report.copied_files.to_string()),
                            ("deduped", &report.fully_deduped_files.to_string()),
                            ("empty", &report.empty_dirs.to_string()),
                            ("links", &report.symlinks.to_string()),
                            ("diff", &report.diff.summary()),
                            ("compression", &compression_suffix(&self.locale, &report)),
                        ],
                    );
                    self.demo_summary = Some(format!(
                        "{} - {} files, {}",
                        report.snapshot_id,
                        report.manifest.files.len(),
                        human_bytes(report.manifest.total_bytes())
                    ));
                    self.demo_snapshot = Some(report.snapshot_dir);
                } else {
                    self.status = tr(
                        &self.locale,
                        "status.snapshot_done",
                        &[
                            ("id", &report.snapshot_id),
                            ("name", &task.job_name),
                            ("copied", &report.copied_files.to_string()),
                            ("deduped", &report.fully_deduped_files.to_string()),
                            ("empty", &report.empty_dirs.to_string()),
                            ("links", &report.symlinks.to_string()),
                            ("diff", &report.diff.summary()),
                            ("compression", &compression_suffix(&self.locale, &report)),
                        ],
                    ) + &signed_suffix(&report);
                    self.refresh_real();
                }
            }
            Err(e) if e.contains("cancelled") => {
                self.status = tr(
                    &self.locale,
                    "status.backup_cancelled",
                    &[("name", &task.job_name)],
                );
            }
            Err(e) => {
                self.status = tr(
                    &self.locale,
                    "status.backup_failed",
                    &[("name", &task.job_name), ("error", &e)],
                );
            }
        }
        changed
    }

    /// Latest snapshot dir for the selected job (real mode) or
    /// the demo snapshot (demo mode).
    fn active_snapshot(&self) -> Option<PathBuf> {
        if self.real {
            list_snapshots(&self.selected_job())
                .last()
                .map(|s| s.dir.clone())
        } else {
            self.demo_snapshot.clone()
        }
    }

    fn restore_target(&self) -> PathBuf {
        if self.real {
            let job = self.selected_job();
            job.destination.join(format!("{}-restore", job.id))
        } else {
            Self::demo_root().join("restore")
        }
    }

    fn policy_label(&self, policy: ConflictPolicy) -> String {
        tr(
            &self.locale,
            match policy {
                ConflictPolicy::SkipExisting => "policy.skip",
                ConflictPolicy::KeepBoth => "policy.keep_both",
                ConflictPolicy::FailOnConflict => "policy.fail",
                ConflictPolicy::Overwrite => "policy.overwrite",
                ConflictPolicy::KeepNewer => "policy.keep_newer",
            },
            &[],
        )
    }

    fn theme_name(kind: ThemeKind) -> &'static str {
        match kind {
            ThemeKind::Light => "light",
            ThemeKind::Dark => "dark",
            ThemeKind::Glass => "glass",
        }
    }

    /// Register every control with name/role/state in Tab order.
    /// Dialogs are modal: only their own controls register, over
    /// a disabled Dialog node for the dialog surface itself.
    fn register_hits(&mut self, w: f32, h: f32) {
        self.hits.clear();
        if self.editor.is_some() {
            let d = editor_dialog_rect(w, h);
            let editor = self.editor.as_ref().unwrap();
            let title_key = if editor.editing_id.is_some() {
                "editor.edit_title"
            } else {
                "editor.new_title"
            };
            self.hits.push_semantic(
                d,
                "editor-dialog",
                HitMeta::button(tr(&self.locale, title_key, &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            let values: Vec<(&str, &String)> = vec![
                ("editor-field:name", &editor.name),
                ("editor-field:sources", &editor.sources),
                ("editor-field:destination", &editor.destination),
                ("editor-field:excludes", &editor.excludes),
                ("editor-field:schedule", &editor.schedule),
                ("editor-field:retention", &editor.retention),
                ("editor-field:orchestration", &editor.orchestration),
                ("editor-field:signing-key", &editor.signing_key_file),
            ];
            for (id, label_key, _hint, rect) in editor_fields(w, h) {
                let value = values
                    .iter()
                    .find(|(vid, _)| *vid == id)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                self.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(format!("{}: {}", tr(&self.locale, label_key, &[]), value))
                        .role(ui::Role::TextField),
                );
            }
            self.hits.push_semantic(
                editor_cycle_rect(w, h),
                "editor-schedule-cycle",
                HitMeta::button(tr(&self.locale, "editor.cycle", &[])),
            );
            self.hits.push_semantic(
                editor_enabled_rect(w, h),
                "editor-enabled",
                HitMeta::button(tr(&self.locale, "editor.enabled", &[]))
                    .role(ui::Role::CheckBox)
                    .checked(editor.enabled),
            );
            if let Some(error) = &editor.error {
                self.hits.push_semantic(
                    Rect::new(d.x() + 24.0, d.bottom() - 96.0, d.width() - 48.0, 32.0),
                    "editor-error",
                    HitMeta::button(tr(&self.locale, "editor.error", &[("error", error)]))
                        .role(ui::Role::Label)
                        .disabled(true),
                );
            }
            let (delete_btn, cancel_btn, save_btn) = editor_button_rects(w, h);
            if editor.editing_id.is_some() {
                let label = if editor.confirm_delete {
                    tr(&self.locale, "editor.confirm_delete", &[])
                } else {
                    tr(&self.locale, "editor.delete", &[])
                };
                self.hits
                    .push_semantic(delete_btn, "editor-delete", HitMeta::button(label));
            }
            self.hits.push_semantic(
                cancel_btn,
                "editor-cancel",
                HitMeta::button(tr(&self.locale, "action.cancel", &[])).shortcut("Esc"),
            );
            self.hits.push_semantic(
                save_btn,
                "editor-save",
                HitMeta::button(tr(&self.locale, "action.save", &[])),
            );
            return;
        }
        if self.manage_dialog {
            let d = manage_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "manage-dialog",
                HitMeta::button(tr(&self.locale, "a11y.manage_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            for (i, (tab, key)) in [
                (ManageTab::Keys, "manage.tab_keys"),
                (ManageTab::Shared, "manage.tab_shared"),
                (ManageTab::Orchestration, "manage.tab_orch"),
            ]
            .iter()
            .enumerate()
            {
                self.hits.push_semantic(
                    manage_tab_rects(d)[i],
                    format!(
                        "manage-tab:{}",
                        match tab {
                            ManageTab::Keys => "keys",
                            ManageTab::Shared => "shared",
                            ManageTab::Orchestration => "orch",
                        }
                    ),
                    HitMeta::button(tr(&self.locale, key, &[]))
                        .role(ui::Role::RadioButton)
                        .group(tr(&self.locale, "dialog.manage_title", &[]))
                        .selected(self.manage_tab == *tab)
                        .checked(self.manage_tab == *tab),
                );
            }
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 104.0, d.width() - 48.0, 64.0),
                "manage-summary",
                HitMeta::button(self.manage_summary())
                    .role(ui::Role::Label)
                    .disabled(true),
            );
            if self.manage_tab != ManageTab::Orchestration {
                self.hits.push_semantic(
                    manage_field_rect(d),
                    "manage-path",
                    HitMeta::button(format!(
                        "{}: {}",
                        tr(
                            &self.locale,
                            if self.manage_tab == ManageTab::Keys {
                                "manage.path_key"
                            } else {
                                "manage.path_shared"
                            },
                            &[]
                        ),
                        self.manage_path
                    ))
                    .role(ui::Role::TextField),
                );
            }
            if !self.manage_note.is_empty() {
                self.hits.push_semantic(
                    Rect::new(d.x() + 24.0, d.y() + 268.0, d.width() - 48.0, 150.0),
                    "manage-note",
                    HitMeta::button(self.manage_note.clone())
                        .role(ui::Role::Label)
                        .disabled(true),
                );
            }
            let rects = manage_button_rects(d);
            for (i, label) in self.manage_action_labels().iter().enumerate() {
                let meta = HitMeta::button(label.clone());
                let meta = if self.manage_tab == ManageTab::Shared && i == 2 {
                    meta.role(ui::Role::CheckBox).checked(self.manage_retire)
                } else {
                    meta
                };
                self.hits
                    .push_semantic(rects[i], format!("manage-action:{i}"), meta);
            }
            self.hits.push_semantic(
                rects[3],
                "manage-close",
                HitMeta::button(tr(&self.locale, "action.close", &[])).shortcut("Esc"),
            );
            return;
        }
        if self.bundle_dialog {
            let d = bundle_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "bundle-dialog",
                HitMeta::button(tr(&self.locale, "a11y.bundle_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 64.0),
                "bundle-summary",
                HitMeta::button(format!(
                    "{} {}",
                    self.bundle_snapshot_line(),
                    tr(&self.locale, "bundle.trust_note", &[])
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            self.hits.push_semantic(
                bundle_field_rect(d),
                "bundle-path",
                HitMeta::button(format!(
                    "{}: {}",
                    tr(&self.locale, "bundle.path_label", &[]),
                    self.bundle_path
                ))
                .role(ui::Role::TextField),
            );
            if !self.bundle_note.is_empty() {
                self.hits.push_semantic(
                    Rect::new(d.x() + 24.0, d.y() + 220.0, d.width() - 48.0, 96.0),
                    "bundle-note",
                    HitMeta::button(self.bundle_note.clone())
                        .role(ui::Role::Label)
                        .disabled(true),
                );
            }
            let rects = bundle_button_rects(d);
            let import_key = if self.bundle_pending_import.is_some() {
                "bundle.confirm_import"
            } else {
                "bundle.import_plan"
            };
            for (rect, id, key) in [
                (rects[0], "bundle-export", "bundle.export"),
                (rects[1], "bundle-inspect", "bundle.inspect"),
                (rects[2], "bundle-import", import_key),
                (rects[3], "bundle-close", "action.close"),
            ] {
                let meta = HitMeta::button(tr(&self.locale, key, &[]));
                let meta = if id == "bundle-close" {
                    meta.shortcut("Esc")
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.rotate_dialog {
            let d = bundle_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "rotate-dialog",
                HitMeta::button(tr(&self.locale, "a11y.rotate_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 64.0),
                "rotate-summary",
                HitMeta::button(format!(
                    "{} {}",
                    self.rotate_job_line(),
                    tr(&self.locale, "rotate.note", &[])
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            self.hits.push_semantic(
                bundle_field_rect(d),
                "rotate-path",
                HitMeta::button(format!(
                    "{}: {}",
                    tr(&self.locale, "rotate.seed_label", &[]),
                    self.rotate_path
                ))
                .role(ui::Role::TextField),
            );
            if !self.rotate_note.is_empty() {
                self.hits.push_semantic(
                    Rect::new(d.x() + 24.0, d.y() + 220.0, d.width() - 48.0, 96.0),
                    "rotate-note",
                    HitMeta::button(self.rotate_note.clone())
                        .role(ui::Role::Label)
                        .disabled(true),
                );
            }
            let rects = bundle_button_rects(d);
            for (rect, id, label) in [
                (rects[0], "rotate-generate", "Generate new seed".to_string()),
                (
                    rects[1],
                    "rotate-plan",
                    tr(&self.locale, "rotate.plan", &[]),
                ),
                (
                    rects[2],
                    "rotate-confirm",
                    tr(&self.locale, "rotate.confirm", &[]),
                ),
                (
                    rects[3],
                    "rotate-close",
                    tr(&self.locale, "action.close", &[]),
                ),
            ] {
                let meta = HitMeta::button(label);
                let meta = if id == "rotate-close" {
                    meta.shortcut("Esc")
                } else if id == "rotate-confirm" && self.rotate_pending.is_none() {
                    meta.disabled(true)
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.timeline_dialog {
            let d = timeline_dialog_rect(self, w, h);
            self.hits.push_semantic(
                d,
                "timeline-dialog",
                HitMeta::button(tr(&self.locale, "a11y.timeline_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            let summary = self.timeline_lines().join("; ");
            self.hits.push_semantic(
                Rect::new(
                    d.x() + 24.0,
                    d.y() + 56.0,
                    d.width() - 48.0,
                    (d.height() - 430.0).max(24.0),
                ),
                "timeline-summary",
                HitMeta::button(tr(
                    &self.locale,
                    "a11y.timeline_summary",
                    &[("summary", &summary)],
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            self.hits.push_semantic(
                timeline_field_rect(d),
                "timeline-file",
                HitMeta::button(format!(
                    "{}: {}",
                    tr(&self.locale, "timeline.file_label", &[]),
                    self.timeline_file
                ))
                .role(ui::Role::TextField),
            );
            let (candidates, _total) = self.timeline_candidates();
            for (i, rect) in timeline_picker_rects(d, candidates.len())
                .into_iter()
                .enumerate()
            {
                let path = &candidates[i];
                self.hits.push_semantic(
                    rect,
                    format!("timeline-pick:{i}"),
                    HitMeta::button(tr(&self.locale, "a11y.timeline_pick", &[("path", path)]))
                        .role(ui::Role::ListItem)
                        .group(tr(&self.locale, "timeline.pick_label", &[]))
                        .selected(path == self.timeline_file.trim()),
                );
            }
            let (refresh, close) = timeline_button_rects(d);
            self.hits.push_semantic(
                refresh,
                "timeline-refresh",
                HitMeta::button(tr(&self.locale, "timeline.refresh", &[])),
            );
            self.hits.push_semantic(
                close,
                "timeline-close",
                HitMeta::button(tr(&self.locale, "a11y.close_timeline", &[])).shortcut("Esc"),
            );
            return;
        }
        if self.orch_dialog {
            let d = orch_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "orch-dialog",
                HitMeta::button(tr(&self.locale, "a11y.orch_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 250.0),
                "orch-summary",
                HitMeta::button(self.orch_lines().join("; "))
                    .role(ui::Role::Label)
                    .disabled(true),
            );
            let rects = orch_button_rects(d);
            let run_key = if self.orch_pending_run.is_some() {
                "orch.run_confirm"
            } else {
                "orch.run"
            };
            for (rect, id, label) in [
                (
                    rects[0],
                    "orch-parallel",
                    tr(
                        &self.locale,
                        "orch.parallel",
                        &[("count", &self.orch_parallel.to_string())],
                    ),
                ),
                (
                    rects[1],
                    "orch-failure",
                    tr(
                        &self.locale,
                        if self.orch_run_dependents {
                            "orch.failure_run"
                        } else {
                            "orch.failure_skip"
                        },
                        &[],
                    ),
                ),
                (
                    rects[2],
                    "orch-simulate",
                    tr(&self.locale, "orch.simulate", &[]),
                ),
                (rects[3], "orch-run", tr(&self.locale, run_key, &[])),
                (
                    rects[4],
                    "orch-close",
                    tr(&self.locale, "action.close", &[]),
                ),
            ] {
                let meta = HitMeta::button(label);
                let meta = if id == "orch-close" {
                    meta.shortcut("Esc")
                } else if id == "orch-simulate" {
                    meta.role(ui::Role::CheckBox).checked(self.orch_simulate)
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.verify_dialog {
            let d = service_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "verify-dialog",
                HitMeta::button(tr(&self.locale, "a11y.verify_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "verify-summary",
                HitMeta::button(self.verify_lines().join("; "))
                    .role(ui::Role::Label)
                    .disabled(true),
            );
            let rects = verify_button_rects(d);
            for (rect, id, label) in [
                (
                    rects[0],
                    "verify-cycle",
                    tr(
                        &self.locale,
                        "verify.cycle",
                        &[("schedule", &self.verify_schedule_label())],
                    ),
                ),
                (
                    rects[1],
                    "verify-record",
                    tr(
                        &self.locale,
                        if self.verify_pending_record {
                            "verify.record_confirm"
                        } else {
                            "verify.record"
                        },
                        &[],
                    ),
                ),
                (
                    rects[2],
                    "verify-close",
                    tr(&self.locale, "action.close", &[]),
                ),
            ] {
                let meta = HitMeta::button(label);
                let meta = if id == "verify-close" {
                    meta.shortcut("Esc")
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.kit_dialog {
            let d = service_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "kit-dialog",
                HitMeta::button(tr(&self.locale, "a11y.kit_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "kit-summary",
                HitMeta::button(self.kit_lines().join("; "))
                    .role(ui::Role::Label)
                    .disabled(true),
            );
            let rects = verify_button_rects(d);
            for (rect, id, label) in [
                (
                    rects[0],
                    "kit-escrow",
                    tr(
                        &self.locale,
                        "kit.escrow",
                        &[("escrow", self.kit_escrow().token())],
                    ),
                ),
                (
                    rects[1],
                    "kit-record",
                    tr(
                        &self.locale,
                        if self.kit_pending_record {
                            "kit.record_confirm"
                        } else {
                            "kit.record"
                        },
                        &[],
                    ),
                ),
                (rects[2], "kit-close", tr(&self.locale, "action.close", &[])),
            ] {
                let meta = HitMeta::button(label);
                let meta = if id == "kit-close" {
                    meta.shortcut("Esc")
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.window_dialog {
            let d = service_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "window-dialog",
                HitMeta::button(tr(&self.locale, "a11y.window_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "window-summary",
                HitMeta::button(self.window_lines().join("; "))
                    .role(ui::Role::Label)
                    .disabled(true),
            );
            let rects = verify_button_rects(d);
            for (rect, id, label) in [
                (
                    rects[0],
                    "window-cycle",
                    tr(
                        &self.locale,
                        "window.cycle",
                        &[("preset", self.window_preset_label())],
                    ),
                ),
                (
                    rects[1],
                    "window-record",
                    tr(
                        &self.locale,
                        if self.window_pending_record {
                            "window.record_confirm"
                        } else {
                            "window.record"
                        },
                        &[],
                    ),
                ),
                (
                    rects[2],
                    "window-close",
                    tr(&self.locale, "action.close", &[]),
                ),
            ] {
                let meta = HitMeta::button(label);
                let meta = if id == "window-close" {
                    meta.shortcut("Esc")
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.service_dialog {
            let d = service_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "service-dialog",
                HitMeta::button(tr(&self.locale, "a11y.service_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "service-summary",
                HitMeta::button(self.service_lines().join("; "))
                    .role(ui::Role::Label)
                    .disabled(true),
            );
            let rects = service_button_rects(d);
            for (rect, id, label) in [
                (
                    rects[0],
                    "service-kind",
                    tr(
                        &self.locale,
                        "service.kind",
                        &[("kind", self.service_kind().label())],
                    ),
                ),
                (
                    rects[1],
                    "service-interval",
                    tr(
                        &self.locale,
                        "service.interval",
                        &[("secs", &self.service_interval().to_string())],
                    ),
                ),
                (
                    rects[2],
                    "service-zone",
                    tr(
                        &self.locale,
                        "service.zone",
                        &[("zone", self.service_zone_short())],
                    ),
                ),
                (
                    rects[3],
                    "service-zone-run",
                    tr(&self.locale, "service.zone_run", &[]),
                ),
                (
                    rects[4],
                    "service-close",
                    tr(&self.locale, "action.close", &[]),
                ),
            ] {
                let meta = HitMeta::button(label);
                let meta = if id == "service-close" {
                    meta.shortcut("Esc")
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.shared_dialog {
            let d = shared_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "shared-dialog",
                HitMeta::button(tr(&self.locale, "a11y.shared_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 84.0),
                "shared-summary",
                HitMeta::button(format!(
                    "{} {}",
                    self.shared_jobs_line(),
                    tr(&self.locale, "shared.note", &[])
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            self.hits.push_semantic(
                shared_field_rect(d),
                "shared-path",
                HitMeta::button(format!(
                    "{}: {}",
                    tr(&self.locale, "shared.path_label", &[]),
                    self.shared_path
                ))
                .role(ui::Role::TextField),
            );
            self.hits.push_semantic(
                shared_retire_rect(d),
                "shared-retire",
                HitMeta::button(tr(&self.locale, "shared.retire", &[]))
                    .role(ui::Role::CheckBox)
                    .checked(self.shared_retire),
            );
            if !self.shared_note.is_empty() {
                self.hits.push_semantic(
                    Rect::new(d.x() + 24.0, d.y() + 262.0, d.width() - 48.0, 76.0),
                    "shared-note",
                    HitMeta::button(self.shared_note.clone())
                        .role(ui::Role::Label)
                        .disabled(true),
                );
            }
            let rects = shared_button_rects(d);
            let (plan_key, gc_key) = match &self.shared_pending {
                Some(SharedPending::Migrate { .. }) => ("shared.confirm", "shared.gc_plan"),
                Some(SharedPending::Gc { .. }) => ("shared.plan", "shared.gc_confirm"),
                None => ("shared.plan", "shared.gc_plan"),
            };
            for (rect, id, key) in [
                (rects[0], "shared-plan", plan_key),
                (rects[1], "shared-gc", gc_key),
                (rects[2], "shared-close", "action.close"),
            ] {
                let meta = HitMeta::button(tr(&self.locale, key, &[]));
                let meta = if id == "shared-close" {
                    meta.shortcut("Esc")
                } else {
                    meta
                };
                self.hits.push_semantic(rect, id, meta);
            }
            return;
        }
        if self.health_dialog {
            let d = health_dialog_rect(self, w, h);
            self.hits.push_semantic(
                d,
                "health-dialog",
                HitMeta::button(tr(&self.locale, "a11y.health_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            let summary = self.health_lines().join("; ");
            self.hits.push_semantic(
                Rect::new(
                    d.x() + 24.0,
                    d.y() + 56.0,
                    d.width() - 48.0,
                    (d.height() - 120.0).max(24.0),
                ),
                "health-summary",
                HitMeta::button(tr(
                    &self.locale,
                    "a11y.health_summary",
                    &[("summary", &summary)],
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            self.hits.push_semantic(
                health_target_rect(d),
                "health-target-check",
                HitMeta::button(tr(&self.locale, "health.target_check", &[])),
            );
            self.hits.push_semantic(
                health_template_rect(d),
                "health-template-clone",
                HitMeta::button(tr(&self.locale, "health.template_clone", &[])),
            );
            self.hits.push_semantic(
                health_set_rect(d),
                "health-set-export",
                HitMeta::button(tr(&self.locale, "health.set_export", &[])),
            );
            self.hits.push_semantic(
                health_remap_rect(d),
                "health-remap-record",
                HitMeta::button(tr(&self.locale, "health.remap_record", &[])),
            );
            self.hits.push_semantic(
                health_deps_rect(d),
                "health-deps-record",
                HitMeta::button(tr(&self.locale, "health.deps_record", &[])),
            );
            self.hits.push_semantic(
                health_hooks_rect(d),
                "health-hooks-record",
                HitMeta::button(tr(&self.locale, "health.hooks_record", &[])),
            );
            self.hits.push_semantic(
                health_media_rect(d),
                "health-media-record",
                HitMeta::button(tr(&self.locale, "health.media_record", &[])),
            );
            self.hits.push_semantic(
                health_audit_rect(d),
                "health-audit-record",
                HitMeta::button(tr(&self.locale, "health.audit_record", &[])),
            );
            self.hits.push_semantic(
                health_tags_rect(d),
                "health-tags-record",
                HitMeta::button(tr(&self.locale, "health.tags_record", &[])),
            );
            self.hits.push_semantic(
                health_priority_rect(d),
                "health-priority-record",
                HitMeta::button(tr(&self.locale, "health.priority_record", &[])),
            );
            self.hits.push_semantic(
                health_job_health_rect(d),
                "health-job-health-record",
                HitMeta::button(tr(&self.locale, "health.job_health_record", &[])),
            );
            self.hits.push_semantic(
                health_restore_compare_rect(d),
                "health-restore-compare-record",
                HitMeta::button(tr(&self.locale, "health.restore_compare_record", &[])),
            );
            self.hits.push_semantic(
                health_notification_rules_rect(d),
                "health-notification-rules-record",
                HitMeta::button(tr(&self.locale, "health.notification_rules_record", &[])),
            );
            self.hits.push_semantic(
                health_catalog_search_rect(d),
                "health-catalog-search-record",
                HitMeta::button(tr(&self.locale, "health.catalog_search_record", &[])),
            );
            self.hits.push_semantic(
                health_close_rect(d),
                "health-close",
                HitMeta::button(tr(&self.locale, "a11y.close_health", &[])).shortcut("Esc"),
            );
            return;
        }
        if self.dialog {
            let d = dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "restore-dialog",
                HitMeta::button(tr(&self.locale, "a11y.restore_dialog", &[]))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            for (i, policy) in POLICIES.iter().enumerate() {
                self.hits.push_semantic(
                    policy_rows(w, h)[i],
                    format!("policy:{i}"),
                    HitMeta::button(self.policy_label(*policy))
                        .role(ui::Role::RadioButton)
                        .group(tr(&self.locale, "a11y.conflict_group", &[]))
                        .selected(*policy == self.policy)
                        .checked(*policy == self.policy),
                );
            }
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 292.0, d.width() - 48.0, 52.0),
                "restore-summary",
                HitMeta::button(tr(
                    &self.locale,
                    "a11y.restore_summary",
                    &[("summary", &self.restore_plan_summary())],
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let (execute, close) = restore_dialog_buttons(w, h);
            self.hits.push_semantic(
                execute,
                "restore-execute",
                HitMeta::button(tr(
                    &self.locale,
                    if self.real {
                        "dialog.restore_folder"
                    } else {
                        "dialog.restore_temp"
                    },
                    &[],
                )),
            );
            self.hits.push_semantic(
                close,
                "restore-close",
                HitMeta::button(tr(&self.locale, "a11y.close_restore", &[])).shortcut("Esc"),
            );
            return;
        }
        let l = layout(w, h, self.jobs.len(), self.job_scroll);
        for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
            .iter()
            .enumerate()
        {
            let label = tr(
                &self.locale,
                match kind {
                    ThemeKind::Light => "a11y.theme_light",
                    ThemeKind::Dark => "a11y.theme_dark",
                    ThemeKind::Glass => "a11y.theme_glass",
                },
                &[],
            );
            self.hits.push_semantic(
                l.theme_btns[i],
                format!("theme:{}", Self::theme_name(*kind)),
                HitMeta::button(label)
                    .role(ui::Role::RadioButton)
                    .group(tr(&self.locale, "a11y.theme_group", &[]))
                    .selected(self.pal.kind == *kind)
                    .checked(self.pal.kind == *kind),
            );
        }
        self.hits.push_semantic(
            l.run_btn,
            "run-backup",
            HitMeta::button(tr(
                &self.locale,
                if self.real {
                    "action.backup_now"
                } else {
                    "action.run_demo"
                },
                &[],
            ))
            .access_key('b'),
        );
        for (slot, row) in l.job_rows.iter().enumerate() {
            let i = self.job_scroll + slot;
            let view = &self.jobs[i];
            self.hits.push_semantic(
                *row,
                format!("job:{i}"),
                HitMeta::button(tr(
                    &self.locale,
                    "a11y.job_row",
                    &[
                        ("name", &view.job.name),
                        ("status", &view.status),
                        ("schedule", &view.job.schedule.label()),
                        ("last", &view.last_run),
                        ("snapshot", &view.last_snapshot),
                        ("files", &view.files.to_string()),
                        ("size", &human_bytes(view.size_bytes)),
                    ],
                ))
                .role(ui::Role::ListItem)
                .group(tr(&self.locale, "a11y.jobs_group", &[]))
                .selected(i == self.selected),
            );
        }
        self.hits.push_semantic(
            l.prev_jobs_btn,
            "jobs-prev",
            HitMeta::button(tr(&self.locale, "a11y.prev_page", &[]))
                .access_key('p')
                .disabled(self.job_scroll == 0),
        );
        self.hits.push_semantic(
            l.next_jobs_btn,
            "jobs-next",
            HitMeta::button(tr(&self.locale, "a11y.next_page", &[]))
                .access_key('n')
                .disabled(self.job_scroll >= self.max_job_scroll()),
        );
        if let Some(view) = self.jobs.get(self.selected) {
            self.hits.push_semantic(
                l.detail,
                "job-detail",
                HitMeta::button(tr(
                    &self.locale,
                    "a11y.selected_job",
                    &[
                        ("name", &view.job.name),
                        ("status", &view.status),
                        (
                            "sources",
                            &view
                                .job
                                .sources
                                .iter()
                                .map(|s| s.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                        ("destination", &view.job.destination.display().to_string()),
                        ("schedule", &view.job.schedule.label()),
                        ("retention", &view.job.retention.label()),
                        ("snapshot", &view.last_snapshot),
                        ("files", &view.files.to_string()),
                        ("size", &human_bytes(view.size_bytes)),
                        ("drill", &view.drill),
                    ],
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
        }
        self.hits.push_semantic(
            l.backup_btn,
            "backup-now",
            HitMeta::button(tr(
                &self.locale,
                if self.real {
                    "a11y.backup_selected"
                } else {
                    "action.backup_demo"
                },
                &[],
            )),
        );
        self.hits.push_semantic(
            l.verify_btn,
            "verify",
            HitMeta::button(tr(&self.locale, "action.verify", &[])).access_key('v'),
        );
        self.hits.push_semantic(
            l.restore_btn,
            "restore-open",
            HitMeta::button(tr(&self.locale, "action.restore_plan", &[])).access_key('r'),
        );
        self.hits.push_semantic(
            l.health_btn,
            "health-open",
            HitMeta::button(tr(&self.locale, "a11y.health", &[]))
                .access_key('h')
                .shortcut("H"),
        );
        self.hits.push_semantic(
            l.bundle_btn,
            "bundle-open",
            HitMeta::button(tr(&self.locale, "action.bundle", &[])).access_key('u'),
        );
        self.hits.push_semantic(
            l.rotate_btn,
            "rotate-open",
            HitMeta::button(tr(&self.locale, "action.rotate_key", &[])).access_key('k'),
        );
        self.hits.push_semantic(
            l.timeline_btn,
            "timeline-open",
            HitMeta::button(tr(&self.locale, "action.timeline", &[])).access_key('t'),
        );
        self.hits.push_semantic(
            l.shared_btn,
            "shared-open",
            HitMeta::button(tr(&self.locale, "action.shared_store", &[])).access_key('s'),
        );
        self.hits.push_semantic(
            l.orch_btn,
            "orch-open",
            HitMeta::button(tr(&self.locale, "action.orchestration", &[])).access_key('o'),
        );
        self.hits.push_semantic(
            l.verify_sched_btn,
            "verify-open",
            HitMeta::button(tr(&self.locale, "action.verify_schedule", &[])),
        );
        self.hits.push_semantic(
            l.kit_btn,
            "kit-open",
            HitMeta::button(tr(&self.locale, "action.recovery_kit", &[])),
        );
        self.hits.push_semantic(
            l.window_btn,
            "window-open",
            HitMeta::button(tr(&self.locale, "action.transfer_window", &[])),
        );
        self.hits.push_semantic(
            l.service_btn,
            "service-open",
            HitMeta::button(tr(&self.locale, "action.service", &[])).access_key('p'),
        );
        self.hits.push_semantic(
            l.new_job_btn,
            "new-job",
            HitMeta::button(tr(&self.locale, "action.new_job", &[])).access_key('j'),
        );
        self.hits.push_semantic(
            l.edit_job_btn,
            "edit-job",
            HitMeta::button(tr(&self.locale, "action.edit_job", &[]))
                .access_key('e')
                .disabled(!self.real),
        );
        let toggle_key = if self
            .jobs
            .get(self.selected)
            .map(|v| v.job.enabled)
            .unwrap_or(true)
        {
            "action.disable_job"
        } else {
            "action.enable_job"
        };
        self.hits.push_semantic(
            l.toggle_job_btn,
            "toggle-job",
            HitMeta::button(tr(&self.locale, toggle_key, &[])).disabled(!self.real),
        );
        self.hits.push_semantic(
            l.repair_btn,
            "repair",
            HitMeta::button(tr(
                &self.locale,
                if self.pending_repair.is_some() {
                    "action.repair_confirm"
                } else {
                    "action.repair"
                },
                &[],
            ))
            .access_key('x'),
        );
        self.hits.push_semantic(
            l.manage_btn,
            "manage-open",
            HitMeta::button(tr(&self.locale, "action.manage", &[])).access_key('m'),
        );
        if self.backup_task.is_some() {
            let progress = &self.backup_task.as_ref().unwrap().progress;
            self.hits.push_semantic(
                Rect::new(24.0, h - 44.0, (w - 220.0).max(80.0), 32.0),
                "backup-progress",
                HitMeta::button(tr(
                    &self.locale,
                    "a11y.progress",
                    &[
                        (
                            "percent",
                            &((progress.fraction() * 100.0).round() as i64).to_string(),
                        ),
                        ("done", &progress.files_done.to_string()),
                        ("total", &progress.files_total.to_string()),
                    ],
                ))
                .role(ui::Role::ProgressBar)
                .disabled(true),
            );
            self.hits.push_semantic(
                cancel_backup_rect(w, h),
                "cancel-backup",
                HitMeta::button(tr(&self.locale, "action.cancel_backup", &[])),
            );
        }
        self.hits.push_semantic(
            Rect::new(24.0, h - 36.0, (w - 360.0).max(80.0), 28.0),
            "status",
            HitMeta::button(tr(&self.locale, "a11y.status", &[("status", &self.status)]))
                .role(ui::Role::StatusBar)
                .disabled(true),
        );
    }

    fn sync_a11y(&mut self, w: f32, h: f32) {
        self.register_hits(w, h);
        self.a11y.sync_hits(&self.hits);
        if let Some(id) = self.pending_focus.take() {
            self.a11y.focus(&id);
        }
    }

    fn hit_disabled(&self, id: &str) -> bool {
        self.hits
            .entries()
            .find(|(_, hit_id, _)| *hit_id == id)
            .map(|(_, _, meta)| meta.disabled)
            .unwrap_or(true)
    }

    /// Registered-and-disabled (unknown ids are not refused here:
    /// a dialog opened since the last draw has no hits yet, and
    /// Escape must still close it).
    fn hit_registered_disabled(&self, id: &str) -> bool {
        self.hits
            .entries()
            .any(|(_, hit_id, meta)| hit_id == id && meta.disabled)
    }

    /// Single activation path for pointer, keyboard and AT.
    fn activate(&mut self, id: &str) {
        if self.hit_registered_disabled(id) {
            return;
        }
        match id {
            "new-job" => self.open_editor_new(),
            "edit-job" => self.open_editor_edit(),
            "toggle-job" => self.toggle_selected_enabled(),
            "editor-save" => self.save_editor(),
            "editor-cancel" => {
                self.editor = None;
                self.pending_focus = Some("edit-job".into());
            }
            "editor-delete" => self.delete_editor_job(),
            "editor-enabled" => {
                if let Some(editor) = &mut self.editor {
                    editor.enabled = !editor.enabled;
                }
            }
            "editor-schedule-cycle" => {
                if let Some(editor) = &mut self.editor {
                    let current = parse_schedule_text(&editor.schedule).unwrap_or(Schedule::Manual);
                    editor.schedule = schedule_text(cycle_schedule(current));
                    editor.error = None;
                }
            }
            "cancel-backup" => {
                if let Some(task) = &self.backup_task {
                    task.cancel.store(true, Ordering::SeqCst);
                    self.status = tr(&self.locale, "status.cancelling", &[]);
                }
            }
            "run-backup" | "backup-now" => self.run_backup_action(),
            "verify" => self.verify_action(),
            "repair" => self.repair_action(),
            "restore-open" => {
                self.dialog = true;
                let i = POLICIES.iter().position(|p| *p == self.policy).unwrap_or(0);
                self.pending_focus = Some(format!("policy:{i}"));
            }
            "health-open" => {
                self.health_dialog = true;
                self.health_scroll = 0;
                self.status = tr(&self.locale, "status.health_open", &[]);
                self.pending_focus = Some("health-close".into());
            }
            "jobs-prev" => self.page_selection(-1),
            "jobs-next" => self.page_selection(1),
            "restore-execute" => {
                self.execute_restore_action();
                if !self.dialog {
                    self.pending_focus = Some("restore-open".into());
                }
            }
            "restore-close" => {
                self.dialog = false;
                self.pending_focus = Some("restore-open".into());
            }
            "health-close" => {
                self.health_dialog = false;
                self.target_pending = false;
                self.template_pending = false;
                self.set_pending = false;
                self.remap_pending = false;
                self.deps_pending = false;
                self.hooks_pending = false;
                self.media_pending = false;
                self.audit_pending = false;
                self.tags_pending = false;
                self.priority_pending = false;
                self.job_health_pending = false;
                self.restore_compare_pending = false;
                self.notification_rules_pending = false;
                self.catalog_search_pending = false;
                self.pending_focus = Some("health-open".into());
            }
            "health-target-check" => self.target_check_action(),
            "health-template-clone" => self.template_clone_action(),
            "health-set-export" => self.set_export_action(),
            "health-remap-record" => self.remap_record_action(),
            "health-deps-record" => self.deps_record_action(),
            "health-hooks-record" => self.hooks_record_action(),
            "health-media-record" => self.media_record_action(),
            "health-audit-record" => self.audit_record_action(),
            "health-tags-record" => self.tags_record_action(),
            "health-priority-record" => self.priority_record_action(),
            "health-job-health-record" => self.job_health_record_action(),
            "health-restore-compare-record" => self.restore_compare_record_action(),
            "health-notification-rules-record" => self.notification_rules_record_action(),
            "health-catalog-search-record" => self.catalog_search_record_action(),
            "bundle-open" => self.open_bundle(),
            "bundle-close" => {
                self.bundle_dialog = false;
                self.bundle_pending_import = None;
                self.pending_focus = Some("bundle-open".into());
            }
            "manage-open" => self.open_manage(),
            "manage-close" => {
                self.manage_dialog = false;
                self.manage_pending = None;
                self.pending_focus = Some("manage-open".into());
            }
            "bundle-export" => self.bundle_export(),
            "bundle-inspect" => self.bundle_inspect(),
            "bundle-import" => self.bundle_import(),
            "rotate-open" => self.open_rotate(),
            "rotate-close" => {
                self.rotate_dialog = false;
                self.rotate_pending = None;
                self.pending_focus = Some("rotate-open".into());
            }
            "rotate-generate" => self.rotate_generate(),
            "rotate-plan" => self.rotate_plan_action(),
            "rotate-confirm" => self.rotate_confirm_action(),
            "timeline-open" => self.open_timeline(),
            "timeline-close" => {
                self.timeline_dialog = false;
                self.pending_focus = Some("timeline-open".into());
            }
            _ if id.starts_with("timeline-pick:") => {
                if let Some(i) = parse_action_index(&id["timeline-pick:".len()..]) {
                    let (candidates, _) = self.timeline_candidates();
                    if let Some(path) = candidates.get(i) {
                        self.timeline_file = path.clone();
                        self.status = tr(&self.locale, "status.timeline_picked", &[("path", path)]);
                        self.pending_focus = Some("timeline-file".into());
                    }
                }
            }
            "orch-open" => self.open_orch(),
            "orch-close" => {
                self.orch_dialog = false;
                self.orch_pending_run = None;
                self.pending_focus = Some("orch-open".into());
            }
            "orch-parallel" => {
                self.orch_parallel = self.orch_parallel % 8 + 1;
                self.orch_pending_run = None;
            }
            "orch-failure" => {
                self.orch_run_dependents = !self.orch_run_dependents;
                self.orch_pending_run = None;
            }
            "orch-simulate" => {
                self.orch_simulate = !self.orch_simulate;
            }
            "orch-run" => self.orch_run_action(),
            "verify-open" => self.open_verify(),
            "verify-close" => {
                self.verify_dialog = false;
                self.verify_pending_record = false;
                self.pending_focus = Some("verify-open".into());
            }
            "verify-cycle" => self.verify_cycle_action(),
            "verify-record" => self.verify_record_action(),
            "kit-open" => self.open_kit(),
            "kit-close" => {
                self.kit_dialog = false;
                self.kit_pending_record = false;
                self.pending_focus = Some("kit-open".into());
            }
            "kit-escrow" => {
                self.kit_escrow_idx = (self.kit_escrow_idx + 1) % 4;
                self.kit_pending_record = false;
            }
            "kit-record" => self.kit_record_action(),
            "window-open" => self.open_window(),
            "window-close" => {
                self.window_dialog = false;
                self.window_pending_record = false;
                self.pending_focus = Some("window-open".into());
            }
            "window-cycle" => {
                self.window_preset_idx = (self.window_preset_idx + 1) % 4;
                self.window_pending_record = false;
            }
            "window-record" => self.window_record_action(),
            "service-open" => self.open_service(),
            "service-close" => {
                self.service_dialog = false;
                self.pending_focus = Some("service-open".into());
            }
            "service-kind" => {
                self.service_kind_idx = (self.service_kind_idx + 1) % 3;
            }
            "service-interval" => {
                self.service_interval_idx = (self.service_interval_idx + 1) % 4;
            }
            "service-zone" => {
                self.service_zone_idx = (self.service_zone_idx + 1) % 4;
                self.zone_tick_pending = false;
            }
            "service-zone-run" => self.zone_tick_action(),
            "shared-open" => self.open_shared(),
            "shared-close" => {
                self.shared_dialog = false;
                self.shared_pending = None;
                self.pending_focus = Some("shared-open".into());
            }
            "shared-plan" => self.shared_plan_action(),
            "shared-gc" => self.shared_gc_action(),
            "shared-retire" => {
                self.shared_retire = !self.shared_retire;
                // The retire choice is part of the reviewed
                // plan; changing it voids the pending confirm.
                if matches!(self.shared_pending, Some(SharedPending::Migrate { .. })) {
                    self.shared_pending = None;
                }
            }
            "timeline-refresh" => {
                // Report recomputes from disk on every draw;
                // refresh just re-states it in the status line.
                let lines = self.timeline_lines();
                self.status = lines.first().cloned().unwrap_or_default();
            }
            _ => {
                if let Some(name) = id.strip_prefix("theme:") {
                    let kind = match name {
                        "dark" => ThemeKind::Dark,
                        "glass" => ThemeKind::Glass,
                        _ => ThemeKind::Light,
                    };
                    self.pal = palette_from(self.a11y.palette(kind), kind);
                } else if let Some(n) = id.strip_prefix("job:") {
                    if let Some(i) = parse_action_index(n) {
                        self.select_job(i);
                    }
                } else if let Some(tab) = id.strip_prefix("manage-tab:") {
                    self.manage_tab = match tab {
                        "shared" => ManageTab::Shared,
                        "orch" => ManageTab::Orchestration,
                        _ => ManageTab::Keys,
                    };
                    self.manage_pending = None;
                    self.manage_note = String::new();
                    self.manage_path = self.manage_default_path();
                    if self.manage_tab != ManageTab::Orchestration {
                        self.pending_focus = Some("manage-path".into());
                    }
                } else if let Some(n) = id.strip_prefix("manage-action:") {
                    if let Some(i) = parse_action_index(n) {
                        self.manage_action(i);
                    }
                } else if let Some(n) = id.strip_prefix("policy:") {
                    if let Some(i) = parse_action_index(n) {
                        if let Some(policy) = POLICIES.get(i) {
                            self.policy = *policy;
                        }
                    }
                }
            }
        }
    }

    /// Arrow/Home/End landing on a roving-group member selects it
    /// (theme, job, conflict policy), matching platform patterns.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            if id.starts_with("theme:")
                || id.starts_with("job:")
                || id.starts_with("policy:")
                || id.starts_with("manage-tab:")
            {
                self.activate(&id);
            }
        }
    }

    fn focused_job(&self) -> Option<usize> {
        self.a11y
            .focused_id()
            .and_then(|id| id.strip_prefix("job:"))
            .and_then(parse_action_index)
    }

    /// Keyboard routing. Returns true when consumed; Escape with
    /// no dialog open returns false so the caller can quit.
    fn handle_key(&mut self, key: Key, modifiers: Modifiers) -> bool {
        if self.editor.is_some() {
            // Text-field editing wins over mnemonics/shortcuts:
            // typing "h" in a path must not open Health.
            let focused = self.a11y.focused_id().map(str::to_string);
            let in_field = focused
                .as_deref()
                .map(|id| id.starts_with("editor-field:"))
                .unwrap_or(false);
            match key {
                Key::Escape => {
                    self.activate("editor-cancel");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                Key::Char(c)
                    if in_field && !modifiers.alt && !modifiers.ctrl && !modifiers.meta =>
                {
                    if let (Some(editor), Some(id)) = (&mut self.editor, focused.as_deref()) {
                        if let Some(field) = editor.field_mut(id) {
                            field.push(c);
                        }
                        editor.error = None;
                        editor.confirm_delete = false;
                    }
                    return true;
                }
                Key::Space if in_field => {
                    if let (Some(editor), Some(id)) = (&mut self.editor, focused.as_deref()) {
                        if let Some(field) = editor.field_mut(id) {
                            field.push(' ');
                        }
                    }
                    return true;
                }
                Key::Backspace if in_field => {
                    if let (Some(editor), Some(id)) = (&mut self.editor, focused.as_deref()) {
                        if let Some(field) = editor.field_mut(id) {
                            field.pop();
                        }
                        editor.error = None;
                    }
                    return true;
                }
                Key::Enter if in_field => {
                    self.save_editor();
                    return true;
                }
                Key::Down | Key::Up => {
                    let outcome = self.a11y.handle_key(if key == Key::Down {
                        A11yKey::Down
                    } else {
                        A11yKey::Up
                    });
                    self.after_focus_move(outcome);
                    return true;
                }
                _ => {}
            }
        }
        if self.manage_dialog {
            let in_field = self.a11y.focused_id() == Some("manage-path");
            match key {
                Key::Escape => {
                    self.activate("manage-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                Key::Char(c)
                    if in_field && !modifiers.alt && !modifiers.ctrl && !modifiers.meta =>
                {
                    self.manage_path.push(c);
                    self.manage_pending = None;
                    return true;
                }
                Key::Space if in_field => {
                    self.manage_path.push(' ');
                    self.manage_pending = None;
                    return true;
                }
                Key::Backspace if in_field => {
                    self.manage_path.pop();
                    self.manage_pending = None;
                    return true;
                }
                Key::Enter if in_field => {
                    // Safe default in the path field: the
                    // read-only plan/verify action for the tab,
                    // never a confirming press.
                    self.manage_action(match self.manage_tab {
                        ManageTab::Keys => 2,
                        ManageTab::Shared => 0,
                        ManageTab::Orchestration => 0,
                    });
                    return true;
                }
                _ => {}
            }
        }
        if self.bundle_dialog {
            // Path-field editing wins over mnemonics, like the
            // editor: typing "h" in a path must not open Health.
            let in_field = self.a11y.focused_id() == Some("bundle-path");
            match key {
                Key::Escape => {
                    self.activate("bundle-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                Key::Char(c)
                    if in_field && !modifiers.alt && !modifiers.ctrl && !modifiers.meta =>
                {
                    self.bundle_path.push(c);
                    self.bundle_pending_import = None;
                    return true;
                }
                Key::Space if in_field => {
                    self.bundle_path.push(' ');
                    self.bundle_pending_import = None;
                    return true;
                }
                Key::Backspace if in_field => {
                    self.bundle_path.pop();
                    self.bundle_pending_import = None;
                    return true;
                }
                Key::Enter if in_field => {
                    // Safe default in the path field: inspect
                    // (writes nothing), never import.
                    self.bundle_inspect();
                    return true;
                }
                _ => {}
            }
        }
        if self.rotate_dialog {
            let in_field = self.a11y.focused_id() == Some("rotate-path");
            match key {
                Key::Escape => {
                    self.activate("rotate-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                Key::Char(c)
                    if in_field && !modifiers.alt && !modifiers.ctrl && !modifiers.meta =>
                {
                    self.rotate_path.push(c);
                    self.rotate_pending = None;
                    return true;
                }
                Key::Space if in_field => {
                    self.rotate_path.push(' ');
                    self.rotate_pending = None;
                    return true;
                }
                Key::Backspace if in_field => {
                    self.rotate_path.pop();
                    self.rotate_pending = None;
                    return true;
                }
                Key::Enter if in_field => {
                    // Safe default in the seed field: plan
                    // (writes nothing), never confirm.
                    self.rotate_plan_action();
                    return true;
                }
                _ => {}
            }
        }
        if self.orch_dialog {
            match key {
                Key::Escape => {
                    self.activate("orch-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                _ => {}
            }
        }
        if self.verify_dialog {
            match key {
                Key::Escape => {
                    self.activate("verify-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                _ => {}
            }
        }
        if self.kit_dialog {
            match key {
                Key::Escape => {
                    self.activate("kit-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                _ => {}
            }
        }
        if self.window_dialog {
            match key {
                Key::Escape => {
                    self.activate("window-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                _ => {}
            }
        }
        if self.service_dialog {
            match key {
                Key::Escape => {
                    self.activate("service-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                _ => {}
            }
        }
        if self.shared_dialog {
            let in_field = self.a11y.focused_id() == Some("shared-path");
            match key {
                Key::Escape => {
                    self.activate("shared-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                Key::Char(c)
                    if in_field && !modifiers.alt && !modifiers.ctrl && !modifiers.meta =>
                {
                    self.shared_path.push(c);
                    self.shared_pending = None;
                    return true;
                }
                Key::Space if in_field => {
                    self.shared_path.push(' ');
                    self.shared_pending = None;
                    return true;
                }
                Key::Backspace if in_field => {
                    self.shared_path.pop();
                    self.shared_pending = None;
                    return true;
                }
                Key::Enter if in_field => {
                    // Safe default in the path field: plan
                    // (writes nothing), never confirm.
                    if matches!(self.shared_pending, Some(SharedPending::Migrate { .. })) {
                        self.shared_pending = None;
                    }
                    self.shared_plan_action();
                    return true;
                }
                _ => {}
            }
        }
        if self.timeline_dialog {
            let in_field = self.a11y.focused_id() == Some("timeline-file");
            match key {
                Key::Escape => {
                    self.activate("timeline-close");
                    return true;
                }
                Key::Tab => {
                    let _ = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    return true;
                }
                Key::Down | Key::Up if in_field => {
                    // Cycle picker candidates (most-changed
                    // first); picking sets the exact path.
                    let (candidates, _) = self.timeline_candidates();
                    if !candidates.is_empty() {
                        let current = candidates
                            .iter()
                            .position(|c| c == self.timeline_file.trim());
                        let next = match (key, current) {
                            (Key::Down, Some(i)) => (i + 1) % candidates.len(),
                            (Key::Down, None) => 0,
                            (_, Some(0)) | (_, None) => candidates.len() - 1,
                            (_, Some(i)) => i - 1,
                        };
                        self.timeline_file = candidates[next].clone();
                        self.status = tr(
                            &self.locale,
                            "status.timeline_picked",
                            &[("path", &self.timeline_file.clone())],
                        );
                    }
                    return true;
                }
                Key::Char(c)
                    if in_field && !modifiers.alt && !modifiers.ctrl && !modifiers.meta =>
                {
                    self.timeline_file.push(c);
                    return true;
                }
                Key::Space if in_field => {
                    self.timeline_file.push(' ');
                    return true;
                }
                Key::Backspace if in_field => {
                    self.timeline_file.pop();
                    return true;
                }
                Key::Enter if in_field => {
                    self.activate("timeline-refresh");
                    return true;
                }
                _ => {}
            }
        }
        match key {
            Key::Escape => {
                if self.timeline_dialog {
                    self.activate("timeline-close");
                    true
                } else if self.health_dialog {
                    self.activate("health-close");
                    true
                } else if self.dialog {
                    self.activate("restore-close");
                    true
                } else {
                    false
                }
            }
            Key::Tab => {
                let _ = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                true
            }
            Key::Char(c) if modifiers.alt && !modifiers.ctrl && !modifiers.meta => {
                match self
                    .a11y
                    .handle_key(A11yKey::AccessKey(c.to_ascii_lowercase()))
                {
                    A11yKeyOutcome::Focused(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            Key::Char(c)
                if c.eq_ignore_ascii_case(&'h')
                    && !modifiers.ctrl
                    && !modifiers.meta
                    && !self.dialog
                    && !self.bundle_dialog
                    && !self.manage_dialog
                    && !self.rotate_dialog
                    && !self.shared_dialog
                    && !self.timeline_dialog =>
            {
                if self.health_dialog {
                    self.activate("health-close");
                } else {
                    self.activate("health-open");
                }
                true
            }
            Key::Down | Key::Up
                if !self.dialog
                    && !self.health_dialog
                    && !self.bundle_dialog
                    && !self.manage_dialog
                    && !self.rotate_dialog
                    && !self.shared_dialog
                    && !self.timeline_dialog
                    && self.editor.is_none() =>
            {
                let delta: isize = if key == Key::Down { 1 } else { -1 };
                match self.focused_job() {
                    Some(i) => {
                        let target = i as isize + delta;
                        let visible_last = (self.job_scroll + JOBS_PER_PAGE).min(self.jobs.len());
                        let at_edge = (delta > 0 && i + 1 >= visible_last)
                            || (delta < 0 && i <= self.job_scroll);
                        if at_edge && target >= 0 && (target as usize) < self.jobs.len() {
                            // Step past the visible rows: scroll the
                            // selection along and follow with focus.
                            self.select_job(target as usize);
                            self.pending_focus = Some(format!("job:{}", self.selected));
                        } else {
                            let outcome = self.a11y.handle_key(if delta > 0 {
                                A11yKey::Down
                            } else {
                                A11yKey::Up
                            });
                            self.after_focus_move(outcome);
                        }
                        true
                    }
                    None if self.a11y.focused_id().is_none() => {
                        self.move_selection(delta);
                        true
                    }
                    None => {
                        let outcome = self.a11y.handle_key(if delta > 0 {
                            A11yKey::Down
                        } else {
                            A11yKey::Up
                        });
                        self.after_focus_move(outcome);
                        true
                    }
                }
            }
            Key::Down | Key::Up => {
                // Modal dialogs: arrows move within policy group.
                let outcome = self.a11y.handle_key(if key == Key::Down {
                    A11yKey::Down
                } else {
                    A11yKey::Up
                });
                self.after_focus_move(outcome);
                true
            }
            Key::Left | Key::Right => {
                let outcome = self.a11y.handle_key(if key == Key::Left {
                    A11yKey::Left
                } else {
                    A11yKey::Right
                });
                self.after_focus_move(outcome);
                true
            }
            Key::Home | Key::End
                if !self.dialog
                    && !self.health_dialog
                    && !self.bundle_dialog
                    && !self.manage_dialog
                    && !self.rotate_dialog
                    && !self.shared_dialog
                    && !self.timeline_dialog
                    && self.editor.is_none() =>
            {
                if self.focused_job().is_some() || self.a11y.focused_id().is_none() {
                    self.select_job(if key == Key::Home {
                        0
                    } else {
                        self.jobs.len().saturating_sub(1)
                    });
                    if self.focused_job().is_some() {
                        self.pending_focus = Some(format!("job:{}", self.selected));
                    }
                } else {
                    let outcome = self.a11y.handle_key(if key == Key::Home {
                        A11yKey::Home
                    } else {
                        A11yKey::End
                    });
                    self.after_focus_move(outcome);
                }
                true
            }
            Key::PageDown | Key::PageUp if self.health_dialog => {
                if key == Key::PageDown {
                    self.health_scroll = self.health_scroll.saturating_add(10);
                } else {
                    self.health_scroll = self.health_scroll.saturating_sub(10);
                }
                true
            }
            Key::PageDown | Key::PageUp
                if !self.dialog
                    && !self.health_dialog
                    && !self.bundle_dialog
                    && !self.manage_dialog
                    && !self.rotate_dialog
                    && !self.shared_dialog
                    && !self.timeline_dialog
                    && self.editor.is_none() =>
            {
                if self.focused_job().is_some() || self.a11y.focused_id().is_none() {
                    self.page_selection(if key == Key::PageDown { 1 } else { -1 });
                    if self.focused_job().is_some() {
                        self.pending_focus = Some(format!("job:{}", self.selected));
                    }
                } else {
                    let outcome = self.a11y.handle_key(if key == Key::PageDown {
                        A11yKey::PageDown
                    } else {
                        A11yKey::PageUp
                    });
                    self.after_focus_move(outcome);
                }
                true
            }
            Key::Home | Key::End | Key::PageDown | Key::PageUp => {
                let nav = match key {
                    Key::Home => A11yKey::Home,
                    Key::End => A11yKey::End,
                    Key::PageDown => A11yKey::PageDown,
                    _ => A11yKey::PageUp,
                };
                let outcome = self.a11y.handle_key(nav);
                self.after_focus_move(outcome);
                true
            }
            Key::Enter | Key::Space => match self.a11y.handle_key(if key == Key::Enter {
                A11yKey::Enter
            } else {
                A11yKey::Space
            }) {
                A11yKeyOutcome::Activate(id) => {
                    self.activate(&id);
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// Drain AT commands (AT-SPI Action/Focus/Selection) through
    /// the same activation path as keyboard/pointer. Backup has
    /// no text fields or range values, so EditableText/Value/
    /// selection/caret commands are honestly unhandled
    /// (end-of-field caret only).
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    if !self.hit_disabled(&action_id) {
                        self.a11y.pointer_focus(&action_id);
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id)
                        && (action_id.starts_with("theme:")
                            || action_id.starts_with("job:")
                            || action_id.starts_with("policy:"))
                    {
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Backup", Rect::new(0.0, 0.0, 1180.0, 760.0));
                    let mut stack = vec![&tree];
                    let mut target = None;
                    while let Some(node) = stack.pop() {
                        if node.action_id.as_deref() == Some(action_id.as_str()) {
                            target = node.children.get(index).and_then(|c| c.action_id.clone());
                            break;
                        }
                        stack.extend(node.children.iter());
                    }
                    if let Some(id) = target {
                        if !self.hit_disabled(&id) {
                            self.a11y.pointer_focus(&id);
                            self.activate(&id);
                        }
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => {
                    if action_id == "manage-path" && self.manage_dialog {
                        self.manage_path = text;
                        self.manage_pending = None;
                    } else if action_id == "bundle-path" && self.bundle_dialog {
                        self.bundle_path = text;
                        self.bundle_pending_import = None;
                    } else if action_id == "rotate-path" && self.rotate_dialog {
                        self.rotate_path = text;
                        self.rotate_pending = None;
                    } else if action_id == "shared-path" && self.shared_dialog {
                        self.shared_path = text;
                        self.shared_pending = None;
                    } else if let Some(editor) = &mut self.editor {
                        if let Some(field) = editor.field_mut(&action_id) {
                            *field = text;
                            editor.error = None;
                            editor.confirm_delete = false;
                        }
                    }
                }
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    fn run_backup_action(&mut self) {
        if self.async_backup {
            self.start_backup_async();
            return;
        }
        if !self.real {
            self.run_demo_backup();
            return;
        }
        let job = self.selected_job();
        match run_backup(&job, now_unix()) {
            Ok(report) => {
                self.status = tr(
                    &self.locale,
                    "status.snapshot_done",
                    &[
                        ("id", &report.snapshot_id),
                        ("name", &job.name),
                        ("copied", &report.copied_files.to_string()),
                        ("deduped", &report.fully_deduped_files.to_string()),
                        ("empty", &report.empty_dirs.to_string()),
                        ("links", &report.symlinks.to_string()),
                        ("diff", &report.diff.summary()),
                        ("compression", &compression_suffix(&self.locale, &report)),
                    ],
                ) + &signed_suffix(&report);
                self.refresh_real();
            }
            Err(e) => {
                self.status = tr(
                    &self.locale,
                    "status.backup_failed",
                    &[("name", &job.name), ("error", &e.to_string())],
                )
            }
        }
    }

    fn demo_root() -> PathBuf {
        std::env::temp_dir().join("crabby-backup-demo")
    }

    /// Real incremental backup of sample files in the temp folder.
    /// Each run edits one sample file, so run 2+ writes only that
    /// file's new chunks and deduplicates the rest - live.
    fn run_demo_backup(&mut self) {
        self.run_demo_backup_at(now_unix());
    }

    fn run_demo_setup(&mut self) {
        let _ = self.run_demo_setup_at(now_unix());
    }

    /// Create/edit the temp demo source files. False on failure
    /// (status already set).
    fn run_demo_setup_at(&mut self, now: u64) -> bool {
        let root = Self::demo_root();
        let src = root.join("documents");
        let setup = (|| -> std::io::Result<()> {
            std::fs::create_dir_all(src.join("reports"))?;
            // A nested empty directory, so the demo backup records
            // and restores empty-dir structure for real.
            std::fs::create_dir_all(src.join("empty/nested"))?;
            // A relative symlink, so the demo backup preserves
            // and restores a link for real. Best-effort: Windows
            // without symlink privilege simply demos without it
            // and the status line reports the honest count.
            let link = src.join("latest-notes");
            if std::fs::symlink_metadata(&link).is_err() {
                let _ = crabby_backup::create_symlink(
                    "notes.txt",
                    crabby_backup::LinkTargetKind::File,
                    &link,
                );
            }
            if !src.join("notes.txt").exists() {
                std::fs::write(src.join("notes.txt"), "Crabby Backup demo notes\n")?;
                std::fs::write(src.join("reports/q1.txt"), "quarter one\n")?;
                std::fs::write(src.join("reports/q2.txt"), "quarter two\n")?;
            } else {
                let mut notes = std::fs::read_to_string(src.join("notes.txt"))?;
                notes.push_str(&format!("edited at {}\n", format_unix(now)));
                std::fs::write(src.join("notes.txt"), notes)?;
            }
            Ok(())
        })();
        if let Err(e) = setup {
            self.status = tr(
                &self.locale,
                "status.demo_setup_failed",
                &[("error", &e.to_string())],
            );
            return false;
        }
        true
    }

    fn run_demo_backup_at(&mut self, now: u64) {
        let root = Self::demo_root();
        let src = root.join("documents");
        if !self.run_demo_setup_at(now) {
            return;
        }
        let job = BackupJob::new("Documents", vec![src], root.join("backups"));
        match run_backup(&job, now) {
            Ok(report) => {
                self.status = tr(
                    &self.locale,
                    "status.demo_snapshot_done",
                    &[
                        ("id", &report.snapshot_id),
                        ("copied", &report.copied_files.to_string()),
                        ("deduped", &report.fully_deduped_files.to_string()),
                        ("empty", &report.empty_dirs.to_string()),
                        ("links", &report.symlinks.to_string()),
                        ("diff", &report.diff.summary()),
                        ("compression", &compression_suffix(&self.locale, &report)),
                    ],
                );
                self.demo_summary = Some(format!(
                    "{} - {} files, {}",
                    report.snapshot_id,
                    report.manifest.files.len(),
                    human_bytes(report.manifest.total_bytes())
                ));
                self.demo_snapshot = Some(report.snapshot_dir);
            }
            Err(e) => {
                self.status = tr(
                    &self.locale,
                    "status.demo_backup_failed",
                    &[("error", &e.to_string())],
                )
            }
        }
    }

    fn verify_action(&mut self) {
        match self.active_snapshot() {
            None => {
                self.status = tr(
                    &self.locale,
                    if self.real {
                        "status.verify_no_snapshot"
                    } else {
                        "status.verify_run_demo"
                    },
                    &[],
                )
            }
            Some(dir) => match verify_snapshot(&dir) {
                Ok(r) => {
                    self.status = tr(
                        &self.locale,
                        "status.verify_result",
                        &[("id", &r.snapshot_id), ("summary", &r.summary())],
                    );
                    if self.real && r.is_healthy() {
                        let job = self.selected_job();
                        let _ = append_history(
                            &job.job_dir(),
                            &HistoryEntry {
                                unix: now_unix(),
                                job_id: job.id.clone(),
                                event: HistoryEvent::Verified,
                                snapshot_id: r.snapshot_id.clone(),
                                files: r.ok,
                                bytes: 0,
                                message: r.summary(),
                            },
                        );
                        self.refresh_real();
                    }
                }
                Err(e) => {
                    self.status = tr(
                        &self.locale,
                        "status.verify_failed",
                        &[("error", &e.to_string())],
                    )
                }
            },
        }
    }

    /// Two-step snapshot repair (Leap-17): first press plans
    /// against the latest snapshot (writes nothing, status
    /// shows the plan); the confirming second press executes
    /// exactly that stored plan through the lock-held,
    /// fresh-plan-intersection engine and reports the
    /// post-repair verify. A healthy snapshot and a snapshot
    /// with only unrecoverable damage store no plan.
    fn repair_action(&mut self) {
        let job = if self.real {
            self.selected_job()
        } else {
            Self::demo_job()
        };
        if let Some((job_id, plan)) = self.pending_repair.take() {
            if job_id == job.id {
                match integrity::execute_repair(&job, &plan) {
                    Ok(report) => {
                        self.status = tr(
                            &self.locale,
                            "status.repair_done",
                            &[("summary", &report.summary())],
                        );
                        if self.real {
                            self.refresh_real();
                        }
                    }
                    Err(e) => {
                        self.status = tr(
                            &self.locale,
                            "status.repair_failed",
                            &[("error", &e.to_string())],
                        );
                    }
                }
                return;
            }
            // Stale plan for another job: dropped, re-plan below.
        }
        let Some(latest) = list_snapshots(&job).last().cloned() else {
            self.status = tr(&self.locale, "status.repair_no_snapshot", &[]);
            return;
        };
        match integrity::plan_repair(&job, &latest.id) {
            Ok(plan) => {
                let executable = !plan.actions.is_empty()
                    || !plan.empty_dirs_to_recreate.is_empty()
                    || !plan.symlinks_to_recreate.is_empty();
                if !executable && plan.unrecoverable.is_empty() {
                    self.status = tr(&self.locale, "status.repair_healthy", &[("id", &latest.id)]);
                } else {
                    self.status = tr(
                        &self.locale,
                        "status.repair_plan",
                        &[("summary", &plan.summary())],
                    );
                    if executable {
                        self.pending_repair = Some((job.id.clone(), plan));
                    }
                }
            }
            Err(e) => {
                self.status = tr(
                    &self.locale,
                    "status.repair_failed",
                    &[("error", &e.to_string())],
                );
            }
        }
    }

    /// Job the bundle dialog acts on (selected real job, or
    /// the temp demo job in demo mode).
    fn bundle_job(&self) -> BackupJob {
        if self.real {
            self.selected_job()
        } else {
            Self::demo_job()
        }
    }

    fn bundle_snapshot_line(&self) -> String {
        let job = self.bundle_job();
        match self.active_snapshot() {
            Some(dir) => {
                let id = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                tr(
                    &self.locale,
                    "bundle.snapshot_line",
                    &[("snapshot", &id), ("job", &job.name)],
                )
            }
            None => tr(&self.locale, "bundle.no_snapshot", &[]),
        }
    }

    /// Trust policy for GUI bundle inspect/import: the
    /// selected job's own auto-sign key is trusted (its seed
    /// is already in this operator's custody); anything else
    /// reports its honest untrusted verdict. A seed that
    /// fails to load is named, never silently trusted.
    fn bundle_policy(&self) -> (BundleTrustPolicy, Option<String>) {
        let job = self.bundle_job();
        let mut policy = BundleTrustPolicy::default();
        let mut warning = None;
        if let Some(seed_path) = &job.signing_key_file {
            match load_signing_seed(seed_path) {
                Ok(seed) => policy.trusted_keys.push(public_key_for_seed(&seed)),
                Err(e) => {
                    warning = Some(format!(
                        "auto-sign key {} could not be loaded ({e}); no key is trusted here",
                        seed_path.display()
                    ));
                }
            }
        }
        (policy, warning)
    }

    fn bundle_set_note(&mut self, note: String) {
        self.status = note.clone();
        self.bundle_note = note;
    }

    fn rotate_job_line(&self) -> String {
        let job = self.bundle_job();
        format!(
            "Job {} ({}): {} snapshot(s); auto-sign {}.",
            job.name,
            job.id,
            list_snapshots(&job).len(),
            match &job.signing_key_file {
                Some(path) => format!("on ({})", path.display()),
                None => "off".to_string(),
            }
        )
    }
    fn rotate_set_note(&mut self, note: String) {
        self.status = note.clone();
        self.rotate_note = note;
    }
    fn open_rotate(&mut self) {
        self.manage_dialog = false;
        self.manage_pending = None;
        let job = self.bundle_job();
        // Default seed path beside the jobs file (or the
        // destination's parent), never inside the destination:
        // a seed in the backup tree is backed up with it.
        let base = self
            .jobs_path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .or_else(|| job.destination.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        self.rotate_path = base
            .join(format!("{}-signing-seed.txt", job.id))
            .display()
            .to_string();
        self.rotate_pending = None;
        self.rotate_note = String::new();
        self.rotate_dialog = true;
        self.status = self.rotate_job_line();
        self.pending_focus = Some("rotate-path".into());
    }
    fn rotate_generate(&mut self) {
        let path = self.rotate_path.trim().to_string();
        if path.is_empty() {
            self.rotate_set_note("rotation refused: the new seed file path is empty".into());
            return;
        }
        let job = self.bundle_job();
        if std::path::Path::new(&path).starts_with(&job.destination) {
            self.rotate_set_note(
                "rotation refused: the seed must live outside the backup destination".into(),
            );
            return;
        }
        match generate_signing_key(std::path::Path::new(&path)) {
            Ok(public_key) => {
                self.rotate_pending = None;
                self.rotate_set_note(format!(
                    "new seed written to {path} (keep it owner-only); public key {}, key id {}. Now plan the rotation.",
                    hex(&public_key),
                    signing_key_id(&public_key)
                ));
            }
            Err(e) => self.rotate_set_note(format!("generate seed failed: {e}")),
        }
    }
    fn rotate_plan_action(&mut self) {
        let path = self.rotate_path.trim().to_string();
        if path.is_empty() {
            self.rotate_set_note("rotation refused: the new seed file path is empty".into());
            return;
        }
        let seed = match load_signing_seed(std::path::Path::new(&path)) {
            Ok(seed) => seed,
            Err(e) => {
                self.rotate_set_note(format!("rotation plan failed: {e}"));
                return;
            }
        };
        let job = self.bundle_job();
        let plan = plan_key_rotation(&job, public_key_for_seed(&seed));
        if plan.is_ready() {
            self.rotate_pending = Some((path, plan.fingerprint.clone()));
            self.rotate_set_note(format!(
                "{} — press Confirm rotation to execute exactly this plan (fingerprint {})",
                plan.summary(),
                plan.fingerprint
            ));
        } else {
            self.rotate_pending = None;
            self.rotate_set_note(plan.summary());
        }
    }
    fn rotate_confirm_action(&mut self) {
        let Some((path, fingerprint)) = self.rotate_pending.take() else {
            self.rotate_set_note(
                "plan the rotation first; confirm executes only a reviewed plan".into(),
            );
            return;
        };
        if path != self.rotate_path.trim() {
            self.rotate_set_note("seed path changed since planning; plan again".into());
            return;
        }
        let seed = match load_signing_seed(std::path::Path::new(&path)) {
            Ok(seed) => seed,
            Err(e) => {
                self.rotate_set_note(format!("rotation failed: {e}"));
                return;
            }
        };
        let job = self.bundle_job();
        match execute_key_rotation(&job, &seed, &fingerprint, now_unix()) {
            Ok(report) => {
                let mut note = report.summary();
                if self.real {
                    // Auto-sign custody follows, like the CLI:
                    // persist the new seed path in the jobs file.
                    if let Some(jobs_path) = self.jobs_path.clone() {
                        match load_jobs_file(&jobs_path) {
                            Ok(mut jobs) => {
                                if let Some(stored) = jobs.iter_mut().find(|j| j.id == job.id) {
                                    stored.signing_key_file = Some(PathBuf::from(&path));
                                }
                                match save_jobs_file(&jobs_path, &jobs) {
                                    Ok(()) => note.push_str(
                                        "; jobs file updated, auto-sign uses the new key",
                                    ),
                                    Err(e) => note.push_str(&format!(
                                        "; WARNING: jobs file update failed ({e}); set signing-key-file {path} manually"
                                    )),
                                }
                            }
                            Err(e) => note.push_str(&format!(
                                "; WARNING: jobs file reload failed ({e}); set signing-key-file {path} manually"
                            )),
                        }
                    }
                    self.refresh_real();
                }
                self.rotate_set_note(note);
            }
            Err(e) => self.rotate_set_note(format!("rotation failed: {e}")),
        }
    }

    /// Every loaded job, for shared-store operations: the
    /// shared store and its GC are only sound over the whole
    /// job set, so the dialog never subsets it.
    fn shared_jobs(&self) -> Vec<BackupJob> {
        if self.real {
            self.jobs.iter().map(|v| v.job.clone()).collect()
        } else {
            Self::demo_shared_jobs()
        }
    }

    /// Two temp-only demo jobs with overlapping content, so
    /// the shared-store dialog is a real plan/confirm surface
    /// in demo mode instead of a one-job refusal.
    fn demo_shared_jobs() -> Vec<BackupJob> {
        let root = Self::demo_root();
        vec![
            BackupJob::new(
                "Alpha",
                vec![root.join("shared-alpha")],
                root.join("backups-alpha"),
            ),
            BackupJob::new(
                "Beta",
                vec![root.join("shared-beta")],
                root.join("backups-beta"),
            ),
        ]
    }

    /// Seed the temp demo shared jobs (sources + one snapshot
    /// each) when the dialog first opens in demo mode. Writes
    /// stay under the system temp demo folder, like the demo
    /// backup itself.
    fn ensure_demo_shared_jobs(&self) -> std::result::Result<(), String> {
        let shared_text = "shared quarterly report body. ".repeat(3000);
        for (index, job) in Self::demo_shared_jobs().iter().enumerate() {
            let source = &job.sources[0];
            std::fs::create_dir_all(source).map_err(|e| e.to_string())?;
            let report = source.join("report.txt");
            if !report.exists() {
                std::fs::write(&report, &shared_text).map_err(|e| e.to_string())?;
            }
            if index == 1 {
                let own = source.join("own.txt");
                if !own.exists() {
                    std::fs::write(&own, "only in Beta\n").map_err(|e| e.to_string())?;
                }
            }
            if list_snapshots(job).is_empty() {
                run_backup(job, now_unix()).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
    fn orch_policy_gui(&self) -> OrchestrationPolicy {
        OrchestrationPolicy {
            now_unix: now_unix(),
            max_parallel: self.orch_parallel.clamp(1, 8),
            cpu_budget: 4,
            io_budget: 2,
            byte_budget: None,
            window_secs: None,
            aging_secs_per_point: 3600,
            failure_policy: if self.orch_run_dependents {
                FailurePolicy::RunDependents
            } else {
                FailurePolicy::SkipDependents
            },
        }
    }
    fn orch_nodes(&self) -> Vec<JobNode> {
        self.jobs
            .iter()
            .map(|v| v.job.orchestration.node(&v.job.id, v.job.enabled, None))
            .collect()
    }
    fn orch_plan(&self) -> OrchestrationPlan {
        plan_orchestration(&self.orch_nodes(), &self.orch_policy_gui())
    }
    fn orch_lines(&self) -> Vec<String> {
        let plan = self.orch_plan();
        let mut lines = plan.report_lines(9);
        if self.orch_simulate {
            let selected = self.selected_job();
            let mut outcomes = std::collections::BTreeMap::new();
            outcomes.insert(selected.id.clone(), SimulatedOutcome::Failed);
            let sim = simulate_outcomes(
                &plan,
                &self.orch_nodes(),
                &outcomes,
                &self.orch_policy_gui(),
            );
            lines.extend(sim.report_lines(&selected.id));
        }
        if !self.orch_note.is_empty() {
            lines.push(self.orch_note.clone());
        }
        lines
    }
    fn open_orch(&mut self) {
        self.orch_dialog = true;
        self.orch_pending_run = None;
        self.orch_note = String::new();
        self.status = tr(&self.locale, "status.orch_open", &[]);
        self.pending_focus = Some("orch-parallel".into());
    }
    fn service_kind(&self) -> ServiceKind {
        match self.service_kind_idx % 3 {
            1 => ServiceKind::LaunchdAgent,
            2 => ServiceKind::WindowsTask,
            _ => ServiceKind::SystemdUser,
        }
    }
    fn service_interval(&self) -> u64 {
        [60, 300, 900, 3600][self.service_interval_idx % 4]
    }
    /// Short zone name for the dialog button (full label
    /// stays in the due line; the button must not truncate).
    fn service_zone_short(&self) -> &'static str {
        match self.service_zone_idx % 4 {
            1 => "US -05:00 DST",
            2 => "EU +01:00 DST",
            3 => "+05:30",
            _ => "UTC",
        }
    }
    fn service_zone(&self) -> TimeZone {
        // Stated zones only; the host zone is never guessed.
        match self.service_zone_idx % 4 {
            1 => TimeZone::parse("us:-05:00").unwrap(),
            2 => TimeZone::parse("eu:+01:00").unwrap(),
            3 => TimeZone::parse("+05:30").unwrap(),
            _ => TimeZone::parse("utc").unwrap(),
        }
    }
    fn service_lines(&self) -> Vec<String> {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("crabby-backup"));
        let jobs = self
            .jobs_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("~/.config/crabby/backup-jobs.txt"));
        let mut lines = vec![
            tr(
                &self.locale,
                "service.exe_line",
                &[("path", &exe.display().to_string())],
            ),
            tr(
                &self.locale,
                "service.jobs_line",
                &[("path", &jobs.display().to_string())],
            ),
        ];
        {
            // Leap-32 local due lines over the loaded jobs
            // (demo jobs included, labelled by the main
            // status): assessment only, nothing runs.
            let zone = self.service_zone();
            let now = now_unix();
            let summary = self
                .jobs
                .iter()
                .take(4)
                .map(|v| {
                    let history = load_history(&v.job.job_dir());
                    let last = last_success_from_history(&history, &v.job.id);
                    let a = assess_job_local(&v.job, last, zone, now, 3600);
                    format!("{} {}", v.job.id, a.label())
                })
                .collect::<Vec<_>>()
                .join("; ");
            lines.push(tr(
                &self.locale,
                "service.due_line",
                &[("zone", &zone.label()), ("summary", &summary)],
            ));
            // Leap-36 stated-zone tick plan over the loaded
            // jobs (demo jobs labelled by the main status;
            // the run button refuses for demo jobs).
            let jobs: Vec<BackupJob> = self.jobs.iter().map(|v| v.job.clone()).collect();
            let plan = plan_zone_tick(&jobs, zone, now, CatchUpPolicy::RunOnceNow);
            lines.push(tr(
                &self.locale,
                "service.zone_tick_line",
                &[("summary", &plan.summary())],
            ));
            for entry in plan.entries.iter().take(3) {
                lines.push(entry.line(zone));
            }
            if !self.zone_tick_note.is_empty() {
                lines.push(self.zone_tick_note.clone());
            }
        }
        match plan_service(self.service_kind(), &exe, &jobs, self.service_interval()) {
            Ok(plan) => {
                for f in &plan.files {
                    lines.push(format!("File: {}", f.path.display()));
                }
                for (i, step) in plan.install_steps.iter().enumerate() {
                    lines.push(format!("Install {}. {step}", i + 1));
                }
                for (i, step) in plan.uninstall_steps.iter().enumerate() {
                    lines.push(format!("Uninstall {}. {step}", i + 1));
                }
                lines.extend(plan.notes.iter().cloned());
            }
            Err(e) => lines.push(format!("Service plan refused: {e}")),
        }
        lines
    }

    fn open_verify(&mut self) {
        self.verify_dialog = true;
        self.verify_pending_record = false;
        self.verify_demo = !self.real;
        self.verify_note = if self.verify_demo {
            tr(&self.locale, "status.verify_demo", &[])
        } else {
            String::new()
        };
        self.status = tr(&self.locale, "status.verify_open", &[]);
        self.pending_focus = Some("verify-cycle".into());
    }

    /// Demo fixture history (labelled, in-memory only):
    /// weekly full-hash schedule with two records, so the
    /// dialog can be screenshot/QA'd. Nothing persists.
    fn verify_demo_history(&self) -> VerifyHistory {
        let mut history = VerifyHistory::default();
        let _ = history.set_schedule(VerifySchedule::default());
        let now = now_unix();
        let _ = history.record(IntegrityRecord {
            at_unix: now.saturating_sub(6 * 86_400),
            snapshot_id: "demo-snapshot-1".into(),
            tier: VerifyTier::FullHash,
            healthy: true,
            checked_files: 128,
            failures: 0,
        });
        let _ = history.record(IntegrityRecord {
            at_unix: now.saturating_sub(86_400),
            snapshot_id: "demo-snapshot-2".into(),
            tier: VerifyTier::FullHash,
            healthy: true,
            checked_files: 131,
            failures: 0,
        });
        history
    }

    fn verify_history(&self) -> std::result::Result<VerifyHistory, String> {
        if self.verify_demo {
            return Ok(self.verify_demo_history());
        }
        let job = self.selected_job();
        load_verify_history(&job.job_dir())
            .map(|h| h.unwrap_or_default())
            .map_err(|e| format!("verify-schedule file refused ({e}); not overwriting it"))
    }

    fn verify_schedule_label(&self) -> String {
        match self.verify_history() {
            Ok(history) => match history.schedule {
                Some(s) if s.enabled => {
                    format!("every {}d {}", s.interval_days, s.tier.token())
                }
                Some(_) => "off".into(),
                None => "none set".into(),
            },
            Err(e) => e,
        }
    }

    fn verify_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "verify.note", &[])];
        if self.verify_demo {
            lines.push(tr(&self.locale, "status.verify_demo", &[]));
        }
        match self.verify_history() {
            Ok(history) => lines.extend(history.lines(now_unix(), 8)),
            Err(e) => lines.push(e),
        }
        if !self.verify_note.is_empty() && !self.verify_demo {
            lines.push(self.verify_note.clone());
        }
        lines
    }

    fn verify_cycle_action(&mut self) {
        if self.verify_demo {
            self.status = tr(&self.locale, "status.verify_demo", &[]);
            return;
        }
        let job = self.selected_job();
        let current = match load_verify_history(&job.job_dir()) {
            Ok(h) => h.unwrap_or_default().schedule,
            Err(e) => {
                self.verify_note =
                    format!("verify-schedule file refused ({e}); not overwriting it");
                self.status = self.verify_note.clone();
                return;
            }
        };
        let presets = ["daily", "weekly", "monthly", "off"];
        let next = match current {
            None => "weekly",
            Some(s) if !s.enabled => "daily",
            Some(s) if s.interval_days == 1 => "weekly",
            Some(s) if s.interval_days == 7 => "monthly",
            Some(s) if s.interval_days == 30 => "off",
            Some(_) => "weekly",
        };
        let _ = presets;
        match VerifySchedule::parse(next)
            .and_then(|schedule| set_verification_schedule(&job, schedule, now_unix()))
        {
            Ok(assessment) => {
                self.verify_pending_record = false;
                self.verify_note = format!(
                    "{}: {}",
                    VerifySchedule::parse(next)
                        .map(|s| s.label())
                        .unwrap_or_default(),
                    assessment.summary()
                );
                self.status = self.verify_note.clone();
            }
            Err(e) => {
                self.verify_note = e;
                self.status = self.verify_note.clone();
            }
        }
    }

    fn verify_record_action(&mut self) {
        if self.verify_demo {
            self.status = tr(&self.locale, "status.verify_demo", &[]);
            return;
        }
        if !self.verify_pending_record {
            self.verify_pending_record = true;
            self.verify_note =
                "Review the schedule and history, then confirm: the latest snapshot is re-hashed and the result appended to the integrity history."
                    .into();
            self.status = self.verify_note.clone();
            return;
        }
        self.verify_pending_record = false;
        let job = self.selected_job();
        match run_and_record_verification(&job, "", VerifyTier::FullHash, now_unix()) {
            Ok((record, assessment)) => {
                self.verify_note = format!("Recorded {}; {}", record.label(), assessment.summary());
                self.status = self.verify_note.clone();
            }
            Err(e) => {
                self.verify_note = format!("Verification refused: {e}");
                self.status = self.verify_note.clone();
            }
        }
    }

    fn kit_escrow(&self) -> EscrowChoice {
        [
            EscrowChoice::PrintOnly,
            EscrowChoice::TrustedPerson,
            EscrowChoice::Institution,
            EscrowChoice::SplitShares,
        ][self.kit_escrow_idx % 4]
    }

    fn open_kit(&mut self) {
        self.kit_dialog = true;
        self.kit_pending_record = false;
        self.kit_demo = !self.real;
        self.kit_note = if self.kit_demo {
            tr(&self.locale, "status.kit_demo", &[])
        } else {
            String::new()
        };
        self.status = tr(&self.locale, "status.kit_open", &[]);
        self.pending_focus = Some("kit-escrow".into());
    }

    /// Demo fixture plan (labelled, in-memory only).
    fn kit_demo_plan(&self) -> RecoveryKitPlan {
        let job = self.selected_job();
        RecoveryKitPlan::new(
            &job.id,
            &job.name,
            &job.destination.display().to_string(),
            "AB12 CD34 EF56 7890",
            self.kit_escrow(),
            7,
            now_unix(),
        )
        .expect("demo kit plan is valid")
    }

    fn kit_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "kit.note", &[])];
        if self.kit_demo {
            lines.push(tr(&self.locale, "status.kit_demo", &[]));
            lines.extend(self.kit_demo_plan().printable_lines());
            return lines;
        }
        let job = self.selected_job();
        match load_kit(&job.job_dir()) {
            Ok(Some(plan)) => lines.extend(plan.printable_lines()),
            Ok(None) => {
                lines.push(format!("No recovery kit recorded for job {} yet.", job.id));
                lines.push(
                    "Record one with: crabby-backup --recovery-kit <job-id> --kit-fingerprint <hex groups> --kit-record (fingerprint only, never the passphrase)."
                        .into(),
                );
            }
            Err(e) => lines.push(format!(
                "Recovery-kit file refused ({e}); not overwriting it."
            )),
        }
        if !self.kit_note.is_empty() {
            lines.push(self.kit_note.clone());
        }
        lines
    }

    fn kit_record_action(&mut self) {
        if self.kit_demo {
            self.status = tr(&self.locale, "status.kit_demo", &[]);
            return;
        }
        let job = self.selected_job();
        let existing = match load_kit(&job.job_dir()) {
            Ok(Some(plan)) => plan,
            Ok(None) => {
                self.kit_note =
                    "No kit recorded yet: first recording needs a key fingerprint via CLI/agent; the GUI never accepts secret material."
                        .into();
                self.status = self.kit_note.clone();
                return;
            }
            Err(e) => {
                self.kit_note = format!("Recovery-kit file refused ({e}); not overwriting it.");
                self.status = self.kit_note.clone();
                return;
            }
        };
        if !self.kit_pending_record {
            self.kit_pending_record = true;
            self.kit_note = format!(
                "Review: re-record kit for job {} with escrow {} (fingerprint {} unchanged), then confirm.",
                existing.job_id,
                self.kit_escrow().token(),
                existing.fingerprint
            );
            self.status = self.kit_note.clone();
            return;
        }
        self.kit_pending_record = false;
        let plan = RecoveryKitPlan {
            escrow: self.kit_escrow(),
            snapshot_count: list_snapshots(&job).len(),
            created_unix: now_unix(),
            ..existing
        };
        match save_kit(&job.job_dir(), &plan) {
            Ok(_) => {
                self.kit_note = format!("Recorded {}", plan.summary());
                self.status = self.kit_note.clone();
            }
            Err(e) => {
                self.kit_note = format!("Recovery kit refused: {e}");
                self.status = self.kit_note.clone();
            }
        }
    }

    fn window_preset_label(&self) -> &'static str {
        [
            "night 512 KiB/s",
            "unlimited any hour",
            "night, metered pause",
            "day 256 KiB/s",
        ][self.window_preset_idx % 4]
    }

    fn window_preset_spec(&self) -> &'static str {
        [
            "rate=512,metered_rate=64,start=22:00,end=06:00,metered=throttle,battery=pause",
            "rate=0,metered=allow,battery=run",
            "rate=1024,start=23:00,end=07:00,metered=pause,battery=pause",
            "rate=256,metered_rate=64,start=09:00,end=17:00,metered=throttle,battery=run",
        ][self.window_preset_idx % 4]
    }

    fn open_window(&mut self) {
        self.window_dialog = true;
        self.window_pending_record = false;
        self.window_demo = !self.real;
        self.window_note = String::new();
        self.status = tr(&self.locale, "status.window_open", &[]);
        self.pending_focus = Some("window-cycle".into());
    }

    fn window_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "window.note", &[])];
        let job = self.selected_job();
        let preset = TransferWindow::parse_spec(&job.id, self.window_preset_spec(), now_unix())
            .expect("window preset is valid");
        if self.window_demo {
            lines.push(tr(&self.locale, "status.window_demo", &[]));
            lines.extend(preset.lines());
        } else {
            match load_window(&job.job_dir()) {
                Ok(Some(recorded)) => {
                    lines.push(format!("Recorded: {}", recorded.summary()));
                    lines.push(format!("Preset to record: {}", preset.summary()));
                }
                Ok(None) => {
                    lines.push(format!(
                        "No transfer window recorded for job {} yet.",
                        job.id
                    ));
                    lines.extend(preset.lines());
                }
                Err(e) => lines.push(format!(
                    "Transfer-window file refused ({e}); not overwriting it."
                )),
            }
        }
        // Assessment at noon and at 23:00 so both sides of
        // a night window are visible in one dialog.
        for minute in [720u32, 23 * 60] {
            if let Ok(assessment) = preset.assess(minute, false, false, 100 * 1024 * 1024) {
                lines.push(format!(
                    "At {}: {}",
                    clock_label(minute),
                    assessment.summary()
                ));
            }
        }
        if !self.window_note.is_empty() {
            lines.push(self.window_note.clone());
        }
        lines
    }

    fn window_record_action(&mut self) {
        if self.window_demo {
            self.status = tr(&self.locale, "status.window_demo", &[]);
            return;
        }
        let job = self.selected_job();
        if let Err(e) = load_window(&job.job_dir()) {
            self.window_note = format!("Transfer-window file refused ({e}); not overwriting it.");
            self.status = self.window_note.clone();
            return;
        }
        let window =
            match TransferWindow::parse_spec(&job.id, self.window_preset_spec(), now_unix()) {
                Ok(window) => window,
                Err(e) => {
                    self.window_note = format!("Transfer window refused: {e}");
                    self.status = self.window_note.clone();
                    return;
                }
            };
        if !self.window_pending_record {
            self.window_pending_record = true;
            self.window_note = format!(
                "Review: record {} for job {}, then confirm. Assessment only; the daemon does not enforce it yet.",
                window.summary(),
                job.id
            );
            self.status = self.window_note.clone();
            return;
        }
        self.window_pending_record = false;
        match save_window(&job.job_dir(), &window) {
            Ok(_) => {
                self.window_note = format!("Recorded {}", window.summary());
                self.status = self.window_note.clone();
            }
            Err(e) => {
                self.window_note = format!("Transfer window refused: {e}");
                self.status = self.window_note.clone();
            }
        }
    }

    fn open_service(&mut self) {
        self.service_dialog = true;
        self.zone_tick_pending = false;
        self.status = tr(&self.locale, "status.service_open", &[]);
        self.pending_focus = Some("service-kind".into());
    }
    /// Leap-36: two-step stated-zone tick. First press
    /// shows the exact plan/confirm text; second runs it
    /// for real jobs only. Demo jobs refuse and run
    /// nothing.
    fn zone_tick_action(&mut self) {
        if !self.real {
            self.zone_tick_note =
                "Demo jobs are labelled demo data: a zone tick runs only for real jobs from a jobs file; nothing ran."
                    .into();
            self.status = self.zone_tick_note.clone();
            return;
        }
        let zone = self.service_zone();
        let jobs: Vec<BackupJob> = self.jobs.iter().map(|v| v.job.clone()).collect();
        if !self.zone_tick_pending {
            let plan = plan_zone_tick(&jobs, zone, now_unix(), CatchUpPolicy::RunOnceNow);
            self.zone_tick_pending = true;
            self.zone_tick_note = format!("Review: {} Then confirm.", plan.confirm_text());
            self.status = self.zone_tick_note.clone();
            return;
        }
        self.zone_tick_pending = false;
        let tick = run_zone_tick(&jobs, zone, now_unix(), CatchUpPolicy::RunOnceNow);
        self.zone_tick_note = format!(
            "Zone tick in {}: {} ran, {} failed.",
            zone.label(),
            tick.ran(),
            tick.failed()
        );
        self.status = self.zone_tick_note.clone();
        self.refresh_real();
    }

    /// Leap-36 target-health lines for the health dialog:
    /// demo fixture when demo, recorded book beside the
    /// selected job otherwise.
    fn target_health_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.target_title", &[])];
        if !self.real {
            lines.push(tr(&self.locale, "health.target_demo", &[]));
            lines.extend(TargetHealthBook::demo(now_unix()).lines(now_unix(), 3));
        } else {
            let job = self.selected_job();
            match load_target_health(&job.job_dir()) {
                Ok(Some(book)) => lines.extend(book.lines(now_unix(), 4)),
                Ok(None) => lines.push(format!(
                    "No target health recorded for job {} yet; check records its destination {}.",
                    job.id,
                    job.destination.display()
                )),
                Err(e) => lines.push(format!(
                    "Target-health file refused ({e}); not overwriting it."
                )),
            }
        }
        if !self.target_note.is_empty() {
            lines.push(self.target_note.clone());
        }
        lines
    }

    /// Leap-36: two-step local reachability check of the
    /// selected job's destination, recorded in its job
    /// directory. Demo refuses; nothing is contacted.
    fn target_check_action(&mut self) {
        if !self.real {
            self.target_note =
                "Demo target preview (in-memory only): checking is disabled and nothing persists."
                    .into();
            self.status = self.target_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_target_health(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.target_note = format!("Target-health file refused ({e}); not overwriting it.");
                self.status = self.target_note.clone();
                return;
            }
        };
        if book.get(&job.id).is_none() {
            let target = TargetHealth {
                id: job.id.clone(),
                label: job.name.clone(),
                kind: TargetKind::Local,
                location: job.destination.display().to_string(),
                capacity_bytes: None,
                used_bytes: None,
                last_success_unix: last_success_from_history(
                    &load_history(&job.job_dir()),
                    &job.id,
                ),
                last_check_unix: None,
                reachability: Reachability::Unknown,
                stale_after_secs: target_health::DEFAULT_STALE_AFTER_SECS,
            };
            if let Err(e) = book.record(target) {
                self.target_note = format!("Target health refused: {e}");
                self.status = self.target_note.clone();
                return;
            }
        }
        if !self.target_pending {
            self.target_pending = true;
            let plan = book.get(&job.id).unwrap().check_plan().join(" ");
            self.target_note = format!("Review: {plan} Then confirm.");
            self.status = self.target_note.clone();
            return;
        }
        self.target_pending = false;
        match book
            .record_check(&job.id, now_unix())
            .and_then(|lines| save_target_health(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.target_note = lines.join(" ");
                self.status = self.target_note.clone();
            }
            Err(e) => {
                self.target_note = format!("Target check refused: {e}");
                self.status = self.target_note.clone();
            }
        }
    }

    /// Leap-37 job-template lines for the health dialog:
    /// demo fixture when demo, recorded book beside the
    /// selected job otherwise.
    fn template_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.template_title", &[])];
        if !self.real {
            lines.push(tr(&self.locale, "health.template_demo", &[]));
            lines.extend(JobTemplates::demo().lines(3));
        } else {
            let job = self.selected_job();
            match load_job_templates(&job.job_dir()) {
                Ok(Some(book)) => lines.extend(book.lines(3)),
                Ok(None) => lines.push(format!(
                    "No job templates recorded for job {} yet; clone records one from its exact sources, destination, schedule and retention.",
                    job.id
                )),
                Err(e) => lines.push(format!(
                    "Job-templates file refused ({e}); not overwriting it."
                )),
            }
        }
        if !self.template_note.is_empty() {
            lines.push(self.template_note.clone());
        }
        lines
    }

    /// Leap-37: two-step clone of the selected job into a
    /// recorded template in its job directory. Demo
    /// refuses; no job is created and no backup runs.
    fn template_clone_action(&mut self) {
        if !self.real {
            self.template_note =
                "Demo template preview (in-memory only): cloning is disabled and nothing persists."
                    .into();
            self.status = self.template_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_job_templates(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.template_note =
                    format!("Job-templates file refused ({e}); not overwriting it.");
                self.status = self.template_note.clone();
                return;
            }
        };
        let template = JobTemplate {
            name: format!("{} template", job.name),
            sources: job
                .sources
                .iter()
                .map(|s| s.display().to_string())
                .collect(),
            destination: job.destination.display().to_string(),
            schedule: job.schedule.label(),
            retention: job.retention.label(),
            exclusions: job.excludes.len() as u64,
        };
        if !self.template_pending {
            match book.clone_plan(&template) {
                Ok(plan) => {
                    self.template_pending = true;
                    self.template_note = format!("Review: {} Then confirm.", plan.join(" "));
                }
                Err(e) => self.template_note = format!("Job template refused: {e}"),
            }
            self.status = self.template_note.clone();
            return;
        }
        self.template_pending = false;
        match book
            .apply_clone(template)
            .and_then(|lines| save_job_templates(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.template_note = lines.join(" ");
                self.status = self.template_note.clone();
            }
            Err(e) => {
                self.template_note = format!("Job template refused: {e}");
                self.status = self.template_note.clone();
            }
        }
    }

    /// Leap-38 backup-set lines for the health dialog:
    /// demo fixture when demo, recorded book beside the
    /// selected job otherwise.
    fn set_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.set_title", &[])];
        if !self.real {
            lines.push(tr(&self.locale, "health.set_demo", &[]));
            let book = BackupSets::demo();
            if let Some(set) = book.sets.first() {
                lines.push(set.line());
            }
        } else {
            let job = self.selected_job();
            match load_backup_sets(&job.job_dir()) {
                Ok(Some(book)) => {
                    if let Some(set) = book.sets.first() {
                        lines.push(set.line());
                    }
                }
                Ok(None) => lines.push(format!(
                    "No backup sets recorded for job {} yet; recording stores its exact definition as a portable set (secrets excluded).",
                    job.id
                )),
                Err(e) => lines.push(format!(
                    "Backup-sets file refused ({e}); not overwriting it."
                )),
            }
        }
        if !self.set_note.is_empty() {
            lines.push(self.set_note.clone());
        }
        lines
    }

    /// Leap-38: two-step record of the selected job as a
    /// portable backup set in its job directory. Demo
    /// refuses; no job is created and no backup runs.
    fn set_export_action(&mut self) {
        if !self.real {
            self.set_note =
                "Demo backup-set preview (in-memory only): recording is disabled and nothing persists."
                    .into();
            self.status = self.set_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_backup_sets(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.set_note = format!("Backup-sets file refused ({e}); not overwriting it.");
                self.status = self.set_note.clone();
                return;
            }
        };
        let set = BackupSet {
            name: format!("{} set", job.name),
            jobs: vec![SetJob {
                name: job.name.clone(),
                sources: job
                    .sources
                    .iter()
                    .map(|s| s.display().to_string())
                    .collect(),
                destination: job.destination.display().to_string(),
                schedule: job.schedule.label(),
                retention: job.retention.label(),
                exclusions: job.excludes.len() as u64,
            }],
        };
        if !self.set_pending {
            match book.import_plan(&set, ConflictStrategy::Refuse) {
                Ok((_, plan)) => {
                    self.set_pending = true;
                    self.set_note = format!("Review: {} Then confirm.", plan.join(" "));
                }
                Err(e) => self.set_note = format!("Backup set refused: {e}"),
            }
            self.status = self.set_note.clone();
            return;
        }
        self.set_pending = false;
        match book
            .apply_import(&set, ConflictStrategy::Refuse)
            .and_then(|lines| save_backup_sets(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.set_note = lines.join(" ");
                self.status = self.set_note.clone();
            }
            Err(e) => {
                self.set_note = format!("Backup set refused: {e}");
                self.status = self.set_note.clone();
            }
        }
    }

    /// Leap-39 alternate-location restore lines for the
    /// health dialog: demo fixture when demo, recorded book
    /// beside the selected job otherwise.
    fn remap_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.remap_title", &[])];
        if !self.real {
            lines.push(tr(&self.locale, "health.remap_demo", &[]));
            let book = RestoreRemapBook::demo();
            if let Some(plan) = book.plans.first() {
                lines.push(plan.line());
            }
        } else {
            let job = self.selected_job();
            match load_restore_remap(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No alternate-location plans recorded for job {} yet; recording stores a remap plan only and restores nothing.",
                    job.id
                )),
                Err(e) => lines.push(format!(
                    "Restore-remap file refused ({e}); not overwriting it."
                )),
            }
        }
        if !self.remap_note.is_empty() {
            lines.push(self.remap_note.clone());
        }
        lines
    }

    /// Leap-39: two-step record of an alternate-location
    /// plan for the selected job (destination remapped to a
    /// sibling alternate folder, sources as recorded files).
    /// Demo refuses; nothing is restored.
    fn remap_record_action(&mut self) {
        if !self.real {
            self.remap_note =
                "Demo restore-remap preview (in-memory only): recording is disabled and nothing persists or is restored."
                    .into();
            self.status = self.remap_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_restore_remap(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.remap_note = format!("Restore-remap file refused ({e}); not overwriting it.");
                self.status = self.remap_note.clone();
                return;
            }
        };
        // Canonical forward-slash form: a Windows destination
        // recorded verbatim would never prefix-match its own
        // recorded sources in the plan.
        let destination =
            restore_remap_normalise_path(&job.destination.display().to_string(), "destination")
                .unwrap_or_else(|_| job.destination.display().to_string());
        let plan = RestoreRemapPlan {
            name: format!("{} alternate", job.name),
            snapshot: "latest recorded".into(),
            rules: vec![RemapRule {
                from_prefix: destination.clone(),
                to_prefix: format!("{destination}-alternate"),
                conflict: RemapConflictStrategy::Rename,
            }],
            files: job
                .sources
                .iter()
                .map(|s| RestoreFile {
                    path: restore_remap_normalise_path(&s.display().to_string(), "source")
                        .unwrap_or_else(|_| s.display().to_string()),
                    bytes: 0,
                })
                .collect(),
        };
        if !self.remap_pending {
            self.remap_pending = true;
            self.remap_note = format!(
                "Review: record plan {:?} mapping {} to {}-alternate ({} recorded source(s), plan only, restores nothing). Then confirm.",
                plan.name,
                destination,
                destination,
                plan.files.len()
            );
            self.status = self.remap_note.clone();
            return;
        }
        self.remap_pending = false;
        match book
            .record(plan)
            .and_then(|line| save_restore_remap(&job.job_dir(), &book).map(|_| line))
        {
            Ok(line) => {
                self.remap_note = format!("Recorded {line} (plan only; nothing restored)");
                self.status = self.remap_note.clone();
            }
            Err(e) => {
                self.remap_note = format!("Restore remap refused: {e}");
                self.status = self.remap_note.clone();
            }
        }
    }

    /// Leap-39 job dependency lines for the health dialog.
    fn deps_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.deps_title", &[])];
        if !self.real {
            let book = JobDepsBook::demo();
            lines.push(format!(
                "{} {} job(s), {} edge(s).",
                tr(&self.locale, "health.deps_demo", &[]),
                book.nodes.len(),
                book.nodes.iter().map(|n| n.depends_on.len()).sum::<usize>()
            ));
            if let Ok(plan) = book.order_plan() {
                if let Some(wave) = plan.iter().find(|l| l.contains("wave 1:")) {
                    lines.push(wave.trim().to_string());
                }
            }
        } else {
            let job = self.selected_job();
            match load_job_deps(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No dependency graph recorded for job {} yet; recording stores its node only and runs nothing.",
                    job.id
                )),
                Err(e) => lines.push(format!("Job-deps file refused ({e}); not overwriting it.")),
            }
        }
        if !self.deps_note.is_empty() {
            lines.push(self.deps_note.clone());
        }
        lines
    }

    /// Leap-39: two-step record of the selected job as a
    /// dependency-graph node. Demo refuses; runs nothing.
    fn deps_record_action(&mut self) {
        if !self.real {
            self.deps_note =
                "Demo job-deps preview (in-memory only): recording is disabled and nothing persists or runs."
                    .into();
            self.status = self.deps_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_job_deps(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.deps_note = format!("Job-deps file refused ({e}); not overwriting it.");
                self.status = self.deps_note.clone();
                return;
            }
        };
        let node = DepJobNode {
            name: job.name.clone(),
            depends_on: Vec::new(),
            group: "nightly".into(),
            est_minutes: 30,
            enabled: true,
        };
        if !self.deps_pending {
            self.deps_pending = true;
            self.deps_note = format!(
                "Review: record job {:?} as a dependency node (group nightly, ~30 min, plan only, runs nothing). Then confirm.",
                job.name
            );
            self.status = self.deps_note.clone();
            return;
        }
        self.deps_pending = false;
        match book
            .record(node)
            .and_then(|line| save_job_deps(&job.job_dir(), &book).map(|_| line))
        {
            Ok(line) => {
                self.deps_note = format!("Recorded {line} (plan only; nothing runs)");
                self.status = self.deps_note.clone();
            }
            Err(e) => {
                self.deps_note = format!("Job deps refused: {e}");
                self.status = self.deps_note.clone();
            }
        }
    }

    /// Leap-40 job-hook lines for the health dialog.
    fn hooks_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.hooks_title", &[])];
        if !self.real {
            let book = HooksBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.hooks_demo", &[]),
                book.summary()
            ));
            if let Ok(plan) = book.run_plan("pre") {
                if let Some(step) = plan.iter().find(|l| l.contains("[pre]")) {
                    lines.push(step.trim().to_string());
                }
            }
        } else {
            let job = self.selected_job();
            match load_hooks(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No job hooks recorded for job {} yet; recording stores the hook and executes nothing (run a phase explicitly with --hook-run).",
                    job.id
                )),
                Err(e) => lines.push(format!("Job-hooks file refused ({e}); not overwriting it.")),
            }
        }
        if !self.hooks_note.is_empty() {
            lines.push(self.hooks_note.clone());
        }
        lines
    }

    /// Leap-40: two-step record of a pre-job hook for the
    /// selected job. Demo refuses; executes nothing.
    fn hooks_record_action(&mut self) {
        if !self.real {
            self.hooks_note =
                "Demo hooks preview (in-memory only): recording is disabled and nothing persists or runs."
                    .into();
            self.status = self.hooks_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_hooks(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.hooks_note = format!("Job-hooks file refused ({e}); not overwriting it.");
                self.status = self.hooks_note.clone();
                return;
            }
        };
        let hook = Hook {
            id: "pre-job-check".into(),
            phase: HookPhase::Pre,
            program: "/usr/local/bin/pre-job-check".into(),
            timeout_secs: 60,
            on_failure: HookFailure::Abort,
            enabled: true,
            env_names: vec!["BACKUP_JOB".into()],
        };
        if !self.hooks_pending {
            self.hooks_pending = true;
            self.hooks_note = format!(
                "Review: record pre-job hook {:?} ({}) for job {:?} (recording executes nothing; --hook-run runs a phase). Then confirm.",
                hook.id, hook.program, job.name
            );
            self.status = self.hooks_note.clone();
            return;
        }
        self.hooks_pending = false;
        match book
            .record(hook)
            .and_then(|line| save_hooks(&job.job_dir(), &book).map(|_| line))
        {
            Ok(line) => {
                self.hooks_note =
                    format!("Recorded {line} (nothing executed; --hook-run runs a phase)");
                self.status = self.hooks_note.clone();
            }
            Err(e) => {
                self.hooks_note = format!("Job hooks refused: {e}");
                self.status = self.hooks_note.clone();
            }
        }
    }

    /// Leap-40 media-rotation lines for the health dialog.
    fn media_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.media_title", &[])];
        if !self.real {
            let book = MediaRotationBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.media_demo", &[]),
                book.summary()
            ));
            if let Some(next) = book
                .next_plan(19010)
                .iter()
                .find(|l| l.starts_with("Next medium:"))
            {
                lines.push(next.clone());
            }
        } else {
            let job = self.selected_job();
            match load_media_rotation(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No media pool recorded for job {} yet; recording stores facts only and probes no drive.",
                    job.id
                )),
                Err(e) => {
                    lines.push(format!("Media-rotation file refused ({e}); not overwriting it."))
                }
            }
        }
        if !self.media_note.is_empty() {
            lines.push(self.media_note.clone());
        }
        lines
    }

    /// Leap-40: two-step record of one media item for the
    /// selected job. Demo refuses; probes nothing.
    fn media_record_action(&mut self) {
        if !self.real {
            self.media_note =
                "Demo media preview (in-memory only): recording is disabled and nothing persists or is probed."
                    .into();
            self.status = self.media_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_media_rotation(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.media_note = format!("Media-rotation file refused ({e}); not overwriting it.");
                self.status = self.media_note.clone();
                return;
            }
        };
        let item = MediaItem {
            id: "media-a".into(),
            label: "Rotation A".into(),
            kind: MediaKind::Disk,
            capacity_gb: 2000,
            state: MediaState::Available,
            last_used_day: 0,
            writes: 0,
        };
        if !self.media_pending {
            self.media_pending = true;
            self.media_note = format!(
                "Review: record media {:?} ({:?}, {} GB, available) for job {:?} (recorded facts only). Then confirm.",
                item.id, item.label, item.capacity_gb, job.name
            );
            self.status = self.media_note.clone();
            return;
        }
        self.media_pending = false;
        match book
            .record(item)
            .and_then(|line| save_media_rotation(&job.job_dir(), &book).map(|_| line))
        {
            Ok(line) => {
                self.media_note = format!("Recorded {line} (facts only; no drive probed)");
                self.status = self.media_note.clone();
            }
            Err(e) => {
                self.media_note = format!("Media rotation refused: {e}");
                self.status = self.media_note.clone();
            }
        }
    }

    /// Leap-41 encryption-audit lines for the health dialog.
    fn audit_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.audit_title", &[])];
        if !self.real {
            let book = EncryptionAuditBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.audit_demo", &[]),
                book.summary()
            ));
            if let Some(finding) = book
                .all_findings(1000)
                .into_iter()
                .find(|l| l.starts_with("critical:"))
            {
                lines.push(finding);
            }
        } else {
            let job = self.selected_job();
            match load_encryption_audit(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No encryption posture recorded for job {} yet; recording stores facts only, never key material.",
                    job.id
                )),
                Err(e) => {
                    lines.push(format!("Encryption-audit file refused ({e}); not overwriting it."))
                }
            }
        }
        if !self.audit_note.is_empty() {
            lines.push(self.audit_note.clone());
        }
        lines
    }

    /// Leap-41: two-step record of encryption posture for
    /// the selected job. Demo refuses; no key material.
    fn audit_record_action(&mut self) {
        if !self.real {
            self.audit_note =
                "Demo encryption-audit preview (in-memory only): recording is disabled and nothing persists."
                    .into();
            self.status = self.audit_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_encryption_audit(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.audit_note =
                    format!("Encryption-audit file refused ({e}); not overwriting it.");
                self.status = self.audit_note.clone();
                return;
            }
        };
        let entry = AuditEntry {
            job: job.id.clone(),
            algorithm: Algorithm::Aes256,
            key_bits: 256,
            key_age_days: 0,
            coverage_pct: 100,
            last_verified_day: 0,
            enabled: true,
        };
        if !self.audit_pending {
            self.audit_pending = true;
            self.audit_note = format!(
                "Review: record posture aes-256 256-bit, 100% coverage for job {:?} (facts only, no key material). Then confirm.",
                job.name
            );
            self.status = self.audit_note.clone();
            return;
        }
        self.audit_pending = false;
        match book
            .record(entry)
            .and_then(|line| save_encryption_audit(&job.job_dir(), &book).map(|_| line))
        {
            Ok(line) => {
                self.audit_note = format!("Recorded {line} (facts only; nothing re-encrypted)");
                self.status = self.audit_note.clone();
            }
            Err(e) => {
                self.audit_note = format!("Encryption audit refused: {e}");
                self.status = self.audit_note.clone();
            }
        }
    }

    /// Leap-42 restore-tags lines for the health dialog.
    fn tags_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.tags_title", &[])];
        if !self.real {
            let book = RestoreTagsBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.tags_demo", &[]),
                book.summary()
            ));
            if let Some(finding) = book
                .findings(500)
                .into_iter()
                .find(|l| l.starts_with("expiry-candidate:"))
            {
                lines.push(finding);
            }
        } else {
            let job = self.selected_job();
            match load_restore_tags(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No restore points recorded for job {} yet; recording stores tags/pins only, no snapshot is pinned.",
                    job.id
                )),
                Err(e) => lines.push(format!("Restore-tags file refused ({e}); not overwriting it.")),
            }
        }
        if !self.tags_note.is_empty() {
            lines.push(self.tags_note.clone());
        }
        lines
    }

    /// Leap-42: two-step pin record for the selected job.
    /// Demo refuses; no snapshot is pinned on a backend.
    fn tags_record_action(&mut self) {
        if !self.real {
            self.tags_note =
                "Demo restore-tags preview (in-memory only): recording is disabled and nothing persists or is pinned."
                    .into();
            self.status = self.tags_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_restore_tags(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.tags_note = format!("Restore-tags file refused ({e}); not overwriting it.");
                self.status = self.tags_note.clone();
                return;
            }
        };
        let spec = format!("{}-manual|0|0|manual|1|panel pin", job.id);
        if !self.tags_pending {
            self.tags_pending = true;
            self.tags_note = format!(
                "Review: record pinned point {:?} for job {:?} (record only, no snapshot pinned). Then confirm.",
                format!("{}-manual", job.id), job.name
            );
            self.status = self.tags_note.clone();
            return;
        }
        self.tags_pending = false;
        match book
            .apply_record(&spec)
            .and_then(|lines| save_restore_tags(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.tags_note = lines.first().cloned().unwrap_or_default();
                self.status = self.tags_note.clone();
            }
            Err(e) => {
                self.tags_note = format!("Restore tags refused: {e}");
                self.status = self.tags_note.clone();
            }
        }
    }

    /// Leap-42 job-priority lines for the health dialog.
    fn priority_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.priority_title", &[])];
        if !self.real {
            let book = JobPriorityBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.priority_demo", &[]),
                book.summary()
            ));
            if let Some(finding) = book
                .findings(500)
                .into_iter()
                .find(|l| l.starts_with("starvation:"))
            {
                lines.push(finding);
            }
        } else {
            let job = self.selected_job();
            match load_job_priority(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No job priority recorded for job {} yet; recording stores the queue model only.",
                    job.id
                )),
                Err(e) => lines.push(format!("Job-priority file refused ({e}); not overwriting it.")),
            }
        }
        if !self.priority_note.is_empty() {
            lines.push(self.priority_note.clone());
        }
        lines
    }

    /// Leap-42: two-step priority record for the selected
    /// job. Demo refuses; no scheduler is touched.
    fn priority_record_action(&mut self) {
        if !self.real {
            self.priority_note =
                "Demo job-priority preview (in-memory only): recording is disabled and nothing persists or runs."
                    .into();
            self.status = self.priority_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_job_priority(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.priority_note =
                    format!("Job-priority file refused ({e}); not overwriting it.");
                self.status = self.priority_note.clone();
                return;
            }
        };
        let spec = format!("{}|normal|50|0|60|queued", job.id);
        if !self.priority_pending {
            self.priority_pending = true;
            self.priority_note = format!(
                "Review: record job {:?} as normal priority weight 50 queued (model only). Then confirm.",
                job.name
            );
            self.status = self.priority_note.clone();
            return;
        }
        self.priority_pending = false;
        match book
            .apply_record(&spec)
            .and_then(|lines| save_job_priority(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.priority_note = lines.first().cloned().unwrap_or_default();
                self.status = self.priority_note.clone();
            }
            Err(e) => {
                self.priority_note = format!("Job priority refused: {e}");
                self.status = self.priority_note.clone();
            }
        }
    }

    /// Leap-44 job-health lines for the health dialog.
    fn job_health_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.job_health_title", &[])];
        if !self.real {
            let book = JobHealthBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.job_health_demo", &[]),
                book.summary()
            ));
            if let Some(finding) = book
                .findings(21001)
                .into_iter()
                .find(|l| l.starts_with("latest-failed:"))
            {
                lines.push(finding);
            }
        } else {
            let job = self.selected_job();
            match load_job_health(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No job health recorded for job {} yet; recording stores recorded facts and computed scores only.",
                    job.id
                )),
                Err(e) => lines.push(format!("Job-health file refused ({e}); not overwriting it.")),
            }
        }
        if !self.job_health_note.is_empty() {
            lines.push(self.job_health_note.clone());
        }
        lines
    }

    /// Leap-44: two-step health record for the selected
    /// job. Demo refuses; no job is run or repaired.
    fn job_health_record_action(&mut self) {
        if !self.real {
            self.job_health_note =
                "Demo job-health preview (in-memory only): recording is disabled and nothing persists, runs or is repaired."
                    .into();
            self.status = self.job_health_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_job_health(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.job_health_note =
                    format!("Job-health file refused ({e}); not overwriting it.");
                self.status = self.job_health_note.clone();
                return;
            }
        };
        let today = now_unix() / 86_400;
        let spec = format!("{}|{today}|0|1|0|0|0|50", job.id);
        if !self.job_health_pending {
            self.job_health_pending = true;
            self.job_health_note = format!(
                "Review: record health facts for job {:?} as of day {today} (recorded facts only). Then confirm.",
                job.name
            );
            self.status = self.job_health_note.clone();
            return;
        }
        self.job_health_pending = false;
        match book
            .apply_record(&spec)
            .and_then(|lines| save_job_health(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.job_health_note = lines.first().cloned().unwrap_or_default();
                self.status = self.job_health_note.clone();
            }
            Err(e) => {
                self.job_health_note = format!("Job health refused: {e}");
                self.status = self.job_health_note.clone();
            }
        }
    }

    /// Leap-45 restore-compare lines for the health dialog.
    fn restore_compare_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.restore_compare_title", &[])];
        if !self.real {
            let book = RestoreCompareBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.restore_compare_demo", &[]),
                book.summary()
            ));
            if let Some(finding) = book
                .findings()
                .into_iter()
                .find(|l| l.starts_with("size-shrink:"))
            {
                lines.push(finding);
            }
        } else {
            let job = self.selected_job();
            match load_restore_compare(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No restore-point comparison recorded for job {} yet; recording stores recorded counts and tag/pin state only.",
                    job.id
                )),
                Err(e) => lines.push(format!(
                    "Restore-compare file refused ({e}); not overwriting it."
                )),
            }
        }
        if !self.restore_compare_note.is_empty() {
            lines.push(self.restore_compare_note.clone());
        }
        lines
    }

    /// Leap-45: two-step health record for the selected
    /// job. Demo refuses; no snapshot is read or restored.
    fn restore_compare_record_action(&mut self) {
        if !self.real {
            self.restore_compare_note =
                "Demo restore-compare preview (in-memory only): recording is disabled and nothing persists, is restored or deleted."
                    .into();
            self.status = self.restore_compare_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_restore_compare(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.restore_compare_note =
                    format!("Restore-compare file refused ({e}); not overwriting it.");
                self.status = self.restore_compare_note.clone();
                return;
            }
        };
        let today = now_unix() / 86_400;
        let spec = format!("snap-{today}|{today}|0|0|0|0|0|-|no");
        if !self.restore_compare_pending {
            self.restore_compare_pending = true;
            self.restore_compare_note = format!(
                "Review: record restore point snap-{today} for job {:?} (recorded counts only). Then confirm.",
                job.name
            );
            self.status = self.restore_compare_note.clone();
            return;
        }
        self.restore_compare_pending = false;
        match book
            .apply_record(&spec)
            .and_then(|lines| save_restore_compare(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.restore_compare_note = lines.first().cloned().unwrap_or_default();
                self.status = self.restore_compare_note.clone();
            }
            Err(e) => {
                self.restore_compare_note = format!("Restore compare refused: {e}");
                self.status = self.restore_compare_note.clone();
            }
        }
    }

    /// Leap-46 notification-rules lines for the health dialog.
    fn notification_rules_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.notification_rules_title", &[])];
        if !self.real {
            let book = NotificationRulesBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.notification_rules_demo", &[]),
                book.summary()
            ));
            if let Some(finding) = book
                .findings()
                .into_iter()
                .find(|l| l.starts_with("unthrottled-success:"))
            {
                lines.push(finding);
            }
        } else {
            let job = self.selected_job();
            match load_notification_rules(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!(
                    "No notification rules recorded for job {} yet; recording stores rule labels only and sends nothing.",
                    job.id
                )),
                Err(e) => lines.push(format!(
                    "Notification-rules file refused ({e}); not overwriting it."
                )),
            }
        }
        if !self.notification_rules_note.is_empty() {
            lines.push(self.notification_rules_note.clone());
        }
        lines
    }

    /// Leap-46: two-step health record for the selected
    /// job. Demo refuses; nothing is sent.
    fn notification_rules_record_action(&mut self) {
        if !self.real {
            self.notification_rules_note =
                "Demo notification-rules preview (in-memory only): recording is disabled and nothing persists or is sent."
                    .into();
            self.status = self.notification_rules_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_notification_rules(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.notification_rules_note =
                    format!("Notification-rules file refused ({e}); not overwriting it.");
                self.status = self.notification_rules_note.clone();
                return;
            }
        };
        let spec = "Failure desktop|failure|critical|desktop|0|0|0|yes";
        if !self.notification_rules_pending {
            self.notification_rules_pending = true;
            self.notification_rules_note = format!(
                "Review: record the failure-desktop notification rule for job {:?} (recorded rules only). Then confirm.",
                job.name
            );
            self.status = self.notification_rules_note.clone();
            return;
        }
        self.notification_rules_pending = false;
        match book
            .apply_record(spec)
            .and_then(|lines| save_notification_rules(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.notification_rules_note = lines.first().cloned().unwrap_or_default();
                self.status = self.notification_rules_note.clone();
            }
            Err(e) => {
                self.notification_rules_note = format!("Notification rules refused: {e}");
                self.status = self.notification_rules_note.clone();
            }
        }
    }

    fn catalog_search_lines(&self) -> Vec<String> {
        let mut lines = vec![tr(&self.locale, "health.catalog_search_title", &[])];
        if !self.real {
            let book = CatalogSearchBook::demo();
            lines.push(format!(
                "{} {}",
                tr(&self.locale, "health.catalog_search_demo", &[]),
                book.summary()
            ));
            if let Some(f) = book
                .findings()
                .into_iter()
                .find(|l| l.starts_with("truncated:"))
            {
                lines.push(f);
            }
        } else {
            let job = self.selected_job();
            match load_catalog_search(&job.job_dir()) {
                Ok(Some(book)) => lines.push(book.summary()),
                Ok(None) => lines.push(format!("No catalog queries recorded for job {} yet; recording stores query labels only and searches nothing.", job.id)),
                Err(e) => lines.push(format!("Catalog-search file refused ({e}); not overwriting it.")),
            }
        }
        if !self.catalog_search_note.is_empty() {
            lines.push(self.catalog_search_note.clone());
        }
        lines
    }
    fn catalog_search_record_action(&mut self) {
        if !self.real {
            self.catalog_search_note = "Demo catalog-search preview (in-memory only): recording is disabled and nothing persists or is searched.".into();
            self.status = self.catalog_search_note.clone();
            return;
        }
        let job = self.selected_job();
        let mut book = match load_catalog_search(&job.job_dir()) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                self.catalog_search_note =
                    format!("Catalog-search file refused ({e}); not overwriting it.");
                self.status = self.catalog_search_note.clone();
                return;
            }
        };
        if !self.catalog_search_pending {
            self.catalog_search_pending = true;
            self.catalog_search_note = format!("Review: record the invoices catalog query for job {:?} (recorded only). Then confirm.", job.name);
            self.status = self.catalog_search_note.clone();
            return;
        }
        self.catalog_search_pending = false;
        match book
            .apply_record("Invoices|files|invoice-2026|42|latest|saved")
            .and_then(|lines| save_catalog_search(&job.job_dir(), &book).map(|_| lines))
        {
            Ok(lines) => {
                self.catalog_search_note = lines.first().cloned().unwrap_or_default();
                self.status = self.catalog_search_note.clone();
            }
            Err(e) => {
                self.catalog_search_note = format!("Catalog search refused: {e}");
                self.status = self.catalog_search_note.clone();
            }
        }
    }
    fn orch_run_action(&mut self) {
        if !self.real {
            self.orch_note =
                "demo jobs are labelled demo data: a tick runs only for real jobs from a jobs file"
                    .into();
            self.status = self.orch_note.clone();
            return;
        }
        let plan = self.orch_plan();
        if !plan.blockers.is_empty() {
            self.orch_note = format!("orchestration blocked: {}", plan.blockers.join("; "));
            self.status = self.orch_note.clone();
            return;
        }
        let fingerprint = plan.fingerprint();
        match self.orch_pending_run.take() {
            Some(pending) if pending == fingerprint => {
                let jobs: Vec<BackupJob> = self.jobs.iter().map(|v| v.job.clone()).collect();
                let tick = run_due_jobs_orchestrated(
                    &jobs,
                    now_unix(),
                    CatchUpPolicy::RunOnceNow,
                    &self.orch_policy_gui(),
                );
                self.orch_note = format!(
                    "orchestrated tick: {} ran, {} failed, {} deferred (fingerprint {})",
                    tick.ran(),
                    tick.failed(),
                    tick.deferred(),
                    tick.plan.fingerprint()
                );
                self.status = self.orch_note.clone();
                self.refresh_real();
            }
            _ => {
                self.orch_pending_run = Some(fingerprint.clone());
                self.orch_note = format!(
                    "review the wave plan, then confirm: {} job(s) in {} wave(s), fingerprint {fingerprint}",
                    plan.planned_count(),
                    plan.waves.len()
                );
                self.status = self.orch_note.clone();
            }
        }
    }
    fn shared_jobs_line(&self) -> String {
        let jobs = self.shared_jobs();
        tr(
            &self.locale,
            "shared.jobs_line",
            &[
                ("count", &jobs.len().to_string()),
                (
                    "jobs",
                    &jobs
                        .iter()
                        .map(|j| j.name.clone())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            ],
        )
    }
    fn shared_set_note(&mut self, note: String) {
        self.status = note.clone();
        self.shared_note = note;
    }
    fn open_shared(&mut self) {
        let seed_error = if self.real {
            None
        } else {
            self.ensure_demo_shared_jobs().err()
        };
        let job = self.bundle_job();
        // Default beside the selected job's destination parent,
        // like the CLI examples; the operator can retype it.
        let base = job
            .destination
            .parent()
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        self.shared_path = base.join("shared-chunks").display().to_string();
        self.shared_pending = None;
        self.shared_note = String::new();
        self.shared_dialog = true;
        self.status = tr(&self.locale, "status.shared_open", &[]);
        if let Some(error) = seed_error {
            self.shared_set_note(format!("demo shared jobs could not be seeded: {error}"));
        }
        self.pending_focus = Some("shared-path".into());
    }
    /// Two-step migration: first press plans (writes nothing),
    /// second press executes exactly that fingerprint/path/
    /// retire choice; execution re-plans under every job lock
    /// and refuses a changed inventory.
    fn shared_plan_action(&mut self) {
        let path = self.shared_path.trim().to_string();
        if path.is_empty() {
            self.shared_set_note("shared store refused: the shared store folder is empty".into());
            return;
        }
        if let Some(SharedPending::Migrate {
            path: planned,
            fingerprint,
            retire,
        }) = self.shared_pending.take()
        {
            if planned != path || retire != self.shared_retire {
                self.shared_set_note(
                    "shared store path or retire choice changed since planning; plan again".into(),
                );
                return;
            }
            let jobs = self.shared_jobs();
            match execute_shared_store_migration(
                &jobs,
                std::path::Path::new(&path),
                &SharedStorePolicy::default(),
                &fingerprint,
                retire,
            ) {
                Ok(report) => {
                    let note = report.summary();
                    if self.real {
                        self.refresh_real();
                    }
                    self.shared_set_note(note);
                }
                Err(e) => self.shared_set_note(format!("shared store migration failed: {e}")),
            }
            return;
        }
        let jobs = self.shared_jobs();
        match plan_shared_store_for_jobs(
            &jobs,
            std::path::Path::new(&path),
            &SharedStorePolicy::default(),
        ) {
            Ok(plan) => {
                let summary = plan.summary();
                if plan.verdict == SharedStoreVerdict::Blocked {
                    self.shared_pending = None;
                    self.shared_set_note(summary);
                } else {
                    self.shared_pending = Some(SharedPending::Migrate {
                        path: path.clone(),
                        fingerprint: plan.fingerprint.clone(),
                        retire: self.shared_retire,
                    });
                    self.shared_set_note(format!(
                        "{summary} — press Confirm migration to copy, verify and repoint every job{} (fingerprint {})",
                        if self.shared_retire {
                            ", then retire per-job copies after a healthy verify"
                        } else {
                            " (per-job copies are kept)"
                        },
                        plan.fingerprint
                    ));
                }
            }
            Err(e) => {
                self.shared_pending = None;
                self.shared_set_note(format!("shared store plan failed: {e}"));
            }
        }
    }
    /// Two-step shared GC: first press plans (deletes
    /// nothing), second executes exactly that fingerprint;
    /// execution locks every job and re-plans.
    fn shared_gc_action(&mut self) {
        let path = self.shared_path.trim().to_string();
        if path.is_empty() {
            self.shared_set_note("shared GC refused: the shared store folder is empty".into());
            return;
        }
        if let Some(SharedPending::Gc {
            path: planned,
            fingerprint,
        }) = self.shared_pending.take()
        {
            if planned != path {
                self.shared_set_note("shared store path changed since planning; plan again".into());
                return;
            }
            let jobs = self.shared_jobs();
            match execute_shared_store_gc(&jobs, std::path::Path::new(&path), &fingerprint) {
                Ok(report) => self.shared_set_note(report.summary()),
                Err(e) => self.shared_set_note(format!("shared GC failed: {e}")),
            }
            return;
        }
        // Planning GC while a migration confirm is armed
        // replaces it: only one destructive confirm at a time.
        self.shared_pending = None;
        let jobs = self.shared_jobs();
        match plan_shared_store_gc(&jobs, std::path::Path::new(&path)) {
            Ok(plan) => {
                let summary = plan.summary();
                self.shared_pending = Some(SharedPending::Gc {
                    path: path.clone(),
                    fingerprint: plan.fingerprint.clone(),
                });
                self.shared_set_note(format!(
                    "{summary} — press Confirm GC to delete only the unreferenced chunks (fingerprint {})",
                    plan.fingerprint
                ));
            }
            Err(e) => self.shared_set_note(format!("shared GC plan failed: {e}")),
        }
    }

    fn open_bundle(&mut self) {
        let job = self.bundle_job();
        let snap_id = self
            .active_snapshot()
            .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "snapshot".to_string());
        self.bundle_path = job
            .destination
            .join(format!("{}-{snap_id}.crabbundle", job.id))
            .display()
            .to_string();
        self.bundle_pending_import = None;
        self.bundle_note = String::new();
        self.bundle_dialog = true;
        self.status = self.bundle_snapshot_line();
        self.pending_focus = Some("bundle-path".into());
    }

    fn bundle_export(&mut self) {
        let path = self.bundle_path.trim().to_string();
        if path.is_empty() {
            self.bundle_set_note("bundle export refused: the bundle file path is empty".into());
            return;
        }
        let Some(snapshot) = self.active_snapshot() else {
            self.bundle_set_note(tr(&self.locale, "bundle.no_snapshot", &[]));
            return;
        };
        match export_bundle(&snapshot, std::path::Path::new(&path)) {
            Ok(info) => self.bundle_set_note(format!(
                "{}: {} -> {path}",
                tr(&self.locale, "bundle.export", &[]),
                info.summary()
            )),
            Err(e) => self.bundle_set_note(format!("bundle export failed: {e}")),
        }
    }

    fn bundle_inspect(&mut self) {
        let path = self.bundle_path.trim().to_string();
        if path.is_empty() {
            self.bundle_set_note("bundle inspect refused: the bundle file path is empty".into());
            return;
        }
        let (policy, warning) = self.bundle_policy();
        match inspect_bundle_with_trust(std::path::Path::new(&path), &policy) {
            Ok((_manifest, info)) => {
                let mut note = format!(
                    "{}: {}",
                    tr(&self.locale, "bundle.inspect", &[]),
                    info.summary()
                );
                if let Some(w) = warning {
                    note.push_str(&format!("; {w}"));
                }
                self.bundle_set_note(note);
            }
            Err(e) => self.bundle_set_note(format!("bundle inspect failed: {e}")),
        }
    }

    /// Two-step import, like repair: first press plans and
    /// writes nothing, second press executes exactly that
    /// path/destination (execution re-inspects fresh under
    /// the same trust policy).
    fn bundle_import(&mut self) {
        let path = self.bundle_path.trim().to_string();
        if path.is_empty() {
            self.bundle_set_note("bundle import refused: the bundle file path is empty".into());
            return;
        }
        let job = self.bundle_job();
        let (policy, warning) = self.bundle_policy();
        if let Some((pending_path, _plan)) = self.bundle_pending_import.take() {
            if pending_path == path {
                match execute_bundle_import_with_trust(
                    std::path::Path::new(&path),
                    &job.destination,
                    &policy,
                ) {
                    Ok(report) => {
                        let mut note = format!(
                            "imported snapshot {} ({} new chunk(s), {} reused, {} legacy file(s), {})",
                            report.snapshot_id,
                            report.new_chunks,
                            report.reused_chunks,
                            report.legacy_files,
                            report.signature.label()
                        );
                        if let Some(w) = warning {
                            note.push_str(&format!("; {w}"));
                        }
                        self.bundle_set_note(note);
                        if self.real {
                            self.refresh_real();
                        }
                    }
                    Err(e) => self.bundle_set_note(format!("bundle import failed: {e}")),
                }
                return;
            }
            // Path changed since planning: dropped, re-plan.
        }
        match plan_bundle_import_with_trust(std::path::Path::new(&path), &job.destination, &policy)
        {
            Ok(plan) => {
                let mut note = format!(
                    "{}: {} - press Confirm import to land it",
                    tr(&self.locale, "bundle.import", &[]),
                    plan.summary()
                );
                if let Some(w) = warning {
                    note.push_str(&format!("; {w}"));
                }
                if !plan.snapshot_exists {
                    self.bundle_pending_import = Some((path, plan));
                }
                self.bundle_set_note(note);
            }
            Err(e) => self.bundle_set_note(format!("bundle import plan failed: {e}")),
        }
    }

    // ---- Manage dialog (Leap-26) ----

    fn manage_jobs(&self) -> Vec<BackupJob> {
        if self.real {
            self.jobs.iter().map(|v| v.job.clone()).collect()
        } else {
            vec![Self::demo_job()]
        }
    }

    fn manage_default_path(&self) -> String {
        let job = self.bundle_job();
        match self.manage_tab {
            ManageTab::Keys => {
                let dir = job
                    .signing_key_file
                    .as_ref()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .or_else(|| job.destination.parent().map(|d| d.to_path_buf()))
                    .unwrap_or_else(|| job.destination.clone());
                dir.join("signing-key-next.txt").display().to_string()
            }
            ManageTab::Shared => job
                .destination
                .parent()
                .map(|d| d.join("shared-store"))
                .unwrap_or_else(|| job.destination.join("shared-store"))
                .display()
                .to_string(),
            ManageTab::Orchestration => String::new(),
        }
    }

    fn open_manage(&mut self) {
        self.rotate_dialog = false;
        self.rotate_pending = None;
        self.manage_dialog = true;
        self.manage_pending = None;
        self.manage_note = String::new();
        self.manage_path = self.manage_default_path();
        self.status = tr(&self.locale, "dialog.manage_title", &[]);
        if self.manage_tab != ManageTab::Orchestration {
            self.pending_focus = Some("manage-path".into());
        }
    }

    fn manage_summary(&self) -> String {
        let job = self.bundle_job();
        match self.manage_tab {
            ManageTab::Keys => {
                let key = match &job.signing_key_file {
                    Some(path) => match load_signing_seed(path) {
                        Ok(seed) => format!(
                            "auto-sign key {} (id {})",
                            path.display(),
                            signing_key_id(&public_key_for_seed(&seed))
                        ),
                        Err(e) => {
                            format!("auto-sign key {} cannot load ({e})", path.display())
                        }
                    },
                    None => "no auto-sign key yet".to_string(),
                };
                tr(
                    &self.locale,
                    "manage.summary_keys",
                    &[("job", &job.name), ("key", &key)],
                )
            }
            ManageTab::Shared => tr(
                &self.locale,
                "manage.summary_shared",
                &[("count", &self.manage_jobs().len().to_string())],
            ),
            ManageTab::Orchestration => tr(&self.locale, "manage.summary_orch", &[]),
        }
    }

    fn manage_action_labels(&self) -> Vec<String> {
        let job = self.bundle_job();
        let pending = &self.manage_pending;
        match self.manage_tab {
            ManageTab::Keys => {
                let rotate_pending = matches!(pending, Some(ManagePending::Rotate { .. }));
                vec![
                    tr(
                        &self.locale,
                        if job.signing_key_file.is_some() {
                            if rotate_pending {
                                "manage.confirm_rotate"
                            } else {
                                "manage.rotate"
                            }
                        } else if rotate_pending {
                            "manage.confirm_generate"
                        } else {
                            "manage.generate"
                        },
                        &[],
                    ),
                    tr(&self.locale, "manage.verify_sigs", &[]),
                ]
            }
            ManageTab::Shared => vec![
                tr(
                    &self.locale,
                    if matches!(pending, Some(ManagePending::SharedMigrate { .. })) {
                        "manage.confirm_migrate"
                    } else {
                        "manage.plan_migrate"
                    },
                    &[],
                ),
                tr(
                    &self.locale,
                    if matches!(pending, Some(ManagePending::SharedGc { .. })) {
                        "manage.confirm_gc"
                    } else {
                        "manage.plan_gc"
                    },
                    &[],
                ),
                tr(
                    &self.locale,
                    if self.manage_retire {
                        "manage.retire_on"
                    } else {
                        "manage.retire_off"
                    },
                    &[],
                ),
            ],
            ManageTab::Orchestration => vec![
                tr(&self.locale, "manage.plan_waves", &[]),
                tr(
                    &self.locale,
                    if matches!(pending, Some(ManagePending::OrchRun { .. })) {
                        "manage.confirm_run"
                    } else {
                        "manage.run_due"
                    },
                    &[],
                ),
            ],
        }
    }

    fn manage_set_note(&mut self, note: String) {
        self.status = note.clone();
        self.manage_note = note;
    }

    fn manage_action(&mut self, index: usize) {
        match (self.manage_tab, index) {
            (ManageTab::Keys, 0) => self.manage_rotate(),
            (ManageTab::Keys, 1) | (ManageTab::Keys, 2) => self.manage_verify_sigs(),
            (ManageTab::Shared, 0) => self.manage_shared_migrate(),
            (ManageTab::Shared, 1) => self.manage_shared_gc(),
            (ManageTab::Shared, 2) => {
                self.manage_retire = !self.manage_retire;
                // The retire choice is part of the reviewed
                // plan; toggling discards a pending confirm.
                if matches!(
                    self.manage_pending,
                    Some(ManagePending::SharedMigrate { .. })
                ) {
                    self.manage_pending = None;
                }
                self.manage_set_note(format!(
                    "retire per-job copies after migration: {}",
                    if self.manage_retire {
                        "on (deleted last, per job, only after snapshots verify against the shared store)"
                    } else {
                        "off (per-job copies kept; saving not yet realized)"
                    }
                ));
            }
            (ManageTab::Orchestration, 0) => self.manage_orch_plan(false),
            (ManageTab::Orchestration, 1) => self.manage_orch_plan(true),
            _ => {}
        }
    }

    /// Generate/rotate ceremony, two-step: first press names
    /// exactly what will happen and writes nothing; second
    /// press generates the fresh seed (create-new, owner-only),
    /// re-signs every snapshot with it, then points the jobs
    /// file at it. The old seed file is never touched, so
    /// bundles/snapshots signed with it stay verifiable by
    /// anyone holding its public key.
    fn manage_rotate(&mut self) {
        let path = self.manage_path.trim().to_string();
        if path.is_empty() {
            self.manage_set_note("key ceremony refused: the new seed path is empty".into());
            return;
        }
        if !self.real || self.jobs_path.is_none() {
            self.manage_set_note(
                "key ceremony refused: demo data has no jobs file to point at a new key; open a real jobs file first"
                    .into(),
            );
            return;
        }
        let job = self.selected_job();
        let confirmed = matches!(
            &self.manage_pending,
            Some(ManagePending::Rotate { job_id, new_path })
                if *job_id == job.id && *new_path == path
        );
        if !confirmed {
            let old = match &job.signing_key_file {
                Some(old_path) => match load_signing_seed(old_path) {
                    Ok(seed) => format!(
                        "current key {} (id {}) stays untouched",
                        old_path.display(),
                        signing_key_id(&public_key_for_seed(&seed))
                    ),
                    Err(e) => format!(
                        "current key {} cannot load ({e}); it stays untouched",
                        old_path.display()
                    ),
                },
                None => "job has no auto-sign key yet".to_string(),
            };
            self.manage_pending = Some(ManagePending::Rotate {
                job_id: job.id.clone(),
                new_path: path.clone(),
            });
            self.manage_set_note(format!(
                "plan only: generate a fresh seed at {path} (create-new, owner-only), re-sign {} snapshot(s) of {}, then update the jobs file; {old}. Press confirm to run the ceremony.",
                list_snapshots(&job).len(),
                job.name
            ));
            return;
        }
        self.manage_pending = None;
        let public = match generate_signing_key(std::path::Path::new(&path)) {
            Ok(public) => public,
            Err(e) => {
                self.manage_set_note(format!("key ceremony failed before anything changed: {e}"));
                return;
            }
        };
        let seed = match load_signing_seed(std::path::Path::new(&path)) {
            Ok(seed) => seed,
            Err(e) => {
                self.manage_set_note(format!(
                    "new seed created at {path} but could not be loaded back ({e}); jobs file unchanged, nothing re-signed"
                ));
                return;
            }
        };
        let signed = if list_snapshots(&job).is_empty() {
            0
        } else {
            match sign_all_manifests(&job, &seed, now_unix()) {
                Ok(sigs) => sigs.len(),
                Err(e) => {
                    self.manage_set_note(format!(
                        "new seed created at {path} (key id {}) but re-signing failed ({e}); jobs file unchanged, earlier sidecars may already carry the new key",
                        signing_key_id(&public)
                    ));
                    return;
                }
            }
        };
        // Point the jobs file at the new seed last, so a
        // failure above never leaves auto-sign aimed at a
        // key that did not finish the ceremony.
        let jobs_path = self.jobs_path.clone().unwrap();
        let persist = load_jobs_file(&jobs_path).and_then(|mut jobs| {
            let mut found = false;
            for j in &mut jobs {
                if j.id == job.id {
                    j.signing_key_file = Some(PathBuf::from(&path));
                    found = true;
                }
            }
            if !found {
                return Err(BackupError::Invalid(format!(
                    "job {} no longer in the jobs file",
                    job.id
                )));
            }
            save_jobs_file(&jobs_path, &jobs)
        });
        match persist {
            Ok(()) => {
                self.refresh_real();
                self.manage_set_note(format!(
                    "key ceremony complete: {} now auto-signs with key id {} (public key {}); {signed} snapshot(s) re-signed; old seed file kept untouched for verifying older bundles",
                    job.name,
                    signing_key_id(&public),
                    hex(&public)
                ));
            }
            Err(e) => self.manage_set_note(format!(
                "new seed at {path} (key id {}) and {signed} snapshot(s) re-signed, but the jobs file could not be updated ({e}); auto-sign still points at the old key until the jobs file is fixed",
                signing_key_id(&public)
            )),
        }
    }

    fn manage_verify_sigs(&mut self) {
        let job = self.bundle_job();
        let (policy, warning) = self.bundle_policy();
        let report = verify_job_signatures(&job, &policy.trusted_keys);
        let mut note = format!(
            "signature verification for {}: {} (trusted = this job's own auto-sign key only)",
            job.name,
            report.summary()
        );
        for (id, verdict) in report.rows.iter().take(6) {
            note.push_str(&format!("; {id}: {}", verdict.label()));
        }
        if let Some(w) = warning {
            note.push_str(&format!("; {w}"));
        }
        self.manage_set_note(note);
    }

    fn manage_shared_migrate(&mut self) {
        let path = self.manage_path.trim().to_string();
        if path.is_empty() {
            self.manage_set_note("shared-store migration refused: the store path is empty".into());
            return;
        }
        let jobs = self.manage_jobs();
        if let Some(ManagePending::SharedMigrate {
            path: pending_path,
            fingerprint,
            retire,
        }) = self.manage_pending.take()
        {
            if pending_path == path && retire == self.manage_retire {
                match execute_shared_store_migration(
                    &jobs,
                    std::path::Path::new(&path),
                    &SharedStorePolicy::default(),
                    &fingerprint,
                    retire,
                ) {
                    Ok(report) => {
                        self.manage_set_note(report.report_lines().join("; "));
                        if self.real {
                            self.refresh_real();
                        }
                    }
                    Err(e) => self.manage_set_note(format!("shared-store migration failed: {e}")),
                }
                return;
            }
        }
        match plan_shared_store_for_jobs(
            &jobs,
            std::path::Path::new(&path),
            &SharedStorePolicy::default(),
        ) {
            Ok(plan) => {
                let mut note = format!(
                    "plan only (fingerprint {}): {}",
                    plan.fingerprint,
                    plan.summary()
                );
                for blocker in plan.blockers.iter().take(4) {
                    note.push_str(&format!("; blocker: {blocker}"));
                }
                if plan.verdict == SharedStoreVerdict::Recommend {
                    note.push_str(&format!(
                        "; press Confirm migration to copy the union into {path}, repoint {} job(s){}",
                        jobs.len(),
                        if self.manage_retire {
                            " and retire per-job copies after verification"
                        } else {
                            " (per-job copies kept)"
                        }
                    ));
                    self.manage_pending = Some(ManagePending::SharedMigrate {
                        path,
                        fingerprint: plan.fingerprint.clone(),
                        retire: self.manage_retire,
                    });
                }
                self.manage_set_note(note);
            }
            Err(e) => self.manage_set_note(format!("shared-store plan failed: {e}")),
        }
    }

    fn manage_shared_gc(&mut self) {
        let path = self.manage_path.trim().to_string();
        if path.is_empty() {
            self.manage_set_note("shared-store GC refused: the store path is empty".into());
            return;
        }
        let jobs = self.manage_jobs();
        if let Some(ManagePending::SharedGc {
            path: pending_path,
            fingerprint,
        }) = self.manage_pending.take()
        {
            if pending_path == path {
                match execute_shared_store_gc(&jobs, std::path::Path::new(&path), &fingerprint) {
                    Ok(report) => self.manage_set_note(report.summary()),
                    Err(e) => self.manage_set_note(format!("shared-store GC failed: {e}")),
                }
                return;
            }
        }
        match plan_shared_store_gc(&jobs, std::path::Path::new(&path)) {
            Ok(plan) => {
                let mut note = format!(
                    "plan only (fingerprint {}): {}",
                    plan.fingerprint,
                    plan.summary()
                );
                if !plan.unreferenced.is_empty() {
                    note.push_str("; press Confirm GC to delete exactly the unreferenced chunks");
                    self.manage_pending = Some(ManagePending::SharedGc {
                        path,
                        fingerprint: plan.fingerprint.clone(),
                    });
                }
                self.manage_set_note(note);
            }
            Err(e) => self.manage_set_note(format!("shared-store GC plan failed: {e}")),
        }
    }

    /// Orchestration: `run=false` plans only; `run=true` is
    /// the two-step run (first press plans + arms, second
    /// press executes exactly that fingerprint, re-planning
    /// fresh and refusing if the wave shape changed).
    fn manage_orch_plan(&mut self, run: bool) {
        let jobs = self.manage_jobs();
        let now = now_unix();
        let policy = OrchestrationPolicy {
            now_unix: now,
            ..OrchestrationPolicy::default()
        };
        if run {
            if let Some(ManagePending::OrchRun { fingerprint }) = self.manage_pending.take() {
                let (plan, _, _) =
                    plan_due_orchestration(&jobs, now, CatchUpPolicy::RunOnceNow, &policy);
                if plan.fingerprint() != fingerprint {
                    self.manage_set_note(format!(
                        "orchestration plan changed since review (fingerprint {} != confirmed {fingerprint}); nothing ran, plan again",
                        plan.fingerprint()
                    ));
                    return;
                }
                let tick =
                    run_due_jobs_orchestrated(&jobs, now, CatchUpPolicy::RunOnceNow, &policy);
                self.manage_set_note(format!(
                    "orchestrated tick: {} ran, {} failed, {} deferred (fingerprint {}); retention/GC are separate plan-first actions",
                    tick.ran(),
                    tick.failed(),
                    tick.deferred(),
                    tick.plan.fingerprint()
                ));
                if self.real {
                    self.refresh_real();
                }
                return;
            }
        }
        let (plan, _, _) = plan_due_orchestration(&jobs, now, CatchUpPolicy::RunOnceNow, &policy);
        let mut note = format!("plan only: {}", plan.report_text().replace('\n', "; "));
        if run && plan.can_run() {
            note.push_str("; press Confirm run to execute these waves");
            self.manage_pending = Some(ManagePending::OrchRun {
                fingerprint: plan.fingerprint(),
            });
        } else if run {
            note.push_str("; nothing due or blockers present, run not armed");
        }
        self.manage_set_note(note);
    }

    fn restore_plan_summary(&self) -> String {
        match self.active_snapshot() {
            None => tr(
                &self.locale,
                if self.real {
                    "status.plan_no_snapshot"
                } else {
                    "status.plan_no_demo"
                },
                &[],
            ),
            Some(dir) => {
                let target = self.restore_target();
                match plan_restore(&dir, &target, self.policy) {
                    Ok(plan) => tr(
                        &self.locale,
                        "status.plan_summary",
                        &[
                            ("id", &plan.snapshot_id),
                            ("target", &target.display().to_string()),
                            ("summary", &plan.summary()),
                            ("bytes", &human_bytes(plan.writable_bytes())),
                        ],
                    ),
                    Err(e) => tr(
                        &self.locale,
                        "status.plan_failed",
                        &[("error", &e.to_string())],
                    ),
                }
            }
        }
    }

    fn demo_job() -> BackupJob {
        let root = Self::demo_root();
        BackupJob::new(
            "Documents",
            vec![root.join("documents")],
            root.join("backups"),
        )
    }

    /// Health dialog lines: chain integrity, snapshot compare,
    /// GFS retention plan and due assessment (engine modules).
    fn health_lines(&self) -> Vec<String> {
        let job = if self.real {
            self.selected_job()
        } else {
            Self::demo_job()
        };
        let snapshots = list_snapshots(&job);
        if snapshots.is_empty() {
            let mut lines = if self.real {
                vec![
                    tr(&self.locale, "health.no_snapshots", &[("name", &job.name)]),
                    tr(&self.locale, "health.backup_twice", &[]),
                    tr(
                        &self.locale,
                        "health.snapshots_land",
                        &[("path", &job.snapshots_dir().display().to_string())],
                    ),
                ]
            } else {
                vec![
                    tr(&self.locale, "health.no_demo", &[]),
                    tr(&self.locale, "health.run_demo_twice", &[]),
                    tr(&self.locale, "health.temp_only", &[]),
                ]
            };
            lines.extend(self.target_health_lines());
            lines.extend(self.template_lines());
            lines.extend(self.set_lines());
            lines.extend(self.remap_lines());
            lines.extend(self.deps_lines());
            lines.extend(self.hooks_lines());
            lines.extend(self.media_lines());
            lines.extend(self.audit_lines());
            lines.extend(self.tags_lines());
            lines.extend(self.priority_lines());
            lines.extend(self.job_health_lines());
            lines.extend(self.restore_compare_lines());
            lines.extend(self.notification_rules_lines());
            lines.extend(self.catalog_search_lines());
            return lines;
        }
        let mut lines = vec![tr(
            &self.locale,
            "health.snapshots_for",
            &[
                ("count", &snapshots.len().to_string()),
                ("name", &job.name),
                ("path", &job.snapshots_dir().display().to_string()),
            ],
        )];
        let chain = integrity::verify_chain(&job);
        lines.push(tr(
            &self.locale,
            "health.chain",
            &[("summary", &chain.summary())],
        ));
        for issue in chain.issues.iter().take(3) {
            lines.push(tr(
                &self.locale,
                "health.issue",
                &[("id", &issue.snapshot_id), ("detail", &issue.detail)],
            ));
        }
        for warning in chain.warnings.iter().take(2) {
            lines.push(tr(
                &self.locale,
                "health.warning",
                &[("id", &warning.snapshot_id), ("detail", &warning.detail)],
            ));
        }
        if snapshots.len() >= 2 {
            let a = &snapshots[snapshots.len() - 2];
            let b = &snapshots[snapshots.len() - 1];
            match compare_snapshots(&a.dir, &b.dir) {
                Ok(diff) => lines.push(tr(
                    &self.locale,
                    "health.compare",
                    &[("summary", &diff.summary())],
                )),
                Err(e) => lines.push(tr(
                    &self.locale,
                    "health.compare_failed",
                    &[("error", &e.to_string())],
                )),
            }
        } else {
            lines.push(tr(
                &self.locale,
                if self.real {
                    "health.compare_needs_two"
                } else {
                    "health.compare_needs_two_demo"
                },
                &[],
            ));
        }
        let stamps: Vec<(String, u64)> = snapshots
            .iter()
            .map(|s| (s.id.clone(), s.manifest.created_unix))
            .collect();
        let decisions = plan_gfs_retention(&stamps, &GfsPolicy::default(), now_unix());
        let keep = decisions.iter().filter(|d| d.keep).count();
        lines.push(tr(
            &self.locale,
            "health.retention",
            &[
                ("keep", &keep.to_string()),
                ("prune", &(decisions.len() - keep).to_string()),
            ],
        ));
        let last = snapshots.last().map(|s| s.manifest.created_unix);
        let due = assess_job(&job, last, now_unix(), 3600);
        lines.push(tr(
            &self.locale,
            "health.schedule",
            &[("state", &format!("{:?}", due.state))],
        ));
        lines.push(tr(&self.locale, "health.exports", &[]));
        lines.extend(self.target_health_lines());
        lines.extend(self.template_lines());
        lines.extend(self.set_lines());
        lines.extend(self.remap_lines());
        lines.extend(self.deps_lines());
        lines.extend(self.hooks_lines());
        lines.extend(self.media_lines());
        lines.extend(self.audit_lines());
        lines.extend(self.tags_lines());
        lines.extend(self.priority_lines());
        lines.extend(self.job_health_lines());
        lines.extend(self.restore_compare_lines());
        lines.extend(self.notification_rules_lines());
        lines.extend(self.catalog_search_lines());
        lines
    }

    /// Timeline report lines for the dialog: the same engine
    /// report as `--timeline` (chain health, growth, churn,
    /// most-changed, deleted/recoverable), bounded rows, plus
    /// one file's version history when a path is typed.
    /// Read-only; honest empty state with no snapshots.
    /// Timeline file-picker candidates (Leap-28): paths from
    /// every snapshot (latest + deleted/recoverable),
    /// most-changed first, filtered by the typed text unless
    /// it is already an exact path. Bounded rows + exact total.
    fn timeline_candidates(&self) -> (Vec<String>, usize) {
        let job = if self.real {
            self.selected_job()
        } else {
            Self::demo_job()
        };
        let snapshots = list_snapshots(&job);
        if snapshots.is_empty() {
            return (Vec::new(), 0);
        }
        let manifests: Vec<_> = snapshots.into_iter().map(|s| s.manifest).collect();
        match Timeline::new(manifests) {
            Ok(timeline) => {
                let typed = self.timeline_file.trim();
                // Exact path selected: show it alone so the
                // picker confirms the choice instead of
                // re-filtering to near matches.
                let (rows, total) = timeline.picker_candidates(typed, 5);
                if rows.iter().any(|r| r == typed) {
                    (vec![typed.to_string()], 1)
                } else {
                    (rows, total)
                }
            }
            Err(_) => (Vec::new(), 0),
        }
    }

    fn timeline_lines(&self) -> Vec<String> {
        let job = if self.real {
            self.selected_job()
        } else {
            Self::demo_job()
        };
        let snapshots = list_snapshots(&job);
        if snapshots.is_empty() {
            return vec![
                tr(
                    &self.locale,
                    "timeline.no_snapshots",
                    &[("name", &job.name)],
                ),
                tr(&self.locale, "timeline.run_first", &[]),
            ];
        }
        let manifests: Vec<_> = snapshots.into_iter().map(|s| s.manifest).collect();
        match Timeline::new(manifests) {
            Ok(timeline) => {
                let file = self.timeline_file.trim();
                // Only an exact picked/typed path gets a
                // history section; a partial filter is picker
                // input, not a claim about a file.
                let exact = !file.is_empty()
                    && timeline
                        .picker_candidates(file, 5)
                        .0
                        .iter()
                        .any(|r| r == file);
                timeline.report_lines(&TimelineReportOptions {
                    file: if exact { Some(file.to_string()) } else { None },
                    at_unix: None,
                    quota_bytes: None,
                    limit: 5,
                })
            }
            Err(e) => vec![tr(
                &self.locale,
                "timeline.failed",
                &[("error", &e.to_string())],
            )],
        }
    }

    fn open_timeline(&mut self) {
        self.timeline_dialog = true;
        self.status = tr(&self.locale, "status.timeline_open", &[]);
        self.pending_focus = Some("timeline-file".into());
    }

    fn execute_restore_action(&mut self) {
        let Some(dir) = self.active_snapshot() else {
            self.status = tr(
                &self.locale,
                if self.real {
                    "status.restore_no_snapshot"
                } else {
                    "status.restore_run_demo"
                },
                &[],
            );
            return;
        };
        let target = self.restore_target();
        match plan_restore(&dir, &target, self.policy).and_then(|p| execute_restore(&p)) {
            Ok(r) => {
                self.status = tr(
                    &self.locale,
                    "status.restored",
                    &[
                        ("target", &target.display().to_string()),
                        ("copied", &r.copied.to_string()),
                        ("overwritten", &r.overwritten.to_string()),
                        ("renamed", &r.renamed.to_string()),
                        ("skipped", &r.skipped.to_string()),
                        ("metadata", &r.metadata_updated.to_string()),
                        ("empty", &r.empty_dirs_created.to_string()),
                        (
                            "links",
                            &(r.links_created + r.links_replaced + r.links_renamed).to_string(),
                        ),
                        ("dirmeta", &r.dir_metadata_applied.to_string()),
                    ],
                );
                self.dialog = false;
            }
            Err(e) => {
                self.status = tr(
                    &self.locale,
                    "status.restore_refused",
                    &[("error", &e.to_string())],
                )
            }
        }
    }
}

// ---------- layout ----------
/// Job rows visible at once; the rest are a page/scroll away.
const JOBS_PER_PAGE: usize = 3;

struct Layout {
    theme_btns: [Rect; 3],
    run_btn: Rect,
    job_rows: Vec<Rect>,
    jobs_panel: Rect,
    prev_jobs_btn: Rect,
    next_jobs_btn: Rect,
    detail: Rect,
    history: Rect,
    verify_btn: Rect,
    restore_btn: Rect,
    backup_btn: Rect,
    health_btn: Rect,
    bundle_btn: Rect,
    rotate_btn: Rect,
    timeline_btn: Rect,
    shared_btn: Rect,
    orch_btn: Rect,
    service_btn: Rect,
    verify_sched_btn: Rect,
    kit_btn: Rect,
    window_btn: Rect,
    new_job_btn: Rect,
    edit_job_btn: Rect,
    toggle_job_btn: Rect,
    repair_btn: Rect,
    manage_btn: Rect,
}
fn layout(w: f32, _h: f32, job_count: usize, job_scroll: usize) -> Layout {
    let margin = 24.0;
    let theme_x = w - margin - 188.0 - 12.0 - 192.0;
    let jobs_panel = Rect::new(margin, 92.0, 300.0, 452.0);
    let visible = job_count.saturating_sub(job_scroll).min(JOBS_PER_PAGE);
    let job_rows = (0..visible)
        .map(|i| Rect::new(margin + 12.0, 138.0 + i as f32 * 112.0, 276.0, 104.0))
        .collect();
    let detail = Rect::new(340.0, 92.0, w - 340.0 - margin, 300.0);
    Layout {
        theme_btns: [
            Rect::new(theme_x, 20.0, 64.0, 36.0),
            Rect::new(theme_x + 64.0, 20.0, 64.0, 36.0),
            Rect::new(theme_x + 128.0, 20.0, 64.0, 36.0),
        ],
        run_btn: Rect::new(w - margin - 188.0, 20.0, 188.0, 36.0),
        job_rows,
        jobs_panel,
        prev_jobs_btn: Rect::new(margin + 12.0, 476.0, 88.0, 30.0),
        next_jobs_btn: Rect::new(margin + 200.0, 476.0, 88.0, 30.0),
        detail,
        history: Rect::new(340.0, 496.0, w - 340.0 - margin, 200.0),
        backup_btn: Rect::new(340.0, 404.0, 176.0, 36.0),
        verify_btn: Rect::new(528.0, 404.0, 148.0, 36.0),
        restore_btn: Rect::new(688.0, 404.0, 176.0, 36.0),
        health_btn: Rect::new(876.0, 404.0, 132.0, 36.0),
        bundle_btn: Rect::new(1020.0, 404.0, 136.0, 36.0),
        // Second button row, thirteen actions: the twelve
        // Leap-35-era dialogs plus Manage (Leap-26), widths
        // rebalanced with 4px gaps to fit 340..=1156.
        new_job_btn: Rect::new(340.0, 448.0, 48.0, 36.0),
        edit_job_btn: Rect::new(392.0, 448.0, 48.0, 36.0),
        toggle_job_btn: Rect::new(444.0, 448.0, 56.0, 36.0),
        repair_btn: Rect::new(504.0, 448.0, 60.0, 36.0),
        timeline_btn: Rect::new(568.0, 448.0, 60.0, 36.0),
        shared_btn: Rect::new(632.0, 448.0, 64.0, 36.0),
        rotate_btn: Rect::new(700.0, 448.0, 56.0, 36.0),
        orch_btn: Rect::new(760.0, 448.0, 72.0, 36.0),
        service_btn: Rect::new(836.0, 448.0, 60.0, 36.0),
        verify_sched_btn: Rect::new(900.0, 448.0, 56.0, 36.0),
        kit_btn: Rect::new(960.0, 448.0, 72.0, 36.0),
        window_btn: Rect::new(1036.0, 448.0, 56.0, 36.0),
        manage_btn: Rect::new(1096.0, 448.0, 60.0, 36.0),
    }
}
fn dialog_rect(w: f32, h: f32) -> Rect {
    // 460 tall: the plan summary (files, empty directories,
    // symlinks, directory metadata) wraps to five lines for
    // the demo snapshot; at 400 the last segments were cut.
    Rect::new((w - 580.0) / 2.0, (h - 460.0) / 2.0, 580.0, 460.0)
}
const POLICIES: [ConflictPolicy; 5] = [
    ConflictPolicy::KeepBoth,
    ConflictPolicy::KeepNewer,
    ConflictPolicy::Overwrite,
    ConflictPolicy::SkipExisting,
    ConflictPolicy::FailOnConflict,
];
fn restore_dialog_buttons(w: f32, h: f32) -> (Rect, Rect) {
    let d = dialog_rect(w, h);
    (
        Rect::new(d.right() - 336.0, d.bottom() - 56.0, 190.0, 36.0),
        Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0),
    )
}
fn health_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let lines = app.health_lines();
    let dw = (w - 160.0).min(860.0);
    let dh = (294.0 + lines.len() as f32 * 19.0).min(h - 40.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn health_close_rect(d: Rect) -> Rect {
    Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0)
}
fn health_target_rect(d: Rect) -> Rect {
    // Leap-42: health buttons are 160px, four across, so
    // tags/priority fit without a fourth row.
    Rect::new(d.x() + 24.0, d.bottom() - 200.0, 160.0, 36.0)
}
fn health_template_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 196.0, d.bottom() - 200.0, 160.0, 36.0)
}
fn health_set_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 368.0, d.bottom() - 200.0, 160.0, 36.0)
}
fn health_remap_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.bottom() - 152.0, 160.0, 36.0)
}
fn health_deps_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 196.0, d.bottom() - 152.0, 160.0, 36.0)
}
fn health_hooks_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.bottom() - 104.0, 160.0, 36.0)
}
fn health_media_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 196.0, d.bottom() - 104.0, 160.0, 36.0)
}
fn health_audit_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 368.0, d.bottom() - 152.0, 160.0, 36.0)
}
fn health_tags_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 540.0, d.bottom() - 200.0, 160.0, 36.0)
}
fn health_priority_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 540.0, d.bottom() - 152.0, 160.0, 36.0)
}
fn health_job_health_rect(d: Rect) -> Rect {
    // Leap-44 fills the free third-row slot beside
    // hooks/media; Close stays at the right edge.
    Rect::new(d.x() + 368.0, d.bottom() - 104.0, 160.0, 36.0)
}
fn health_restore_compare_rect(d: Rect) -> Rect {
    // Leap-45 adds a fourth button row; the rows above
    // shift up 48px and the dialog grows by the same.
    Rect::new(d.x() + 24.0, d.bottom() - 56.0, 160.0, 36.0)
}
fn health_notification_rules_rect(d: Rect) -> Rect {
    // Leap-46 fills the free fourth-row slot beside
    // restore-compare; Close stays at the right edge.
    Rect::new(d.x() + 196.0, d.bottom() - 56.0, 160.0, 36.0)
}
fn health_catalog_search_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 368.0, d.bottom() - 56.0, 160.0, 36.0)
}
fn timeline_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let lines = app.timeline_lines().len().min(12);
    let candidates = app.timeline_candidates().0.len().max(1);
    let dw = (w - 160.0).min(760.0);
    // Report lines + picker label/rows/count + filter field
    // + buttons, sized to what is shown, inside the modal.
    let dh = (270.0 + lines as f32 * 23.0 + candidates as f32 * 32.0)
        .max(420.0)
        .min(h - 40.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn timeline_field_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.bottom() - 112.0, d.width() - 48.0, 38.0)
}
/// Picker rows (up to 5) directly above the filter field.
fn timeline_picker_rects(d: Rect, count: usize) -> Vec<Rect> {
    let field = timeline_field_rect(d);
    let count = count.min(5);
    let start = field.y() - 36.0 - count as f32 * 32.0;
    (0..count)
        .map(|i| {
            Rect::new(
                d.x() + 24.0,
                start + i as f32 * 32.0,
                d.width() - 48.0,
                28.0,
            )
        })
        .collect()
}
fn timeline_button_rects(d: Rect) -> (Rect, Rect) {
    (
        Rect::new(d.right() - 274.0, d.bottom() - 56.0, 130.0, 36.0),
        Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0),
    )
}
fn bundle_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(700.0);
    Rect::new((w - dw) / 2.0, (h - 400.0) / 2.0, dw, 400.0)
}
fn bundle_field_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.y() + 168.0, d.width() - 48.0, 38.0)
}
/// Export / Inspect / Import(plan or confirm) / Close.
fn bundle_button_rects(d: Rect) -> [Rect; 4] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 176.0, 36.0),
        Rect::new(d.x() + 212.0, y, 130.0, 36.0),
        Rect::new(d.x() + 354.0, y, 160.0, 36.0),
        Rect::new(d.right() - 134.0, y, 110.0, 36.0),
    ]
}
fn manage_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(720.0);
    let dh = (h - 80.0).min(520.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn manage_tab_rects(d: Rect) -> [Rect; 3] {
    [0, 1, 2].map(|i| Rect::new(d.x() + 24.0 + i as f32 * 162.0, d.y() + 56.0, 150.0, 34.0))
}
fn manage_field_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.y() + 202.0, d.width() - 48.0, 38.0)
}
/// Action buttons (up to three) + Close.
fn manage_button_rects(d: Rect) -> [Rect; 4] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 190.0, 36.0),
        Rect::new(d.x() + 226.0, y, 170.0, 36.0),
        Rect::new(d.x() + 408.0, y, 170.0, 36.0),
        Rect::new(d.right() - 134.0, y, 110.0, 36.0),
    ]
}
fn shared_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(720.0);
    Rect::new((w - dw) / 2.0, (h - 440.0) / 2.0, dw, 440.0)
}
fn shared_field_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.y() + 176.0, d.width() - 48.0, 38.0)
}
fn shared_retire_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.y() + 224.0, d.width() - 48.0, 28.0)
}
/// Plan/confirm migration, Plan/confirm GC, Close.
fn shared_button_rects(d: Rect) -> [Rect; 3] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 190.0, 36.0),
        Rect::new(d.x() + 226.0, y, 150.0, 36.0),
        Rect::new(d.right() - 134.0, y, 110.0, 36.0),
    ]
}
fn orch_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(760.0);
    Rect::new((w - dw) / 2.0, (h - 500.0) / 2.0, dw, 500.0)
}
/// Parallel stepper / failure policy / simulate / run / close.
fn orch_button_rects(d: Rect) -> [Rect; 5] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 120.0, 36.0),
        Rect::new(d.x() + 152.0, y, 190.0, 36.0),
        Rect::new(d.x() + 350.0, y, 150.0, 36.0),
        Rect::new(d.right() - 216.0, y, 104.0, 36.0),
        Rect::new(d.right() - 104.0, y, 80.0, 36.0),
    ]
}
fn service_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(760.0);
    Rect::new((w - dw) / 2.0, (h - 600.0) / 2.0, dw, 600.0)
}
/// Scheduler kind / tick interval / stated zone / zone
/// tick run / close (two rows, no overlap at 760 wide).
fn service_button_rects(d: Rect) -> [Rect; 5] {
    let y = d.bottom() - 104.0;
    [
        Rect::new(d.x() + 24.0, y, 240.0, 36.0),
        Rect::new(d.x() + 276.0, y, 140.0, 36.0),
        Rect::new(d.x() + 428.0, y, 200.0, 36.0),
        Rect::new(d.x() + 24.0, y + 48.0, 280.0, 36.0),
        Rect::new(d.right() - 104.0, y + 48.0, 80.0, 36.0),
    ]
}
fn policy_rows(w: f32, h: f32) -> [Rect; 5] {
    let d = dialog_rect(w, h);
    // Five policies (Leap-9 added keep-newer) in the same
    // dialog: 34px pitch keeps the last row above the summary.
    [0, 1, 2, 3, 4].map(|i| {
        Rect::new(
            d.x() + 24.0,
            d.y() + 118.0 + i as f32 * 34.0,
            d.width() - 48.0,
            30.0,
        )
    })
}

fn editor_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(720.0);
    let dh = (h - 40.0).min(680.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

/// (field id, i18n label key, hint key, input rect) in Tab order.
fn editor_fields(w: f32, h: f32) -> Vec<(&'static str, &'static str, Option<&'static str>, Rect)> {
    let d = editor_dialog_rect(w, h);
    let x = d.x() + 24.0;
    let fw = d.width() - 48.0;
    let row = |i: usize| Rect::new(x, d.y() + 92.0 + i as f32 * 58.0, fw, 34.0);
    vec![
        ("editor-field:name", "editor.name", None, row(0)),
        (
            "editor-field:sources",
            "editor.sources",
            Some("editor.sources_hint"),
            row(1),
        ),
        (
            "editor-field:destination",
            "editor.destination",
            None,
            row(2),
        ),
        (
            "editor-field:excludes",
            "editor.excludes",
            Some("editor.excludes_hint"),
            row(3),
        ),
        (
            "editor-field:schedule",
            "editor.schedule",
            Some("editor.schedule_hint"),
            Rect::new(x, d.y() + 92.0 + 4.0 * 58.0, fw - 150.0, 34.0),
        ),
        (
            "editor-field:retention",
            "editor.retention",
            Some("editor.retention_hint"),
            Rect::new(x, d.y() + 92.0 + 5.0 * 58.0, 220.0, 34.0),
        ),
        (
            "editor-field:orchestration",
            "editor.orchestration",
            Some("editor.orchestration_hint"),
            row(6),
        ),
        (
            "editor-field:signing-key",
            "editor.signing_key",
            Some("editor.signing_key_hint"),
            row(7),
        ),
    ]
}

fn editor_cycle_rect(w: f32, h: f32) -> Rect {
    let d = editor_dialog_rect(w, h);
    Rect::new(
        d.right() - 24.0 - 138.0,
        d.y() + 92.0 + 4.0 * 58.0,
        138.0,
        36.0,
    )
}
fn editor_enabled_rect(w: f32, h: f32) -> Rect {
    let d = editor_dialog_rect(w, h);
    Rect::new(d.x() + 24.0 + 244.0, d.y() + 92.0 + 5.0 * 58.0, 180.0, 36.0)
}
fn editor_button_rects(w: f32, h: f32) -> (Rect, Rect, Rect) {
    let d = editor_dialog_rect(w, h);
    (
        Rect::new(d.x() + 24.0, d.bottom() - 56.0, 170.0, 36.0),
        Rect::new(d.right() - 24.0 - 270.0, d.bottom() - 56.0, 120.0, 36.0),
        Rect::new(d.right() - 24.0 - 138.0, d.bottom() - 56.0, 138.0, 36.0),
    )
}
fn cancel_backup_rect(w: f32, h: f32) -> Rect {
    Rect::new(w - 24.0 - 150.0, h - 44.0, 150.0, 32.0)
}

// ---------- drawing ----------
fn panel(app: &App, p: &mut Painter, r: Rect) {
    if app.pal.kind == ThemeKind::Glass {
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(90),
        );
        p.glass_panel(r, 14.0, app.pal.panel, 6.0);
    } else {
        p.rounded_rect(r, 14.0, app.pal.panel);
    }
    p.border(r, 14.0, 1.0, app.pal.border);
}

fn button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, primary: bool) {
    let hovered = r.contains(app.hover);
    let pal = app.a11y.palette(app.pal.kind);
    let style = if primary {
        suite::Btn::Accent
    } else {
        suite::Btn::Normal
    };
    suite::button_surface(
        p,
        r,
        style,
        &pal,
        suite::BtnState {
            hover: hovered,
            ..Default::default()
        },
    );
    text.draw_center(
        p,
        label,
        r.center().x,
        r.center().y + 5.0,
        13.5,
        if primary { Color::WHITE } else { app.pal.text },
    );
}

fn button_enabled(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, enabled: bool) {
    if enabled {
        button(app, text, p, r, label, false);
    } else {
        p.rounded_rect(r, 8.0, app.pal.chip.with_alpha(120));
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 5.0,
            13.5,
            app.pal.faint,
        );
    }
}

fn pill(
    app: &App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    label: &str,
    fill: Color,
    fg: Color,
) -> f32 {
    let w = text.width(label, 11.5) + 18.0;
    let r = Rect::new(x, y, w, 22.0);
    p.rounded_rect(r, 11.0, fill);
    text.draw_center(p, label, r.center().x, r.center().y + 4.0, 11.5, fg);
    let _ = app;
    w
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = &app.pal;
    let l = layout(w, h, app.jobs.len(), app.job_scroll);
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    suite::draw_background(&mut p, w, h, pal.kind, &app.a11y.palette(pal.kind));

    // Navy OS header band (shared suite chrome); click rects unchanged.
    let sub_owned = tr(&app.locale, "app.subtitle", &[]);
    let sub = sub_owned.as_str();
    let run_label = tr(
        &app.locale,
        if app.real {
            "action.backup_now"
        } else {
            "action.run_demo"
        },
        &[],
    );
    suite::draw_os_header_ex(
        &mut p,
        w,
        "Crabby Backup",
        sub,
        pal.kind,
        &app.a11y.palette(pal.kind),
        l.theme_btns,
        l.theme_btns[0].x(),
        Some((
            run_label.as_str(),
            l.run_btn,
            l.run_btn.contains(app.hover),
            true,
        )),
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );
    pill(
        app,
        text,
        &mut p,
        77.0 + text.width(sub, 12.5) + 12.0,
        42.0,
        &tr(
            &app.locale,
            if app.real {
                "badge.real_jobs"
            } else {
                "badge.demo_data"
            },
            &[],
        ),
        CRAB.with_alpha(72),
        Color::rgb(0xff, 0xb3, 0x8a),
    );

    draw_jobs(app, text, &mut p, &l);
    draw_detail(app, text, &mut p, &l);

    button(
        app,
        text,
        &mut p,
        l.backup_btn,
        &tr(
            &app.locale,
            if app.real {
                "action.backup_now"
            } else {
                "action.backup_demo"
            },
            &[],
        ),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.verify_btn,
        &tr(&app.locale, "action.verify", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.restore_btn,
        &tr(&app.locale, "action.restore_plan", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.health_btn,
        &tr(&app.locale, "action.health_short", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.bundle_btn,
        &tr(&app.locale, "action.bundle", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.rotate_btn,
        &tr(&app.locale, "action.rotate_key", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.timeline_btn,
        &tr(&app.locale, "action.timeline", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.shared_btn,
        &tr(&app.locale, "action.shared_store", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.orch_btn,
        &tr(&app.locale, "action.orchestration", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.verify_sched_btn,
        &tr(&app.locale, "action.verify_schedule", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.kit_btn,
        &tr(&app.locale, "action.recovery_kit", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.window_btn,
        &tr(&app.locale, "action.transfer_window", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.service_btn,
        &tr(&app.locale, "action.service", &[]),
        false,
    );
    button(
        app,
        text,
        &mut p,
        l.new_job_btn,
        &tr(&app.locale, "action.new_job", &[]),
        false,
    );
    button_enabled(
        app,
        text,
        &mut p,
        l.edit_job_btn,
        &tr(&app.locale, "action.edit_job", &[]),
        app.real,
    );
    let toggle_key = if app
        .jobs
        .get(app.selected)
        .map(|v| v.job.enabled)
        .unwrap_or(true)
    {
        "action.disable_job"
    } else {
        "action.enable_job"
    };
    button_enabled(
        app,
        text,
        &mut p,
        l.toggle_job_btn,
        &tr(&app.locale, toggle_key, &[]),
        app.real,
    );

    button(
        app,
        text,
        &mut p,
        l.repair_btn,
        &tr(
            &app.locale,
            if app.pending_repair.is_some() {
                "action.repair_confirm"
            } else {
                "action.repair"
            },
            &[],
        ),
        app.pending_repair.is_some(),
    );

    button(
        app,
        text,
        &mut p,
        l.manage_btn,
        &tr(&app.locale, "action.manage", &[]),
        false,
    );

    draw_history(app, text, &mut p, &l);

    // Footer status (the progress bar replaces it mid-backup).
    if app.backup_task.is_none() {
        text.draw(
            &mut p,
            &text.fit(&app.status, 12.5, w - 360.0),
            24.0,
            h - 18.0,
            12.5,
            pal.muted,
        );
        text.draw_right(
            &mut p,
            &tr(&app.locale, "footer.exports", &[]),
            w - 24.0,
            h - 18.0,
            12.5,
            pal.faint,
        );
    }

    if let Some(task) = &app.backup_task {
        // Progress bar + cancel over the footer while a backup
        // runs on the worker thread.
        let bar = Rect::new(24.0, h - 44.0, (w - 220.0).max(80.0), 32.0);
        p.rounded_rect(bar, 8.0, pal.chip);
        let fill_w = (bar.width() * task.progress.fraction() as f32).max(0.0);
        if fill_w > 0.0 {
            p.rounded_rect(
                Rect::new(bar.x(), bar.y(), fill_w, bar.height()),
                8.0,
                CRAB.with_alpha(190),
            );
        }
        let label = format!(
            "{} {}% - {}/{} files{}",
            tr(
                &app.locale,
                "status.backing_up",
                &[("name", &task.job_name)]
            ),
            (task.progress.fraction() * 100.0).round() as i64,
            task.progress.files_done,
            task.progress.files_total,
            if task.progress.current.is_empty() {
                String::new()
            } else {
                format!(" - {}", task.progress.current)
            }
        );
        text.draw(
            &mut p,
            &text.fit(&label, 12.5, bar.width() - 24.0),
            bar.x() + 12.0,
            bar.center().y + 4.0,
            12.5,
            pal.text,
        );
        button(
            app,
            text,
            &mut p,
            cancel_backup_rect(w, h),
            &tr(&app.locale, "action.cancel_backup", &[]),
            false,
        );
    }
    if app.dialog {
        draw_dialog(app, text, &mut p, w, h);
    }
    if app.health_dialog {
        draw_health_dialog(app, text, &mut p, w, h);
    }
    if app.timeline_dialog {
        draw_timeline_dialog(app, text, &mut p, w, h);
    }
    if app.bundle_dialog {
        draw_bundle_dialog(app, text, &mut p, w, h);
    }
    if app.manage_dialog {
        draw_manage_dialog(app, text, &mut p, w, h);
    }
    if app.rotate_dialog {
        draw_rotate_dialog(app, text, &mut p, w, h);
    }
    if app.shared_dialog {
        draw_shared_dialog(app, text, &mut p, w, h);
    }
    if app.orch_dialog {
        draw_orch_dialog(app, text, &mut p, w, h);
    }
    if app.service_dialog {
        draw_service_dialog(app, text, &mut p, w, h);
    }
    if app.verify_dialog {
        draw_verify_dialog(app, text, &mut p, w, h);
    }
    if app.kit_dialog {
        draw_kit_dialog(app, text, &mut p, w, h);
    }
    if app.window_dialog {
        draw_window_dialog(app, text, &mut p, w, h);
    }
    if app.editor.is_some() {
        draw_editor(app, text, &mut p, w, h);
    }
    // One registry for pointer/keyboard/AT: sync, ring, publish.
    app.sync_a11y(w, h);
    let suite_pal = app.a11y.palette(app.pal.kind);
    app.a11y.draw_focus_ring(&mut p, &suite_pal);
    if let (Some(node), _issues) = app.a11y.publish("Crabby Backup", Rect::new(0.0, 0.0, w, h)) {
        app.a11y_shared.set(node);
    }
}

fn draw_jobs(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = &app.pal;
    panel(app, p, l.jobs_panel);
    text.draw(
        p,
        &tr(&app.locale, "panel.jobs", &[]),
        40.0,
        120.0,
        12.0,
        pal.faint,
    );
    text.draw_right(
        p,
        &tr_count(&app.locale, "jobs.count", app.jobs.len()),
        l.jobs_panel.right() - 16.0,
        120.0,
        12.0,
        pal.faint,
    );
    for (slot, (i, demo)) in app
        .jobs
        .iter()
        .enumerate()
        .skip(app.job_scroll)
        .take(JOBS_PER_PAGE)
        .enumerate()
    {
        let r = l.job_rows[slot];
        suite::list_row(
            p,
            r,
            &app.a11y.palette(pal.kind),
            r.contains(app.hover),
            i == app.selected,
        );
        let x = r.x() + 16.0;
        p.circle(
            Point::new(x + 5.0, r.y() + 24.0),
            5.0,
            if demo.status == "Verified OK" || demo.status == "Up to date" {
                GREEN
            } else {
                CRAB
            },
        );
        text.draw(p, &demo.job.name, x + 18.0, r.y() + 30.0, 16.0, pal.text);
        text.draw_right(
            p,
            &demo.last_run,
            r.right() - 14.0,
            r.y() + 30.0,
            11.5,
            pal.faint,
        );
        text.draw(
            p,
            &demo.job.schedule.label(),
            x + 18.0,
            r.y() + 52.0,
            12.5,
            pal.muted,
        );
        let dest = tr(
            &app.locale,
            "jobs.to",
            &[("path", &demo.job.destination.display().to_string())],
        );
        text.draw(
            p,
            &text.fit(&dest, 12.0, r.width() - 32.0),
            x + 18.0,
            r.y() + 72.0,
            12.0,
            pal.faint,
        );
        text.draw(
            p,
            &tr(
                &app.locale,
                "jobs.files_size",
                &[
                    ("files", &demo.files.to_string()),
                    ("size", &human_bytes(demo.size_bytes)),
                ],
            ),
            x + 18.0,
            r.y() + 94.0,
            12.0,
            pal.muted,
        );
    }
    // Paging row: Previous / range / Next, plus a thin scrollbar
    // on the panel edge when jobs overflow the three visible rows.
    let total = app.jobs.len();
    let first = if total == 0 { 0 } else { app.job_scroll + 1 };
    let last = (app.job_scroll + JOBS_PER_PAGE).min(total);
    button_enabled(
        app,
        text,
        p,
        l.prev_jobs_btn,
        &tr(&app.locale, "jobs.previous", &[]),
        app.job_scroll > 0,
    );
    button_enabled(
        app,
        text,
        p,
        l.next_jobs_btn,
        &tr(&app.locale, "jobs.next", &[]),
        app.job_scroll < app.max_job_scroll(),
    );
    text.draw_center(
        p,
        &tr(
            &app.locale,
            "jobs.range",
            &[
                ("first", &first.to_string()),
                ("last", &last.to_string()),
                ("total", &total.to_string()),
            ],
        ),
        l.jobs_panel.center().x,
        l.prev_jobs_btn.center().y + 5.0,
        12.5,
        pal.muted,
    );
    if total > JOBS_PER_PAGE {
        let track = Rect::new(l.jobs_panel.right() - 8.0, 138.0, 4.0, 328.0);
        p.rounded_rect(track, 2.0, pal.chip);
        let thumb_h = (track.height() * JOBS_PER_PAGE as f32 / total as f32).max(28.0);
        let travel = track.height() - thumb_h;
        let thumb_y =
            track.y() + travel * app.job_scroll as f32 / app.max_job_scroll().max(1) as f32;
        p.rounded_rect(
            Rect::new(track.x(), thumb_y, track.width(), thumb_h),
            2.0,
            pal.muted,
        );
    }
    let jobs_hint = match (&app.jobs_path, app.real) {
        (Some(path), true) => tr(
            &app.locale,
            "jobs.file_hint",
            &[("path", &path.display().to_string())],
        ),
        (Some(_), false) => tr(&app.locale, "jobs.add_real", &[]),
        (None, _) => tr(&app.locale, "jobs.add", &[]),
    };
    text.draw(
        p,
        &text.fit(&jobs_hint, 12.5, l.jobs_panel.width() - 32.0),
        40.0,
        l.jobs_panel.bottom() - 14.0,
        12.5,
        pal.faint,
    );
    // How-it-works card under the job list.
    let card = Rect::new(24.0, 558.0, 300.0, 138.0);
    panel(app, p, card);
    text.draw(
        p,
        &tr(&app.locale, "panel.how", &[]),
        40.0,
        584.0,
        12.0,
        pal.faint,
    );
    for (i, key) in ["how.1", "how.2", "how.3", "how.4"].iter().enumerate() {
        text.draw(
            p,
            &tr(&app.locale, key, &[]),
            40.0,
            608.0 + i as f32 * 20.0,
            12.5,
            pal.muted,
        );
    }
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = &app.pal;
    let demo = &app.jobs[app.selected];
    let r = l.detail;
    panel(app, p, r);
    let x = r.x() + 20.0;
    text.draw(p, &demo.job.name, x, r.y() + 38.0, 20.0, pal.text);
    let name_w = text.width(&demo.job.name, 20.0);
    pill(
        app,
        text,
        p,
        x + name_w + 14.0,
        r.y() + 18.0,
        &demo.status,
        GREEN.with_alpha(36),
        if pal.kind == ThemeKind::Light {
            Color::rgb(0x14, 0x5e, 0x3a)
        } else {
            Color::rgb(0x7d, 0xe2, 0xae)
        },
    );
    text.draw_right(
        p,
        &tr(
            &app.locale,
            "detail.snapshot",
            &[("id", &demo.last_snapshot)],
        ),
        r.right() - 20.0,
        r.y() + 38.0,
        12.5,
        pal.faint,
    );

    let sources = demo
        .job
        .sources
        .iter()
        .map(|s| s.display().to_string())
        .collect::<Vec<_>>()
        .join("   ");
    let rows: [(String, String); 8] = [
        (tr(&app.locale, "detail.sources", &[]), sources),
        (
            tr(&app.locale, "detail.destination", &[]),
            demo.job.destination.display().to_string(),
        ),
        (
            tr(&app.locale, "detail.schedule", &[]),
            demo.job.schedule.label(),
        ),
        (
            tr(&app.locale, "detail.retention", &[]),
            tr(
                &app.locale,
                "detail.retention_value",
                &[
                    ("retention", &demo.job.retention.label()),
                    ("excludes", &demo.job.excludes.join(", ")),
                ],
            ),
        ),
        (
            tr(&app.locale, "detail.integrity", &[]),
            format!(
                "{}; {}",
                tr(
                    &app.locale,
                    "detail.integrity_value",
                    &[("links", &demo.links.to_string())],
                ),
                match &demo.job.signing_key_file {
                    Some(path) => tr(
                        &app.locale,
                        "detail.signing_on",
                        &[("path", &path.display().to_string())],
                    ),
                    None => tr(&app.locale, "detail.signing_off", &[]),
                }
            ),
        ),
        (
            tr(&app.locale, "detail.compare", &[]),
            tr(
                &app.locale,
                "detail.compare_value",
                &[
                    ("added", &demo.diff.added.len().to_string()),
                    ("changed", &demo.diff.changed.len().to_string()),
                    ("deleted", &demo.diff.deleted.len().to_string()),
                    ("la", &demo.diff.added_links.len().to_string()),
                    ("lc", &demo.diff.changed_links.len().to_string()),
                    ("ld", &demo.diff.deleted_links.len().to_string()),
                ],
            ),
        ),
        (
            tr(&app.locale, "detail.next_run", &[]),
            demo.job
                .schedule
                .next_after(now_unix())
                .map(format_unix)
                .unwrap_or_else(|| tr(&app.locale, "detail.manual_only", &[])),
        ),
        (tr(&app.locale, "detail.drill", &[]), demo.drill.clone()),
    ];
    for (i, (label, value)) in rows.iter().enumerate() {
        // Eight rows (Leap-15 drill row) at 19px pitch: last
        // baseline r.y()+191, stat cards start r.bottom()-92
        // (r.y()+208 at the 300px detail height) — no overlap.
        let y = r.y() + 58.0 + i as f32 * 19.0;
        // Long locale labels (fr "Prochaine exécution") must not
        // run into the value column.
        text.draw(p, &text.fit(label, 12.5, 112.0), x, y, 12.5, pal.faint);
        text.draw(
            p,
            &text.fit(value, 13.5, r.width() - 150.0),
            x + 118.0,
            y,
            13.5,
            pal.text,
        );
    }

    // Stat cards.
    let stats: [(String, String); 4] = [
        (
            tr(&app.locale, "stat.files", &[]),
            format!("{}", demo.files),
        ),
        (
            tr(&app.locale, "stat.size", &[]),
            human_bytes(demo.size_bytes),
        ),
        (
            tr(&app.locale, "stat.last_run", &[]),
            demo.last_run.to_string(),
        ),
        (
            tr(&app.locale, "stat.last_diff", &[]),
            format!(
                "+{}  ~{}  -{}",
                demo.diff.added.len(),
                demo.diff.changed.len(),
                demo.diff.deleted.len()
            ),
        ),
    ];
    let card_w = (r.width() - 40.0 - 36.0) / 4.0;
    for (i, (label, value)) in stats.iter().enumerate() {
        let card = Rect::new(
            x + i as f32 * (card_w + 12.0),
            r.bottom() - 92.0,
            card_w,
            72.0,
        );
        p.rounded_rect(card, 12.0, pal.chip);
        text.draw(p, label, card.x() + 14.0, card.y() + 24.0, 11.0, pal.faint);
        text.draw(
            p,
            &text.fit(value, 17.0, card.width() - 24.0),
            card.x() + 14.0,
            card.y() + 52.0,
            17.0,
            pal.text,
        );
    }
}

fn draw_history(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = &app.pal;
    let r = l.history;
    panel(app, p, r);
    text.draw(
        p,
        &tr(&app.locale, "panel.history", &[]),
        r.x() + 20.0,
        r.y() + 32.0,
        12.0,
        pal.faint,
    );
    text.draw_right(
        p,
        &if app.real {
            "history.log".to_string()
        } else {
            tr(&app.locale, "history.demo_log", &[])
        },
        r.right() - 20.0,
        r.y() + 32.0,
        12.0,
        pal.faint,
    );
    p.line(
        Point::new(r.x() + 20.0, r.y() + 46.0),
        Point::new(r.right() - 20.0, r.y() + 46.0),
        1.0,
        pal.border,
    );
    let history_rows: Vec<(String, String, String)> = if app.real {
        let job = app.selected_job();
        let mut entries = load_history(&job.job_dir());
        entries.reverse();
        entries
            .into_iter()
            .take(4)
            .map(|e| {
                (
                    format_unix(e.unix),
                    job.name.clone(),
                    format!("{} - {}", e.event.label(), e.message),
                )
            })
            .collect()
    } else {
        demo_history()
            .into_iter()
            .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
            .collect()
    };
    if history_rows.is_empty() {
        text.draw(
            p,
            &tr(&app.locale, "history.empty", &[]),
            r.x() + 20.0,
            r.y() + 72.0,
            13.0,
            pal.muted,
        );
    }
    for (i, (when, job, event)) in history_rows.iter().take(4).enumerate() {
        let y = r.y() + 72.0 + i as f32 * 31.0;
        if i % 2 == 0 {
            p.rounded_rect(
                Rect::new(r.x() + 12.0, y - 20.0, r.width() - 24.0, 30.0),
                8.0,
                pal.panel_alt.with_alpha(if pal.kind == ThemeKind::Glass {
                    60
                } else {
                    120
                }),
            );
        }
        text.draw(p, when, r.x() + 20.0, y, 12.5, pal.faint);
        text.draw(p, job, r.x() + 170.0, y, 13.0, pal.text);
        text.draw(
            p,
            &text.fit(event, 13.0, r.width() - 320.0),
            r.x() + 290.0,
            y,
            13.0,
            pal.muted,
        );
    }
}

fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    // Dim backdrop, then a fully opaque dialog (glass included).
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.restore_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw(
        p,
        &tr(&app.locale, "dialog.restore_choose", &[]),
        d.x() + 24.0,
        d.y() + 68.0,
        13.0,
        pal.muted,
    );
    text.draw(
        p,
        &tr(&app.locale, "dialog.policy", &[]),
        d.x() + 24.0,
        d.y() + 100.0,
        11.5,
        pal.faint,
    );
    for (i, policy) in POLICIES.iter().enumerate() {
        let r = policy_rows(w, h)[i];
        suite::list_row(
            p,
            r,
            &app.a11y.palette(pal.kind),
            r.contains(app.hover),
            *policy == app.policy,
        );
        p.circle_border(Point::new(r.x() + 20.0, r.center().y), 7.0, 1.8, pal.muted);
        if *policy == app.policy {
            p.circle(Point::new(r.x() + 20.0, r.center().y), 3.6, CRAB);
        }
        text.draw(
            p,
            &app.policy_label(*policy),
            r.x() + 40.0,
            r.center().y + 5.0,
            13.5,
            pal.text,
        );
    }
    let summary = app.restore_plan_summary();
    // Wrap the summary at ~72 chars.
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in summary.split_whitespace() {
        if cur.len() + word.len() > 72 && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    // Summary sits between the last policy row (~d.y+280) and
    // the buttons (top at d.y+404): six 19px lines from
    // d.y+290 end clear of both. (At d.y+308 the third line
    // ran under the buttons - caught by the restore-plan
    // screenshot state, issue #11; the dialog grew from 400
    // to 460 when directory metadata joined the summary.)
    for (i, line) in lines.iter().take(6).enumerate() {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 290.0 + i as f32 * 19.0,
            12.5,
            pal.muted,
        );
    }
    let (execute_btn, close_btn) = restore_dialog_buttons(w, h);
    button(
        app,
        text,
        p,
        close_btn,
        &tr(&app.locale, "action.close", &[]),
        false,
    );
    button(
        app,
        text,
        p,
        execute_btn,
        &tr(
            &app.locale,
            if app.real {
                "dialog.restore_folder"
            } else {
                "dialog.restore_temp"
            },
            &[],
        ),
        true,
    );
}

/// Longest prefix of `rest` no longer than `fitted`, cut at
/// a word boundary when one exists (dialog note wrapping).
fn wrap_prefix<'a>(rest: &'a str, fitted: &str) -> &'a str {
    if fitted.len() >= rest.len() {
        return rest;
    }
    let mut end = fitted.len().min(rest.len());
    while end > 0 && !rest.is_char_boundary(end) {
        end -= 1;
    }
    match rest[..end].rfind(' ') {
        Some(space) if space > end / 2 => &rest[..space],
        _ => &rest[..end],
    }
}

fn draw_wrapped_note(
    text: &Text,
    p: &mut Painter,
    note: &str,
    x: f32,
    y: f32,
    max_w: f32,
    size: f32,
    color: Color,
    max_lines: usize,
) {
    let mut rest = note;
    for i in 0..max_lines {
        if rest.is_empty() {
            break;
        }
        let line = text.fit(rest, size, max_w);
        let shown = wrap_prefix(rest, line.trim_end_matches("..."));
        text.draw(p, shown, x, y + i as f32 * 20.0, size, color);
        if shown.len() >= rest.len() {
            break;
        }
        rest = rest[shown.len()..].trim_start();
    }
}

fn draw_orch_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = orch_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surface is opaque in every theme, Glass included.
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.orch_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    draw_wrapped_note(
        text,
        p,
        &tr(&app.locale, "orch.note", &[]),
        d.x() + 24.0,
        d.y() + 72.0,
        d.width() - 48.0,
        12.0,
        pal.muted,
        3,
    );
    for (i, line) in app.orch_lines().iter().take(12).enumerate() {
        text.draw(
            p,
            &text.fit(line, 13.0, d.width() - 48.0),
            d.x() + 24.0,
            d.y() + 150.0 + i as f32 * 24.0,
            13.0,
            pal.text,
        );
    }
    let rects = orch_button_rects(d);
    let labels = [
        tr(
            &app.locale,
            "orch.parallel",
            &[("count", &app.orch_parallel.to_string())],
        ),
        tr(
            &app.locale,
            if app.orch_run_dependents {
                "orch.failure_run"
            } else {
                "orch.failure_skip"
            },
            &[],
        ),
        tr(&app.locale, "orch.simulate", &[]),
        tr(
            &app.locale,
            if app.orch_pending_run.is_some() {
                "orch.run_confirm"
            } else {
                "orch.run"
            },
            &[],
        ),
        tr(&app.locale, "action.close", &[]),
    ];
    for (i, rect) in rects.iter().enumerate() {
        button(
            app,
            text,
            p,
            *rect,
            &text.fit(&labels[i], 13.5, rect.width() - 12.0),
            i == 3 && app.orch_pending_run.is_some(),
        );
    }
}

fn verify_button_rects(d: Rect) -> [Rect; 3] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 300.0, 36.0),
        Rect::new(d.x() + 336.0, y, 240.0, 36.0),
        Rect::new(d.right() - 104.0, y, 80.0, 36.0),
    ]
}

fn draw_verify_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = service_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surface is opaque in every theme, Glass included.
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.verify_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    draw_wrapped_note(
        text,
        p,
        &tr(&app.locale, "verify.note", &[]),
        d.x() + 24.0,
        d.y() + 72.0,
        d.width() - 48.0,
        12.0,
        pal.muted,
        3,
    );
    for (i, line) in app.verify_lines().iter().skip(1).take(12).enumerate() {
        text.draw(
            p,
            &text.fit(line, 13.0, d.width() - 48.0),
            d.x() + 24.0,
            d.y() + 150.0 + i as f32 * 24.0,
            13.0,
            pal.text,
        );
    }
    let rects = verify_button_rects(d);
    let labels = [
        tr(
            &app.locale,
            "verify.cycle",
            &[("schedule", &app.verify_schedule_label())],
        ),
        tr(
            &app.locale,
            if app.verify_pending_record {
                "verify.record_confirm"
            } else {
                "verify.record"
            },
            &[],
        ),
        tr(&app.locale, "action.close", &[]),
    ];
    for (i, rect) in rects.iter().enumerate() {
        button(
            app,
            text,
            p,
            *rect,
            &text.fit(&labels[i], 13.5, rect.width() - 12.0),
            i == 1 && app.verify_pending_record,
        );
    }
}

fn draw_kit_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = service_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surface is opaque in every theme, Glass included.
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.kit_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    draw_wrapped_note(
        text,
        p,
        &tr(&app.locale, "kit.note", &[]),
        d.x() + 24.0,
        d.y() + 72.0,
        d.width() - 48.0,
        12.0,
        pal.muted,
        3,
    );
    let mut ly = d.y() + 150.0;
    for line in app.kit_lines().iter().skip(1).take(12) {
        // Wrap long lines (recovery steps) instead of
        // truncating them with an ellipsis.
        let mut rest = line.as_str();
        for _ in 0..3 {
            if rest.is_empty() || ly > d.bottom() - 70.0 {
                break;
            }
            let fitted = text.fit(rest, 13.0, d.width() - 48.0);
            let shown = wrap_prefix(rest, fitted.trim_end_matches("..."));
            text.draw(p, shown, d.x() + 24.0, ly, 13.0, pal.text);
            ly += 22.0;
            if shown.len() >= rest.len() {
                break;
            }
            rest = rest[shown.len()..].trim_start();
        }
    }
    let rects = verify_button_rects(d);
    let labels = [
        tr(
            &app.locale,
            "kit.escrow",
            &[("escrow", app.kit_escrow().token())],
        ),
        tr(
            &app.locale,
            if app.kit_pending_record {
                "kit.record_confirm"
            } else {
                "kit.record"
            },
            &[],
        ),
        tr(&app.locale, "action.close", &[]),
    ];
    for (i, rect) in rects.iter().enumerate() {
        button(
            app,
            text,
            p,
            *rect,
            &text.fit(&labels[i], 13.5, rect.width() - 12.0),
            i == 1 && app.kit_pending_record,
        );
    }
}

fn draw_window_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = service_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surface is opaque in every theme, Glass included.
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.window_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    draw_wrapped_note(
        text,
        p,
        &tr(&app.locale, "window.note", &[]),
        d.x() + 24.0,
        d.y() + 72.0,
        d.width() - 48.0,
        12.0,
        pal.muted,
        3,
    );
    let mut ly = d.y() + 150.0;
    for line in app.window_lines().iter().skip(1).take(12) {
        let mut rest = line.as_str();
        for _ in 0..3 {
            if rest.is_empty() || ly > d.bottom() - 70.0 {
                break;
            }
            let fitted = text.fit(rest, 13.0, d.width() - 48.0);
            let shown = wrap_prefix(rest, fitted.trim_end_matches("..."));
            text.draw(p, shown, d.x() + 24.0, ly, 13.0, pal.text);
            ly += 22.0;
            if shown.len() >= rest.len() {
                break;
            }
            rest = rest[shown.len()..].trim_start();
        }
    }
    let rects = verify_button_rects(d);
    let labels = [
        tr(
            &app.locale,
            "window.cycle",
            &[("preset", app.window_preset_label())],
        ),
        tr(
            &app.locale,
            if app.window_pending_record {
                "window.record_confirm"
            } else {
                "window.record"
            },
            &[],
        ),
        tr(&app.locale, "action.close", &[]),
    ];
    for (i, rect) in rects.iter().enumerate() {
        button(
            app,
            text,
            p,
            *rect,
            &text.fit(&labels[i], 13.5, rect.width() - 12.0),
            i == 1 && app.window_pending_record,
        );
    }
}

fn draw_service_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = service_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surface is opaque in every theme, Glass included.
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.service_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    draw_wrapped_note(
        text,
        p,
        &tr(&app.locale, "service.note", &[]),
        d.x() + 24.0,
        d.y() + 72.0,
        d.width() - 48.0,
        12.0,
        pal.muted,
        3,
    );
    for (i, line) in app.service_lines().iter().take(13).enumerate() {
        text.draw(
            p,
            &text.fit(line, 13.0, d.width() - 48.0),
            d.x() + 24.0,
            d.y() + 150.0 + i as f32 * 24.0,
            13.0,
            pal.text,
        );
    }
    let rects = service_button_rects(d);
    let labels = [
        tr(
            &app.locale,
            "service.kind",
            &[("kind", app.service_kind().label())],
        ),
        tr(
            &app.locale,
            "service.interval",
            &[("secs", &app.service_interval().to_string())],
        ),
        tr(
            &app.locale,
            "service.zone",
            &[("zone", app.service_zone_short())],
        ),
        tr(&app.locale, "service.zone_run", &[]),
        tr(&app.locale, "action.close", &[]),
    ];
    for (i, rect) in rects.iter().enumerate() {
        button(
            app,
            text,
            p,
            *rect,
            &text.fit(&labels[i], 13.5, rect.width() - 12.0),
            false,
        );
    }
}

fn draw_shared_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = shared_dialog_rect(w, h);
    let dw = d.width();
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surface is opaque in every theme, Glass included.
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.shared_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    text.draw(
        p,
        &text.fit(&app.shared_jobs_line(), 13.0, dw - 48.0),
        d.x() + 24.0,
        d.y() + 74.0,
        13.0,
        pal.text,
    );
    draw_wrapped_note(
        text,
        p,
        &tr(&app.locale, "shared.note", &[]),
        d.x() + 24.0,
        d.y() + 100.0,
        dw - 48.0,
        12.0,
        pal.muted,
        3,
    );
    let field = shared_field_rect(d);
    text.draw(
        p,
        &tr(&app.locale, "shared.path_label", &[]),
        field.x(),
        field.y() - 10.0,
        12.0,
        pal.muted,
    );
    let focused = app.a11y.focused_id() == Some("shared-path");
    p.rounded_rect(field, 8.0, pal.panel_alt);
    p.border(
        field,
        8.0,
        if focused { 2.0 } else { 1.0 },
        if focused { CRAB } else { pal.border },
    );
    let value = &app.shared_path;
    let shown = text.fit(value, 13.5, field.width() - 24.0);
    let shown = if shown.ends_with("...") && value.len() > shown.len() {
        let tail: String = value
            .chars()
            .skip(value.chars().count().saturating_sub(shown.chars().count()))
            .collect();
        format!("...{tail}")
    } else {
        shown
    };
    text.draw(
        p,
        &shown,
        field.x() + 12.0,
        field.center().y + 5.0,
        13.5,
        pal.text,
    );
    if focused {
        let caret_x = field.x() + 12.0 + text.width(&shown, 13.5) + 2.0;
        p.fill_rect(
            Rect::new(caret_x.min(field.right() - 6.0), field.y() + 9.0, 2.0, 20.0),
            CRAB,
        );
    }
    // Retire checkbox row.
    let retire = shared_retire_rect(d);
    let box_r = Rect::new(retire.x(), retire.y() + 4.0, 20.0, 20.0);
    p.rounded_rect(box_r, 5.0, pal.panel_alt);
    p.border(box_r, 5.0, 1.0, pal.border);
    if app.shared_retire {
        text.draw_center(p, "x", box_r.center().x, box_r.center().y + 5.0, 14.0, CRAB);
    }
    text.draw(
        p,
        &tr(&app.locale, "shared.retire", &[]),
        retire.x() + 30.0,
        retire.center().y + 5.0,
        13.0,
        pal.text,
    );
    if !app.shared_note.is_empty() {
        draw_wrapped_note(
            text,
            p,
            &app.shared_note,
            d.x() + 24.0,
            d.y() + 282.0,
            dw - 48.0,
            12.5,
            pal.text,
            4,
        );
    }
    let rects = shared_button_rects(d);
    let (plan_key, gc_key) = match &app.shared_pending {
        Some(SharedPending::Migrate { .. }) => ("shared.confirm", "shared.gc_plan"),
        Some(SharedPending::Gc { .. }) => ("shared.plan", "shared.gc_confirm"),
        None => ("shared.plan", "shared.gc_plan"),
    };
    for (rect, key, primary) in [
        (
            rects[0],
            plan_key,
            matches!(app.shared_pending, Some(SharedPending::Migrate { .. })),
        ),
        (
            rects[1],
            gc_key,
            matches!(app.shared_pending, Some(SharedPending::Gc { .. })),
        ),
        (rects[2], "action.close", false),
    ] {
        button(app, text, p, rect, &tr(&app.locale, key, &[]), primary);
    }
}

fn draw_bundle_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = bundle_dialog_rect(w, h);
    let dw = d.width();
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.bundle_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    text.draw(
        p,
        &text.fit(&app.bundle_snapshot_line(), 13.0, dw - 48.0),
        d.x() + 24.0,
        d.y() + 74.0,
        13.0,
        pal.text,
    );
    // Trust note wraps to two fitted lines.
    let trust = tr(&app.locale, "bundle.trust_note", &[]);
    let mut rest = trust.as_str();
    for i in 0..2 {
        if rest.is_empty() {
            break;
        }
        let line = text.fit(rest, 12.0, dw - 48.0);
        let shown = wrap_prefix(rest, line.trim_end_matches("..."));
        text.draw(
            p,
            shown,
            d.x() + 24.0,
            d.y() + 100.0 + i as f32 * 20.0,
            12.0,
            pal.muted,
        );
        if shown.len() >= rest.len() {
            break;
        }
        rest = rest[shown.len()..].trim_start();
    }
    let field = bundle_field_rect(d);
    text.draw(
        p,
        &tr(&app.locale, "bundle.path_label", &[]),
        field.x(),
        field.y() - 10.0,
        12.0,
        pal.muted,
    );
    let focused = app.a11y.focused_id() == Some("bundle-path");
    p.rounded_rect(field, 8.0, pal.panel_alt);
    p.border(
        field,
        8.0,
        if focused { 2.0 } else { 1.0 },
        if focused { CRAB } else { pal.border },
    );
    // Show the tail of long paths so the caret end is visible.
    let value = &app.bundle_path;
    let shown = text.fit(value, 13.5, field.width() - 24.0);
    let shown = if shown.ends_with("...") && value.len() > shown.len() {
        let tail: String = value
            .chars()
            .skip(value.chars().count().saturating_sub(shown.chars().count()))
            .collect();
        format!("...{tail}")
    } else {
        shown
    };
    text.draw(
        p,
        &shown,
        field.x() + 12.0,
        field.center().y + 5.0,
        13.5,
        pal.text,
    );
    if focused {
        let caret_x = field.x() + 12.0 + text.width(&shown, 13.5) + 2.0;
        p.fill_rect(
            Rect::new(caret_x.min(field.right() - 6.0), field.y() + 9.0, 2.0, 20.0),
            CRAB,
        );
    }
    if !app.bundle_note.is_empty() {
        // Result note: up to four fitted lines above buttons.
        let mut rest = app.bundle_note.as_str();
        for i in 0..4 {
            if rest.is_empty() {
                break;
            }
            let line = text.fit(rest, 12.5, dw - 48.0);
            let shown = wrap_prefix(rest, line.trim_end_matches("..."));
            text.draw(
                p,
                shown,
                d.x() + 24.0,
                d.y() + 238.0 + i as f32 * 20.0,
                12.5,
                pal.text,
            );
            if shown.len() >= rest.len() {
                break;
            }
            rest = rest[shown.len()..].trim_start();
        }
    }
    let rects = bundle_button_rects(d);
    let import_key = if app.bundle_pending_import.is_some() {
        "bundle.confirm_import"
    } else {
        "bundle.import_plan"
    };
    for (rect, key, primary) in [
        (rects[0], "bundle.export", false),
        (rects[1], "bundle.inspect", false),
        (rects[2], import_key, app.bundle_pending_import.is_some()),
        (rects[3], "action.close", false),
    ] {
        button(app, text, p, rect, &tr(&app.locale, key, &[]), primary);
    }
}

fn draw_manage_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = manage_dialog_rect(w, h);
    let dw = d.width();
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surface is opaque in every theme (Glass chrome
    // only); pal.dialog is the opaque paper colour.
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.manage_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    for (i, (tab, key)) in [
        (ManageTab::Keys, "manage.tab_keys"),
        (ManageTab::Shared, "manage.tab_shared"),
        (ManageTab::Orchestration, "manage.tab_orch"),
    ]
    .iter()
    .enumerate()
    {
        button(
            app,
            text,
            p,
            manage_tab_rects(d)[i],
            &tr(&app.locale, key, &[]),
            app.manage_tab == *tab,
        );
    }
    // Summary wraps to three fitted lines.
    let summary = app.manage_summary();
    let mut rest = summary.as_str();
    for i in 0..3 {
        if rest.is_empty() {
            break;
        }
        let line = text.fit(rest, 12.5, dw - 48.0);
        let shown = wrap_prefix(rest, line.trim_end_matches("..."));
        text.draw(
            p,
            shown,
            d.x() + 24.0,
            d.y() + 122.0 + i as f32 * 20.0,
            12.5,
            pal.text,
        );
        if shown.len() >= rest.len() {
            break;
        }
        rest = rest[shown.len()..].trim_start();
    }
    if app.manage_tab != ManageTab::Orchestration {
        let field = manage_field_rect(d);
        text.draw(
            p,
            &tr(
                &app.locale,
                if app.manage_tab == ManageTab::Keys {
                    "manage.path_key"
                } else {
                    "manage.path_shared"
                },
                &[],
            ),
            field.x(),
            field.y() - 10.0,
            12.0,
            pal.muted,
        );
        let focused = app.a11y.focused_id() == Some("manage-path");
        p.rounded_rect(field, 8.0, pal.panel_alt);
        p.border(
            field,
            8.0,
            if focused { 2.0 } else { 1.0 },
            if focused { CRAB } else { pal.border },
        );
        let value = &app.manage_path;
        let shown = text.fit(value, 13.5, field.width() - 24.0);
        let shown = if shown.ends_with("...") && value.len() > shown.len() {
            let tail: String = value
                .chars()
                .skip(value.chars().count().saturating_sub(shown.chars().count()))
                .collect();
            format!("...{tail}")
        } else {
            shown
        };
        text.draw(
            p,
            &shown,
            field.x() + 12.0,
            field.center().y + 5.0,
            13.5,
            pal.text,
        );
        if focused {
            let caret_x = field.x() + 12.0 + text.width(&shown, 13.5) + 2.0;
            p.fill_rect(
                Rect::new(caret_x.min(field.right() - 6.0), field.y() + 9.0, 2.0, 20.0),
                CRAB,
            );
        }
    }
    if !app.manage_note.is_empty() {
        let mut rest = app.manage_note.as_str();
        for i in 0..7 {
            if rest.is_empty() {
                break;
            }
            let line = text.fit(rest, 12.5, dw - 48.0);
            let shown = wrap_prefix(rest, line.trim_end_matches("..."));
            text.draw(
                p,
                shown,
                d.x() + 24.0,
                d.y() + 282.0 + i as f32 * 20.0,
                12.5,
                pal.text,
            );
            if shown.len() >= rest.len() {
                break;
            }
            rest = rest[shown.len()..].trim_start();
        }
    }
    let rects = manage_button_rects(d);
    for (i, label) in app.manage_action_labels().iter().enumerate() {
        let armed = match (&app.manage_pending, app.manage_tab, i) {
            (Some(ManagePending::Rotate { .. }), ManageTab::Keys, 0) => true,
            (Some(ManagePending::SharedMigrate { .. }), ManageTab::Shared, 0) => true,
            (Some(ManagePending::SharedGc { .. }), ManageTab::Shared, 1) => true,
            (Some(ManagePending::OrchRun { .. }), ManageTab::Orchestration, 1) => true,
            _ => false,
        };
        button(app, text, p, rects[i], label, armed);
    }
    button(
        app,
        text,
        p,
        rects[3],
        &tr(&app.locale, "action.close", &[]),
        false,
    );
}

fn draw_rotate_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = bundle_dialog_rect(w, h);
    let dw = d.width();
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.rotate_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    text.draw(
        p,
        &text.fit(&app.rotate_job_line(), 13.0, dw - 48.0),
        d.x() + 24.0,
        d.y() + 74.0,
        13.0,
        pal.text,
    );
    let note = tr(&app.locale, "rotate.note", &[]);
    let mut rest = note.as_str();
    for i in 0..2 {
        if rest.is_empty() {
            break;
        }
        let line = text.fit(rest, 12.0, dw - 48.0);
        let shown = wrap_prefix(rest, line.trim_end_matches("..."));
        text.draw(
            p,
            shown,
            d.x() + 24.0,
            d.y() + 100.0 + i as f32 * 20.0,
            12.0,
            pal.muted,
        );
        if shown.len() >= rest.len() {
            break;
        }
        rest = rest[shown.len()..].trim_start();
    }
    let field = bundle_field_rect(d);
    text.draw(
        p,
        &tr(&app.locale, "rotate.seed_label", &[]),
        field.x(),
        field.y() - 10.0,
        12.0,
        pal.muted,
    );
    let focused = app.a11y.focused_id() == Some("rotate-path");
    p.rounded_rect(field, 8.0, pal.panel_alt);
    p.border(
        field,
        8.0,
        if focused { 2.0 } else { 1.0 },
        if focused { CRAB } else { pal.border },
    );
    let value = &app.rotate_path;
    let shown = text.fit(value, 13.5, field.width() - 24.0);
    let shown = if shown.ends_with("...") && value.len() > shown.len() {
        let tail: String = value
            .chars()
            .skip(value.chars().count().saturating_sub(shown.chars().count()))
            .collect();
        format!("...{tail}")
    } else {
        shown
    };
    text.draw(
        p,
        &shown,
        field.x() + 12.0,
        field.center().y + 5.0,
        13.5,
        pal.text,
    );
    if focused {
        let caret_x = field.x() + 12.0 + text.width(&shown, 13.5) + 2.0;
        p.fill_rect(
            Rect::new(caret_x.min(field.right() - 6.0), field.y() + 9.0, 2.0, 20.0),
            CRAB,
        );
    }
    if !app.rotate_note.is_empty() {
        let mut rest = app.rotate_note.as_str();
        for i in 0..4 {
            if rest.is_empty() {
                break;
            }
            let line = text.fit(rest, 12.5, dw - 48.0);
            let shown = wrap_prefix(rest, line.trim_end_matches("..."));
            text.draw(
                p,
                shown,
                d.x() + 24.0,
                d.y() + 238.0 + i as f32 * 20.0,
                12.5,
                pal.text,
            );
            if shown.len() >= rest.len() {
                break;
            }
            rest = rest[shown.len()..].trim_start();
        }
    }
    let rects = bundle_button_rects(d);
    for (rect, label, primary) in [
        (rects[0], "Generate new seed".to_string(), false),
        (rects[1], tr(&app.locale, "rotate.plan", &[]), false),
        (
            rects[2],
            tr(&app.locale, "rotate.confirm", &[]),
            app.rotate_pending.is_some(),
        ),
        (rects[3], tr(&app.locale, "action.close", &[]), false),
    ] {
        button(app, text, p, rect, &label, primary);
    }
}

fn draw_health_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let lines = app.health_lines();
    let d = health_dialog_rect(app, w, h);
    let dw = d.width();
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.health_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    let visible = (((d.bottom() - 208.0) - (d.y() + 78.0)) / 19.0)
        .floor()
        .max(1.0) as usize
        + 1;
    let scroll = app.health_scroll.min(lines.len().saturating_sub(visible));
    let mut ly = d.y() + 78.0;
    for line in lines.iter().skip(scroll) {
        if ly > d.bottom() - 208.0 {
            break;
        }
        text.draw(
            p,
            &text.fit(line, 13.0, dw - 48.0),
            d.x() + 24.0,
            ly,
            13.0,
            pal.text,
        );
        ly += 19.0;
    }
    if lines.len() > visible {
        text.draw_right(
            p,
            &format!(
                "lines {}-{} of {} (scroll / PageUp / PageDown)",
                scroll + 1,
                (scroll + visible).min(lines.len()),
                lines.len()
            ),
            d.right() - 24.0,
            d.bottom() - 210.0,
            11.0,
            pal.muted,
        );
    }
    button(
        app,
        text,
        p,
        health_target_rect(d),
        &text.fit(
            &tr(&app.locale, "health.target_check", &[]),
            13.5,
            health_target_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_template_rect(d),
        &text.fit(
            &tr(&app.locale, "health.template_clone", &[]),
            13.5,
            health_template_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_set_rect(d),
        &text.fit(
            &tr(&app.locale, "health.set_export", &[]),
            13.5,
            health_set_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_remap_rect(d),
        &text.fit(
            &tr(&app.locale, "health.remap_record", &[]),
            13.5,
            health_remap_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_deps_rect(d),
        &text.fit(
            &tr(&app.locale, "health.deps_record", &[]),
            13.5,
            health_deps_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_hooks_rect(d),
        &text.fit(
            &tr(&app.locale, "health.hooks_record", &[]),
            13.5,
            health_hooks_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_media_rect(d),
        &text.fit(
            &tr(&app.locale, "health.media_record", &[]),
            13.5,
            health_media_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_audit_rect(d),
        &text.fit(
            &tr(&app.locale, "health.audit_record", &[]),
            13.5,
            health_audit_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_tags_rect(d),
        &text.fit(
            &tr(&app.locale, "health.tags_record", &[]),
            13.5,
            health_tags_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_priority_rect(d),
        &text.fit(
            &tr(&app.locale, "health.priority_record", &[]),
            13.5,
            health_priority_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_job_health_rect(d),
        &text.fit(
            &tr(&app.locale, "health.job_health_record", &[]),
            13.5,
            health_job_health_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_restore_compare_rect(d),
        &text.fit(
            &tr(&app.locale, "health.restore_compare_record", &[]),
            13.5,
            health_restore_compare_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_notification_rules_rect(d),
        &text.fit(
            &tr(&app.locale, "health.notification_rules_record", &[]),
            13.5,
            health_notification_rules_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_catalog_search_rect(d),
        &text.fit(
            &tr(&app.locale, "health.catalog_search_record", &[]),
            13.5,
            health_catalog_search_rect(d).width() - 12.0,
        ),
        false,
    );
    button(
        app,
        text,
        p,
        health_close_rect(d),
        &tr(&app.locale, "action.close", &[]),
        false,
    );
}

fn draw_timeline_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let lines = app.timeline_lines();
    let d = timeline_dialog_rect(app, w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        &tr(&app.locale, "dialog.timeline_title", &[]),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_close", &[]),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        pal.muted,
    );
    let mut ly = d.y() + 74.0;
    for line in lines.iter().take(12) {
        if ly > d.bottom() - 240.0 {
            break;
        }
        text.draw(
            p,
            &text.fit(line, 12.5, d.width() - 48.0),
            d.x() + 24.0,
            ly,
            12.5,
            pal.text,
        );
        ly += 23.0;
    }
    if lines.len() > 12 {
        text.draw(
            p,
            &tr(
                &app.locale,
                "timeline.more",
                &[("count", &(lines.len() - 12).to_string())],
            ),
            d.x() + 24.0,
            ly,
            12.0,
            pal.faint,
        );
    }
    // File picker (Leap-28): label, candidate rows (click or
    // Up/Down in the filter field), honest showing/total.
    let (candidates, total) = app.timeline_candidates();
    let field = timeline_field_rect(d);
    text.draw(
        p,
        &text.fit(
            &tr(&app.locale, "timeline.pick_label", &[]),
            12.5,
            d.width() - 48.0,
        ),
        d.x() + 24.0,
        field.y() - 50.0 - candidates.len().max(1) as f32 * 32.0,
        12.5,
        pal.muted,
    );
    if candidates.is_empty() {
        text.draw(
            p,
            &tr(&app.locale, "timeline.pick_none", &[]),
            d.x() + 24.0,
            field.y() - 68.0,
            12.5,
            pal.faint,
        );
    }
    for (i, rect) in timeline_picker_rects(d, candidates.len())
        .into_iter()
        .enumerate()
    {
        let path = &candidates[i];
        let selected = path == app.timeline_file.trim();
        if selected {
            p.rounded_rect(rect, 8.0, pal.panel_alt);
            p.border(rect, 8.0, 1.4, CRAB);
        } else if rect.contains(app.hover) {
            p.rounded_rect(rect, 8.0, pal.panel_alt);
        }
        text.draw(
            p,
            &text.fit(path, 13.0, rect.width() - 24.0),
            rect.x() + 12.0,
            rect.center().y + 4.5,
            13.0,
            pal.text,
        );
    }
    text.draw(
        p,
        &tr(
            &app.locale,
            "timeline.pick_showing",
            &[
                ("shown", &candidates.len().to_string()),
                ("total", &total.to_string()),
            ],
        ),
        d.x() + 24.0,
        field.y() - 16.0,
        12.0,
        pal.faint,
    );
    let focused = app.a11y.focused_id() == Some("timeline-file");
    p.rounded_rect(field, 8.0, pal.panel_alt);
    p.border(
        field,
        8.0,
        if focused { 2.0 } else { 1.0 },
        if focused { CRAB } else { pal.border },
    );
    let shown = if app.timeline_file.is_empty() {
        tr(&app.locale, "timeline.file_hint", &[])
    } else {
        app.timeline_file.clone()
    };
    text.draw(
        p,
        &text.fit(&shown, 13.0, field.width() - 24.0),
        field.x() + 12.0,
        field.center().y + 4.5,
        13.0,
        if app.timeline_file.is_empty() {
            pal.faint
        } else {
            pal.text
        },
    );
    let (refresh, close) = timeline_button_rects(d);
    button(
        app,
        text,
        p,
        refresh,
        &tr(&app.locale, "timeline.refresh", &[]),
        false,
    );
    button(
        app,
        text,
        p,
        close,
        &tr(&app.locale, "action.close", &[]),
        false,
    );
}

fn draw_editor(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let pal = &app.pal;
    let Some(editor) = &app.editor else { return };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = editor_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(d, 16.0, pal.dialog);
    p.border(d, 16.0, 1.0, pal.border);
    let title_key = if editor.editing_id.is_some() {
        "editor.edit_title"
    } else {
        "editor.new_title"
    };
    text.draw(
        p,
        &tr(&app.locale, title_key, &[]),
        d.x() + 24.0,
        d.y() + 40.0,
        19.0,
        pal.text,
    );
    text.draw_right(
        p,
        &tr(&app.locale, "dialog.esc_cancel", &[]),
        d.right() - 24.0,
        d.y() + 40.0,
        12.0,
        pal.muted,
    );
    if let Some(id) = &editor.editing_id {
        text.draw(
            p,
            &tr(&app.locale, "editor.id_note", &[("id", id)]),
            d.x() + 24.0,
            d.y() + 62.0,
            12.0,
            pal.faint,
        );
    }
    let values: Vec<(&str, &String)> = vec![
        ("editor-field:name", &editor.name),
        ("editor-field:sources", &editor.sources),
        ("editor-field:destination", &editor.destination),
        ("editor-field:excludes", &editor.excludes),
        ("editor-field:schedule", &editor.schedule),
        ("editor-field:retention", &editor.retention),
        ("editor-field:orchestration", &editor.orchestration),
        ("editor-field:signing-key", &editor.signing_key_file),
    ];
    for (id, label_key, hint_key, rect) in editor_fields(w, h) {
        let label = match hint_key {
            Some(hint) => format!(
                "{} - {}",
                tr(&app.locale, label_key, &[]),
                tr(&app.locale, hint, &[])
            ),
            None => tr(&app.locale, label_key, &[]),
        };
        text.draw(p, &label, rect.x(), rect.y() - 8.0, 12.0, pal.muted);
        let focused = app.a11y.focused_id() == Some(id);
        p.rounded_rect(rect, 8.0, pal.panel_alt);
        p.border(
            rect,
            8.0,
            if focused { 2.0 } else { 1.0 },
            if focused { CRAB } else { pal.border },
        );
        let value = values
            .iter()
            .find(|(vid, _)| *vid == id)
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        // Show the tail of long paths so the caret end is visible.
        let shown = text.fit(value, 13.5, rect.width() - 24.0);
        let shown = if shown.ends_with("...") && value.len() > shown.len() {
            let tail: String = value
                .chars()
                .skip(value.chars().count().saturating_sub(shown.chars().count()))
                .collect();
            format!("...{tail}")
        } else {
            shown
        };
        text.draw(
            p,
            &shown,
            rect.x() + 12.0,
            rect.center().y + 5.0,
            13.5,
            pal.text,
        );
        if focused {
            let caret_x = rect.x() + 12.0 + text.width(&shown, 13.5) + 2.0;
            p.fill_rect(
                Rect::new(caret_x.min(rect.right() - 6.0), rect.y() + 8.0, 2.0, 20.0),
                CRAB,
            );
        }
    }
    button(app, text, p, editor_cycle_rect(w, h), "Cycle kind", false);
    let enabled_rect = editor_enabled_rect(w, h);
    p.rounded_rect(enabled_rect, 8.0, pal.panel_alt);
    p.border(enabled_rect, 8.0, 1.0, pal.border);
    let check = Rect::new(
        enabled_rect.x() + 12.0,
        enabled_rect.center().y - 8.0,
        16.0,
        16.0,
    );
    p.border(check, 4.0, 1.5, pal.muted);
    if editor.enabled {
        p.rounded_rect(
            Rect::new(check.x() + 3.0, check.y() + 3.0, 10.0, 10.0),
            3.0,
            CRAB,
        );
    }
    text.draw(
        p,
        &tr(&app.locale, "editor.enabled", &[]),
        enabled_rect.x() + 38.0,
        enabled_rect.center().y + 5.0,
        13.5,
        pal.text,
    );
    if editor.confirm_delete {
        text.draw(
            p,
            &tr(&app.locale, "editor.delete_note", &[]),
            d.x() + 24.0,
            d.bottom() - 76.0,
            12.5,
            CRAB,
        );
    }
    if let Some(error) = &editor.error {
        text.draw(
            p,
            &text.fit(error, 12.5, d.width() - 48.0),
            d.x() + 24.0,
            d.bottom() - 76.0,
            12.5,
            CRAB,
        );
    }
    let (delete_btn, cancel_btn, save_btn) = editor_button_rects(w, h);
    if editor.editing_id.is_some() {
        let label = if editor.confirm_delete {
            tr(&app.locale, "editor.confirm_delete", &[])
        } else {
            tr(&app.locale, "editor.delete", &[])
        };
        button(app, text, p, delete_btn, &label, editor.confirm_delete);
    }
    button(
        app,
        text,
        p,
        cancel_btn,
        &tr(&app.locale, "action.cancel", &[]),
        false,
    );
    button(
        app,
        text,
        p,
        save_btn,
        &tr(&app.locale, "action.save", &[]),
        true,
    );
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    // Registry is rebuilt so clicks work even before first draw
    // (tests) and always match what is painted.
    app.sync_a11y(w, h);
    let pt = Point::new(x, y);
    match app.hits.hit(pt).map(str::to_string) {
        Some(id) => {
            if app.hit_disabled(&id) {
                return;
            }
            app.a11y.pointer_focus(&id);
            app.activate(&id);
        }
        None => {
            // Click outside a modal dialog dismisses it (legacy),
            // except the editor: unsaved edits need Cancel/Esc.
            if app.editor.is_some() {
            } else if app.timeline_dialog {
                app.activate("timeline-close");
            } else if app.shared_dialog {
                app.activate("shared-close");
            } else if app.bundle_dialog {
                app.activate("bundle-close");
            } else if app.health_dialog {
                app.activate("health-close");
            } else if app.dialog {
                app.activate("restore-close");
            }
        }
    }
}

fn print_once(jobs_path: Option<PathBuf>) {
    let app = App::with_jobs_path(ThemeKind::Light, jobs_path);
    if app.real {
        println!(
            "Crabby Backup - real jobs from {}",
            app.jobs_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        );
    } else {
        println!("Crabby Backup - demo jobs (no jobs file; no files read or written)");
    }
    for demo in &app.jobs {
        println!(
            "{:<12} {:<28} {} files  {}  last {}  [{}]",
            demo.job.name,
            demo.job.schedule.label(),
            demo.files,
            human_bytes(demo.size_bytes),
            demo.last_snapshot,
            demo.status
        );
    }
}

/// Headless-render state for screenshot QA (issue #11):
/// `CRABBY_BACKUP_RENDER_STATE` selects which real app state
/// `--render` draws. Unset keeps the legacy behavior (demo
/// snapshots + Health dialog; real jobs main view, or Health
/// with `CRABBY_BACKUP_RENDER_HEALTH`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RenderState {
    /// Plain main window, no dialog, no demo backup run
    /// (locale screenshot QA).
    Main,
    Health,
    RestorePlan,
    RestoreEmpty,
    Verified,
    Restored,
    RestoreConflict,
    JobsError,
    EditorNew,
    EditorEdit,
    EditorError,
    BackupProgress,
    Bundle,
    ManageKeys,
    ManageShared,
    ManageOrch,
    Rotate,
    Timeline,
    Shared,
    Orchestration,
    Service,
    VerifySchedule,
    RecoveryKit,
    TransferWindow,
    ZoneTick,
    TargetHealth,
    JobTemplates,
    BackupSets,
    RestoreRemap,
    JobDeps,
    JobHooks,
    MediaRotation,
    EncryptionAudit,
    RestoreTags,
    JobPriority,
    JobHealth,
    RestoreCompare,
    NotificationRules,
    CatalogSearch,
}

fn parse_render_state(v: &str) -> Option<RenderState> {
    match v {
        "main" => Some(RenderState::Main),
        "health" => Some(RenderState::Health),
        "restore-plan" => Some(RenderState::RestorePlan),
        "restore-empty" => Some(RenderState::RestoreEmpty),
        "verified" => Some(RenderState::Verified),
        "restored" => Some(RenderState::Restored),
        "restore-conflict" => Some(RenderState::RestoreConflict),
        "jobs-error" => Some(RenderState::JobsError),
        "editor-new" => Some(RenderState::EditorNew),
        "editor-edit" => Some(RenderState::EditorEdit),
        "editor-error" => Some(RenderState::EditorError),
        "backup-progress" => Some(RenderState::BackupProgress),
        "bundle" => Some(RenderState::Bundle),
        "manage-keys" => Some(RenderState::ManageKeys),
        "manage-shared" => Some(RenderState::ManageShared),
        "manage-orch" => Some(RenderState::ManageOrch),
        "rotate" => Some(RenderState::Rotate),
        "timeline" => Some(RenderState::Timeline),
        "shared" => Some(RenderState::Shared),
        "orchestration" => Some(RenderState::Orchestration),
        "service" => Some(RenderState::Service),
        "verify-schedule" => Some(RenderState::VerifySchedule),
        "recovery-kit" => Some(RenderState::RecoveryKit),
        "transfer-window" => Some(RenderState::TransferWindow),
        "zone-tick" => Some(RenderState::ZoneTick),
        "target-health" => Some(RenderState::TargetHealth),
        "job-templates" => Some(RenderState::JobTemplates),
        "backup-sets" => Some(RenderState::BackupSets),
        "restore-remap" => Some(RenderState::RestoreRemap),
        "job-deps" => Some(RenderState::JobDeps),
        "job-hooks" => Some(RenderState::JobHooks),
        "media-rotation" => Some(RenderState::MediaRotation),
        "encryption-audit" => Some(RenderState::EncryptionAudit),
        "restore-tags" => Some(RenderState::RestoreTags),
        "job-priority" => Some(RenderState::JobPriority),
        "job-health" => Some(RenderState::JobHealth),
        "restore-compare" => Some(RenderState::RestoreCompare),
        "notification-rules" => Some(RenderState::NotificationRules),
        "catalog-search" => Some(RenderState::CatalogSearch),
        _ => None,
    }
}

/// Put `app` into the requested render state using the same
/// actions the window buttons run. Demo states write only to
/// the temp demo folder, exactly like "Run demo backup".
fn apply_render_state(app: &mut App, state: RenderState) {
    match state {
        RenderState::Main => {}
        RenderState::Health => {
            if !app.real {
                // Two real demo snapshots (temp folder) so Health
                // shows a real compare/chain/retention plan. An
                // hour apart so the parent chain is sound (two
                // runs in one second read as parent-not-older).
                let last = list_snapshots(&App::demo_job())
                    .last()
                    .map(|s| s.manifest.created_unix)
                    .unwrap_or(0);
                let base = now_unix().max(last + 3600);
                app.run_demo_backup_at(base);
                app.run_demo_backup_at(base + 3600);
            }
            app.health_dialog = true;
        }
        RenderState::RestorePlan => {
            if !app.real {
                app.run_demo_backup();
            }
            app.dialog = true;
        }
        RenderState::RestoreEmpty => {
            // Fresh-session state: no snapshot taken yet, so the
            // dialog carries the honest "run a backup first"
            // plan instead of a computed one. (Real mode shows
            // whatever plan the selected job actually has.)
            app.dialog = true;
        }
        RenderState::Verified => {
            if !app.real {
                app.run_demo_backup();
            }
            app.verify_action();
        }
        RenderState::Restored => {
            // Execute a real restore (temp folder in demo mode)
            // so the status line carries the copied/renamed/
            // skipped counts. Real mode never writes a restore
            // just for a screenshot: it shows the plan dialog.
            if app.real {
                app.dialog = true;
            } else {
                app.run_demo_backup();
                app.execute_restore_action();
            }
        }
        RenderState::RestoreConflict => {
            // Restore plan against a target file whose bytes
            // differ from the snapshot, with Fail-on-conflict
            // selected: the summary reports the conflict count
            // instead of a clean copy plan. Demo mode plants
            // the conflicting file in the temp restore folder;
            // real mode only opens the dialog with that policy
            // (nothing is written for a screenshot).
            app.policy = ConflictPolicy::FailOnConflict;
            if !app.real {
                app.run_demo_backup();
                let conflict = app.restore_target().join("0-documents").join("notes.txt");
                if let Some(parent) = conflict.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(
                    &conflict,
                    "locally edited notes that differ from the snapshot\n",
                );
            }
            app.dialog = true;
        }
        RenderState::EditorNew => {
            // Prefilled new-job editor (nothing saved for a shot).
            let mut editor = EditorState::blank();
            editor.name = "Documents".into();
            editor.sources = "~/Documents; ~/Desktop".into();
            editor.destination = "/media/backup/crabby".into();
            app.editor = Some(editor);
            app.pending_focus = Some("editor-field:name".into());
        }
        RenderState::EditorEdit => {
            // Edit the selected job. Keep the editing id so the
            // shot shows the real edit dialog (title + Delete);
            // point the jobs file at temp so a shot can never
            // write the real one.
            let job = app.selected_job();
            app.editor = Some(EditorState::from_job(&job));
            app.jobs_path = Some(App::demo_root().join("editor-edit-jobs.txt"));
            app.pending_focus = Some("editor-field:name".into());
        }
        RenderState::EditorError => {
            // Real validation error: destination inside source.
            let mut editor = EditorState::blank();
            editor.name = "Documents".into();
            editor.sources = "/home/user/Documents".into();
            editor.destination = "/home/user/Documents/backup".into();
            app.editor = Some(editor);
            // Validation fails before any write; still, point
            // the jobs file at temp so a shot can never write
            // the real one.
            app.jobs_path = Some(App::demo_root().join("editor-error-jobs.txt"));
            app.save_editor();
            app.pending_focus = Some("editor-field:destination".into());
        }
        RenderState::BackupProgress => {
            // Mid-backup footer: progress bar + cancel. A dummy
            // channel stands in for the worker; nothing runs.
            let (_tx, rx) = mpsc::channel::<BackupMsg>();
            app.backup_task = Some(BackupTask {
                rx,
                cancel: Arc::new(AtomicBool::new(false)),
                progress: BackupProgress {
                    phase: BackupPhase::Ingesting,
                    files_done: 42,
                    files_total: 100,
                    bytes_done: 420,
                    bytes_total: 1000,
                    current: "0-documents/reports/q1.txt".into(),
                },
                job_name: app.selected_job().name,
                demo: !app.real,
            });
            app.status = tr(
                &app.locale,
                "status.backing_up",
                &[("name", &app.selected_job().name)],
            );
        }
        RenderState::Bundle => {
            if !app.real {
                app.run_demo_backup();
            }
            app.open_bundle();
        }
        RenderState::ManageKeys | RenderState::ManageShared | RenderState::ManageOrch => {
            if !app.real {
                app.run_demo_backup();
            }
            app.manage_tab = match state {
                RenderState::ManageShared => ManageTab::Shared,
                RenderState::ManageOrch => ManageTab::Orchestration,
                _ => ManageTab::Keys,
            };
            app.open_manage();
            // Show the read-only plan state in the shot.
            match app.manage_tab {
                ManageTab::Keys => app.manage_verify_sigs(),
                ManageTab::Shared => app.manage_shared_migrate(),
                ManageTab::Orchestration => app.manage_orch_plan(false),
            }
        }
        RenderState::Rotate => {
            if !app.real {
                app.run_demo_backup();
            }
            app.open_rotate();
        }
        RenderState::Timeline => {
            if !app.real {
                // Two demo snapshots an hour apart, like Health,
                // so growth/churn/deleted rows are real.
                let last = list_snapshots(&App::demo_job())
                    .last()
                    .map(|s| s.manifest.created_unix)
                    .unwrap_or(0);
                let base = now_unix().max(last + 3600);
                app.run_demo_backup_at(base);
                app.run_demo_backup_at(base + 3600);
            }
            app.open_timeline();
        }
        RenderState::Shared => {
            // Demo mode seeds two temp shared jobs on open;
            // real mode plans over every loaded job.
            app.open_shared();
            // Plan only (writes nothing) so the shot shows the
            // reviewed plan and the armed confirm.
            app.shared_plan_action();
        }
        RenderState::Orchestration => {
            // Demo jobs carry a labelled orchestration shape
            // (exclusive drive + dependency); simulation on
            // so the shot shows waves + what-if lines.
            app.open_orch();
            app.orch_simulate = true;
        }
        RenderState::Service => {
            // Plan only: generated systemd files/steps for
            // the current exe + jobs file; nothing installed.
            // Zone cycled to US DST so the Leap-32 local due
            // line is visible in the shot.
            app.open_service();
            app.service_zone_idx = 1;
        }
        RenderState::VerifySchedule => {
            // Demo mode shows the labelled in-memory
            // preview; real mode shows the selected job's
            // persisted schedule/history. Nothing records
            // for a screenshot.
            app.open_verify();
        }
        RenderState::RecoveryKit => {
            // Demo mode shows the labelled in-memory
            // preview; real mode shows the selected job's
            // recorded kit plan. Nothing records for a shot.
            app.open_kit();
        }
        RenderState::TransferWindow => {
            // Demo mode shows the labelled in-memory
            // preview; real mode shows the selected job's
            // recorded policy. Nothing records for a shot.
            app.open_window();
        }
        RenderState::ZoneTick => {
            // Service dialog with US DST zone so the
            // stated-zone tick plan is visible; plan only,
            // nothing runs for a screenshot.
            app.open_service();
            app.service_zone_idx = 1;
        }
        RenderState::TargetHealth => {
            // Health dialog: demo fixture target section
            // (labelled) or the recorded book in real mode.
            if !app.real {
                let last = list_snapshots(&App::demo_job())
                    .last()
                    .map(|s| s.manifest.created_unix)
                    .unwrap_or(0);
                let base = now_unix().max(last + 3600);
                app.run_demo_backup_at(base);
                app.run_demo_backup_at(base + 3600);
            }
            app.health_dialog = true;
        }
        RenderState::JobTemplates => {
            // Health dialog: demo fixture template section
            // (labelled) or the recorded book in real mode.
            if !app.real {
                let last = list_snapshots(&App::demo_job())
                    .last()
                    .map(|s| s.manifest.created_unix)
                    .unwrap_or(0);
                let base = now_unix().max(last + 3600);
                app.run_demo_backup_at(base);
                app.run_demo_backup_at(base + 3600);
            }
            app.health_dialog = true;
        }
        RenderState::BackupSets => {
            // Health dialog: demo fixture backup-set
            // section (labelled) or the recorded book.
            if !app.real {
                let last = list_snapshots(&App::demo_job())
                    .last()
                    .map(|s| s.manifest.created_unix)
                    .unwrap_or(0);
                let base = now_unix().max(last + 3600);
                app.run_demo_backup_at(base);
                app.run_demo_backup_at(base + 3600);
            }
            app.health_dialog = true;
        }
        RenderState::RestoreRemap
        | RenderState::JobDeps
        | RenderState::JobHooks
        | RenderState::MediaRotation
        | RenderState::EncryptionAudit
        | RenderState::RestoreTags
        | RenderState::JobPriority
        | RenderState::JobHealth
        | RenderState::RestoreCompare
        | RenderState::NotificationRules
        | RenderState::CatalogSearch => {
            // Health dialog: demo fixture alternate-location
            // + dependency sections (labelled) or the
            // recorded books.
            if !app.real {
                let last = list_snapshots(&App::demo_job())
                    .last()
                    .map(|s| s.manifest.created_unix)
                    .unwrap_or(0);
                let base = now_unix().max(last + 3600);
                app.run_demo_backup_at(base);
                app.run_demo_backup_at(base + 3600);
            }
            app.health_dialog = true;
            if matches!(
                state,
                RenderState::JobHooks
                    | RenderState::MediaRotation
                    | RenderState::EncryptionAudit
                    | RenderState::RestoreTags
                    | RenderState::JobPriority
                    | RenderState::JobHealth
                    | RenderState::RestoreCompare
                    | RenderState::NotificationRules
                    | RenderState::CatalogSearch
            ) {
                // Leap-40 sections sit below the fold;
                // scroll to them (clamped in draw).
                app.health_scroll = usize::MAX / 2;
            }
        }
        RenderState::JobsError => {
            // Fail-closed jobs-file surface: a malformed jobs
            // file is reported in the status line and demo jobs
            // are shown, exactly as App::with_jobs_path does at
            // startup. The malformed file is a temp-folder demo
            // artifact and the error text comes from the real
            // loader. Real mode is left untouched.
            if !app.real {
                let root = App::demo_root();
                let _ = std::fs::create_dir_all(&root);
                let path = root.join("broken-jobs.txt");
                let _ = std::fs::write(&path, "job broken\nfrobnicate yes\n");
                if let Err(e) = load_jobs_file(&path) {
                    app.status = tr(
                        &app.locale,
                        "status.jobs_error",
                        &[
                            ("path", &path.display().to_string()),
                            ("error", &e.to_string()),
                        ],
                    );
                    app.jobs_path = Some(path);
                }
            }
        }
    }
}

/// Orchestration policy from the `--orch-*` flags (Leap-22).
fn orch_policy(args: &Args, now: u64) -> OrchestrationPolicy {
    OrchestrationPolicy {
        now_unix: now,
        max_parallel: args.orch_parallel.unwrap_or(2),
        cpu_budget: args.orch_cpu.unwrap_or(4),
        io_budget: args.orch_io.unwrap_or(2),
        byte_budget: args.orch_byte_budget,
        window_secs: args.orch_window_secs,
        aging_secs_per_point: 3600,
        failure_policy: if args.orch_run_dependents {
            FailurePolicy::RunDependents
        } else {
            FailurePolicy::SkipDependents
        },
    }
}

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-backup: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.version {
        println!("crabby-backup {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // --locale was validated strictly at parse time; env
    // locales fall back leniently inside locale_from_env.
    let locale = args
        .locale
        .as_deref()
        .and_then(parse_locale_tag)
        .unwrap_or_else(locale_from_env);
    let jobs_path = args
        .jobs
        .as_ref()
        .map(PathBuf::from)
        .or_else(default_jobs_path);
    if let Some(path) = &args.generate_signing_key {
        match generate_signing_key(std::path::Path::new(path)) {
            Ok(public_key) => {
                println!("wrote signing seed to {path} (keep it owner-only and outside the backup destination)");
                println!("public key: {}", hex(&public_key));
                println!("key id: {}", signing_key_id(&public_key));
                println!("trust it with --trusted-key <public key>; auto-sign by adding a signing-key-file line for the seed to a job in the jobs file");
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(path) = &args.signing_public_key {
        // Leap-26: derive what --trusted-key consumers need
        // from an existing seed; the seed never prints.
        match load_signing_seed(std::path::Path::new(path)) {
            Ok(seed) => {
                let public_key = public_key_for_seed(&seed);
                println!("public key: {}", hex(&public_key));
                println!("key id: {}", signing_key_id(&public_key));
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if envelope_command_requested(&args) {
        // Leap-49 encrypted exports: credentials come from
        // the named environment variables or files only,
        // never argv; report lines may carry a generated
        // recovery key exactly once.
        match run_envelope_cli(&args, &|name| std::env::var(name).ok()) {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.exclude_check {
        // Pattern check only: no jobs file, no disk access.
        // Exit 1 when a checked path is excluded or a pattern
        // warning fires, so scripts can gate on it.
        if args.excludes.is_empty() {
            eprintln!("crabby-backup: --exclude-check needs at least one --exclude <pattern>");
            std::process::exit(2);
        }
        let report = ExcludeSet::parse_all(&args.excludes)
            .and_then(|set| set.check_paths(&args.exclude_paths));
        match report {
            Ok(report) => {
                for line in report.lines() {
                    println!("{line}");
                }
                if !report.is_clean() {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        }
        return;
    }
    if let Some(name) = &args.add_job {
        let Some(path) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file location known; pass --jobs <path>");
            std::process::exit(2);
        };
        if args.sources.is_empty() || args.destination.is_none() {
            eprintln!("crabby-backup: --add-job needs at least one --source and a --destination");
            std::process::exit(2);
        }
        let mut jobs = if path.is_file() {
            match load_jobs_file(path) {
                Ok(jobs) => jobs,
                Err(e) => {
                    eprintln!(
                        "crabby-backup: cannot load jobs file {}: {e}",
                        path.display()
                    );
                    std::process::exit(2);
                }
            }
        } else {
            Vec::new()
        };
        let mut job = BackupJob::new(
            name.clone(),
            args.sources.iter().map(PathBuf::from).collect(),
            PathBuf::from(args.destination.as_ref().unwrap()),
        );
        if !args.excludes.is_empty() {
            // --exclude replaces the defaults; job.validate()
            // below rejects a malformed pattern by name.
            job.excludes = args.excludes.clone();
        }
        if jobs.iter().any(|j| j.id == job.id) {
            eprintln!("crabby-backup: a job with id {:?} already exists", job.id);
            std::process::exit(2);
        }
        if let Err(e) = job.validate() {
            eprintln!("crabby-backup: {e}");
            std::process::exit(2);
        }
        jobs.push(job.clone());
        match save_jobs_file(path, &jobs) {
            Ok(()) => println!(
                "added job {:?} ({}) to {}",
                job.name,
                job.id,
                path.display()
            ),
            Err(e) => {
                eprintln!("crabby-backup: cannot save jobs file: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(id) = &args.run_job {
        let Some(path) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file location known; pass --jobs <path>");
            std::process::exit(2);
        };
        let jobs = match load_jobs_file(path) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!(
                    "crabby-backup: cannot load jobs file {}: {e}",
                    path.display()
                );
                std::process::exit(2);
            }
        };
        let Some(job) = jobs.iter().find(|j| &j.id == id) else {
            eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
            std::process::exit(2);
        };
        match run_backup(job, now_unix()) {
            Ok(report) => println!(
                "{}: snapshot {} ({} copied, {} deduplicated; {}){}{}{}",
                job.id,
                report.snapshot_id,
                report.copied_files,
                report.fully_deduped_files,
                report.diff.summary(),
                resumed_suffix(&report),
                signed_suffix(&report),
                compression_suffix_en(&report)
            ),
            Err(e) => {
                eprintln!("crabby-backup: backup of {} failed: {e}", job.id);
                std::process::exit(1);
            }
        }
        return;
    }
    if args.lock_break_plan.is_some() || args.lock_break_execute.is_some() {
        // Plan/confirm stale-lock break: plan prints the owner
        // and a confirmation token and deletes nothing; execute
        // requires that exact token, so it can only break the
        // lock contents the human actually saw.
        let (id, confirm_token) = match &args.lock_break_execute {
            Some(spec) => match spec.rsplit_once(':') {
                Some((id, token)) if !id.is_empty() && !token.is_empty() => {
                    (id.to_string(), Some(token.to_string()))
                }
                _ => {
                    eprintln!("crabby-backup: --lock-break-execute needs <id>:<token> from --lock-break-plan");
                    std::process::exit(2);
                }
            },
            None => (args.lock_break_plan.clone().unwrap(), None),
        };
        let Some(path) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file location known; pass --jobs <path>");
            std::process::exit(2);
        };
        let jobs = match load_jobs_file(path) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!(
                    "crabby-backup: cannot load jobs file {}: {e}",
                    path.display()
                );
                std::process::exit(2);
            }
        };
        let Some(job) = jobs.iter().find(|j| j.id == id) else {
            eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
            std::process::exit(2);
        };
        match plan_lock_break(&job.job_dir()) {
            Ok(plan) => {
                println!("{}: leftover job lock:", job.id);
                println!("{}", plan.summary());
                match confirm_token {
                    None => println!(
                        "nothing deleted; if that owner process is dead, re-run with --lock-break-execute {}:{}",
                        job.id,
                        plan.confirmation_token()
                    ),
                    Some(token) if token == plan.confirmation_token() => {
                        match execute_lock_break(&plan) {
                            Ok(removed) => println!(
                                "{}: broke {removed} lock file(s); the job can run again",
                                job.id
                            ),
                            Err(e) => {
                                eprintln!("crabby-backup: lock break failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Some(_) => {
                        eprintln!(
                            "crabby-backup: confirmation token does not match the current lock; re-run --lock-break-plan {} and confirm the owner is dead",
                            job.id
                        );
                        std::process::exit(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: lock break planning failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.gc_plan.is_some() || args.gc_execute.is_some() {
        let execute = args.gc_execute.is_some();
        let id = args.gc_execute.as_ref().or(args.gc_plan.as_ref()).unwrap();
        let Some(path) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file location known; pass --jobs <path>");
            std::process::exit(2);
        };
        let jobs = match load_jobs_file(path) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!(
                    "crabby-backup: cannot load jobs file {}: {e}",
                    path.display()
                );
                std::process::exit(2);
            }
        };
        let Some(job) = jobs.iter().find(|j| &j.id == id) else {
            eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
            std::process::exit(2);
        };
        // Plan first, always printed; execute runs exactly the
        // plan shown (re-validated inside execute_gc).
        match plan_gc(job) {
            Ok(plan) => {
                println!("{}: chunk GC plan: {}", job.id, plan.summary());
                for chunk in &plan.unreferenced {
                    println!(
                        "  unreferenced {} ({})",
                        chunk.sha256_hex,
                        human_bytes(chunk.len)
                    );
                }
                for hash in &plan.missing_referenced {
                    println!("  MISSING referenced chunk {hash}");
                }
                for entry in &plan.invalid_entries {
                    println!("  unrecognized store entry {entry} (never deleted)");
                }
                if execute {
                    match execute_gc(job, &plan) {
                        Ok(report) => println!(
                            "{}: chunk GC deleted {} chunk(s), reclaimed {}, kept {}",
                            job.id,
                            report.deleted_chunks,
                            human_bytes(report.reclaimed_bytes),
                            report.kept_chunks
                        ),
                        Err(e) => {
                            eprintln!("crabby-backup: chunk GC failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: chunk GC planning failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.list_jobs
        || args.enable_job.is_some()
        || args.disable_job.is_some()
        || args.delete_job_plan.is_some()
        || args.delete_job.is_some()
        || args.verify_job.is_some()
        || args.timeline.is_some()
        || args.diff.is_some()
        || args.restore_plan.is_some()
        || args.drill_plan.is_some()
        || args.drill_record.is_some()
        || args.repair_plan.is_some()
        || args.repair_execute.is_some()
        || args.sign_manifest.is_some()
        || args.sign_all_manifests.is_some()
        || args.verify_signatures.is_some()
    {
        let Some(path) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file location known; pass --jobs <path>");
            std::process::exit(2);
        };
        let fail = |e: BackupError| -> ! {
            eprintln!("crabby-backup: {e}");
            std::process::exit(1);
        };
        if args.list_jobs {
            match load_jobs_file(path) {
                Ok(jobs) => {
                    for job in &jobs {
                        println!(
                            "{:<20} {:<28} {}  {} snapshot(s)  [{}]",
                            job.id,
                            job.name,
                            job.schedule.label(),
                            list_snapshots(job).len(),
                            if job.enabled { "enabled" } else { "disabled" }
                        );
                    }
                    if jobs.is_empty() {
                        println!("no jobs in {}", path.display());
                    }
                }
                Err(e) => fail(e),
            }
            return;
        }
        if let Some((id, enabled)) = args
            .enable_job
            .as_ref()
            .map(|id| (id, true))
            .or_else(|| args.disable_job.as_ref().map(|id| (id, false)))
        {
            match set_job_enabled_in_file(path, id, enabled) {
                Ok(job) => println!(
                    "{} job {:?} ({})",
                    if enabled { "enabled" } else { "disabled" },
                    job.name,
                    job.id
                ),
                Err(e) => fail(e),
            }
            return;
        }
        if args.delete_job_plan.is_some() || args.delete_job.is_some() {
            // Plan-first, like lock break: execute needs the
            // exact token from the plan the human saw.
            let (id, token) = match &args.delete_job {
                Some(spec) => match spec.rsplit_once(':') {
                    Some((id, token)) if !id.is_empty() && !token.is_empty() => {
                        (id.to_string(), Some(token.to_string()))
                    }
                    _ => {
                        eprintln!(
                            "crabby-backup: --delete-job needs <id>:<token> from --delete-job-plan"
                        );
                        std::process::exit(2);
                    }
                },
                None => (args.delete_job_plan.clone().unwrap(), None),
            };
            match plan_delete_job(path, &id) {
                Ok(plan) => {
                    println!("{}", plan.summary());
                    match token {
                        None => println!(
                            "nothing removed; to confirm, re-run with --delete-job {}:{}",
                            plan.job.id,
                            plan.confirmation_token()
                        ),
                        Some(token) if token == plan.confirmation_token() => {
                            match execute_delete_job(path, &plan) {
                                Ok(removed) => println!(
                                    "deleted job {:?} ({}); snapshots under {} stay on disk",
                                    removed.name,
                                    removed.id,
                                    removed.job_dir().display()
                                ),
                                Err(e) => fail(e),
                            }
                        }
                        Some(_) => {
                            eprintln!(
                                "crabby-backup: confirmation token does not match the current job; re-run --delete-job-plan {id}"
                            );
                            std::process::exit(1);
                        }
                    }
                }
                Err(e) => fail(e),
            }
            return;
        }
        if let Some(id) = &args.verify_job {
            let jobs = match load_jobs_file(path) {
                Ok(jobs) => jobs,
                Err(e) => fail(e),
            };
            let Some(job) = jobs.iter().find(|j| &j.id == id) else {
                eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
                std::process::exit(2);
            };
            match list_snapshots(job).last() {
                None => {
                    eprintln!("crabby-backup: job {id:?} has no snapshot to verify");
                    std::process::exit(1);
                }
                Some(snap) => match verify_snapshot(&snap.dir) {
                    Ok(report) => {
                        println!("{}: {}", job.id, report.summary());
                        if !report.is_healthy() {
                            std::process::exit(1);
                        }
                    }
                    Err(e) => fail(e),
                },
            }
            return;
        }
        if let Some(id) = &args.timeline {
            // Leap-7 timeline CLI surface: the cross-snapshot
            // queries (Leap-4/5/6) over the job's real manifests.
            // Read-only; the GUI surface is still owed.
            let jobs = match load_jobs_file(path) {
                Ok(jobs) => jobs,
                Err(e) => fail(e),
            };
            let Some(job) = jobs.iter().find(|j| &j.id == id) else {
                eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
                std::process::exit(2);
            };
            let manifests: Vec<_> = list_snapshots(job)
                .into_iter()
                .map(|s| s.manifest)
                .collect();
            if manifests.is_empty() {
                eprintln!("crabby-backup: job {id:?} has no snapshots yet");
                std::process::exit(1);
            }
            let timeline = match Timeline::new(manifests) {
                Ok(t) => t,
                Err(e) => fail(e),
            };
            for line in timeline.report_lines(&TimelineReportOptions {
                file: args.timeline_file.clone(),
                at_unix: args.timeline_at,
                quota_bytes: args.timeline_quota,
                limit: args.timeline_limit.unwrap_or(20),
            }) {
                println!("{line}");
            }
            return;
        }
        if args.repair_plan.is_some() || args.repair_execute.is_some() {
            // Leap-16 repair CLI: plan (read-only) or execute
            // (lock-held fresh-plan intersection + post-verify).
            let spec = args
                .repair_plan
                .as_ref()
                .or(args.repair_execute.as_ref())
                .unwrap();
            let Some((job_id, snapshot_id)) = spec.split_once(':') else {
                eprintln!("crabby-backup: repair needs <job-id>:<snapshot-id>");
                std::process::exit(2);
            };
            let jobs = match load_jobs_file(path) {
                Ok(jobs) => jobs,
                Err(e) => fail(e),
            };
            let Some(job) = jobs.iter().find(|j| j.id == job_id) else {
                eprintln!(
                    "crabby-backup: no job with id {job_id:?} in {}",
                    path.display()
                );
                std::process::exit(2);
            };
            let plan = match crabby_backup::integrity::plan_repair(job, snapshot_id) {
                Ok(plan) => plan,
                Err(e) => fail(e),
            };
            println!("repair plan: {}", plan.summary());
            for action in &plan.actions {
                println!(
                    "  repairable: {} ({} bytes, donor snapshot {})",
                    action.rel_path, action.size, action.donor_snapshot_id
                );
            }
            for rel in &plan.unrecoverable {
                println!("  unrecoverable: {rel}");
            }
            if args.repair_plan.is_some() {
                println!("plan only: nothing was copied, recreated or deleted");
                if !plan.is_fully_repairable() {
                    std::process::exit(1);
                }
                return;
            }
            match crabby_backup::integrity::execute_repair(job, &plan) {
                Ok(report) => {
                    println!("repair: {}", report.summary());
                    if !report.is_fully_repaired() {
                        std::process::exit(1);
                    }
                }
                Err(e) => fail(e),
            }
            return;
        }
        if args.sign_manifest.is_some()
            || args.sign_all_manifests.is_some()
            || args.verify_signatures.is_some()
            || args.rotate_signing_key_plan.is_some()
            || args.rotate_signing_key.is_some()
        {
            // Leap-23 signed manifests: explicit CLI signing
            // with a seed file (never through the agent), and
            // verification against trusted public keys.
            let mut jobs = match load_jobs_file(path) {
                Ok(jobs) => jobs,
                Err(e) => fail(e),
            };
            let find_job = |id: &str| -> &BackupJob {
                match jobs.iter().find(|j| j.id == id) {
                    Some(job) => job,
                    None => {
                        eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
                        std::process::exit(2);
                    }
                }
            };
            if let Some(id) = &args.verify_signatures {
                let job = find_job(id);
                let mut trusted: Vec<[u8; 32]> = Vec::new();
                for hexkey in &args.trusted_keys {
                    match parse_hex_32(hexkey, "trusted key") {
                        Ok(k) => trusted.push(k),
                        Err(e) => fail(e),
                    }
                }
                for key_path in &args.trusted_key_files {
                    match load_public_key(std::path::Path::new(key_path)) {
                        Ok(k) => trusted.push(k),
                        Err(e) => fail(e),
                    }
                }
                if trusted.is_empty() {
                    println!("no trusted key configured: valid signatures report as untrusted");
                }
                let report = verify_job_signatures(job, &trusted);
                print!("{}", report.report_text());
                if !report.ok(args.require_signed) {
                    std::process::exit(1);
                }
                return;
            }
            let Some(seed_path) = &args.signing_key_file else {
                eprintln!("crabby-backup: signing needs --signing-key-file <seed-file>");
                std::process::exit(2);
            };
            let seed = match load_signing_seed(std::path::Path::new(seed_path)) {
                Ok(seed) => seed,
                Err(e) => fail(e),
            };
            if args.rotate_signing_key_plan.is_some() || args.rotate_signing_key.is_some() {
                // Swoop-D key rotation: plan prints the
                // fingerprint; execute confirms it, re-signs,
                // verifies, and repoints auto-sign custody.
                let (job_id, fingerprint) = match &args.rotate_signing_key {
                    Some(spec) => match spec.rsplit_once(':') {
                        Some((id, fp)) if !id.is_empty() && !fp.is_empty() => {
                            (id.to_string(), Some(fp.to_string()))
                        }
                        _ => {
                            eprintln!("crabby-backup: --rotate-signing-key needs <job-id>:<fingerprint> from --rotate-signing-key-plan");
                            std::process::exit(2);
                        }
                    },
                    None => (args.rotate_signing_key_plan.clone().unwrap(), None),
                };
                let job = find_job(&job_id).clone();
                let plan = plan_key_rotation(&job, public_key_for_seed(&seed));
                print!("{}", plan.plan_text());
                let Some(fingerprint) = fingerprint else {
                    if plan.is_ready() {
                        println!(
                            "plan only: nothing re-signed; execute with --rotate-signing-key {}:{} --signing-key-file {seed_path}",
                            job.id, plan.fingerprint
                        );
                    } else {
                        std::process::exit(1);
                    }
                    return;
                };
                match execute_key_rotation(&job, &seed, &fingerprint, now_unix()) {
                    Ok(report) => {
                        println!("{}", report.summary());
                        // Auto-sign custody follows the rotation:
                        // point the job at the new seed file.
                        if let Some(stored) = jobs.iter_mut().find(|j| j.id == job.id) {
                            stored.signing_key_file = Some(std::path::PathBuf::from(seed_path));
                        }
                        match save_jobs_file(path, &jobs) {
                            Ok(()) => println!(
                                "jobs file updated: {} auto-signs with the new key from now on",
                                job.id
                            ),
                            Err(e) => {
                                eprintln!(
                                    "crabby-backup: rotation done, but updating the jobs file failed: {e}; set signing-key-file {seed_path} for {} manually",
                                    job.id
                                );
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => fail(e),
                }
                return;
            }
            if let Some(spec) = &args.sign_manifest {
                let Some((job_id, snapshot_id)) = spec.split_once(':') else {
                    eprintln!("crabby-backup: --sign-manifest needs <job-id>:<snapshot-id>");
                    std::process::exit(2);
                };
                let job = find_job(job_id);
                let Some(snap) = list_snapshots(job)
                    .into_iter()
                    .find(|s| s.id == snapshot_id)
                else {
                    eprintln!("crabby-backup: job {job_id:?} has no snapshot {snapshot_id:?}");
                    std::process::exit(2);
                };
                match crabby_backup::signing::sign_manifest(&snap.dir, job_id, &seed, now_unix()) {
                    Ok(sig) => println!(
                        "signed {}:{} with key {} (manifest.sig written)",
                        sig.job_id,
                        sig.snapshot_id,
                        sig.key_id()
                    ),
                    Err(e) => fail(e),
                }
                return;
            }
            let id = args.sign_all_manifests.as_ref().unwrap();
            let job = find_job(id);
            match sign_all_manifests(job, &seed, now_unix()) {
                Ok(sigs) => {
                    for sig in &sigs {
                        println!(
                            "signed {}:{} with key {}",
                            sig.job_id,
                            sig.snapshot_id,
                            sig.key_id()
                        );
                    }
                    println!("{} snapshot(s) signed", sigs.len());
                }
                Err(e) => fail(e),
            }
            return;
        }
        if args.drill_plan.is_some() || args.drill_record.is_some() {
            // Leap-15: Leap-14 drill planner over real snapshots
            // + recorded drill history. --drill-plan writes
            // nothing; --drill-record appends one assessed
            // outcome line (fail-closed: unmeasured is
            // inconclusive, never a pass).
            let policy = match &args.drill_policy {
                Some(path) => {
                    // Bounded read: size refusal must not come
                    // after reading a huge file whole.
                    let read_policy = std::fs::File::open(path).and_then(|f| {
                        use std::io::Read as _;
                        let mut bytes = Vec::new();
                        f.take(MAX_DRILL_POLICY_TEXT_BYTES as u64 + 1)
                            .read_to_end(&mut bytes)?;
                        String::from_utf8(bytes).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "drill policy is not valid UTF-8",
                            )
                        })
                    });
                    let text = match read_policy {
                        Ok(t) if t.len() <= MAX_DRILL_POLICY_TEXT_BYTES => t,
                        Ok(_) => {
                            eprintln!(
                                "crabby-backup: drill policy {path} exceeds {MAX_DRILL_POLICY_TEXT_BYTES} bytes"
                            );
                            std::process::exit(2);
                        }
                        Err(e) => {
                            eprintln!("crabby-backup: cannot read drill policy {path}: {e}");
                            std::process::exit(2);
                        }
                    };
                    match DrillPolicy::from_text(&text) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("crabby-backup: bad drill policy {path}: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                None => DrillPolicy::default(),
            };
            let jobs = match load_jobs_file(path) {
                Ok(jobs) => jobs,
                Err(e) => fail(e),
            };
            if let Some(id) = &args.drill_plan {
                let Some(job) = jobs.iter().find(|j| &j.id == id) else {
                    eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
                    std::process::exit(2);
                };
                let points = drill_points_for_job(job);
                match plan_drill(&points, &policy, now_unix()) {
                    Ok(plan) => {
                        for line in plan.explain_lines() {
                            println!("{line}");
                        }
                        println!(
                            "scratch needed: {} byte(s); estimated duration: {}; sample: {} file(s)",
                            plan.scratch_needed_bytes,
                            plan.estimated_secs
                                .map(|n| format!("{n}s"))
                                .unwrap_or_else(|| "unknown (no restore rate stated)".into()),
                            plan.sample_files
                        );
                        println!("plan only: nothing was restored, copied or deleted");
                        if plan.verdict != DrillVerdict::NotDue {
                            std::process::exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("crabby-backup: drill plan failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            let Some(spec) = args.drill_record.as_ref() else {
                return;
            };
            let Some((job_id, snapshot_id)) = spec.split_once(':') else {
                eprintln!("crabby-backup: --drill-record needs <job-id>:<snapshot-id>");
                std::process::exit(2);
            };
            let Some(job) = jobs.iter().find(|j| j.id == job_id) else {
                eprintln!(
                    "crabby-backup: no job with id {job_id:?} in {}",
                    path.display()
                );
                std::process::exit(2);
            };
            let snapshots = list_snapshots(job);
            let Some(snap) = snapshots.iter().find(|s| s.id == snapshot_id) else {
                eprintln!(
                    "crabby-backup: job {job_id:?} has no snapshot {snapshot_id:?} to record a drill against"
                );
                std::process::exit(2);
            };
            let outcome = DrillOutcome {
                point_id: snap.id.clone(),
                finished_unix: args.drill_finished.unwrap_or_else(now_unix),
                expected_files: snap.manifest.files.len() as u64,
                restored_files: args.drill_restored_files,
                expected_bytes: snap.manifest.total_bytes(),
                restored_bytes: args.drill_restored_bytes,
                checksum_mismatches: args.drill_mismatches,
                sample_checked: args.drill_sample_checked.unwrap_or(0),
                sample_failed: args.drill_sample_failed.unwrap_or(0),
                duration_secs: args.drill_duration_secs,
            };
            match assess_drill_outcome(&outcome, &policy, now_unix()) {
                Ok(assessment) => {
                    let record = DrillRecord::from_outcome(&outcome, &assessment);
                    if let Err(e) = append_drill_record(&job.job_dir(), &record) {
                        eprintln!("crabby-backup: cannot record drill outcome: {e}");
                        std::process::exit(1);
                    }
                    println!(
                        "{}: drill of {} {:?}: {}",
                        job.id,
                        snap.id,
                        assessment.verdict,
                        assessment.reasons.join("; ")
                    );
                    match assessment.next_due_unix {
                        Some(next) => {
                            println!("recorded; next drill due at {next} (epoch seconds)")
                        }
                        None => {
                            println!("recorded; cadence not reset (only a pass counts as proof)")
                        }
                    }
                    if assessment.verdict != DrillOutcomeVerdict::Passed {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: drill outcome refused: {e}");
                    std::process::exit(2);
                }
            }
            return;
        }
        if args.diff.is_some() || args.restore_plan.is_some() {
            // Leap-9: snapshot diff with moved-file detection,
            // and the restore dry-run report. Both read-only:
            // --diff writes nothing, --restore-plan prints the
            // plan (keep-newer by default) and writes nothing.
            let id = args.diff.as_ref().or(args.restore_plan.as_ref()).unwrap();
            let jobs = match load_jobs_file(path) {
                Ok(jobs) => jobs,
                Err(e) => fail(e),
            };
            let Some(job) = jobs.iter().find(|j| &j.id == id) else {
                eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
                std::process::exit(2);
            };
            let snapshots = list_snapshots(job);
            let pick = |wanted: &Option<String>| -> Option<&SnapshotInfo> {
                match wanted {
                    Some(snap_id) => snapshots.iter().find(|s| &s.id == snap_id),
                    None => snapshots.last(),
                }
            };
            if args.diff.is_some() {
                let to = pick(&args.diff_to);
                let from = match &args.diff_from {
                    Some(_) => pick(&args.diff_from),
                    // Default: the snapshot before `to`.
                    None => to.and_then(|to| {
                        let pos = snapshots.iter().position(|s| s.id == to.id)?;
                        pos.checked_sub(1).map(|i| &snapshots[i])
                    }),
                };
                let (Some(from), Some(to)) = (from, to) else {
                    eprintln!(
                        "crabby-backup: job {id:?} needs two snapshots to diff (or name --diff-from/--diff-to)"
                    );
                    std::process::exit(1);
                };
                match diff_snapshots_detailed(&from.dir, &to.dir) {
                    Ok(detail) => {
                        for line in detail.report_lines(args.diff_limit.unwrap_or(20)) {
                            println!("{line}");
                        }
                    }
                    Err(e) => fail(e),
                }
                return;
            }
            let Some(destination) = &args.destination else {
                eprintln!("crabby-backup: --restore-plan needs --destination <dir>");
                std::process::exit(2);
            };
            let Some(snap) = pick(&args.restore_snapshot) else {
                eprintln!("crabby-backup: job {id:?} has no matching snapshot");
                std::process::exit(1);
            };
            let policy = args
                .restore_policy
                .as_deref()
                .and_then(parse_conflict_policy)
                .unwrap_or(ConflictPolicy::KeepNewer);
            match dry_run_restore(&snap.dir, std::path::Path::new(destination), policy) {
                Ok((_plan, dry)) => {
                    for line in dry.report_lines(args.diff_limit.unwrap_or(20)) {
                        println!("{line}");
                    }
                    if dry.conflicts() > 0 {
                        std::process::exit(1);
                    }
                }
                Err(e) => fail(e),
            }
            return;
        }
    }
    if args.export_bundle.is_some() || args.inspect_bundle.is_some() || args.import_bundle.is_some()
    {
        // Self-contained snapshot bundles (Leap-3): export /
        // inspect / import, plan printed before import lands.
        let fail = |e: BackupError| -> ! {
            eprintln!("crabby-backup: {e}");
            std::process::exit(1);
        };
        if let Some(snapshot_dir) = &args.export_bundle {
            let Some(bundle_file) = &args.bundle_file else {
                eprintln!("crabby-backup: --export-bundle needs --bundle-file <path>");
                std::process::exit(2);
            };
            match export_bundle(
                std::path::Path::new(snapshot_dir),
                std::path::Path::new(bundle_file),
            ) {
                Ok(info) => println!(
                    "{}: {} -> {}",
                    tr(&locale, "bundle.export", &[]),
                    info.summary(),
                    bundle_file
                ),
                Err(e) => fail(e),
            }
            return;
        }
        // Leap-24 bundle trust policy from the same trusted-key
        // flags as --verify-signatures.
        let bundle_policy = {
            let mut trusted: Vec<[u8; 32]> = Vec::new();
            for hexkey in &args.trusted_keys {
                match parse_hex_32(hexkey, "trusted key") {
                    Ok(k) => trusted.push(k),
                    Err(e) => fail(e),
                }
            }
            for key_path in &args.trusted_key_files {
                match load_public_key(std::path::Path::new(key_path)) {
                    Ok(k) => trusted.push(k),
                    Err(e) => fail(e),
                }
            }
            BundleTrustPolicy {
                trusted_keys: trusted,
                require_signed: args.require_signed,
                require_trusted: args.require_trusted,
            }
        };
        if let Some(bundle) = &args.inspect_bundle {
            match inspect_bundle_with_trust(std::path::Path::new(bundle), &bundle_policy) {
                Ok((_manifest, info)) => {
                    println!("{}: {}", tr(&locale, "bundle.inspect", &[]), info.summary())
                }
                Err(e) => fail(e),
            }
            return;
        }
        if let Some(bundle) = &args.import_bundle {
            let Some(destination) = &args.destination else {
                eprintln!("crabby-backup: --import-bundle needs --destination <dir>");
                std::process::exit(2);
            };
            let bundle = std::path::Path::new(bundle);
            let destination = std::path::Path::new(destination);
            match plan_bundle_import_with_trust(bundle, destination, &bundle_policy) {
                Ok(plan) => {
                    println!("{}: {}", tr(&locale, "bundle.import", &[]), plan.summary());
                    match execute_bundle_import_with_trust(bundle, destination, &bundle_policy) {
                        Ok(report) => println!(
                            "imported snapshot {} ({} new chunk(s), {} reused, {} legacy file(s), {})",
                            report.snapshot_id,
                            report.new_chunks,
                            report.reused_chunks,
                            report.legacy_files,
                            report.signature.label()
                        ),
                        Err(e) => fail(e),
                    }
                }
                Err(e) => fail(e),
            }
            return;
        }
    }
    if args.once {
        print_once(jobs_path);
        return;
    }
    if args.shared_store_plan.is_some()
        || args.shared_store_execute.is_some()
        || args.shared_gc_plan.is_some()
        || args.shared_gc_execute.is_some()
    {
        // Leap-20 shared chunk-store migration: plan prints
        // the fingerprint and writes nothing; execute needs
        // that exact fingerprint for the same shared dir.
        let fail = |e: BackupError| -> ! {
            eprintln!("crabby-backup: {e}");
            std::process::exit(1);
        };
        let gc_mode = args.shared_gc_plan.is_some() || args.shared_gc_execute.is_some();
        let (shared_dir, confirm) = match (
            &args.shared_store_plan,
            &args.shared_store_execute,
            &args.shared_gc_plan,
            &args.shared_gc_execute,
        ) {
            (Some(dir), None, None, None) => (dir.clone(), None),
            (None, None, Some(dir), None) => (dir.clone(), None),
            (None, Some(spec), None, None) | (None, None, None, Some(spec)) => {
                match spec.rsplit_once(':') {
                    Some((dir, token)) if !dir.is_empty() && !token.is_empty() => {
                        (dir.to_string(), Some(token.to_string()))
                    }
                    _ => {
                        eprintln!(
                        "crabby-backup: execute needs <shared-dir>:<fingerprint> from the matching plan command"
                    );
                        std::process::exit(2);
                    }
                }
            }
            _ => unreachable!("parse_args refuses both/neither here"),
        };
        let Some(path) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file location known; pass --jobs <path>");
            std::process::exit(2);
        };
        let all_jobs = match load_jobs_file(path) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!(
                    "crabby-backup: cannot load jobs file {}: {e}",
                    path.display()
                );
                std::process::exit(2);
            }
        };
        let mut jobs: Vec<BackupJob> = Vec::new();
        for id in &args.shared_jobs {
            match all_jobs.iter().find(|j| &j.id == id) {
                Some(job) => jobs.push(job.clone()),
                None => {
                    eprintln!("crabby-backup: no job with id {id:?} in {}", path.display());
                    std::process::exit(2);
                }
            }
        }
        let shared = std::path::Path::new(&shared_dir);
        let policy = SharedStorePolicy::default();
        if gc_mode {
            match confirm {
                None => match plan_shared_store_gc(&jobs, shared) {
                    Ok(plan) => {
                        for line in plan.report_lines() {
                            println!("{line}");
                        }
                        println!(
                            "nothing deleted; execute with --shared-gc-execute {}:{} {}",
                            shared_dir,
                            plan.fingerprint,
                            args.shared_jobs
                                .iter()
                                .map(|id| format!("--shared-job {id}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        );
                        if !plan.missing_referenced.is_empty()
                            || !plan.corrupt_referenced.is_empty()
                        {
                            std::process::exit(1);
                        }
                    }
                    Err(e) => fail(e),
                },
                Some(token) => match execute_shared_store_gc(&jobs, shared, &token) {
                    Ok(report) => {
                        println!("{}", report.summary());
                        if report.missing_referenced > 0 || report.corrupt_referenced > 0 {
                            std::process::exit(1);
                        }
                    }
                    Err(e) => fail(e),
                },
            }
            return;
        }
        match confirm {
            None => match plan_shared_store_for_jobs(&jobs, shared, &policy) {
                Ok(plan) => {
                    println!("{}", plan.summary());
                    for job in &plan.jobs {
                        println!(
                            "job {}: {} snapshot(s), {} stored byte(s), {} shared, {} reclaimable",
                            job.job_id,
                            job.snapshots,
                            job.stored_bytes,
                            job.shared_bytes,
                            job.reclaimable_bytes
                        );
                    }
                    for step in &plan.steps {
                        println!("step: {}", step.label());
                    }
                    for blocker in &plan.blockers {
                        println!("blocked: {blocker}");
                    }
                    if plan.verdict == SharedStoreVerdict::Recommend {
                        println!(
                            "nothing copied or repointed; execute with --shared-store-execute {}:{} {}",
                            shared_dir,
                            plan.fingerprint,
                            args.shared_jobs
                                .iter()
                                .map(|id| format!("--shared-job {id}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        );
                    } else {
                        std::process::exit(1);
                    }
                }
                Err(e) => fail(e),
            },
            Some(token) => match execute_shared_store_migration(
                &jobs,
                shared,
                &policy,
                &token,
                args.shared_retire,
            ) {
                Ok(report) => {
                    for line in report.report_lines() {
                        println!("{line}");
                    }
                }
                Err(e) => fail(e),
            },
        }
        return;
    }

    if let Some(kind) = &args.service_plan {
        // Leap-19: print the OS service plan; write/install nothing.
        let fail = |e: BackupError| -> ! {
            eprintln!("crabby-backup: {e}");
            std::process::exit(1);
        };
        let kind = match ServiceKind::parse(kind) {
            Ok(k) => k,
            Err(e) => fail(e),
        };
        match plan_service(
            kind,
            std::path::Path::new(args.service_exe.as_deref().unwrap_or_default()),
            std::path::Path::new(args.service_jobs.as_deref().unwrap_or_default()),
            args.service_interval_secs.unwrap_or(60),
        ) {
            Ok(plan) => print!("{}", plan.render()),
            Err(e) => fail(e),
        }
        return;
    }
    if let (Some(schedule_text), Some(zone_text)) = (&args.tz_next, &args.tz) {
        // Leap-19: local-time schedule evaluation with DST rules.
        let fail = |e: BackupError| -> ! {
            eprintln!("crabby-backup: {e}");
            std::process::exit(1);
        };
        let schedule = match parse_schedule_text(schedule_text) {
            Ok(s) => s,
            Err(e) => fail(e),
        };
        let zone = match TimeZone::parse(zone_text) {
            Ok(z) => z,
            Err(e) => fail(e),
        };
        let now = now_unix();
        match next_after_local(schedule, zone, now) {
            Some(next) => println!(
                "{}: next {} ({})",
                local_schedule_label(schedule, zone),
                zone.format_unix(next),
                format_unix(next)
            ),
            None => println!(
                "{}: no next run (manual schedule)",
                local_schedule_label(schedule, zone)
            ),
        }
        return;
    }
    if let (Some(jobs_path), Some(zone_text)) = (&args.tz_due, &args.tz) {
        // Leap-32: local-time due assessment from real
        // history; runs nothing (Leap-36 zone tick runs).
        let fail = |e: BackupError| -> ! {
            eprintln!("crabby-backup: {e}");
            std::process::exit(1);
        };
        let zone = match TimeZone::parse(zone_text) {
            Ok(z) => z,
            Err(e) => fail(e),
        };
        let jobs = match load_jobs_file(std::path::Path::new(jobs_path)) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!("crabby-backup: cannot load jobs file {jobs_path}: {e}");
                std::process::exit(2);
            }
        };
        let now = now_unix();
        println!(
            "Local due assessment in {} (grace 3600s; assessment only, nothing runs):",
            zone.label()
        );
        for job in &jobs {
            let history = load_history(&job.job_dir());
            let last = last_success_from_history(&history, &job.id);
            let a = assess_job_local(job, last, zone, now, 3600);
            println!(
                "{} ({}): {} - missed {} occurrence(s){}, next {}",
                job.id,
                local_schedule_label(job.schedule, zone),
                a.label(),
                a.missed_occurrences,
                if a.missed_count_capped {
                    " (capped)"
                } else {
                    ""
                },
                a.next_run_unix
                    .map(|n| zone.format_unix(n))
                    .unwrap_or_else(|| "none".into())
            );
        }
        return;
    }

    if let (Some(jobs_path), Some(zone_text)) = (
        args.daemon_zone_plan
            .as_ref()
            .or(args.daemon_zone_once.as_ref()),
        &args.tz,
    ) {
        // Leap-36: stated-zone daemon tick plan / run.
        let zone = match TimeZone::parse(zone_text) {
            Ok(z) => z,
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        let jobs = match load_jobs_file(std::path::Path::new(jobs_path)) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!("crabby-backup: cannot load jobs file {jobs_path}: {e}");
                std::process::exit(2);
            }
        };
        let policy = if args.skip_missed {
            CatchUpPolicy::SkipMissed
        } else {
            CatchUpPolicy::RunOnceNow
        };
        if args.daemon_zone_plan.is_some() {
            let plan = plan_zone_tick(&jobs, zone, now_unix(), policy);
            for line in plan.lines() {
                println!("{line}");
            }
            println!("{}", plan.confirm_text());
            return;
        }
        let tick = run_zone_tick(&jobs, zone, now_unix(), policy);
        for line in tick.lines() {
            println!("{line}");
        }
        if tick.failed() > 0 {
            std::process::exit(1);
        }
        return;
    }
    if let Some(dir) = &args.target_health {
        // Leap-36: recorded target health list / record /
        // local reachability check.
        let dir = std::path::Path::new(dir);
        let mut book = match load_target_health(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.target_record {
            let target = match parse_target_spec(spec) {
                Ok(target) => target,
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            };
            // Preserve check state when re-recording facts.
            let mut target = target;
            if let Some(existing) = book.get(&target.id) {
                target.reachability = existing.reachability;
                target.last_check_unix = existing.last_check_unix;
            }
            match book.record(target) {
                Ok(line) => println!("recorded {line}"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_target_health(dir, &book) {
                Ok(path) => println!("recorded target health at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(id) = &args.target_check {
            match book.record_check(id, now_unix()) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_target_health(dir, &book) {
                Ok(path) => println!("recorded target health at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        for line in book.lines(now_unix(), 50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.job_templates {
        // Leap-37: recorded job templates list / clone /
        // instantiate plan (creates nothing).
        let dir = std::path::Path::new(dir);
        let mut book = match load_job_templates(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.template_clone {
            let template = match JobTemplate::parse_spec(spec) {
                Ok(template) => template,
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            };
            match book.apply_clone(template) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_job_templates(dir, &book) {
                Ok(path) => println!("recorded job templates at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(spec) = &args.template_instantiate {
            let (template, new_job) = spec.split_once('=').unwrap_or((spec, ""));
            match book.instantiate_plan(template, new_job) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
        }
        if let Some(spec) = &args.template_instantiate_apply {
            // Leap-37 execution: materialize into a real
            // (disabled) job in --jobs; refusals write
            // nothing.
            let (template, new_job) = spec.split_once('=').unwrap_or((spec, ""));
            let Some(jobs) = &args.jobs else {
                eprintln!("crabby-backup: --template-instantiate-apply needs --jobs <path>");
                std::process::exit(2);
            };
            let home = std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(std::path::PathBuf::from);
            match instantiate_template_to_jobs_file(
                &book,
                template,
                new_job,
                std::path::Path::new(jobs),
                home.as_deref(),
            ) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            return;
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.restore_remap {
        // Leap-39: recorded alternate-location restore
        // plans list / add / exact plan (restores nothing).
        let dir = std::path::Path::new(dir);
        let mut book = match load_restore_remap(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.remap_add {
            let parts: Vec<&str> = spec.splitn(4, '|').collect();
            let plan = RestoreRemapPlan::parse_spec(parts[0], parts[1], parts[2], parts[3])
                .unwrap_or_else(|e| {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                });
            match book.record(plan) {
                Ok(line) => println!("recorded {line}"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_restore_remap(dir, &book) {
                Ok(path) => println!("recorded restore remap plans at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(name) = &args.remap_plan {
            match book.plan_for(name) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            return;
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.job_deps {
        // Leap-39: dependency graph record node / link edge
        // / order plan (runs nothing).
        let dir = std::path::Path::new(dir);
        let mut book = match load_job_deps(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        let mut changed = false;
        if let Some(spec) = &args.deps_add {
            let node = DepJobNode::parse_spec(spec).unwrap_or_else(|e| {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            });
            match book.record(node) {
                Ok(line) => println!("recorded {line}"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            changed = true;
        }
        if let Some(link) = &args.deps_link {
            let (job, dependency) = link.split_once('=').expect("validated in parse_args");
            match book.apply_link(job.trim(), dependency.trim()) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            changed = true;
        }
        if changed {
            match save_job_deps(dir, &book) {
                Ok(path) => println!("recorded job deps at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.job_hooks {
        // Leap-40: recorded job hooks list / add / run-order
        // plan / enable flip / explicit phase execution.
        let dir = std::path::Path::new(dir);
        let mut book = match load_hooks(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        let mut changed = false;
        if let Some(spec) = &args.hook_add {
            let hook = Hook::parse_spec(spec).unwrap_or_else(|e| {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            });
            match book.record(hook) {
                Ok(line) => println!("recorded {line}"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            changed = true;
        }
        if let Some(enable) = &args.hook_enable {
            let (id, flag) = enable.split_once('=').expect("validated in parse_args");
            match book.set_enabled(id.trim(), flag.trim() == "yes") {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            changed = true;
        }
        if changed {
            match save_hooks(dir, &book) {
                Ok(path) => println!("recorded job hooks at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(phase) = &args.hook_run {
            // Leap-40 execution: run this phase's enabled
            // hooks for real (no shell; see hooks.rs).
            match book.execute_phase(phase, Some(dir), &|name| std::env::var(name).ok()) {
                Ok(report) => {
                    for line in report.lines() {
                        println!("{line}");
                    }
                    if !report.success() {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            return;
        }
        if let Some(phase) = &args.hook_plan {
            match book.run_plan(phase) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            return;
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.media_rotation {
        // Leap-40: recorded media pool list / add /
        // next-media plan / state transition (probes nothing).
        let dir = std::path::Path::new(dir);
        let mut book = match load_media_rotation(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        let mut changed = false;
        if let Some(spec) = &args.media_add {
            let item = MediaItem::parse_spec(spec).unwrap_or_else(|e| {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            });
            match book.record(item) {
                Ok(line) => println!("recorded {line}"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            changed = true;
        }
        if let Some(transition) = &args.media_transition {
            let (id, state) = transition.split_once('=').expect("validated in parse_args");
            let next = MediaState::parse(state).unwrap_or_else(|e| {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            });
            match book.transition(id.trim(), next) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            changed = true;
        }
        if changed {
            match save_media_rotation(dir, &book) {
                Ok(path) => println!("recorded media rotation at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(day) = &args.media_next {
            let day: u64 = day.parse().expect("validated in parse_args");
            for line in book.next_plan(day) {
                println!("{line}");
            }
            return;
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.encryption_audit {
        // Leap-41: recorded encryption posture list / add /
        // as-of findings + remediation plan (facts only).
        let dir = std::path::Path::new(dir);
        let mut book = match load_encryption_audit(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.audit_add {
            let entry = AuditEntry::parse_spec(spec).unwrap_or_else(|e| {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            });
            match book.record(entry) {
                Ok(line) => println!("recorded {line}"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_encryption_audit(dir, &book) {
                Ok(path) => println!("recorded encryption audit at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        let today_day: u64 = args
            .audit_as_of
            .as_deref()
            .map(|day| day.parse().expect("validated in parse_args"))
            .unwrap_or(0);
        for line in book.lines_as_of(today_day, 50) {
            println!("{line}");
        }
        if today_day > 0 {
            for line in book.remediation_plan(today_day) {
                println!("{line}");
            }
        }
        return;
    }

    if let Some(dir) = &args.restore_tags {
        // Leap-42: recorded restore points list / add /
        // as-of findings + retention plan; --tags-pin /
        // --tags-unpin pin/unpin a real snapshot of the
        // job in <dir> against retention pruning.
        let dir = std::path::Path::new(dir);
        if let Some(id) = &args.tags_pin {
            match pin_snapshot_in_job_dir(dir, id) {
                Ok(line) => println!("{line} (retention will never prune snapshot {id:?})"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
        }
        if let Some(id) = &args.tags_unpin {
            match unpin_snapshot_in_job_dir(dir, id) {
                Ok(line) => println!("{line} (retention may prune snapshot {id:?} again)"),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
        }
        let mut book = match load_restore_tags(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.tags_add {
            match book.apply_record(spec) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_restore_tags(dir, &book) {
                Ok(path) => println!("recorded restore tags at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        let today_day: u64 = args
            .tags_as_of
            .as_deref()
            .map(|day| day.parse().expect("validated in parse_args"))
            .unwrap_or(0);
        for line in book.lines_as_of(today_day, 50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.job_priority {
        // Leap-42: recorded job priority/queue list / add /
        // as-of findings + run-order plan (model only).
        let dir = std::path::Path::new(dir);
        let mut book = match load_job_priority(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.priority_add {
            match book.apply_record(spec) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_job_priority(dir, &book) {
                Ok(path) => println!("recorded job priority at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        let today_day: u64 = args
            .priority_as_of
            .as_deref()
            .map(|day| day.parse().expect("validated in parse_args"))
            .unwrap_or(0);
        for line in book.lines_as_of(today_day, 50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.job_health {
        // Leap-44: recorded job health list / add /
        // as-of findings + attention plan (facts only).
        let dir = std::path::Path::new(dir);
        let mut book = match load_job_health(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.health_add {
            match book.apply_record(spec) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_job_health(dir, &book) {
                Ok(path) => println!("recorded job health at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        let today_day: u64 = args
            .health_as_of
            .as_deref()
            .map(|day| day.parse().expect("validated in parse_args"))
            .unwrap_or(0);
        for line in book.lines_as_of(today_day, 50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.restore_compare {
        // Leap-45: recorded restore-point comparison list /
        // add (recorded facts only).
        let dir = std::path::Path::new(dir);
        let mut book = match load_restore_compare(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.compare_add {
            match book.apply_record(spec) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_restore_compare(dir, &book) {
                Ok(path) => println!("recorded restore comparison at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if let Some(dir) = &args.notification_rules {
        // Leap-46: recorded notification rules list /
        // add (recorded rules only; nothing is sent).
        let dir = std::path::Path::new(dir);
        let mut book = match load_notification_rules(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if let Some(spec) = &args.notification_add {
            match book.apply_record(spec) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_notification_rules(dir, &book) {
                Ok(path) => println!("recorded notification rules at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if let Some(pattern) = &args.catalog_search_all {
        let Some(jobs_path) = args
            .jobs
            .as_deref()
            .map(std::path::PathBuf::from)
            .or_else(default_jobs_path)
        else {
            eprintln!("crabby-backup: no jobs file known; pass --jobs <path>");
            std::process::exit(2);
        };
        let jobs = match load_jobs_file(&jobs_path) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        let limit = usize::try_from(args.catalog_limit.unwrap_or(100)).unwrap_or(usize::MAX);
        match search_across_jobs(&jobs, pattern, limit) {
            Ok(report) => {
                for line in report.lines() {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        }
        return;
    }

    if args.partials.is_some() || args.catalog_check.is_some() || args.discard_partials.is_some() {
        // Leap-48 surfaces: partial listing, whole-catalog
        // consistency, explicit lock-held discard. The job
        // directory is validated as a real directory with a
        // real snapshots/ tree before anything is read or
        // removed; symlinks are refused, never followed.
        let dir = args
            .partials
            .as_deref()
            .or(args.catalog_check.as_deref())
            .or(args.discard_partials.as_deref())
            .expect("one partial/catalog mode is set");
        let job = match job_shell_from_dir(std::path::Path::new(dir)) {
            Ok(job) => job,
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if args.partials.is_some() {
            let partials = list_partial_snapshots(&job);
            for line in partial_report_lines(&job) {
                println!("{line}");
            }
            if !partials.is_empty() {
                std::process::exit(1);
            }
            return;
        }
        if args.catalog_check.is_some() {
            let report = catalog_consistency(&job);
            for line in catalog_report_lines(&job) {
                println!("{line}");
            }
            if !report.is_sound() || report.has_partials() {
                std::process::exit(1);
            }
            return;
        }
        match discard_partial_snapshots(&job, now_unix(), args.min_age_secs.unwrap_or(0)) {
            Ok(report) => {
                for line in discard_report_lines(&report) {
                    println!("{line}");
                }
                if !report.refused.is_empty() {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        }
        return;
    }

    if let Some(dir) = &args.catalog_search {
        let dir = std::path::Path::new(dir);
        let mut book = match load_catalog_search(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        if args.catalog_refresh {
            match book.refresh_from_job_dir(dir) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_catalog_search(dir, &book) {
                Ok(path) => println!("refreshed catalog search at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(spec) = &args.catalog_add {
            match book.apply_record(spec) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            }
            match save_catalog_search(dir, &book) {
                Ok(path) => println!("recorded catalog search at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }
    if let Some(dir) = &args.backup_set {
        // Leap-38: recorded backup sets list / add /
        // portable JSON export / strict import with a
        // conflict plan (records only with --set-confirm).
        let dir = std::path::Path::new(dir);
        let mut book = match load_backup_sets(dir) {
            Ok(book) => book.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        let fail = |e: String| -> ! {
            eprintln!("crabby-backup: {e}");
            std::process::exit(2);
        };
        if let Some(spec) = &args.set_add {
            let set = BackupSet::parse_spec(spec).unwrap_or_else(|e| fail(e));
            match book.record(set) {
                Ok(line) => println!("recorded {line}"),
                Err(e) => fail(e),
            }
            match save_backup_sets(dir, &book) {
                Ok(path) => println!("recorded backup sets at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        if let Some(name) = &args.set_apply {
            // Leap-38 execution: materialize a recorded set
            // into real (disabled) jobs in --jobs,
            // all-or-nothing under --set-strategy.
            let Some(set) = book.get(name).cloned() else {
                fail(format!("no backup set {name:?} recorded"));
            };
            let strategy =
                ConflictStrategy::parse(args.set_strategy.as_deref().unwrap_or("refuse"))
                    .unwrap_or_else(|e| fail(e));
            let Some(jobs) = &args.jobs else {
                fail("--set-apply needs --jobs <path>".to_string());
            };
            let home = std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(std::path::PathBuf::from);
            match apply_set_to_jobs_file(
                &set,
                strategy,
                std::path::Path::new(jobs),
                home.as_deref(),
            ) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(e) => fail(e),
            }
            return;
        }
        if let Some(name) = &args.set_export {
            let Some(set) = book.get(name) else {
                fail(format!("no backup set {name:?} recorded"));
            };
            match set.export_json() {
                Ok(json) => print!("{json}"),
                Err(e) => fail(e),
            }
            return;
        }
        if let Some(json) = &args.set_import {
            let set = BackupSet::import_json(json).unwrap_or_else(|e| fail(e));
            let strategy =
                ConflictStrategy::parse(args.set_strategy.as_deref().unwrap_or("refuse"))
                    .unwrap_or_else(|e| fail(e));
            if args.set_confirm {
                match book.apply_import(&set, strategy) {
                    Ok(lines) => {
                        for line in lines {
                            println!("{line}");
                        }
                    }
                    Err(e) => fail(e),
                }
                match save_backup_sets(dir, &book) {
                    Ok(path) => println!("recorded backup sets at {}", path.display()),
                    Err(e) => {
                        eprintln!("crabby-backup: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                match book.import_plan(&set, strategy) {
                    Ok((_, lines)) => {
                        for line in lines {
                            println!("{line}");
                        }
                        println!("plan only: re-run with --set-confirm to record the import");
                    }
                    Err(e) => fail(e),
                }
                return;
            }
        }
        for line in book.lines(50) {
            println!("{line}");
        }
        return;
    }

    if args.verify_schedule.is_some() || args.verify_record.is_some() {
        // Leap-33: verification schedule + integrity
        // history over the jobs file.
        let Some(jobs_file) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file (pass --jobs <path>)");
            std::process::exit(2);
        };
        let jobs = match load_jobs_file(jobs_file) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!(
                    "crabby-backup: cannot load jobs file {}: {e}",
                    jobs_file.display()
                );
                std::process::exit(2);
            }
        };
        let job_id = args
            .verify_schedule
            .as_deref()
            .or(args.verify_record.as_deref())
            .unwrap_or_default();
        let Some(job) = jobs.iter().find(|j| j.id == job_id) else {
            eprintln!(
                "crabby-backup: no backup job with id {job_id:?} in {}",
                jobs_file.display()
            );
            std::process::exit(2);
        };
        let now = now_unix();
        if let Some(schedule_text) = &args.verify_set {
            let schedule = match VerifySchedule::parse(schedule_text) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            };
            if let Err(e) = set_verification_schedule(job, schedule, now) {
                eprintln!("crabby-backup: {e}");
                std::process::exit(1);
            }
            println!("{}: {}", job.id, schedule.label());
        }
        if args.verify_schedule.is_some() {
            match load_verify_history(&job.job_dir()) {
                Ok(history) => {
                    for line in history.unwrap_or_default().lines(now, 256) {
                        println!("{line}");
                    }
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
            return;
        }
        let tier = match args.verify_tier.as_deref() {
            None => VerifyTier::FullHash,
            Some(text) => match VerifyTier::parse(text) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            },
        };
        match run_and_record_verification(
            job,
            args.verify_snapshot.as_deref().unwrap_or_default(),
            tier,
            now,
        ) {
            Ok((record, assessment)) => {
                println!("{}: recorded {}", job.id, record.label());
                println!("{}", assessment.summary());
                if !record.healthy {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(job_id) = &args.recovery_kit {
        // Leap-34: recovery-kit printable summary over the
        // jobs file; fingerprint + escrow only.
        let Some(jobs_file) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file (pass --jobs <path>)");
            std::process::exit(2);
        };
        let jobs = match load_jobs_file(jobs_file) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!(
                    "crabby-backup: cannot load jobs file {}: {e}",
                    jobs_file.display()
                );
                std::process::exit(2);
            }
        };
        let Some(job) = jobs.iter().find(|j| &j.id == job_id) else {
            eprintln!(
                "crabby-backup: no backup job with id {job_id:?} in {}",
                jobs_file.display()
            );
            std::process::exit(2);
        };
        let escrow = match args.kit_escrow.as_deref() {
            None => EscrowChoice::PrintOnly,
            Some(text) => match EscrowChoice::parse(text) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            },
        };
        let plan = match RecoveryKitPlan::new(
            &job.id,
            &job.name,
            &job.destination.display().to_string(),
            args.kit_fingerprint.as_deref().unwrap_or_default(),
            escrow,
            list_snapshots(job).len(),
            now_unix(),
        ) {
            Ok(plan) => plan,
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        };
        for line in plan.printable_lines() {
            println!("{line}");
        }
        if args.kit_record {
            match save_kit(&job.job_dir(), &plan) {
                Ok(path) => println!("recorded recovery-kit plan at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        return;
    }
    if let Some(job_id) = &args.transfer_window {
        // Leap-35: bandwidth + schedule-window assessment
        // over the jobs file; assessment only.
        let Some(jobs_file) = &jobs_path else {
            eprintln!("crabby-backup: no jobs file (pass --jobs <path>)");
            std::process::exit(2);
        };
        let jobs = match load_jobs_file(jobs_file) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!(
                    "crabby-backup: cannot load jobs file {}: {e}",
                    jobs_file.display()
                );
                std::process::exit(2);
            }
        };
        let Some(job) = jobs.iter().find(|j| &j.id == job_id) else {
            eprintln!(
                "crabby-backup: no backup job with id {job_id:?} in {}",
                jobs_file.display()
            );
            std::process::exit(2);
        };
        let window = match &args.window_spec {
            Some(spec) => match TransferWindow::parse_spec(job_id, spec, now_unix()) {
                Ok(window) => window,
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            },
            None => match load_window(&job.job_dir()) {
                Ok(Some(window)) => window,
                Ok(None) => {
                    eprintln!(
                        "crabby-backup: no transfer window recorded for job {job_id}; pass --window-spec"
                    );
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(2);
                }
            },
        };
        if args.window_record {
            match save_window(&job.job_dir(), &window) {
                Ok(path) => println!("recorded transfer window at {}", path.display()),
                Err(e) => {
                    eprintln!("crabby-backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        let minute = match &args.window_at {
            Some(at) => parse_clock(at).unwrap_or(720),
            None => ((now_unix() % 86_400) / 60) as u32,
        };
        for line in window.lines() {
            println!("{line}");
        }
        match window.assess(
            minute,
            args.window_metered,
            args.window_battery,
            args.window_bytes.unwrap_or(0),
        ) {
            Ok(assessment) => {
                for line in assessment.lines() {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("crabby-backup: {e}");
                std::process::exit(2);
            }
        }
        return;
    }
    if let Some(jobs_path) = &args.orchestration_plan {
        // Leap-22: print the wave plan for jobs due now;
        // runs nothing, writes nothing.
        let jobs = match load_jobs_file(std::path::Path::new(jobs_path)) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!("crabby-backup: cannot load jobs file {jobs_path}: {e}");
                std::process::exit(2);
            }
        };
        let now = now_unix();
        let policy = if args.skip_missed {
            CatchUpPolicy::SkipMissed
        } else {
            CatchUpPolicy::RunOnceNow
        };
        let (plan, fixed, _) = plan_due_orchestration(&jobs, now, policy, &orch_policy(&args, now));
        print!("{}", plan.report_text());
        for report in &fixed {
            println!("{}", report.label());
        }
        if !plan.blockers.is_empty() {
            std::process::exit(1);
        }
        return;
    }
    if let Some(jobs_path) = &args.daemon_once {
        let jobs = match load_jobs_file(std::path::Path::new(jobs_path)) {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!("crabby-backup: cannot load jobs file {jobs_path}: {e}");
                std::process::exit(2);
            }
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let policy = if args.skip_missed {
            CatchUpPolicy::SkipMissed
        } else {
            CatchUpPolicy::RunOnceNow
        };
        let reports = if args.daemon_orchestrated {
            let tick = run_due_jobs_orchestrated(&jobs, now, policy, &orch_policy(&args, now));
            print!("{}", tick.plan.report_text());
            tick.reports
        } else {
            run_due_jobs(&jobs, now, policy)
        };
        let mut failed = false;
        for report in &reports {
            println!("{}", report.label());
            failed |= matches!(report.outcome, JobOutcome::Failed { .. });
        }
        if failed {
            std::process::exit(1);
        }
        return;
    }
    if let Some(jobs_path) = &args.daemon_loop {
        // In-process daemon loop (Leap-18): reloads the jobs
        // file each tick, honours the stop file during
        // sleeps, per-job failure backoff persisted. Exit 1
        // when any job failed or any tick could not load.
        let policy = if args.skip_missed {
            CatchUpPolicy::SkipMissed
        } else {
            CatchUpPolicy::RunOnceNow
        };
        // Leap-19: SIGINT/SIGTERM stop the loop gracefully
        // between ticks on Unix; elsewhere the stop file is
        // the mechanism and that is said, not hidden.
        let stop_flag = new_stop_flag();
        if let Err(e) = install_stop_signals(&stop_flag) {
            eprintln!("crabby-backup: {e}");
        }
        let config = DaemonLoopConfig {
            interval_secs: args.daemon_interval_secs.unwrap_or(60),
            stop_flag: Some(stop_flag),
            max_ticks: args.daemon_ticks,
            stop_file: args.daemon_stop_file.clone().map(std::path::PathBuf::from),
            orchestration: args
                .daemon_orchestrated
                .then(|| orch_policy(&args, now_unix())),
        };
        let mut clock = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        };
        let mut sleep = |d: std::time::Duration| std::thread::sleep(d);
        let mut on_tick =
            |tick: u64, result: &std::result::Result<Vec<JobTickReport>, String>| match result {
                Ok(reports) => {
                    for report in reports {
                        println!("tick {tick}: {}", report.label());
                    }
                }
                Err(e) => {
                    eprintln!("tick {tick}: cannot load jobs file {jobs_path}: {e}");
                }
            };
        let report = run_daemon_loop(
            std::path::Path::new(jobs_path),
            policy,
            &config,
            &mut clock,
            &mut sleep,
            &mut on_tick,
        );
        println!("{}", report.label());
        if report.jobs_failed > 0 || report.load_errors > 0 {
            std::process::exit(1);
        }
        return;
    }
    let kind = match args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_BACKUP_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .unwrap_or(ThemeChoice::Light)
    {
        ThemeChoice::Light => ThemeKind::Light,
        ThemeChoice::Dark => ThemeKind::Dark,
        ThemeChoice::Glass => ThemeKind::Glass,
    };
    let mut app = App::with_jobs_path_locale(kind, jobs_path, locale);
    let text = Text::load();

    if let Some(path) = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_BACKUP_RENDER").ok())
    {
        // Screenshot QA: select (and page to) a job past the first
        // three, e.g. CRABBY_BACKUP_RENDER_JOB=4 with 7 jobs.
        if let Some(index) = std::env::var("CRABBY_BACKUP_RENDER_JOB")
            .ok()
            .and_then(|v| parse_action_index(&v))
        {
            if !app.jobs.is_empty() {
                app.selected = index.min(app.jobs.len() - 1);
                app.job_scroll = (app.selected / JOBS_PER_PAGE) * JOBS_PER_PAGE;
                app.clamp_job_scroll();
            }
        }
        let a11y_focus = std::env::var("CRABBY_BACKUP_RENDER_STATE").as_deref() == Ok("a11y-focus");
        if a11y_focus {
            app.status =
                "Keyboard focus on Back up now. Tab moves, Enter or Space activates.".into();
        } else {
            match std::env::var("CRABBY_BACKUP_RENDER_STATE")
                .ok()
                .and_then(|v| parse_render_state(&v))
            {
                Some(state) => apply_render_state(&mut app, state),
                None if app.real => {
                    // Real-jobs screenshot: main view over the persisted
                    // jobs/snapshots/history exactly as loaded.
                    if std::env::var_os("CRABBY_BACKUP_RENDER_HEALTH").is_some() {
                        app.health_dialog = true;
                    }
                }
                None if std::env::var_os("CRABBY_BACKUP_RENDER_LINKS").is_some() => {
                    // CRABBY_BACKUP_RENDER_LINKS shows the main view
                    // after two demo backups (status line with the
                    // preserved-symlink count) instead of Health.
                    let last = list_snapshots(&App::demo_job())
                        .last()
                        .map(|s| s.manifest.created_unix)
                        .unwrap_or(0);
                    let base = now_unix().max(last + 3600);
                    app.run_demo_backup_at(base);
                    app.run_demo_backup_at(base + 3600);
                }
                None => apply_render_state(&mut app, RenderState::Health),
            }
        }
        let (w, h) = (1180u32, 760u32);
        let mut fb = Framebuffer::new(w, h);
        if a11y_focus {
            // Warm draw registers controls; Tab to Back up now so
            // the focus ring is visible in the shot.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..16 {
                if app.a11y.focused_id() == Some("backup-now") {
                    break;
                }
                app.handle_key(Key::Tab, Modifiers::NONE);
            }
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        std::fs::write(&path, png).expect("write screenshot png");
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Backup".into(),
        width: 1180,
        height: 760,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-backup: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9); CRABBY_A11Y_DISABLE=1 opts out.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Backup"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    app.async_backup = true;
    loop {
        let mut dirty = true;
        if app.poll_backup_task() {
            dirty = true;
        }
        match window.next_event(Duration::from_millis(200)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => app.hover = Point::new(x as f32, y as f32),
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::Wheel { x, y, delta_y, .. }) => {
                let l = layout(w as f32, h as f32, app.jobs.len(), app.job_scroll);
                if app.health_dialog {
                    if delta_y > 0.0 {
                        app.health_scroll = app.health_scroll.saturating_add(3);
                    } else if delta_y < 0.0 {
                        app.health_scroll = app.health_scroll.saturating_sub(3);
                    }
                } else if !app.dialog
                    && app.editor.is_none()
                    && l.jobs_panel.contains(Point::new(x as f32, y as f32))
                {
                    app.scroll_jobs(delta_y);
                } else {
                    dirty = false;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                if key == Key::Escape
                    && !app.dialog
                    && !app.health_dialog
                    && !app.bundle_dialog
                    && app.editor.is_none()
                {
                    break;
                }
                if !app.handle_key(key, modifiers) {
                    dirty = false;
                }
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn health_lines_are_honest_without_snapshots_or_real_with_them() {
        let app = App::with_jobs_path(ThemeKind::Light, None);
        let lines = app.health_lines();
        assert!(!lines.is_empty());
        // Either the honest empty state or real chain/compare
        // lines from demo snapshots in the temp folder.
        assert!(
            lines[0].contains("No demo snapshots")
                || lines[0].contains("snapshot(s) for Documents"),
            "{lines:?}"
        );
    }
    #[test]
    fn render_state_names_parse_and_unknown_is_none() {
        assert_eq!(parse_render_state("main"), Some(RenderState::Main));
        assert_eq!(parse_render_state("health"), Some(RenderState::Health));
        assert_eq!(
            parse_render_state("restore-plan"),
            Some(RenderState::RestorePlan)
        );
        assert_eq!(
            parse_render_state("restore-empty"),
            Some(RenderState::RestoreEmpty)
        );
        assert_eq!(parse_render_state("verified"), Some(RenderState::Verified));
        assert_eq!(parse_render_state("restored"), Some(RenderState::Restored));
        assert_eq!(
            parse_render_state("restore-conflict"),
            Some(RenderState::RestoreConflict)
        );
        assert_eq!(
            parse_render_state("jobs-error"),
            Some(RenderState::JobsError)
        );
        assert_eq!(parse_render_state("bundle"), Some(RenderState::Bundle));
        assert_eq!(parse_render_state("bogus"), None);
        assert_eq!(parse_render_state(""), None);
    }

    #[test]
    fn restore_empty_render_state_is_the_honest_no_snapshot_dialog() {
        let mut app = App::with_jobs_path(ThemeKind::Light, None);
        apply_render_state(&mut app, RenderState::RestoreEmpty);
        assert!(app.dialog);
        assert!(!app.health_dialog);
        assert!(app.demo_snapshot.is_none());
        assert!(
            app.restore_plan_summary().contains("No demo snapshot yet"),
            "{}",
            app.restore_plan_summary()
        );
    }

    #[test]
    fn new_render_states_drive_restored_conflict_and_jobs_error() {
        // Restored: a real demo restore executes and reports
        // its counts in the status line, dialog closed.
        let mut app = App::with_jobs_path(ThemeKind::Light, None);
        apply_render_state(&mut app, RenderState::Restored);
        assert!(!app.dialog && !app.health_dialog);
        assert!(app.status.starts_with("Restored to "), "{}", app.status);

        // Restore-conflict: Fail-on-conflict selected and the
        // plan summary reports at least the planted conflict.
        let mut app = App::with_jobs_path(ThemeKind::Light, None);
        apply_render_state(&mut app, RenderState::RestoreConflict);
        assert!(app.dialog);
        assert_eq!(app.policy, ConflictPolicy::FailOnConflict);
        let summary = app.restore_plan_summary();
        assert!(
            summary.contains("conflicts") && !summary.contains(", 0 conflicts"),
            "{summary}"
        );

        // Jobs-error: fail-closed status from the real loader,
        // demo jobs still shown, nothing real runs.
        let mut app = App::with_jobs_path(ThemeKind::Light, None);
        apply_render_state(&mut app, RenderState::JobsError);
        assert!(!app.real && !app.dialog && !app.health_dialog);
        assert!(
            app.status.contains("could not be loaded") && app.status.contains("demo jobs shown"),
            "{}",
            app.status
        );
    }

    #[test]
    fn real_jobs_file_drives_gui_state_and_actions() {
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), "alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src], dir.join("backups"));
        let jobs_path = dir.join("jobs.txt");
        save_jobs_file(&jobs_path, std::slice::from_ref(&job)).unwrap();
        let mut app = App::with_jobs_path(ThemeKind::Light, Some(jobs_path));
        assert!(app.real);
        assert_eq!(app.jobs.len(), 1);
        assert_eq!(app.jobs[0].files, 0);
        app.run_backup_action();
        assert!(app.status.contains("Snapshot"), "{}", app.status);
        assert_eq!(app.jobs[0].files, 1);
        app.verify_action();
        assert!(app.status.contains("Verify"), "{}", app.status);
        assert_eq!(app.jobs[0].status, "Verified OK");
        assert!(app.health_lines()[0].contains("1 snapshot(s) for Docs"));
        assert!(app.restore_plan_summary().contains("docs-restore"));
        app.execute_restore_action();
        assert!(dir.join("backups/docs-restore/0-docs/a.txt").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn app_with_jobs(count: usize) -> App {
        let mut app = App::with_jobs_path(ThemeKind::Light, None);
        while app.jobs.len() < count {
            let n = app.jobs.len() + 1;
            app.jobs.push(JobView {
                job: BackupJob::new(
                    format!("Job {n}"),
                    vec![PathBuf::from(format!("/tmp/job-{n}"))],
                    PathBuf::from("/tmp/backups"),
                ),
                status: "Manual".into(),
                last_run: "Never".into(),
                last_snapshot: "none yet".into(),
                files: 0,
                links: 0,
                size_bytes: 0,
                diff: Diff::default(),
                drill: "never drilled".into(),
            });
        }
        app.jobs.truncate(count);
        app
    }

    #[test]
    fn job_list_pages_past_three_with_clicks() {
        let mut app = app_with_jobs(7);
        let l = layout(1180.0, 760.0, app.jobs.len(), app.job_scroll);
        assert_eq!(l.job_rows.len(), JOBS_PER_PAGE);
        // Next button: second page, selection follows.
        click(
            &mut app,
            l.next_jobs_btn.center().x,
            l.next_jobs_btn.center().y,
            1180.0,
            760.0,
        );
        assert_eq!((app.selected, app.job_scroll), (3, 3));
        // Next again: last partial page, viewport clamps so the
        // final three jobs show.
        let l = layout(1180.0, 760.0, app.jobs.len(), app.job_scroll);
        click(
            &mut app,
            l.next_jobs_btn.center().x,
            l.next_jobs_btn.center().y,
            1180.0,
            760.0,
        );
        assert_eq!((app.selected, app.job_scroll), (6, 4));
        // Clicking the first visible row selects its global index.
        let l = layout(1180.0, 760.0, app.jobs.len(), app.job_scroll);
        click(
            &mut app,
            l.job_rows[0].center().x,
            l.job_rows[0].center().y,
            1180.0,
            760.0,
        );
        assert_eq!(app.selected, 4);
        // Previous pages back; at the top it is disabled and a
        // click is honestly refused (no selection drift).
        click(
            &mut app,
            l.prev_jobs_btn.center().x,
            l.prev_jobs_btn.center().y,
            1180.0,
            760.0,
        );
        assert_eq!((app.selected, app.job_scroll), (1, 0));
        click(
            &mut app,
            l.prev_jobs_btn.center().x,
            l.prev_jobs_btn.center().y,
            1180.0,
            760.0,
        );
        assert_eq!((app.selected, app.job_scroll), (1, 0));
    }

    #[test]
    fn job_list_keyboard_and_wheel_beyond_three() {
        let mut app = app_with_jobs(7);
        // Down past the visible rows scrolls the viewport along.
        for _ in 0..4 {
            app.move_selection(1);
        }
        assert_eq!((app.selected, app.job_scroll), (4, 2));
        app.move_selection(100);
        assert_eq!((app.selected, app.job_scroll), (6, 4));
        app.move_selection(-100);
        assert_eq!((app.selected, app.job_scroll), (0, 0));
        // Page keys align to whole pages.
        app.page_selection(1);
        assert_eq!((app.selected, app.job_scroll), (3, 3));
        app.page_selection(-1);
        assert_eq!((app.selected, app.job_scroll), (0, 0));
        // Home/End.
        app.select_job(app.jobs.len() - 1);
        assert_eq!((app.selected, app.job_scroll), (6, 4));
        app.select_job(0);
        assert_eq!((app.selected, app.job_scroll), (0, 0));
        // Wheel scrolls the viewport only, clamped at both ends.
        for _ in 0..10 {
            app.scroll_jobs(1.0);
        }
        assert_eq!((app.selected, app.job_scroll), (0, 4));
        for _ in 0..10 {
            app.scroll_jobs(-1.0);
        }
        assert_eq!(app.job_scroll, 0);
        // Three or fewer jobs: nothing to page.
        let mut small = app_with_jobs(3);
        small.page_selection(1);
        small.scroll_jobs(1.0);
        assert_eq!((small.selected, small.job_scroll), (2, 0));
    }

    #[test]
    fn job_list_paging_draws_non_blank_in_all_themes() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mut app = app_with_jobs(7);
            app.pal = palette(kind);
            app.selected = 4;
            app.job_scroll = 3;
            let text = Text::load();
            let mut fb = Framebuffer::new(1180, 760);
            draw(&mut app, &text, &mut fb, 1180.0, 760.0, 1.0);
            let mut distinct: Vec<u32> = fb.pixels().to_vec();
            distinct.sort_unstable();
            distinct.dedup();
            assert!(distinct.len() > 20, "{kind:?} frame looks blank");
        }
    }
    fn drawn(app: &mut App) {
        let text = Text::load();
        let mut fb = Framebuffer::new(1180, 760);
        draw(app, &text, &mut fb, 1180.0, 760.0, 1.0);
    }

    #[test]
    fn keyboard_traversal_activation_mnemonic_and_legacy() {
        let mut app = app_with_jobs(7);
        drawn(&mut app);
        let mut seen = Vec::new();
        for _ in 0..16 {
            if app.a11y.focused_id() == Some("backup-now") {
                break;
            }
            assert!(app.handle_key(Key::Tab, Modifiers::NONE));
            drawn(&mut app);
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
        }
        assert_eq!(app.a11y.focused_id(), Some("backup-now"), "{seen:?}");
        assert!(seen.iter().any(|id| id.starts_with("theme:")), "{seen:?}");
        assert!(seen.iter().any(|id| id.starts_with("job:")), "{seen:?}");
        // Disabled Previous (scroll 0) is never a Tab stop.
        assert!(!seen.iter().any(|id| id == "jobs-prev"), "{seen:?}");
        // Shift+Tab moves backwards.
        assert!(app.handle_key(
            Key::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            }
        ));
        assert_ne!(app.a11y.focused_id(), Some("backup-now"));
        // Alt+R mnemonic opens the restore dialog, modal focus
        // lands on the selected policy; arrows change policy.
        assert!(app.handle_key(
            Key::Char('r'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            }
        ));
        assert!(app.dialog);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("policy:0"));
        assert!(app.handle_key(Key::Down, Modifiers::NONE));
        drawn(&mut app);
        // Leap-9: keep-newer sits between keep-both and overwrite.
        assert_eq!(app.policy, ConflictPolicy::KeepNewer);
        assert!(app.handle_key(Key::Down, Modifiers::NONE));
        drawn(&mut app);
        assert_eq!(app.policy, ConflictPolicy::Overwrite);
        // Escape closes and returns focus to Restore plan.
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.dialog);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("restore-open"));
        // Legacy: plain Down with nothing focused moves selection;
        // H toggles health.
        let mut fresh = app_with_jobs(7);
        drawn(&mut fresh);
        assert!(fresh.handle_key(Key::Down, Modifiers::NONE));
        assert_eq!(fresh.selected, 1);
        assert!(fresh.handle_key(Key::Char('h'), Modifiers::NONE));
        assert!(fresh.health_dialog);
        assert!(fresh.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!fresh.health_dialog);
        // Job-group arrows step past visible rows, focus follows.
        let mut app = app_with_jobs(7);
        drawn(&mut app);
        app.a11y.focus("job:2");
        assert!(app.handle_key(Key::Down, Modifiers::NONE));
        assert_eq!(app.selected, 3);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("job:3"));
        assert!(app.handle_key(Key::End, Modifiers::NONE));
        assert_eq!(app.selected, 6);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("job:6"));
    }

    #[test]
    fn atspi_tree_roles_names_audit_and_modal_containment() {
        for state in ["main", "restore", "health"] {
            let mut app = app_with_jobs(7);
            match state {
                "restore" => app.dialog = true,
                "health" => app.health_dialog = true,
                _ => {}
            }
            drawn(&mut app);
            // Every control named, ids unique.
            let mut ids = Vec::new();
            for (_rect, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "{state}: unnamed {id}");
                assert!(!meta.label.trim().is_empty(), "{state}: {id}");
                assert!(!ids.contains(&id), "{state}: duplicate {id}");
                ids.push(id);
            }
            let (node, issues) = app
                .a11y
                .publish("Crabby Backup", Rect::new(0.0, 0.0, 1180.0, 760.0));
            assert!(
                issues.iter().all(|i| i.severity != ui::Severity::Error),
                "{state}: {issues:?}"
            );
            let node = node.expect("published tree");
            let role = |id: &str| {
                node.find_by_action_id(id)
                    .map(|n| ui::atspi::AtspiRole::from_role(n.role).name())
            };
            match state {
                "main" => {
                    assert_eq!(role("theme:light"), Some("radio button"));
                    assert_eq!(role("job:0"), Some("list item"));
                    assert_eq!(role("backup-now"), Some("push button"));
                    assert_eq!(role("status"), Some("status bar"));
                    let job = node.find_by_action_id("job:0").unwrap();
                    assert!(job.state.selected);
                    assert!(job.name.contains("Documents"), "{}", job.name);
                    assert!(node.find_by_action_id("jobs-prev").unwrap().state.disabled);
                }
                "restore" => {
                    assert_eq!(role("restore-dialog"), Some("dialog"));
                    assert_eq!(role("policy:0"), Some("radio button"));
                    // Modal: background controls are not registered.
                    assert!(node.find_by_action_id("backup-now").is_none());
                    assert!(node.find_by_action_id("job:0").is_none());
                }
                _ => {
                    assert_eq!(role("health-dialog"), Some("dialog"));
                    assert_eq!(role("health-close"), Some("push button"));
                    assert!(node.find_by_action_id("backup-now").is_none());
                }
            }
        }
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = app_with_jobs(7);
        drawn(&mut app);
        // Selection on Backup jobs selects that job.
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Backup jobs".into(),
            index: 1,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.selected, 1);
        // Focus on a theme radio selects it.
        app.a11y_shared.push_command(ui::A11yCommand::Focus {
            action_id: "theme:dark".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.pal.kind, ThemeKind::Dark);
        // Activate opens health; disabled Activate is refused.
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "jobs-prev".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!((app.selected, app.job_scroll), (1, 0));
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "health-open".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.health_dialog);
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn editor_create_edit_toggle_delete_flow_temp_only() {
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-editor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), "alpha").unwrap();
        let jobs_path = dir.join("jobs.txt");
        let mut app = App::with_jobs_path(ThemeKind::Light, Some(jobs_path.clone()));
        assert!(!app.real, "no jobs file yet: demo mode");
        // New job from demo mode creates the real jobs file.
        app.activate("new-job");
        assert!(app.editor.is_some());
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("editor-field:name"));
        // Typing goes to the field, not mnemonics ("h" included).
        for c in "My Docs".chars() {
            if c == ' ' {
                app.handle_key(Key::Space, Modifiers::NONE);
            } else {
                app.handle_key(Key::Char(c), Modifiers::NONE);
            }
        }
        assert_eq!(app.editor.as_ref().unwrap().name, "My Docs");
        app.handle_key(Key::Backspace, Modifiers::NONE);
        app.handle_key(Key::Char('s'), Modifiers::NONE);
        // AT SetText fills the path fields.
        for (id, value) in [
            ("editor-field:sources", src.display().to_string()),
            (
                "editor-field:destination",
                dir.join("backups").display().to_string(),
            ),
        ] {
            app.a11y_shared.push_command(ui::A11yCommand::SetText {
                action_id: id.into(),
                text: value,
            });
        }
        assert!(app.poll_a11y_commands());
        app.activate("editor-save");
        assert!(app.editor.is_none(), "status: {}", app.status);
        assert!(app.real);
        assert_eq!(app.jobs.len(), 1);
        assert_eq!(app.jobs[0].job.id, "my-docs");
        assert!(jobs_path.is_file());
        // Edit: rename keeps id; invalid destination shows error
        // and keeps the editor open.
        app.activate("edit-job");
        drawn(&mut app);
        app.editor.as_mut().unwrap().destination = src.join("inside").display().to_string();
        app.activate("editor-save");
        assert!(app.editor.is_some());
        assert!(app.editor.as_ref().unwrap().error.is_some());
        app.editor.as_mut().unwrap().destination = dir.join("backups").display().to_string();
        app.editor.as_mut().unwrap().name = "Documents".into();
        app.activate("editor-save");
        assert!(app.editor.is_none());
        assert_eq!(app.jobs[0].job.id, "my-docs");
        assert_eq!(app.jobs[0].job.name, "Documents");
        // Toggle enabled persists.
        app.activate("toggle-job");
        assert!(!app.jobs[0].job.enabled);
        assert!(!load_jobs_file(&jobs_path).unwrap()[0].enabled);
        app.activate("toggle-job");
        assert!(app.jobs[0].job.enabled);
        // Delete is two-step and removes config only.
        app.activate("edit-job");
        app.activate("editor-delete");
        assert!(app.editor.is_some(), "first click only arms");
        assert!(app.editor.as_ref().unwrap().confirm_delete);
        app.activate("editor-delete");
        assert!(app.editor.is_none());
        assert!(!app.real, "empty jobs file returns to demo");
        assert!(load_jobs_file(&jobs_path).unwrap().is_empty());
        // Escape cancels a fresh editor without writing.
        app.activate("new-job");
        app.handle_key(Key::Escape, Modifiers::NONE);
        assert!(app.editor.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn editor_and_progress_render_states_draw_in_all_themes() {
        for state in [
            RenderState::EditorNew,
            RenderState::EditorEdit,
            RenderState::EditorError,
            RenderState::BackupProgress,
        ] {
            for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
                let mut app = App::with_jobs_path(kind, None);
                apply_render_state(&mut app, state);
                drawn(&mut app);
                match state {
                    RenderState::EditorError => {
                        assert!(app.editor.as_ref().unwrap().error.is_some())
                    }
                    RenderState::BackupProgress => {
                        assert!(app.backup_task.is_some());
                        assert!(app.hits.entries().any(|(_, id, _)| id == "cancel-backup"));
                    }
                    _ => assert!(app.editor.is_some()),
                }
            }
        }
    }

    #[test]
    fn async_backup_completes_and_cancel_is_honest() {
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-async-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), "alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src], dir.join("backups"));
        let jobs_path = dir.join("jobs.txt");
        save_jobs_file(&jobs_path, std::slice::from_ref(&job)).unwrap();
        let mut app = App::with_jobs_path(ThemeKind::Light, Some(jobs_path));
        app.async_backup = true;
        app.run_backup_action();
        assert!(app.backup_task.is_some());
        for _ in 0..500 {
            if app.backup_task.is_none() {
                break;
            }
            app.poll_backup_task();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(app.backup_task.is_none());
        assert!(app.status.contains("Snapshot"), "{}", app.status);
        assert_eq!(app.jobs[0].files, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repair_button_is_two_step_plan_then_confirm() {
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-repair-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(src.join("empty")).unwrap();
        std::fs::write(src.join("a.txt"), "alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src], dir.join("backups"));
        let jobs_path = dir.join("jobs.txt");
        save_jobs_file(&jobs_path, std::slice::from_ref(&job)).unwrap();
        let mut app = App::with_jobs_path(ThemeKind::Light, Some(jobs_path));
        // No snapshot yet: honest refusal, no pending plan.
        app.activate("repair");
        assert!(app.status.contains("no snapshot yet"), "{}", app.status);
        assert!(app.pending_repair.is_none());
        app.run_backup_action();
        // Healthy: first press says so and stores nothing.
        app.activate("repair");
        assert!(app.status.contains("healthy"), "{}", app.status);
        assert!(app.pending_repair.is_none());
        // Damage the recorded empty directory, then plan.
        let snap = list_snapshots(&job).last().unwrap().clone();
        let empty = snap.dir.join("files/0-docs/empty");
        std::fs::remove_dir(&empty).unwrap();
        app.activate("repair");
        assert!(app.status.contains("Repair plan"), "{}", app.status);
        assert!(app.pending_repair.is_some());
        assert!(!empty.exists(), "planning wrote nothing");
        // The button now reads Confirm repair in semantics.
        drawn(&mut app);
        let label = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "repair")
            .map(|(_, _, meta)| meta.label.clone())
            .expect("repair semantic");
        assert_eq!(label, "Confirm repair");
        // Confirming press executes and reports post-verify.
        app.activate("repair");
        assert!(app.status.contains("recreated 1 empty"), "{}", app.status);
        assert!(empty.is_dir());
        assert!(app.pending_repair.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_dialog_export_inspect_import_two_step_all_themes() {
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), "alpha").unwrap();
        // Auto-sign custody on the job: bundle verdict trusted.
        let seed_path = dir.join("seed.txt");
        generate_signing_key(&seed_path).unwrap();
        let mut job = BackupJob::new("Docs", vec![src], dir.join("backups"));
        job.signing_key_file = Some(seed_path);
        let jobs_path = dir.join("jobs.txt");
        save_jobs_file(&jobs_path, std::slice::from_ref(&job)).unwrap();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mut app = App::with_jobs_path(kind, Some(jobs_path.clone()));
            drawn(&mut app);
            assert!(
                app.hits.entries().any(|(_, id, _)| id == "bundle-open"),
                "bundle button registered"
            );
            if list_snapshots(&job).is_empty() {
                app.run_backup_action();
                assert!(
                    app.status.contains("manifest signed (key"),
                    "{}",
                    app.status
                );
            }
            app.activate("bundle-open");
            assert!(app.bundle_dialog);
            drawn(&mut app);
            // Modal containment: background controls unregistered.
            assert!(!app.hits.entries().any(|(_, id, _)| id == "backup-now"));
            assert!(app.hits.entries().any(|(_, id, _)| id == "bundle-path"));
            let bundle = dir.join(format!("gui-{kind:?}.crabbundle"));
            app.bundle_path = bundle.display().to_string();
            app.activate("bundle-export");
            assert!(bundle.is_file(), "{}", app.status);
            assert!(
                app.status.contains("Export snapshot bundle"),
                "{}",
                app.status
            );
            // Re-export refuses overwrite honestly.
            app.activate("bundle-export");
            assert!(app.status.contains("failed"), "{}", app.status);
            app.activate("bundle-inspect");
            assert!(app.status.contains("Inspect bundle"), "{}", app.status);
            assert!(app.status.contains("trusted"), "{}", app.status);
            // Import into the same destination: snapshot exists,
            // plan says so and stores no pending confirm.
            app.activate("bundle-import");
            assert!(app.status.contains("ALREADY EXISTS"), "{}", app.status);
            assert!(app.bundle_pending_import.is_none());
            // Typing in the path field (focused) edits, not mnemonics.
            drawn(&mut app);
            app.a11y.focus("bundle-path");
            assert!(app.handle_key(Key::Char('h'), Modifiers::NONE));
            assert!(app.bundle_path.ends_with('h'));
            assert!(!app.health_dialog);
            assert!(app.handle_key(Key::Backspace, Modifiers::NONE));
            assert!(app.handle_key(Key::Escape, Modifiers::NONE));
            assert!(!app.bundle_dialog);
        }
        // Two-step import into a fresh destination job.
        let mut app = App::with_jobs_path(ThemeKind::Light, Some(jobs_path));
        let bundle = dir.join("gui-Light.crabbundle");
        // Point the selected job at a fresh destination by
        // editing its view (import lands under job.destination).
        app.jobs[0].job.destination = dir.join("fresh-backups");
        app.activate("bundle-open");
        app.bundle_path = bundle.display().to_string();
        app.activate("bundle-import");
        assert!(app.bundle_pending_import.is_some(), "{}", app.status);
        assert!(
            !dir.join("fresh-backups").exists(),
            "planning wrote nothing"
        );
        drawn(&mut app);
        let label = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "bundle-import")
            .map(|(_, _, meta)| meta.label.clone())
            .expect("bundle-import semantic");
        assert_eq!(label, "Confirm import");
        app.activate("bundle-import");
        assert!(app.status.contains("imported snapshot"), "{}", app.status);
        assert!(app.bundle_pending_import.is_none());
        let imported = BackupJob::new("Docs", vec![dir.join("docs")], dir.join("fresh-backups"));
        assert_eq!(list_snapshots(&imported).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manage_dialog_key_rotation_shared_store_and_orchestration_all_themes() {
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-manage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("shared.txt"), "shared payload for dedup").unwrap();
        let old_seed = dir.join("old-seed.txt");
        generate_signing_key(&old_seed).unwrap();
        let old_seed_bytes = std::fs::read(&old_seed).unwrap();
        let mut job_a = BackupJob::new("Docs A", vec![src.clone()], dir.join("backups-a"));
        job_a.signing_key_file = Some(old_seed.clone());
        job_a.schedule = Schedule::Hourly;
        let mut job_b = BackupJob::new("Docs B", vec![src], dir.join("backups-b"));
        job_b.schedule = Schedule::Manual;
        let jobs_path = dir.join("jobs.txt");
        save_jobs_file(&jobs_path, &[job_a.clone(), job_b.clone()]).unwrap();
        // Two hours old: the hourly job is genuinely overdue
        // for the orchestration confirm-run below.
        run_backup(&job_a, now_unix() - 7200).unwrap();
        run_backup(&job_b, now_unix() - 7200).unwrap();

        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mut app = App::with_jobs_path(kind, Some(jobs_path.clone()));
            drawn(&mut app);
            assert!(
                app.hits.entries().any(|(_, id, _)| id == "manage-open"),
                "manage button registered"
            );
            app.activate("manage-open");
            assert!(app.manage_dialog);
            drawn(&mut app);
            // Modal containment.
            assert!(!app.hits.entries().any(|(_, id, _)| id == "backup-now"));
            assert!(app.hits.entries().any(|(_, id, _)| id == "manage-path"));
            // Verify signatures is read-only and names trust.
            app.activate("manage-action:1");
            assert!(app.status.contains("1 trusted"), "{}", app.status);
            assert!(app.handle_key(Key::Escape, Modifiers::NONE));
            assert!(!app.manage_dialog);
        }

        // Key rotation ceremony, two-step.
        let mut app = App::with_jobs_path(ThemeKind::Light, Some(jobs_path.clone()));
        app.activate("manage-open");
        let new_seed = dir.join("new-seed.txt");
        app.manage_path = new_seed.display().to_string();
        app.activate("manage-action:0");
        assert!(app.status.contains("plan only"), "{}", app.status);
        assert!(!new_seed.exists(), "planning created no seed");
        drawn(&mut app);
        let label = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "manage-action:0")
            .map(|(_, _, meta)| meta.label.clone())
            .expect("rotate semantic");
        assert_eq!(label, "Confirm rotation");
        app.activate("manage-action:0");
        assert!(
            app.status.contains("key ceremony complete"),
            "{}",
            app.status
        );
        assert!(new_seed.is_file());
        assert_eq!(std::fs::read(&old_seed).unwrap(), old_seed_bytes);
        let loaded = load_jobs_file(&jobs_path).unwrap();
        assert_eq!(
            loaded[0].signing_key_file.as_deref(),
            Some(new_seed.as_path())
        );
        // Re-signed snapshot verifies trusted under the new key.
        app.activate("manage-action:1");
        assert!(app.status.contains("1 trusted"), "{}", app.status);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&new_seed).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "seed owner-only");
        }

        // Shared store: plan, confirm migration, GC plan.
        app.activate("manage-tab:shared");
        let shared = dir.join("shared-store");
        app.manage_path = shared.display().to_string();
        app.activate("manage-action:0");
        assert!(app.status.contains("plan only"), "{}", app.status);
        assert!(matches!(
            app.manage_pending,
            Some(ManagePending::SharedMigrate { .. })
        ));
        assert!(!shared.exists(), "planning wrote nothing");
        app.activate("manage-action:0");
        assert!(app.status.contains("repointed"), "{}", app.status);
        assert!(shared.is_dir());
        app.activate("manage-action:1");
        assert!(
            app.status.contains("shared-store GC") && app.status.contains("0 unreferenced"),
            "{}",
            app.status
        );
        assert!(
            app.manage_pending.is_none(),
            "nothing to collect, no confirm armed"
        );

        // Orchestration: plan waves, two-step run of the due
        // hourly job.
        app.activate("manage-tab:orch");
        drawn(&mut app);
        assert!(!app.hits.entries().any(|(_, id, _)| id == "manage-path"));
        app.activate("manage-action:0");
        assert!(app.status.contains("orchestration plan"), "{}", app.status);
        let before = list_snapshots(&load_jobs_file(&jobs_path).unwrap()[0]).len();
        app.activate("manage-action:1");
        assert!(app.status.contains("Confirm run"), "{}", app.status);
        app.activate("manage-action:1");
        assert!(app.status.contains("orchestrated tick"), "{}", app.status);
        let after = list_snapshots(&load_jobs_file(&jobs_path).unwrap()[0]).len();
        assert!(after > before, "due job ran: {before} -> {after}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drill_row_in_detail_semantics_and_real_summary() {
        // Demo detail names the drill row honestly as demo.
        let mut app = App::with_jobs_path(ThemeKind::Light, None);
        drawn(&mut app);
        let label = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "job-detail")
            .map(|(_, _, meta)| meta.label.clone())
            .expect("job-detail semantic");
        assert!(label.contains("restore drill:"), "{label}");
        assert!(label.contains("demo data"), "{label}");
        // Real job with no snapshots: blocked honestly, and a
        // recorded pass drives the summary once a snapshot
        // exists (planner over recorded history, GUI row).
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-drill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), "alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src], dir.join("backups"));
        assert!(drill_summary(&job, &[]).contains("no eligible snapshot"));
        let report = run_backup(&job, now_unix()).unwrap();
        let snapshots = list_snapshots(&job);
        assert_eq!(snapshots.len(), 1);
        assert!(
            drill_summary(&job, &snapshots).contains("never drilled"),
            "{}",
            drill_summary(&job, &snapshots)
        );
        append_drill_record(
            &job.job_dir(),
            &DrillRecord {
                point_id: report.snapshot_id.clone(),
                finished_unix: now_unix(),
                verdict: DrillOutcomeVerdict::Passed,
                expected_files: 1,
                restored_files: Some(1),
                expected_bytes: 5,
                restored_bytes: Some(5),
                checksum_mismatches: Some(0),
                sample_checked: 1,
                sample_failed: 0,
                duration_secs: Some(3),
            },
        )
        .unwrap();
        assert!(
            drill_summary(&job, &snapshots).contains("not due until"),
            "{}",
            drill_summary(&job, &snapshots)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn timeline_dialog_wiring() {
        let mut app = App::with_jobs_path(ThemeKind::Light, None);
        // Honest empty state before any snapshot in a fresh
        // demo root is covered by timeline_lines branches; here
        // two real demo snapshots give a real report.
        let last = list_snapshots(&App::demo_job())
            .last()
            .map(|s| s.manifest.created_unix)
            .unwrap_or(0);
        let base = now_unix().max(last + 3600);
        app.run_demo_backup_at(base);
        app.run_demo_backup_at(base + 3600);
        app.activate("timeline-open");
        assert!(app.timeline_dialog);
        let lines = app.timeline_lines();
        assert!(lines[0].starts_with("timeline: job"), "{lines:?}");
        assert!(lines.iter().any(|l| l.starts_with("chain:")), "{lines:?}");
        assert!(lines.iter().any(|l| l.starts_with("deleted:")), "{lines:?}");
        // Modal registration: only timeline controls.
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"timeline-file"), "{ids:?}");
        assert!(ids.contains(&"timeline-close"), "{ids:?}");
        assert!(!ids.contains(&"run-backup"), "modal: {ids:?}");
        // Picker rows are registered; picking sets exact path.
        let (candidates, total) = app.timeline_candidates();
        assert!(
            !candidates.is_empty() && total >= candidates.len(),
            "{candidates:?}"
        );
        assert!(
            ids.iter().any(|i| i.starts_with("timeline-pick:")),
            "{ids:?}"
        );
        app.activate("timeline-pick:0");
        assert_eq!(app.timeline_file, candidates[0]);
        app.timeline_file.clear();
        // Typing filters the picker; Esc closes.
        app.pending_focus = Some("timeline-file".into());
        app.sync_a11y(1180.0, 760.0);
        for c in "notes".chars() {
            assert!(app.handle_key(Key::Char(c), Modifiers::NONE));
        }
        assert_eq!(app.timeline_file, "notes");
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.timeline_dialog);
        assert_eq!(parse_render_state("timeline"), Some(RenderState::Timeline));
    }
    #[test]
    fn shared_store_dialog_plan_confirm_and_gc() {
        // Two real jobs sharing compressible content.
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-gui-shared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src_a = dir.join("a-docs");
        let src_b = dir.join("b-docs");
        std::fs::create_dir_all(&src_a).unwrap();
        std::fs::create_dir_all(&src_b).unwrap();
        let shared_text = "shared quarterly report body. ".repeat(3000);
        std::fs::write(src_a.join("report.txt"), &shared_text).unwrap();
        std::fs::write(src_b.join("report.txt"), &shared_text).unwrap();
        std::fs::write(src_b.join("own.txt"), "only in b").unwrap();
        let job_a = BackupJob::new("Alpha", vec![src_a], dir.join("backups-a"));
        let job_b = BackupJob::new("Beta", vec![src_b], dir.join("backups-b"));
        run_backup(&job_a, now_unix()).unwrap();
        run_backup(&job_b, now_unix()).unwrap();
        let jobs_path = dir.join("jobs.txt");
        save_jobs_file(&jobs_path, &[job_a.clone(), job_b.clone()]).unwrap();

        let mut app = App::with_jobs_path(ThemeKind::Light, Some(jobs_path));
        assert!(app.real);
        drawn(&mut app);
        assert!(app.hits.entries().any(|(_, id, _)| id == "shared-open"));
        app.activate("shared-open");
        assert!(app.shared_dialog);
        let shared_dir = dir.join("shared-chunks");
        app.shared_path = shared_dir.display().to_string();
        // Plan: writes nothing, arms the confirm.
        app.activate("shared-plan");
        assert!(
            matches!(app.shared_pending, Some(SharedPending::Migrate { .. })),
            "{}",
            app.status
        );
        assert!(!shared_dir.exists(), "planning wrote nothing");
        drawn(&mut app);
        let label = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "shared-plan")
            .map(|(_, _, meta)| meta.label.clone())
            .expect("shared-plan semantic");
        assert_eq!(label, "Confirm migration");
        // Retire toggle voids the armed confirm.
        app.activate("shared-retire");
        assert!(app.shared_retire);
        assert!(app.shared_pending.is_none());
        app.activate("shared-plan");
        assert!(matches!(
            app.shared_pending,
            Some(SharedPending::Migrate { retire: true, .. })
        ));
        // Confirm: copies, verifies, repoints, retires.
        app.activate("shared-plan");
        assert!(app.shared_pending.is_none(), "{}", app.status);
        assert!(app.status.contains("repointed"), "{}", app.status);
        assert!(shared_store_for_job_dir(&job_a.job_dir()).is_some());
        assert!(shared_store_for_job_dir(&job_b.job_dir()).is_some());
        for job in [&job_a, &job_b] {
            for snapshot in list_snapshots(job) {
                assert!(verify_snapshot(&snapshot.dir).unwrap().is_healthy());
            }
        }
        // GC plan then confirm: no unreferenced chunks, so
        // nothing deletes and the report says so.
        app.activate("shared-gc");
        assert!(
            matches!(app.shared_pending, Some(SharedPending::Gc { .. })),
            "{}",
            app.status
        );
        app.activate("shared-gc");
        assert!(app.status.contains("0 chunk(s) deleted"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.shared_dialog);
        assert_eq!(parse_render_state("shared"), Some(RenderState::Shared));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap31_service_plan_dialog_cycles_and_writes_nothing() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        assert!(app.hits.entries().any(|(_, id, _)| id == "service-open"));
        app.activate("service-open");
        assert!(app.service_dialog);
        let lines = app.service_lines();
        assert!(
            lines.iter().any(|l| l.contains("crabby-backup.service")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.starts_with("Install 1.")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"service-dialog"), "{ids:?}");
        assert!(ids.contains(&"service-kind"), "{ids:?}");
        assert!(!ids.contains(&"orch-open"), "modal: {ids:?}");
        // Cycle scheduler + interval; plan text follows.
        app.activate("service-kind");
        assert_eq!(app.service_kind(), ServiceKind::LaunchdAgent);
        assert!(app
            .service_lines()
            .iter()
            .any(|l| l.contains("com.crabbyfiles.backup.plist")));
        app.activate("service-kind");
        assert_eq!(app.service_kind(), ServiceKind::WindowsTask);
        app.activate("service-interval");
        assert_eq!(app.service_interval(), 900);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.service_dialog);
        assert_eq!(parse_render_state("service"), Some(RenderState::Service));
    }

    #[test]
    fn leap33_verify_schedule_dialog_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        assert!(app.hits.entries().any(|(_, id, _)| id == "verify-open"));
        app.activate("verify-open");
        assert!(app.verify_dialog);
        assert!(app.verify_demo);
        let lines = app.verify_lines();
        assert!(
            lines.iter().any(|l| l.contains("demo-snapshot")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"verify-dialog"), "{ids:?}");
        assert!(ids.contains(&"verify-cycle"), "{ids:?}");
        assert!(!ids.contains(&"service-open"), "modal: {ids:?}");
        app.activate("verify-cycle");
        assert!(
            app.status.contains("demo") || app.status.contains("Demo"),
            "{}",
            app.status
        );
        app.activate("verify-record");
        assert!(
            app.status.contains("demo") || app.status.contains("Demo"),
            "{}",
            app.status
        );
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.verify_dialog);
        assert_eq!(
            parse_render_state("verify-schedule"),
            Some(RenderState::VerifySchedule)
        );
    }

    #[test]
    fn leap35_transfer_window_dialog_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        assert!(app.hits.entries().any(|(_, id, _)| id == "window-open"));
        app.activate("window-open");
        assert!(app.window_dialog);
        assert!(app.window_demo);
        let lines = app.window_lines();
        assert!(
            lines.iter().any(|l| l.contains("transfer window")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("At 12:00")), "{lines:?}");
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"window-dialog"), "{ids:?}");
        assert!(!ids.contains(&"kit-open"), "modal: {ids:?}");
        app.activate("window-cycle");
        assert_eq!(app.window_preset_idx, 1);
        app.activate("window-record");
        assert!(app.status.contains("Demo"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.window_dialog);
        assert_eq!(
            parse_render_state("transfer-window"),
            Some(RenderState::TransferWindow)
        );
    }

    #[test]
    fn leap36_zone_tick_and_target_health_demo_refuse() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("service-open");
        assert!(app.service_dialog);
        app.service_zone_idx = 1;
        let lines = app.service_lines();
        assert!(
            lines.iter().any(|l| l.contains("Zone tick plan")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"service-zone-run"), "{ids:?}");
        assert!(!ids.contains(&"window-open"), "modal: {ids:?}");
        app.activate("service-zone-run");
        assert!(app.status.contains("Demo jobs"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.service_dialog);
        // Target health section in the health dialog.
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("target health")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("capacity critical")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-target-check"), "{ids:?}");
        app.activate("health-target-check");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(parse_render_state("zone-tick"), Some(RenderState::ZoneTick));
        assert_eq!(
            parse_render_state("target-health"),
            Some(RenderState::TargetHealth)
        );
    }

    #[test]
    fn leap37_job_templates_health_section_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("Job templates")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Documents nightly")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-template-clone"), "{ids:?}");
        app.activate("health-template-clone");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(
            parse_render_state("job-templates"),
            Some(RenderState::JobTemplates)
        );
    }

    #[test]
    fn leap38_backup_sets_health_section_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(lines.iter().any(|l| l.contains("Backup sets")), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("Home machines")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-set-export"), "{ids:?}");
        app.activate("health-set-export");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(
            parse_render_state("backup-sets"),
            Some(RenderState::BackupSets)
        );
    }

    #[test]
    fn leap39_remap_and_deps_health_sections_demo_refuse() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("Alternate-location")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Documents to spare drive")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("dependency order")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-remap-record"), "{ids:?}");
        assert!(ids.contains(&"health-deps-record"), "{ids:?}");
        app.activate("health-remap-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        app.activate("health-deps-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(
            parse_render_state("restore-remap"),
            Some(RenderState::RestoreRemap)
        );
        assert_eq!(parse_render_state("job-deps"), Some(RenderState::JobDeps));
        assert_eq!(parse_render_state("job-hooks"), Some(RenderState::JobHooks));
        assert_eq!(
            parse_render_state("encryption-audit"),
            Some(RenderState::EncryptionAudit)
        );
        assert_eq!(
            parse_render_state("media-rotation"),
            Some(RenderState::MediaRotation)
        );
    }

    #[test]
    fn leap46_notification_rules_section_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("Notification rules")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("unthrottled-success:")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-notification-rules-record"), "{ids:?}");
        for (w, h) in [(1280.0, 760.0), (760.0, 760.0)] {
            let d = health_dialog_rect(&app, w, h);
            let rects = [
                health_target_rect(d),
                health_template_rect(d),
                health_set_rect(d),
                health_tags_rect(d),
                health_remap_rect(d),
                health_deps_rect(d),
                health_audit_rect(d),
                health_priority_rect(d),
                health_hooks_rect(d),
                health_media_rect(d),
                health_job_health_rect(d),
                health_restore_compare_rect(d),
                health_notification_rules_rect(d),
                health_close_rect(d),
            ];
            for (i, a) in rects.iter().enumerate() {
                if w == 1280.0 {
                    assert!(
                        a.x() >= d.x() && a.right() <= d.right() && a.bottom() <= d.bottom(),
                        "health button escapes dialog at {w}px: {a:?} in {d:?}"
                    );
                }
                for b in &rects[i + 1..] {
                    let overlap = a.x() < b.right()
                        && b.x() < a.right()
                        && a.y() < b.bottom()
                        && b.y() < a.bottom();
                    assert!(!overlap, "health buttons overlap at {w}px: {a:?} {b:?}");
                }
            }
        }
        app.activate("health-notification-rules-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(
            parse_render_state("notification-rules"),
            Some(RenderState::NotificationRules)
        );
    }

    #[test]
    fn leap47_catalog_search_section_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("Catalog search")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("truncated:")), "{lines:?}");
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-catalog-search-record"), "{ids:?}");
        app.activate("health-catalog-search-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert_eq!(
            parse_render_state("catalog-search"),
            Some(RenderState::CatalogSearch)
        );
    }
    #[test]
    fn leap45_restore_compare_section_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("Restore-point comparison")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("size-shrink:")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-restore-compare-record"), "{ids:?}");
        let d = health_dialog_rect(&app, 1180.0, 760.0);
        let rects = [
            health_target_rect(d),
            health_template_rect(d),
            health_set_rect(d),
            health_tags_rect(d),
            health_remap_rect(d),
            health_deps_rect(d),
            health_audit_rect(d),
            health_priority_rect(d),
            health_hooks_rect(d),
            health_media_rect(d),
            health_job_health_rect(d),
            health_restore_compare_rect(d),
            health_close_rect(d),
        ];
        for (i, a) in rects.iter().enumerate() {
            assert!(
                a.x() >= d.x() && a.right() <= d.right() && a.bottom() <= d.bottom(),
                "health button escapes dialog: {a:?} in {d:?}"
            );
            for b in &rects[i + 1..] {
                let overlap = a.x() < b.right()
                    && b.x() < a.right()
                    && a.y() < b.bottom()
                    && b.y() < a.bottom();
                assert!(!overlap, "health buttons overlap: {a:?} {b:?}");
            }
        }
        app.activate("health-restore-compare-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(
            parse_render_state("restore-compare"),
            Some(RenderState::RestoreCompare)
        );
    }

    #[test]
    fn leap44_job_health_section_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("Job health scoring")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("latest-failed:")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-job-health-record"), "{ids:?}");
        let d = health_dialog_rect(&app, 1180.0, 760.0);
        let rects = [
            health_target_rect(d),
            health_template_rect(d),
            health_set_rect(d),
            health_tags_rect(d),
            health_remap_rect(d),
            health_deps_rect(d),
            health_audit_rect(d),
            health_priority_rect(d),
            health_hooks_rect(d),
            health_media_rect(d),
            health_job_health_rect(d),
            health_close_rect(d),
        ];
        for (i, a) in rects.iter().enumerate() {
            for b in &rects[i + 1..] {
                let overlap = a.x() < b.right()
                    && b.x() < a.right()
                    && a.y() < b.bottom()
                    && b.y() < a.bottom();
                assert!(!overlap, "health buttons overlap: {a:?} {b:?}");
            }
        }
        app.activate("health-job-health-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(
            parse_render_state("job-health"),
            Some(RenderState::JobHealth)
        );
    }

    #[test]
    fn leap42_tags_and_priority_health_sections_demo_refuse() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        app.activate("health-open");
        assert!(app.health_dialog);
        let lines = app.health_lines();
        assert!(
            lines.iter().any(|l| l.contains("Restore tags/pins")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("expiry-candidate:")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Job priority/queue")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("starvation:")), "{lines:?}");
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"health-tags-record"), "{ids:?}");
        assert!(ids.contains(&"health-priority-record"), "{ids:?}");
        // Four-across 160px buttons never overlap each other
        // or the Close button at dialog width.
        let d = health_dialog_rect(&app, 1180.0, 760.0);
        let rects = [
            health_target_rect(d),
            health_template_rect(d),
            health_set_rect(d),
            health_tags_rect(d),
            health_remap_rect(d),
            health_deps_rect(d),
            health_audit_rect(d),
            health_priority_rect(d),
            health_hooks_rect(d),
            health_media_rect(d),
            health_close_rect(d),
        ];
        for (i, a) in rects.iter().enumerate() {
            for b in &rects[i + 1..] {
                let overlap = a.x() < b.right()
                    && b.x() < a.right()
                    && a.y() < b.bottom()
                    && b.y() < a.bottom();
                assert!(!overlap, "health buttons overlap: {a:?} {b:?}");
            }
        }
        app.activate("health-tags-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        app.activate("health-priority-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.health_dialog);
        assert_eq!(
            parse_render_state("restore-tags"),
            Some(RenderState::RestoreTags)
        );
        assert_eq!(
            parse_render_state("job-priority"),
            Some(RenderState::JobPriority)
        );
    }

    #[test]
    fn leap34_recovery_kit_dialog_demo_refuses() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        drawn(&mut app);
        assert!(app.hits.entries().any(|(_, id, _)| id == "kit-open"));
        app.activate("kit-open");
        assert!(app.kit_dialog);
        assert!(app.kit_demo);
        let lines = app.kit_lines();
        assert!(
            lines.iter().any(|l| l.contains("AB12 CD34 EF56 7890")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("cannot decrypt")),
            "{lines:?}"
        );
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"kit-dialog"), "{ids:?}");
        assert!(ids.contains(&"kit-escrow"), "{ids:?}");
        assert!(!ids.contains(&"service-open"), "modal: {ids:?}");
        app.activate("kit-escrow");
        assert_eq!(app.kit_escrow(), EscrowChoice::TrustedPerson);
        app.activate("kit-record");
        assert!(
            app.status.contains("demo") || app.status.contains("Demo"),
            "{}",
            app.status
        );
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.kit_dialog);
        assert_eq!(
            parse_render_state("recovery-kit"),
            Some(RenderState::RecoveryKit)
        );
    }
    #[test]
    fn chief0025_action_id_numerics_canonical_only() {
        let mut app = App::with_jobs_path(ThemeKind::Glass, None);
        assert!(app.jobs.len() > 1, "demo jobs {}", app.jobs.len());
        for bad in ["job:+1", "job:01", "job: 1", "job:1 ", "job:1_0"] {
            app.selected = 0;
            app.activate(bad);
            assert_eq!(app.selected, 0, "{bad}");
        }
        app.activate("job:1");
        assert_eq!(app.selected, 1);
        let before = app.policy;
        app.activate("policy:+1");
        assert_eq!(app.policy, before);
        app.activate("policy:01");
        assert_eq!(app.policy, before);
    }
}
