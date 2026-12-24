//! Auto-organize dialog on the core organize-rules planner
//! (`organize_plan`). Dry-run first: nothing is moved until the
//! user reviews the exact plan and confirms twice.
//!
//! The old dialog ran the library planner synchronously and its
//! executor silently unique-ified collisions at move time. This
//! one plans on a worker from a bounded candidate/existing
//! snapshot: rule validation, per-rule matched/ready/shadowed/
//! unused diagnostics, collision policy (block / skip /
//! plan-time rename-suffix with the resolved name previewed),
//! blocked rows with reasons, folders-to-create, optional
//! date+sequence rename template, and a confirmation token
//! binding execution to the previewed plan. Execution creates
//! folders, moves ready rows in plan order with a no-overwrite
//! guard (temp staging for cycles), and records one
//! `RenameBatch` undo step. A blocked or truncated plan never
//! executes.
//!
//! Debug hook: `CRABBY_ORGANIZE=1` opens auto-organize for the
//! current folder (add `CRABBY_ORGANIZE_RUN=1` to preview the
//! default rules).

use crate::migration::{draw_button, draw_checkbox, draw_modal_frame, modal_rect};
use crate::*;
use crabby_core::organize_plan::{
    format_organize_plan_text, plan_organize_rules, OrganizeCandidate, OrganizeCollision,
    OrganizeKind, OrganizeMoveStatus, OrganizeOptions, OrganizePlanReport, OrganizeRuleSpec,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Auto-organize
// ---------------------------------------------------------------------------

/// Built-in rule presets offered as toggles. First match wins, so
/// order matters (specific before general).
pub(crate) fn organize_presets() -> Vec<(&'static str, OrganizeRuleSpec)> {
    let spec = |name: &str, dest: &str, exts: &[&str]| {
        OrganizeRuleSpec::new(name, dest).with_extensions(exts)
    };
    vec![
        (
            "org.preset_images",
            spec(
                "Images",
                "Pictures/{year}",
                &["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "heic"],
            ),
        ),
        (
            "org.preset_documents",
            spec(
                "Documents",
                "Documents",
                &[
                    "pdf", "doc", "docx", "odt", "txt", "md", "rtf", "xls", "xlsx", "ppt", "pptx",
                ],
            ),
        ),
        (
            "org.preset_audio",
            spec(
                "Audio",
                "Music",
                &["mp3", "flac", "ogg", "wav", "m4a", "aac"],
            ),
        ),
        (
            "org.preset_video",
            spec("Video", "Videos", &["mp4", "mkv", "mov", "avi", "webm"]),
        ),
        (
            "org.preset_archives",
            spec(
                "Archives",
                "Archives",
                &["zip", "tar", "gz", "xz", "bz2", "zst", "7z", "rar"],
            ),
        ),
        (
            "org.preset_installers",
            spec(
                "Installers",
                "Installers",
                &["deb", "rpm", "msi", "exe", "appimage", "dmg", "iso"],
            ),
        ),
        (
            "org.preset_code",
            spec(
                "Code",
                "Code/{ext}",
                &[
                    "rs", "py", "js", "ts", "c", "h", "cpp", "java", "go", "sh", "html", "css",
                    "json", "toml",
                ],
            ),
        ),
        (
            "org.preset_screenshots",
            OrganizeRuleSpec {
                name_contains: Some("screenshot".into()),
                ..OrganizeRuleSpec::new("Screenshots", "Pictures/Screenshots")
            },
        ),
        (
            "org.preset_old",
            OrganizeRuleSpec {
                older_than_days: Some(90),
                ..OrganizeRuleSpec::new("Old files", "Archive/{year}")
            },
        ),
        (
            "org.preset_else",
            OrganizeRuleSpec::new("By extension", "{ext}"),
        ),
    ]
}

const COLLISIONS: [OrganizeCollision; 3] = [
    OrganizeCollision::Block,
    OrganizeCollision::Skip,
    OrganizeCollision::RenameSuffix,
];
const COLLISION_KEYS: [&str; 3] = [
    "org.collision_block",
    "org.collision_skip",
    "org.collision_rename",
];

enum OrgMsg {
    Planned(Result<OrganizePlanReport, String>),
}

pub(crate) struct OrganizeJob {
    rx: std::sync::mpsc::Receiver<OrgMsg>,
    cancel: Arc<AtomicBool>,
}

pub(crate) struct OrganizeDlg {
    pub dir: PathBuf,
    pub enabled: Vec<bool>,
    pub recursive: bool,
    pub collision_idx: usize,
    pub rename_dated: bool,
    pub plan: Option<OrganizePlanReport>,
    pub token: String,
    pub scroll: f32,
    pub status: String,
    pub confirm: bool,
    pub job: Option<OrganizeJob>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum OrgAct {
    Preset(usize),
    ToggleRecursive,
    CollisionCycle,
    ToggleRename,
    Preview,
    Execute,
    Copy,
    Cancel,
    Close,
}

fn organize_layout(dlg: &OrganizeDlg, w: f32, h: f32) -> (Rect, Vec<(OrgAct, Rect)>) {
    let r = modal_rect(w, h);
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    let mut acts = Vec::new();
    let presets = organize_presets();
    for i in 0..presets.len() {
        let col = (i % 2) as f32;
        let row = (i / 2) as f32;
        acts.push((
            OrgAct::Preset(i),
            Rect::new(
                cx + col * (cw / 2.0 + 8.0),
                r.top() + 104.0 + row * 40.0,
                cw / 2.0 - 8.0,
                36.0,
            ),
        ));
    }
    let y = r.top() + 104.0 + 5.0 * 40.0 + 8.0;
    acts.push((OrgAct::ToggleRecursive, Rect::new(cx, y, 220.0, 36.0)));
    acts.push((
        OrgAct::CollisionCycle,
        Rect::new(cx + 232.0, y, 260.0, 36.0),
    ));
    acts.push((
        OrgAct::Preview,
        Rect::new(r.right() - 24.0 - 160.0, y, 160.0, 36.0),
    ));
    let y2 = y + 44.0;
    acts.push((OrgAct::ToggleRename, Rect::new(cx, y2, 420.0, 36.0)));
    let fy = r.bottom() - 60.0;
    acts.push((OrgAct::Close, Rect::new(cx, fy, 110.0, 36.0)));
    acts.push((OrgAct::Copy, Rect::new(cx + 122.0, fy, 150.0, 36.0)));
    if dlg.job.is_some() {
        acts.push((
            OrgAct::Cancel,
            Rect::new(r.right() - 24.0 - 180.0, fy, 180.0, 36.0),
        ));
    } else {
        acts.push((
            OrgAct::Execute,
            Rect::new(r.right() - 24.0 - 180.0, fy, 180.0, 36.0),
        ));
    }
    (r, acts)
}

fn organize_rows_visible(r: Rect) -> usize {
    let top = r.top() + 104.0 + 5.0 * 40.0 + 100.0;
    let bottom = r.bottom() - 116.0;
    (((bottom - top) / 28.0).floor() as usize).max(1)
}

/// Bounded walk collecting planner candidates plus the existing
/// snapshot (every path + which are dirs) under `dir`. Symlinks
/// are recorded as existing and as excluded candidates, never
/// followed. Returns (candidates, existing, existing_dirs,
/// truncated).
fn collect_organize_inputs(
    dir: &Path,
    recursive: bool,
    cancel: &AtomicBool,
) -> (Vec<OrganizeCandidate>, Vec<PathBuf>, Vec<PathBuf>, bool) {
    const MAX: usize = 100_000;
    let mut candidates = Vec::new();
    let mut existing = Vec::new();
    let mut existing_dirs = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    while let Some((current, depth)) = stack.pop() {
        if cancel.load(Ordering::SeqCst) {
            truncated = true;
            break;
        }
        let Ok(read) = std::fs::read_dir(&current) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            if existing.len() >= MAX {
                truncated = true;
                break;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            existing.push(path.clone());
            let is_link = meta.file_type().is_symlink();
            let kind = if is_link {
                OrganizeKind::Symlink
            } else if meta.is_dir() {
                OrganizeKind::Directory
            } else if meta.is_file() {
                OrganizeKind::File
            } else {
                OrganizeKind::Other
            };
            if kind == OrganizeKind::Directory {
                existing_dirs.push(path.clone());
                if recursive && depth < 32 {
                    stack.push((path.clone(), depth + 1));
                }
            }
            // Candidates: direct children always; deeper entries
            // only in recursive mode. Folders themselves are
            // candidates only at the top level (moving a nested
            // folder and its contents in one plan is refused by
            // the planner anyway).
            if depth == 0 || (recursive && kind != OrganizeKind::Directory) {
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                candidates.push(OrganizeCandidate {
                    path,
                    size: meta.len(),
                    modified_unix: modified,
                    kind,
                    protected: false,
                });
            }
        }
    }
    (candidates, existing, existing_dirs, truncated)
}

impl App {
    pub(crate) fn open_organize(&mut self) {
        let dir = self
            .selected_entries()
            .into_iter()
            .find(|e| e.is_dir)
            .map(|e| e.path)
            .unwrap_or_else(|| self.tab_ref().current.clone());
        // Sensible defaults: media/docs/archives on, catch-alls off.
        let enabled = vec![
            true, true, true, true, true, false, false, true, false, false,
        ];
        self.organize = Some(OrganizeDlg {
            dir,
            enabled,
            recursive: false,
            collision_idx: 0,
            rename_dated: false,
            plan: None,
            token: String::new(),
            scroll: 0.0,
            status: crate::i18n::t("org.pick_rules"),
            confirm: false,
            job: None,
        });
        self.focus = Focus::None;
        if std::env::var_os("CRABBY_ORGANIZE_RUN").is_some() {
            self.organize_preview();
        }
    }

    fn organize_rules(&self) -> Vec<OrganizeRuleSpec> {
        let Some(dlg) = &self.organize else {
            return Vec::new();
        };
        organize_presets()
            .into_iter()
            .zip(dlg.enabled.iter())
            .filter(|(_, on)| **on)
            .map(|((_, mut rule), _)| {
                if dlg.rename_dated {
                    rule.rename_template = Some("{date}-{n:03}-{name}".to_string());
                }
                rule
            })
            .collect()
    }

    pub(crate) fn organize_preview(&mut self) {
        let rules = self.organize_rules();
        let Some(dlg) = &mut self.organize else {
            return;
        };
        if dlg.job.is_some() {
            return;
        }
        if rules.is_empty() {
            dlg.status = crate::i18n::t("org.enable_rule");
            dlg.plan = None;
            return;
        }
        let dir = dlg.dir.clone();
        let recursive = dlg.recursive;
        let collision = COLLISIONS[dlg.collision_idx];
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_w = cancel.clone();
        std::thread::spawn(move || {
            let (candidates, existing, existing_dirs, truncated) =
                collect_organize_inputs(&dir, recursive, &cancel_w);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let opts = OrganizeOptions {
                base: dir.clone(),
                now_unix: now,
                include_hidden: false,
                collision,
                existing_paths: existing,
                existing_dirs,
                ..Default::default()
            };
            let mut plan = plan_organize_rules(&candidates, &rules, &opts);
            if truncated {
                plan.summary.input_truncated = true;
            }
            let _ = tx.send(OrgMsg::Planned(Ok(plan)));
        });
        dlg.job = Some(OrganizeJob { rx, cancel });
        dlg.confirm = false;
        dlg.status = crate::i18n::tf("sto.scanning", &[("count", "…")]);
    }

    pub(crate) fn poll_organize(&mut self) -> bool {
        let msg = match self.organize.as_mut().and_then(|d| d.job.as_ref()) {
            Some(job) => match job.rx.try_recv() {
                Ok(msg) => Some(msg),
                Err(std::sync::mpsc::TryRecvError::Empty) => return false,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(dlg) = &mut self.organize {
                        dlg.job = None;
                        dlg.status = crate::i18n::t("cmp.worker_lost");
                    }
                    return true;
                }
            },
            None => None,
        };
        let Some(OrgMsg::Planned(result)) = msg else {
            return false;
        };
        if let Some(dlg) = &mut self.organize {
            dlg.job = None;
            match result {
                Ok(plan) => {
                    let s = &plan.summary;
                    let mut status = crate::i18n::tf(
                        "org.plan_summary",
                        &[
                            ("ready", &crate::i18n::fmt_int(s.ready as i64)),
                            ("blocked", &crate::i18n::fmt_int(s.blocked as i64)),
                            ("skipped", &crate::i18n::fmt_int(s.skipped as i64)),
                            ("unchanged", &crate::i18n::fmt_int(s.unchanged as i64)),
                            ("unmatched", &crate::i18n::fmt_int(s.unmatched as i64)),
                            ("size", &crate::i18n::fmt_size(s.ready_bytes)),
                        ],
                    );
                    if s.blocked > 0 {
                        status.push_str(" · ");
                        status.push_str(&crate::i18n::t("org.blocked_note"));
                    }
                    if s.input_truncated || s.output_truncated {
                        status.push_str(" · ");
                        status.push_str(&crate::i18n::t("org.truncated"));
                    }
                    if !plan.dirs_to_create.is_empty() {
                        status.push_str(" · ");
                        status.push_str(&crate::i18n::tf(
                            "org.folders_create",
                            &[(
                                "count",
                                &crate::i18n::fmt_int(plan.dirs_to_create.len() as i64),
                            )],
                        ));
                    }
                    dlg.status = status;
                    dlg.token = plan.confirmation_token();
                    dlg.plan = Some(plan);
                    dlg.scroll = 0.0;
                    dlg.confirm = false;
                }
                Err(e) => {
                    dlg.status = crate::i18n::tf("org.organize_failed", &[("error", &e)]);
                    dlg.plan = None;
                }
            }
        }
        true
    }

    fn organize_execute(&mut self) {
        let Some(dlg) = &mut self.organize else {
            return;
        };
        if dlg.job.is_some() {
            return;
        }
        let Some(plan) = dlg.plan.clone() else {
            dlg.status = crate::i18n::t("org.preview_first");
            return;
        };
        if !plan.can_execute() {
            dlg.status = if plan.summary.ready == 0 {
                crate::i18n::t("org.nothing_move")
            } else if plan.summary.blocked > 0 {
                crate::i18n::t("org.blocked_note")
            } else {
                crate::i18n::t("org.truncated")
            };
            return;
        }
        if !plan.verify_token(&dlg.token) {
            dlg.status = crate::i18n::t("org.rules_changed");
            dlg.plan = None;
            return;
        }
        if !dlg.confirm {
            dlg.confirm = true;
            dlg.status = crate::i18n::tf(
                "org.confirm_execute",
                &[("count", &crate::i18n::fmt_int(plan.summary.ready as i64))],
            );
            return;
        }
        dlg.confirm = false;
        // Create destination folders first (shallowest first).
        for dir in &plan.dirs_to_create {
            if let Err(e) = std::fs::create_dir_all(dir) {
                if let Some(dlg) = &mut self.organize {
                    dlg.status =
                        crate::i18n::tf("org.organize_failed", &[("error", &e.to_string())]);
                }
                return;
            }
        }
        let cancel = AtomicBool::new(false);
        let mut done: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut failed = 0usize;
        let mut first_error = String::new();
        // Cycle members stage through a temp name in the same
        // folder so swaps never overwrite.
        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
        for &index in &plan.execution_order {
            let mv = &plan.moves[index];
            if mv.needs_temp_staging {
                let parent = mv.from.parent().unwrap_or_else(|| Path::new("."));
                let temp = parent.join(format!(".crabby-organize-{}-{index}", std::process::id()));
                match crabby_core::ops::move_path(
                    &mv.from,
                    &temp,
                    crabby_core::ConflictPolicy::Fail,
                    &cancel,
                    &mut |_| {},
                ) {
                    Ok(_) => staged.push((temp, mv.to.clone())),
                    Err(e) => {
                        failed += 1;
                        if first_error.is_empty() {
                            first_error = e.to_string();
                        }
                    }
                }
            }
        }
        for &index in &plan.execution_order {
            let mv = &plan.moves[index];
            if mv.needs_temp_staging {
                continue;
            }
            // Re-validate against the live filesystem: source
            // still there, destination still free. Never
            // overwrite what appeared since the preview.
            if mv.from.symlink_metadata().is_err() || mv.to.symlink_metadata().is_ok() {
                failed += 1;
                if first_error.is_empty() {
                    first_error = mv.from.display().to_string();
                }
                continue;
            }
            match crabby_core::ops::move_path(
                &mv.from,
                &mv.to,
                crabby_core::ConflictPolicy::Fail,
                &cancel,
                &mut |_| {},
            ) {
                Ok(_) => done.push((mv.from.clone(), mv.to.clone())),
                Err(e) => {
                    failed += 1;
                    if first_error.is_empty() {
                        first_error = e.to_string();
                    }
                }
            }
        }
        for (temp, dest) in staged {
            if dest.symlink_metadata().is_ok() {
                failed += 1;
                continue;
            }
            match crabby_core::ops::move_path(
                &temp,
                &dest,
                crabby_core::ConflictPolicy::Fail,
                &cancel,
                &mut |_| {},
            ) {
                Ok(_) => {
                    // Undo needs the original source; recover it
                    // from the plan by destination.
                    if let Some(mv) = plan.moves.iter().find(|m| m.to == dest) {
                        done.push((mv.from.clone(), dest));
                    }
                }
                Err(e) => {
                    failed += 1;
                    if first_error.is_empty() {
                        first_error = e.to_string();
                    }
                }
            }
        }
        for (from, to) in &done {
            self.library.rename_path(from, to);
        }
        self.save_library();
        if !done.is_empty() {
            self.push_undo(ops::UndoAction::RenameBatch {
                renames: done.clone(),
            });
        }
        if let Some(dlg) = &mut self.organize {
            dlg.plan = None;
            dlg.status = if failed == 0 {
                crate::i18n::tf(
                    "org.organized",
                    &[("done", &crate::i18n::fmt_int(done.len() as i64))],
                )
            } else {
                crate::i18n::tf(
                    "org.organize_failed",
                    &[("error", &format!("{failed} failed (first: {first_error})"))],
                )
            };
        }
        self.reload();
    }

    fn organize_act(&mut self, act: OrgAct, window: &mut dyn Window) {
        match act {
            OrgAct::Preset(i) => {
                if let Some(d) = &mut self.organize {
                    if let Some(on) = d.enabled.get_mut(i) {
                        *on = !*on;
                    }
                    d.plan = None;
                    d.confirm = false;
                    d.status = crate::i18n::t("org.rules_changed");
                }
            }
            OrgAct::ToggleRecursive => {
                if let Some(d) = &mut self.organize {
                    d.recursive = !d.recursive;
                    d.plan = None;
                    d.confirm = false;
                }
            }
            OrgAct::CollisionCycle => {
                if let Some(d) = &mut self.organize {
                    d.collision_idx = (d.collision_idx + 1) % COLLISIONS.len();
                    d.plan = None;
                    d.confirm = false;
                }
            }
            OrgAct::ToggleRename => {
                if let Some(d) = &mut self.organize {
                    d.rename_dated = !d.rename_dated;
                    d.plan = None;
                    d.confirm = false;
                }
            }
            OrgAct::Preview => self.organize_preview(),
            OrgAct::Execute => self.organize_execute(),
            OrgAct::Copy => {
                let text = self
                    .organize
                    .as_ref()
                    .and_then(|d| d.plan.as_ref())
                    .map(format_organize_plan_text)
                    .unwrap_or_default();
                if !text.is_empty() {
                    window.set_primary_text(text.clone());
                    window.set_clipboard_text(text);
                    if let Some(dlg) = &mut self.organize {
                        dlg.status = crate::i18n::t("common.report_copied");
                    }
                }
            }
            OrgAct::Cancel => {
                if let Some(job) = self.organize.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
            }
            OrgAct::Close => {
                if let Some(job) = self.organize.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
                self.organize = None;
            }
        }
    }

    pub(crate) fn organize_key(&mut self, key: Key) -> bool {
        if self.organize.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                let busy = self.organize.as_ref().is_some_and(|d| d.job.is_some());
                if busy {
                    if let Some(job) = self.organize.as_ref().and_then(|d| d.job.as_ref()) {
                        job.cancel.store(true, Ordering::SeqCst);
                    }
                } else if self.organize.as_ref().is_some_and(|d| d.confirm) {
                    if let Some(d) = &mut self.organize {
                        d.confirm = false;
                    }
                } else {
                    self.organize = None;
                }
            }
            Key::Enter => {
                if self.organize.as_ref().is_some_and(|d| d.plan.is_some()) {
                    self.organize_execute();
                } else {
                    self.organize_preview();
                }
            }
            Key::Down => {
                if let Some(d) = &mut self.organize {
                    d.scroll += 28.0;
                }
            }
            Key::Up => {
                if let Some(d) = &mut self.organize {
                    d.scroll = (d.scroll - 28.0).max(0.0);
                }
            }
            _ => {}
        }
        true
    }

    pub(crate) fn organize_wheel(&mut self, delta_y: f32) -> bool {
        let Some(d) = &mut self.organize else {
            return false;
        };
        let max = d
            .plan
            .as_ref()
            .map(|p| (p.moves.len() as f32 * 28.0 - 160.0).max(0.0))
            .unwrap_or(0.0);
        d.scroll = (d.scroll + delta_y * 28.0).clamp(0.0, max);
        true
    }

    pub(crate) fn organize_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        let Some(dlg) = &self.organize else {
            return false;
        };
        let (_, acts) = organize_layout(dlg, w, h);
        let pt = Point::new(x, y);
        for (act, rect) in acts {
            if rect.contains(pt) {
                self.organize_act(act, window);
                return true;
            }
        }
        true
    }

    pub(crate) fn draw_organize(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.organize else { return };
        let t = &self.theme;
        let r = draw_modal_frame(
            self,
            p,
            text,
            w,
            h,
            &crate::i18n::t("org.title"),
            &crate::i18n::tf("org.subtitle", &[("path", &dlg.dir.display().to_string())]),
        );
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        for (i, (label, _)) in organize_presets().iter().enumerate() {
            let col = (i % 2) as f32;
            let row = (i / 2) as f32;
            // Per-rule diagnostics from the last plan, when present.
            let mut label = crate::i18n::t(label);
            if let Some(plan) = &dlg.plan {
                if let Some(report) = plan
                    .rule_reports
                    .iter()
                    .find(|rep| rep.rule_name == organize_presets()[i].1.name)
                {
                    label = format!("{} ({}/{})", label, report.ready, report.matched);
                    if report.shadowed {
                        label.push_str(" · ");
                        label.push_str(&crate::i18n::t("org.shadowed"));
                    } else if report.unused && dlg.enabled.get(i).copied().unwrap_or(false) {
                        label.push_str(" · ");
                        label.push_str(&crate::i18n::t("org.unused"));
                    }
                }
            }
            draw_checkbox(
                self,
                p,
                text,
                cx + col * (cw / 2.0 + 8.0),
                r.top() + 104.0 + row * 40.0 + 18.0,
                dlg.enabled.get(i).copied().unwrap_or(false),
                &text.fit(&label, 13.0, cw / 2.0 - 40.0),
            );
        }
        let y = r.top() + 104.0 + 5.0 * 40.0 + 8.0;
        draw_checkbox(
            self,
            p,
            text,
            cx,
            y + 18.0,
            dlg.recursive,
            &crate::i18n::t("org.include_sub"),
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 232.0, y, 260.0, 36.0),
            &text.fit(
                &crate::i18n::t(COLLISION_KEYS[dlg.collision_idx]),
                12.5,
                240.0,
            ),
            false,
            dlg.job.is_none(),
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(r.right() - 24.0 - 160.0, y, 160.0, 36.0),
            &crate::i18n::t("org.preview_plan"),
            false,
            dlg.job.is_none(),
        );
        draw_checkbox(
            self,
            p,
            text,
            cx,
            y + 44.0 + 18.0,
            dlg.rename_dated,
            &crate::i18n::t("org.rename_dated"),
        );
        // Plan list.
        let list_top = y + 100.0;
        let rows = organize_rows_visible(r);
        match &dlg.plan {
            None => {
                text.draw(
                    p,
                    &text.fit(&crate::i18n::t("org.no_plan"), 12.5, cw),
                    cx,
                    list_top + 22.0,
                    12.5,
                    t.text_muted,
                );
            }
            Some(plan) => {
                let offset =
                    ((dlg.scroll / 28.0).floor() as usize).min(plan.moves.len().saturating_sub(1));
                if plan.moves.is_empty() {
                    text.draw(
                        p,
                        &crate::i18n::t("org.nothing_matches"),
                        cx,
                        list_top + 22.0,
                        13.5,
                        t.text_muted,
                    );
                }
                for (row, mv) in plan.moves.iter().skip(offset).take(rows).enumerate() {
                    let y = list_top + row as f32 * 28.0;
                    if row % 2 == 0 {
                        p.rounded_rect(Rect::new(cx, y, cw, 26.0), 6.0, t.background);
                    }
                    let from = mv
                        .from
                        .strip_prefix(&dlg.dir)
                        .unwrap_or(&mv.from)
                        .display()
                        .to_string();
                    let to = mv
                        .to
                        .strip_prefix(&dlg.dir)
                        .unwrap_or(&mv.to)
                        .display()
                        .to_string();
                    let (line, color) = match &mv.status {
                        OrganizeMoveStatus::Ready => (format!("{from}  →  {to}"), t.text),
                        OrganizeMoveStatus::Unchanged => (format!("{from}  =  {to}"), t.text_muted),
                        OrganizeMoveStatus::SkippedCollision => {
                            (format!("{from}  →  {to}"), t.text_muted)
                        }
                        OrganizeMoveStatus::Blocked(_) => (format!("{from}  →  {to}"), t.danger),
                    };
                    text.draw(
                        p,
                        &text.fit(&line, 13.0, cw - 300.0),
                        cx + 10.0,
                        y + 18.0,
                        13.0,
                        color,
                    );
                    let badge = format!("[{}] {}", mv.rule_name, mv.status.label());
                    let bw = text.width(&badge, 11.5);
                    text.draw(
                        p,
                        &text.fit(&badge, 11.5, 280.0),
                        r.right() - 34.0 - bw.min(280.0),
                        y + 18.0,
                        11.5,
                        if mv.status.is_blocking() {
                            t.danger
                        } else {
                            t.text_muted
                        },
                    );
                }
            }
        }
        let fy = r.bottom() - 60.0;
        text.draw(
            p,
            &text.fit(&dlg.status, 12.5, cw),
            cx,
            fy - 16.0,
            12.5,
            if dlg.confirm { t.danger } else { t.text_muted },
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx, fy, 110.0, 36.0),
            &crate::i18n::t("common.close"),
            false,
            true,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 122.0, fy, 150.0, 36.0),
            &crate::i18n::t("common.copy_report"),
            false,
            dlg.plan.is_some(),
        );
        if dlg.job.is_some() {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 180.0, fy, 180.0, 36.0),
                &crate::i18n::t("common.cancel"),
                false,
                true,
            );
        } else {
            let can_exec = dlg.plan.as_ref().is_some_and(|p| p.can_execute());
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 180.0, fy, 180.0, 36.0),
                &crate::i18n::t("org.execute_moves"),
                true,
                can_exec,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_well_formed() {
        let presets = organize_presets();
        assert_eq!(presets.len(), 10);
        for (label, rule) in &presets[..presets.len() - 1] {
            assert!(
                !rule.extensions.is_empty()
                    || rule.name_contains.is_some()
                    || rule.older_than_days.is_some(),
                "{label} matches everything"
            );
        }
        assert_eq!(presets[0].1.name, "Images");
        assert_eq!(presets[9].1.name, "By extension");
        // Every preset must validate clean in the planner.
        let specs: Vec<OrganizeRuleSpec> = presets.into_iter().map(|(_, r)| r).collect();
        assert!(
            crabby_core::organize_plan::validate_organize_rules(&specs).is_empty(),
            "presets must be valid organize rules"
        );
    }

    #[test]
    fn preset_rules_match_expected_files() {
        let presets = organize_presets();
        let rule = |name: &str| {
            presets
                .iter()
                .find(|(_, r)| r.name == name)
                .map(|(_, r)| r.clone())
                .unwrap()
        };
        let now = 1_800_000_000;
        let cand = |path: &str, modified: i64| {
            OrganizeCandidate::new(PathBuf::from(path), 10).modified(modified)
        };
        assert!(rule("Images").matches(&cand("/d/photo.JPG", now), now));
        assert!(!rule("Images").matches(&cand("/d/song.mp3", now), now));
        assert!(rule("Screenshots").matches(&cand("/d/Screenshot 2026.png", now), now));
        assert!(rule("Old files").matches(&cand("/d/old.bin", now - 100 * 86_400), now));
        assert!(!rule("Old files").matches(&cand("/d/new.bin", now), now));
    }

    #[test]
    fn collect_inputs_bounds_and_kinds() {
        let dir = std::env::temp_dir().join(format!("crabby-org-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"x").unwrap();
        std::fs::write(dir.join("sub/b.txt"), b"y").unwrap();
        let cancel = AtomicBool::new(false);
        let (flat, existing, dirs, truncated) = collect_organize_inputs(&dir, false, &cancel);
        assert!(!truncated);
        assert_eq!(existing.len(), 2);
        assert_eq!(dirs.len(), 1);
        assert!(flat.iter().any(|c| c.path.ends_with("a.txt")));
        assert!(!flat.iter().any(|c| c.path.ends_with("b.txt")));
        let (deep, _, _, _) = collect_organize_inputs(&dir, true, &cancel);
        assert!(deep.iter().any(|c| c.path.ends_with("b.txt")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
