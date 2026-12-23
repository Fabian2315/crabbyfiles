//! Folder compare/sync and filename-portability dialogs on the
//! core depth models (`folder_compare` / `namecheck`).
//!
//! Compare used to run the older library diff synchronously on
//! the UI thread: no cancel, no type conflicts, no case
//! collisions, no failure/truncation honesty, and sync executed
//! inline with no verification or dry-run report. It now runs
//! compare and apply on worker threads with cooperative cancel
//! and progress, offers all five core sync modes (mirror /
//! update / two-way newest), hash modes, hidden toggle, plan
//! bytes, dry-run, verify-copies, and a full apply report.
//! Mirror deletes keep the two-step red confirmation and are
//! refused from a truncated/cancelled scan (core enforces it;
//! the dialog says so before Execute is pressed).
//!
//! Name audit used to be a status-line summary. It is now a
//! dialog: worker scan, per-issue rows with localized kind,
//! safe-rename suggestion, fixable/unfixable filter, rename
//! selected / fix all behind a two-step confirmation, one
//! `RenameBatch` undo step, rescan, and copyable report.
//! Suggestions are re-checked against the live sibling set at
//! fix time; a name that changed since the scan is skipped and
//! counted, never overwritten.
//!
//! Debug hooks: `CRABBY_COMPARE=<left>|<right>` (+
//! `CRABBY_COMPARE_RUN=1`), `CRABBY_NAME_AUDIT=1` opens the
//! audit for the current folder.

use crate::migration::{draw_button, draw_checkbox, draw_modal_frame, draw_segment, modal_rect};
use crate::*;
use crabby_core::folder_compare::{
    apply_folder_sync_plan, compare_folders, plan_folder_sync, FolderCompareOptions,
    FolderCompareReport, FolderCompareStatus, FolderHashMode, FolderSyncActionKind,
    FolderSyncApplyOptions, FolderSyncApplyReport, FolderSyncMode, FolderSyncPlan,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub(crate) const CMP_BUTTONS: [&str; 6] = ["compare", "dry", "execute", "copy", "cancel", "close"];
pub(crate) const NA_BUTTONS: [&str; 6] = ["fix", "fixall", "rescan", "copy", "cancel", "close"];
const CMP_VISIBLE: usize = 8;
const NA_VISIBLE: usize = 10;
const MODES: [FolderSyncMode; 5] = [
    FolderSyncMode::MirrorLeftToRight,
    FolderSyncMode::MirrorRightToLeft,
    FolderSyncMode::UpdateLeftToRight,
    FolderSyncMode::UpdateRightToLeft,
    FolderSyncMode::TwoWayNewest,
];

enum CmpMsg {
    Compared(Result<FolderCompareReport, String>),
    Applied(Result<FolderSyncApplyReport, String>, bool),
}

pub(crate) struct CompareJob {
    rx: std::sync::mpsc::Receiver<CmpMsg>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    applying: bool,
}

pub(crate) struct CompareDlg {
    pub left: TextField,
    pub right: TextField,
    pub focus_right: bool,
    pub mode: FolderSyncMode,
    pub hash: FolderHashMode,
    pub include_hidden: bool,
    pub show_identical: bool,
    pub verify: bool,
    pub report: Option<FolderCompareReport>,
    pub plan: Option<FolderSyncPlan>,
    pub selected: usize,
    pub scroll: usize,
    pub status: String,
    pub confirm_delete: bool,
    pub job: Option<CompareJob>,
}

impl CompareDlg {
    pub(crate) fn visible(&self) -> Vec<&crabby_core::folder_compare::FolderCompareEntry> {
        match &self.report {
            None => Vec::new(),
            Some(report) => report
                .entries
                .iter()
                .filter(|e| self.show_identical || e.status != FolderCompareStatus::Identical)
                .collect(),
        }
    }
    pub(crate) fn clamp(&mut self) {
        let count = self.visible().len();
        if count == 0 {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(count - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + CMP_VISIBLE {
            self.scroll = self.selected + 1 - CMP_VISIBLE;
        }
    }
    fn replan(&mut self) {
        self.plan = self.report.as_ref().map(|r| plan_folder_sync(r, self.mode));
        self.confirm_delete = false;
    }
    fn busy(&self) -> bool {
        self.job.is_some()
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum CmpAct {
    LeftField,
    RightField,
    Swap,
    Run,
    Mode(usize),
    HashCycle,
    ToggleHidden,
    ToggleSame,
    ToggleVerify,
    DryRun,
    Execute,
    CopyReport,
    CancelJob,
    Close,
    Row(usize),
}

fn compare_layout(dlg: &CompareDlg, w: f32, h: f32) -> (Rect, Vec<(CmpAct, Rect)>) {
    let r = modal_rect(w, h);
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    let mut acts = Vec::new();
    let field_w = (cw - 160.0) / 2.0;
    acts.push((
        CmpAct::LeftField,
        Rect::new(cx, r.top() + 96.0, field_w, 36.0),
    ));
    acts.push((
        CmpAct::Swap,
        Rect::new(cx + field_w + 8.0, r.top() + 96.0, 40.0, 36.0),
    ));
    acts.push((
        CmpAct::RightField,
        Rect::new(cx + field_w + 56.0, r.top() + 96.0, field_w, 36.0),
    ));
    acts.push((
        CmpAct::Run,
        Rect::new(r.right() - 24.0 - 96.0, r.top() + 96.0, 96.0, 36.0),
    ));
    // Five sync modes as one segment row.
    let seg_w = (cw - 32.0) / 5.0;
    for i in 0..5 {
        acts.push((
            CmpAct::Mode(i),
            Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 144.0, seg_w, 34.0),
        ));
    }
    let y2 = r.top() + 190.0;
    acts.push((CmpAct::HashCycle, Rect::new(cx, y2, 250.0, 34.0)));
    acts.push((CmpAct::ToggleHidden, Rect::new(cx + 262.0, y2, 170.0, 34.0)));
    acts.push((CmpAct::ToggleSame, Rect::new(cx + 444.0, y2, 190.0, 34.0)));
    acts.push((CmpAct::ToggleVerify, Rect::new(cx + 646.0, y2, 186.0, 34.0)));
    // Diff rows.
    let list_top = r.top() + 238.0;
    for row in 0..CMP_VISIBLE {
        acts.push((
            CmpAct::Row(row),
            Rect::new(cx, list_top + row as f32 * 30.0, cw, 28.0),
        ));
    }
    let fy = r.bottom() - 60.0;
    acts.push((CmpAct::Close, Rect::new(cx, fy, 100.0, 36.0)));
    acts.push((CmpAct::CopyReport, Rect::new(cx + 112.0, fy, 130.0, 36.0)));
    if dlg.busy() {
        acts.push((
            CmpAct::CancelJob,
            Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
        ));
    } else {
        acts.push((
            CmpAct::DryRun,
            Rect::new(r.right() - 24.0 - 330.0, fy, 130.0, 36.0),
        ));
        let exec_w = if dlg.confirm_delete { 220.0 } else { 180.0 };
        acts.push((
            CmpAct::Execute,
            Rect::new(r.right() - 24.0 - exec_w, fy, exec_w, 36.0),
        ));
    }
    (r, acts)
}

fn mode_label(mode: FolderSyncMode) -> String {
    i18n::t(match mode {
        FolderSyncMode::MirrorLeftToRight => "cmp.mode_mirror_lr",
        FolderSyncMode::MirrorRightToLeft => "cmp.mode_mirror_rl",
        FolderSyncMode::UpdateLeftToRight => "cmp.mode_update_lr",
        FolderSyncMode::UpdateRightToLeft => "cmp.mode_update_rl",
        FolderSyncMode::TwoWayNewest => "cmp.mode_two_way",
    })
}

fn hash_label(hash: FolderHashMode) -> String {
    i18n::t(match hash {
        FolderHashMode::Never => "cmp.hash_never",
        FolderHashMode::WhenSizeMatches => "cmp.hash_when",
        FolderHashMode::Always => "cmp.hash_always",
    })
}

impl App {
    pub(crate) fn open_compare(&mut self) {
        let selected_dirs: Vec<PathBuf> = self
            .selected_entries()
            .into_iter()
            .filter(|e| e.is_dir)
            .map(|e| e.path)
            .collect();
        let (left, right) = if selected_dirs.len() >= 2 {
            (selected_dirs[0].clone(), selected_dirs[1].clone())
        } else if let Some(pane) = &self.pane_b {
            (self.tab_ref().current.clone(), pane.current.clone())
        } else if selected_dirs.len() == 1 {
            (self.tab_ref().current.clone(), selected_dirs[0].clone())
        } else {
            let cur = self.tab_ref().current.clone();
            let parent = cur.parent().map(|p| p.to_path_buf()).unwrap_or(cur.clone());
            (cur, parent)
        };
        let (left, right) = match std::env::var("CRABBY_COMPARE") {
            Ok(spec) => match spec.split_once('|') {
                Some((l, r)) => (PathBuf::from(l), PathBuf::from(r)),
                None => (left, right),
            },
            Err(_) => (left, right),
        };
        let field = |id: u32, placeholder: &str, value: &Path| {
            let mut f = TextField::new(ui::WidgetId(id), placeholder);
            f.set_text(value.display().to_string());
            f
        };
        self.compare = Some(CompareDlg {
            left: field(70, &i18n::t("cmp.left_folder"), &left),
            right: field(71, &i18n::t("cmp.right_folder"), &right),
            focus_right: false,
            mode: FolderSyncMode::UpdateLeftToRight,
            hash: FolderHashMode::WhenSizeMatches,
            include_hidden: true,
            show_identical: false,
            verify: false,
            report: None,
            plan: None,
            selected: 0,
            scroll: 0,
            status: String::new(),
            confirm_delete: false,
            job: None,
        });
        self.focus = Focus::None;
        if std::env::var_os("CRABBY_COMPARE_RUN").is_some() {
            self.compare_run();
        }
    }

    fn compare_roots(&self) -> Option<(PathBuf, PathBuf)> {
        let dlg = self.compare.as_ref()?;
        Some((
            crate::settings::expand_home(dlg.left.text().trim()),
            crate::settings::expand_home(dlg.right.text().trim()),
        ))
    }

    pub(crate) fn compare_run(&mut self) {
        let Some((left, right)) = self.compare_roots() else {
            return;
        };
        let Some(dlg) = &mut self.compare else { return };
        if dlg.busy() {
            return;
        }
        if !left.is_dir() || !right.is_dir() {
            dlg.status = i18n::tf(
                "cmp.both_folders",
                &[
                    (
                        "left",
                        &i18n::t(if left.is_dir() {
                            "cmp.ok"
                        } else {
                            "cmp.missing"
                        }),
                    ),
                    (
                        "right",
                        &i18n::t(if right.is_dir() {
                            "cmp.ok"
                        } else {
                            "cmp.missing"
                        }),
                    ),
                ],
            );
            dlg.report = None;
            dlg.plan = None;
            return;
        }
        let opts = FolderCompareOptions {
            hash: dlg.hash,
            include_hidden: dlg.include_hidden,
            ..Default::default()
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        std::thread::spawn(move || {
            let result =
                compare_folders(&left, &right, &opts, &worker_cancel).map_err(|e| e.to_string());
            let _ = tx.send(CmpMsg::Compared(result));
        });
        dlg.job = Some(CompareJob {
            rx,
            cancel,
            done: Arc::new(AtomicUsize::new(0)),
            total: Arc::new(AtomicUsize::new(0)),
            applying: false,
        });
        dlg.status = i18n::t("cmp.running_compare");
        dlg.confirm_delete = false;
    }

    fn compare_apply(&mut self, dry_run: bool) {
        let Some(dlg) = &mut self.compare else { return };
        if dlg.busy() {
            return;
        }
        let Some(plan) = dlg.plan.clone() else {
            dlg.status = i18n::t("cmp.run_first");
            return;
        };
        if plan.summary.copies == 0 && plan.summary.deletes == 0 {
            dlg.status = i18n::t("cmp.nothing");
            return;
        }
        if plan.from_partial_scan && plan.mode.deletes() && !dry_run {
            dlg.status = i18n::t("cmp.partial_no_mirror");
            return;
        }
        if !dry_run && plan.summary.deletes > 0 && !dlg.confirm_delete {
            dlg.confirm_delete = true;
            dlg.status = i18n::tf(
                "cmp.confirm_delete",
                &[("count", &i18n::fmt_int(plan.summary.deletes as i64))],
            );
            return;
        }
        let opts = FolderSyncApplyOptions {
            dry_run,
            verify_copies: dlg.verify,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let done = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(plan.actions.len()));
        let (done_w, total_w) = (done.clone(), total.clone());
        std::thread::spawn(move || {
            let result = apply_folder_sync_plan(&plan, &opts, &worker_cancel, &mut |d, t| {
                done_w.store(d, Ordering::SeqCst);
                total_w.store(t, Ordering::SeqCst);
            })
            .map_err(|e| e.to_string());
            let _ = tx.send(CmpMsg::Applied(result, dry_run));
        });
        dlg.job = Some(CompareJob {
            rx,
            cancel,
            done,
            total,
            applying: true,
        });
        dlg.confirm_delete = false;
        dlg.status = i18n::t("cmp.running_sync");
    }

    /// Drain compare/sync worker results. Called every frame.
    pub(crate) fn poll_compare(&mut self) -> bool {
        let mut changed = false;
        // Name-audit worker shares the frame poll.
        changed |= self.poll_name_audit();
        let msg = match self.compare.as_mut().and_then(|d| d.job.as_ref()) {
            Some(job) => match job.rx.try_recv() {
                Ok(msg) => Some(msg),
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    // Progress text moves while applying.
                    return changed || job.applying;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(dlg) = &mut self.compare {
                        dlg.job = None;
                        dlg.status = i18n::t("cmp.worker_lost");
                    }
                    return true;
                }
            },
            None => None,
        };
        let Some(msg) = msg else { return changed };
        match msg {
            CmpMsg::Compared(result) => {
                if let Some(dlg) = &mut self.compare {
                    dlg.job = None;
                    match result {
                        Ok(report) => {
                            let s = &report.summary;
                            let mut status = i18n::tf(
                                "cmp.status",
                                &[
                                    ("left", &i18n::fmt_int(s.only_left as i64)),
                                    ("right", &i18n::fmt_int(s.only_right as i64)),
                                    ("changed", &i18n::fmt_int(s.different as i64)),
                                    ("same", &i18n::fmt_int(s.identical as i64)),
                                    ("hash", ""),
                                ],
                            );
                            if s.type_conflicts > 0 {
                                status.push_str(&i18n::tf(
                                    "cmp.conflicts_suffix",
                                    &[("count", &i18n::fmt_int(s.type_conflicts as i64))],
                                ));
                            }
                            if !report.case_collisions.is_empty() {
                                status.push_str(&i18n::tf(
                                    "cmp.case_suffix",
                                    &[(
                                        "count",
                                        &i18n::fmt_int(report.case_collisions.len() as i64),
                                    )],
                                ));
                            }
                            if !report.normalization_collisions.is_empty() {
                                status.push_str(&i18n::tf(
                                    "cmp.normalization_suffix",
                                    &[(
                                        "count",
                                        &i18n::fmt_int(
                                            report.normalization_collisions.len() as i64,
                                        ),
                                    )],
                                ));
                            }
                            if report.total_failures > 0 {
                                status.push_str(&i18n::tf(
                                    "cmp.failures_suffix",
                                    &[("count", &i18n::fmt_int(report.total_failures as i64))],
                                ));
                            }
                            if report.truncated || report.cancelled {
                                status.push_str(&i18n::t("cmp.truncated_suffix"));
                            }
                            dlg.status = status;
                            dlg.report = Some(report);
                            dlg.selected = 0;
                            dlg.scroll = 0;
                            dlg.replan();
                        }
                        Err(e) => {
                            dlg.status = i18n::tf("common.failed", &[("error", &e)]);
                            dlg.report = None;
                            dlg.plan = None;
                        }
                    }
                }
            }
            CmpMsg::Applied(result, dry_run) => {
                let mut rerun = false;
                if let Some(dlg) = &mut self.compare {
                    dlg.job = None;
                    match result {
                        Ok(report) => {
                            dlg.status = i18n::tf(
                                if dry_run {
                                    "cmp.dry_report"
                                } else {
                                    "cmp.sync_report"
                                },
                                &[
                                    ("copied", &i18n::fmt_int(report.copied as i64)),
                                    ("deleted", &i18n::fmt_int(report.deleted as i64)),
                                    ("conflicts", &i18n::fmt_int(report.conflicts as i64)),
                                    ("skipped", &i18n::fmt_int(report.skipped as i64)),
                                    ("failures", &i18n::fmt_int(report.total_failures as i64)),
                                ],
                            );
                            if report.cancelled {
                                dlg.status.push_str(&i18n::t("cmp.cancelled_suffix"));
                            }
                            rerun = !dry_run;
                        }
                        Err(e) => {
                            dlg.status = i18n::tf("cmp.sync_failed", &[("error", &e)]);
                        }
                    }
                }
                if rerun {
                    // Refresh the diff so the dialog shows the new
                    // state; keep the apply report as the status
                    // until the fresh comparison lands.
                    let status = self.compare.as_ref().map(|d| d.status.clone());
                    self.compare_run();
                    if let (Some(dlg), Some(status)) = (&mut self.compare, status) {
                        if dlg.job.is_some() {
                            dlg.status = status;
                        }
                    }
                    self.reload();
                }
            }
        }
        true
    }

    fn compare_report_text(&self) -> String {
        let Some(dlg) = &self.compare else {
            return String::new();
        };
        let mut out = String::new();
        if let Some(report) = &dlg.report {
            out.push_str(&format!(
                "{} <> {}\n{}\n",
                report.left_root.display(),
                report.right_root.display(),
                report.summary_line()
            ));
            for entry in report.differences() {
                out.push_str(&format!(
                    "{}\t{}\t{}\n",
                    entry.status.label(),
                    entry.rel,
                    entry.reason
                ));
            }
            for group in &report.name_collisions {
                out.push_str(&format!(
                    "{}-collision\t{}\t{}\n",
                    group.kind.label(),
                    group.side,
                    group.paths.join(", ")
                ));
            }
            for failure in &report.failures {
                out.push_str(&format!(
                    "failure\t{}\t{}\t{}\n",
                    failure.side, failure.rel, failure.message
                ));
            }
        }
        if let Some(plan) = &dlg.plan {
            out.push_str(&format!("{}\n", plan.summary_line()));
            for action in &plan.actions {
                out.push_str(&format!(
                    "{}\t{}\t{}\n",
                    action.kind.label(),
                    action.rel,
                    action.reason
                ));
            }
        }
        out
    }

    pub(crate) fn compare_button_label(&self, id: &str) -> String {
        match id {
            "compare" => i18n::t("cmp.compare"),
            "dry" => i18n::t("cmp.dry_run"),
            "execute" => i18n::t("cmp.execute"),
            "copy" => i18n::t("cmp.copy_report"),
            "cancel" => i18n::t("common.cancel"),
            _ => i18n::t("common.close"),
        }
    }

    pub(crate) fn compare_action(&mut self, id: &str, window: &mut dyn Window) {
        match id {
            "compare" => self.compare_run(),
            "dry" => self.compare_apply(true),
            "execute" => self.compare_apply(false),
            "copy" => {
                let text = self.compare_report_text();
                if !text.is_empty() {
                    window.set_primary_text(text.clone());
                    window.set_clipboard_text(text);
                    if let Some(dlg) = &mut self.compare {
                        dlg.status = i18n::t("cmp.report_copied");
                    }
                }
            }
            "cancel" => {
                if let Some(job) = self.compare.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
            }
            "mode" => {
                if let Some(dlg) = &mut self.compare {
                    let idx = MODES.iter().position(|m| *m == dlg.mode).unwrap_or(0);
                    dlg.mode = MODES[(idx + 1) % MODES.len()];
                    dlg.replan();
                }
            }
            "hash" => {
                if let Some(dlg) = &mut self.compare {
                    dlg.hash = match dlg.hash {
                        FolderHashMode::Never => FolderHashMode::WhenSizeMatches,
                        FolderHashMode::WhenSizeMatches => FolderHashMode::Always,
                        FolderHashMode::Always => FolderHashMode::Never,
                    };
                }
            }
            _ => {
                // Close: cancel any worker first so it cannot
                // outlive the dialog unobserved.
                if let Some(job) = self.compare.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
                self.compare = None;
            }
        }
    }

    fn compare_act(&mut self, act: CmpAct, window: &mut dyn Window) {
        match act {
            CmpAct::LeftField => {
                if let Some(d) = &mut self.compare {
                    d.focus_right = false;
                }
            }
            CmpAct::RightField => {
                if let Some(d) = &mut self.compare {
                    d.focus_right = true;
                }
            }
            CmpAct::Swap => {
                if let Some(d) = &mut self.compare {
                    if d.busy() {
                        return;
                    }
                    let l = d.left.text().to_string();
                    let r = d.right.text().to_string();
                    d.left.set_text(r);
                    d.right.set_text(l);
                    if d.report.is_some() {
                        self.compare_run();
                    }
                }
            }
            CmpAct::Run => self.compare_run(),
            CmpAct::Mode(i) => {
                if let Some(d) = &mut self.compare {
                    d.mode = MODES[i];
                    d.replan();
                }
            }
            CmpAct::HashCycle => self.compare_action("hash", window),
            CmpAct::ToggleHidden => {
                if let Some(d) = &mut self.compare {
                    d.include_hidden = !d.include_hidden;
                }
            }
            CmpAct::ToggleSame => {
                if let Some(d) = &mut self.compare {
                    d.show_identical = !d.show_identical;
                    d.clamp();
                }
            }
            CmpAct::ToggleVerify => {
                if let Some(d) = &mut self.compare {
                    d.verify = !d.verify;
                }
            }
            CmpAct::DryRun => self.compare_apply(true),
            CmpAct::Execute => self.compare_apply(false),
            CmpAct::CopyReport => self.compare_action("copy", window),
            CmpAct::CancelJob => self.compare_action("cancel", window),
            CmpAct::Close => self.compare_action("close", window),
            CmpAct::Row(row) => {
                if let Some(d) = &mut self.compare {
                    let idx = d.scroll + row;
                    if idx < d.visible().len() {
                        d.selected = idx;
                    }
                }
            }
        }
    }

    pub(crate) fn compare_key(
        &mut self,
        key: Key,
        mods: Modifiers,
        window: &mut dyn Window,
    ) -> bool {
        if self.compare.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                let busy = self.compare.as_ref().is_some_and(|d| d.busy());
                if busy {
                    self.compare_action("cancel", window);
                } else {
                    self.compare = None;
                }
            }
            Key::Enter if mods.primary() => self.compare_apply(false),
            Key::Enter => self.compare_run(),
            Key::Tab => {
                if let Some(d) = &mut self.compare {
                    d.focus_right = !d.focus_right;
                }
            }
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End
                if mods.alt =>
            {
                if let Some(d) = &mut self.compare {
                    let count = d.visible().len();
                    if count > 0 {
                        d.selected = match key {
                            Key::Up => d.selected.saturating_sub(1),
                            Key::Down => (d.selected + 1).min(count - 1),
                            Key::PageUp => d.selected.saturating_sub(CMP_VISIBLE),
                            Key::PageDown => (d.selected + CMP_VISIBLE).min(count - 1),
                            Key::Home => 0,
                            _ => count - 1,
                        };
                        d.clamp();
                    }
                }
            }
            _ => {
                if let Some(d) = &mut self.compare {
                    if !d.busy() {
                        let field = if d.focus_right {
                            &mut d.right
                        } else {
                            &mut d.left
                        };
                        Self::edit_field_key(field, key, mods);
                    }
                }
            }
        }
        true
    }

    pub(crate) fn compare_text(&mut self, s: &str) -> bool {
        let Some(d) = &mut self.compare else {
            return false;
        };
        if d.busy() {
            return true;
        }
        if d.focus_right {
            d.right.insert(s);
        } else {
            d.left.insert(s);
        }
        true
    }

    pub(crate) fn compare_wheel(&mut self, delta_y: f32) -> bool {
        let Some(d) = &mut self.compare else {
            return false;
        };
        let count = d.visible().len();
        let max = count.saturating_sub(CMP_VISIBLE);
        let step = if delta_y > 0.0 { 1 } else { -1isize };
        d.scroll = (d.scroll as isize + step).clamp(0, max as isize) as usize;
        true
    }

    pub(crate) fn compare_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        let Some(dlg) = &self.compare else {
            return false;
        };
        let (_, acts) = compare_layout(dlg, w, h);
        let pt = Point::new(x, y);
        for (act, rect) in acts {
            if rect.contains(pt) {
                self.compare_act(act, window);
                return true;
            }
        }
        true
    }

    fn plan_summary(&self) -> String {
        let Some(dlg) = &self.compare else {
            return String::new();
        };
        match &dlg.plan {
            None => i18n::t("cmp.press_compare"),
            Some(plan) => i18n::tf(
                "cmp.plan2",
                &[
                    ("copy", &i18n::fmt_int(plan.summary.copies as i64)),
                    ("bytes", &i18n::fmt_size(plan.summary.copy_bytes)),
                    ("delete", &i18n::fmt_int(plan.summary.deletes as i64)),
                    ("conflicts", &i18n::fmt_int(plan.summary.conflicts as i64)),
                    ("skips", &i18n::fmt_int(plan.summary.skips as i64)),
                ],
            ),
        }
    }

    pub(crate) fn draw_compare(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.compare else { return };
        let t = &self.theme;
        let r = draw_modal_frame(
            self,
            p,
            text,
            w,
            h,
            &i18n::t("cmp.title"),
            &i18n::t("cmp.subtitle"),
        );
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        let field_w = (cw - 160.0) / 2.0;
        self.draw_field(
            p,
            text,
            Rect::new(cx, r.top() + 96.0, field_w, 36.0),
            &dlg.left,
            !dlg.focus_right,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + field_w + 8.0, r.top() + 96.0, 40.0, 36.0),
            "<->",
            false,
            !dlg.busy(),
        );
        self.draw_field(
            p,
            text,
            Rect::new(cx + field_w + 56.0, r.top() + 96.0, field_w, 36.0),
            &dlg.right,
            dlg.focus_right,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(r.right() - 24.0 - 96.0, r.top() + 96.0, 96.0, 36.0),
            &i18n::t("cmp.compare"),
            true,
            !dlg.busy(),
        );
        text.draw(
            p,
            &i18n::t("cmp.left"),
            cx,
            r.top() + 88.0,
            11.0,
            t.text_muted,
        );
        text.draw(
            p,
            &i18n::t("cmp.right"),
            cx + field_w + 56.0,
            r.top() + 88.0,
            11.0,
            t.text_muted,
        );
        let seg_w = (cw - 32.0) / 5.0;
        for (i, mode) in MODES.iter().enumerate() {
            draw_segment(
                self,
                p,
                text,
                Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 144.0, seg_w, 34.0),
                &mode_label(*mode),
                dlg.mode == *mode,
            );
        }
        let y2 = r.top() + 190.0;
        draw_button(
            self,
            p,
            text,
            Rect::new(cx, y2, 250.0, 34.0),
            &format!("{}: {}", i18n::t("cmp.hash_label"), hash_label(dlg.hash)),
            false,
            !dlg.busy(),
        );
        draw_checkbox(
            self,
            p,
            text,
            cx + 262.0,
            y2 + 17.0,
            dlg.include_hidden,
            &i18n::t("cmp.include_hidden"),
        );
        draw_checkbox(
            self,
            p,
            text,
            cx + 444.0,
            y2 + 17.0,
            dlg.show_identical,
            &i18n::t("cmp.show_identical"),
        );
        draw_checkbox(
            self,
            p,
            text,
            cx + 646.0,
            y2 + 17.0,
            dlg.verify,
            &i18n::t("cmp.verify_copies"),
        );
        // Diff list with selection.
        let list_top = r.top() + 238.0;
        let visible = dlg.visible();
        if dlg.report.is_some() && visible.is_empty() {
            text.draw(
                p,
                &text.fit(&i18n::t("cmp.no_differences"), 13.5, cw),
                cx,
                list_top + 22.0,
                13.5,
                t.text_muted,
            );
        }
        // Planned action per rel for the row badge.
        let action_of = |rel: &str| {
            dlg.plan
                .as_ref()
                .and_then(|plan| plan.actions.iter().find(|a| a.rel == rel))
                .map(|a| a.kind)
        };
        for (row, entry) in visible
            .iter()
            .skip(dlg.scroll)
            .take(CMP_VISIBLE)
            .enumerate()
        {
            let y = list_top + row as f32 * 30.0;
            let idx = dlg.scroll + row;
            if idx == dlg.selected {
                p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.surface_selected);
            } else if row % 2 == 0 {
                p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.background);
            }
            let (symbol, color) = match entry.status {
                FolderCompareStatus::OnlyLeft => (i18n::t("cmp.only_left"), t.accent),
                FolderCompareStatus::OnlyRight => (i18n::t("cmp.only_right"), t.accent),
                FolderCompareStatus::Different => (i18n::t("cmp.changed"), t.danger),
                FolderCompareStatus::TypeConflict => (i18n::t("cmp.type_conflict"), t.danger),
                FolderCompareStatus::Identical => (i18n::t("cmp.same"), t.text_muted),
            };
            text.draw(
                p,
                &text.fit(&symbol, 12.5, 118.0),
                cx + 10.0,
                y + 19.0,
                12.5,
                color,
            );
            let suffix = match entry.left.as_ref().or(entry.right.as_ref()).map(|i| i.kind) {
                Some(crabby_core::folder_compare::FolderCompareKind::Directory) => "/",
                Some(crabby_core::folder_compare::FolderCompareKind::Symlink) => " @",
                _ => "",
            };
            let name = format!("{}{}", entry.rel, suffix);
            text.draw(
                p,
                &text.fit(&name, 13.0, (cw - 420.0).max(40.0)),
                cx + 130.0,
                y + 19.0,
                13.0,
                t.text,
            );
            if let Some(kind) = action_of(&entry.rel) {
                let badge = i18n::t(match kind {
                    FolderSyncActionKind::CopyLeftToRight => "cmp.act_copy_lr",
                    FolderSyncActionKind::CopyRightToLeft => "cmp.act_copy_rl",
                    FolderSyncActionKind::DeleteRight | FolderSyncActionKind::DeleteLeft => {
                        "cmp.act_delete"
                    }
                    FolderSyncActionKind::Conflict => "cmp.act_conflict",
                    FolderSyncActionKind::Skip => "cmp.act_skip",
                });
                text.draw(
                    p,
                    &text.fit(&badge, 12.0, 110.0),
                    r.right() - 24.0 - 250.0,
                    y + 19.0,
                    12.0,
                    if kind == FolderSyncActionKind::Conflict {
                        t.danger
                    } else {
                        t.text_muted
                    },
                );
            }
            let sizes = format!(
                "{}  |  {}",
                entry
                    .left
                    .as_ref()
                    .map(|i| i18n::fmt_size(i.size))
                    .unwrap_or_else(|| "-".into()),
                entry
                    .right
                    .as_ref()
                    .map(|i| i18n::fmt_size(i.size))
                    .unwrap_or_else(|| "-".into())
            );
            let sw = text.width(&sizes, 12.0);
            text.draw(
                p,
                &sizes,
                r.right() - 34.0 - sw,
                y + 19.0,
                12.0,
                t.text_muted,
            );
        }
        // Footer: hint, status/plan, buttons.
        let fy = r.bottom() - 60.0;
        text.draw(
            p,
            &text.fit(&i18n::t("cmp.hint"), 11.5, cw),
            cx,
            fy - 34.0,
            11.5,
            t.text_muted,
        );
        let status = if let Some(job) = &dlg.job {
            if job.applying {
                i18n::tf(
                    "cmp.running_progress",
                    &[
                        (
                            "done",
                            &i18n::fmt_int(job.done.load(Ordering::SeqCst) as i64),
                        ),
                        (
                            "total",
                            &i18n::fmt_int(job.total.load(Ordering::SeqCst) as i64),
                        ),
                    ],
                )
            } else {
                dlg.status.clone()
            }
        } else {
            dlg.status.clone()
        };
        text.draw(
            p,
            &text.fit(&status, 12.5, cw),
            cx,
            fy - 16.0,
            12.5,
            if dlg.confirm_delete {
                t.danger
            } else {
                t.text_muted
            },
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx, fy, 100.0, 36.0),
            &i18n::t("common.close"),
            false,
            true,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 112.0, fy, 130.0, 36.0),
            &i18n::t("cmp.copy_report"),
            false,
            dlg.report.is_some(),
        );
        let plan = self.plan_summary();
        text.draw(
            p,
            &text.fit(&plan, 13.0, cw),
            cx,
            list_top + CMP_VISIBLE as f32 * 30.0 + 24.0,
            13.0,
            t.text,
        );
        if dlg.busy() {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
                &i18n::t("common.cancel"),
                true,
                true,
            );
        } else {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 330.0, fy, 130.0, 36.0),
                &i18n::t("cmp.dry_run"),
                false,
                dlg.plan.is_some(),
            );
            let exec_w = if dlg.confirm_delete { 220.0 } else { 180.0 };
            let exec_rect = Rect::new(r.right() - 24.0 - exec_w, fy, exec_w, 36.0);
            if dlg.confirm_delete {
                p.rounded_rect(exec_rect, 6.0, t.danger);
                let label = i18n::t("cmp.yes_delete");
                let tw = text.width(&label, 13.5);
                text.draw(
                    p,
                    &label,
                    exec_rect.left() + (exec_w - tw) / 2.0,
                    fy + 23.0,
                    13.5,
                    t.danger_text,
                );
            } else {
                draw_button(
                    self,
                    p,
                    text,
                    exec_rect,
                    &i18n::t("cmp.execute"),
                    true,
                    dlg.plan.is_some(),
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Filename portability audit
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NaFilter {
    All,
    Fixable,
    Unfixable,
}

pub(crate) struct NameAuditDlg {
    pub root: PathBuf,
    pub audit: Option<crabby_core::NameAudit>,
    pub filter: NaFilter,
    pub selected: usize,
    pub scroll: usize,
    pub status: String,
    /// Two-step guard: armed target count for fix-all.
    pub confirm_fix_all: bool,
    pub job: Option<(
        std::sync::mpsc::Receiver<crabby_core::NameAudit>,
        Arc<AtomicBool>,
    )>,
}

impl NameAuditDlg {
    /// One row per problem path (a name can carry several
    /// issues; the row joins their kinds).
    pub(crate) fn rows(&self) -> Vec<NaRow> {
        let Some(audit) = &self.audit else {
            return Vec::new();
        };
        let mut rows: Vec<NaRow> = Vec::new();
        for issue in &audit.issues {
            match rows.iter_mut().find(|r| r.path == issue.path) {
                Some(row) => {
                    row.tags.push(issue.kind.tag());
                    if row.suggestion.is_none() {
                        row.suggestion = issue.suggestion.clone();
                    }
                }
                None => rows.push(NaRow {
                    path: issue.path.clone(),
                    name: issue.name.clone(),
                    tags: vec![issue.kind.tag()],
                    suggestion: issue.suggestion.clone(),
                }),
            }
        }
        rows.retain(|row| match self.filter {
            NaFilter::All => true,
            NaFilter::Fixable => row.suggestion.is_some(),
            NaFilter::Unfixable => row.suggestion.is_none(),
        });
        rows
    }
    pub(crate) fn clamp(&mut self) {
        let count = self.rows().len();
        if count == 0 {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(count - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + NA_VISIBLE {
            self.scroll = self.selected + 1 - NA_VISIBLE;
        }
    }
    fn busy(&self) -> bool {
        self.job.is_some()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NaRow {
    pub path: PathBuf,
    pub name: String,
    pub tags: Vec<&'static str>,
    pub suggestion: Option<String>,
}

fn na_tag_label(tag: &str) -> String {
    i18n::t(match tag {
        "reserved-device" => "na.tag_reserved",
        "invalid-char" => "na.tag_invalid",
        "control-char" => "na.tag_control",
        "trailing-dot-or-space" => "na.tag_trailing",
        "leading-space" => "na.tag_leading",
        "empty-stem" => "na.tag_empty_stem",
        "component-too-long" => "na.tag_too_long",
        "path-too-long" => "na.tag_path_long",
        "non-utf8-name" => "na.tag_non_utf8",
        "normalization-collision" => "na.tag_normalization",
        _ => "na.tag_collision",
    })
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum NaAct {
    Filter(NaFilter),
    Row(usize),
    Fix,
    FixAll,
    Rescan,
    CopyReport,
    CancelJob,
    Close,
}

fn na_layout(dlg: &NameAuditDlg, w: f32, h: f32) -> (Rect, Vec<(NaAct, Rect)>) {
    let r = modal_rect(w, h);
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    let mut acts = Vec::new();
    let seg_w = 180.0;
    for (i, filter) in [NaFilter::All, NaFilter::Fixable, NaFilter::Unfixable]
        .iter()
        .enumerate()
    {
        acts.push((
            NaAct::Filter(*filter),
            Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
        ));
    }
    let list_top = r.top() + 148.0;
    for row in 0..NA_VISIBLE {
        acts.push((
            NaAct::Row(row),
            Rect::new(cx, list_top + row as f32 * 30.0, cw, 28.0),
        ));
    }
    let fy = r.bottom() - 60.0;
    acts.push((NaAct::Close, Rect::new(cx, fy, 100.0, 36.0)));
    acts.push((NaAct::CopyReport, Rect::new(cx + 112.0, fy, 130.0, 36.0)));
    acts.push((NaAct::Rescan, Rect::new(cx + 254.0, fy, 110.0, 36.0)));
    if dlg.busy() {
        acts.push((
            NaAct::CancelJob,
            Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
        ));
    } else {
        acts.push((
            NaAct::Fix,
            Rect::new(r.right() - 24.0 - 360.0, fy, 160.0, 36.0),
        ));
        let all_w = if dlg.confirm_fix_all { 220.0 } else { 180.0 };
        acts.push((
            NaAct::FixAll,
            Rect::new(r.right() - 24.0 - all_w, fy, all_w, 36.0),
        ));
    }
    (r, acts)
}

impl App {
    pub(crate) fn open_name_audit(&mut self) {
        let root = self.tab_ref().current.clone();
        self.name_audit = Some(NameAuditDlg {
            root,
            audit: None,
            filter: NaFilter::All,
            selected: 0,
            scroll: 0,
            status: String::new(),
            confirm_fix_all: false,
            job: None,
        });
        self.focus = Focus::None;
        self.name_audit_scan();
    }

    fn name_audit_scan(&mut self) {
        let Some(dlg) = &mut self.name_audit else {
            return;
        };
        if dlg.busy() {
            return;
        }
        let root = dlg.root.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        std::thread::spawn(move || {
            let audit = crabby_core::audit_tree(
                &root,
                crabby_core::NameAuditOptions {
                    max_entries: 100_000,
                    ..Default::default()
                },
                &worker_cancel,
            );
            let _ = tx.send(audit);
        });
        dlg.job = Some((rx, cancel));
        dlg.confirm_fix_all = false;
        dlg.status = i18n::t("na.scanning");
    }

    pub(crate) fn poll_name_audit(&mut self) -> bool {
        let msg = match self.name_audit.as_mut().and_then(|d| d.job.as_ref()) {
            Some((rx, _)) => match rx.try_recv() {
                Ok(audit) => Some(audit),
                Err(std::sync::mpsc::TryRecvError::Empty) => return false,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(dlg) = &mut self.name_audit {
                        dlg.job = None;
                        dlg.status = i18n::t("cmp.worker_lost");
                    }
                    return true;
                }
            },
            None => None,
        };
        let Some(audit) = msg else { return false };
        if let Some(dlg) = &mut self.name_audit {
            dlg.job = None;
            let rows = {
                dlg.audit = Some(audit);
                dlg.rows()
            };
            let audit = dlg.audit.as_ref().expect("just set");
            let fixable = rows.iter().filter(|r| r.suggestion.is_some()).count();
            dlg.status = if audit.is_clean() {
                i18n::tf(
                    "na.clean",
                    &[("scanned", &i18n::fmt_int(audit.scanned as i64))],
                )
            } else {
                let mut status = i18n::tf(
                    "na.status",
                    &[
                        ("scanned", &i18n::fmt_int(audit.scanned as i64)),
                        ("issues", &i18n::fmt_int(rows.len() as i64)),
                        ("fixable", &i18n::fmt_int(fixable as i64)),
                    ],
                );
                if audit.truncated {
                    status.push_str(&i18n::t("cmp.truncated_suffix"));
                }
                status
            };
            dlg.selected = 0;
            dlg.scroll = 0;
            dlg.clamp();
        }
        true
    }

    /// Rename the given rows to their suggestions. Each target is
    /// re-validated against the live folder: source must still
    /// exist with that exact name, destination must be free
    /// (exact, Windows- and normalization-equivalence),
    /// suggestion must itself audit clean. Failures are counted, never overwritten.
    /// Successful renames become one RenameBatch undo step.
    fn name_audit_fix_rows(&mut self, rows: Vec<NaRow>) {
        let mut done: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut failed = 0usize;
        for row in rows {
            let Some(suggestion) = &row.suggestion else {
                failed += 1;
                continue;
            };
            let Some(parent) = row.path.parent().map(|p| p.to_path_buf()) else {
                failed += 1;
                continue;
            };
            let dest = parent.join(suggestion);
            // Siblings stay raw: only the exact source name is
            // exempt. A distinct non-UTF-8 sibling that merely
            // lossy-decodes to the same display text as the row
            // must not be exempted, and non-UTF-8 siblings take
            // no part in the equivalence keys (the exact
            // destination-exists check below covers them).
            let source_name = row.path.file_name().map(|n| n.to_os_string());
            let siblings: Vec<String> = std::fs::read_dir(&parent)
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .map(|e| e.file_name())
                        .filter(|name| Some(name) != source_name.as_ref())
                        .filter_map(|name| name.to_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            // Both equivalences: a destination that only differs
            // from a sibling by normalization is taken on APFS
            // even though the Windows key keeps it apart.
            let collides = siblings
                .iter()
                .any(|name| crabby_core::names_collide(name, suggestion));
            if row.path.symlink_metadata().is_err()
                || dest.symlink_metadata().is_ok()
                || collides
                || !crabby_core::audit_name(suggestion).is_empty()
                || std::fs::rename(&row.path, &dest).is_err()
            {
                failed += 1;
                continue;
            }
            done.push((row.path.clone(), dest));
        }
        let fixed = done.len();
        if !done.is_empty() {
            self.push_undo(ops::UndoAction::RenameBatch { renames: done });
        }
        if let Some(dlg) = &mut self.name_audit {
            dlg.confirm_fix_all = false;
            dlg.status = i18n::tf(
                "na.fixed",
                &[
                    ("count", &i18n::fmt_int(fixed as i64)),
                    ("failed", &i18n::fmt_int(failed as i64)),
                ],
            );
        }
        if fixed > 0 {
            self.reload();
            // Rescan so rows reflect the new names; keep the
            // fixed/failed report until the scan lands.
            let status = self.name_audit.as_ref().map(|d| d.status.clone());
            self.name_audit_scan();
            if let (Some(dlg), Some(status)) = (&mut self.name_audit, status) {
                if dlg.job.is_some() {
                    dlg.status = status;
                }
            }
        }
    }

    pub(crate) fn name_audit_button_label(&self, id: &str) -> String {
        match id {
            "fix" => i18n::t("na.fix_selected"),
            "fixall" => i18n::t("na.fix_all"),
            "rescan" => i18n::t("na.rescan"),
            "copy" => i18n::t("cmp.copy_report"),
            "cancel" => i18n::t("common.cancel"),
            _ => i18n::t("common.close"),
        }
    }

    pub(crate) fn name_audit_action(&mut self, id: &str, window: &mut dyn Window) {
        match id {
            "fix" => {
                let row = self.name_audit.as_ref().and_then(|d| {
                    let rows = d.rows();
                    rows.get(d.selected).cloned()
                });
                match row {
                    Some(row) if row.suggestion.is_some() => self.name_audit_fix_rows(vec![row]),
                    _ => {
                        if let Some(dlg) = &mut self.name_audit {
                            dlg.status = i18n::t("na.no_suggestion");
                        }
                    }
                }
            }
            "fixall" => {
                let rows: Vec<NaRow> = self
                    .name_audit
                    .as_ref()
                    .map(|d| {
                        d.rows()
                            .into_iter()
                            .filter(|r| r.suggestion.is_some())
                            .collect()
                    })
                    .unwrap_or_default();
                if rows.is_empty() {
                    if let Some(dlg) = &mut self.name_audit {
                        dlg.status = i18n::t("na.no_suggestion");
                    }
                    return;
                }
                let armed = self.name_audit.as_ref().is_some_and(|d| d.confirm_fix_all);
                if !armed {
                    if let Some(dlg) = &mut self.name_audit {
                        dlg.confirm_fix_all = true;
                        dlg.status = i18n::tf(
                            "na.confirm_fix",
                            &[("count", &i18n::fmt_int(rows.len() as i64))],
                        );
                    }
                    return;
                }
                self.name_audit_fix_rows(rows);
            }
            "rescan" => self.name_audit_scan(),
            "copy" => {
                let text = self.name_audit_report_text();
                if !text.is_empty() {
                    window.set_primary_text(text.clone());
                    window.set_clipboard_text(text);
                    if let Some(dlg) = &mut self.name_audit {
                        dlg.status = i18n::t("cmp.report_copied");
                    }
                }
            }
            "cancel" => {
                if let Some((_, cancel)) = self.name_audit.as_ref().and_then(|d| d.job.as_ref()) {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
            "filter" => {
                if let Some(dlg) = &mut self.name_audit {
                    dlg.filter = match dlg.filter {
                        NaFilter::All => NaFilter::Fixable,
                        NaFilter::Fixable => NaFilter::Unfixable,
                        NaFilter::Unfixable => NaFilter::All,
                    };
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.clamp();
                }
            }
            _ => {
                if let Some((_, cancel)) = self.name_audit.as_ref().and_then(|d| d.job.as_ref()) {
                    cancel.store(true, Ordering::SeqCst);
                }
                self.name_audit = None;
            }
        }
    }

    fn name_audit_report_text(&self) -> String {
        let Some(dlg) = &self.name_audit else {
            return String::new();
        };
        let mut out = format!("{}\n", dlg.root.display());
        if let Some(audit) = &dlg.audit {
            out.push_str(&format!(
                "scanned {} truncated {}\n",
                audit.scanned, audit.truncated
            ));
            for issue in &audit.issues {
                out.push_str(&format!(
                    "{}\t{}\t{}{}\n",
                    issue.kind.tag(),
                    issue.path.display(),
                    issue.kind.label(),
                    issue
                        .suggestion
                        .as_ref()
                        .map(|s| format!("\t-> {s}"))
                        .unwrap_or_default()
                ));
            }
        }
        out
    }

    pub(crate) fn name_audit_key(
        &mut self,
        key: Key,
        _mods: Modifiers,
        window: &mut dyn Window,
    ) -> bool {
        if self.name_audit.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                let busy = self.name_audit.as_ref().is_some_and(|d| d.busy());
                if busy {
                    self.name_audit_action("cancel", window);
                } else {
                    self.name_audit = None;
                }
            }
            Key::Enter => self.name_audit_action("fix", window),
            Key::Tab => self.name_audit_action("filter", window),
            Key::Char('f' | 'F') => self.name_audit_action("fixall", window),
            Key::Char('r' | 'R') => self.name_audit_action("rescan", window),
            Key::Char('c' | 'C') => self.name_audit_action("copy", window),
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                if let Some(d) = &mut self.name_audit {
                    let count = d.rows().len();
                    if count > 0 {
                        d.selected = match key {
                            Key::Up => d.selected.saturating_sub(1),
                            Key::Down => (d.selected + 1).min(count - 1),
                            Key::PageUp => d.selected.saturating_sub(NA_VISIBLE),
                            Key::PageDown => (d.selected + NA_VISIBLE).min(count - 1),
                            Key::Home => 0,
                            _ => count - 1,
                        };
                        d.clamp();
                    }
                }
            }
            _ => {}
        }
        true
    }

    pub(crate) fn name_audit_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        let Some(dlg) = &self.name_audit else {
            return false;
        };
        let (_, acts) = na_layout(dlg, w, h);
        let pt = Point::new(x, y);
        for (act, rect) in acts {
            if rect.contains(pt) {
                match act {
                    NaAct::Filter(filter) => {
                        if let Some(d) = &mut self.name_audit {
                            d.filter = filter;
                            d.selected = 0;
                            d.scroll = 0;
                            d.clamp();
                        }
                    }
                    NaAct::Row(row) => {
                        if let Some(d) = &mut self.name_audit {
                            let idx = d.scroll + row;
                            if idx < d.rows().len() {
                                d.selected = idx;
                            }
                        }
                    }
                    NaAct::Fix => self.name_audit_action("fix", window),
                    NaAct::FixAll => self.name_audit_action("fixall", window),
                    NaAct::Rescan => self.name_audit_action("rescan", window),
                    NaAct::CopyReport => self.name_audit_action("copy", window),
                    NaAct::CancelJob => self.name_audit_action("cancel", window),
                    NaAct::Close => self.name_audit_action("close", window),
                }
                return true;
            }
        }
        true
    }

    pub(crate) fn name_audit_wheel(&mut self, delta_y: f32) -> bool {
        let Some(d) = &mut self.name_audit else {
            return false;
        };
        let max = d.rows().len().saturating_sub(NA_VISIBLE);
        let step = if delta_y > 0.0 { 1 } else { -1isize };
        d.scroll = (d.scroll as isize + step).clamp(0, max as isize) as usize;
        true
    }

    pub(crate) fn draw_name_audit(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.name_audit else { return };
        let t = &self.theme;
        let r = draw_modal_frame(
            self,
            p,
            text,
            w,
            h,
            &i18n::t("na.title"),
            &i18n::t("na.subtitle"),
        );
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        let seg_w = 180.0;
        for (i, (filter, label)) in [
            (NaFilter::All, "na.filter_all"),
            (NaFilter::Fixable, "na.filter_fixable"),
            (NaFilter::Unfixable, "na.filter_unfixable"),
        ]
        .iter()
        .enumerate()
        {
            draw_segment(
                self,
                p,
                text,
                Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
                &i18n::t(label),
                dlg.filter == *filter,
            );
        }
        text.draw(
            p,
            &text.fit(&dlg.root.display().to_string(), 12.0, cw - 580.0),
            cx + 572.0,
            r.top() + 118.0,
            12.0,
            t.text_muted,
        );
        let list_top = r.top() + 148.0;
        let rows = dlg.rows();
        if dlg.audit.is_some() && rows.is_empty() {
            text.draw(
                p,
                &text.fit(&i18n::t("na.no_rows"), 13.5, cw),
                cx,
                list_top + 22.0,
                13.5,
                t.text_muted,
            );
        }
        for (row_i, row) in rows.iter().skip(dlg.scroll).take(NA_VISIBLE).enumerate() {
            let y = list_top + row_i as f32 * 30.0;
            let idx = dlg.scroll + row_i;
            if idx == dlg.selected {
                p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.surface_selected);
            } else if row_i % 2 == 0 {
                p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.background);
            }
            let rel = row
                .path
                .strip_prefix(&dlg.root)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| row.name.clone());
            text.draw(
                p,
                &text.fit(&rel, 13.0, 300.0),
                cx + 10.0,
                y + 19.0,
                13.0,
                t.text,
            );
            let tags = row
                .tags
                .iter()
                .map(|tag| na_tag_label(tag))
                .collect::<Vec<_>>()
                .join(", ");
            text.draw(
                p,
                &text.fit(&tags, 12.0, 260.0),
                cx + 322.0,
                y + 19.0,
                12.0,
                t.danger,
            );
            let suggestion = match &row.suggestion {
                Some(s) => format!("-> {s}"),
                None => i18n::t("na.no_suggestion"),
            };
            text.draw(
                p,
                &text.fit(&suggestion, 12.5, (cw - 600.0).max(40.0)),
                cx + 594.0,
                y + 19.0,
                12.5,
                if row.suggestion.is_some() {
                    t.accent
                } else {
                    t.text_muted
                },
            );
        }
        let fy = r.bottom() - 60.0;
        text.draw(
            p,
            &text.fit(&i18n::t("na.hint"), 11.5, cw),
            cx,
            fy - 34.0,
            11.5,
            t.text_muted,
        );
        text.draw(
            p,
            &text.fit(&dlg.status, 12.5, cw),
            cx,
            fy - 16.0,
            12.5,
            if dlg.confirm_fix_all {
                t.danger
            } else {
                t.text_muted
            },
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx, fy, 100.0, 36.0),
            &i18n::t("common.close"),
            false,
            true,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 112.0, fy, 130.0, 36.0),
            &i18n::t("cmp.copy_report"),
            false,
            dlg.audit.is_some(),
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 254.0, fy, 110.0, 36.0),
            &i18n::t("na.rescan"),
            false,
            !dlg.busy(),
        );
        if dlg.busy() {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
                &i18n::t("common.cancel"),
                true,
                true,
            );
        } else {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 360.0, fy, 160.0, 36.0),
                &i18n::t("na.fix_selected"),
                false,
                dlg.audit.is_some(),
            );
            let all_w = if dlg.confirm_fix_all { 220.0 } else { 180.0 };
            let all_rect = Rect::new(r.right() - 24.0 - all_w, fy, all_w, 36.0);
            if dlg.confirm_fix_all {
                p.rounded_rect(all_rect, 6.0, t.danger);
                let label = i18n::t("na.yes_fix_all");
                let tw = text.width(&label, 13.5);
                text.draw(
                    p,
                    &label,
                    all_rect.left() + (all_w - tw) / 2.0,
                    fy + 23.0,
                    13.5,
                    t.danger_text,
                );
            } else {
                draw_button(
                    self,
                    p,
                    text,
                    all_rect,
                    &i18n::t("na.fix_all"),
                    true,
                    dlg.audit.is_some(),
                );
            }
        }
    }
}

/// A11y geometry: exact rects from the same layout the draw and
/// click paths use.
impl App {
    pub(crate) fn cmp_modal_rect(w: f32, h: f32) -> Rect {
        modal_rect(w, h)
    }
    pub(crate) fn cmp_row_rect(w: f32, h: f32, visible: usize) -> Rect {
        let r = modal_rect(w, h);
        Rect::new(
            r.left() + 24.0,
            r.top() + 238.0 + visible as f32 * 30.0,
            r.width() - 48.0,
            28.0,
        )
    }
    pub(crate) fn cmp_button_rect(&self, w: f32, h: f32, id: &str) -> Rect {
        let fallback = modal_rect(w, h);
        let Some(dlg) = &self.compare else {
            return fallback;
        };
        let (_, acts) = compare_layout(dlg, w, h);
        let want = match id {
            "compare" => CmpAct::Run,
            "dry" => CmpAct::DryRun,
            "execute" => CmpAct::Execute,
            "copy" => CmpAct::CopyReport,
            "cancel" => CmpAct::CancelJob,
            "mode" => CmpAct::Mode(0),
            "hash" => CmpAct::HashCycle,
            _ => CmpAct::Close,
        };
        acts.iter()
            .find(|(act, _)| *act == want)
            .map(|(_, rect)| *rect)
            .unwrap_or(fallback)
    }
    pub(crate) fn na_row_rect(w: f32, h: f32, visible: usize) -> Rect {
        let r = modal_rect(w, h);
        Rect::new(
            r.left() + 24.0,
            r.top() + 148.0 + visible as f32 * 30.0,
            r.width() - 48.0,
            28.0,
        )
    }
    pub(crate) fn na_button_rect(&self, w: f32, h: f32, id: &str) -> Rect {
        let fallback = modal_rect(w, h);
        let Some(dlg) = &self.name_audit else {
            return fallback;
        };
        let (_, acts) = na_layout(dlg, w, h);
        let want = match id {
            "fix" => NaAct::Fix,
            "fixall" => NaAct::FixAll,
            "rescan" => NaAct::Rescan,
            "copy" => NaAct::CopyReport,
            "cancel" => NaAct::CancelJob,
            "filter" => NaAct::Filter(NaFilter::All),
            _ => NaAct::Close,
        };
        acts.iter()
            .find(|(act, _)| *act == want)
            .map(|(_, rect)| *rect)
            .unwrap_or(fallback)
    }
    pub(crate) fn cmp_mode_label(&self) -> String {
        self.compare
            .as_ref()
            .map(|d| mode_label(d.mode))
            .unwrap_or_default()
    }
    pub(crate) fn cmp_hash_label(&self) -> String {
        self.compare
            .as_ref()
            .map(|d| hash_label(d.hash))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeWindow {
        clipboard: String,
    }
    impl Window for FakeWindow {
        fn next_event(&mut self, _timeout: std::time::Duration) -> Option<Event> {
            None
        }
        fn present(&mut self, _fb: &[u32], _w: u32, _h: u32) {}
        fn set_title(&mut self, _title: &str) {}
        fn size(&self) -> (u32, u32) {
            (1280, 820)
        }
        fn set_clipboard_text(&mut self, text: String) {
            self.clipboard = text;
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-compare-depth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn wait_compare(app: &mut App) {
        for _ in 0..500 {
            app.poll_compare();
            if app.compare.as_ref().is_some_and(|d| d.job.is_none()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("compare worker did not finish");
    }

    fn wait_audit(app: &mut App) {
        for _ in 0..500 {
            app.poll_compare();
            if app.name_audit.as_ref().is_some_and(|d| d.job.is_none()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("name audit worker did not finish");
    }

    #[test]
    fn compare_dialog_worker_modes_dry_run_and_execute() {
        let base = temp_dir("cmp");
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();
        std::fs::write(left.join("same.txt"), b"same").unwrap();
        std::fs::write(right.join("same.txt"), b"same").unwrap();
        std::fs::write(left.join("new.txt"), b"new").unwrap();
        std::fs::write(right.join("extra.txt"), b"extra").unwrap();
        std::fs::write(left.join("changed.txt"), b"left version").unwrap();
        std::fs::write(right.join("changed.txt"), b"right").unwrap();

        let mut app = App::new();
        app.navigate(left.clone());
        app.wait_for_load(std::time::Duration::from_secs(5));
        std::env::set_var(
            "CRABBY_COMPARE",
            format!("{}|{}", left.display(), right.display()),
        );
        app.open_compare();
        std::env::remove_var("CRABBY_COMPARE");
        app.compare_run();
        wait_compare(&mut app);
        let dlg = app.compare.as_ref().unwrap();
        let report = dlg.report.as_ref().expect("report");
        assert_eq!(report.summary.only_left, 1);
        assert_eq!(report.summary.only_right, 1);
        assert_eq!(report.summary.different, 1);
        // Default update L->R: copies new+changed, never deletes.
        let plan = dlg.plan.as_ref().unwrap();
        assert_eq!(plan.summary.deletes, 0);
        assert!(plan.summary.copies >= 2);

        // Dry run writes nothing.
        app.compare_apply(true);
        wait_compare(&mut app);
        assert!(!right.join("new.txt").exists());

        // Mirror mode plans the delete; execute needs confirm.
        if let Some(dlg) = &mut app.compare {
            dlg.mode = FolderSyncMode::MirrorLeftToRight;
            dlg.replan();
        }
        assert_eq!(
            app.compare
                .as_ref()
                .unwrap()
                .plan
                .as_ref()
                .unwrap()
                .summary
                .deletes,
            1
        );
        app.compare_apply(false);
        assert!(app.compare.as_ref().unwrap().confirm_delete);
        assert!(right.join("extra.txt").exists());
        app.compare_apply(false);
        wait_compare(&mut app);
        // Apply triggers a refresh compare; wait for it too.
        wait_compare(&mut app);
        assert!(right.join("new.txt").exists());
        assert!(!right.join("extra.txt").exists());
        assert_eq!(
            std::fs::read(right.join("changed.txt")).unwrap(),
            b"left version"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn name_audit_dialog_fix_all_is_one_undo_step() {
        let base = temp_dir("na");
        // Names Windows itself cannot hold (colon = ADS syntax,
        // trailing dot/space stripped on create) only exist on
        // Unix; on Windows use flagged-but-creatable names.
        #[cfg(not(windows))]
        let bad_names = ["CON.txt", "bad:name.txt", "trailing. "];
        #[cfg(windows)]
        let bad_names = ["COM\u{00b9}.txt", " leading.txt", ".empty.txt"];
        for name in bad_names {
            std::fs::write(base.join(name), b"x").unwrap();
        }
        std::fs::write(base.join("fine.txt"), b"x").unwrap();
        let mut app = App::new();
        app.navigate(base.clone());
        app.wait_for_load(std::time::Duration::from_secs(5));
        app.open_name_audit();
        wait_audit(&mut app);
        let rows = app.name_audit.as_ref().unwrap().rows();
        assert_eq!(rows.len(), 3, "rows: {rows:?}");
        assert!(rows.iter().all(|r| r.suggestion.is_some()));
        let mut window = FakeWindow {
            clipboard: String::new(),
        };
        // First fix-all arms confirmation, second executes.
        app.name_audit_action("fixall", &mut window);
        assert!(app.name_audit.as_ref().unwrap().confirm_fix_all);
        assert!(base.join(bad_names[0]).exists());
        app.name_audit_action("fixall", &mut window);
        wait_audit(&mut app);
        for name in bad_names {
            assert!(!base.join(name).exists(), "{name} still present");
        }
        assert!(base.join("fine.txt").exists());
        assert_eq!(app.undo_stack.undo_depth(), 1);
        // One undo restores every original name.
        app.undo_stack.undo().unwrap();
        for name in bad_names {
            assert!(base.join(name).exists(), "{name} not restored");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
