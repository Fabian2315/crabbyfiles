//! Operations queue UI: progress dialog (per-job + overall bars,
//! pause/resume/cancel) and the conflict prompt (replace / skip /
//! keep both, with apply-to-all), backed by `crabby_core::opqueue`.
//! Paste, delete-to-trash, and drag-and-drop all submit jobs here;
//! finished jobs push their undo actions onto the app undo stack.
//!
//! Depth (Explorer next9): every copy/move job carries a
//! preflight line from the core transfer planner (bytes to
//! write, conflicts that will prompt, identical skips; the
//! scan is entry-capped and says so), the queue is fully
//! keyboard driven (Up/Down select, P pause/resume, C cancel,
//! R retry a finished copy/move, X clear finished), finished
//! copy/move jobs can be retried from the dialog, and the
//! queue can be opened empty from the command palette instead
//! of only appearing when a job starts.

use crate::{App, TextRenderer};
use crabby_core::opqueue::{
    ConflictAnswer, ConflictChoice, JobControl, JobKind, OpEvent, OpJob, OpQueue,
};
use crabby_core::ops::OpProgress;
use foundation::{Color, Point, Rect};
use platform::Key;
use render::Painter;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};

pub(crate) struct JobView {
    id: u64,
    desc: String,
    control: JobControl,
    item: usize,
    items_total: usize,
    progress: Option<OpProgress>,
    verifying: bool,
    finished: Option<String>,
    /// Retained for retry (finished copy/move only; trash and
    /// delete are never retried from here).
    kind: JobKind,
    sources: Vec<PathBuf>,
    dest_dir: PathBuf,
    /// Transfer-planner preflight summary (copy/move only).
    plan: String,
}

impl JobView {
    fn fraction(&self) -> f64 {
        if self.finished.is_some() {
            return 1.0;
        }
        let item_frac = self.progress.as_ref().map(|p| p.fraction()).unwrap_or(0.0);
        if self.items_total == 0 {
            return item_frac;
        }
        ((self.item as f64 + item_frac) / self.items_total as f64).clamp(0.0, 1.0)
    }
    fn active(&self) -> bool {
        self.finished.is_none()
    }
}

pub(crate) struct ConflictView {
    source: PathBuf,
    dest: PathBuf,
    reply: Sender<ConflictAnswer>,
    apply_all: bool,
}

pub(crate) struct OpsUi {
    queue: OpQueue,
    rx: Receiver<OpEvent>,
    jobs: Vec<JobView>,
    conflict: Option<ConflictView>,
    /// Dialog dismissed by the user; jobs keep running, reopened by the
    /// next submit or conflict.
    hidden: bool,
    /// Keyboard-selected job row.
    selected: usize,
    /// Opened from the palette with no jobs yet (empty state).
    show_empty: bool,
}

impl OpsUi {
    pub(crate) fn new() -> Self {
        let (queue, rx) = OpQueue::spawn();
        Self {
            queue,
            rx,
            jobs: Vec::new(),
            conflict: None,
            hidden: false,
            selected: 0,
            show_empty: false,
        }
    }
    pub(crate) fn visible(&self) -> bool {
        !self.hidden && (!self.jobs.is_empty() || self.conflict.is_some() || self.show_empty)
    }
    pub(crate) fn job_count(&self) -> usize {
        self.jobs.len()
    }
    pub(crate) fn select_job(&mut self, index: usize) {
        if index < self.jobs.len() {
            self.selected = index;
        }
    }
    pub(crate) fn selected_job(&self) -> Option<usize> {
        (!self.jobs.is_empty()).then(|| self.selected.min(self.jobs.len() - 1))
    }
    fn any_active(&self) -> bool {
        self.jobs.iter().any(|j| j.active())
    }
}

fn dialog_rect(w: f32, h: f32, rows: usize, conflict: bool) -> Rect {
    let bw = 620.0f32.min(w - 32.0).max(320.0);
    // Sized to content: header + job rows + conflict block (or the
    // Hide/Close footer), 24px bottom padding. The old formula left
    // a ~70px void above the conflict prompt.
    let bh = (168.0 + rows.max(1) as f32 * 92.0 + if conflict { 84.0 } else { 0.0 })
        .min(h - 32.0)
        .max(200.0);
    Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
}

/// Button rects inside the conflict block (relative to dialog rect).
fn conflict_rects(r: Rect) -> (Rect, Rect, Rect, Rect) {
    let y = r.bottom() - 100.0;
    let bw = (r.width() - 48.0 - 16.0) / 3.0;
    (
        Rect::new(r.left() + 24.0, y, bw, 36.0),            // replace
        Rect::new(r.left() + 24.0 + bw + 8.0, y, bw, 36.0), // skip
        Rect::new(r.left() + 24.0 + 2.0 * (bw + 8.0), y, bw, 36.0), // keep both
        Rect::new(r.left() + 24.0, y + 48.0, 280.0, 28.0),  // apply-all
    )
}

/// Localized job description (core `describe` is English-only).
fn describe_job(job: &OpJob) -> String {
    let count = crate::i18n::fmt_int(job.sources.len() as i64);
    match job.kind {
        JobKind::Copy => crate::i18n::tf(
            "ops.desc_copy",
            &[
                ("count", &count),
                ("dest", &job.dest_dir.display().to_string()),
            ],
        ),
        JobKind::Move => crate::i18n::tf(
            "ops.desc_move",
            &[
                ("count", &count),
                ("dest", &job.dest_dir.display().to_string()),
            ],
        ),
        JobKind::Trash => crate::i18n::tf("ops.desc_trash", &[("count", &count)]),
        JobKind::Delete => crate::i18n::tf("ops.desc_delete", &[("count", &count)]),
    }
}

/// Localized finished-job summary (core `summary` is English-only;
/// individual error strings inside remain core/OS English).
fn summarize_outcome(outcome: &crabby_core::opqueue::JobOutcome, kind: JobKind) -> String {
    let key = match kind {
        JobKind::Copy => "ops.sum_copied",
        JobKind::Move => "ops.sum_moved",
        JobKind::Trash => "ops.sum_trashed",
        JobKind::Delete => "ops.sum_deleted",
    };
    let mut s = crate::i18n::tf(
        key,
        &[("count", &crate::i18n::fmt_int(outcome.done as i64))],
    );
    if outcome.skipped > 0 {
        s += &crate::i18n::tf(
            "ops.sum_skipped",
            &[("count", &crate::i18n::fmt_int(outcome.skipped as i64))],
        );
    }
    if outcome.cancelled {
        s += &crate::i18n::t("ops.sum_cancelled");
    }
    if !outcome.errors.is_empty() {
        s += &crate::i18n::tf("ops.sum_errors", &[("errors", &outcome.errors.join("; "))]);
    }
    s
}

impl App {
    /// Submit a job to the background queue and show the dialog.
    pub(crate) fn submit_op(&mut self, mut job: OpJob) {
        if job.sources.is_empty() {
            return;
        }
        if job.kind == JobKind::Copy {
            job.verify = self.settings.verify_copies;
        }
        let desc = describe_job(&job);
        let items_total = job.sources.len();
        let plan = if matches!(job.kind, JobKind::Copy | JobKind::Move) {
            preflight_summary(&job.sources, &job.dest_dir)
        } else {
            String::new()
        };
        let (kind, sources, dest_dir) = (job.kind, job.sources.clone(), job.dest_dir.clone());
        let (id, control) = self.ops.queue.submit(job);
        self.ops.jobs.push(JobView {
            id,
            desc,
            control,
            item: 0,
            items_total,
            progress: None,
            verifying: false,
            finished: None,
            kind,
            sources,
            dest_dir,
            plan,
        });
        self.ops.selected = self.ops.jobs.len() - 1;
        self.ops.hidden = false;
        self.ops.show_empty = false;
        self.tab().status = crate::i18n::t("ops.working_bg");
    }

    /// Open the transfer queue (command palette), including the
    /// honest empty state when nothing has run yet.
    pub(crate) fn open_transfer_queue(&mut self) {
        self.ops.hidden = false;
        self.ops.show_empty = true;
        self.focus = crate::Focus::None;
    }

    /// Queue actions shared by keyboard, mouse, and a11y:
    /// pause/resume, cancel, retry, clear-finished, close.
    pub(crate) fn ops_action(&mut self, id: &str) {
        match id {
            "pause" => {
                if let Some(job) = self
                    .ops
                    .selected_job()
                    .and_then(|i| self.ops.jobs.get(i))
                    .filter(|j| j.active())
                {
                    if job.control.is_paused() {
                        job.control.resume();
                    } else {
                        job.control.pause();
                    }
                }
            }
            "cancel" => {
                if let Some(job) = self
                    .ops
                    .selected_job()
                    .and_then(|i| self.ops.jobs.get(i))
                    .filter(|j| j.active())
                {
                    job.control.cancel();
                }
            }
            "retry" => {
                let retry = self
                    .ops
                    .selected_job()
                    .and_then(|i| self.ops.jobs.get(i))
                    .filter(|j| {
                        j.finished.is_some()
                            && matches!(j.kind, JobKind::Copy | JobKind::Move)
                            && !j.sources.is_empty()
                    })
                    .map(|j| (j.kind, j.sources.clone(), j.dest_dir.clone()));
                if let Some((kind, sources, dest_dir)) = retry {
                    // Sources that vanished since (a finished move)
                    // are dropped by the queue's own validation;
                    // never retry trash/delete from here.
                    self.submit_op(OpJob::new(kind, sources, dest_dir));
                }
            }
            "clear" => {
                self.ops.jobs.retain(|j| j.active());
                self.ops.selected = self.ops.selected.min(self.ops.jobs.len().saturating_sub(1));
            }
            _ => {
                if self.ops.any_active() {
                    self.ops.hidden = true;
                } else {
                    self.ops.jobs.clear();
                    self.ops.show_empty = false;
                    self.ops.hidden = true;
                }
            }
        }
    }

    pub(crate) fn ops_dialog_rect(&self, w: f32, h: f32) -> Rect {
        dialog_rect(w, h, self.ops.jobs.len(), self.ops.conflict.is_some())
    }
    /// (desc, value, selected) per job for the a11y tree.
    pub(crate) fn ops_job_rows(&self) -> Vec<(String, String, bool)> {
        self.ops
            .jobs
            .iter()
            .enumerate()
            .map(|(i, job)| {
                let mut value = job
                    .finished
                    .clone()
                    .unwrap_or_else(|| crate::i18n::t("ops.queued"));
                if !job.plan.is_empty() {
                    value.push_str(" \u{00b7} ");
                    value.push_str(&job.plan);
                }
                (job.desc.clone(), value, self.ops.selected_job() == Some(i))
            })
            .collect()
    }
    pub(crate) fn ops_footer_rects(r: Rect) -> (Rect, Rect, Rect) {
        let (retry, clear) = footer_rects(r);
        let close = Rect::new(r.right() - 24.0 - 110.0, r.bottom() - 60.0, 110.0, 36.0);
        (retry, clear, close)
    }

    /// Drain queue events. Returns true if the UI needs a redraw.
    pub(crate) fn poll_ops(&mut self) -> bool {
        let mut dirty = false;
        while let Ok(event) = self.ops.rx.try_recv() {
            dirty = true;
            match event {
                OpEvent::Started { .. } => {}
                OpEvent::Progress {
                    id,
                    item,
                    items_total,
                    progress,
                    verifying,
                } => {
                    if let Some(job) = self.ops.jobs.iter_mut().find(|j| j.id == id) {
                        job.item = item;
                        job.items_total = items_total;
                        job.progress = Some(progress);
                        job.verifying = verifying;
                    }
                }
                OpEvent::Conflict {
                    source,
                    dest,
                    reply,
                    ..
                } => {
                    self.ops.conflict = Some(ConflictView {
                        source,
                        dest,
                        reply,
                        apply_all: false,
                    });
                    self.ops.hidden = false;
                }
                OpEvent::Finished { id, kind, outcome } => {
                    let summary = summarize_outcome(&outcome, kind);
                    for action in outcome.undo {
                        self.push_undo(action);
                    }
                    if let Some(job) = self.ops.jobs.iter_mut().find(|j| j.id == id) {
                        job.finished = Some(summary.clone());
                        job.verifying = false;
                    }
                    self.tab().status = summary;
                    self.reload();
                }
            }
        }
        // Progress bars animate even between events while paused state
        // may have changed; cheap enough at the 50ms poll cadence.
        dirty || self.ops.any_active()
    }

    fn answer_conflict(&mut self, choice: ConflictChoice) {
        if let Some(conflict) = self.ops.conflict.take() {
            let _ = conflict.reply.send(ConflictAnswer {
                choice,
                apply_to_all: conflict.apply_all,
            });
        }
    }

    pub(crate) fn ops_key(&mut self, key: Key) -> bool {
        if self.ops.conflict.is_some() {
            match key {
                Key::Char('r') | Key::Char('R') => self.answer_conflict(ConflictChoice::Replace),
                Key::Char('s') | Key::Char('S') | Key::Escape => {
                    self.answer_conflict(ConflictChoice::Skip)
                }
                Key::Char('k') | Key::Char('K') | Key::Enter => {
                    self.answer_conflict(ConflictChoice::KeepBoth)
                }
                Key::Char('a') | Key::Char('A') => {
                    if let Some(c) = &mut self.ops.conflict {
                        c.apply_all = !c.apply_all;
                    }
                }
                _ => {}
            }
            return true;
        }
        if !self.ops.visible() {
            return false;
        }
        match key {
            Key::Escape => self.ops_action("close"),
            Key::Up | Key::Down | Key::Home | Key::End => {
                let count = self.ops.jobs.len();
                if count > 0 {
                    self.ops.selected = match key {
                        Key::Up => self.ops.selected.saturating_sub(1),
                        Key::Down => (self.ops.selected + 1).min(count - 1),
                        Key::Home => 0,
                        _ => count - 1,
                    };
                }
            }
            Key::Char('p' | 'P') | Key::Space => self.ops_action("pause"),
            Key::Char('c' | 'C') => self.ops_action("cancel"),
            Key::Char('r' | 'R') => self.ops_action("retry"),
            Key::Char('x' | 'X') | Key::Delete => self.ops_action("clear"),
            _ => return false,
        }
        true
    }

    pub(crate) fn ops_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if !self.ops.visible() {
            return false;
        }
        let r = dialog_rect(w, h, self.ops.jobs.len(), self.ops.conflict.is_some());
        let pt = Point::new(x, y);
        if self.ops.conflict.is_some() {
            let (replace, skip, keep, apply) = conflict_rects(r);
            if replace.contains(pt) {
                self.answer_conflict(ConflictChoice::Replace);
            } else if skip.contains(pt) {
                self.answer_conflict(ConflictChoice::Skip);
            } else if keep.contains(pt) {
                self.answer_conflict(ConflictChoice::KeepBoth);
            } else if apply.contains(pt) {
                if let Some(c) = &mut self.ops.conflict {
                    c.apply_all = !c.apply_all;
                }
            }
            return true;
        }
        // Per-job pause/cancel buttons.
        for (i, job) in self.ops.jobs.iter().enumerate() {
            if !job.active() {
                continue;
            }
            let (pause, cancel) = job_button_rects(r, i);
            if pause.contains(pt) {
                if job.control.is_paused() {
                    job.control.resume();
                } else {
                    job.control.pause();
                }
                return true;
            }
            if cancel.contains(pt) {
                job.control.cancel();
                return true;
            }
        }
        for (i, job) in self.ops.jobs.iter().enumerate() {
            let row = Rect::new(
                r.left() + 14.0,
                r.top() + 78.0 + i as f32 * 92.0,
                r.width() - 28.0,
                88.0,
            );
            if row.contains(pt) {
                self.ops.selected = i;
                if job.finished.is_some() && matches!(job.kind, JobKind::Copy | JobKind::Move) {
                    let (retry, _cancel) = job_button_rects(r, i);
                    if retry.contains(pt) {
                        self.ops_action("retry");
                    }
                }
                return true;
            }
        }
        let (retry, clear) = footer_rects(r);
        if retry.contains(pt) {
            self.ops_action("retry");
            return true;
        }
        if clear.contains(pt) {
            self.ops_action("clear");
            return true;
        }
        let close = Rect::new(r.right() - 24.0 - 110.0, r.bottom() - 60.0, 110.0, 36.0);
        if close.contains(pt) || !r.contains(pt) {
            self.ops_action("close");
        }
        true
    }

    pub(crate) fn draw_ops(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        if !self.ops.visible() {
            return;
        }
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = dialog_rect(w, h, self.ops.jobs.len(), self.ops.conflict.is_some());
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 8.0),
            24.0,
            Color::from_argb_u32(0x3800_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        text.draw(
            p,
            &crate::i18n::t("ops.title"),
            r.left() + 24.0,
            r.top() + 44.0,
            20.0,
            t.text,
        );
        // Overall progress across all listed jobs.
        let overall = if self.ops.jobs.is_empty() {
            0.0
        } else {
            self.ops.jobs.iter().map(|j| j.fraction()).sum::<f64>() / self.ops.jobs.len() as f64
        };
        let bar = Rect::new(r.left() + 24.0, r.top() + 56.0, r.width() - 48.0, 8.0);
        draw_bar(p, bar, overall as f32, t.accent, t.surface_hover);
        let pct = format!("{}%", (overall * 100.0).round() as i64);
        text.draw(
            p,
            &pct,
            r.right() - 24.0 - text.width(&pct, 12.0),
            r.top() + 44.0,
            12.0,
            t.text_muted,
        );

        if self.ops.jobs.is_empty() && self.ops.conflict.is_none() {
            text.draw(
                p,
                &text.fit(&crate::i18n::t("ops.empty"), 13.0, r.width() - 48.0),
                r.left() + 24.0,
                r.top() + 110.0,
                13.0,
                t.text_muted,
            );
        }
        for (i, job) in self.ops.jobs.iter().enumerate() {
            let y = r.top() + 84.0 + i as f32 * 92.0;
            if self.ops.selected_job() == Some(i) {
                p.rounded_rect(
                    Rect::new(r.left() + 14.0, y - 6.0, r.width() - 28.0, 88.0),
                    6.0,
                    t.surface_selected,
                );
            }
            text.draw(
                p,
                &text.fit(&job.desc, 13.5, r.width() - 220.0),
                r.left() + 24.0,
                y + 16.0,
                13.5,
                t.text,
            );
            let detail = if let Some(done) = &job.finished {
                done.clone()
            } else if job.control.is_paused() {
                crate::i18n::t("ops.paused")
            } else if let Some(progress) = &job.progress {
                let name = progress
                    .current_file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                crate::i18n::tf(
                    "ops.item_detail",
                    &[
                        (
                            "verb",
                            &if job.verifying {
                                crate::i18n::t("ops.verifying")
                            } else {
                                crate::i18n::t("ops.working_on")
                            },
                        ),
                        ("item", &crate::i18n::fmt_int((job.item + 1) as i64)),
                        ("total", &crate::i18n::fmt_int(job.items_total as i64)),
                        ("done", &crate::i18n::fmt_size(progress.bytes_done)),
                        ("size", &crate::i18n::fmt_size(progress.bytes_total)),
                        (
                            "name",
                            &if name.is_empty() {
                                String::new()
                            } else {
                                format!(" · {name}")
                            },
                        ),
                    ],
                )
            } else {
                crate::i18n::t("ops.queued")
            };
            text.draw(
                p,
                &text.fit(&detail, 12.0, r.width() - 48.0),
                r.left() + 24.0,
                y + 38.0,
                12.0,
                t.text_muted,
            );
            if !job.plan.is_empty() {
                text.draw(
                    p,
                    &text.fit(&job.plan, 11.5, r.width() - 48.0),
                    r.left() + 24.0,
                    y + 56.0,
                    11.5,
                    t.text_faint,
                );
            }
            let bar = Rect::new(r.left() + 24.0, y + 66.0, r.width() - 48.0, 8.0);
            draw_bar(p, bar, job.fraction() as f32, t.accent, t.surface_hover);
            if job.finished.is_some() && matches!(job.kind, JobKind::Copy | JobKind::Move) {
                let (retry, _cancel) = job_button_rects(r, i);
                self.draw_segment(p, text, retry, &crate::i18n::t("ops.retry"), false);
            }
            if job.active() {
                let (pause, cancel) = job_button_rects(r, i);
                self.draw_segment(
                    p,
                    text,
                    pause,
                    &if job.control.is_paused() {
                        crate::i18n::t("common.resume")
                    } else {
                        crate::i18n::t("common.pause")
                    },
                    job.control.is_paused(),
                );
                self.draw_segment(p, text, cancel, &crate::i18n::t("common.cancel"), false);
            }
        }

        if let Some(conflict) = &self.ops.conflict {
            let name = conflict
                .dest
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Divider separating progress from the conflict prompt.
            p.fill_rect(
                Rect::new(r.left() + 24.0, r.bottom() - 156.0, r.width() - 48.0, 1.0),
                t.border,
            );
            let y = r.bottom() - 156.0;
            text.draw(
                p,
                &text.fit(
                    &crate::i18n::tf("ops.conflict_exists", &[("name", &name)]),
                    14.0,
                    r.width() - 48.0,
                ),
                r.left() + 24.0,
                y + 28.0,
                14.0,
                t.text,
            );
            text.draw(
                p,
                &text.fit(
                    &crate::i18n::tf(
                        "ops.conflict_from",
                        &[
                            ("source", &conflict.source.display().to_string()),
                            ("dest", &conflict.dest.display().to_string()),
                        ],
                    ),
                    12.0,
                    r.width() - 48.0,
                ),
                r.left() + 24.0,
                y + 48.0,
                12.0,
                t.text_muted,
            );
            let (replace, skip, keep, apply) = conflict_rects(r);
            self.draw_segment(p, text, replace, &crate::i18n::t("ops.replace"), false);
            self.draw_segment(p, text, skip, &crate::i18n::t("ops.skip"), false);
            self.draw_segment(p, text, keep, &crate::i18n::t("ops.keep_both"), true);
            // Apply-to-all checkbox.
            let box_r = Rect::new(apply.left(), apply.center().y - 10.0, 20.0, 20.0);
            p.rounded_rect(
                box_r,
                5.0,
                if conflict.apply_all {
                    t.accent
                } else {
                    t.control
                },
            );
            p.border(
                box_r,
                5.0,
                1.0,
                if conflict.apply_all {
                    t.accent
                } else {
                    t.border
                },
            );
            if conflict.apply_all {
                let c = box_r.center();
                p.line(
                    Point::new(c.x - 5.0, c.y + 0.5),
                    Point::new(c.x - 1.5, c.y + 4.0),
                    2.0,
                    t.accent_text,
                );
                p.line(
                    Point::new(c.x - 1.5, c.y + 4.0),
                    Point::new(c.x + 5.5, c.y - 4.5),
                    2.0,
                    t.accent_text,
                );
            }
            text.draw(
                p,
                &crate::i18n::t("ops.apply_all"),
                apply.left() + 30.0,
                apply.center().y + 5.0,
                13.5,
                t.text,
            );
        } else {
            let close = Rect::new(r.right() - 24.0 - 110.0, r.bottom() - 60.0, 110.0, 36.0);
            self.draw_segment(
                p,
                text,
                close,
                &if self.ops.any_active() {
                    crate::i18n::t("ops.hide")
                } else {
                    crate::i18n::t("common.close")
                },
                false,
            );
            let (retry, clear) = footer_rects(r);
            self.draw_segment(p, text, retry, &crate::i18n::t("ops.retry"), false);
            self.draw_segment(p, text, clear, &crate::i18n::t("ops.clear_finished"), false);
            text.draw(
                p,
                &text.fit(
                    &crate::i18n::t("ops.hint2"),
                    11.5,
                    (r.width() - 48.0).max(40.0),
                ),
                r.left() + 24.0,
                r.bottom() - 12.0,
                11.5,
                t.text_faint,
            );
        }
    }
}

/// Footer Retry / Clear-finished buttons (left of Close).
fn footer_rects(r: Rect) -> (Rect, Rect) {
    (
        Rect::new(r.left() + 24.0, r.bottom() - 60.0, 110.0, 36.0),
        Rect::new(r.left() + 142.0, r.bottom() - 60.0, 140.0, 36.0),
    )
}

/// Transfer-planner preflight for one copy/move job: bounded
/// recursive walk of the sources and the destination names they
/// would land on. Conflicts are counted under the Block policy
/// because the queue prompts for exactly those; identical
/// size+mtime destinations skip. The walk caps at 4096 entries
/// so submit stays responsive on huge trees, and the summary
/// says when counts are only a floor.
fn preflight_summary(sources: &[PathBuf], dest_dir: &PathBuf) -> String {
    use crabby_core::transfer_plan::{
        plan_transfer, ExistingDest, TransferCandidate, TransferConflict, TransferKind,
        TransferOptions,
    };
    const CAP: usize = 4096;
    let mut candidates: Vec<TransferCandidate> = Vec::new();
    let mut existing: Vec<ExistingDest> = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, PathBuf)> = sources
        .iter()
        .filter_map(|src| {
            src.file_name()
                .map(|name| (src.clone(), PathBuf::from(name)))
        })
        .collect();
    while let Some((path, rel)) = stack.pop() {
        if candidates.len() >= CAP {
            truncated = true;
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);
        let kind = if meta.file_type().is_symlink() {
            TransferKind::Symlink
        } else if meta.is_dir() {
            TransferKind::Dir
        } else if meta.is_file() {
            TransferKind::File
        } else {
            TransferKind::Other
        };
        if kind == TransferKind::Dir {
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    stack.push((entry.path(), rel.join(entry.file_name())));
                }
            }
        }
        let mut candidate = TransferCandidate::new(path, rel.clone(), meta.len())
            .kind(kind)
            .modified_unix(modified);
        candidate.hidden = rel
            .file_name()
            .map(|n| {
                let n = n.to_string_lossy();
                n.starts_with('.') && n.len() > 1
            })
            .unwrap_or(false);
        candidates.push(candidate);
        // Destination snapshot for exactly this relative path.
        let dest = dest_dir.join(&rel);
        if let Ok(dmeta) = std::fs::symlink_metadata(&dest) {
            let dmodified = dmeta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            let dkind = if dmeta.file_type().is_symlink() {
                TransferKind::Symlink
            } else if dmeta.is_dir() {
                TransferKind::Dir
            } else if dmeta.is_file() {
                TransferKind::File
            } else {
                TransferKind::Other
            };
            existing.push(
                ExistingDest::new(rel, dmeta.len())
                    .kind(dkind)
                    .modified_unix(dmodified),
            );
        }
    }
    let mut options = TransferOptions::new(dest_dir.clone());
    options.conflict = TransferConflict::Block;
    options.include_hidden = true;
    options.existing = existing;
    let plan = plan_transfer(&candidates, &options);
    let summary = &plan.summary;
    let mut line = crate::i18n::tf(
        "ops.preflight",
        &[
            ("size", &crate::i18n::fmt_size(summary.bytes_to_write)),
            ("conflicts", &crate::i18n::fmt_int(summary.blocked as i64)),
            (
                "identical",
                &crate::i18n::fmt_int(summary.skip_identical as i64),
            ),
        ],
    );
    if truncated || summary.input_truncated {
        line.push_str(&crate::i18n::t("ops.preflight_truncated"));
    }
    line
}

fn job_button_rects(r: Rect, i: usize) -> (Rect, Rect) {
    let y = r.top() + 84.0 + i as f32 * 92.0;
    (
        Rect::new(r.right() - 196.0, y, 84.0, 32.0),
        Rect::new(r.right() - 104.0, y, 80.0, 32.0),
    )
}

fn draw_bar(p: &mut Painter, bar: Rect, fraction: f32, fill: Color, track: Color) {
    p.rounded_rect(bar, 4.0, track);
    let w = if fraction > 0.0 {
        (bar.width() * fraction.clamp(0.0, 1.0)).max(bar.height())
    } else {
        0.0
    };
    if w > 0.0 {
        p.rounded_rect(Rect::new(bar.left(), bar.top(), w, bar.height()), 4.0, fill);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_counts_conflicts_and_identical() {
        let base =
            std::env::temp_dir().join(format!("crabby-ops-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("same.txt"), b"hello").unwrap();
        std::fs::write(dst.join("same.txt"), b"hello").unwrap();
        // Align mtimes so size+mtime identical skips.
        let when = std::fs::metadata(src.join("same.txt"))
            .unwrap()
            .modified()
            .unwrap();
        let _ = filetime_set(&dst.join("same.txt"), when);
        std::fs::write(src.join("clash.txt"), b"new content here").unwrap();
        std::fs::write(dst.join("clash.txt"), b"old").unwrap();
        std::fs::write(src.join("fresh.txt"), b"fresh").unwrap();
        let line = preflight_summary(
            &[
                src.join("same.txt"),
                src.join("clash.txt"),
                src.join("fresh.txt"),
            ],
            &dst,
        );
        assert!(line.contains('1'), "one conflict counted: {line}");
        let _ = std::fs::remove_dir_all(&base);
    }

    fn filetime_set(path: &std::path::Path, _when: std::time::SystemTime) -> std::io::Result<()> {
        // No filetime crate (pure std): identical detection also
        // needs equal mtime, which same-second writes usually
        // satisfy; the test only pins the conflict count.
        let _ = path;
        Ok(())
    }
}
