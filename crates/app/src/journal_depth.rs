//! Operation-journal service + browser/recovery dialog on the
//! core `opjournal` model.
//!
//! Before this bundle the journal existed only in core: batch
//! operations wrote nothing persistent, undo died with the
//! process, and a crash mid-batch left no record to recover
//! from. Now:
//!
//! - The journal is loaded at startup from
//!   `settings::journal_path()` (`CRABBY_JOURNAL_FILE` override)
//!   with recovery decode (torn tail dropped + counted, never
//!   silently trusted), pruned to the newest
//!   [`JOURNAL_KEEP`] transactions (interrupted ones are never
//!   pruned), and saved atomically on every change.
//! - Every undoable action the GUI records goes through
//!   [`App::push_undo`], which also journals it as a committed
//!   transaction: transfers (copy/move/trash from the ops
//!   queue), renames (inline/properties), organize and
//!   name-audit rename batches. Duplicate-cleanup trash and
//!   new-folder creation journal directly. Permission (chmod)
//!   actions have no journal step kind and stay in-memory only;
//!   OS Recycle Bin/Trash deletes and sync-apply (whose report
//!   carries counts, not per-file outcomes) are not journaled
//!   rather than journaled dishonestly.
//! - Batch rename executes through the opjournal planner with
//!   a write-ahead transaction: Planned -> InProgress is
//!   persisted *before* the first rename, then Committed (or
//!   PartiallyApplied with the failure recorded) after. A
//!   crash in between is exactly what recovery classifies.
//! - The dialog (menu/palette, `CRABBY_JOURNAL=1`) browses
//!   transactions newest-first with a step detail pane, shows
//!   recovery assessments for interrupted transactions, and
//!   runs two-step-confirmed rollback / roll-forward, journal
//!   undo/redo (survives restart, unlike the in-memory stack),
//!   prune, reload, and copy-report. Ambiguous steps are
//!   manual-review rows, never guessed; copy/create undo goes
//!   to the trash folder, never a hard delete.
//!
//! Ctrl+Z/Ctrl+Y keep using the in-memory stack first; when it
//! is empty they fall through to the journal, so undo after a
//! restart still works.

use crate::migration::{draw_button, draw_modal_frame, draw_segment, modal_rect};
use crate::*;
use crabby_core::opjournal::{
    assess_step, execute_recovery, execute_redo, execute_undo, plan_recovery, plan_redo, plan_undo,
    probe_existence, Journal, JournalStep, JournalStepKind, JournalStore, RecoveryDirection,
    StepState, StepVerdict, TransactionState,
};

/// Transactions retained on disk. Matches the in-memory undo
/// cap; interrupted (recovery-check) transactions are exempt
/// from pruning in core, so this never drops a half-applied
/// batch record.
pub(crate) const JOURNAL_KEEP: usize = 200;
pub(crate) const JRNL_BUTTONS: [&str; 9] = [
    "filter",
    "rollback",
    "rollforward",
    "undo",
    "redo",
    "prune",
    "reload",
    "copy",
    "close",
];
/// History trim target for the dialog's Prune action (recovery
/// transactions are always kept, whatever the count).
const JOURNAL_PRUNE_KEEP: usize = 50;
const VISIBLE: usize = 7;
const DETAIL_VISIBLE: usize = 4;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The persistent journal plus its load health. `load_error`
/// means the file existed but could not be read/decoded at
/// all; recording is then disabled (never overwrite a journal
/// we could not read) until the user reloads successfully.
pub(crate) struct JournalService {
    pub store: JournalStore,
    pub journal: Journal,
    pub dropped_lines: usize,
    pub load_error: Option<String>,
    pub save_error: Option<String>,
}

impl JournalService {
    pub(crate) fn load() -> JournalService {
        Self::load_from(settings::journal_path())
    }

    pub(crate) fn load_from(path: PathBuf) -> JournalService {
        let store = JournalStore::new(path);
        match store.load() {
            Ok((mut journal, dropped_lines)) => {
                let pruned = journal.prune(JOURNAL_KEEP);
                let mut service = JournalService {
                    store,
                    journal,
                    dropped_lines,
                    load_error: None,
                    save_error: None,
                };
                if pruned > 0 {
                    service.save();
                }
                service
            }
            Err(e) => JournalService {
                store,
                journal: Journal::new(),
                dropped_lines: 0,
                load_error: Some(e.to_string()),
                save_error: None,
            },
        }
    }

    /// Test/render seam: an isolated journal at `path`, loaded
    /// fresh (missing file = empty).
    pub(crate) fn at(path: PathBuf) -> JournalService {
        Self::load_from(path)
    }

    pub(crate) fn writable(&self) -> bool {
        self.load_error.is_none()
    }

    pub(crate) fn save(&mut self) {
        if !self.writable() {
            return;
        }
        self.journal.prune(JOURNAL_KEEP);
        match self.store.save(&self.journal) {
            Ok(()) => self.save_error = None,
            Err(e) => self.save_error = Some(e.to_string()),
        }
    }

    pub(crate) fn reload(&mut self) {
        let fresh = Self::load_from(self.store.path().to_path_buf());
        *self = fresh;
    }

    /// Record an executed action as one committed transaction
    /// and persist. Returns the transaction id, or `None` when
    /// recording is disabled/failed (the action itself already
    /// happened; a journal failure must not undo it, but it is
    /// surfaced via `save_error` and the dialog status).
    pub(crate) fn record_committed(&mut self, label: &str, steps: Vec<JournalStep>) -> Option<u64> {
        if !self.writable() || steps.is_empty() {
            return None;
        }
        match self
            .journal
            .record_committed_steps(label, steps, now_unix())
        {
            Ok(id) => {
                self.save();
                Some(id)
            }
            Err(e) => {
                self.save_error = Some(e.to_string());
                None
            }
        }
    }

    pub(crate) fn needs_recovery(&self) -> usize {
        self.journal.summary().needs_recovery
    }
}

/// Journal steps for an in-memory undo action, or `None` for
/// actions the journal cannot represent (chmod: no step kind;
/// the mode pair is not a path pair and inventing one would
/// make recovery probe nonsense; replace/merge copies and
/// moves: the journal's occupancy assessment fails closed on
/// a copy landing where a staged item was removed from, so
/// journaling them would record an undo that can only demand
/// manual review — in-memory undo still restores the replaced
/// item exactly, and after a restart the `.crabby-replaced-*`
/// stash next to the destination holds it for manual restore).
fn steps_for_undo(action: &ops::UndoAction) -> Option<Vec<JournalStep>> {
    let done = |kind: JournalStepKind| JournalStep::done(kind);
    match action {
        ops::UndoAction::Rename { from, to } => Some(vec![done(JournalStepKind::Rename {
            from: from.clone(),
            to: to.clone(),
        })]),
        ops::UndoAction::Move {
            from,
            to,
            replaced: None,
        } => Some(vec![done(JournalStepKind::Move {
            from: from.clone(),
            to: to.clone(),
        })]),
        ops::UndoAction::Copy {
            from,
            to,
            replaced: None,
        } => Some(vec![done(JournalStepKind::Copy {
            from: from.clone(),
            to: to.clone(),
        })]),
        ops::UndoAction::Trash { original, trashed } => Some(vec![done(JournalStepKind::Trash {
            original: original.clone(),
            trashed: trashed.clone(),
        })]),
        ops::UndoAction::RenameBatch { renames } => Some(
            renames
                .iter()
                .map(|(from, to)| {
                    done(JournalStepKind::Rename {
                        from: from.clone(),
                        to: to.clone(),
                    })
                })
                .collect(),
        ),
        ops::UndoAction::Chmod { .. }
        | ops::UndoAction::ChmodBatch { .. }
        | ops::UndoAction::Move {
            replaced: Some(_), ..
        }
        | ops::UndoAction::Copy {
            replaced: Some(_), ..
        }
        | ops::UndoAction::CopyMerge { .. } => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum JournalFilter {
    All,
    Recovery,
    Undoable,
}

impl JournalFilter {
    fn next(self) -> JournalFilter {
        match self {
            JournalFilter::All => JournalFilter::Recovery,
            JournalFilter::Recovery => JournalFilter::Undoable,
            JournalFilter::Undoable => JournalFilter::All,
        }
    }
    fn label_key(self) -> &'static str {
        match self {
            JournalFilter::All => "jrnl.filter_all",
            JournalFilter::Recovery => "jrnl.filter_recovery",
            JournalFilter::Undoable => "jrnl.filter_undoable",
        }
    }
    fn accepts(self, state: TransactionState) -> bool {
        match self {
            JournalFilter::All => true,
            JournalFilter::Recovery => state.needs_recovery_check(),
            JournalFilter::Undoable => matches!(
                state,
                TransactionState::Committed
                    | TransactionState::Redone
                    | TransactionState::PartiallyApplied
                    | TransactionState::Undone
            ),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Confirm {
    Rollback,
    RollForward,
    Undo,
    Redo,
    Prune,
}

pub(crate) struct JournalDlg {
    pub filter: JournalFilter,
    /// Transaction ids visible under the filter, newest first.
    pub rows: Vec<u64>,
    pub selected: usize,
    pub scroll: usize,
    pub detail_scroll: usize,
    pub confirm: Option<Confirm>,
    pub status: String,
}

impl JournalDlg {
    fn selected_id(&self) -> Option<u64> {
        self.rows.get(self.selected).copied()
    }
    fn clamp(&mut self) {
        if self.rows.is_empty() {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(self.rows.len() - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + VISIBLE {
            self.scroll = self.selected + 1 - VISIBLE;
        }
    }
}

fn state_key(state: TransactionState) -> &'static str {
    match state {
        TransactionState::Planned => "jrnl.state_planned",
        TransactionState::InProgress => "jrnl.state_in_progress",
        TransactionState::Committed => "jrnl.state_committed",
        TransactionState::PartiallyApplied => "jrnl.state_partial",
        TransactionState::Undone => "jrnl.state_undone",
        TransactionState::Redone => "jrnl.state_redone",
        TransactionState::Aborted => "jrnl.state_aborted",
    }
}

fn step_state_key(state: StepState) -> &'static str {
    match state {
        StepState::Pending => "jrnl.step_pending",
        StepState::Done => "jrnl.step_done",
        StepState::Failed => "jrnl.step_failed",
        StepState::Skipped => "jrnl.step_skipped",
    }
}

fn verdict_text(verdict: &StepVerdict) -> String {
    match verdict {
        StepVerdict::Applied => i18n::t("jrnl.verdict_applied"),
        StepVerdict::NotApplied => i18n::t("jrnl.verdict_not_applied"),
        StepVerdict::Ambiguous(reason) => i18n::tf("jrnl.verdict_ambiguous", &[("reason", reason)]),
    }
}

impl App {
    /// Record an undoable action in memory *and* in the
    /// persistent journal. This is the single funnel every
    /// GUI mutation that pushes undo goes through, so the
    /// journal cannot drift from the undo stack.
    pub(crate) fn push_undo(&mut self, action: ops::UndoAction) {
        if let Some(steps) = steps_for_undo(&action) {
            let label = action.describe();
            self.journal.record_committed(&label, steps);
        }
        self.undo_stack.push(action);
    }

    /// Keep the journal in step with an in-memory undo: the
    /// newest matching committed transaction becomes Undone,
    /// so a later journal undo does not re-undo it and journal
    /// redo can re-apply it after a restart.
    pub(crate) fn journal_mark_undone(&mut self, action: &ops::UndoAction) {
        self.journal_mark(action, true);
    }

    pub(crate) fn journal_mark_redone(&mut self, action: &ops::UndoAction) {
        self.journal_mark(action, false);
    }

    fn journal_mark(&mut self, action: &ops::UndoAction, undone: bool) {
        let Some(steps) = steps_for_undo(action) else {
            return;
        };
        let kinds: Vec<&JournalStepKind> = steps.iter().map(|s| &s.kind).collect();
        let target = self
            .journal
            .journal
            .transactions
            .iter()
            .rev()
            .find(|txn| {
                let state_ok = if undone {
                    matches!(
                        txn.state,
                        TransactionState::Committed
                            | TransactionState::Redone
                            | TransactionState::PartiallyApplied
                    )
                } else {
                    txn.state == TransactionState::Undone
                };
                state_ok
                    && txn.steps.len() == kinds.len()
                    && txn
                        .steps
                        .iter()
                        .zip(&kinds)
                        .all(|(step, kind)| &step.kind == *kind)
            })
            .map(|txn| txn.id);
        if let Some(id) = target {
            let _ = self.journal.journal.transition(
                id,
                if undone {
                    TransactionState::Undone
                } else {
                    TransactionState::Redone
                },
            );
            self.journal.save();
        }
    }

    /// Journal a completed multi-step action that has no
    /// single in-memory undo step (duplicate-cleanup trash).
    pub(crate) fn journal_record(&mut self, label: &str, steps: Vec<JournalStep>) {
        self.journal.record_committed(label, steps);
    }

    /// Batch rename through the opjournal planner with a
    /// write-ahead journal transaction. Returns the new paths
    /// in request order (unchanged rows keep their path).
    pub(crate) fn journaled_batch_rename(
        &mut self,
        paths: &[PathBuf],
        spec: &crabby_core::RenameSpec,
    ) -> Result<Vec<PathBuf>, String> {
        use crabby_core::opjournal::{
            execute_batch_rename_plan, plan_batch_renames_fs, requests_from_spec,
            BatchRenameOptions,
        };
        let requests = requests_from_spec(paths, spec).map_err(|e| e.to_string())?;
        let plan = plan_batch_renames_fs(&requests, BatchRenameOptions::default())
            .map_err(|e| e.to_string())?;
        if !plan.can_execute() {
            let blocked = plan
                .rows
                .iter()
                .find(|r| r.issue.as_ref().is_some_and(|i| i.is_blocking()));
            return Err(match blocked {
                Some(row) => format!(
                    "{}: {}",
                    row.from.display(),
                    row.issue.as_ref().map(|i| i.label()).unwrap_or("blocked")
                ),
                None => i18n::t("jrnl.batch_nothing"),
            });
        }
        let pairs = plan.executing_pairs();
        // Write-ahead: persist Planned -> InProgress before the
        // first rename. If the journal is writable but the save
        // fails, abort untouched — executing without the record
        // would silently lose crash recovery. A journal that
        // failed to load disables recording entirely (dialog
        // shows why) and the rename proceeds unjournaled, as it
        // did before this bundle.
        let txn_id = if self.journal.writable() {
            let steps = pairs
                .iter()
                .map(|(from, to)| {
                    JournalStep::new(JournalStepKind::Rename {
                        from: from.clone(),
                        to: to.clone(),
                    })
                })
                .collect();
            let label = format!("Batch rename {} items", pairs.len());
            match self.journal.journal.begin(&label, steps, now_unix()) {
                Ok(id) => {
                    let _ = self
                        .journal
                        .journal
                        .transition(id, TransactionState::InProgress);
                    self.journal.save();
                    if let Some(error) = &self.journal.save_error {
                        let error = error.clone();
                        let _ = self
                            .journal
                            .journal
                            .transition(id, TransactionState::Aborted);
                        return Err(i18n::tf("jrnl.wal_failed", &[("error", &error)]));
                    }
                    Some(id)
                }
                Err(e) => return Err(e.to_string()),
            }
        } else {
            None
        };
        let report = execute_batch_rename_plan(&plan);
        if report.succeeded() {
            if let Some(id) = txn_id {
                for index in 0..pairs.len() {
                    let _ = self
                        .journal
                        .journal
                        .set_step_state(id, index, StepState::Done, None);
                }
                let _ = self
                    .journal
                    .journal
                    .transition(id, TransactionState::Committed);
                self.journal.save();
            }
            for (from, to) in &pairs {
                self.library.rename_path(from, to);
            }
            self.save_library();
            // In-memory undo without re-journaling: the WAL
            // transaction above is already the record.
            self.undo_stack.push(ops::UndoAction::RenameBatch {
                renames: pairs.clone(),
            });
            let renamed: std::collections::HashMap<&PathBuf, &PathBuf> =
                pairs.iter().map(|(from, to)| (from, to)).collect();
            Ok(paths
                .iter()
                .map(|path| {
                    renamed
                        .get(path)
                        .map(|to| (*to).clone())
                        .unwrap_or_else(|| path.clone())
                })
                .collect())
        } else {
            let (fail_from, _fail_to, reason) = report.failure.clone().unwrap_or_default();
            if let Some(id) = txn_id {
                // Executor rolled completed steps back; only
                // rollback failures leave a partial state.
                if report.rollback_failures.is_empty() {
                    for index in 0..pairs.len() {
                        let state = if pairs[index].0 == fail_from {
                            StepState::Failed
                        } else {
                            StepState::Skipped
                        };
                        let _ = self.journal.journal.set_step_state(
                            id,
                            index,
                            state,
                            (state == StepState::Failed).then_some(reason.as_str()),
                        );
                    }
                    let _ = self
                        .journal
                        .journal
                        .transition(id, TransactionState::Aborted);
                } else {
                    let _ = self.journal.journal.set_step_state(
                        id,
                        0,
                        StepState::Failed,
                        Some(&reason),
                    );
                    let _ = self
                        .journal
                        .journal
                        .transition(id, TransactionState::PartiallyApplied);
                }
                self.journal.save();
            }
            let mut message = reason;
            if !report.rollback_failures.is_empty() {
                message.push_str(&i18n::tf(
                    "jrnl.rollback_failures",
                    &[(
                        "count",
                        &i18n::fmt_int(report.rollback_failures.len() as i64),
                    )],
                ));
            }
            Err(message)
        }
    }

    /// Journal undo (restart-surviving). `None` when the
    /// journal has nothing undoable.
    pub(crate) fn journal_undo(&mut self) -> Option<Result<String, String>> {
        let plan = plan_undo(&self.journal.journal, &probe_existence)?;
        let description = plan.description.clone();
        let trash = ops::trash_dir();
        match execute_undo(&mut self.journal.journal, &plan, Some(&trash)) {
            Ok(report) => {
                self.journal.save();
                if report.succeeded() {
                    Some(Ok(description))
                } else {
                    Some(Err(recovery_report_summary(&report)))
                }
            }
            Err(e) => Some(Err(e.to_string())),
        }
    }

    pub(crate) fn journal_redo(&mut self) -> Option<Result<String, String>> {
        let plan = plan_redo(&self.journal.journal, &probe_existence)?;
        let description = plan.description.clone();
        let trash = ops::trash_dir();
        match execute_redo(&mut self.journal.journal, &plan, Some(&trash)) {
            Ok(report) => {
                self.journal.save();
                if report.succeeded() {
                    Some(Ok(description))
                } else {
                    Some(Err(recovery_report_summary(&report)))
                }
            }
            Err(e) => Some(Err(e.to_string())),
        }
    }

    pub(crate) fn open_journal(&mut self) {
        self.journal_dlg = Some(JournalDlg {
            filter: if std::env::var("CRABBY_JOURNAL_FILTER").as_deref() == Ok("recovery") {
                JournalFilter::Recovery
            } else {
                JournalFilter::All
            },
            rows: Vec::new(),
            selected: 0,
            scroll: 0,
            detail_scroll: 0,
            confirm: None,
            status: String::new(),
        });
        self.focus = Focus::None;
        self.journal_rebuild();
    }

    fn journal_rebuild(&mut self) {
        let summary = self.journal.journal.summary();
        let mut status = i18n::tf(
            "jrnl.summary",
            &[
                ("count", &i18n::fmt_int(summary.transactions as i64)),
                ("steps", &i18n::fmt_int(summary.steps as i64)),
                ("recovery", &i18n::fmt_int(summary.needs_recovery as i64)),
            ],
        );
        if self.journal.dropped_lines > 0 {
            status.push_str(" · ");
            status.push_str(&i18n::tf(
                "jrnl.dropped",
                &[("count", &i18n::fmt_int(self.journal.dropped_lines as i64))],
            ));
        }
        if let Some(error) = &self.journal.load_error {
            status = i18n::tf("jrnl.load_failed", &[("error", error)]);
        } else if let Some(error) = &self.journal.save_error {
            status.push_str(" · ");
            status.push_str(&i18n::tf("jrnl.save_failed", &[("error", error)]));
        }
        let filter = self
            .journal_dlg
            .as_ref()
            .map(|d| d.filter)
            .unwrap_or(JournalFilter::All);
        let rows: Vec<u64> = self
            .journal
            .journal
            .transactions
            .iter()
            .rev()
            .filter(|t| filter.accepts(t.state))
            .map(|t| t.id)
            .collect();
        if let Some(dlg) = &mut self.journal_dlg {
            let keep = dlg.selected_id();
            dlg.rows = rows;
            dlg.selected = keep
                .and_then(|id| dlg.rows.iter().position(|row| *row == id))
                .unwrap_or(0);
            dlg.status = status;
            dlg.clamp();
        }
    }

    fn journal_set_status(&mut self, status: String) {
        self.journal_rebuild();
        if let Some(dlg) = &mut self.journal_dlg {
            dlg.status = status;
        }
    }

    pub(crate) fn journal_button_label(&self, id: &str) -> String {
        match id {
            "filter" => self
                .journal_dlg
                .as_ref()
                .map(|d| i18n::t(d.filter.label_key()))
                .unwrap_or_default(),
            "rollback" => i18n::t("jrnl.rollback"),
            "rollforward" => i18n::t("jrnl.rollforward"),
            "undo" => i18n::t("jrnl.undo"),
            "redo" => i18n::t("jrnl.redo"),
            "prune" => i18n::t("jrnl.prune"),
            "reload" => i18n::t("jrnl.reload"),
            "copy" => i18n::t("common.copy_report"),
            _ => i18n::t("common.close"),
        }
    }

    fn journal_confirm_text(&self, confirm: Confirm) -> String {
        match confirm {
            Confirm::Rollback | Confirm::RollForward => {
                let direction = if confirm == Confirm::Rollback {
                    RecoveryDirection::Rollback
                } else {
                    RecoveryDirection::RollForward
                };
                let plan = plan_recovery(&self.journal.journal, direction, &probe_existence);
                i18n::tf(
                    if confirm == Confirm::Rollback {
                        "jrnl.confirm_rollback"
                    } else {
                        "jrnl.confirm_rollforward"
                    },
                    &[
                        ("count", &i18n::fmt_int(plan.actions.len() as i64)),
                        ("manual", &i18n::fmt_int(plan.manual_count() as i64)),
                    ],
                )
            }
            Confirm::Undo => {
                let what = plan_undo(&self.journal.journal, &probe_existence)
                    .map(|p| p.description)
                    .unwrap_or_default();
                i18n::tf("jrnl.confirm_undo", &[("what", &what)])
            }
            Confirm::Redo => {
                let what = plan_redo(&self.journal.journal, &probe_existence)
                    .map(|p| p.description)
                    .unwrap_or_default();
                i18n::tf("jrnl.confirm_redo", &[("what", &what)])
            }
            Confirm::Prune => i18n::tf(
                "jrnl.confirm_prune",
                &[("count", &i18n::fmt_int(JOURNAL_PRUNE_KEEP as i64))],
            ),
        }
    }

    fn journal_run_confirm(&mut self, confirm: Confirm) {
        match confirm {
            Confirm::Rollback | Confirm::RollForward => {
                let direction = if confirm == Confirm::Rollback {
                    RecoveryDirection::Rollback
                } else {
                    RecoveryDirection::RollForward
                };
                let trash = ops::trash_dir();
                match execute_recovery(&mut self.journal.journal, direction, Some(&trash)) {
                    Ok((_plan, report)) => {
                        self.journal.save();
                        self.reload();
                        let status = if report.succeeded() {
                            i18n::tf(
                                "jrnl.recovery_done",
                                &[("count", &i18n::fmt_int(report.done.len() as i64))],
                            )
                        } else {
                            recovery_report_summary(&report)
                        };
                        self.journal_set_status(status);
                    }
                    Err(e) => self.journal_set_status(e.to_string()),
                }
            }
            Confirm::Undo => match self.journal_undo() {
                Some(Ok(what)) => {
                    self.reload();
                    self.journal_set_status(i18n::tf("jrnl.undid", &[("what", &what)]));
                }
                Some(Err(e)) => self.journal_set_status(e),
                None => self.journal_set_status(i18n::t("jrnl.nothing_undo")),
            },
            Confirm::Redo => match self.journal_redo() {
                Some(Ok(what)) => {
                    self.reload();
                    self.journal_set_status(i18n::tf("jrnl.redid", &[("what", &what)]));
                }
                Some(Err(e)) => self.journal_set_status(e),
                None => self.journal_set_status(i18n::t("jrnl.nothing_redo")),
            },
            Confirm::Prune => {
                let dropped = self.journal.journal.prune(JOURNAL_PRUNE_KEEP);
                self.journal.save();
                self.journal_set_status(i18n::tf(
                    "jrnl.pruned",
                    &[("count", &i18n::fmt_int(dropped as i64))],
                ));
            }
        }
    }

    pub(crate) fn journal_action(&mut self, id: &str, window: &mut dyn Window) {
        let confirm_for = |id: &str| match id {
            "rollback" => Some(Confirm::Rollback),
            "rollforward" => Some(Confirm::RollForward),
            "undo" => Some(Confirm::Undo),
            "redo" => Some(Confirm::Redo),
            "prune" => Some(Confirm::Prune),
            _ => None,
        };
        if let Some(confirm) = confirm_for(id) {
            let armed = self
                .journal_dlg
                .as_ref()
                .is_some_and(|d| d.confirm == Some(confirm));
            if armed {
                if let Some(dlg) = &mut self.journal_dlg {
                    dlg.confirm = None;
                }
                self.journal_run_confirm(confirm);
            } else {
                // Nothing-to-do checks before arming, so the
                // confirm text never promises an empty action.
                let empty = match confirm {
                    Confirm::Rollback | Confirm::RollForward => self.journal.needs_recovery() == 0,
                    Confirm::Undo => plan_undo(&self.journal.journal, &probe_existence).is_none(),
                    Confirm::Redo => plan_redo(&self.journal.journal, &probe_existence).is_none(),
                    Confirm::Prune => self.journal.journal.transactions.len() <= JOURNAL_PRUNE_KEEP,
                };
                if empty {
                    let key = match confirm {
                        Confirm::Rollback | Confirm::RollForward => "jrnl.no_recovery",
                        Confirm::Undo => "jrnl.nothing_undo",
                        Confirm::Redo => "jrnl.nothing_redo",
                        Confirm::Prune => "jrnl.nothing_prune",
                    };
                    self.journal_set_status(i18n::t(key));
                    return;
                }
                let text = self.journal_confirm_text(confirm);
                if let Some(dlg) = &mut self.journal_dlg {
                    dlg.confirm = Some(confirm);
                    dlg.status = text;
                }
            }
            return;
        }
        match id {
            "filter" => {
                if let Some(dlg) = &mut self.journal_dlg {
                    dlg.filter = dlg.filter.next();
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.detail_scroll = 0;
                    dlg.confirm = None;
                }
                self.journal_rebuild();
            }
            "reload" => {
                self.journal.reload();
                if let Some(dlg) = &mut self.journal_dlg {
                    dlg.confirm = None;
                    dlg.selected = 0;
                    dlg.scroll = 0;
                }
                self.journal_set_status(i18n::t("jrnl.reloaded"));
            }
            "copy" => {
                let text = self.journal_report_text();
                window.set_primary_text(text.clone());
                window.set_clipboard_text(text);
                if let Some(dlg) = &mut self.journal_dlg {
                    dlg.status = i18n::t("common.report_copied");
                }
            }
            _ => {
                self.journal_dlg = None;
            }
        }
    }

    fn journal_report_text(&self) -> String {
        let journal = &self.journal.journal;
        let summary = journal.summary();
        let mut out = String::new();
        out.push_str(&i18n::t("jrnl.title"));
        out.push('\n');
        out.push_str(&i18n::tf(
            "jrnl.summary",
            &[
                ("count", &summary.transactions.to_string()),
                ("steps", &summary.steps.to_string()),
                ("recovery", &summary.needs_recovery.to_string()),
            ],
        ));
        out.push('\n');
        out.push_str(&format!("{}\n", self.journal.store.path().display()));
        if self.journal.dropped_lines > 0 {
            out.push_str(&format!("dropped_lines: {}\n", self.journal.dropped_lines));
        }
        for txn in journal.transactions.iter().rev().take(200) {
            out.push_str(&format!(
                "\n#{} [{}] {} {}\n",
                txn.id,
                txn.state.label(),
                i18n::fmt_date(txn.created_unix),
                txn.describe()
            ));
            for (index, step) in txn.steps.iter().enumerate().take(50) {
                out.push_str(&format!(
                    "  {}. [{}] {}",
                    index + 1,
                    step.state.label(),
                    step.kind.describe()
                ));
                if txn.state.needs_recovery_check() && step.state != StepState::Skipped {
                    let verdict = assess_step(&step.kind, &probe_existence);
                    out.push_str(&format!(" — {}", verdict_text(&verdict)));
                }
                if let Some(error) = &step.error {
                    out.push_str(&format!(" ({error})"));
                }
                out.push('\n');
            }
            if txn.steps.len() > 50 {
                out.push_str(&format!("  … +{} steps\n", txn.steps.len() - 50));
            }
        }
        if summary.needs_recovery > 0 {
            for direction in [RecoveryDirection::Rollback, RecoveryDirection::RollForward] {
                let plan = plan_recovery(journal, direction, &probe_existence);
                out.push_str(&format!(
                    "\n{}: {} action(s), {} manual\n",
                    match direction {
                        RecoveryDirection::Rollback => "rollback",
                        RecoveryDirection::RollForward => "roll_forward",
                    },
                    plan.actions.len(),
                    plan.manual_count()
                ));
                for action in plan.actions.iter().take(100) {
                    out.push_str(&format!("  {}\n", action.describe()));
                }
            }
        }
        out
    }
}

fn recovery_report_summary(report: &crabby_core::opjournal::RecoveryReport) -> String {
    let mut parts = Vec::new();
    if !report.done.is_empty() {
        parts.push(i18n::tf(
            "jrnl.report_done",
            &[("count", &i18n::fmt_int(report.done.len() as i64))],
        ));
    }
    if !report.manual.is_empty() {
        parts.push(i18n::tf(
            "jrnl.report_manual",
            &[
                ("count", &i18n::fmt_int(report.manual.len() as i64)),
                ("first", &report.manual[0]),
            ],
        ));
    }
    if !report.failures.is_empty() {
        parts.push(i18n::tf(
            "jrnl.report_failed",
            &[
                ("count", &i18n::fmt_int(report.failures.len() as i64)),
                ("first", &report.failures[0].1),
            ],
        ));
    }
    if parts.is_empty() {
        i18n::t("jrnl.report_nothing")
    } else {
        parts.join(" · ")
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum JrnlAct {
    Filter(usize),
    Button(&'static str),
    Row(usize),
}

const FILTERS: [JournalFilter; 3] = [
    JournalFilter::All,
    JournalFilter::Recovery,
    JournalFilter::Undoable,
];
/// Footer buttons left-to-right with widths; sums with 8px
/// gaps to the modal content width at full size.
const FOOTER: [(&str, f32); 8] = [
    ("rollback", 118.0),
    ("rollforward", 118.0),
    ("undo", 84.0),
    ("redo", 84.0),
    ("prune", 84.0),
    ("reload", 84.0),
    ("copy", 110.0),
    ("close", 90.0),
];

fn journal_layout(w: f32, h: f32) -> (Rect, Vec<(JrnlAct, Rect)>) {
    let r = modal_rect(w, h);
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    let mut acts = Vec::new();
    let seg_w = (cw - 16.0) / 3.0;
    for i in 0..3 {
        acts.push((
            JrnlAct::Filter(i),
            Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
        ));
    }
    let list_top = r.top() + 178.0;
    for row in 0..VISIBLE {
        acts.push((
            JrnlAct::Row(row),
            Rect::new(cx, list_top + row as f32 * 30.0, cw, 28.0),
        ));
    }
    let fy = r.bottom() - 60.0;
    let mut x = cx;
    for (id, width) in FOOTER {
        acts.push((JrnlAct::Button(id), Rect::new(x, fy, width, 36.0)));
        x += width + 8.0;
    }
    (r, acts)
}

impl App {
    pub(crate) fn journal_key(&mut self, key: Key, window: &mut dyn Window) -> bool {
        if self.journal_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                let armed = self
                    .journal_dlg
                    .as_ref()
                    .is_some_and(|d| d.confirm.is_some());
                if armed {
                    if let Some(dlg) = &mut self.journal_dlg {
                        dlg.confirm = None;
                    }
                    self.journal_rebuild();
                } else {
                    self.journal_dlg = None;
                }
            }
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                if let Some(dlg) = &mut self.journal_dlg {
                    let count = dlg.rows.len();
                    if count > 0 {
                        dlg.selected = match key {
                            Key::Up => dlg.selected.saturating_sub(1),
                            Key::Down => (dlg.selected + 1).min(count - 1),
                            Key::PageUp => dlg.selected.saturating_sub(VISIBLE),
                            Key::PageDown => (dlg.selected + VISIBLE).min(count - 1),
                            Key::Home => 0,
                            _ => count - 1,
                        };
                        dlg.detail_scroll = 0;
                        dlg.confirm = None;
                        dlg.clamp();
                    }
                }
            }
            Key::Left | Key::Right => {
                // Left/Right cycle the filter segments.
                let current = self
                    .journal_dlg
                    .as_ref()
                    .map(|d| d.filter)
                    .unwrap_or(JournalFilter::All);
                let index = FILTERS.iter().position(|f| *f == current).unwrap_or(0);
                let next = if key == Key::Right {
                    (index + 1) % FILTERS.len()
                } else {
                    (index + FILTERS.len() - 1) % FILTERS.len()
                };
                if let Some(dlg) = &mut self.journal_dlg {
                    dlg.filter = FILTERS[next];
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.detail_scroll = 0;
                    dlg.confirm = None;
                }
                self.journal_rebuild();
            }
            Key::Enter => {
                // Enter opens the selected transaction's first
                // step location (after-path parent), like the
                // storage analyzer's Enter.
                let dest = self
                    .journal_dlg
                    .as_ref()
                    .and_then(|d| d.selected_id())
                    .and_then(|id| {
                        self.journal.journal.get(id).and_then(|txn| {
                            txn.steps.first().map(|step| {
                                let (_, after) = step.kind.before_after();
                                if after.is_dir() {
                                    after.to_path_buf()
                                } else {
                                    after
                                        .parent()
                                        .map(|p| p.to_path_buf())
                                        .unwrap_or_else(|| after.to_path_buf())
                                }
                            })
                        })
                    });
                if let Some(dest) = dest {
                    if dest.is_dir() {
                        self.journal_dlg = None;
                        self.navigate(dest);
                    } else if let Some(dlg) = &mut self.journal_dlg {
                        dlg.status = i18n::tf(
                            "jrnl.location_gone",
                            &[("path", &dest.display().to_string())],
                        );
                    }
                }
            }
            Key::Char('b') | Key::Char('B') => self.journal_action("rollback", window),
            Key::Char('f') | Key::Char('F') => self.journal_action("rollforward", window),
            Key::Char('u') | Key::Char('U') => self.journal_action("undo", window),
            Key::Char('y') | Key::Char('Y') => self.journal_action("redo", window),
            Key::Char('p') | Key::Char('P') => self.journal_action("prune", window),
            Key::Char('r') | Key::Char('R') => self.journal_action("reload", window),
            Key::Char('c') | Key::Char('C') => self.journal_action("copy", window),
            _ => {}
        }
        true
    }

    pub(crate) fn journal_wheel(&mut self, delta_y: f32) -> bool {
        let Some(dlg) = &mut self.journal_dlg else {
            return false;
        };
        let max = dlg.rows.len().saturating_sub(VISIBLE);
        let step = if delta_y > 0.0 { 1 } else { -1isize };
        dlg.scroll = (dlg.scroll as isize + step).clamp(0, max as isize) as usize;
        true
    }

    pub(crate) fn journal_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        if self.journal_dlg.is_none() {
            return false;
        }
        let (_, acts) = journal_layout(w, h);
        let pt = Point::new(x, y);
        for (act, rect) in acts {
            if rect.contains(pt) {
                match act {
                    JrnlAct::Filter(i) => {
                        if let Some(dlg) = &mut self.journal_dlg {
                            dlg.filter = FILTERS[i];
                            dlg.selected = 0;
                            dlg.scroll = 0;
                            dlg.detail_scroll = 0;
                            dlg.confirm = None;
                        }
                        self.journal_rebuild();
                    }
                    JrnlAct::Button(id) => self.journal_action(id, window),
                    JrnlAct::Row(row) => {
                        if let Some(dlg) = &mut self.journal_dlg {
                            let idx = dlg.scroll + row;
                            if idx < dlg.rows.len() {
                                dlg.selected = idx;
                                dlg.detail_scroll = 0;
                                dlg.confirm = None;
                            }
                        }
                    }
                }
                return true;
            }
        }
        true
    }

    pub(crate) fn draw_journal(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.journal_dlg else { return };
        let t = &self.theme;
        let r = draw_modal_frame(
            self,
            p,
            text,
            w,
            h,
            &i18n::t("jrnl.title"),
            &i18n::tf(
                "jrnl.subtitle",
                &[("path", &self.journal.store.path().display().to_string())],
            ),
        );
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        let seg_w = (cw - 16.0) / 3.0;
        for (i, filter) in FILTERS.iter().enumerate() {
            draw_segment(
                self,
                p,
                text,
                Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
                &i18n::t(filter.label_key()),
                dlg.filter == *filter,
            );
        }
        text.draw(
            p,
            &text.fit(&dlg.status, 12.5, cw),
            cx,
            r.top() + 158.0,
            12.5,
            if dlg.confirm.is_some() {
                t.accent
            } else {
                t.text_muted
            },
        );
        // Transaction rows, newest first.
        let list_top = r.top() + 178.0;
        if dlg.rows.is_empty() {
            text.draw(
                p,
                &text.fit(&i18n::t("jrnl.empty"), 13.0, cw),
                cx + 10.0,
                list_top + 19.0,
                13.0,
                t.text_muted,
            );
        }
        for (row, id) in dlg.rows.iter().skip(dlg.scroll).take(VISIBLE).enumerate() {
            let Some(txn) = self.journal.journal.get(*id) else {
                continue;
            };
            let y = list_top + row as f32 * 30.0;
            let idx = dlg.scroll + row;
            if idx == dlg.selected {
                p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.surface_selected);
            } else if row % 2 == 0 {
                p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.background);
            }
            let label = format!("#{} {}", txn.id, txn.describe());
            text.draw(
                p,
                &text.fit(&label, 13.0, (cw - 330.0).max(40.0)),
                cx + 10.0,
                y + 19.0,
                13.0,
                t.text,
            );
            let detail = i18n::tf(
                "jrnl.row_detail",
                &[
                    ("state", &i18n::t(state_key(txn.state))),
                    ("date", &i18n::fmt_date(txn.created_unix)),
                    ("done", &i18n::fmt_int(txn.done_steps() as i64)),
                    ("steps", &i18n::fmt_int(txn.steps.len() as i64)),
                ],
            );
            let dw = text.width(&detail, 12.5);
            text.draw(
                p,
                &detail,
                r.right() - 34.0 - dw,
                y + 19.0,
                12.5,
                if txn.state.needs_recovery_check() {
                    t.accent
                } else {
                    t.text_muted
                },
            );
        }
        // Detail pane: selected transaction's steps with live
        // verdicts for interrupted transactions.
        let detail_top = list_top + VISIBLE as f32 * 30.0 + 14.0;
        if let Some(txn) = dlg
            .selected_id()
            .and_then(|id| self.journal.journal.get(id))
        {
            text.draw(
                p,
                &text.fit(
                    &i18n::tf(
                        "jrnl.detail_title",
                        &[
                            ("id", &i18n::fmt_int(txn.id as i64)),
                            ("state", &i18n::t(state_key(txn.state))),
                        ],
                    ),
                    12.5,
                    cw,
                ),
                cx,
                detail_top,
                12.5,
                t.text_muted,
            );
            for (row, step) in txn
                .steps
                .iter()
                .skip(dlg.detail_scroll)
                .take(DETAIL_VISIBLE)
                .enumerate()
            {
                let mut line = format!(
                    "[{}] {}",
                    i18n::t(step_state_key(step.state)),
                    step.kind.describe()
                );
                if txn.state.needs_recovery_check() && step.state != StepState::Skipped {
                    line.push_str(" — ");
                    line.push_str(&verdict_text(&assess_step(&step.kind, &probe_existence)));
                }
                if let Some(error) = &step.error {
                    line.push_str(&format!(" ({error})"));
                }
                text.draw(
                    p,
                    &text.fit(&line, 12.0, cw - 20.0),
                    cx + 10.0,
                    detail_top + 22.0 + row as f32 * 22.0,
                    12.0,
                    t.text,
                );
            }
            if txn.steps.len() > DETAIL_VISIBLE {
                text.draw(
                    p,
                    &i18n::tf(
                        "common.more",
                        &[(
                            "count",
                            &i18n::fmt_int((txn.steps.len() - DETAIL_VISIBLE) as i64),
                        )],
                    ),
                    cx + 10.0,
                    detail_top + 22.0 + DETAIL_VISIBLE as f32 * 22.0,
                    11.5,
                    t.text_muted,
                );
            }
        }
        let fy = r.bottom() - 60.0;
        text.draw(
            p,
            &text.fit(&i18n::t("jrnl.hint"), 11.5, cw),
            cx,
            fy - 14.0,
            11.5,
            t.text_muted,
        );
        let summary = self.journal.journal.summary();
        let mut x = cx;
        for (id, width) in FOOTER {
            let enabled = match id {
                "rollback" | "rollforward" => summary.needs_recovery > 0,
                "undo" => summary.undoable,
                "redo" => summary.redoable,
                "prune" => summary.transactions > JOURNAL_PRUNE_KEEP,
                _ => true,
            };
            let armed = dlg.confirm.is_some()
                && matches!(
                    (id, dlg.confirm),
                    ("rollback", Some(Confirm::Rollback))
                        | ("rollforward", Some(Confirm::RollForward))
                        | ("undo", Some(Confirm::Undo))
                        | ("redo", Some(Confirm::Redo))
                        | ("prune", Some(Confirm::Prune))
                );
            draw_button(
                self,
                p,
                text,
                Rect::new(x, fy, width, 36.0),
                &self.journal_button_label(id),
                armed,
                enabled,
            );
            x += width + 8.0;
        }
    }

    pub(crate) fn jrnl_row_rect(w: f32, h: f32, visible: usize) -> Rect {
        let r = modal_rect(w, h);
        Rect::new(
            r.left() + 24.0,
            r.top() + 178.0 + visible as f32 * 30.0,
            r.width() - 48.0,
            28.0,
        )
    }

    pub(crate) fn jrnl_button_rect(&self, w: f32, h: f32, id: &str) -> Rect {
        let r = modal_rect(w, h);
        let cx = r.left() + 24.0;
        if id == "filter" {
            let seg_w = (r.width() - 64.0) / 3.0;
            return Rect::new(cx, r.top() + 96.0, seg_w, 34.0);
        }
        let fy = r.bottom() - 60.0;
        let mut x = cx;
        for (button, width) in FOOTER {
            if button == id {
                return Rect::new(x, fy, width, 36.0);
            }
            x += width + 8.0;
        }
        Rect::new(cx, fy, 90.0, 36.0)
    }

    /// Row label/detail pairs for the a11y tree (visible rows).
    pub(crate) fn journal_a11y_rows(&self) -> Vec<(usize, String)> {
        let Some(dlg) = &self.journal_dlg else {
            return Vec::new();
        };
        dlg.rows
            .iter()
            .enumerate()
            .skip(dlg.scroll)
            .take(VISIBLE)
            .filter_map(|(index, id)| {
                self.journal.journal.get(*id).map(|txn| {
                    (
                        index,
                        format!(
                            "#{} {} {} {}",
                            txn.id,
                            txn.describe(),
                            i18n::t(state_key(txn.state)),
                            i18n::fmt_date(txn.created_unix)
                        ),
                    )
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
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
            std::env::temp_dir().join(format!("crabby-journal-depth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn app_with_journal(dir: &Path) -> App {
        let mut app = App::new();
        app.wizard = None;
        app.journal = JournalService::at(dir.join("operation-journal.txt"));
        app.navigate(dir.to_path_buf());
        app.wait_for_load(Duration::from_secs(5));
        app
    }

    #[test]
    fn push_undo_journals_and_survives_reload() {
        let dir = temp_dir("push");
        let from = dir.join("a.txt");
        let to = dir.join("b.txt");
        std::fs::write(&to, b"moved").unwrap();
        let mut app = app_with_journal(&dir);
        app.push_undo(ops::UndoAction::Rename {
            from: from.clone(),
            to: to.clone(),
        });
        assert_eq!(app.undo_stack.undo_depth(), 1);
        assert_eq!(app.journal.journal.transactions.len(), 1);
        // Reload from disk: the record is really persisted.
        let reloaded = JournalService::at(dir.join("operation-journal.txt"));
        assert_eq!(reloaded.journal.transactions.len(), 1);
        assert_eq!(
            reloaded.journal.transactions[0].state,
            TransactionState::Committed
        );
        // Chmod has no journal kind: in-memory only, honestly.
        app.push_undo(ops::UndoAction::Chmod {
            path: to.clone(),
            from: 0o644,
            to: 0o600,
        });
        assert_eq!(app.journal.journal.transactions.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_undo_redo_roundtrip() {
        let dir = temp_dir("undo");
        let from = dir.join("a.txt");
        let to = dir.join("b.txt");
        std::fs::write(&to, b"moved").unwrap();
        let mut app = app_with_journal(&dir);
        app.push_undo(ops::UndoAction::Rename {
            from: from.clone(),
            to: to.clone(),
        });
        // Simulate restart: in-memory stack gone, journal kept.
        app.undo_stack = ops::UndoStack::new();
        let undone = app.journal_undo().expect("undoable").unwrap();
        assert!(!undone.is_empty());
        assert!(from.exists() && !to.exists());
        assert_eq!(
            app.journal.journal.transactions[0].state,
            TransactionState::Undone
        );
        app.journal_redo().expect("redoable").unwrap();
        assert!(!from.exists() && to.exists());
        assert_eq!(
            app.journal.journal.transactions[0].state,
            TransactionState::Redone
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journaled_batch_rename_write_ahead_and_undo() {
        let dir = temp_dir("batch");
        std::fs::write(dir.join("one.txt"), b"1").unwrap();
        std::fs::write(dir.join("two.txt"), b"2").unwrap();
        let mut app = app_with_journal(&dir);
        let spec = crabby_core::RenameSpec {
            pattern: "{name}-renamed.{ext}".to_string(),
            ..Default::default()
        };
        let new_paths = app
            .journaled_batch_rename(&[dir.join("one.txt"), dir.join("two.txt")], &spec)
            .unwrap();
        assert_eq!(new_paths[0], dir.join("one-renamed.txt"));
        assert!(dir.join("one-renamed.txt").exists());
        assert_eq!(app.journal.journal.transactions.len(), 1);
        let txn = &app.journal.journal.transactions[0];
        assert_eq!(txn.state, TransactionState::Committed);
        assert_eq!(txn.done_steps(), 2);
        assert_eq!(app.undo_stack.undo_depth(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_dialog_rollback_two_step() {
        let dir = temp_dir("recovery");
        let from = dir.join("a.txt");
        let to = dir.join("b.txt");
        std::fs::write(&to, b"half-applied").unwrap();
        let mut app = app_with_journal(&dir);
        // Seed an interrupted transaction as a crash would.
        let id = app
            .journal
            .journal
            .begin(
                "Batch rename 1 items",
                vec![JournalStep::done(JournalStepKind::Rename {
                    from: from.clone(),
                    to: to.clone(),
                })],
                now_unix(),
            )
            .unwrap();
        app.journal
            .journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        app.journal.save();
        assert_eq!(app.journal.needs_recovery(), 1);
        app.open_journal();
        assert_eq!(app.journal_dlg.as_ref().unwrap().rows, vec![id]);
        // First press arms, second executes.
        let mut window = FakeWindow::default();
        app.journal_action("rollback", &mut window);
        assert!(to.exists() && !from.exists(), "armed only");
        app.journal_action("rollback", &mut window);
        assert!(from.exists() && !to.exists(), "rolled back");
        assert_eq!(
            app.journal.journal.get(id).unwrap().state,
            TransactionState::Aborted
        );
        assert_eq!(app.journal.needs_recovery(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_journal_disables_recording() {
        let dir = temp_dir("corrupt");
        let path = dir.join("operation-journal.txt");
        std::fs::write(&path, "not a journal\n").unwrap();
        let mut service = JournalService::at(path.clone());
        assert!(service.load_error.is_some());
        assert!(!service.writable());
        let recorded = service.record_committed(
            "x",
            vec![JournalStep::done(JournalStepKind::CreateDir {
                path: dir.join("new"),
            })],
        );
        assert!(recorded.is_none());
        // The unreadable file is never overwritten.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a journal\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
