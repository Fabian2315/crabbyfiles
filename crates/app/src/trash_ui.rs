//! Trash browser (Explorer surface over core `trash_service`):
//! the place the delete confirmation always promised — items
//! deleted to the freedesktop Trash can be inspected (original
//! location, deletion date, size), restored (unique sibling
//! when the original spot is occupied again), permanently
//! deleted one at a time, or emptied wholesale. Permanent
//! actions need a second confirming press/click; nothing here
//! deletes on first contact. Sort order cycles (S), Space
//! checks items for batch restore/delete, P previews a
//! retention prune (Shift+P cycles the 30/90/365-day horizon,
//! second P applies exactly the fingerprinted plan), and H
//! runs the structural health check (second H purges orphans
//! only; malformed-but-paired entries are left for hand
//! recovery). On Windows/macOS deletions go to
//! the OS Recycle Bin/Trash, so this browser states that
//! honestly instead of pretending to list them.
//!
//! Depth (Explorer next9): filter by name/original path
//! (`/` focuses the field), sort cycle (newest/oldest/name/
//! size/path), restore into the current folder, aggregate
//! stats, structural health check with orphan purge, and a
//! retention prune (30/90/365-day horizon) whose reviewed plan is bound to
//! its core fingerprint — the second press deletes exactly
//! the planned set, never whatever drifted in meanwhile.
//!
//! Multi-volume (chief lane 1, 2026-12-22): the listing merges
//! the home trash with every per-volume `.Trash/<uid>` /
//! `.Trash-<uid>` root core discovers; rows from a volume name
//! their mount, checked items are keyed by root+name (the same
//! trash name on two volumes is two items), and restore /
//! delete / empty / prune / health / orphan purge all route
//! to the owning root. A root that cannot be read is counted
//! in the summary instead of hiding the others.

use crate::*;

const TRASH_VISIBLE: usize = 6;
/// Button ids in draw/click order (two rows of four).
pub(crate) const TRASH_BUTTONS: [&str; 8] = [
    "restore",
    "restore-here",
    "delete",
    "empty",
    "sort",
    "prune",
    "purge",
    "close",
];
const TRASH_ROW_H: f32 = 46.0;

/// Pending permanent action awaiting its second confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrashConfirm {
    DeleteSelected,
    EmptyAll,
    PurgeOrphans,
}

pub(crate) struct TrashDlg {
    pub entries: Vec<crabby_core::RootedTrashEntry>,
    /// Trash roots that could not be listed last refresh.
    pub problems: usize,
    pub selected: usize,
    pub scroll: usize,
    pub confirm: Option<TrashConfirm>,
    /// Status line inside the dialog (last action result).
    pub note: String,
    /// Filter field (name / original path); `/` focuses it.
    pub query: TextField,
    pub search_focus: bool,
    pub sort: crabby_core::TrashSort,
    /// Checked items (root+name) for batch restore/delete;
    /// empty means actions apply to the selected row only.
    pub checked: std::collections::HashSet<crabby_core::TrashEntryKey>,
    /// Retention horizon for the next prune preview.
    pub prune_days: i64,
    /// Reviewed prune plan awaiting its confirming press
    /// (button, chip, or second P all apply this same plan).
    pub prune: Option<crabby_core::PrunePlan>,
    /// Health check found orphans; next H purges them.
    pub health_armed: bool,
}

impl TrashDlg {
    pub(crate) fn new(entries: Vec<crabby_core::RootedTrashEntry>) -> TrashDlg {
        TrashDlg {
            entries,
            problems: 0,
            selected: 0,
            scroll: 0,
            confirm: None,
            note: String::new(),
            query: TextField::new(ui::WidgetId(61), &i18n::t("trashui.search_ph")),
            search_focus: false,
            sort: crabby_core::TrashSort::DeletedNewest,
            checked: std::collections::HashSet::new(),
            prune_days: 30,
            prune: None,
            health_armed: false,
        }
    }

    fn sort_label_key(sort: crabby_core::TrashSort) -> &'static str {
        match sort {
            crabby_core::TrashSort::DeletedNewest => "trashui.sort_newest",
            crabby_core::TrashSort::DeletedOldest => "trashui.sort_oldest",
            crabby_core::TrashSort::NameAsc => "trashui.sort_name",
            crabby_core::TrashSort::SizeLargest => "trashui.sort_size",
            crabby_core::TrashSort::OriginalPathAsc => "trashui.sort_path",
        }
    }

    fn next_sort(sort: crabby_core::TrashSort) -> crabby_core::TrashSort {
        match sort {
            crabby_core::TrashSort::DeletedNewest => crabby_core::TrashSort::DeletedOldest,
            crabby_core::TrashSort::DeletedOldest => crabby_core::TrashSort::NameAsc,
            crabby_core::TrashSort::NameAsc => crabby_core::TrashSort::SizeLargest,
            crabby_core::TrashSort::SizeLargest => crabby_core::TrashSort::OriginalPathAsc,
            crabby_core::TrashSort::OriginalPathAsc => crabby_core::TrashSort::DeletedNewest,
        }
    }

    /// Items a batch action applies to: checked set when
    /// non-empty (in listing order), else the selected row.
    /// Keys carry the owning root, so a same-named item on
    /// another volume is never swept into the batch.
    fn action_keys(&self) -> Vec<crabby_core::TrashEntryKey> {
        if self.checked.is_empty() {
            self.entries
                .get(self.selected)
                .map(|e| vec![e.key()])
                .unwrap_or_default()
        } else {
            self.entries
                .iter()
                .filter(|e| self.checked.contains(&e.key()))
                .map(|e| e.key())
                .collect()
        }
    }
}

impl TrashDlg {
    fn clamp(&mut self) {
        if self.entries.is_empty() {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(self.entries.len() - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + TRASH_VISIBLE {
            self.scroll = self.selected + 1 - TRASH_VISIBLE;
        }
    }

    fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.entry.size.bytes).sum()
    }
}

impl App {
    /// Open the Trash browser (command palette).
    pub(crate) fn open_trash_browser(&mut self) {
        let listing = crabby_core::MultiTrash::discover_current()
            .entries(crabby_core::TrashSort::DeletedNewest);
        let mut dlg = TrashDlg::new(listing.entries);
        dlg.problems = listing.problems.len();
        self.trash_dlg = Some(dlg);
        self.focus = Focus::None;
    }

    fn refresh_trash_dlg(&mut self, note: String) {
        let multi = crabby_core::MultiTrash::discover_current();
        if let Some(dlg) = &mut self.trash_dlg {
            let listing = multi.search_entries(dlg.query.text(), dlg.sort);
            dlg.entries = listing.entries;
            dlg.problems = listing.problems.len();
            dlg.confirm = None;
            dlg.prune = None;
            dlg.health_armed = false;
            dlg.checked
                .retain(|key| dlg.entries.iter().any(|e| &e.key() == key));
            dlg.note = note;
            dlg.clamp();
        }
        self.reload();
    }

    /// Re-list under the current filter/sort without a note.
    fn relist_trash_dlg(&mut self) {
        let multi = crabby_core::MultiTrash::discover_current();
        if let Some(dlg) = &mut self.trash_dlg {
            let listing = multi.search_entries(dlg.query.text(), dlg.sort);
            dlg.entries = listing.entries;
            dlg.problems = listing.problems.len();
            dlg.confirm = None;
            dlg.prune = None;
            dlg.health_armed = false;
            dlg.clamp();
        }
    }

    pub(crate) fn trash_text(&mut self, s: &str) -> bool {
        let Some(dlg) = &mut self.trash_dlg else {
            return false;
        };
        if dlg.search_focus {
            dlg.query.insert(s);
            self.relist_trash_dlg();
        }
        true
    }

    pub(crate) fn trash_sort_label(sort: crabby_core::TrashSort) -> String {
        i18n::t(TrashDlg::sort_label_key(sort))
    }

    pub(crate) fn trash_button_label(&self, id: &str) -> String {
        match id {
            "restore" => i18n::t("trashui.restore"),
            "restore-here" => i18n::t("trashui.restore_here"),
            "delete" => i18n::t("trashui.delete_forever"),
            "empty" => i18n::t("trashui.empty_all"),
            "sort" => i18n::tf(
                "trashui.sort",
                &[(
                    "sort",
                    &Self::trash_sort_label(
                        self.trash_dlg.as_ref().map(|d| d.sort).unwrap_or_default(),
                    ),
                )],
            ),
            "prune" => i18n::t("trashui.prune"),
            "purge" => i18n::t("trashui.purge"),
            _ => i18n::t("common.close"),
        }
    }

    pub(crate) fn trash_action(&mut self, id: &str) {
        match id {
            "restore" => self.trash_restore_selected(),
            "restore-here" => self.trash_restore_here(),
            "delete" => self.trash_delete_selected(),
            "empty" => self.trash_empty_all(),
            "sort" => self.trash_cycle_sort(),
            "prune" => self.trash_prune(false),
            "purge" => self.trash_purge_orphans(),
            "health" => self.trash_health(),
            "search" => {
                if let Some(dlg) = &mut self.trash_dlg {
                    dlg.search_focus = true;
                }
            }
            _ => self.trash_dlg = None,
        }
    }

    fn trash_restore_here(&mut self) {
        let Some(dlg) = &self.trash_dlg else { return };
        let Some(entry) = dlg.entries.get(dlg.selected) else {
            return;
        };
        let key = entry.key();
        let label = entry.item.original_name();
        let dest_dir = self.tab_ref().current.clone();
        let multi = crabby_core::MultiTrash::discover_current();
        match multi.restore_to(&key, &dest_dir) {
            Ok(dest) => {
                let note = i18n::tf(
                    "trashui.restored",
                    &[("name", &label), ("path", &dest.display().to_string())],
                );
                self.tab().status = note.clone();
                self.refresh_trash_dlg(note);
            }
            Err(error) => {
                if let Some(dlg) = &mut self.trash_dlg {
                    dlg.note = i18n::tf(
                        "trashui.failed",
                        &[("name", &label), ("error", &error.to_string())],
                    );
                }
            }
        }
    }

    fn trash_purge_orphans(&mut self) {
        let armed = self
            .trash_dlg
            .as_ref()
            .is_some_and(|d| d.confirm == Some(TrashConfirm::PurgeOrphans));
        if !armed {
            if let Some(dlg) = &mut self.trash_dlg {
                dlg.confirm = Some(TrashConfirm::PurgeOrphans);
                dlg.note = i18n::t("trashui.purge_confirm");
            }
            return;
        }
        let multi = crabby_core::MultiTrash::discover_current();
        let (purge, problems) = multi.purge_orphans();
        let mut note = i18n::tf(
            "trashui.purged",
            &[
                ("files", &i18n::fmt_int(purge.files_removed as i64)),
                ("infos", &i18n::fmt_int(purge.infos_removed as i64)),
            ],
        );
        if !problems.is_empty() {
            note.push_str(" · ");
            note.push_str(&i18n::tf(
                "trashui.roots_unavailable",
                &[("count", &i18n::fmt_int(problems.len() as i64))],
            ));
        }
        self.refresh_trash_dlg(note);
    }

    fn trash_restore_selected(&mut self) {
        let Some(dlg) = &self.trash_dlg else { return };
        let keys = dlg.action_keys();
        if keys.is_empty() {
            return;
        }
        let multi = crabby_core::MultiTrash::discover_current();
        if keys.len() == 1 {
            let label = dlg
                .entries
                .iter()
                .find(|e| e.key() == keys[0])
                .map(|e| e.item.original_name())
                .unwrap_or_default();
            match multi.restore_with(&keys[0], crabby_core::RestorePolicy::UniqueSibling) {
                Ok(dest) => {
                    let note = i18n::tf(
                        "trashui.restored",
                        &[("name", &label), ("path", &dest.display().to_string())],
                    );
                    self.tab().status = note.clone();
                    self.refresh_trash_dlg(note);
                }
                Err(error) => {
                    if let Some(dlg) = &mut self.trash_dlg {
                        dlg.note = i18n::tf(
                            "trashui.failed",
                            &[("name", &label), ("error", &error.to_string())],
                        );
                    }
                }
            }
            return;
        }
        let report = multi.restore_many(&keys, crabby_core::RestorePolicy::UniqueSibling);
        let note = i18n::tf(
            "trashui.restored_many",
            &[
                ("count", &i18n::fmt_int(report.done_count() as i64)),
                ("failed", &i18n::fmt_int(report.failed_count() as i64)),
            ],
        );
        self.tab().status = note.clone();
        self.refresh_trash_dlg(note);
    }

    fn trash_delete_selected(&mut self) {
        let Some(dlg) = &self.trash_dlg else { return };
        if dlg.confirm != Some(TrashConfirm::DeleteSelected) {
            if let Some(dlg) = &mut self.trash_dlg {
                dlg.confirm = Some(TrashConfirm::DeleteSelected);
            }
            return;
        }
        let keys = dlg.action_keys();
        if keys.is_empty() {
            return;
        }
        let multi = crabby_core::MultiTrash::discover_current();
        if keys.len() == 1 {
            let label = dlg
                .entries
                .iter()
                .find(|e| e.key() == keys[0])
                .map(|e| e.item.original_name())
                .unwrap_or_default();
            match multi.delete_item(&keys[0]) {
                Ok(()) => {
                    let note = i18n::tf("trashui.deleted", &[("name", &label)]);
                    self.refresh_trash_dlg(note);
                }
                Err(error) => {
                    if let Some(dlg) = &mut self.trash_dlg {
                        dlg.confirm = None;
                        dlg.note = i18n::tf(
                            "trashui.failed",
                            &[("name", &label), ("error", &error.to_string())],
                        );
                    }
                }
            }
            return;
        }
        let report = multi.delete_many(&keys);
        let note = i18n::tf(
            "trashui.deleted_many",
            &[
                ("count", &i18n::fmt_int(report.done_count() as i64)),
                ("failed", &i18n::fmt_int(report.failed_count() as i64)),
            ],
        );
        self.refresh_trash_dlg(note);
    }

    fn trash_cycle_sort(&mut self) {
        let Some(dlg) = &mut self.trash_dlg else {
            return;
        };
        let selected_key = dlg.entries.get(dlg.selected).map(|e| e.key());
        dlg.sort = TrashDlg::next_sort(dlg.sort);
        let listing =
            crabby_core::MultiTrash::discover_current().search_entries(dlg.query.text(), dlg.sort);
        dlg.entries = listing.entries;
        dlg.problems = listing.problems.len();
        if let Some(key) = selected_key {
            if let Some(index) = dlg.entries.iter().position(|e| e.key() == key) {
                dlg.selected = index;
            }
        }
        dlg.confirm = None;
        dlg.prune = None;
        dlg.health_armed = false;
        dlg.note = i18n::tf(
            "trashui.sort_label",
            &[("sort", &i18n::t(TrashDlg::sort_label_key(dlg.sort)))],
        );
        dlg.clamp();
    }

    fn trash_toggle_checked(&mut self) {
        if let Some(dlg) = &mut self.trash_dlg {
            if let Some(entry) = dlg.entries.get(dlg.selected) {
                let key = entry.key();
                if !dlg.checked.remove(&key) {
                    dlg.checked.insert(key);
                }
                dlg.confirm = None;
            }
        }
    }

    /// P: preview a retention prune, second P applies exactly
    /// the reviewed (fingerprinted) plan. Shift+P cycles the
    /// horizon and clears any preview.
    fn trash_prune(&mut self, cycle_horizon: bool) {
        let Some(dlg) = &self.trash_dlg else { return };
        if cycle_horizon {
            if let Some(dlg) = &mut self.trash_dlg {
                dlg.prune_days = match dlg.prune_days {
                    30 => 90,
                    90 => 365,
                    _ => 30,
                };
                dlg.prune = None;
                dlg.note = i18n::tf(
                    "trashui.prune_horizon",
                    &[("days", &i18n::fmt_int(dlg.prune_days))],
                );
            }
            return;
        }
        let multi = crabby_core::MultiTrash::discover_current();
        if let Some(plan) = dlg.prune.clone() {
            let fingerprint = plan.fingerprint();
            let bytes = plan.bytes_to_reclaim;
            match multi.apply_prune(&plan, &fingerprint) {
                Ok(report) => {
                    let note = i18n::tf(
                        "trashui.prune_done",
                        &[
                            ("count", &i18n::fmt_int(report.done_count() as i64)),
                            ("size", &i18n::fmt_size(bytes)),
                            ("failed", &i18n::fmt_int(report.failed_count() as i64)),
                        ],
                    );
                    self.tab().status = note.clone();
                    self.refresh_trash_dlg(note);
                }
                Err(error) => {
                    if let Some(dlg) = &mut self.trash_dlg {
                        dlg.prune = None;
                        dlg.note = error.to_string();
                    }
                }
            }
            return;
        }
        let policy = crabby_core::RetentionPolicy {
            max_age_days: Some(dlg.prune_days),
            ..Default::default()
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let (plan, _problems) = multi.plan_prune(&policy, now);
        match Ok::<_, std::io::Error>(plan) {
            Ok(plan) if plan.is_empty() => {
                if let Some(dlg) = &mut self.trash_dlg {
                    dlg.note = i18n::tf(
                        "trashui.prune_none",
                        &[("days", &i18n::fmt_int(dlg.prune_days))],
                    );
                }
            }
            Ok(plan) => {
                let note = i18n::tf(
                    "trashui.prune_preview",
                    &[
                        ("count", &i18n::fmt_int(plan.candidates.len() as i64)),
                        ("size", &i18n::fmt_size(plan.bytes_to_reclaim)),
                        ("days", &i18n::fmt_int(dlg.prune_days)),
                    ],
                );
                if let Some(dlg) = &mut self.trash_dlg {
                    dlg.prune = Some(plan);
                    dlg.confirm = None;
                    dlg.note = note;
                }
            }
            Err(error) => {
                if let Some(dlg) = &mut self.trash_dlg {
                    dlg.note = error.to_string();
                }
            }
        }
    }

    /// H: structural health check; second H purges orphans
    /// only (malformed-but-paired payloads stay recoverable).
    fn trash_health(&mut self) {
        let Some(dlg) = &self.trash_dlg else { return };
        let multi = crabby_core::MultiTrash::discover_current();
        if dlg.health_armed {
            let (purge, _problems) = multi.purge_orphans();
            let note = i18n::tf(
                "trashui.health_purged",
                &[
                    ("files", &i18n::fmt_int(purge.files_removed as i64)),
                    ("infos", &i18n::fmt_int(purge.infos_removed as i64)),
                ],
            );
            self.refresh_trash_dlg(note);
            return;
        }
        let health = multi.health();
        if health.is_clean() {
            if let Some(dlg) = &mut self.trash_dlg {
                dlg.note = i18n::tf(
                    "trashui.health_clean",
                    &[("healthy", &i18n::fmt_int(health.healthy_items() as i64))],
                );
            }
        } else {
            let orphans = health.orphan_count();
            let mut note = i18n::tf(
                "trashui.health_problems",
                &[
                    ("orphans", &i18n::fmt_int(orphans as i64)),
                    ("malformed", &i18n::fmt_int(health.malformed_count() as i64)),
                    ("healthy", &i18n::fmt_int(health.healthy_items() as i64)),
                ],
            );
            if !health.problems.is_empty() {
                note.push_str(" · ");
                note.push_str(&i18n::tf(
                    "trashui.roots_unavailable",
                    &[("count", &i18n::fmt_int(health.problems.len() as i64))],
                ));
            }
            if let Some(dlg) = &mut self.trash_dlg {
                // Arm only when there is something purgeable.
                dlg.health_armed = orphans > 0;
                dlg.confirm = None;
                dlg.note = note;
            }
        }
    }

    fn trash_empty_all(&mut self) {
        let Some(dlg) = &self.trash_dlg else { return };
        if dlg.entries.is_empty() {
            return;
        }
        if dlg.confirm != Some(TrashConfirm::EmptyAll) {
            if let Some(dlg) = &mut self.trash_dlg {
                dlg.confirm = Some(TrashConfirm::EmptyAll);
            }
            return;
        }
        let multi = crabby_core::MultiTrash::discover_current();
        let (count, problems) = multi.empty_all();
        let mut note = i18n::tf(
            "trashui.emptied",
            &[("count", &i18n::fmt_int(count as i64))],
        );
        if !problems.is_empty() {
            note.push_str(" · ");
            note.push_str(&i18n::tf(
                "trashui.roots_unavailable",
                &[("count", &i18n::fmt_int(problems.len() as i64))],
            ));
        }
        self.tab().status = note.clone();
        self.refresh_trash_dlg(note);
    }

    pub(crate) fn trash_rect(dlg: &TrashDlg, w: f32, h: f32) -> Rect {
        let bw = 700.0f32.min(w - 40.0);
        let rows = dlg.entries.len().clamp(1, TRASH_VISIBLE) as f32;
        let bh = 156.0 + rows * TRASH_ROW_H + 164.0;
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(16.0), bw, bh)
    }

    pub(crate) fn trash_search_rect(r: Rect) -> Rect {
        Rect::new(r.left() + 24.0, r.top() + 112.0, r.width() - 48.0, 36.0)
    }

    pub(crate) fn trash_row_rect(r: Rect, visible_row: usize) -> Rect {
        Rect::new(
            r.left() + 16.0,
            r.top() + 156.0 + visible_row as f32 * TRASH_ROW_H,
            r.width() - 32.0,
            TRASH_ROW_H - 4.0,
        )
    }

    /// Footer buttons, two rows of four (TRASH_BUTTONS order).
    pub(crate) fn trash_button_rect(r: Rect, index: usize) -> Rect {
        let (row, col) = (index / 4, index % 4);
        let bw = (r.width() - 48.0 - 24.0) / 4.0;
        Rect::new(
            r.left() + 24.0 + col as f32 * (bw + 8.0),
            r.bottom() - 126.0 + row as f32 * 42.0,
            bw,
            34.0,
        )
    }

    fn trash_chip_rect(r: Rect, index: usize) -> Rect {
        let bw = (r.width() - 48.0 - 24.0) / 4.0;
        Rect::new(
            r.left() + 24.0 + index as f32 * (bw + 8.0),
            r.top() + 78.0,
            bw,
            28.0,
        )
    }

    pub(crate) fn draw_trash_browser(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.trash_dlg else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::trash_rect(dlg, w, h);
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
            &i18n::t("trashui.title"),
            r.left() + 24.0,
            r.top() + 40.0,
            18.0,
            t.text,
        );
        let summary = i18n::tf(
            "trashui.summary",
            &[
                ("count", &i18n::fmt_int(dlg.entries.len() as i64)),
                ("size", &i18n::fmt_size(dlg.total_bytes())),
            ],
        );
        let stats = crabby_core::trash_service::stats_of_rooted(&dlg.entries);
        let summary = format!(
            "{} · {}",
            summary,
            i18n::tf(
                "trashui.stats",
                &[
                    ("items", &i18n::fmt_int(stats.items as i64)),
                    ("dirs", &i18n::fmt_int(stats.dirs as i64)),
                    ("files", &i18n::fmt_int(stats.total_files as i64)),
                ],
            )
        );
        let summary = if dlg.problems > 0 {
            format!(
                "{} · {}",
                summary,
                i18n::tf(
                    "trashui.roots_unavailable",
                    &[("count", &i18n::fmt_int(dlg.problems as i64))],
                )
            )
        } else {
            summary
        };
        text.draw(
            p,
            &text.fit(&summary, 12.5, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 64.0,
            12.5,
            t.text_muted,
        );
        // Sort / checked / prune-horizon chip row (clickable:
        // sort cycles, prune previews/applies, health checks).
        let chips = [
            i18n::tf(
                "trashui.sort_label",
                &[("sort", &i18n::t(TrashDlg::sort_label_key(dlg.sort)))],
            ),
            i18n::tf(
                "trashui.checked",
                &[("count", &i18n::fmt_int(dlg.checked.len() as i64))],
            ),
            i18n::tf(
                "trashui.prune_chip",
                &[("days", &i18n::fmt_int(dlg.prune_days))],
            ),
            i18n::t("trashui.health_chip"),
        ];
        for (index, chip) in chips.iter().enumerate() {
            let rect = Self::trash_chip_rect(r, index);
            let armed = (index == 2 && dlg.prune.is_some()) || (index == 3 && dlg.health_armed);
            p.rounded_rect(rect, 6.0, if armed { t.danger } else { t.control });
            p.border(rect, 6.0, 1.0, t.border);
            let fitted = text.fit(chip, 11.5, rect.width() - 10.0);
            text.draw(
                p,
                &fitted,
                rect.center().x - text.width(&fitted, 11.5) / 2.0,
                rect.center().y + 4.0,
                11.5,
                if armed { t.accent_text } else { t.text_muted },
            );
        }
        self.draw_field(
            p,
            text,
            Self::trash_search_rect(r),
            &dlg.query,
            dlg.search_focus,
        );
        if dlg.entries.is_empty() {
            #[cfg(any(windows, target_os = "macos"))]
            let empty = i18n::t("trashui.empty_os");
            #[cfg(not(any(windows, target_os = "macos")))]
            let empty = if dlg.query.text().trim().is_empty() {
                i18n::t("trashui.empty")
            } else {
                i18n::t("trashui.no_match")
            };
            text.draw(
                p,
                &text.fit(&empty, 13.0, r.width() - 48.0),
                r.left() + 24.0,
                r.top() + 180.0,
                13.0,
                t.text_muted,
            );
        }
        for visible_row in 0..TRASH_VISIBLE {
            let row = dlg.scroll + visible_row;
            let Some(entry) = dlg.entries.get(row) else {
                break;
            };
            let rect = Self::trash_row_rect(r, visible_row);
            if row == dlg.selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
                p.border(rect, 6.0, 1.0, t.accent);
            }
            // Checkbox: checked items form the batch set.
            let box_rect = Rect::new(rect.left() + 12.0, rect.top() + 8.0, 16.0, 16.0);
            let checked = dlg.checked.contains(&entry.key());
            p.rounded_rect(box_rect, 3.0, if checked { t.accent } else { t.control });
            p.border(box_rect, 3.0, 1.0, t.border);
            if checked {
                text.draw(
                    p,
                    "\u{2713}",
                    box_rect.left() + 3.0,
                    box_rect.top() + 13.0,
                    12.0,
                    t.accent_text,
                );
            }
            let label = entry.item.original_name();
            let size = i18n::fmt_size(entry.size.bytes);
            let size_w = text.width(&size, 12.0);
            text.draw(
                p,
                &text.fit(&label, 14.0, rect.width() - 58.0 - size_w),
                rect.left() + 38.0,
                rect.top() + 20.0,
                14.0,
                t.text,
            );
            text.draw(
                p,
                &size,
                rect.right() - 16.0 - size_w,
                rect.top() + 20.0,
                12.0,
                t.text_muted,
            );
            let date = entry
                .item
                .deletion_date
                .replace('T', " ")
                .chars()
                .take(16)
                .collect::<String>();
            let mut sub = format!("{} · {}", entry.item.original_path.display(), date);
            let origin = entry.root.origin_label();
            if !origin.is_empty() {
                sub.push_str(" · ");
                sub.push_str(&i18n::tf("trashui.volume", &[("mount", &origin)]));
            }
            if entry.original_occupied {
                sub.push_str(" · ");
                sub.push_str(&i18n::t("trashui.occupied"));
            }
            if let Some(days) = entry.age_days(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            ) {
                sub.push_str(" · ");
                sub.push_str(&i18n::tf(
                    "trashui.age_days",
                    &[("days", &i18n::fmt_int(days))],
                ));
            }
            text.draw(
                p,
                &text.fit(&sub, 11.5, rect.width() - 54.0),
                rect.left() + 38.0,
                rect.top() + 37.0,
                11.5,
                t.text_muted,
            );
        }
        // Note / confirm line.
        let note = match dlg.confirm {
            Some(TrashConfirm::DeleteSelected) => i18n::t("trashui.confirm_delete"),
            Some(TrashConfirm::EmptyAll) => i18n::t("trashui.confirm_empty"),
            Some(TrashConfirm::PurgeOrphans) => dlg.note.clone(),
            None => dlg.note.clone(),
        };
        if !note.is_empty() {
            let color = if dlg.confirm.is_some() {
                t.danger
            } else {
                t.text_muted
            };
            text.draw(
                p,
                &text.fit(&note, 12.0, r.width() - 48.0),
                r.left() + 24.0,
                r.bottom() - 140.0 + 14.0,
                12.0,
                color,
            );
        }
        for (index, id) in TRASH_BUTTONS.iter().enumerate() {
            let label = self.trash_button_label(id);
            let rect = Self::trash_button_rect(r, index);
            let armed = (*id == "delete" && dlg.confirm == Some(TrashConfirm::DeleteSelected))
                || (*id == "empty" && dlg.confirm == Some(TrashConfirm::EmptyAll))
                || (*id == "prune" && dlg.prune.is_some())
                || (*id == "purge" && dlg.confirm == Some(TrashConfirm::PurgeOrphans));
            p.rounded_rect(rect, 6.0, if armed { t.danger } else { t.control });
            p.border(rect, 6.0, 1.0, t.border);
            let fitted = text.fit(&label, 12.5, rect.width() - 12.0);
            text.draw(
                p,
                &fitted,
                rect.center().x - text.width(&fitted, 12.5) / 2.0,
                rect.center().y + 4.5,
                12.5,
                if armed { t.accent_text } else { t.text },
            );
        }
        text.draw(
            p,
            &text.fit(&i18n::t("trashui.hint2"), 11.5, r.width() - 48.0),
            r.left() + 24.0,
            r.bottom() - 20.0,
            11.5,
            t.text_faint,
        );
    }

    pub(crate) fn trash_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(dlg) = &self.trash_dlg else {
            return false;
        };
        let r = Self::trash_rect(dlg, w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.trash_dlg = None;
            return true;
        }
        for index in 0..4 {
            if Self::trash_chip_rect(r, index).contains(pt) {
                match index {
                    0 => self.trash_cycle_sort(),
                    1 => self.trash_toggle_checked(),
                    2 => self.trash_prune(false),
                    _ => self.trash_health(),
                }
                return true;
            }
        }
        if Self::trash_search_rect(r).contains(pt) {
            if let Some(dlg) = &mut self.trash_dlg {
                dlg.search_focus = true;
            }
            return true;
        }
        for (index, id) in TRASH_BUTTONS.iter().enumerate() {
            if Self::trash_button_rect(r, index).contains(pt) {
                self.trash_action(id);
                return true;
            }
        }
        for visible_row in 0..TRASH_VISIBLE {
            if Self::trash_row_rect(r, visible_row).contains(pt) {
                let row = dlg.scroll + visible_row;
                if row < dlg.entries.len() {
                    let on_checkbox = x < Self::trash_row_rect(r, visible_row).left() + 34.0;
                    if let Some(dlg) = &mut self.trash_dlg {
                        dlg.selected = row;
                        dlg.confirm = None;
                    }
                    if on_checkbox {
                        self.trash_toggle_checked();
                    }
                }
                return true;
            }
        }
        true
    }

    pub(crate) fn trash_key(&mut self, key: Key, mods: Modifiers) -> bool {
        let Some(dlg) = &self.trash_dlg else {
            return false;
        };
        if dlg.search_focus {
            match key {
                Key::Escape => {
                    if let Some(dlg) = &mut self.trash_dlg {
                        dlg.search_focus = false;
                    }
                }
                Key::Enter => {
                    if let Some(dlg) = &mut self.trash_dlg {
                        dlg.search_focus = false;
                    }
                }
                Key::Up | Key::Down => {
                    // Fall through to row selection below by
                    // clearing focus first.
                    if let Some(dlg) = &mut self.trash_dlg {
                        dlg.search_focus = false;
                    }
                    return self.trash_key(key, mods);
                }
                _ => {
                    if let Some(dlg) = &mut self.trash_dlg {
                        Self::edit_field_key(&mut dlg.query, key, mods);
                    }
                    self.relist_trash_dlg();
                }
            }
            return true;
        }
        match key {
            Key::Escape => self.trash_dlg = None,
            Key::Char('/') => {
                if let Some(dlg) = &mut self.trash_dlg {
                    dlg.search_focus = true;
                }
            }
            Key::Enter => self.trash_restore_selected(),
            Key::Delete => self.trash_delete_selected(),
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                if let Some(dlg) = &mut self.trash_dlg {
                    let count = dlg.entries.len();
                    if count > 0 {
                        dlg.selected = match key {
                            Key::Up => dlg.selected.saturating_sub(1),
                            Key::Down => (dlg.selected + 1).min(count - 1),
                            Key::PageUp => dlg.selected.saturating_sub(TRASH_VISIBLE),
                            Key::PageDown => (dlg.selected + TRASH_VISIBLE).min(count - 1),
                            Key::Home => 0,
                            _ => count - 1,
                        };
                        dlg.confirm = None;
                        dlg.clamp();
                    }
                }
            }
            Key::Char('r' | 'R') => self.trash_restore_selected(),
            Key::Char('t' | 'T') => self.trash_restore_here(),
            Key::Char('e' | 'E') => self.trash_empty_all(),
            Key::Space => self.trash_toggle_checked(),
            Key::Char('s' | 'S') => self.trash_cycle_sort(),
            Key::Char('p') => self.trash_prune(false),
            Key::Char('P') => self.trash_prune(true),
            Key::Char('h' | 'H') => self.trash_health(),
            Key::Char('g' | 'G') => self.trash_purge_orphans(),
            Key::Char('a' | 'A') if mods.primary() => {
                if let Some(dlg) = &mut self.trash_dlg {
                    if dlg.checked.len() == dlg.entries.len() && !dlg.entries.is_empty() {
                        dlg.checked.clear();
                    } else {
                        dlg.checked = dlg.entries.iter().map(|e| e.key()).collect();
                    }
                    dlg.confirm = None;
                }
            }
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> crabby_core::RootedTrashEntry {
        entry_on("/trash", name)
    }

    fn entry_on(root: &str, name: &str) -> crabby_core::RootedTrashEntry {
        crabby_core::RootedTrashEntry {
            root: crabby_core::TrashRootRef::volume(
                PathBuf::from(root),
                PathBuf::from("/media/usb"),
            ),
            entry: crabby_core::TrashEntry {
                item: crabby_core::TrashItem {
                    name: name.to_string(),
                    name_os: std::ffi::OsString::from(name),
                    trashed_path: PathBuf::from("/trash/files").join(name),
                    original_path: PathBuf::from("/home/user").join(name),
                    deletion_date: "2026-12-18T09:15:00".to_string(),
                    is_dir: false,
                },
                size: crabby_core::TrashSize {
                    bytes: 1,
                    files: 1,
                    dirs: 0,
                    truncated: false,
                },
                deleted_unix: None,
                original_occupied: false,
            },
        }
    }

    #[test]
    fn sort_cycles_through_every_order() {
        let mut sort = crabby_core::TrashSort::DeletedNewest;
        let mut seen = vec![sort];
        for _ in 0..4 {
            sort = TrashDlg::next_sort(sort);
            seen.push(sort);
        }
        assert_eq!(seen.len(), 5);
        assert_eq!(
            TrashDlg::next_sort(sort),
            crabby_core::TrashSort::DeletedNewest
        );
    }

    #[test]
    fn action_keys_checked_set_wins_else_selected() {
        // Same trash name on two roots: checking one must not
        // sweep in the other volume's copy.
        let mut dlg = TrashDlg::new(vec![
            entry_on("/home-trash", "a"),
            entry("b"),
            entry_on("/usb-trash", "a"),
        ]);
        dlg.selected = 1;
        assert_eq!(dlg.action_keys(), vec![entry("b").key()]);
        dlg.checked.insert(entry_on("/usb-trash", "a").key());
        dlg.checked.insert(entry_on("/home-trash", "a").key());
        // Listing order, not insertion order.
        assert_eq!(
            dlg.action_keys(),
            vec![
                entry_on("/home-trash", "a").key(),
                entry_on("/usb-trash", "a").key()
            ]
        );
        dlg.checked.clear();
        dlg.entries.clear();
        assert!(dlg.action_keys().is_empty());
    }

    #[test]
    fn trash_dialog_sort_cycle_and_search_focus() {
        let mut app = App::new();
        app.open_trash_browser();
        let first = app.trash_dlg.as_ref().unwrap().sort;
        app.trash_action("sort");
        assert_ne!(app.trash_dlg.as_ref().unwrap().sort, first);
        // '/' focuses the filter; typed text filters, Esc unfocuses
        // before it closes.
        assert!(app.trash_key(Key::Char('/'), Modifiers::NONE));
        assert!(app.trash_dlg.as_ref().unwrap().search_focus);
        assert!(app.trash_text("zzz-no-match"));
        assert!(app.trash_dlg.as_ref().unwrap().entries.is_empty());
        assert!(app.trash_key(Key::Escape, Modifiers::NONE));
        assert!(app.trash_dlg.is_some());
        assert!(app.trash_key(Key::Escape, Modifiers::NONE));
        assert!(app.trash_dlg.is_none());
    }
}
