//! Cleanup recommendations dialog (Explorer surface over core
//! `cleanup`): scan the current folder on a worker thread,
//! show reclaimable categories with per-item checkboxes, and
//! move the ticked items to the trash behind a two-step
//! confirmation. Nothing is permanently deleted; undo lives
//! in the Trash browser. Installers and old large files start
//! unticked (review-first, per core policy).

use crate::*;
use crabby_core::cleanup::{CleanupCategory, CleanupReport};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

const CLEAN_VISIBLE: usize = 11;
const CLEAN_ROW_H: f32 = 34.0;

/// One flattened row: a category header (Space toggles the
/// whole category) or one candidate (Space toggles the item).
#[derive(Clone, Copy, PartialEq, Eq)]
enum CleanRow {
    Category(CleanupCategory),
    Item(usize), // index into report.candidates
}

pub(crate) struct CleanupDlg {
    pub root: PathBuf,
    report: Option<CleanupReport>,
    scanning: Option<Receiver<Result<CleanupReport, String>>>,
    cancel: Arc<AtomicBool>,
    checked: HashSet<PathBuf>,
    selected: usize,
    scroll: usize,
    confirm_trash: bool,
    /// Fingerprint of the reviewed report + ticked set,
    /// captured when the confirm arms; execution refuses if
    /// it no longer matches, so what was reviewed is what
    /// gets trashed.
    confirm_fingerprint: Option<String>,
    note: String,
}

impl CleanupDlg {
    fn rows(&self) -> Vec<CleanRow> {
        let mut rows = Vec::new();
        let Some(report) = &self.report else {
            return rows;
        };
        for category in CleanupCategory::ALL {
            let items: Vec<usize> = report
                .candidates
                .iter()
                .enumerate()
                .filter(|(_, c)| c.category == category)
                .map(|(i, _)| i)
                .collect();
            if items.is_empty() {
                continue;
            }
            rows.push(CleanRow::Category(category));
            rows.extend(items.into_iter().map(CleanRow::Item));
        }
        rows
    }

    fn clamp(&mut self) {
        let count = self.rows().len();
        if count == 0 {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(count - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + CLEAN_VISIBLE {
            self.scroll = self.selected + 1 - CLEAN_VISIBLE;
        }
    }

    fn checked_bytes(&self) -> u64 {
        let Some(report) = &self.report else {
            return 0;
        };
        report
            .candidates
            .iter()
            .filter(|c| self.checked.contains(&c.path))
            .map(|c| c.reclaimable_bytes)
            .sum()
    }

    fn reviewed_fingerprint(&self) -> Option<String> {
        let report = self.report.as_ref()?;
        let mut ticked: Vec<String> = self
            .checked
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        ticked.sort();
        Some(format!("{}:{}", report.fingerprint(), ticked.join("\n")))
    }

    fn toggle_selected(&mut self) {
        let rows = self.rows();
        let Some(row) = rows.get(self.selected).copied() else {
            return;
        };
        let Some(report) = &self.report else { return };
        match row {
            CleanRow::Item(i) => {
                let path = report.candidates[i].path.clone();
                if !self.checked.remove(&path) {
                    self.checked.insert(path);
                }
            }
            CleanRow::Category(category) => {
                let paths: Vec<PathBuf> = report
                    .candidates
                    .iter()
                    .filter(|c| c.category == category)
                    .map(|c| c.path.clone())
                    .collect();
                let all_checked = paths.iter().all(|p| self.checked.contains(p));
                for path in paths {
                    if all_checked {
                        self.checked.remove(&path);
                    } else {
                        self.checked.insert(path);
                    }
                }
            }
        }
        self.confirm_trash = false;
        self.confirm_fingerprint = None;
    }
}

impl App {
    /// Open the cleanup dialog for the current folder and start
    /// the worker scan (command palette).
    pub(crate) fn open_cleanup(&mut self) {
        let root = self.tab_ref().current.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        let worker_cancel = cancel.clone();
        let worker_root = root.clone();
        std::thread::spawn(move || {
            let options = crabby_core::cleanup::CleanupOptions::default();
            let result = crabby_core::cleanup::scan_cleanup_with(
                &worker_root,
                &options,
                &worker_cancel,
                &mut |_| {},
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(result);
        });
        self.cleanup_dlg = Some(CleanupDlg {
            root,
            report: None,
            scanning: Some(rx),
            cancel,
            checked: HashSet::new(),
            selected: 0,
            scroll: 0,
            confirm_trash: false,
            confirm_fingerprint: None,
            note: String::new(),
        });
        self.focus = Focus::None;
    }

    /// UI-tick entry point: collect the finished scan.
    pub(crate) fn poll_cleanup(&mut self) -> bool {
        let Some(dlg) = &mut self.cleanup_dlg else {
            return false;
        };
        let Some(rx) = &dlg.scanning else {
            return false;
        };
        match rx.try_recv() {
            Ok(Ok(report)) => {
                dlg.checked = report
                    .candidates
                    .iter()
                    .filter(|c| c.preselected)
                    .map(|c| c.path.clone())
                    .collect();
                dlg.report = Some(report);
                dlg.scanning = None;
                dlg.clamp();
                true
            }
            Ok(Err(error)) => {
                dlg.note = error;
                dlg.scanning = None;
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                dlg.note = i18n::t("cleanui.scan_failed");
                dlg.scanning = None;
                true
            }
        }
    }

    fn cleanup_execute(&mut self) {
        let Some(dlg) = &self.cleanup_dlg else { return };
        let Some(report) = &dlg.report else { return };
        if dlg.checked.is_empty() {
            return;
        }
        if !dlg.confirm_trash {
            let fingerprint = dlg.reviewed_fingerprint();
            if let Some(dlg) = &mut self.cleanup_dlg {
                dlg.confirm_trash = true;
                dlg.confirm_fingerprint = fingerprint;
            }
            return;
        }
        if dlg.confirm_fingerprint.is_none()
            || dlg.confirm_fingerprint != dlg.reviewed_fingerprint()
        {
            if let Some(dlg) = &mut self.cleanup_dlg {
                dlg.confirm_trash = false;
                dlg.confirm_fingerprint = None;
                dlg.note = i18n::t("cleanui.confirm_stale");
            }
            return;
        }
        let plan = report.plan_for(dlg.checked.iter().map(|p| p.as_path()));
        // Per-volume: items on other volumes land in that
        // volume's trash, not the home trash.
        let execution = crabby_core::cleanup::execute_cleanup_per_volume(&plan);
        let summary = i18n::tf(
            "cleanui.done",
            &[
                ("count", &i18n::fmt_int(execution.trashed() as i64)),
                ("size", &i18n::fmt_size(execution.reclaimed_bytes())),
                ("skipped", &i18n::fmt_int(execution.skipped() as i64)),
            ],
        );
        self.tab().status = summary.clone();
        if let Some(dlg) = &mut self.cleanup_dlg {
            // Drop trashed items from the list; keep skipped
            // ones visible with the outcome note.
            let trashed: HashSet<PathBuf> = execution
                .outcomes
                .iter()
                .filter(|o| matches!(o, crabby_core::cleanup::CleanupOutcome::Trashed { .. }))
                .map(|o| o.path().to_path_buf())
                .collect();
            if let Some(report) = &mut dlg.report {
                report.candidates.retain(|c| !trashed.contains(&c.path));
            }
            dlg.checked.retain(|p| !trashed.contains(p));
            dlg.confirm_trash = false;
            dlg.confirm_fingerprint = None;
            dlg.note = summary;
            dlg.clamp();
        }
        self.reload();
    }

    fn cleanup_rect(w: f32, h: f32) -> Rect {
        let bw = 760.0f32.min(w - 40.0);
        let bh = (150.0 + CLEAN_VISIBLE as f32 * CLEAN_ROW_H + 110.0).min(h - 32.0);
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(16.0), bw, bh)
    }

    fn cleanup_row_rect(r: Rect, visible_row: usize) -> Rect {
        Rect::new(
            r.left() + 16.0,
            r.top() + 118.0 + visible_row as f32 * CLEAN_ROW_H,
            r.width() - 32.0,
            CLEAN_ROW_H - 3.0,
        )
    }

    fn cleanup_button_rect(r: Rect, index: usize) -> Rect {
        let bw = (r.width() - 48.0 - 16.0) / 3.0;
        Rect::new(
            r.left() + 24.0 + index as f32 * (bw + 8.0),
            r.bottom() - 84.0,
            bw,
            34.0,
        )
    }

    pub(crate) fn draw_cleanup(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.cleanup_dlg else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::cleanup_rect(w, h);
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
            &i18n::t("cleanui.title"),
            r.left() + 24.0,
            r.top() + 40.0,
            18.0,
            t.text,
        );
        let summary = if dlg.scanning.is_some() {
            i18n::tf(
                "cleanui.scanning",
                &[("path", &dlg.root.display().to_string())],
            )
        } else if let Some(report) = &dlg.report {
            i18n::tf(
                "cleanui.summary",
                &[
                    ("path", &dlg.root.display().to_string()),
                    ("size", &i18n::fmt_size(report.reclaimable_bytes())),
                    ("checked", &i18n::fmt_size(dlg.checked_bytes())),
                ],
            )
        } else {
            dlg.note.clone()
        };
        text.draw(
            p,
            &text.fit(&summary, 12.5, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 64.0,
            12.5,
            t.text_muted,
        );
        if let Some(report) = &dlg.report {
            if !report.is_complete() {
                text.draw(
                    p,
                    &text.fit(&i18n::t("cleanui.partial"), 11.5, r.width() - 48.0),
                    r.left() + 24.0,
                    r.top() + 84.0,
                    11.5,
                    t.danger,
                );
            }
            if report.candidates.is_empty() {
                text.draw(
                    p,
                    &text.fit(&i18n::t("cleanui.empty"), 13.0, r.width() - 48.0),
                    r.left() + 24.0,
                    r.top() + 140.0,
                    13.0,
                    t.text_muted,
                );
            }
        }
        let rows = dlg.rows();
        for visible_row in 0..CLEAN_VISIBLE {
            let row_idx = dlg.scroll + visible_row;
            let Some(row) = rows.get(row_idx).copied() else {
                break;
            };
            let rect = Self::cleanup_row_rect(r, visible_row);
            if row_idx == dlg.selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
                p.border(rect, 6.0, 1.0, t.accent);
            }
            let Some(report) = &dlg.report else { break };
            match row {
                CleanRow::Category(category) => {
                    let total = report.total_for(category);
                    let checked_in_cat = report
                        .candidates
                        .iter()
                        .filter(|c| c.category == category && dlg.checked.contains(&c.path))
                        .count();
                    let listed_in_cat = report
                        .candidates
                        .iter()
                        .filter(|c| c.category == category)
                        .count();
                    let mark = if checked_in_cat == 0 {
                        "[ ]"
                    } else if checked_in_cat == listed_in_cat {
                        "[x]"
                    } else {
                        "[-]"
                    };
                    let label = format!("{mark} {} — {}", category.label(), category.explanation());
                    let right = i18n::tf(
                        "cleanui.cat_total",
                        &[
                            ("count", &i18n::fmt_int(total.items as i64)),
                            ("size", &i18n::fmt_size(total.reclaimable_bytes)),
                        ],
                    );
                    let right_w = text.width(&right, 12.0);
                    text.draw(
                        p,
                        &text.fit(&label, 13.5, rect.width() - 32.0 - right_w),
                        rect.left() + 12.0,
                        rect.top() + 21.0,
                        13.5,
                        t.text,
                    );
                    text.draw(
                        p,
                        &right,
                        rect.right() - 12.0 - right_w,
                        rect.top() + 21.0,
                        12.0,
                        t.text_muted,
                    );
                    // Reclaimable share bar under the header.
                    let share = if report.reclaimable_bytes() > 0 {
                        total.reclaimable_bytes as f32 / report.reclaimable_bytes() as f32
                    } else {
                        0.0
                    };
                    let bar = Rect::new(
                        rect.left() + 12.0,
                        rect.bottom() - 6.0,
                        rect.width() - 24.0,
                        3.0,
                    );
                    p.rounded_rect(bar, 1.5, t.control);
                    if share > 0.0 {
                        p.rounded_rect(
                            Rect::new(bar.left(), bar.top(), bar.width() * share, 3.0),
                            1.5,
                            t.accent,
                        );
                    }
                }
                CleanRow::Item(i) => {
                    let cand = &report.candidates[i];
                    let mark = if dlg.checked.contains(&cand.path) {
                        "[x]"
                    } else {
                        "[ ]"
                    };
                    let rel = cand
                        .path
                        .strip_prefix(&dlg.root)
                        .unwrap_or(&cand.path)
                        .display()
                        .to_string();
                    let label = format!("    {mark} {rel}");
                    let right = i18n::fmt_size(cand.reclaimable_bytes);
                    let right_w = text.width(&right, 12.0);
                    text.draw(
                        p,
                        &text.fit(&label, 12.5, rect.width() - 32.0 - right_w),
                        rect.left() + 12.0,
                        rect.top() + 21.0,
                        12.5,
                        t.text_muted,
                    );
                    text.draw(
                        p,
                        &right,
                        rect.right() - 12.0 - right_w,
                        rect.top() + 21.0,
                        12.0,
                        t.text_muted,
                    );
                }
            }
        }
        let note = if dlg.confirm_trash {
            i18n::tf(
                "cleanui.confirm",
                &[
                    ("count", &i18n::fmt_int(dlg.checked.len() as i64)),
                    ("size", &i18n::fmt_size(dlg.checked_bytes())),
                ],
            )
        } else {
            dlg.note.clone()
        };
        if !note.is_empty() {
            text.draw(
                p,
                &text.fit(&note, 12.0, r.width() - 48.0),
                r.left() + 24.0,
                r.bottom() - 96.0 + 14.0,
                12.0,
                if dlg.confirm_trash {
                    t.danger
                } else {
                    t.text_muted
                },
            );
        }
        let labels = [
            i18n::t("cleanui.trash_checked"),
            i18n::t("cleanui.rescan"),
            i18n::t("volui.close"),
        ];
        for (index, label) in labels.iter().enumerate() {
            let rect = Self::cleanup_button_rect(r, index);
            let armed = index == 0 && dlg.confirm_trash;
            p.rounded_rect(rect, 6.0, if armed { t.danger } else { t.control });
            p.border(rect, 6.0, 1.0, t.border);
            let fitted = text.fit(label, 12.5, rect.width() - 12.0);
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
            &i18n::t("cleanui.hint"),
            r.left() + 24.0,
            r.bottom() - 20.0,
            11.5,
            t.text_faint,
        );
    }

    pub(crate) fn cleanup_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(dlg) = &self.cleanup_dlg else {
            return false;
        };
        let r = Self::cleanup_rect(w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.close_cleanup();
            return true;
        }
        for index in 0..3 {
            if Self::cleanup_button_rect(r, index).contains(pt) {
                match index {
                    0 => self.cleanup_execute(),
                    1 => self.open_cleanup(),
                    _ => self.close_cleanup(),
                }
                return true;
            }
        }
        let rows = dlg.rows();
        for visible_row in 0..CLEAN_VISIBLE {
            if Self::cleanup_row_rect(r, visible_row).contains(pt) {
                let row = dlg.scroll + visible_row;
                if row < rows.len() {
                    if let Some(dlg) = &mut self.cleanup_dlg {
                        dlg.selected = row;
                        dlg.toggle_selected();
                    }
                }
                return true;
            }
        }
        true
    }

    fn close_cleanup(&mut self) {
        if let Some(dlg) = &self.cleanup_dlg {
            dlg.cancel.store(true, Ordering::Relaxed);
        }
        self.cleanup_dlg = None;
    }

    pub(crate) fn cleanup_key(&mut self, key: Key, _mods: Modifiers) -> bool {
        if self.cleanup_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => self.close_cleanup(),
            Key::Space => {
                if let Some(dlg) = &mut self.cleanup_dlg {
                    dlg.toggle_selected();
                }
            }
            Key::Enter => self.cleanup_execute(),
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                if let Some(dlg) = &mut self.cleanup_dlg {
                    let count = dlg.rows().len();
                    if count > 0 {
                        dlg.selected = match key {
                            Key::Up => dlg.selected.saturating_sub(1),
                            Key::Down => (dlg.selected + 1).min(count - 1),
                            Key::PageUp => dlg.selected.saturating_sub(CLEAN_VISIBLE),
                            Key::PageDown => (dlg.selected + CLEAN_VISIBLE).min(count - 1),
                            Key::Home => 0,
                            _ => count - 1,
                        };
                        dlg.clamp();
                    }
                }
            }
            Key::Char('a' | 'A') => {
                if let Some(dlg) = &mut self.cleanup_dlg {
                    if let Some(report) = &dlg.report {
                        dlg.checked = report
                            .candidates
                            .iter()
                            .filter(|c| c.preselected)
                            .map(|c| c.path.clone())
                            .collect();
                    }
                    dlg.confirm_trash = false;
                }
            }
            Key::Char('n' | 'N') => {
                if let Some(dlg) = &mut self.cleanup_dlg {
                    dlg.checked.clear();
                    dlg.confirm_trash = false;
                }
            }
            Key::Char('r' | 'R') => self.open_cleanup(),
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crabby_core::cleanup::{CleanupCandidate, CleanupCategory};

    fn dlg_with(candidates: Vec<CleanupCandidate>) -> CleanupDlg {
        let mut totals: Vec<crabby_core::cleanup::CategoryTotal> = CleanupCategory::ALL
            .into_iter()
            .map(|category| crabby_core::cleanup::CategoryTotal {
                category,
                items: 0,
                logical_bytes: 0,
                reclaimable_bytes: 0,
                listed: 0,
            })
            .collect();
        for cand in &candidates {
            let total = totals
                .iter_mut()
                .find(|t| t.category == cand.category)
                .unwrap();
            total.items += 1;
            total.reclaimable_bytes += cand.reclaimable_bytes;
            total.listed += 1;
        }
        CleanupDlg {
            root: PathBuf::from("/data"),
            report: Some(CleanupReport {
                root: PathBuf::from("/data"),
                scanned_at_unix: 0,
                visited: 3,
                files: 3,
                dirs: 0,
                symlinks: 0,
                candidates,
                totals,
                skipped_hidden: 0,
                excluded_entries: 0,
                depth_limited_dirs: 0,
                errors: Vec::new(),
                error_count: 0,
                truncated: false,
                cancelled: false,
            }),
            scanning: None,
            cancel: Arc::new(AtomicBool::new(false)),
            checked: HashSet::new(),
            selected: 0,
            scroll: 0,
            confirm_trash: false,
            confirm_fingerprint: None,
            note: String::new(),
        }
    }

    fn cand(path: &str, category: CleanupCategory, bytes: u64) -> CleanupCandidate {
        CleanupCandidate {
            path: PathBuf::from(path),
            category,
            size: bytes,
            reclaimable_bytes: bytes,
            modified_unix: 0,
            is_dir: false,
            is_symlink: false,
            link_count: 1,
            preselected: category.preselected(),
        }
    }

    #[test]
    fn rows_group_by_category_and_toggle() {
        let mut dlg = dlg_with(vec![
            cand("/data/a.tmp", CleanupCategory::Temporary, 10),
            cand("/data/b.tmp", CleanupCategory::Temporary, 20),
            cand("/data/Downloads/s.msi", CleanupCategory::Installers, 30),
        ]);
        let rows = dlg.rows();
        assert_eq!(rows.len(), 5); // 2 headers + 3 items
                                   // Toggle the Temporary header: both items check.
        dlg.selected = 0;
        dlg.toggle_selected();
        assert_eq!(dlg.checked.len(), 2);
        assert_eq!(dlg.checked_bytes(), 30);
        // Toggle again: both uncheck.
        dlg.toggle_selected();
        assert!(dlg.checked.is_empty());
        // Toggle one item.
        dlg.selected = 1;
        dlg.toggle_selected();
        assert_eq!(dlg.checked.len(), 1);
    }
}
