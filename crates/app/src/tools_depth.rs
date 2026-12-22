//! Storage analyzer and links/shortcuts dialogs on the core
//! depth models (`storage` / `links`).
//!
//! Storage used to be a treemap of the current listing only
//! (synchronous `folder_size` per entry, no categories, no
//! stale/largest lists, no hard-link accounting). The analyzer
//! runs `scan_storage_with` on a worker with cancel/progress and
//! shows categories, folder rollups, extensions, largest and
//! stale files, age buckets, and growth against a saved
//! snapshot (`StorageSnapshot` + `diff_snapshots`, persisted in
//! the config dir). Partial scans say so; unique vs logical
//! bytes are never conflated.
//!
//! Links had no Explorer surface at all: nothing could create,
//! inspect, or repair a symlink/hard link. The dialog creates
//! links for the selected entry (kind, target style, conflict
//! policy, allow-broken), inspects the selection (state, stored
//! and final target, chain, hard-link count), and scans the
//! current folder for broken/looping links with repair
//! candidates and a two-step-confirmed repoint. A real file is
//! never replaced to make room for a link (core enforces it).
//!
//! Debug hooks: `CRABBY_STORAGE=1` (+ `CRABBY_STORAGE_RUN=1`),
//! `CRABBY_LINKS=1` (+ `CRABBY_LINKS_MODE=scan`).

use crate::migration::{draw_button, draw_checkbox, draw_modal_frame, draw_segment, modal_rect};
use crate::*;
use crabby_core::links::{
    create_link, find_repair_candidates, inspect_link, repoint_link, scan_links,
    suggested_link_name, CreateLinkOptions, LinkConflict, LinkInfo, LinkKind, LinkScanReport,
    LinkState, RepairCandidate, ScanOptions, TargetStyle,
};
use crabby_core::storage::{
    diff_snapshots, encode_snapshot, format_storage_report, scan_storage_with, SnapshotDiff,
    StorageOptions, StorageReport, StorageSnapshot,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub(crate) const STO_BUTTONS: [&str; 6] = ["scan", "snapshot", "copy", "tab", "hidden", "close"];
pub(crate) const LNK_BUTTONS: [&str; 6] = ["primary", "repair", "repoint", "copy", "mode", "close"];
const VISIBLE: usize = 9;
const STALE_DAYS: [i64; 4] = [30, 90, 365, 1095];
const STO_TABS: [&str; 7] = [
    "sto.tab_categories",
    "sto.tab_folders",
    "sto.tab_extensions",
    "sto.tab_largest",
    "sto.tab_stale",
    "sto.tab_age",
    "sto.tab_growth",
];

#[derive(Clone)]
pub(crate) struct ToolRow {
    pub label: String,
    pub detail: String,
    pub path: Option<PathBuf>,
}

fn clamp_rows(selected: &mut usize, scroll: &mut usize, count: usize) {
    if count == 0 {
        *selected = 0;
        *scroll = 0;
        return;
    }
    *selected = (*selected).min(count - 1);
    if *selected < *scroll {
        *scroll = *selected;
    } else if *selected >= *scroll + VISIBLE {
        *scroll = *selected + 1 - VISIBLE;
    }
}

fn move_selection(selected: &mut usize, scroll: &mut usize, count: usize, key: Key) {
    if count == 0 {
        return;
    }
    *selected = match key {
        Key::Up => selected.saturating_sub(1),
        Key::Down => (*selected + 1).min(count - 1),
        Key::PageUp => selected.saturating_sub(VISIBLE),
        Key::PageDown => (*selected + VISIBLE).min(count - 1),
        Key::Home => 0,
        Key::End => count - 1,
        _ => *selected,
    };
    clamp_rows(selected, scroll, count);
}

// ---------------------------------------------------------------------------
// Storage analyzer
// ---------------------------------------------------------------------------

enum StoMsg {
    Done(Result<StorageReport, String>),
}

pub(crate) struct StorageJob {
    rx: std::sync::mpsc::Receiver<StoMsg>,
    cancel: Arc<AtomicBool>,
    progress: Arc<AtomicUsize>,
}

pub(crate) struct StorageDlg {
    pub root: PathBuf,
    pub tab: usize,
    pub include_hidden: bool,
    pub stale_idx: usize,
    pub report: Option<StorageReport>,
    pub rows: Vec<ToolRow>,
    pub snapshot: Option<StorageSnapshot>,
    pub diff: Option<SnapshotDiff>,
    pub selected: usize,
    pub scroll: usize,
    pub status: String,
    pub job: Option<StorageJob>,
}

impl StorageDlg {
    pub(crate) fn busy(&self) -> bool {
        self.job.is_some()
    }
    fn rebuild_rows(&mut self) {
        self.rows = storage_rows(self);
        clamp_rows(&mut self.selected, &mut self.scroll, self.rows.len());
    }
}

fn signed_size(bytes: i128) -> String {
    if bytes < 0 {
        format!("-{}", i18n::fmt_size(bytes.unsigned_abs() as u64))
    } else {
        format!("+{}", i18n::fmt_size(bytes as u64))
    }
}

fn storage_rows(dlg: &StorageDlg) -> Vec<ToolRow> {
    let mut rows = Vec::new();
    if dlg.tab == 6 {
        // Growth needs both a saved snapshot and a fresh scan.
        match (&dlg.snapshot, &dlg.diff) {
            (Some(_), Some(diff)) => {
                rows.push(ToolRow {
                    label: i18n::tf(
                        "sto.growth_summary",
                        &[
                            ("delta", &signed_size(diff.delta_unique_bytes)),
                            ("files", &i18n::fmt_int(diff.delta_files as i64)),
                        ],
                    ),
                    detail: String::new(),
                    path: None,
                });
                for change in diff.folder_changes.iter().take(200) {
                    rows.push(ToolRow {
                        label: change.path.display().to_string(),
                        detail: signed_size(change.delta_unique_bytes),
                        path: Some(change.path.clone()),
                    });
                }
                for change in diff.extension_changes.iter().take(50) {
                    rows.push(ToolRow {
                        label: format!(".{}", change.key),
                        detail: signed_size(change.delta_unique_bytes),
                        path: None,
                    });
                }
            }
            _ => rows.push(ToolRow {
                label: i18n::t("sto.no_snapshot"),
                detail: String::new(),
                path: None,
            }),
        }
        return rows;
    }
    let Some(report) = &dlg.report else {
        return rows;
    };
    match dlg.tab {
        0 => {
            for c in &report.categories {
                rows.push(ToolRow {
                    label: c.category.label().to_string(),
                    detail: i18n::tf(
                        "sto.row_detail",
                        &[
                            ("count", &i18n::fmt_int(c.files as i64)),
                            ("size", &i18n::fmt_size(c.unique_bytes)),
                        ],
                    ),
                    path: None,
                });
            }
        }
        1 => {
            for f in report.folders.iter().take(300) {
                let share = f.share_basis_points(report.unique_bytes) as f64 / 100.0;
                rows.push(ToolRow {
                    label: f.path.display().to_string(),
                    detail: format!(
                        "{} · {share:.1}%",
                        i18n::tf(
                            "sto.row_detail",
                            &[
                                ("count", &i18n::fmt_int(f.total_files as i64)),
                                ("size", &i18n::fmt_size(f.total_unique_bytes)),
                            ],
                        )
                    ),
                    path: Some(f.path.clone()),
                });
            }
        }
        2 => {
            for e in report.extensions.iter().take(200) {
                rows.push(ToolRow {
                    label: if e.extension.is_empty() {
                        "(none)".to_string()
                    } else {
                        format!(".{}", e.extension)
                    },
                    detail: i18n::tf(
                        "sto.row_detail",
                        &[
                            ("count", &i18n::fmt_int(e.files as i64)),
                            ("size", &i18n::fmt_size(e.unique_bytes)),
                        ],
                    ),
                    path: None,
                });
            }
        }
        3 => {
            for f in &report.largest {
                rows.push(ToolRow {
                    label: f.path.display().to_string(),
                    detail: i18n::fmt_size(f.size),
                    path: Some(f.path.clone()),
                });
            }
        }
        4 => {
            for f in &report.stale {
                rows.push(ToolRow {
                    label: f.path.display().to_string(),
                    detail: i18n::fmt_size(f.size),
                    path: Some(f.path.clone()),
                });
            }
        }
        _ => {
            for b in &report.age_buckets {
                rows.push(ToolRow {
                    label: b.label.to_string(),
                    detail: i18n::tf(
                        "sto.row_detail",
                        &[
                            ("count", &i18n::fmt_int(b.files as i64)),
                            ("size", &i18n::fmt_size(b.logical_bytes)),
                        ],
                    ),
                    path: None,
                });
            }
        }
    }
    rows
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum StoAct {
    Tab(usize),
    ToggleHidden,
    StaleCycle,
    Scan,
    Snapshot,
    Copy,
    Cancel,
    Close,
    Row(usize),
}

fn storage_layout(dlg: &StorageDlg, w: f32, h: f32) -> (Rect, Vec<(StoAct, Rect)>) {
    let r = modal_rect(w, h);
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    let mut acts = Vec::new();
    let seg_w = (cw - 48.0) / 7.0;
    for i in 0..7 {
        acts.push((
            StoAct::Tab(i),
            Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
        ));
    }
    let y2 = r.top() + 142.0;
    acts.push((StoAct::ToggleHidden, Rect::new(cx, y2, 220.0, 34.0)));
    acts.push((StoAct::StaleCycle, Rect::new(cx + 232.0, y2, 260.0, 34.0)));
    acts.push((
        StoAct::Scan,
        Rect::new(r.right() - 24.0 - 150.0, y2, 150.0, 34.0),
    ));
    let list_top = r.top() + 222.0;
    for row in 0..VISIBLE {
        acts.push((
            StoAct::Row(row),
            Rect::new(cx, list_top + row as f32 * 30.0, cw, 28.0),
        ));
    }
    let fy = r.bottom() - 60.0;
    acts.push((StoAct::Close, Rect::new(cx, fy, 110.0, 36.0)));
    acts.push((StoAct::Copy, Rect::new(cx + 122.0, fy, 150.0, 36.0)));
    acts.push((StoAct::Snapshot, Rect::new(cx + 284.0, fy, 180.0, 36.0)));
    if dlg.busy() {
        acts.push((
            StoAct::Cancel,
            Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
        ));
    }
    (r, acts)
}

fn snapshot_path(root: &Path) -> PathBuf {
    // One snapshot per root, keyed by a short hash of the path so
    // the config dir stays flat and names never leak the path.
    let digest = crabby_core::sha256_hex(root.to_string_lossy().as_bytes());
    crate::settings::config_dir()
        .join("storage-snapshots")
        .join(format!("{}.txt", &digest[..16]))
}

impl App {
    pub(crate) fn open_storage(&mut self) {
        let root = self
            .selected_entries()
            .into_iter()
            .find(|e| e.is_dir)
            .map(|e| e.path)
            .unwrap_or_else(|| self.tab_ref().current.clone());
        let snapshot = std::fs::read_to_string(snapshot_path(&root))
            .ok()
            .and_then(|text| crabby_core::storage::decode_snapshot(&text).ok());
        self.storage_dlg = Some(StorageDlg {
            root,
            tab: 0,
            include_hidden: true,
            stale_idx: 2,
            report: None,
            rows: Vec::new(),
            snapshot,
            diff: None,
            selected: 0,
            scroll: 0,
            status: i18n::t("sto.empty"),
            job: None,
        });
        self.focus = Focus::None;
        if std::env::var_os("CRABBY_STORAGE_RUN").is_some() {
            self.storage_scan();
        }
    }

    pub(crate) fn storage_scan(&mut self) {
        let Some(dlg) = &mut self.storage_dlg else {
            return;
        };
        if dlg.busy() {
            return;
        }
        let root = dlg.root.clone();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let opts = StorageOptions {
            include_hidden: dlg.include_hidden,
            stale_before_unix: Some(now - STALE_DAYS[dlg.stale_idx] * 86_400),
            max_largest: 100,
            max_stale: 100,
            ..Default::default()
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(AtomicUsize::new(0));
        let (cancel_w, progress_w) = (cancel.clone(), progress.clone());
        std::thread::spawn(move || {
            let result = scan_storage_with(
                &root,
                &opts,
                &cancel_w,
                &mut |visited| progress_w.store(visited, Ordering::SeqCst),
                &mut |_, _| false,
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(StoMsg::Done(result));
        });
        dlg.job = Some(StorageJob {
            rx,
            cancel,
            progress,
        });
        dlg.status = i18n::tf("sto.scanning", &[("count", "0")]);
    }

    pub(crate) fn poll_tools(&mut self) -> bool {
        let mut changed = self.poll_links();
        let msg = match self.storage_dlg.as_mut().and_then(|d| d.job.as_ref()) {
            Some(job) => match job.rx.try_recv() {
                Ok(msg) => Some(msg),
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    let visited = job.progress.load(Ordering::SeqCst);
                    if let Some(dlg) = &mut self.storage_dlg {
                        dlg.status =
                            i18n::tf("sto.scanning", &[("count", &i18n::fmt_int(visited as i64))]);
                    }
                    return true;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(dlg) = &mut self.storage_dlg {
                        dlg.job = None;
                        dlg.status = i18n::t("cmp.worker_lost");
                    }
                    return true;
                }
            },
            None => None,
        };
        let Some(StoMsg::Done(result)) = msg else {
            return changed;
        };
        changed = true;
        if let Some(dlg) = &mut self.storage_dlg {
            dlg.job = None;
            match result {
                Ok(report) => {
                    let mut status = i18n::tf(
                        "sto.summary",
                        &[
                            ("files", &i18n::fmt_int(report.files as i64)),
                            ("dirs", &i18n::fmt_int(report.dirs as i64)),
                            ("size", &i18n::fmt_size(report.logical_bytes)),
                            ("unique", &i18n::fmt_size(report.unique_bytes)),
                        ],
                    );
                    if !report.is_complete() {
                        status.push_str(" · ");
                        status.push_str(&i18n::t("sto.partial"));
                    }
                    dlg.status = status;
                    dlg.diff = dlg
                        .snapshot
                        .as_ref()
                        .map(|old| diff_snapshots(old, &report.snapshot()));
                    dlg.report = Some(report);
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.rebuild_rows();
                }
                Err(e) => {
                    dlg.status = i18n::tf("common.failed", &[("error", &e)]);
                }
            }
        }
        changed
    }

    fn storage_snapshot_save(&mut self) {
        let Some(dlg) = &mut self.storage_dlg else {
            return;
        };
        let Some(report) = &dlg.report else {
            dlg.status = i18n::t("sto.empty");
            return;
        };
        let snapshot = report.snapshot();
        let path = snapshot_path(&dlg.root);
        let saved = path
            .parent()
            .map(|dir| std::fs::create_dir_all(dir))
            .transpose()
            .and_then(|_| std::fs::write(&path, encode_snapshot(&snapshot)));
        match saved {
            Ok(()) => {
                dlg.snapshot = Some(snapshot);
                dlg.diff = None;
                dlg.status = i18n::t("sto.snapshot_saved");
                if dlg.tab == 6 {
                    dlg.rebuild_rows();
                }
            }
            Err(e) => {
                dlg.status = i18n::tf("common.failed", &[("error", &e.to_string())]);
            }
        }
    }

    pub(crate) fn storage_button_label(&self, id: &str) -> String {
        match id {
            "scan" => i18n::t(
                if self
                    .storage_dlg
                    .as_ref()
                    .is_some_and(|d| d.report.is_some())
                {
                    "sto.rescan"
                } else {
                    "sto.scan"
                },
            ),
            "snapshot" => i18n::t("sto.snapshot"),
            "copy" => i18n::t("common.copy_report"),
            "tab" => self
                .storage_dlg
                .as_ref()
                .map(|d| i18n::t(STO_TABS[d.tab]))
                .unwrap_or_default(),
            "hidden" => i18n::t("sto.include_hidden"),
            _ => i18n::t("common.close"),
        }
    }

    pub(crate) fn storage_action(&mut self, id: &str, window: &mut dyn Window) {
        match id {
            "scan" => self.storage_scan(),
            "snapshot" => self.storage_snapshot_save(),
            "copy" => {
                let text = self
                    .storage_dlg
                    .as_ref()
                    .and_then(|d| d.report.as_ref())
                    .map(format_storage_report)
                    .unwrap_or_default();
                if !text.is_empty() {
                    window.set_primary_text(text.clone());
                    window.set_clipboard_text(text);
                    if let Some(dlg) = &mut self.storage_dlg {
                        dlg.status = i18n::t("common.report_copied");
                    }
                }
            }
            "tab" => {
                if let Some(dlg) = &mut self.storage_dlg {
                    dlg.tab = (dlg.tab + 1) % STO_TABS.len();
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.rebuild_rows();
                }
            }
            "hidden" => {
                if let Some(dlg) = &mut self.storage_dlg {
                    dlg.include_hidden = !dlg.include_hidden;
                }
            }
            "cancel" => {
                if let Some(job) = self.storage_dlg.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
            }
            _ => {
                if let Some(job) = self.storage_dlg.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
                self.storage_dlg = None;
            }
        }
    }

    fn storage_act(&mut self, act: StoAct, window: &mut dyn Window) {
        match act {
            StoAct::Tab(i) => {
                if let Some(dlg) = &mut self.storage_dlg {
                    dlg.tab = i;
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.rebuild_rows();
                }
            }
            StoAct::ToggleHidden => self.storage_action("hidden", window),
            StoAct::StaleCycle => {
                if let Some(dlg) = &mut self.storage_dlg {
                    dlg.stale_idx = (dlg.stale_idx + 1) % STALE_DAYS.len();
                }
            }
            StoAct::Scan => self.storage_scan(),
            StoAct::Snapshot => self.storage_snapshot_save(),
            StoAct::Copy => self.storage_action("copy", window),
            StoAct::Cancel => self.storage_action("cancel", window),
            StoAct::Close => self.storage_action("close", window),
            StoAct::Row(row) => {
                if let Some(dlg) = &mut self.storage_dlg {
                    let idx = dlg.scroll + row;
                    if idx < dlg.rows.len() {
                        dlg.selected = idx;
                    }
                }
            }
        }
    }

    pub(crate) fn storage_key(&mut self, key: Key, window: &mut dyn Window) -> bool {
        if self.storage_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                let busy = self.storage_dlg.as_ref().is_some_and(|d| d.busy());
                if busy {
                    self.storage_action("cancel", window);
                } else {
                    self.storage_dlg = None;
                }
            }
            Key::Enter => {
                // Enter opens the selected folder (or the file's
                // folder); with no path row it (re)scans.
                let path = self
                    .storage_dlg
                    .as_ref()
                    .and_then(|d| d.rows.get(d.selected).and_then(|r| r.path.clone()));
                match path {
                    Some(path) => {
                        let dest = if path.is_dir() {
                            path
                        } else {
                            path.parent().map(|p| p.to_path_buf()).unwrap_or(path)
                        };
                        self.storage_dlg = None;
                        self.navigate(dest);
                    }
                    None => self.storage_scan(),
                }
            }
            Key::Left | Key::Right => {
                if let Some(dlg) = &mut self.storage_dlg {
                    let delta = if key == Key::Right {
                        1
                    } else {
                        STO_TABS.len() - 1
                    };
                    dlg.tab = (dlg.tab + delta) % STO_TABS.len();
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.rebuild_rows();
                }
            }
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                if let Some(dlg) = &mut self.storage_dlg {
                    let count = dlg.rows.len();
                    move_selection(&mut dlg.selected, &mut dlg.scroll, count, key);
                }
            }
            Key::Char('s') | Key::Char('S') => self.storage_snapshot_save(),
            Key::Char('c') | Key::Char('C') => self.storage_action("copy", window),
            _ => {}
        }
        true
    }

    pub(crate) fn storage_wheel(&mut self, delta_y: f32) -> bool {
        let Some(dlg) = &mut self.storage_dlg else {
            return false;
        };
        let max = dlg.rows.len().saturating_sub(VISIBLE);
        let step = if delta_y > 0.0 { 1 } else { -1isize };
        dlg.scroll = (dlg.scroll as isize + step).clamp(0, max as isize) as usize;
        true
    }

    pub(crate) fn storage_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        let Some(dlg) = &self.storage_dlg else {
            return false;
        };
        let (_, acts) = storage_layout(dlg, w, h);
        let pt = Point::new(x, y);
        for (act, rect) in acts {
            if rect.contains(pt) {
                self.storage_act(act, window);
                return true;
            }
        }
        true
    }

    pub(crate) fn draw_storage(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.storage_dlg else { return };
        let t = &self.theme;
        let r = draw_modal_frame(
            self,
            p,
            text,
            w,
            h,
            &i18n::t("sto.title"),
            &i18n::tf("sto.subtitle", &[("path", &dlg.root.display().to_string())]),
        );
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        let seg_w = (cw - 48.0) / 7.0;
        for (i, label) in STO_TABS.iter().enumerate() {
            draw_segment(
                self,
                p,
                text,
                Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
                &i18n::t(label),
                dlg.tab == i,
            );
        }
        let y2 = r.top() + 142.0;
        draw_checkbox(
            self,
            p,
            text,
            cx,
            y2 + 17.0,
            dlg.include_hidden,
            &i18n::t("sto.include_hidden"),
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 232.0, y2, 260.0, 34.0),
            &i18n::tf(
                "sto.stale_after",
                &[("days", &i18n::fmt_int(STALE_DAYS[dlg.stale_idx]))],
            ),
            false,
            !dlg.busy(),
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(r.right() - 24.0 - 150.0, y2, 150.0, 34.0),
            &self.storage_button_label("scan"),
            true,
            !dlg.busy(),
        );
        text.draw(
            p,
            &text.fit(&dlg.status, 12.5, cw),
            cx,
            r.top() + 206.0,
            12.5,
            t.text_muted,
        );
        draw_tool_rows(self, p, text, r, &dlg.rows, dlg.selected, dlg.scroll);
        let fy = r.bottom() - 60.0;
        text.draw(
            p,
            &text.fit(&i18n::t("sto.hint"), 11.5, cw),
            cx,
            fy - 14.0,
            11.5,
            t.text_muted,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx, fy, 110.0, 36.0),
            &i18n::t("common.close"),
            false,
            true,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 122.0, fy, 150.0, 36.0),
            &i18n::t("common.copy_report"),
            false,
            dlg.report.is_some(),
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 284.0, fy, 180.0, 36.0),
            &i18n::t("sto.snapshot"),
            false,
            dlg.report.is_some(),
        );
        if dlg.busy() {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
                &i18n::t("common.cancel"),
                false,
                true,
            );
        }
    }

    pub(crate) fn sto_row_rect(w: f32, h: f32, visible: usize) -> Rect {
        let r = modal_rect(w, h);
        Rect::new(
            r.left() + 24.0,
            r.top() + 222.0 + visible as f32 * 30.0,
            r.width() - 48.0,
            28.0,
        )
    }
    pub(crate) fn sto_button_rect(&self, w: f32, h: f32, id: &str) -> Rect {
        let r = modal_rect(w, h);
        let cx = r.left() + 24.0;
        let fy = r.bottom() - 60.0;
        match id {
            "scan" => Rect::new(r.right() - 24.0 - 150.0, r.top() + 142.0, 150.0, 34.0),
            "snapshot" => Rect::new(cx + 284.0, fy, 180.0, 36.0),
            "copy" => Rect::new(cx + 122.0, fy, 150.0, 36.0),
            "tab" => Rect::new(cx, r.top() + 96.0, (r.width() - 96.0) / 7.0, 34.0),
            "hidden" => Rect::new(cx, r.top() + 142.0, 220.0, 34.0),
            _ => Rect::new(cx, fy, 110.0, 36.0),
        }
    }
}

fn draw_tool_rows(
    app: &App,
    p: &mut Painter,
    text: &TextRenderer,
    r: Rect,
    rows: &[ToolRow],
    selected: usize,
    scroll: usize,
) {
    let t = &app.theme;
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    let list_top = r.top() + 222.0;
    for (row, entry) in rows.iter().skip(scroll).take(VISIBLE).enumerate() {
        let y = list_top + row as f32 * 30.0;
        let idx = scroll + row;
        if idx == selected {
            p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.surface_selected);
        } else if row % 2 == 0 {
            p.rounded_rect(Rect::new(cx, y, cw, 28.0), 6.0, t.background);
        }
        text.draw(
            p,
            &text.fit(&entry.label, 13.0, (cw - 300.0).max(40.0)),
            cx + 10.0,
            y + 19.0,
            13.0,
            t.text,
        );
        if !entry.detail.is_empty() {
            let dw = text.width(&entry.detail, 12.5);
            text.draw(
                p,
                &entry.detail,
                r.right() - 34.0 - dw,
                y + 19.0,
                12.5,
                t.text_muted,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Links and shortcuts
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum LinkMode {
    Create,
    Inspect,
    Scan,
}

enum LnkMsg {
    Scanned(Result<LinkScanReport, String>),
    Repairs(Result<Vec<RepairCandidate>, String>),
}

pub(crate) struct LinkJob {
    rx: std::sync::mpsc::Receiver<LnkMsg>,
    cancel: Arc<AtomicBool>,
}

pub(crate) struct LinksDlg {
    pub dir: PathBuf,
    pub target: Option<PathBuf>,
    pub target_is_dir: bool,
    pub mode: LinkMode,
    pub name: TextField,
    pub hard: bool,
    pub style_idx: usize,
    pub conflict_idx: usize,
    pub allow_broken: bool,
    pub info: Option<LinkInfo>,
    pub scan: Option<LinkScanReport>,
    pub problems: Vec<LinkInfo>,
    pub repairs: Vec<RepairCandidate>,
    pub repair_for: Option<PathBuf>,
    pub rows: Vec<ToolRow>,
    pub selected: usize,
    pub scroll: usize,
    pub status: String,
    pub confirm_repoint: bool,
    pub job: Option<LinkJob>,
}

const STYLES: [TargetStyle; 3] = [
    TargetStyle::Relative,
    TargetStyle::Absolute,
    TargetStyle::AsGiven,
];
const STYLE_KEYS: [&str; 3] = [
    "lnk.style_relative",
    "lnk.style_absolute",
    "lnk.style_as_given",
];
const CONFLICTS: [LinkConflict; 3] = [
    LinkConflict::Fail,
    LinkConflict::UniqueName,
    LinkConflict::ReplaceLinkOnly,
];
const CONFLICT_KEYS: [&str; 3] = [
    "lnk.conflict_fail",
    "lnk.conflict_unique",
    "lnk.conflict_replace",
];
const MODE_KEYS: [&str; 3] = ["lnk.mode_create", "lnk.mode_inspect", "lnk.mode_scan"];

impl LinksDlg {
    pub(crate) fn busy(&self) -> bool {
        self.job.is_some()
    }
    fn rebuild_rows(&mut self) {
        self.rows = match self.mode {
            LinkMode::Create => Vec::new(),
            LinkMode::Inspect => inspect_rows(self.info.as_ref()),
            LinkMode::Scan => {
                if !self.repairs.is_empty() {
                    self.repairs
                        .iter()
                        .map(|c| ToolRow {
                            label: c.path.display().to_string(),
                            detail: if c.is_dir {
                                i18n::t("common.folder")
                            } else {
                                String::new()
                            },
                            path: Some(c.path.clone()),
                        })
                        .collect()
                } else {
                    self.problems
                        .iter()
                        .map(|info| ToolRow {
                            label: info.path.display().to_string(),
                            detail: i18n::t(match info.state {
                                LinkState::Broken => "lnk.state_broken",
                                LinkState::Loop => "lnk.state_loop",
                                _ => "lnk.state_ok",
                            }),
                            path: Some(info.path.clone()),
                        })
                        .collect()
                }
            }
        };
        clamp_rows(&mut self.selected, &mut self.scroll, self.rows.len());
    }
}

fn inspect_rows(info: Option<&LinkInfo>) -> Vec<ToolRow> {
    let Some(info) = info else {
        return Vec::new();
    };
    let mut rows = vec![ToolRow {
        label: i18n::t(match info.state {
            LinkState::Ok => "lnk.state_ok",
            LinkState::Broken => "lnk.state_broken",
            LinkState::Loop => "lnk.state_loop",
            LinkState::NotALink => "lnk.state_not_link",
        }),
        detail: String::new(),
        path: None,
    }];
    if let Some(stored) = &info.stored_target {
        rows.push(ToolRow {
            label: i18n::tf("lnk.stored", &[("target", &stored.display().to_string())]),
            detail: String::new(),
            path: None,
        });
    }
    if let Some(final_target) = &info.final_target {
        rows.push(ToolRow {
            label: i18n::tf(
                "lnk.final",
                &[("target", &final_target.display().to_string())],
            ),
            detail: String::new(),
            path: Some(final_target.clone()),
        });
    }
    rows.push(ToolRow {
        label: i18n::tf(
            "lnk.chain",
            &[
                ("count", &i18n::fmt_int(info.chain.len() as i64)),
                (
                    "links",
                    &info
                        .hard_link_count
                        .map(|n| i18n::fmt_int(n as i64))
                        .unwrap_or_else(|| "-".to_string()),
                ),
            ],
        ),
        detail: String::new(),
        path: None,
    });
    for hop in &info.chain {
        rows.push(ToolRow {
            label: hop.display().to_string(),
            detail: String::new(),
            path: Some(hop.clone()),
        });
    }
    rows
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum LnkAct {
    Mode(usize),
    KindCycle,
    StyleCycle,
    ConflictCycle,
    ToggleBroken,
    NameField,
    Primary,
    Repair,
    Repoint,
    Copy,
    Cancel,
    Close,
    Row(usize),
}

fn links_layout(dlg: &LinksDlg, w: f32, h: f32) -> (Rect, Vec<(LnkAct, Rect)>) {
    let r = modal_rect(w, h);
    let cx = r.left() + 24.0;
    let cw = r.width() - 48.0;
    let mut acts = Vec::new();
    let seg_w = (cw - 16.0) / 3.0;
    for i in 0..3 {
        acts.push((
            LnkAct::Mode(i),
            Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
        ));
    }
    if dlg.mode == LinkMode::Create {
        acts.push((LnkAct::NameField, Rect::new(cx, r.top() + 156.0, cw, 36.0)));
        let y = r.top() + 202.0;
        acts.push((LnkAct::KindCycle, Rect::new(cx, y, 250.0, 34.0)));
        acts.push((LnkAct::StyleCycle, Rect::new(cx + 262.0, y, 250.0, 34.0)));
        acts.push((
            LnkAct::ConflictCycle,
            Rect::new(cx + 524.0, y, cw - 524.0, 34.0),
        ));
        acts.push((
            LnkAct::ToggleBroken,
            Rect::new(cx, r.top() + 240.0, 320.0, 34.0),
        ));
    }
    let list_top = r.top() + 222.0;
    if dlg.mode != LinkMode::Create {
        for row in 0..VISIBLE {
            acts.push((
                LnkAct::Row(row),
                Rect::new(cx, list_top + row as f32 * 30.0, cw, 28.0),
            ));
        }
    }
    let fy = r.bottom() - 60.0;
    acts.push((LnkAct::Close, Rect::new(cx, fy, 110.0, 36.0)));
    acts.push((LnkAct::Copy, Rect::new(cx + 122.0, fy, 150.0, 36.0)));
    if dlg.mode == LinkMode::Scan {
        acts.push((LnkAct::Repair, Rect::new(cx + 284.0, fy, 220.0, 36.0)));
        acts.push((
            LnkAct::Repoint,
            Rect::new(r.right() - 24.0 - 360.0, fy, 200.0, 36.0),
        ));
    }
    if dlg.busy() {
        acts.push((
            LnkAct::Cancel,
            Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
        ));
    } else {
        acts.push((
            LnkAct::Primary,
            Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
        ));
    }
    (r, acts)
}

impl App {
    pub(crate) fn open_links(&mut self) {
        let selected = self.selected_entries().into_iter().next();
        let (target, target_is_dir) = match &selected {
            Some(entry) => (Some(entry.path.clone()), entry.is_dir),
            None => (None, false),
        };
        let dir = self.tab_ref().current.clone();
        let mut name = TextField::new(ui::WidgetId(72), i18n::t("lnk.name_label"));
        if let Some(target) = &target {
            name.set_text(suggested_link_name(target, false));
        }
        let mode = match std::env::var("CRABBY_LINKS_MODE").as_deref() {
            Ok("scan") => LinkMode::Scan,
            Ok("inspect") => LinkMode::Inspect,
            _ if target.is_none() => LinkMode::Scan,
            _ => LinkMode::Create,
        };
        let info = target.as_ref().and_then(|p| inspect_link(p).ok());
        let status = if target.is_none() && mode != LinkMode::Scan {
            i18n::t("lnk.select_first")
        } else {
            String::new()
        };
        self.links_dlg = Some(LinksDlg {
            dir,
            target,
            target_is_dir,
            mode,
            name,
            hard: false,
            style_idx: 0,
            conflict_idx: 1,
            allow_broken: false,
            info,
            scan: None,
            problems: Vec::new(),
            repairs: Vec::new(),
            repair_for: None,
            rows: Vec::new(),
            selected: 0,
            scroll: 0,
            status,
            confirm_repoint: false,
            job: None,
        });
        if let Some(dlg) = &mut self.links_dlg {
            dlg.rebuild_rows();
        }
        self.focus = Focus::None;
        if std::env::var_os("CRABBY_LINKS_RUN").is_some() {
            self.links_primary();
        }
    }

    fn links_set_mode(&mut self, mode: LinkMode) {
        if let Some(dlg) = &mut self.links_dlg {
            dlg.mode = mode;
            dlg.selected = 0;
            dlg.scroll = 0;
            dlg.confirm_repoint = false;
            if mode == LinkMode::Inspect {
                dlg.info = dlg.target.as_ref().and_then(|p| inspect_link(p).ok());
            }
            dlg.rebuild_rows();
        }
    }

    pub(crate) fn links_primary(&mut self) {
        let Some(dlg) = &self.links_dlg else { return };
        if dlg.busy() {
            return;
        }
        match dlg.mode {
            LinkMode::Create => self.links_create(),
            LinkMode::Inspect => {
                if let Some(dlg) = &mut self.links_dlg {
                    dlg.info = dlg.target.as_ref().and_then(|p| inspect_link(p).ok());
                    dlg.rebuild_rows();
                }
            }
            LinkMode::Scan => self.links_scan(),
        }
    }

    fn links_create(&mut self) {
        let Some(dlg) = &mut self.links_dlg else {
            return;
        };
        let Some(target) = dlg.target.clone() else {
            dlg.status = i18n::t("lnk.select_first");
            return;
        };
        let name = dlg.name.text().trim().to_string();
        if name.is_empty() || name.contains('/') || name.contains('\\') {
            dlg.status = i18n::tf("lnk.failed", &[("error", &i18n::t("lnk.name_label"))]);
            return;
        }
        let kind = if dlg.hard {
            LinkKind::HardLink
        } else if dlg.target_is_dir {
            LinkKind::SymlinkDir
        } else {
            LinkKind::SymlinkFile
        };
        let opts = CreateLinkOptions {
            kind,
            style: STYLES[dlg.style_idx],
            conflict: CONFLICTS[dlg.conflict_idx],
            allow_broken: dlg.allow_broken,
        };
        let dest = dlg.dir.join(&name);
        match create_link(&target, &dest, &opts) {
            Ok(outcome) => {
                dlg.status = i18n::tf(
                    "lnk.created",
                    &[("path", &outcome.path.display().to_string())],
                );
                self.reload();
            }
            Err(e) => {
                dlg.status = i18n::tf("lnk.failed", &[("error", &e.to_string())]);
            }
        }
    }

    fn links_scan(&mut self) {
        let Some(dlg) = &mut self.links_dlg else {
            return;
        };
        if dlg.busy() {
            return;
        }
        let root = dlg.dir.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_w = cancel.clone();
        std::thread::spawn(move || {
            let result =
                scan_links(&root, &ScanOptions::default(), &cancel_w).map_err(|e| e.to_string());
            let _ = tx.send(LnkMsg::Scanned(result));
        });
        dlg.job = Some(LinkJob { rx, cancel });
        dlg.repairs.clear();
        dlg.confirm_repoint = false;
        dlg.status = i18n::t("lnk.scanning");
    }

    fn links_repair(&mut self) {
        let Some(dlg) = &mut self.links_dlg else {
            return;
        };
        if dlg.busy() {
            return;
        }
        let Some(problem) = dlg.problems.get(dlg.selected).cloned() else {
            dlg.status = i18n::t("lnk.repair_none");
            return;
        };
        dlg.repair_for = Some(problem.path.clone());
        let roots = vec![dlg.dir.clone()];
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_w = cancel.clone();
        std::thread::spawn(move || {
            let result =
                find_repair_candidates(&problem, &roots, &ScanOptions::default(), &cancel_w)
                    .map_err(|e| e.to_string());
            let _ = tx.send(LnkMsg::Repairs(result));
        });
        dlg.job = Some(LinkJob { rx, cancel });
        dlg.status = i18n::t("lnk.scanning");
    }

    fn links_repoint(&mut self) {
        let Some(dlg) = &mut self.links_dlg else {
            return;
        };
        if dlg.repairs.is_empty() {
            dlg.status = i18n::t("lnk.repair_none");
            return;
        }
        let candidate = match dlg.repairs.get(dlg.selected) {
            Some(c) => c.path.clone(),
            None => return,
        };
        let Some(problem_path) = dlg.repair_for.clone() else {
            dlg.status = i18n::t("lnk.repair_none");
            return;
        };
        if !dlg.confirm_repoint {
            dlg.confirm_repoint = true;
            dlg.status = i18n::tf(
                "lnk.repoint_confirm",
                &[("path", &candidate.display().to_string())],
            );
            return;
        }
        dlg.confirm_repoint = false;
        match repoint_link(&problem_path, &candidate, STYLES[dlg.style_idx]) {
            Ok(outcome) => {
                dlg.status = i18n::tf(
                    "lnk.repointed",
                    &[("path", &outcome.stored_target.display().to_string())],
                );
                dlg.repairs.clear();
                dlg.repair_for = None;
                dlg.problems.retain(|info| info.path != problem_path);
                dlg.selected = 0;
                dlg.scroll = 0;
                dlg.rebuild_rows();
                self.reload();
            }
            Err(e) => {
                dlg.status = i18n::tf("lnk.failed", &[("error", &e.to_string())]);
            }
        }
    }

    fn poll_links(&mut self) -> bool {
        let msg = match self.links_dlg.as_mut().and_then(|d| d.job.as_ref()) {
            Some(job) => match job.rx.try_recv() {
                Ok(msg) => Some(msg),
                Err(std::sync::mpsc::TryRecvError::Empty) => return false,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(dlg) = &mut self.links_dlg {
                        dlg.job = None;
                        dlg.status = i18n::t("cmp.worker_lost");
                    }
                    return true;
                }
            },
            None => None,
        };
        let Some(msg) = msg else { return false };
        if let Some(dlg) = &mut self.links_dlg {
            dlg.job = None;
            match msg {
                LnkMsg::Scanned(Ok(report)) => {
                    dlg.status = if report.problem_total() == 0 {
                        format!(
                            "{} · {}",
                            i18n::tf(
                                "lnk.scan_summary",
                                &[
                                    ("links", &i18n::fmt_int(report.links_seen as i64)),
                                    ("ok", &i18n::fmt_int(report.ok_links as i64)),
                                    ("broken", &i18n::fmt_int(report.broken_total as i64)),
                                    ("looping", &i18n::fmt_int(report.looping_total as i64)),
                                ],
                            ),
                            i18n::t("lnk.no_problems")
                        )
                    } else {
                        i18n::tf(
                            "lnk.scan_summary",
                            &[
                                ("links", &i18n::fmt_int(report.links_seen as i64)),
                                ("ok", &i18n::fmt_int(report.ok_links as i64)),
                                ("broken", &i18n::fmt_int(report.broken_total as i64)),
                                ("looping", &i18n::fmt_int(report.looping_total as i64)),
                            ],
                        )
                    };
                    dlg.problems = report
                        .broken
                        .iter()
                        .chain(report.looping.iter())
                        .cloned()
                        .collect();
                    dlg.scan = Some(report);
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.rebuild_rows();
                }
                LnkMsg::Scanned(Err(e)) => {
                    dlg.status = i18n::tf("lnk.failed", &[("error", &e)]);
                }
                LnkMsg::Repairs(Ok(candidates)) => {
                    if candidates.is_empty() {
                        dlg.status = i18n::t("lnk.repair_none");
                    } else {
                        dlg.status = i18n::tf(
                            "common.items",
                            &[("count", &i18n::fmt_int(candidates.len() as i64))],
                        );
                    }
                    dlg.repairs = candidates;
                    dlg.selected = 0;
                    dlg.scroll = 0;
                    dlg.confirm_repoint = false;
                    dlg.rebuild_rows();
                }
                LnkMsg::Repairs(Err(e)) => {
                    dlg.status = i18n::tf("lnk.failed", &[("error", &e)]);
                }
            }
        }
        true
    }

    pub(crate) fn links_button_label(&self, id: &str) -> String {
        let dlg = self.links_dlg.as_ref();
        match id {
            "primary" => i18n::t(match dlg.map(|d| d.mode) {
                Some(LinkMode::Scan) => "lnk.scan",
                Some(LinkMode::Inspect) => "lnk.mode_inspect",
                _ => "lnk.create",
            }),
            "repair" => i18n::t("lnk.repair"),
            "repoint" => i18n::t("lnk.repoint"),
            "copy" => i18n::t("common.copy_report"),
            "mode" => dlg
                .map(|d| i18n::t(MODE_KEYS[d.mode as usize]))
                .unwrap_or_default(),
            _ => i18n::t("common.close"),
        }
    }

    pub(crate) fn links_action(&mut self, id: &str, window: &mut dyn Window) {
        match id {
            "primary" => self.links_primary(),
            "repair" => self.links_repair(),
            "repoint" => self.links_repoint(),
            "copy" => {
                let text = self
                    .links_dlg
                    .as_ref()
                    .map(|d| {
                        let mut out = format!("{}\n", d.status);
                        for row in &d.rows {
                            out.push_str(&format!("{}\t{}\n", row.label, row.detail));
                        }
                        out
                    })
                    .unwrap_or_default();
                if !text.trim().is_empty() {
                    window.set_primary_text(text.clone());
                    window.set_clipboard_text(text);
                    if let Some(dlg) = &mut self.links_dlg {
                        dlg.status = i18n::t("common.report_copied");
                    }
                }
            }
            "mode" => {
                let next = match self.links_dlg.as_ref().map(|d| d.mode) {
                    Some(LinkMode::Create) => LinkMode::Inspect,
                    Some(LinkMode::Inspect) => LinkMode::Scan,
                    _ => LinkMode::Create,
                };
                self.links_set_mode(next);
            }
            "cancel" => {
                if let Some(job) = self.links_dlg.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
            }
            _ => {
                if let Some(job) = self.links_dlg.as_ref().and_then(|d| d.job.as_ref()) {
                    job.cancel.store(true, Ordering::SeqCst);
                }
                self.links_dlg = None;
            }
        }
    }

    fn links_act(&mut self, act: LnkAct, window: &mut dyn Window) {
        match act {
            LnkAct::Mode(i) => {
                self.links_set_mode([LinkMode::Create, LinkMode::Inspect, LinkMode::Scan][i])
            }
            LnkAct::KindCycle => {
                if let Some(dlg) = &mut self.links_dlg {
                    dlg.hard = !dlg.hard;
                }
            }
            LnkAct::StyleCycle => {
                if let Some(dlg) = &mut self.links_dlg {
                    dlg.style_idx = (dlg.style_idx + 1) % STYLES.len();
                }
            }
            LnkAct::ConflictCycle => {
                if let Some(dlg) = &mut self.links_dlg {
                    dlg.conflict_idx = (dlg.conflict_idx + 1) % CONFLICTS.len();
                }
            }
            LnkAct::ToggleBroken => {
                if let Some(dlg) = &mut self.links_dlg {
                    dlg.allow_broken = !dlg.allow_broken;
                }
            }
            LnkAct::NameField => {}
            LnkAct::Primary => self.links_primary(),
            LnkAct::Repair => self.links_repair(),
            LnkAct::Repoint => self.links_repoint(),
            LnkAct::Copy => self.links_action("copy", window),
            LnkAct::Cancel => self.links_action("cancel", window),
            LnkAct::Close => self.links_action("close", window),
            LnkAct::Row(row) => {
                if let Some(dlg) = &mut self.links_dlg {
                    let idx = dlg.scroll + row;
                    if idx < dlg.rows.len() {
                        dlg.selected = idx;
                        dlg.confirm_repoint = false;
                    }
                }
            }
        }
    }

    pub(crate) fn links_key(&mut self, key: Key, mods: Modifiers, window: &mut dyn Window) -> bool {
        if self.links_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                let busy = self.links_dlg.as_ref().is_some_and(|d| d.busy());
                if busy {
                    self.links_action("cancel", window);
                } else if self.links_dlg.as_ref().is_some_and(|d| d.confirm_repoint) {
                    if let Some(dlg) = &mut self.links_dlg {
                        dlg.confirm_repoint = false;
                    }
                } else {
                    self.links_dlg = None;
                }
            }
            Key::Enter => self.links_primary(),
            Key::Tab | Key::Left | Key::Right
                if self
                    .links_dlg
                    .as_ref()
                    .is_some_and(|d| d.mode != LinkMode::Create)
                    || key == Key::Tab =>
            {
                self.links_action("mode", window);
            }
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End
                if self
                    .links_dlg
                    .as_ref()
                    .is_some_and(|d| d.mode != LinkMode::Create) =>
            {
                if let Some(dlg) = &mut self.links_dlg {
                    let count = dlg.rows.len();
                    move_selection(&mut dlg.selected, &mut dlg.scroll, count, key);
                    dlg.confirm_repoint = false;
                }
            }
            _ => {
                if let Some(dlg) = &mut self.links_dlg {
                    if dlg.mode == LinkMode::Create && !dlg.busy() {
                        Self::edit_field_key(&mut dlg.name, key, mods);
                    }
                }
            }
        }
        true
    }

    pub(crate) fn links_text(&mut self, s: &str) -> bool {
        let Some(dlg) = &mut self.links_dlg else {
            return false;
        };
        if dlg.mode == LinkMode::Create && !dlg.busy() {
            dlg.name.insert(s);
        }
        true
    }

    pub(crate) fn links_wheel(&mut self, delta_y: f32) -> bool {
        let Some(dlg) = &mut self.links_dlg else {
            return false;
        };
        let max = dlg.rows.len().saturating_sub(VISIBLE);
        let step = if delta_y > 0.0 { 1 } else { -1isize };
        dlg.scroll = (dlg.scroll as isize + step).clamp(0, max as isize) as usize;
        true
    }

    pub(crate) fn links_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        let Some(dlg) = &self.links_dlg else {
            return false;
        };
        let (_, acts) = links_layout(dlg, w, h);
        let pt = Point::new(x, y);
        for (act, rect) in acts {
            if rect.contains(pt) {
                self.links_act(act, window);
                return true;
            }
        }
        true
    }

    pub(crate) fn draw_links(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.links_dlg else { return };
        let t = &self.theme;
        let r = draw_modal_frame(
            self,
            p,
            text,
            w,
            h,
            &i18n::t("lnk.title"),
            &i18n::tf("lnk.subtitle", &[("path", &dlg.dir.display().to_string())]),
        );
        let cx = r.left() + 24.0;
        let cw = r.width() - 48.0;
        let seg_w = (cw - 16.0) / 3.0;
        for (i, label) in MODE_KEYS.iter().enumerate() {
            draw_segment(
                self,
                p,
                text,
                Rect::new(cx + i as f32 * (seg_w + 8.0), r.top() + 96.0, seg_w, 34.0),
                &i18n::t(label),
                dlg.mode as usize == i,
            );
        }
        if dlg.mode == LinkMode::Create {
            let target = dlg
                .target
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| i18n::t("lnk.select_first"));
            text.draw(
                p,
                &text.fit(&i18n::tf("lnk.target", &[("path", &target)]), 12.5, cw),
                cx,
                r.top() + 148.0,
                12.5,
                t.text_muted,
            );
            self.draw_field(
                p,
                text,
                Rect::new(cx, r.top() + 156.0, cw, 36.0),
                &dlg.name,
                true,
            );
            let y = r.top() + 202.0;
            draw_button(
                self,
                p,
                text,
                Rect::new(cx, y, 250.0, 34.0),
                &i18n::t(if dlg.hard {
                    "lnk.kind_hard"
                } else {
                    "lnk.kind_symlink"
                }),
                false,
                true,
            );
            draw_button(
                self,
                p,
                text,
                Rect::new(cx + 262.0, y, 250.0, 34.0),
                &i18n::t(STYLE_KEYS[dlg.style_idx]),
                false,
                !dlg.hard,
            );
            draw_button(
                self,
                p,
                text,
                Rect::new(cx + 524.0, y, cw - 524.0, 34.0),
                &text.fit(&i18n::t(CONFLICT_KEYS[dlg.conflict_idx]), 12.5, cw - 544.0),
                false,
                true,
            );
            draw_checkbox(
                self,
                p,
                text,
                cx,
                r.top() + 257.0,
                dlg.allow_broken,
                &i18n::t("lnk.allow_broken"),
            );
        } else {
            draw_tool_rows(self, p, text, r, &dlg.rows, dlg.selected, dlg.scroll);
        }
        let fy = r.bottom() - 60.0;
        text.draw(
            p,
            &text.fit(&dlg.status, 12.5, cw),
            cx,
            fy - 30.0,
            12.5,
            if dlg.confirm_repoint {
                t.danger
            } else {
                t.text_muted
            },
        );
        text.draw(
            p,
            &text.fit(&i18n::t("lnk.hint"), 11.5, cw),
            cx,
            fy - 14.0,
            11.5,
            t.text_muted,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx, fy, 110.0, 36.0),
            &i18n::t("common.close"),
            false,
            true,
        );
        draw_button(
            self,
            p,
            text,
            Rect::new(cx + 122.0, fy, 150.0, 36.0),
            &i18n::t("common.copy_report"),
            false,
            true,
        );
        if dlg.mode == LinkMode::Scan {
            draw_button(
                self,
                p,
                text,
                Rect::new(cx + 284.0, fy, 220.0, 36.0),
                &text.fit(&i18n::t("lnk.repair"), 12.5, 200.0),
                false,
                !dlg.problems.is_empty() && !dlg.busy(),
            );
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 360.0, fy, 200.0, 36.0),
                &i18n::t("lnk.repoint"),
                dlg.confirm_repoint,
                !dlg.repairs.is_empty(),
            );
        }
        if dlg.busy() {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
                &i18n::t("common.cancel"),
                false,
                true,
            );
        } else {
            draw_button(
                self,
                p,
                text,
                Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
                &self.links_button_label("primary"),
                true,
                true,
            );
        }
    }

    pub(crate) fn lnk_row_rect(w: f32, h: f32, visible: usize) -> Rect {
        let r = modal_rect(w, h);
        Rect::new(
            r.left() + 24.0,
            r.top() + 222.0 + visible as f32 * 30.0,
            r.width() - 48.0,
            28.0,
        )
    }
    pub(crate) fn lnk_button_rect(&self, w: f32, h: f32, id: &str) -> Rect {
        let r = modal_rect(w, h);
        let cx = r.left() + 24.0;
        let fy = r.bottom() - 60.0;
        match id {
            "primary" => Rect::new(r.right() - 24.0 - 150.0, fy, 150.0, 36.0),
            "repair" => Rect::new(cx + 284.0, fy, 220.0, 36.0),
            "repoint" => Rect::new(r.right() - 24.0 - 360.0, fy, 200.0, 36.0),
            "copy" => Rect::new(cx + 122.0, fy, 150.0, 36.0),
            "mode" => Rect::new(cx, r.top() + 96.0, (r.width() - 64.0) / 3.0, 34.0),
            _ => Rect::new(cx, fy, 110.0, 36.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_size_marks_direction() {
        assert!(signed_size(2048).starts_with('+'));
        assert!(signed_size(-2048).starts_with('-'));
        assert!(signed_size(0).starts_with('+'));
    }

    #[test]
    fn inspect_rows_cover_state_and_chain() {
        let dir = std::env::temp_dir().join(format!("crabby-links-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.txt");
        std::fs::write(&target, b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, dir.join("link.txt")).unwrap();
            let info = inspect_link(&dir.join("link.txt")).unwrap();
            let rows = inspect_rows(Some(&info));
            assert!(rows.len() >= 4);
            assert!(rows
                .iter()
                .any(|r| r.path.as_deref() == Some(target.as_path())));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
