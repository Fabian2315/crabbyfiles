//! Explorer app wiring for filesystem watching: per-window
//! [`crabby_core::WatchSession`] (native inotify on Linux,
//! ReadDirectoryChangesW on Windows, FSEvents on macOS — the
//! latter two implemented and compile-checked, not yet
//! hardware-verified — with honest fallback to bounded polling
//! snapshots collected on a background thread) drained on the
//! UI tick and applied through [`crabby_core::plan_refresh`].
//! Open folders are watched non-recursively; the persistent
//! index's roots are watched recursively so deep changes
//! schedule index work without waiting for a crawl.
//!
//! What applying a plan means here, deliberately conservative:
//!
//! - Structural change in the active folder reloads the listing
//!   through the existing async loader (selection/scroll survive
//!   via the loader's pruning); structural change in an inactive
//!   tab/pane marks that folder stale and reloads it when it
//!   becomes visible, instead of enumerating hidden tabs.
//! - In-place content/metadata edits update rows in place
//!   (size/date re-stat'ed, re-sorted, re-filtered) without a
//!   listing reload, so scroll, selection, and edit state
//!   survive an external save — the whole point of the
//!   coalescer's row-update tier.
//! - A reload never interrupts an in-progress rename or drag:
//!   it defers to the stale set and lands on the first tick
//!   after the edit finishes.
//! - Selection follows renames and drops vanished paths across
//!   all tabs/panes (and the shelf), preview/gallery caches for
//!   changed files are invalidated, and git badges refresh with
//!   the rows they annotate.
//! - Index work from the plan is coalesced and throttled: a
//!   save storm schedules one background update/refresh after a
//!   quiet period (with a starvation deadline), never a
//!   full-root re-crawl per keystroke-save. The index is taken
//!   out for the background thread and restored via the existing
//!   `poll_index` path, including on failure.
//!
//! Kill switches for diagnostics: `CRABBY_WATCH_DISABLE=1`
//! turns watching off (manual F5 only, as before this wiring);
//! `CRABBY_WATCH_POLL=1` forces the polling fallback;
//! `CRABBY_WATCH_INDEX_DISABLE=1` turns off recursive
//! index-root watching only (open folders stay watched).
//! `CRABBY_INDEX_DISABLE=1` also disables index-root watching,
//! since there is no index to keep fresh.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crabby_core::watch_coalesce::{plan_refresh, Change};
use crabby_core::{Entry, WatchMode, WatchSession, WatchSessionOptions};

use crate::features::IndexMsg;
use crate::{apply_grouping, i18n, settings, App, TabState};

/// Quiet period after the last watch batch before scheduled
/// index work runs; continuous saves keep pushing it out...
const INDEX_QUIET_MS: u64 = 15_000;
/// ...but never past this deadline from the first batch that
/// scheduled it (starvation guard for a constantly-saved tree).
const INDEX_DEADLINE_MS: u64 = 120_000;
/// Minimum gap between watch-triggered index runs.
const INDEX_MIN_INTERVAL_MS: u64 = 60_000;

/// Build the window's watch session from the environment kill
/// switches. Native where the platform has it, polling where it
/// honestly does not (see `crabby_core::native_backend`).
pub(crate) fn watch_session_from_env() -> WatchSession {
    let options = WatchSessionOptions {
        enabled: std::env::var_os("CRABBY_WATCH_DISABLE").is_none(),
        force_polling: std::env::var_os("CRABBY_WATCH_POLL").is_some(),
        ..Default::default()
    };
    WatchSession::with_options(options)
}

impl App {
    /// Monotonic milliseconds since window creation: the clock
    /// the coalescer/session debounce math runs on.
    pub(crate) fn watch_now_ms(&self) -> u64 {
        self.watch_started.elapsed().as_millis() as u64
    }

    /// Every folder currently open in this window (all tabs plus
    /// the second pane), for the watch session's folder set.
    fn open_folders_for_watch(&self) -> Vec<PathBuf> {
        let mut folders: Vec<PathBuf> = self.states.values().map(|s| s.current.clone()).collect();
        if let Some(pane) = &self.pane_b {
            folders.push(pane.current.clone());
        }
        folders
    }

    /// Index roots to watch recursively, mirroring
    /// `start_indexing`'s root resolution: the live index's
    /// roots when present, the remembered roots while the index
    /// is out for a background refresh, else the configured
    /// roots (home by default). Empty when the index or
    /// index-root watching is disabled by env switch.
    fn index_roots_for_watch(&self) -> Vec<PathBuf> {
        if std::env::var_os("CRABBY_INDEX_DISABLE").is_some()
            || std::env::var_os("CRABBY_WATCH_INDEX_DISABLE").is_some()
            || std::env::var_os("CRABBY_WATCH_DISABLE").is_some()
        {
            return Vec::new();
        }
        if let Some(idx) = &self.index {
            return idx.roots().to_vec();
        }
        if !self.watch_index_roots.is_empty() {
            return self.watch_index_roots.clone();
        }
        if let Some(root) = std::env::var_os("CRABBY_INDEX_ROOT") {
            return vec![PathBuf::from(root)];
        }
        let roots = self.settings.index_root_paths();
        if !roots.is_empty() {
            return roots;
        }
        crabby_core::home_dir().into_iter().collect()
    }

    /// Sync the watch session's folder set with the open
    /// tabs/panes, and its recursive index roots with the
    /// index configuration. Called every UI tick and at the top
    /// of `reload()` (watch-before-enumerate: a change landing
    /// during the listing load is then seen and coalesced
    /// instead of missed). No-op when the sets are unchanged.
    pub(crate) fn sync_watch_folders(&mut self) {
        let folders = self.open_folders_for_watch();
        let now = self.watch_now_ms();
        self.watch.set_open_folders(&folders, now);
        let index_roots = self.index_roots_for_watch();
        if !index_roots.is_empty() {
            self.watch_index_roots = index_roots.clone();
        }
        self.watch.set_index_roots(&index_roots, now);
        // The index's own exclusions, plus its database file:
        // saving the index must not self-trigger a refresh.
        let mut exclusions = self.settings.index_exclusion_paths();
        exclusions.push(settings::index_path());
        self.watch.set_index_exclusions(&exclusions);
        // Stale marks for folders no longer open are moot.
        if !self.watch_stale_folders.is_empty() {
            let open: HashSet<&Path> = folders.iter().map(|p| p.as_path()).collect();
            self.watch_stale_folders
                .retain(|f| open.contains(f.as_path()));
        }
    }

    fn watch_edit_in_progress(&self) -> bool {
        self.rename.is_some() || self.drag.as_ref().map(|d| d.active).unwrap_or(false)
    }

    /// UI-tick entry point, called beside `poll_loader` in the
    /// main loop. Returns true when anything changed (redraw).
    pub(crate) fn poll_watch(&mut self) -> bool {
        if self.watch.mode() == WatchMode::Disabled {
            return false;
        }
        let mut changed = false;
        self.sync_watch_folders();

        for notice in self.watch.take_notices() {
            self.tab().status = notice.clone();
            self.announce(notice, false);
            changed = true;
        }

        // Deferred/stale reloads land before new batches are
        // applied, so a folder that just became visible (tab
        // switch, pane switch, rename finished) refreshes first.
        if self.apply_stale_watch_reloads() {
            changed = true;
        }

        let now = self.watch_now_ms();
        if let Some(changes) = self.watch.tick(now) {
            if self.apply_watch_changes(changes) {
                changed = true;
            }
        }

        if self.maybe_start_watch_index_refresh(now) {
            changed = true;
        }
        changed
    }

    /// Reload stale folders that are visible now: the active
    /// tab/pane (unless an edit is in progress) and the second
    /// pane when dual view shows it. Inactive tabs stay stale
    /// until activated; hidden folders are never enumerated.
    fn apply_stale_watch_reloads(&mut self) -> bool {
        if self.watch_stale_folders.is_empty() || !self.load_done {
            // Never supersede an in-flight listing load: the
            // loader is single-generation, and a stale reload
            // landing mid-load would drop the active pane's
            // batches. The stale mark waits for load completion.
            return false;
        }
        let mut changed = false;
        let active = self.tab_ref().current.clone();
        if self.watch_stale_folders.contains(&active) && !self.watch_edit_in_progress() {
            self.watch_stale_folders.remove(&active);
            self.reload();
            changed = true;
        }
        if self.dual && self.active_pane == 0 {
            if let Some(pane) = &self.pane_b {
                let pane_folder = pane.current.clone();
                if self.watch_stale_folders.contains(&pane_folder) {
                    self.watch_stale_folders.remove(&pane_folder);
                    // Load pane B through the existing loader by
                    // briefly making it active, as toggle_dual
                    // does; poll_loader regroups it as inactive.
                    self.active_pane = 1;
                    self.reload();
                    self.active_pane = 0;
                    changed = true;
                }
            }
        }
        changed
    }

    /// Apply one coalesced change batch via `plan_refresh`.
    /// Returns true when the view/index state changed.
    fn apply_watch_changes(&mut self, changes: Vec<Change>) -> bool {
        if changes.is_empty() {
            return false;
        }
        let open_folders = self.open_folders_for_watch();
        if let Some(idx) = &self.index {
            self.watch_index_roots = idx.roots().to_vec();
        }
        let index_roots: Vec<PathBuf> = self.watch_index_roots.clone();
        let mut selection: Vec<PathBuf> = Vec::new();
        for state in self.states.values() {
            selection.extend(state.selected.iter().cloned());
        }
        if let Some(pane) = &self.pane_b {
            selection.extend(pane.selected.iter().cloned());
        }

        let plan = plan_refresh(&changes, &open_folders, &index_roots, &selection);
        let mut changed = !plan.is_noop();

        // Selection bookkeeping across every tab/pane: follow
        // renames, drop vanished paths. The shelf (a path list
        // the user curated) follows the same rules.
        if !plan.renamed_selection.is_empty() || !plan.vanished_selection.is_empty() {
            let follow = |paths: &mut HashSet<PathBuf>| {
                let mut next: HashSet<PathBuf> = HashSet::with_capacity(paths.len());
                for path in paths.drain() {
                    if let Some(to) = plan.renamed_selection.get(&path) {
                        next.insert(to.clone());
                    } else if !plan.vanished_selection.contains(&path) {
                        next.insert(path);
                    }
                }
                *paths = next;
            };
            for state in self.states.values_mut() {
                follow(&mut state.selected);
            }
            if let Some(pane) = &mut self.pane_b {
                follow(&mut pane.selected);
            }
            follow(&mut self.shelf_sel);
            self.shelf.retain(|p| !plan.vanished_selection.contains(p));
            for path in &mut self.shelf {
                if let Some(to) = plan.renamed_selection.get(path) {
                    *path = to.clone();
                }
            }
            // An in-progress rename of a path that itself moved
            // externally follows it instead of editing a ghost.
            if let Some((path, _)) = &mut self.rename {
                if let Some(to) = plan.renamed_selection.get(path) {
                    *path = to.clone();
                }
            }
            changed = true;
        }

        // Preview/gallery caches keyed by a changed path would
        // show pre-save content; drop them and let the normal
        // selection-driven rebuild repopulate.
        let preview_stale = {
            let cached = self.preview_cache.borrow();
            cached.as_ref().is_some_and(|data| {
                plan.content_reindex.contains(&data.path)
                    || plan.vanished_selection.contains(&data.path)
                    || plan.renamed_selection.contains_key(&data.path)
            })
        };
        if preview_stale {
            *self.preview_cache.borrow_mut() = None;
            *self.preview_pending.borrow_mut() = None;
            changed = true;
        }
        let gallery_stale = {
            let cached = self.gallery_image.borrow();
            cached.as_ref().is_some_and(|(path, _)| {
                plan.content_reindex.contains(path)
                    || plan.vanished_selection.contains(path)
                    || plan.renamed_selection.contains_key(path)
            })
        };
        if gallery_stale {
            *self.gallery_image.borrow_mut() = None;
            *self.gallery_pending.borrow_mut() = None;
            changed = true;
        }

        // Row updates in place for in-place edits. A row that
        // cannot be re-stat'ed or is missing from its listing
        // escalates its folder to a reload instead of guessing.
        let mut reload_folders = plan.reload_folders.clone();
        if !plan.update_rows_in.is_empty() {
            let edited: Vec<&Path> = changes
                .iter()
                .filter_map(|c| match c {
                    Change::ContentModified { path } | Change::MetadataModified { path, .. } => {
                        Some(path.as_path())
                    }
                    _ => None,
                })
                .collect();
            let spec = self.sort_spec.clone();
            let show_hidden = self.show_hidden;
            let (group_key, collapsed, ascending) = (
                self.group_key,
                self.collapsed_groups.clone(),
                self.primary_sort().1,
            );
            let mut updated_active = false;
            let active_folder = self.tab_ref().current.clone();
            let mut update_state =
                |state: &mut TabState, reload_folders: &mut std::collections::BTreeSet<PathBuf>| {
                    if !plan.update_rows_in.contains(&state.current) {
                        return;
                    }
                    let mut touched = false;
                    for path in &edited {
                        if path.parent() != Some(state.current.as_path()) {
                            continue;
                        }
                        match state.entries.iter_mut().find(|e| e.path == *path) {
                            Some(entry) => match Entry::from_path(path) {
                                Ok(fresh) => {
                                    *entry = fresh;
                                    touched = true;
                                }
                                Err(_) => {
                                    reload_folders.insert(state.current.clone());
                                }
                            },
                            None => {
                                reload_folders.insert(state.current.clone());
                            }
                        }
                    }
                    if touched {
                        crabby_core::sort_entries_spec(&mut state.entries, &spec);
                        let base: Vec<usize> = state
                            .entries
                            .iter()
                            .enumerate()
                            .filter(|(_, e)| show_hidden || !e.is_hidden)
                            .map(|(i, _)| i)
                            .collect();
                        apply_grouping(state, base, group_key, ascending, &collapsed);
                        if state.current == active_folder {
                            updated_active = true;
                        }
                    }
                };
            for state in self.states.values_mut() {
                update_state(state, &mut reload_folders);
            }
            if let Some(pane) = &mut self.pane_b {
                update_state(pane, &mut reload_folders);
            }
            if updated_active {
                // Active pane: re-apply search/tag filters and
                // column chain over the updated rows, and keep
                // git badges in step with the files they mark.
                self.refilter();
                self.sync_columns();
                self.refresh_git();
                changed = true;
            }
        }

        // Reloads: active folder now (unless editing), visible
        // pane B via the stale path next tick, inactive tabs
        // when activated. Ancestor rename/delete lands here too:
        // the reload surfaces the load-error card and the user
        // decides navigation; we never yank the folder away.
        if !reload_folders.is_empty() {
            let active = self.tab_ref().current.clone();
            let mut reload_active = false;
            for folder in reload_folders {
                if folder == active && !self.watch_edit_in_progress() && self.load_done {
                    reload_active = true;
                } else {
                    self.watch_stale_folders.insert(folder);
                }
            }
            if reload_active {
                self.watch_stale_folders.remove(&active);
                self.reload();
            }
            changed = true;
        }

        // Index work: coalesce into one throttled background run.
        // Full refresh dominates incremental; content reindex is
        // covered by the refresh's content rebuild.
        if !plan.index_full_refresh.is_empty() || !plan.index_incremental.is_empty() {
            let full = !plan.index_full_refresh.is_empty();
            let now = self.watch_now_ms();
            match self.watch_index_pending {
                None => {
                    self.watch_index_pending = Some(full);
                    self.watch_index_due_ms = now + INDEX_QUIET_MS;
                    self.watch_index_deadline_ms = now + INDEX_DEADLINE_MS;
                }
                Some(existing) => {
                    self.watch_index_pending = Some(existing || full);
                    self.watch_index_due_ms =
                        (now + INDEX_QUIET_MS).min(self.watch_index_deadline_ms);
                }
            }
            changed = true;
        }

        changed
    }

    /// Start the coalesced background index update/refresh when
    /// its quiet period elapsed and the throttle allows. The
    /// index is restored through `poll_index` (`IndexMsg::Ready`)
    /// even when the run fails, so global search never loses the
    /// index to a watch-triggered refresh error.
    fn maybe_start_watch_index_refresh(&mut self, now_ms: u64) -> bool {
        let Some(full) = self.watch_index_pending else {
            return false;
        };
        if now_ms < self.watch_index_due_ms || self.index_rx.is_some() {
            return false;
        }
        if let Some(last) = self.watch_index_last_run_ms {
            if now_ms.saturating_sub(last) < INDEX_MIN_INTERVAL_MS {
                self.watch_index_due_ms = last + INDEX_MIN_INTERVAL_MS;
                return false;
            }
        }
        let Some(mut idx) = self.index.take() else {
            // No index (disabled, failed, or never built): the
            // scheduled work has nothing to update. Startup
            // indexing, when it lands, crawls current state.
            self.watch_index_pending = None;
            return false;
        };
        self.watch_index_pending = None;
        self.watch_index_last_run_ms = Some(now_ms);

        let roots = idx.roots().to_vec();
        let file = settings::index_path();
        let mut skip_paths = self.settings.index_exclusion_paths();
        skip_paths.push(file.clone());
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        self.index_cancel = Some(cancel.clone());
        let (tx, rx) = std::sync::mpsc::channel::<IndexMsg>();
        self.index_rx = Some(rx);
        self.index_status = i18n::t("index.indexing");
        std::thread::spawn(move || {
            let options = crabby_core::IndexOptions {
                skip_paths,
                ..Default::default()
            };
            let progress = |n: usize| {
                let _ = tx.send(IndexMsg::Progress(n));
            };
            let result = if full {
                idx.refresh(&roots, &options, &progress, &cancel)
            } else {
                idx.update(&roots, &options, &progress, &cancel)
            };
            let msg = match result {
                Ok(stats) => {
                    let mut msg = i18n::tf(
                        "index.ready_delta",
                        &[
                            ("count", &i18n::fmt_int(idx.len() as i64)),
                            ("docs", &i18n::fmt_int(idx.content_doc_count() as i64)),
                            ("added", &i18n::fmt_int(stats.added as i64)),
                            ("removed", &i18n::fmt_int(stats.removed as i64)),
                            ("changed", &i18n::fmt_int(stats.changed as i64)),
                        ],
                    );
                    if stats.truncated {
                        msg.push_str(&i18n::t("index.capped"));
                    }
                    let _ = idx.save(&file);
                    msg
                }
                Err(e) if matches!(e, crabby_core::IndexError::Cancelled) => {
                    i18n::t("idx.cancelled")
                }
                Err(e) => i18n::tf("index.failed", &[("error", &e.to_string())]),
            };
            // Ready either way: on failure `idx` still holds the
            // pre-refresh index (rebuild restores on error).
            let _ = tx.send(IndexMsg::Ready(Box::new(idx), msg));
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crabby_core::watch_coalesce::plan_refresh as plan;
    use std::path::PathBuf;

    /// The plan-application contract this module relies on,
    /// pinned at the app layer: an external save in the active
    /// folder is a row update (no reload), a create reloads, a
    /// rename carries selection, background churn is a no-op.
    #[test]
    fn plan_contract_for_app_application() {
        let open = vec![PathBuf::from("/home/u/Docs")];
        let roots = vec![PathBuf::from("/home/u")];
        let selection = vec![PathBuf::from("/home/u/Docs/report.md")];

        let save = plan(
            &[Change::ContentModified {
                path: PathBuf::from("/home/u/Docs/report.md"),
            }],
            &open,
            &roots,
            &selection,
        );
        assert!(save.reload_folders.is_empty());
        assert!(save.update_rows_in.contains(&open[0]));
        assert!(!save.index_full_refresh.is_empty());

        let create = plan(
            &[Change::Created {
                path: PathBuf::from("/home/u/Docs/new.txt"),
                is_dir: false,
            }],
            &open,
            &roots,
            &selection,
        );
        assert!(create.reload_folders.contains(&open[0]));
        assert!(!create.index_incremental.is_empty());

        let rename = plan(
            &[Change::Renamed {
                from: PathBuf::from("/home/u/Docs/report.md"),
                to: PathBuf::from("/home/u/Docs/final.md"),
                is_dir: false,
            }],
            &open,
            &roots,
            &selection,
        );
        assert_eq!(
            rename.renamed_selection.get(&selection[0]),
            Some(&PathBuf::from("/home/u/Docs/final.md"))
        );

        let background = plan(
            &[Change::Created {
                path: PathBuf::from("/var/tmp/other"),
                is_dir: false,
            }],
            &open,
            &roots,
            &selection,
        );
        assert!(background.reload_folders.is_empty());
        assert!(background.update_rows_in.is_empty());

        // Recursive index-root watching: a deep change outside
        // every open folder still schedules index work, and
        // never reloads a listing it does not affect.
        let deep = plan(
            &[Change::Created {
                path: PathBuf::from("/home/u/Projects/src/main.rs"),
                is_dir: false,
            }],
            &open,
            &roots,
            &selection,
        );
        assert!(deep.reload_folders.is_empty());
        assert!(deep.index_incremental.contains(&roots[0]));

        // A rescan escalation at the index root (native buffer
        // overflow, truncated coverage) schedules a full index
        // refresh and reloads open folders under the root.
        let rescan = plan(
            &[Change::FullRescan {
                root: PathBuf::from("/home/u"),
            }],
            &open,
            &roots,
            &selection,
        );
        assert!(rescan.had_rescan);
        assert!(rescan.index_full_refresh.contains(&roots[0]));
        assert!(rescan.reload_folders.contains(&open[0]));
    }
}
