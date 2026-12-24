//! Workspace restore planning (Leap-12).
//!
//! `session.rs` persists and parses the session file; it does
//! not decide what restoring should *do* when the world has
//! moved on — files deleted, changed on disk since the crash,
//! duplicated tabs, a recovery buffer for a file that also
//! changed externally, more tabs than the host wants to reopen
//! at once. This module is that decision layer as pure logic:
//! the host supplies facts, this returns a plan, the host
//! executes it. No filesystem access here, ever.
//!
//! - [`plan_restore`]: desired tabs + on-disk facts + options
//!   → ordered [`RestoreAction`]s (`Open`, `RecoverDirty`,
//!   `ConflictChangedOnDisk`, `SkipMissing`, `Dedupe`,
//!   `DeferLazy`, `DropRecoveryTooLarge`, `OpenUntitled`) with
//!   reasons, plus warnings. Dirty recovery for a file that
//!   also changed on disk is a conflict, never a silent
//!   overwrite in either direction.
//! - [`eviction_plan`]: LRU eviction of remembered per-file
//!   state (folds/recents) down to a byte/count budget, pinned
//!   entries exempt.
//! - [`group_tabs`]: group desired tabs by directory for a
//!   restore-picker UI, deterministic ordering.
//! - [`estimate_restore_cost`]: bytes/tabs the plan will load
//!   eagerly vs lazily, so the host can warn before a 2 GB
//!   restore.
//!
//! Hostile-input rules: tab/fact counts capped, path lengths
//! capped, all arithmetic checked/saturating, timestamps are
//! caller-supplied `i64` seconds (no clock access), duplicate
//! facts resolve first-wins and are reported.

use std::collections::HashMap;

/// Cap on desired tabs considered in one plan.
pub const MAX_DESIRED_TABS: usize = 512;
/// Cap on disk facts considered.
pub const MAX_DISK_FACTS: usize = 4_096;
/// Cap on path length considered (bytes).
pub const MAX_PATH_BYTES: usize = 8_192;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredTab {
    /// Empty path = untitled buffer.
    pub path: String,
    pub cursor: usize,
    pub scroll_line: usize,
    pub pinned: bool,
    /// Bytes of unsaved recovery text held for this tab, if any.
    pub recovery_bytes: Option<usize>,
    /// mtime (seconds) of the file when the session was saved,
    /// if known. Used to detect external change.
    pub saved_mtime: Option<i64>,
    /// Size when saved, if known (secondary change signal).
    pub saved_size: Option<u64>,
    /// Last-active timestamp for LRU decisions.
    pub last_active: i64,
}

impl DesiredTab {
    pub fn untitled(recovery_bytes: Option<usize>) -> DesiredTab {
        DesiredTab {
            path: String::new(),
            cursor: 0,
            scroll_line: 0,
            pinned: false,
            recovery_bytes,
            saved_mtime: None,
            saved_size: None,
            last_active: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskFact {
    pub path: String,
    pub exists: bool,
    pub size: u64,
    pub mtime: i64,
    pub is_directory: bool,
    pub readable: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct RestoreOptions {
    /// Eagerly open at most this many tabs; the rest defer
    /// (pinned and dirty-recovery tabs win eager slots).
    pub max_eager_tabs: usize,
    /// Refuse recovery text larger than this per tab.
    pub max_recovery_bytes: usize,
    /// Total eager byte budget; tabs past it defer.
    pub max_eager_bytes: u64,
    /// Missing files: skip (true) or open empty placeholder.
    pub skip_missing: bool,
    /// `now` in seconds, for staleness warnings.
    pub now: i64,
    /// Warn when the session is older than this (seconds).
    pub stale_after_secs: i64,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        RestoreOptions {
            max_eager_tabs: 32,
            max_recovery_bytes: 2 * 1024 * 1024,
            max_eager_bytes: 256 * 1024 * 1024,
            skip_missing: true,
            now: 0,
            stale_after_secs: 30 * 24 * 3600,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreAction {
    Open { tab: usize },
    OpenUntitled { tab: usize },
    RecoverDirty { tab: usize, recovery_bytes: usize },
    ConflictChangedOnDisk { tab: usize },
    SkipMissing { tab: usize },
    SkipUnreadable { tab: usize },
    Dedupe { tab: usize, kept_tab: usize },
    DeferLazy { tab: usize },
    DropRecoveryTooLarge { tab: usize, recovery_bytes: usize },
}

impl RestoreAction {
    pub fn tab(&self) -> usize {
        match self {
            RestoreAction::Open { tab }
            | RestoreAction::OpenUntitled { tab }
            | RestoreAction::RecoverDirty { tab, .. }
            | RestoreAction::ConflictChangedOnDisk { tab }
            | RestoreAction::SkipMissing { tab }
            | RestoreAction::SkipUnreadable { tab }
            | RestoreAction::Dedupe { tab, .. }
            | RestoreAction::DeferLazy { tab }
            | RestoreAction::DropRecoveryTooLarge { tab, .. } => *tab,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            RestoreAction::Open { .. } => "open",
            RestoreAction::OpenUntitled { .. } => "open-untitled",
            RestoreAction::RecoverDirty { .. } => "recover-dirty",
            RestoreAction::ConflictChangedOnDisk { .. } => "conflict-changed-on-disk",
            RestoreAction::SkipMissing { .. } => "skip-missing",
            RestoreAction::SkipUnreadable { .. } => "skip-unreadable",
            RestoreAction::Dedupe { .. } => "dedupe",
            RestoreAction::DeferLazy { .. } => "defer-lazy",
            RestoreAction::DropRecoveryTooLarge { .. } => "drop-recovery-too-large",
        }
    }
    /// Whether executing this action loads file content now.
    pub fn is_eager_load(&self) -> bool {
        matches!(
            self,
            RestoreAction::Open { .. }
                | RestoreAction::OpenUntitled { .. }
                | RestoreAction::RecoverDirty { .. }
                | RestoreAction::ConflictChangedOnDisk { .. }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestorePlan {
    pub actions: Vec<RestoreAction>,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

impl RestorePlan {
    pub fn count_label(&self, label: &str) -> usize {
        self.actions.iter().filter(|a| a.label() == label).count()
    }
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        for label in [
            "open",
            "open-untitled",
            "recover-dirty",
            "conflict-changed-on-disk",
            "skip-missing",
            "skip-unreadable",
            "dedupe",
            "defer-lazy",
            "drop-recovery-too-large",
        ] {
            let n = self.count_label(label);
            if n > 0 {
                parts.push(format!("{n} {label}"));
            }
        }
        if parts.is_empty() {
            "empty restore plan".to_string()
        } else {
            parts.join(", ")
        }
    }
}

/// Normalise a path for identity comparison: trim trailing
/// slashes (except root), collapse `.` components and duplicate
/// separators. Deliberately not full canonicalisation (no
/// symlink/`..` resolution — that needs the filesystem).
pub fn normalize_path(path: &str) -> String {
    // No trimming: leading/trailing spaces are legal filename
    // characters, and trimming made " a.txt " collide with
    // "a.txt" for identity/dedupe.
    if path.is_empty() {
        return String::new();
    }
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        // "." / "./" is the current directory, not the empty
        // (untitled) path.
        ".".to_string()
    } else {
        joined
    }
}

fn changed_on_disk(tab: &DesiredTab, fact: &DiskFact) -> bool {
    match (tab.saved_mtime, tab.saved_size) {
        (Some(mtime), _) if fact.mtime != mtime => true,
        (_, Some(size)) if fact.size != size => true,
        _ => false,
    }
}

/// Build the restore plan. Action order follows desired-tab
/// order (the user's tab order is meaningful); eager-slot
/// allocation is decided by priority first (pinned, then
/// dirty-recovery/conflict, then most-recently-active), then
/// actions are emitted in tab order.
/// Warnings embed caller paths (proof20: raw newlines /
/// escapes forged log lines, and count/size were
/// uncapped). Sanitise display-hostile chars, truncate,
/// and cap the list with a summary entry.
fn push_warning(warnings: &mut Vec<String>, message: String) {
    const MAX_WARNINGS: usize = 64;
    if warnings.len() >= MAX_WARNINGS {
        return;
    }
    if warnings.len() == MAX_WARNINGS - 1 {
        warnings.push("further restore warnings suppressed".to_string());
        return;
    }
    let mut clean: String = message
        .chars()
        .map(|c| {
            if crate::unicode_audit::is_display_hostile(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    if clean.len() > 512 {
        let mut end = 512;
        while end > 0 && !clean.is_char_boundary(end) {
            end -= 1;
        }
        clean.truncate(end);
        clean.push('\u{2026}');
    }
    warnings.push(clean);
}

pub fn plan_restore(
    desired: &[DesiredTab],
    facts: &[DiskFact],
    opts: &RestoreOptions,
) -> RestorePlan {
    let mut warnings: Vec<String> = Vec::new();
    let truncated = desired.len() > MAX_DESIRED_TABS || facts.len() > MAX_DISK_FACTS;
    let desired = &desired[..desired.len().min(MAX_DESIRED_TABS)];
    // Facts by normalised path, first wins.
    let mut fact_map: HashMap<String, &DiskFact> = HashMap::new();
    for fact in facts.iter().take(MAX_DISK_FACTS) {
        if fact.path.len() > MAX_PATH_BYTES {
            continue;
        }
        let key = normalize_path(&fact.path);
        // First wins, as the warning says: insert() would have
        // kept the last fact and let a duplicate flip a tab
        // from open to skipped (and disagree with
        // estimate_restore_cost, which already kept the first).
        if fact_map.contains_key(&key) {
            push_warning(
                &mut warnings,
                format!("duplicate disk fact for {key}; first wins"),
            );
        } else {
            fact_map.insert(key, fact);
        }
    }
    // Staleness: newest last_active vs now.
    if opts.now > 0 && opts.stale_after_secs > 0 {
        if let Some(newest) = desired.iter().map(|t| t.last_active).max() {
            if newest > 0 && opts.now.saturating_sub(newest) > opts.stale_after_secs {
                push_warning(
                    &mut warnings,
                    format!("session is stale: last active {}s ago", opts.now - newest),
                );
            }
        }
    }

    // First pass: classify each tab.
    #[derive(Clone, Copy, PartialEq)]
    enum Class {
        Open,
        Untitled,
        Recover(usize),
        Conflict,
        SkipMissing,
        SkipUnreadable,
        Dedupe(usize),
        DropRecovery(usize),
    }
    let mut classes: Vec<Class> = Vec::with_capacity(desired.len());
    let mut seen_paths: HashMap<String, usize> = HashMap::new();
    for (i, tab) in desired.iter().enumerate() {
        if tab.path.len() > MAX_PATH_BYTES {
            push_warning(&mut warnings, format!("tab {i}: path over cap, skipped"));
            // Preserve recovery text exactly as on the other
            // missing/unreadable paths: SkipMissing here
            // silently discarded unsaved text.
            classes.push(match tab.recovery_bytes {
                Some(n) if n > opts.max_recovery_bytes => Class::DropRecovery(n),
                Some(n) if n > 0 => Class::Recover(n),
                _ => Class::SkipMissing,
            });
            continue;
        }
        if tab.path.is_empty() {
            classes.push(match tab.recovery_bytes {
                Some(n) if n > opts.max_recovery_bytes => Class::DropRecovery(n),
                Some(n) if n > 0 => Class::Recover(n),
                _ => Class::Untitled,
            });
            continue;
        }
        let key = normalize_path(&tab.path);
        if let Some(&kept) = seen_paths.get(&key) {
            // A duplicate with recovery text is not a plain
            // dedupe: its unsaved text would be lost. Keep it
            // as a conflict for the host to surface.
            if tab
                .recovery_bytes
                .is_some_and(|n| n > opts.max_recovery_bytes)
            {
                // The recovery cap applies on conflict paths
                // too: Conflict is an eager load, so an over-cap
                // recovery must not ride it past the budget.
                classes.push(Class::DropRecovery(tab.recovery_bytes.unwrap_or(0)));
            } else if tab.recovery_bytes.is_some_and(|n| n > 0) {
                push_warning(
                    &mut warnings,
                    format!(
                    "tab {i}: duplicate of tab {kept} but holds recovery text; kept as conflict"
                ),
                );
                classes.push(Class::Conflict);
            } else {
                classes.push(Class::Dedupe(kept));
            }
            continue;
        }
        let fact = fact_map.get(&key).copied();
        let class = match fact {
            None => {
                push_warning(
                    &mut warnings,
                    format!(
                        "tab {i}: no disk fact for {}; treating as missing",
                        tab.path
                    ),
                );
                // Unsaved recovery text is preserved exactly as
                // on the missing-file path; skipping/opening
                // here silently dropped it.
                if tab.recovery_bytes.is_some_and(|n| n > 0) {
                    let n = tab.recovery_bytes.unwrap_or(0);
                    if n > opts.max_recovery_bytes {
                        Class::DropRecovery(n)
                    } else {
                        Class::Recover(n)
                    }
                } else if opts.skip_missing {
                    Class::SkipMissing
                } else {
                    Class::Open
                }
            }
            Some(f) if !f.exists => {
                if tab.recovery_bytes.is_some_and(|n| n > 0) {
                    // File gone but unsaved text survives:
                    // recover it (host will prompt for a path).
                    let n = tab.recovery_bytes.unwrap_or(0);
                    if n > opts.max_recovery_bytes {
                        Class::DropRecovery(n)
                    } else {
                        push_warning(
                            &mut warnings,
                            format!("tab {i}: file missing but recovery text exists"),
                        );
                        Class::Recover(n)
                    }
                } else if opts.skip_missing {
                    Class::SkipMissing
                } else {
                    Class::Open
                }
            }
            Some(f) if f.is_directory || !f.readable => {
                // Same preservation: an unreadable/directory
                // target must not silently discard dirty text.
                if tab.recovery_bytes.is_some_and(|n| n > 0) {
                    let n = tab.recovery_bytes.unwrap_or(0);
                    if n > opts.max_recovery_bytes {
                        Class::DropRecovery(n)
                    } else {
                        push_warning(
                            &mut warnings,
                            format!("tab {i}: target unreadable but recovery text exists"),
                        );
                        Class::Recover(n)
                    }
                } else {
                    Class::SkipUnreadable
                }
            }
            Some(f) => {
                let dirty = tab.recovery_bytes.is_some_and(|n| n > 0);
                if dirty
                    && tab
                        .recovery_bytes
                        .is_some_and(|n| n > opts.max_recovery_bytes)
                {
                    Class::DropRecovery(tab.recovery_bytes.unwrap_or(0))
                } else if dirty && changed_on_disk(tab, f) {
                    Class::Conflict
                } else if dirty {
                    let n = tab.recovery_bytes.unwrap_or(0);
                    if n > opts.max_recovery_bytes {
                        Class::DropRecovery(n)
                    } else {
                        if tab.saved_mtime.is_none() && tab.saved_size.is_none() {
                            // No saved baseline: changed_on_disk
                            // can never fire, so this recovery
                            // is not known-clean — say so rather
                            // than presenting it as checked
                            // (proof24; session-shaped inputs
                            // routinely lack a baseline).
                            push_warning(
                                &mut warnings,
                                format!(
                                    "tab {i}: dirty recovery for {} has no saved mtime/size baseline; cannot tell whether it changed on disk",
                                    tab.path
                                ),
                            );
                        }
                        Class::Recover(n)
                    }
                } else {
                    Class::Open
                }
            }
        };
        // Only a tab that actually loads claims the path
        // (proof23): a dropped/skipped first tab left its
        // clean duplicate deduped to a tab that never
        // opens, so the file silently never restored.
        if matches!(class, Class::Open | Class::Recover(_) | Class::Conflict) {
            seen_paths.insert(key, i);
        }
        classes.push(class);
    }

    // Eager-slot allocation by priority.
    let mut priority: Vec<usize> = (0..desired.len())
        .filter(|&i| {
            matches!(
                classes[i],
                Class::Open | Class::Untitled | Class::Recover(_) | Class::Conflict
            )
        })
        .collect();
    priority.sort_by(|&a, &b| {
        let rank = |i: usize| -> (bool, bool, i64) {
            (
                desired[i].pinned,
                matches!(classes[i], Class::Recover(_) | Class::Conflict),
                desired[i].last_active,
            )
        };
        rank(b).cmp(&rank(a))
    });
    let mut eager: Vec<bool> = vec![false; desired.len()];
    let mut eager_bytes: u64 = 0;
    let mut eager_count = 0usize;
    for &i in &priority {
        // Eager load cost is file bytes plus recovery text
        // (as estimate_restore_cost already counted); counting
        // only the file let clean tabs in past the byte cap.
        let file_size = if desired[i].path.is_empty() {
            0
        } else {
            fact_map
                .get(&normalize_path(&desired[i].path))
                .map(|f| f.size)
                .unwrap_or(0)
        };
        let size = file_size.saturating_add(desired[i].recovery_bytes.unwrap_or(0) as u64);
        let fits = eager_count < opts.max_eager_tabs
            && eager_bytes.saturating_add(size) <= opts.max_eager_bytes;
        // Dirty tabs always load eagerly even past the caps
        // (losing unsaved work is worse); they still count
        // against the budget for the rest. Pinned clean tabs
        // only win priority *within* the caps — exempting them
        // made "at most max_eager_tabs" false for a session of
        // pinned tabs.
        let must = matches!(classes[i], Class::Recover(_) | Class::Conflict);
        if fits || must {
            eager[i] = true;
            eager_count += 1;
            eager_bytes = eager_bytes.saturating_add(size);
        }
    }

    let mut actions = Vec::with_capacity(desired.len());
    for (i, class) in classes.iter().enumerate() {
        let action = match *class {
            Class::Open if eager[i] => RestoreAction::Open { tab: i },
            Class::Untitled if eager[i] => RestoreAction::OpenUntitled { tab: i },
            Class::Recover(n) => RestoreAction::RecoverDirty {
                tab: i,
                recovery_bytes: n,
            },
            Class::Conflict => RestoreAction::ConflictChangedOnDisk { tab: i },
            Class::SkipMissing => RestoreAction::SkipMissing { tab: i },
            Class::SkipUnreadable => RestoreAction::SkipUnreadable { tab: i },
            Class::Dedupe(kept) => RestoreAction::Dedupe {
                tab: i,
                kept_tab: kept,
            },
            Class::DropRecovery(n) => RestoreAction::DropRecoveryTooLarge {
                tab: i,
                recovery_bytes: n,
            },
            Class::Open | Class::Untitled => RestoreAction::DeferLazy { tab: i },
        };
        actions.push(action);
    }
    RestorePlan {
        actions,
        warnings,
        truncated,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreCost {
    pub eager_tabs: usize,
    pub eager_bytes: u64,
    pub deferred_tabs: usize,
    pub deferred_bytes: u64,
    pub recovery_bytes: usize,
    pub conflicts: usize,
}

impl RestoreCost {
    pub fn summary(&self) -> String {
        format!(
            "{} eager tabs ({} bytes), {} deferred ({} bytes), {} recovery bytes, {} conflicts",
            self.eager_tabs,
            self.eager_bytes,
            self.deferred_tabs,
            self.deferred_bytes,
            self.recovery_bytes,
            self.conflicts
        )
    }
}

pub fn estimate_restore_cost(
    plan: &RestorePlan,
    desired: &[DesiredTab],
    facts: &[DiskFact],
) -> RestoreCost {
    // Same fact rules as plan_restore: over-cap paths ignored,
    // duplicate facts resolve first-wins (not last-wins).
    let mut fact_map: HashMap<String, u64> = HashMap::new();
    for f in facts.iter().take(MAX_DISK_FACTS) {
        if f.path.len() > MAX_PATH_BYTES {
            continue;
        }
        fact_map.entry(normalize_path(&f.path)).or_insert(f.size);
    }
    let mut cost = RestoreCost::default();
    // plan_restore emits at most one action per desired tab
    // (<= MAX_DESIRED_TABS); a forged plan must not make the
    // estimator count one tab many times or re-normalise its
    // path per duplicate (proof19). First action per tab
    // wins, tabs at/past the cap (or past `desired`) are
    // skipped, and an over-cap path contributes no file
    // bytes (and is never normalised).
    let mut seen_tabs = [false; MAX_DESIRED_TABS];
    let mut seen_count = 0usize;
    for action in &plan.actions {
        if seen_count >= desired.len().min(MAX_DESIRED_TABS) {
            break;
        }
        let tab_index = action.tab();
        if tab_index >= MAX_DESIRED_TABS || seen_tabs[tab_index] {
            continue;
        }
        let Some(tab) = desired.get(tab_index) else {
            continue;
        };
        seen_tabs[tab_index] = true;
        seen_count += 1;
        let file_bytes = if tab.path.len() > MAX_PATH_BYTES {
            0
        } else {
            fact_map
                .get(&normalize_path(&tab.path))
                .copied()
                .unwrap_or(0)
        };
        // Recovery bytes held for the tab load with it
        // (proof17: untitled/conflict tabs undercounted —
        // only RecoverDirty charged recovery).
        let held_recovery = tab.recovery_bytes.unwrap_or(0);
        match action {
            RestoreAction::Open { .. } | RestoreAction::OpenUntitled { .. } => {
                cost.eager_tabs += 1;
                cost.eager_bytes = cost
                    .eager_bytes
                    .saturating_add(file_bytes)
                    .saturating_add(held_recovery as u64);
                cost.recovery_bytes = cost.recovery_bytes.saturating_add(held_recovery);
            }
            RestoreAction::RecoverDirty { recovery_bytes, .. } => {
                cost.eager_tabs += 1;
                cost.eager_bytes = cost
                    .eager_bytes
                    .saturating_add(file_bytes)
                    .saturating_add(*recovery_bytes as u64);
                cost.recovery_bytes = cost.recovery_bytes.saturating_add(*recovery_bytes);
            }
            RestoreAction::ConflictChangedOnDisk { .. } => {
                cost.eager_tabs += 1;
                cost.conflicts += 1;
                cost.eager_bytes = cost
                    .eager_bytes
                    .saturating_add(file_bytes)
                    .saturating_add(held_recovery as u64);
                cost.recovery_bytes = cost.recovery_bytes.saturating_add(held_recovery);
            }
            RestoreAction::DeferLazy { .. } => {
                cost.deferred_tabs += 1;
                cost.deferred_bytes = cost
                    .deferred_bytes
                    .saturating_add(file_bytes)
                    .saturating_add(held_recovery as u64);
                cost.recovery_bytes = cost.recovery_bytes.saturating_add(held_recovery);
            }
            _ => {}
        }
    }
    cost
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RememberedEntry {
    pub path: String,
    pub bytes: usize,
    pub last_used: i64,
    pub pinned: bool,
}

/// LRU eviction: which remembered entries to drop so the rest
/// fit `max_entries` and `max_bytes`. Oldest unpinned first;
/// pinned entries are never evicted (if pinned alone exceed
/// the budget, everything unpinned goes and the caller sees
/// the shortfall in the returned kept totals via
/// [`eviction_plan`] second value).
pub fn eviction_plan(
    entries: &[RememberedEntry],
    max_entries: usize,
    max_bytes: usize,
) -> (Vec<String>, usize, usize) {
    // Every entry is accounted: silently ignoring entries
    // past a cap reported the budget met while the caller
    // still held them (proof14). The slice is already
    // allocated by the caller, so work is input-bounded.
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].last_used);
    let mut kept_entries = entries.len();
    // `bytes` is a pub field: sum in u128 so hostile values
    // (e.g. several usize::MAX) cannot overflow, and eviction
    // arithmetic stays exact; the returned total saturates.
    let mut kept_bytes: u128 = entries.iter().map(|e| e.bytes as u128).sum();
    let mut evict: Vec<String> = Vec::new();
    for &i in &order {
        if kept_entries <= max_entries && kept_bytes <= max_bytes as u128 {
            break;
        }
        if entries[i].pinned {
            continue;
        }
        evict.push(entries[i].path.clone());
        kept_entries -= 1;
        kept_bytes -= entries[i].bytes as u128;
    }
    (
        evict,
        kept_entries,
        kept_bytes.min(usize::MAX as u128) as usize,
    )
}

/// Group tab indices by parent directory (untitled under
/// `"(untitled)"`), directories sorted, tab order preserved
/// within a group.
pub fn group_tabs(desired: &[DesiredTab]) -> Vec<(String, Vec<usize>)> {
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    // Directory -> group index, so grouping is not a linear
    // scan (with a string compare) per tab.
    let mut index: HashMap<String, usize> = HashMap::new();
    for (i, tab) in desired.iter().take(MAX_DESIRED_TABS).enumerate() {
        let dir = if tab.path.is_empty() {
            "(untitled)".to_string()
        } else if tab.path.len() > MAX_PATH_BYTES {
            // Same path cap every sibling entry point
            // enforces (proof24): bucket overlong paths
            // without normalising them, keeping the tab
            // index accounted for in the output.
            "(overlong)".to_string()
        } else {
            let norm = normalize_path(&tab.path);
            match norm.rfind('/') {
                Some(pos) if pos > 0 => norm[..pos].to_string(),
                Some(_) => "/".to_string(),
                None => ".".to_string(),
            }
        };
        match index.get(&dir) {
            Some(&g) => groups[g].1.push(i),
            None => {
                index.insert(dir.clone(), groups.len());
                groups.push((dir, vec![i]));
            }
        }
    }
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(path: &str) -> DesiredTab {
        DesiredTab {
            path: path.to_string(),
            cursor: 0,
            scroll_line: 0,
            pinned: false,
            recovery_bytes: None,
            saved_mtime: Some(100),
            saved_size: Some(10),
            last_active: 100,
        }
    }
    fn fact(path: &str) -> DiskFact {
        DiskFact {
            path: path.to_string(),
            exists: true,
            size: 10,
            mtime: 100,
            is_directory: false,
            readable: true,
        }
    }

    #[test]
    fn plain_open_and_missing() {
        let desired = vec![tab("/a/one.txt"), tab("/a/gone.txt")];
        let facts = vec![
            fact("/a/one.txt"),
            DiskFact {
                exists: false,
                ..fact("/a/gone.txt")
            },
        ];
        let plan = plan_restore(&desired, &facts, &RestoreOptions::default());
        assert_eq!(plan.actions[0], RestoreAction::Open { tab: 0 });
        assert_eq!(plan.actions[1], RestoreAction::SkipMissing { tab: 1 });
        assert!(plan.summary().contains("1 open"));
    }

    #[test]
    fn dirty_conflict_vs_recover() {
        let mut dirty = tab("/a/one.txt");
        dirty.recovery_bytes = Some(50);
        // Unchanged on disk: recover.
        let plan = plan_restore(
            std::slice::from_ref(&dirty),
            &[fact("/a/one.txt")],
            &RestoreOptions::default(),
        );
        assert_eq!(
            plan.actions[0],
            RestoreAction::RecoverDirty {
                tab: 0,
                recovery_bytes: 50
            }
        );
        // Changed on disk: conflict, never silent.
        let mut changed = fact("/a/one.txt");
        changed.mtime = 200;
        let plan = plan_restore(&[dirty], &[changed], &RestoreOptions::default());
        assert_eq!(
            plan.actions[0],
            RestoreAction::ConflictChangedOnDisk { tab: 0 }
        );
    }

    #[test]
    fn dedupe_and_duplicate_with_recovery() {
        let mut dup_dirty = tab("/a/./one.txt");
        dup_dirty.recovery_bytes = Some(5);
        let desired = vec![tab("/a/one.txt"), tab("/a/one.txt"), dup_dirty];
        let plan = plan_restore(&desired, &[fact("/a/one.txt")], &RestoreOptions::default());
        assert_eq!(
            plan.actions[1],
            RestoreAction::Dedupe {
                tab: 1,
                kept_tab: 0
            }
        );
        assert_eq!(
            plan.actions[2],
            RestoreAction::ConflictChangedOnDisk { tab: 2 }
        );
    }

    #[test]
    fn eager_budget_defers() {
        let desired: Vec<DesiredTab> = (0..5).map(|i| tab(&format!("/a/{i}.txt"))).collect();
        let facts: Vec<DiskFact> = (0..5).map(|i| fact(&format!("/a/{i}.txt"))).collect();
        let opts = RestoreOptions {
            max_eager_tabs: 2,
            ..Default::default()
        };
        let plan = plan_restore(&desired, &facts, &opts);
        assert_eq!(plan.count_label("open"), 2);
        assert_eq!(plan.count_label("defer-lazy"), 3);
        let cost = estimate_restore_cost(&plan, &desired, &facts);
        assert_eq!(cost.eager_tabs, 2);
        assert_eq!(cost.deferred_tabs, 3);
        assert!(cost.summary().contains("eager"));
    }

    #[test]
    fn pinned_and_dirty_win_eager_slots() {
        let mut pinned = tab("/a/pinned.txt");
        pinned.pinned = true;
        pinned.last_active = 1; // oldest, but pinned
        let desired = vec![tab("/a/new.txt"), pinned];
        let facts = vec![fact("/a/new.txt"), fact("/a/pinned.txt")];
        let opts = RestoreOptions {
            max_eager_tabs: 1,
            ..Default::default()
        };
        let plan = plan_restore(&desired, &facts, &opts);
        assert_eq!(plan.actions[1], RestoreAction::Open { tab: 1 });
        assert_eq!(plan.actions[0], RestoreAction::DeferLazy { tab: 0 });
    }

    #[test]
    fn untitled_and_oversized_recovery() {
        let desired = vec![
            DesiredTab::untitled(Some(10)),
            DesiredTab::untitled(None),
            DesiredTab::untitled(Some(usize::MAX / 2)),
        ];
        let plan = plan_restore(&desired, &[], &RestoreOptions::default());
        assert!(matches!(
            plan.actions[0],
            RestoreAction::RecoverDirty { .. }
        ));
        assert_eq!(plan.actions[1], RestoreAction::OpenUntitled { tab: 1 });
        assert!(matches!(
            plan.actions[2],
            RestoreAction::DropRecoveryTooLarge { .. }
        ));
    }

    #[test]
    fn missing_file_with_recovery_recovers() {
        let mut t = tab("/a/gone.txt");
        t.recovery_bytes = Some(42);
        let facts = vec![DiskFact {
            exists: false,
            ..fact("/a/gone.txt")
        }];
        let plan = plan_restore(&[t], &facts, &RestoreOptions::default());
        assert!(matches!(
            plan.actions[0],
            RestoreAction::RecoverDirty { .. }
        ));
        assert!(!plan.warnings.is_empty());
    }

    #[test]
    fn unreadable_and_stale_and_no_fact() {
        let mut dir = fact("/a/dir");
        dir.is_directory = true;
        let opts = RestoreOptions {
            now: 10_000_000,
            stale_after_secs: 100,
            ..Default::default()
        };
        let plan = plan_restore(&[tab("/a/dir"), tab("/a/unknown.txt")], &[dir], &opts);
        assert_eq!(plan.actions[0], RestoreAction::SkipUnreadable { tab: 0 });
        assert_eq!(plan.actions[1], RestoreAction::SkipMissing { tab: 1 });
        assert!(plan.warnings.iter().any(|w| w.contains("stale")));
    }

    #[test]
    fn eviction_lru_pinned_exempt() {
        let entries = vec![
            RememberedEntry {
                path: "/old".into(),
                bytes: 100,
                last_used: 1,
                pinned: false,
            },
            RememberedEntry {
                path: "/pinned".into(),
                bytes: 100,
                last_used: 0,
                pinned: true,
            },
            RememberedEntry {
                path: "/new".into(),
                bytes: 100,
                last_used: 2,
                pinned: false,
            },
        ];
        let (evict, kept, kept_bytes) = eviction_plan(&entries, 2, 1_000);
        assert_eq!(evict, vec!["/old".to_string()]);
        assert_eq!(kept, 2);
        assert_eq!(kept_bytes, 200);
        let (evict, kept, _) = eviction_plan(&entries, 0, 0);
        assert_eq!(evict.len(), 2);
        assert_eq!(kept, 1); // pinned survives any budget
    }

    #[test]
    fn eviction_huge_bytes_no_overflow() {
        // Pub `bytes` at usize::MAX: the sum must not overflow
        // (debug panic / release wrap), and the pinned survivor
        // still reports its full size after evictions.
        let entries = vec![
            RememberedEntry {
                path: "/old".into(),
                bytes: usize::MAX,
                last_used: 1,
                pinned: false,
            },
            RememberedEntry {
                path: "/pinned".into(),
                bytes: usize::MAX,
                last_used: 0,
                pinned: true,
            },
            RememberedEntry {
                path: "/new".into(),
                bytes: usize::MAX,
                last_used: 2,
                pinned: false,
            },
        ];
        let (evict, kept, kept_bytes) = eviction_plan(&entries, 10, 1_000);
        assert_eq!(evict, vec!["/old".to_string(), "/new".to_string()]);
        assert_eq!(kept, 1);
        assert_eq!(kept_bytes, usize::MAX);
    }

    #[test]
    fn grouping_and_normalize() {
        assert_eq!(normalize_path("/a//b/./c.txt"), "/a/b/c.txt");
        assert_eq!(normalize_path(""), "");
        assert_eq!(normalize_path("/"), "/");
        let desired = vec![
            tab("/proj/src/main.rs"),
            tab("/proj/README.md"),
            DesiredTab::untitled(None),
            tab("/proj/src/lib.rs"),
        ];
        let groups = group_tabs(&desired);
        assert_eq!(groups.len(), 3);
        let src = groups.iter().find(|(d, _)| d == "/proj/src").unwrap();
        assert_eq!(src.1, vec![0, 3]);
    }

    #[test]
    fn hostile_counts_truncate() {
        let desired: Vec<DesiredTab> = (0..MAX_DESIRED_TABS + 10)
            .map(|i| tab(&format!("/a/{i}.txt")))
            .collect();
        let plan = plan_restore(&desired, &[], &RestoreOptions::default());
        assert!(plan.truncated);
        assert_eq!(plan.actions.len(), MAX_DESIRED_TABS);
    }
    #[test]
    fn proof3_duplicate_fact_first_wins_and_dirty_recovery_preserved() {
        // Duplicate disk facts: the warning says first wins, so
        // the plan must use the first fact, not the last.
        let plan = plan_restore(
            &[tab("/a/f.txt")],
            &[
                fact("/a/f.txt"),
                DiskFact {
                    exists: false,
                    readable: false,
                    ..fact("/a/f.txt")
                },
            ],
            &RestoreOptions::default(),
        );
        assert_eq!(plan.actions[0], RestoreAction::Open { tab: 0 });
        assert!(plan.warnings.iter().any(|w| w.contains("first wins")));

        // Dirty recovery text must not vanish silently when the
        // file is unreadable/a directory or has no disk fact.
        let mut dirty = tab("/a/f.txt");
        dirty.recovery_bytes = Some(50);
        let unreadable = DiskFact {
            readable: false,
            ..fact("/a/f.txt")
        };
        for facts in [vec![unreadable], Vec::new()] {
            let plan = plan_restore(
                std::slice::from_ref(&dirty),
                &facts,
                &RestoreOptions::default(),
            );
            assert_eq!(
                plan.actions[0],
                RestoreAction::RecoverDirty {
                    tab: 0,
                    recovery_bytes: 50
                }
            );
        }
        // Over-cap recovery on those paths is an explicit drop.
        let mut huge = tab("/a/f.txt");
        huge.recovery_bytes = Some(usize::MAX);
        let plan = plan_restore(&[huge], &[], &RestoreOptions::default());
        assert!(matches!(
            plan.actions[0],
            RestoreAction::DropRecoveryTooLarge { tab: 0, .. }
        ));
    }
    #[test]
    fn proof8_recovery_cap_applies_on_conflict_paths() {
        // Duplicate-with-recovery and dirty+changed-on-disk
        // became Conflict (eager load) without the recovery
        // size cap every other dirty path enforces.
        let opts = RestoreOptions {
            max_recovery_bytes: 1024,
            ..Default::default()
        };
        let tab = |path: &str, recovery: usize, mtime: Option<i64>| DesiredTab {
            path: path.into(),
            cursor: 0,
            scroll_line: 0,
            pinned: false,
            recovery_bytes: Some(recovery),
            saved_mtime: mtime,
            saved_size: None,
            last_active: 0,
        };
        let fact = DiskFact {
            path: "/a.rs".into(),
            exists: true,
            size: 10,
            mtime: 2,
            is_directory: false,
            readable: true,
        };
        // Dirty + changed on disk, recovery over cap.
        let plan = plan_restore(&[tab("/a.rs", usize::MAX, Some(1))], &[fact.clone()], &opts);
        assert_eq!(
            plan.actions,
            vec![RestoreAction::DropRecoveryTooLarge {
                tab: 0,
                recovery_bytes: usize::MAX
            }]
        );
        // Duplicate tab holding over-cap recovery.
        let plan = plan_restore(
            &[tab("/a.rs", 0, Some(2)), tab("/a.rs", usize::MAX, Some(2))],
            &[fact],
            &opts,
        );
        assert!(matches!(
            plan.actions[1],
            RestoreAction::DropRecoveryTooLarge { tab: 1, .. }
        ));
    }

    #[test]
    fn proof10_overcap_path_preserves_recovery_and_pinned_within_caps() {
        // An over-cap path was classified SkipMissing before
        // recovery handling, silently discarding unsaved text
        // that every other missing/unreadable path preserves.
        let tab = DesiredTab {
            path: "/".to_string() + &"a".repeat(MAX_PATH_BYTES),
            recovery_bytes: Some(50),
            ..DesiredTab::untitled(None)
        };
        let plan = plan_restore(&[tab], &[], &RestoreOptions::default());
        assert_eq!(
            plan.actions,
            vec![RestoreAction::RecoverDirty {
                tab: 0,
                recovery_bytes: 50
            }]
        );
        // Pinned clean tabs bypassed both eager caps ("at most
        // this many" / byte budget): priority within the caps
        // is the documented contract, not exemption from them.
        let tabs: Vec<DesiredTab> = (0..3)
            .map(|i| DesiredTab {
                path: format!("/f{i}.rs"),
                pinned: true,
                ..DesiredTab::untitled(None)
            })
            .collect();
        let facts: Vec<DiskFact> = (0..3)
            .map(|i| DiskFact {
                path: format!("/f{i}.rs"),
                exists: true,
                size: 1 << 30,
                mtime: 0,
                is_directory: false,
                readable: true,
            })
            .collect();
        let opts = RestoreOptions {
            max_eager_tabs: 1,
            max_eager_bytes: u64::MAX,
            ..RestoreOptions::default()
        };
        let plan = plan_restore(&tabs, &facts, &opts);
        assert_eq!(plan.count_label("open"), 1, "{plan:?}");
        assert_eq!(plan.count_label("defer-lazy"), 2, "{plan:?}");
    }
    #[test]
    fn proof12_normalize_path_spaces_and_dot_identity() {
        assert_ne!(normalize_path(" a.txt "), normalize_path("a.txt"));
        assert_eq!(normalize_path("."), ".");
        assert_eq!(normalize_path("./"), ".");
        assert_eq!(normalize_path(""), "");
    }
    #[test]
    fn proof12_eager_budget_counts_recovery_bytes() {
        let mut dirty = tab("/a/one.txt");
        dirty.recovery_bytes = Some(100);
        let clean = tab("/b/two.txt");
        let facts = vec![fact("/a/one.txt"), fact("/b/two.txt")];
        let opts = RestoreOptions {
            max_eager_bytes: 50,
            ..RestoreOptions::default()
        };
        let plan = plan_restore(&[dirty, clean], &facts, &opts);
        assert_eq!(
            plan.actions[1],
            RestoreAction::DeferLazy { tab: 1 },
            "{plan:?}"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_eviction_plan_counts_entries_past_cap() {
        let entries: Vec<RememberedEntry> = (0..5_000)
            .map(|i| RememberedEntry {
                path: format!("/tmp/{i}"),
                bytes: 1,
                last_used: i as i64,
                pinned: false,
            })
            .collect();
        let (evict, kept, kept_bytes) = eviction_plan(&entries, 4_096, usize::MAX);
        assert_eq!(kept, 4_096);
        assert_eq!(kept_bytes, 4_096);
        assert_eq!(evict.len(), 904);
    }
}
