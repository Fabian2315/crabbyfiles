//! Process-tree model: the one place that decides what a flat
//! sampler snapshot *means* as a tree.
//!
//! A snapshot is untrusted input even when our own sampler made
//! it: processes exit and pids are reused while `/proc` (or the
//! Windows process list) is being walked, and rows can arrive
//! duplicated, orphaned, self-parented, or in a ppid cycle.
//! Every consumer (tree view, subtree rollup, ancestor chain,
//! end-tree plan, agent guards) must agree on the same model,
//! or the UI can show one tree while an end-tree plan kills
//! another. The rules, applied identically everywhere:
//!
//! - **One pid, one process.** The first row for a pid wins;
//!   later duplicates are ignored by every model consumer
//!   (tree, counts, rollups, plans). Pid 0 is not a process
//!   (it is the kernel/idle placeholder) and is dropped.
//! - **A parent link must be plausible.** `ppid` naming a pid
//!   in the snapshot is not enough: when both start times are
//!   known (Linux `starttime`), a parent that started *after*
//!   the child cannot be its parent — the original parent
//!   exited and its pid was reused by a younger process. Such
//!   a child is an orphan (a root), never a descendant of the
//!   reused pid, so ending the reused pid's tree cannot kill
//!   an unrelated older process. When either start time is
//!   unknown (`0`, the Windows/macOS samplers today) the link
//!   is kept: absence of evidence is not evidence of reuse.
//!   A process is never its own parent.
//! - **Cycles are corrupt data, not a hang.** Consumers walk
//!   with a visited set; cycle members unreachable from a root
//!   are surfaced as extra roots (tree view) or visited once
//!   (rollups/plans), never looped on or duplicated.
//!
//! Nothing here signals a process; [`protected_reason`] only
//! classifies rows the end-task paths must refuse.

use std::collections::{HashMap, HashSet};

use crate::{ProcInfo, ProcRow};

/// Could `parent` actually be `child`'s parent in one snapshot?
/// See the module docs for the start-time (pid-reuse) rule.
pub fn parent_link_plausible(child: &ProcInfo, parent: &ProcInfo) -> bool {
    if child.pid == 0 || parent.pid == 0 || child.pid == parent.pid {
        return false;
    }
    if child.ppid != parent.pid {
        return false;
    }
    // Parent started after the child: the pid was reused.
    // Equal start ticks are fine (parent forks within the
    // same clock tick it started); unknown (0) on either side
    // keeps the link.
    !(child.start_ticks != 0 && parent.start_ticks != 0 && parent.start_ticks > child.start_ticks)
}

/// The canonical rows of a snapshot: first row per pid, pid 0
/// dropped, input order preserved.
pub fn canonical_refs<'a>(rows: &[&'a ProcRow]) -> Vec<&'a ProcRow> {
    let mut seen: HashSet<u32> = HashSet::new();
    rows.iter()
        .copied()
        .filter(|r| r.proc.pid != 0 && seen.insert(r.proc.pid))
        .collect()
}

/// [`canonical_refs`] over owned rows.
pub fn canonical_rows<'a>(rows: &'a [ProcRow]) -> Vec<&'a ProcRow> {
    canonical_refs(&rows.iter().collect::<Vec<_>>())
}

/// pid -> canonical row. Build from [`canonical_rows`] output
/// (or any duplicate-free set); on duplicates the first wins,
/// matching the canonical rule, never the last.
pub fn index_by_pid<'a>(canonical: &[&'a ProcRow]) -> HashMap<u32, &'a ProcRow> {
    let mut by_pid: HashMap<u32, &'a ProcRow> = HashMap::new();
    for row in canonical {
        by_pid.entry(row.proc.pid).or_insert(row);
    }
    by_pid
}

/// The row `child`'s parent link actually resolves to, if any:
/// present in the snapshot *and* plausible (not a reused pid,
/// not itself, not pid 0).
pub fn effective_parent<'a>(
    child: &ProcRow,
    by_pid: &HashMap<u32, &'a ProcRow>,
) -> Option<&'a ProcRow> {
    let parent = by_pid.get(&child.proc.ppid)?;
    parent_link_plausible(&child.proc, &parent.proc).then_some(*parent)
}

/// parent pid -> children, plausible links only, children in
/// input order (so the caller's sort orders siblings).
pub fn children_map<'a>(canonical: &[&'a ProcRow]) -> HashMap<u32, Vec<&'a ProcRow>> {
    let by_pid = index_by_pid(canonical);
    let mut children: HashMap<u32, Vec<&'a ProcRow>> = HashMap::new();
    for row in canonical {
        if let Some(parent) = effective_parent(row, &by_pid) {
            children.entry(parent.proc.pid).or_default().push(row);
        }
    }
    children
}

/// Why this row must never be ended (or suspended/reniced)
/// from Task Manager, if it must not. `None` = the user's
/// call, with the OS still enforcing ownership/permissions.
///
/// - pid 0/1 and ourselves;
/// - parentless rows above pid 1: kernel threads on Linux,
///   the System process on Windows (real user processes
///   always have a parent in the snapshot; orphans are
///   reparented, not parentless);
/// - the well-known Windows critical processes by name
///   (`smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`,
///   `services.exe`, `lsass.exe`, `System`, `Registry`).
///   Name matching is deliberately conservative: a user
///   process that borrows one of these names only protects
///   itself, and the OS would refuse the real ones anyway —
///   refusing here gives a clear message instead of a failed
///   `taskkill` and keeps an end-tree plan from being built
///   around a critical process at all.
pub fn protected_reason(row: &ProcRow, self_pid: u32) -> Option<&'static str> {
    let p = &row.proc;
    if p.pid <= 1 {
        return Some("system process");
    }
    if p.pid == self_pid {
        return Some("Crabby Task Manager itself");
    }
    if p.ppid == 0 {
        return Some("kernel/system process (no parent)");
    }
    let name = p.name.trim();
    const CRITICAL: [&str; 8] = [
        "System",
        "Registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
    ];
    if CRITICAL.iter().any(|c| name.eq_ignore_ascii_case(c)) {
        return Some("critical system process");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insights::{ancestor_chain, rollup_by_name, state_counts, subtree_summary};
    use crate::{
        ancestors_of, children_of, descendant_count, end_tree_plan, filter_rows, sort_rows,
        tree_rows, SortKey,
    };

    fn row(pid: u32, ppid: u32, name: &str) -> ProcRow {
        ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                state: 'S',
                ..Default::default()
            },
            cpu_pct: 0.0,
        }
    }

    fn started(mut r: ProcRow, start_ticks: u64) -> ProcRow {
        r.proc.start_ticks = start_ticks;
        r
    }

    #[test]
    fn reused_parent_pid_is_not_a_parent() {
        // Child started at tick 100; the process now holding
        // its ppid started at tick 500. The real parent died
        // and the pid was reused: no link anywhere.
        let rows = vec![
            started(row(10, 1, "init-child"), 10),
            started(row(20, 10, "old-child"), 100),
            started(row(30, 20, "grandchild"), 150),
        ];
        // Baseline: plausible links form the tree.
        assert_eq!(descendant_count(&rows, 10), 2);
        // Now pid 10 is a younger incarnation.
        let reused = vec![
            started(row(10, 1, "new-incarnation"), 500),
            started(row(20, 10, "old-child"), 100),
            started(row(30, 20, "grandchild"), 150),
        ];
        assert_eq!(children_of(&reused, 10).len(), 0);
        assert_eq!(descendant_count(&reused, 10), 0);
        assert_eq!(ancestors_of(&reused, 20), Vec::<u32>::new());
        assert_eq!(
            ancestor_chain(&reused, 30, 8),
            vec![(20, "old-child".into())]
        );
        let flat = tree_rows(&reused, &HashSet::new());
        assert_eq!(
            flat.iter()
                .map(|t| (t.row.proc.pid, t.depth))
                .collect::<Vec<_>>(),
            vec![(10, 0), (20, 0), (30, 1)],
            "orphaned by reuse = root, its own child still nested"
        );
        // Ending the reused pid's tree must not include the
        // unrelated older process.
        let plan = end_tree_plan(&reused, 10, 999).unwrap();
        assert_eq!(plan.targets.len(), 1);
        let sub = subtree_summary(&reused, 10, 8).unwrap();
        assert_eq!(sub.descendant_count, 0);
        // Equal start ticks and unknown start times keep links.
        let same_tick = vec![
            started(row(10, 1, "p"), 100),
            started(row(20, 10, "c"), 100),
        ];
        assert_eq!(descendant_count(&same_tick, 10), 1);
        let unknown = vec![started(row(10, 1, "p"), 500), row(20, 10, "c")];
        assert_eq!(descendant_count(&unknown, 10), 1);
        let unknown_parent = vec![row(10, 1, "p"), started(row(20, 10, "c"), 100)];
        assert_eq!(descendant_count(&unknown_parent, 10), 1);
    }

    #[test]
    fn duplicate_and_zero_pids_canonicalise_first_wins() {
        let mut first = row(10, 1, "first");
        first.cpu_pct = 5.0;
        first.proc.rss_kb = 100;
        let mut dup = row(10, 1, "duplicate");
        dup.cpu_pct = 500.0;
        dup.proc.rss_kb = 999_999;
        let rows = vec![
            row(1, 0, "init"),
            first,
            dup,
            row(0, 0, "idle"),
            row(11, 10, "child"),
            row(11, 10, "child-dup"),
        ];
        let flat = tree_rows(&rows, &HashSet::new());
        assert_eq!(
            flat.iter().map(|t| t.row.proc.pid).collect::<Vec<_>>(),
            vec![1, 10, 11],
            "each pid once, pid 0 dropped"
        );
        assert_eq!(flat[1].row.proc.name, "first");
        assert_eq!(flat[1].child_count, 1, "duplicate child not counted");
        assert_eq!(children_of(&rows, 10).len(), 1);
        assert_eq!(descendant_count(&rows, 1), 2);
        // Aggregation agrees with the tree: first row's numbers,
        // counted once.
        let sub = subtree_summary(&rows, 10, 8).unwrap();
        assert_eq!(sub.name, "first");
        assert_eq!(sub.cpu_pct, 5.0);
        assert_eq!(sub.rss_kb, 100);
        let roll = rollup_by_name(&rows);
        assert!(roll
            .iter()
            .all(|g| g.key != "duplicate" && g.key != "child-dup"));
        assert_eq!(state_counts(&rows).total(), 3);
        // A plan over duplicated rows targets each pid once.
        let plan = end_tree_plan(&rows, 10, 999).unwrap();
        assert_eq!(
            plan.targets.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            vec![11, 10]
        );
    }

    #[test]
    fn protected_classification() {
        assert!(protected_reason(&row(0, 0, "idle"), 999).is_some());
        assert!(protected_reason(&row(1, 0, "init"), 999).is_some());
        assert!(protected_reason(&row(999, 1, "self"), 999).is_some());
        // Kernel thread / Windows System shape: parentless.
        assert!(protected_reason(&row(2, 0, "kthreadd"), 999).is_some());
        assert!(protected_reason(&row(4, 0, "System"), 999).is_some());
        // Windows critical names, any case, even with a parent.
        for name in [
            "lsass.exe",
            "LSASS.EXE",
            "csrss.exe",
            "smss.exe",
            "wininit.exe",
        ] {
            assert!(
                protected_reason(&row(700, 4, name), 999).is_some(),
                "{name}"
            );
        }
        // Ordinary processes, including near-miss names.
        assert!(protected_reason(&row(700, 1, "editor"), 999).is_none());
        assert!(protected_reason(&row(700, 1, "lsass-helper"), 999).is_none());
        assert!(protected_reason(&row(700, 1, "services"), 999).is_none());
        // End-tree refuses a tree containing a protected member,
        // and a protected root, before any signalling.
        let rows = vec![row(10, 1, "shell"), row(11, 10, "lsass.exe")];
        assert!(end_tree_plan(&rows, 10, 999).is_err());
        assert!(end_tree_plan(&rows, 11, 999).is_err());
        let rows = vec![row(10, 1, "shell"), row(2, 10, "kthreadd")];
        // ppid says 10, so not parentless; name alone is not
        // critical on Linux. (A real kthreadd is pid 2 ppid 0.)
        assert!(end_tree_plan(&rows, 10, 999).is_ok());
    }

    /// Deterministic xorshift for the hostile corpus; no new
    /// dependency for a fuzz-style test.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Naive reference model, written straight from the module
    /// rules with plain scans (no maps): canonical rows, then
    /// parent/child relations by exhaustive search.
    fn naive_canonical(rows: &[ProcRow]) -> Vec<&ProcRow> {
        let mut out: Vec<&ProcRow> = Vec::new();
        for r in rows {
            if r.proc.pid != 0 && !out.iter().any(|o| o.proc.pid == r.proc.pid) {
                out.push(r);
            }
        }
        out
    }
    fn naive_parent<'a>(canon: &[&'a ProcRow], child: &ProcRow) -> Option<&'a ProcRow> {
        canon
            .iter()
            .copied()
            .find(|p| parent_link_plausible(&child.proc, &p.proc))
    }
    fn naive_descendants(canon: &[&ProcRow], root: u32) -> HashSet<u32> {
        let mut seen: HashSet<u32> = [root].into_iter().collect();
        loop {
            let mut grew = false;
            for r in canon {
                if !seen.contains(&r.proc.pid) {
                    if let Some(p) = naive_parent(canon, r) {
                        if seen.contains(&p.proc.pid) {
                            seen.insert(r.proc.pid);
                            grew = true;
                        }
                    }
                }
            }
            if !grew {
                break;
            }
        }
        seen.remove(&root);
        seen
    }

    #[test]
    fn hostile_snapshots_match_naive_model() {
        let mut rng = Rng(0xC0FF_EE12_3456_789A);
        for case in 0..300 {
            let n = 1 + rng.below(24) as usize;
            let mut rows: Vec<ProcRow> = Vec::new();
            for _ in 0..n {
                // Small pid space forces duplicates, cycles,
                // self-parents, orphans and pid 0.
                let pid = rng.below(14) as u32;
                let ppid = rng.below(14) as u32;
                let mut r = row(pid, ppid, &format!("p{pid}"));
                // Start ticks sometimes known, sometimes not,
                // so reused-parent links occur naturally.
                r.proc.start_ticks = match rng.below(3) {
                    0 => 0,
                    v => v * 100 + rng.below(50),
                };
                r.cpu_pct = rng.below(200) as f32;
                r.proc.rss_kb = rng.below(10_000);
                r.proc.threads = rng.below(8) as u32;
                rows.push(r);
            }
            let canon = naive_canonical(&rows);
            let canon_pids: HashSet<u32> = canon.iter().map(|r| r.proc.pid).collect();

            // Tree view: every canonical pid exactly once,
            // child_count honest, depth = parent depth + 1
            // except cycle-leftover roots at depth 0.
            let flat = tree_rows(&rows, &HashSet::new());
            let flat_pids: Vec<u32> = flat.iter().map(|t| t.row.proc.pid).collect();
            assert_eq!(
                flat_pids.iter().copied().collect::<HashSet<_>>(),
                canon_pids,
                "case {case}"
            );
            assert_eq!(
                flat_pids.len(),
                canon_pids.len(),
                "case {case}: dup emitted"
            );
            let depth_of: HashMap<u32, usize> =
                flat.iter().map(|t| (t.row.proc.pid, t.depth)).collect();
            for t in &flat {
                let naive_kids = canon
                    .iter()
                    .filter(|r| naive_parent(&canon, r).map(|p| p.proc.pid) == Some(t.row.proc.pid))
                    .count();
                assert_eq!(
                    t.child_count, naive_kids,
                    "case {case} pid {}",
                    t.row.proc.pid
                );
                if let Some(p) = naive_parent(&canon, t.row) {
                    // Either nested under its parent, or the
                    // parent is in its own subtree (cycle) and
                    // this row was surfaced as a leftover root.
                    assert!(
                        t.depth == depth_of[&p.proc.pid] + 1 || t.depth == 0,
                        "case {case} pid {} depth {} parent {} depth {}",
                        t.row.proc.pid,
                        t.depth,
                        p.proc.pid,
                        depth_of[&p.proc.pid]
                    );
                } else {
                    assert_eq!(t.depth, 0, "case {case}: orphan not root");
                }
            }

            for root in &canon {
                let pid = root.proc.pid;
                let naive = naive_descendants(&canon, pid);
                assert_eq!(
                    descendant_count(&rows, pid),
                    naive.len(),
                    "case {case} pid {pid}"
                );
                // Subtree aggregation vs naive sum (values are
                // small, so the documented caps never bite).
                let sub = subtree_summary(&rows, pid, usize::MAX).unwrap();
                assert_eq!(sub.descendant_count, naive.len(), "case {case} pid {pid}");
                let members: Vec<&&ProcRow> = canon
                    .iter()
                    .filter(|r| r.proc.pid == pid || naive.contains(&r.proc.pid))
                    .collect();
                assert_eq!(
                    sub.rss_kb,
                    members.iter().map(|m| m.proc.rss_kb).sum::<u64>(),
                    "case {case} pid {pid}"
                );
                assert_eq!(
                    sub.threads,
                    members.iter().map(|m| m.proc.threads as u64).sum::<u64>(),
                    "case {case} pid {pid}"
                );
                let naive_cpu: f32 = members.iter().map(|m| m.cpu_pct).sum();
                assert!(
                    (sub.cpu_pct - naive_cpu).abs() < 0.01,
                    "case {case} pid {pid}: {} vs {naive_cpu}",
                    sub.cpu_pct
                );
                // Ancestors vs naive chain.
                let mut naive_chain = Vec::new();
                let mut seen: HashSet<u32> = [pid].into_iter().collect();
                let mut cur = *root;
                while let Some(p) = naive_parent(&canon, cur) {
                    if !seen.insert(p.proc.pid) {
                        break;
                    }
                    naive_chain.push(p.proc.pid);
                    cur = p;
                }
                assert_eq!(
                    ancestors_of(&rows, pid),
                    naive_chain,
                    "case {case} pid {pid}"
                );
                // End-tree plan: either refused (protected
                // member / root) or exactly root+descendants,
                // children before parents, root last, unique.
                match end_tree_plan(&rows, pid, 999_999) {
                    Ok(plan) => {
                        let targets: Vec<u32> = plan.targets.iter().map(|(p, _)| *p).collect();
                        assert_eq!(targets.last(), Some(&pid), "case {case}");
                        let target_set: HashSet<u32> = targets.iter().copied().collect();
                        assert_eq!(target_set.len(), targets.len(), "case {case}: dup target");
                        let mut expect = naive.clone();
                        expect.insert(pid);
                        assert_eq!(target_set, expect, "case {case} pid {pid}");
                        let pos: HashMap<u32, usize> =
                            targets.iter().enumerate().map(|(i, p)| (*p, i)).collect();
                        for r in &canon {
                            if target_set.contains(&r.proc.pid) && r.proc.pid != pid {
                                if let Some(p) = naive_parent(&canon, r) {
                                    if target_set.contains(&p.proc.pid)
                                        && !naive_descendants(&canon, r.proc.pid)
                                            .contains(&p.proc.pid)
                                    {
                                        assert!(
                                            pos[&r.proc.pid] < pos[&p.proc.pid],
                                            "case {case}: child {} after parent {}",
                                            r.proc.pid,
                                            p.proc.pid
                                        );
                                    }
                                }
                            }
                        }
                        for t in &targets {
                            let r = canon.iter().find(|r| r.proc.pid == *t).unwrap();
                            assert!(
                                protected_reason(r, 999_999).is_none(),
                                "case {case}: protected pid {t} in plan"
                            );
                        }
                    }
                    Err(_) => {
                        // Refusal is only legitimate when the
                        // root or some descendant is protected
                        // (self is 999999, never present).
                        let any_protected = canon
                            .iter()
                            .filter(|r| r.proc.pid == pid || naive.contains(&r.proc.pid))
                            .any(|r| protected_reason(r, 999_999).is_some());
                        assert!(any_protected, "case {case} pid {pid}: unjustified refusal");
                    }
                }
            }
        }
    }

    #[test]
    fn sort_is_total_and_stable_with_hostile_cpu() {
        // NaN/inf cpu_pct must not break the comparator's total
        // order (NaN == everything is non-transitive) and must
        // sort deterministically: non-finite counts as 0,
        // +inf as the largest finite cap the tracker emits.
        let mut rows = vec![
            row(5, 1, "nan"),
            row(3, 1, "mid"),
            row(9, 1, "inf"),
            row(1, 1, "zero"),
            row(7, 1, "neg"),
            row(2, 1, "mid2"),
        ];
        rows[0].cpu_pct = f32::NAN;
        rows[1].cpu_pct = 50.0;
        rows[2].cpu_pct = f32::INFINITY;
        rows[3].cpu_pct = 0.0;
        rows[4].cpu_pct = -10.0;
        rows[5].cpu_pct = 50.0;
        sort_rows(&mut rows, SortKey::Cpu, true);
        let pids: Vec<u32> = rows.iter().map(|r| r.proc.pid).collect();
        assert_eq!(
            pids,
            vec![9, 3, 2, 5, 1, 7],
            "desc: inf, 50s by pid, nan=0, 0, neg"
        );
        // Idempotent and input-order independent for ties:
        // sorting the reversed list gives the same order.
        let mut again = rows.clone();
        again.reverse();
        sort_rows(&mut again, SortKey::Cpu, true);
        assert_eq!(again.iter().map(|r| r.proc.pid).collect::<Vec<_>>(), pids);
        sort_rows(&mut rows, SortKey::Cpu, false);
        assert_eq!(
            rows.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
            vec![7, 1, 5, 2, 3, 9]
        );
        // Every key, both directions: a permutation, sorted,
        // and sorting again changes nothing.
        let mut rng = Rng(42);
        let base: Vec<ProcRow> = (0..60)
            .map(|i| {
                let mut r = row(100 + i, 1, &format!("n{}", rng.below(5)));
                r.cpu_pct = [f32::NAN, 0.0, 10.0, 10.0, f32::INFINITY][rng.below(5) as usize];
                r.proc.rss_kb = rng.below(4) * 100;
                r.proc.threads = rng.below(3) as u32;
                r.proc.ticks = rng.below(4) * 100;
                r
            })
            .collect();
        for key in [
            SortKey::Cpu,
            SortKey::Memory,
            SortKey::Name,
            SortKey::Pid,
            SortKey::Threads,
            SortKey::CpuTime,
        ] {
            for descending in [false, true] {
                let mut sorted = base.clone();
                sort_rows(&mut sorted, key, descending);
                let mut pids: Vec<u32> = sorted.iter().map(|r| r.proc.pid).collect();
                pids.sort_unstable();
                assert_eq!(pids, (100..160).collect::<Vec<_>>(), "{key:?} {descending}");
                let mut resort = sorted.clone();
                sort_rows(&mut resort, key, descending);
                assert_eq!(
                    resort.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
                    sorted.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
                    "{key:?} {descending} not idempotent"
                );
                // Filter preserves the sorted order (stable
                // subset), never reorders.
                let filtered = filter_rows(&sorted, "n1");
                let expect: Vec<u32> = sorted
                    .iter()
                    .filter(|r| r.proc.name == "n1")
                    .map(|r| r.proc.pid)
                    .collect();
                assert_eq!(
                    filtered.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
                    expect,
                    "{key:?} {descending} filter reordered"
                );
            }
        }
    }
}
