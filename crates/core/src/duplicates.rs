//! Duplicate finder: group by size first (cheap), then SHA-256 only
//! same-size candidates, then byte-compare confirmation: a group
//! is reported only when members are byte-identical to the group
//! representative, so even a (simulated or real) full-hash
//! collision can never group different content. The byte pass
//! streams in bounded chunks and re-checks size/mtime stability;
//! an unreadable or changed member is skipped, never grouped on
//! hash evidence alone.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sha256::{hash_file_capped, sha256, to_hex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub size: u64,
    pub sha256_hex: String,
    pub paths: Vec<PathBuf>,
}

impl DuplicateGroup {
    /// Bytes reclaimable by keeping one copy.
    pub fn wasted_bytes(&self) -> u64 {
        self.size
            .saturating_mul(self.paths.len().saturating_sub(1) as u64)
    }
}

/// Collect files under `roots` (recursively for folders). Symlinks are
/// not followed. Empty files are included only if `include_empty`.
fn collect_files(
    roots: &[PathBuf],
    include_empty: bool,
    max_files: usize,
    cancel: &AtomicBool,
    report: &mut DuplicateReport,
) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    // Overlapping roots (a folder and its subfolder, or the same
    // root twice) must not list a file twice: a file is not a
    // duplicate of itself, and wasted-bytes would double-count.
    // Hard links to one inode are likewise one stored copy, so
    // they are kept once (deleting a second link reclaims
    // nothing). Identity is (device, inode) on Unix; elsewhere
    // the canonical path is the dedupe key.
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    // Deterministic walk (chief1641): roots in caller order,
    // children sorted, so hard-link keeper choice, cap
    // truncation, and group order never depend on readdir or
    // root permutation of overlapping trees.
    let mut stack: Vec<PathBuf> = roots.iter().rev().cloned().collect();
    while let Some(path) = stack.pop() {
        if cancel.load(Ordering::SeqCst) {
            report.cancelled = true;
            break;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                report.skipped += 1;
                continue;
            }
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            match fs::read_dir(&path) {
                Ok(read) => {
                    let mut children: Vec<PathBuf> = Vec::new();
                    for item in read {
                        match item {
                            Ok(entry) => children.push(entry.path()),
                            Err(_) => report.skipped += 1,
                        }
                    }
                    children.sort();
                    // Reverse push so sorted order pops first.
                    for child in children.into_iter().rev() {
                        stack.push(child);
                    }
                }
                // An unreadable folder is a partial scan, never
                // silently complete (chief1641).
                Err(_) => report.skipped += 1,
            }
        } else if meta.is_file() && (include_empty || meta.len() > 0) {
            // Dedupe before the cap (chief1641): re-seeing an
            // already-collected file (overlapping roots, hard
            // link) is not a new file and must not claim
            // truncation at exactly the cap.
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen_paths.contains(&key) {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if seen_inodes.contains(&(meta.dev(), meta.ino())) {
                    continue;
                }
            }
            if out.len() >= max_files {
                report.truncated = true;
                break;
            }
            seen_paths.insert(key);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                seen_inodes.insert((meta.dev(), meta.ino()));
            }
            out.push((path, meta.len()));
        }
        // Symlinks (including a symlinked root) and special
        // files are never followed or counted as copies.
    }
    out
}

/// Bounds and reporting for a duplicate scan.
#[derive(Debug, Clone)]
pub struct DuplicateOptions {
    pub include_empty: bool,
    /// Cap on files collected; hitting it sets `truncated`.
    pub max_files: usize,
}

impl Default for DuplicateOptions {
    fn default() -> Self {
        DuplicateOptions {
            include_empty: false,
            max_files: 200_000,
        }
    }
}

/// What a duplicate scan did, beyond the groups themselves:
/// a partial scan must never read as a complete one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DuplicateReport {
    pub groups: Vec<DuplicateGroup>,
    pub files_scanned: usize,
    /// Files hashed (partial or full) as same-size candidates.
    pub candidates_hashed: usize,
    /// Entries skipped (unreadable, vanished, changed mid-hash).
    pub skipped: usize,
    pub truncated: bool,
    pub cancelled: bool,
}

impl DuplicateReport {
    pub fn total_wasted_bytes(&self) -> u64 {
        self.groups
            .iter()
            .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes()))
    }
}

/// Cheap pre-hash: first and last 64 KiB (whole file when
/// smaller). Same-size files that differ at either end never pay
/// a full read; only pre-hash collisions get the full SHA-256.
fn partial_hash(path: &Path, size: u64) -> Option<[u8; 32]> {
    const EDGE: u64 = 64 * 1024;
    let mut file = fs::File::open(path).ok()?;
    // Refuse a file that changed since collection, like
    // stable_hash (chief1641): edge bytes of a different file
    // must not refute a real duplicate silently.
    let before = file.metadata().ok()?;
    if before.len() != size {
        return None;
    }
    let mut data = Vec::new();
    file.by_ref().take(EDGE).read_to_end(&mut data).ok()?;
    if size > EDGE {
        file.seek(SeekFrom::End(-(EDGE as i64))).ok()?;
        file.by_ref().take(EDGE).read_to_end(&mut data).ok()?;
    }
    let after = file.metadata().ok()?;
    if after.len() != size || after.modified().ok() != before.modified().ok() {
        return None;
    }
    // Bind the size in, so a truncated read cannot collide with
    // a genuinely smaller file of the same edge bytes.
    data.extend_from_slice(&size.to_le_bytes());
    Some(sha256(&data))
}

/// Full hash that refuses a file which changed while hashing:
/// the byte count hashed must equal the collected size and the
/// size/mtime must be unchanged afterwards, otherwise the group
/// could claim duplicates that no longer (or never did) match.
fn stable_hash(path: &Path, size: u64) -> Option<[u8; 32]> {
    let before = fs::metadata(path).ok()?;
    if before.len() != size {
        return None;
    }
    let (digest, hashed) = hash_file_capped(path, size).ok()??;
    if hashed != size {
        return None;
    }
    let after = fs::metadata(path).ok()?;
    if after.len() != size || after.modified().ok() != before.modified().ok() {
        return None;
    }
    Some(digest)
}

/// Streaming byte equality with stability checks. `None` when
/// either file cannot be read or changed during the compare.
fn files_byte_equal(a: &Path, b: &Path, size: u64, cancel: &AtomicBool) -> Option<bool> {
    let meta_a = fs::metadata(a).ok()?;
    let meta_b = fs::metadata(b).ok()?;
    if meta_a.len() != size || meta_b.len() != size {
        return None;
    }
    let mut fa = fs::File::open(a).ok()?;
    let mut fb = fs::File::open(b).ok()?;
    let mut bufa = [0u8; 64 * 1024];
    let mut bufb = [0u8; 64 * 1024];
    let mut seen: u64 = 0;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return None;
        }
        let na = read_full(&mut fa, &mut bufa)?;
        let nb = read_full(&mut fb, &mut bufb)?;
        if na != nb || bufa[..na] != bufb[..nb] {
            return Some(false);
        }
        if na == 0 {
            break;
        }
        seen = seen.saturating_add(na as u64);
    }
    if seen != size {
        return None;
    }
    let after_a = fs::metadata(a).ok()?;
    let after_b = fs::metadata(b).ok()?;
    if after_a.len() != size
        || after_b.len() != size
        || after_a.modified().ok() != meta_a.modified().ok()
        || after_b.modified().ok() != meta_b.modified().ok()
    {
        return None;
    }
    Some(true)
}

fn read_full(file: &mut fs::File, buf: &mut [u8]) -> Option<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(filled)
}

/// Split one full-hash bucket into byte-identical subgroups
/// (chief2341). Members that error or change are counted in
/// `skipped` and dropped; a hash collision therefore yields
/// separate subgroups (or singletons, dropped by the caller),
/// never a mixed group. Deterministic: candidates are sorted
/// first and subgroups keep first-appearance order.
fn confirm_by_bytes(
    mut candidates: Vec<PathBuf>,
    size: u64,
    cancel: &AtomicBool,
    skipped: &mut usize,
) -> Vec<Vec<PathBuf>> {
    candidates.sort();
    let mut subgroups: Vec<Vec<PathBuf>> = Vec::new();
    for path in candidates {
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        let mut placed = false;
        let mut errored = false;
        for group in subgroups.iter_mut() {
            match files_byte_equal(&group[0], &path, size, cancel) {
                Some(true) => {
                    group.push(path.clone());
                    placed = true;
                    break;
                }
                Some(false) => continue,
                None => {
                    errored = true;
                    break;
                }
            }
        }
        if !placed {
            if errored {
                *skipped += 1;
            } else {
                // New representative: prove it is readable and
                // stable at the collected size before it can
                // anchor a group (self-compare).
                match files_byte_equal(&path, &path, size, cancel) {
                    Some(true) => subgroups.push(vec![path]),
                    _ => *skipped += 1,
                }
            }
        }
    }
    subgroups
}

/// Find duplicate files under the given roots. Groups are sorted by
/// wasted bytes descending; paths within a group are sorted.
pub fn find_duplicates(roots: &[PathBuf], include_empty: bool) -> Vec<DuplicateGroup> {
    let options = DuplicateOptions {
        include_empty,
        ..DuplicateOptions::default()
    };
    find_duplicates_with(roots, &options, &AtomicBool::new(false), &mut |_, _| {}).groups
}

/// [`find_duplicates`] with bounds, cancellation, progress
/// (`files_collected`, `candidates_hashed`), and a report that
/// says when the scan was partial.
pub fn find_duplicates_with(
    roots: &[PathBuf],
    options: &DuplicateOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(usize, usize),
) -> DuplicateReport {
    let mut report = DuplicateReport::default();
    let files = collect_files(
        roots,
        options.include_empty,
        options.max_files,
        cancel,
        &mut report,
    );
    report.files_scanned = files.len();
    progress(report.files_scanned, 0);
    if report.cancelled {
        return report;
    }

    // Stage 1: group by size.
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    for (path, size) in files {
        by_size.entry(size).or_default().push(path);
    }

    // Stage 2: partial-hash same-size candidates; stage 3:
    // full stable hash only for partial collisions.
    let mut groups = Vec::new();
    for (size, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        if cancel.load(Ordering::SeqCst) {
            report.cancelled = true;
            break;
        }
        let mut by_partial: HashMap<[u8; 32], Vec<PathBuf>> = HashMap::new();
        for path in paths {
            if cancel.load(Ordering::SeqCst) {
                report.cancelled = true;
                break;
            }
            report.candidates_hashed += 1;
            match partial_hash(&path, size) {
                Some(hash) => by_partial.entry(hash).or_default().push(path),
                None => report.skipped += 1,
            }
        }
        progress(report.files_scanned, report.candidates_hashed);
        if report.cancelled {
            break;
        }
        for (_, candidates) in by_partial {
            if candidates.len() < 2 {
                continue;
            }
            // Small files were already fully covered by the
            // partial hash, but the reported digest must be the
            // real full SHA-256 either way.
            let mut by_hash: HashMap<[u8; 32], Vec<PathBuf>> = HashMap::new();
            for path in candidates {
                if cancel.load(Ordering::SeqCst) {
                    report.cancelled = true;
                    break;
                }
                match stable_hash(&path, size) {
                    Some(hash) => by_hash.entry(hash).or_default().push(path),
                    None => report.skipped += 1,
                }
            }
            for (hash, dup_paths) in by_hash {
                if dup_paths.len() < 2 {
                    continue;
                }
                // Byte-compare confirmation (chief2341): hash
                // equality alone never groups different bytes.
                for mut subgroup in confirm_by_bytes(dup_paths, size, cancel, &mut report.skipped) {
                    if subgroup.len() >= 2 {
                        subgroup.sort();
                        groups.push(DuplicateGroup {
                            size,
                            sha256_hex: to_hex(&hash),
                            paths: subgroup,
                        });
                    }
                }
                if cancel.load(Ordering::SeqCst) {
                    report.cancelled = true;
                    break;
                }
            }
        }
    }
    // Total deterministic order (chief1641): wasted desc, size
    // desc, digest, then paths; HashMap stage order must never
    // leak into the report.
    groups.sort_by(|a, b| {
        b.wasted_bytes()
            .cmp(&a.wasted_bytes())
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| a.sha256_hex.cmp(&b.sha256_hex))
            .then_with(|| a.paths.cmp(&b.paths))
    });
    report.groups = groups;
    report
}

/// Convenience: scan a single folder recursively.
pub fn find_duplicates_in(dir: &Path) -> Vec<DuplicateGroup> {
    find_duplicates(&[dir.to_path_buf()], false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    #[test]
    fn finds_duplicates_by_content_not_name() {
        let dir = TempDir::new("dupes");
        dir.write("a/report.txt", b"same content here");
        dir.write("b/copy-of-report.txt", b"same content here");
        dir.write("c/unique.txt", b"different content!");
        // Same size, different content: must not group.
        dir.write("d/samesize1.bin", b"1234567890abcdefg");
        dir.write("e/samesize2.bin", b"ABCDEFGH123456789");

        let groups = find_duplicates_in(dir.path());
        assert_eq!(groups.len(), 1);
        let group = &groups[0];
        assert_eq!(group.paths.len(), 2);
        assert_eq!(group.size, 17);
        assert_eq!(group.wasted_bytes(), 17);
        assert_eq!(group.sha256_hex.len(), 64);
    }

    #[test]
    fn empty_files_excluded_by_default() {
        let dir = TempDir::new("dupempty");
        dir.write("x.empty", b"");
        dir.write("y.empty", b"");
        assert!(find_duplicates_in(dir.path()).is_empty());
        let groups = find_duplicates(&[dir.path().to_path_buf()], true);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].paths.len(), 2);
    }

    #[test]
    fn groups_sorted_by_wasted_bytes() {
        let dir = TempDir::new("dupsort");
        dir.write("small1.bin", &[1u8; 10]);
        dir.write("small2.bin", &[1u8; 10]);
        dir.write("big1.bin", &[2u8; 1000]);
        dir.write("big2.bin", &[2u8; 1000]);
        dir.write("big3.bin", &[2u8; 1000]);
        let groups = find_duplicates_in(dir.path());
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].size, 1000);
        assert_eq!(groups[0].wasted_bytes(), 2000);
        assert_eq!(groups[1].size, 10);
    }

    #[test]
    fn overlapping_roots_do_not_self_duplicate() {
        let dir = TempDir::new("dupoverlap");
        dir.write("a/report.txt", b"same content here");
        let roots = vec![
            dir.path().to_path_buf(),
            dir.path().join("a"),
            dir.path().to_path_buf(),
        ];
        assert!(find_duplicates(&roots, false).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn hard_links_are_one_stored_copy() {
        let dir = TempDir::new("duphardlink");
        let a = dir.write("a.txt", b"linked content");
        fs::hard_link(&a, dir.path().join("b.txt")).unwrap();
        assert!(find_duplicates_in(dir.path()).is_empty());
        // A real second copy still groups with the linked pair once.
        dir.write("c.txt", b"linked content");
        let groups = find_duplicates_in(dir.path());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].paths.len(), 2);
    }

    #[test]
    fn bounded_scan_reports_truncation_and_cancellation() {
        let dir = TempDir::new("dupbounded");
        for n in 0..6 {
            dir.write(&format!("f{n}.bin"), b"same same same");
        }
        let options = DuplicateOptions {
            include_empty: false,
            max_files: 3,
        };
        let report = find_duplicates_with(
            &[dir.path().to_path_buf()],
            &options,
            &AtomicBool::new(false),
            &mut |_, _| {},
        );
        assert!(report.truncated);
        assert_eq!(report.files_scanned, 3);
        let cancelled = find_duplicates_with(
            &[dir.path().to_path_buf()],
            &DuplicateOptions::default(),
            &AtomicBool::new(true),
            &mut |_, _| {},
        );
        assert!(cancelled.cancelled);
        assert!(cancelled.groups.is_empty());
        let full = find_duplicates_with(
            &[dir.path().to_path_buf()],
            &DuplicateOptions::default(),
            &AtomicBool::new(false),
            &mut |_, _| {},
        );
        assert!(!full.truncated && !full.cancelled);
        assert_eq!(full.groups.len(), 1);
        assert_eq!(full.total_wasted_bytes(), 14 * 5);
    }

    #[test]
    fn large_same_size_differing_at_tail_not_grouped() {
        let dir = TempDir::new("duptail");
        let mut a = vec![7u8; 300_000];
        let b = a.clone();
        a[299_999] = 9;
        dir.write("a.bin", &a);
        dir.write("b.bin", &b);
        dir.write("c.bin", &b);
        let groups = find_duplicates_in(dir.path());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].paths.len(), 2);
        assert!(groups[0].paths.iter().all(|p| !p.ends_with("a.bin")));
    }
}

/// Chief 1641 lane 1, seed issue #826: the on-disk finder vs a
/// naive content model, symlink pinning (never followed, never
/// counted as a copy), and determinism regardless of walk/root
/// order.
#[cfg(test)]
mod chief1641_model_tests {
    use super::*;
    use crate::entry::testutil::TempDir;
    use std::collections::{BTreeMap, BTreeSet};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[test]
    fn chief1641_generated_tree_matches_naive_content_model() {
        let contents: Vec<Vec<u8>> = vec![
            b"aaaa".to_vec(),
            b"bbbb".to_vec(),
            b"aa".to_vec(),
            b"longer-content".to_vec(),
            b"longer-contenX".to_vec(),
            vec![7u8; 200_000],
            {
                let mut v = vec![7u8; 200_000];
                v[100_000] = 9;
                v
            },
            b"unique".to_vec(),
        ];
        let mut rng = Rng(0x8260_1641_0003);
        for iter in 0..25 {
            let dir = TempDir::new("dupmodel");
            let mut model: BTreeMap<Vec<u8>, BTreeSet<PathBuf>> = BTreeMap::new();
            let n = 4 + rng.below(16) as usize;
            for i in 0..n {
                let content = &contents[rng.below(contents.len() as u64) as usize];
                let rel = format!("d{}/f{i}.bin", rng.below(3));
                let path = dir.write(&rel, content);
                model.entry(content.clone()).or_default().insert(path);
            }
            // Empty files: excluded by default, grouped on opt-in.
            let e1 = dir.write("e1.empty", b"");
            let e2 = dir.write("sub/e2.empty", b"");
            let want: BTreeSet<(u64, BTreeSet<PathBuf>)> = model
                .iter()
                .filter(|(_, paths)| paths.len() >= 2)
                .map(|(content, paths)| (content.len() as u64, paths.clone()))
                .collect();
            let report = find_duplicates_with(
                &[dir.path().to_path_buf()],
                &DuplicateOptions::default(),
                &AtomicBool::new(false),
                &mut |_, _| {},
            );
            assert!(!report.truncated && !report.cancelled, "iter {iter}");
            assert_eq!(report.skipped, 0, "iter {iter}");
            let got: BTreeSet<(u64, BTreeSet<PathBuf>)> = report
                .groups
                .iter()
                .map(|g| (g.size, g.paths.iter().cloned().collect()))
                .collect();
            assert_eq!(got, want, "iter {iter}");
            // Group order is a total order: wasted desc, then
            // size desc, digest, paths. Same-size same-wasted
            // groups must not shuffle with walk order.
            let keys: Vec<(std::cmp::Reverse<u64>, std::cmp::Reverse<u64>, String)> = report
                .groups
                .iter()
                .map(|g| {
                    (
                        std::cmp::Reverse(g.wasted_bytes()),
                        std::cmp::Reverse(g.size),
                        g.sha256_hex.clone(),
                    )
                })
                .collect();
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted, "iter {iter}: group order not total");
            let with_empty = find_duplicates(&[dir.path().to_path_buf()], true);
            assert!(
                with_empty.iter().any(|g| g.size == 0
                    && g.paths.iter().collect::<BTreeSet<_>>()
                        == [&e1, &e2].into_iter().collect::<BTreeSet<_>>()),
                "iter {iter}: empty opt-in group missing"
            );
            // Root order permutation (with an overlapping root)
            // yields the identical report groups.
            let roots_a = vec![
                dir.path().to_path_buf(),
                dir.path().join("d0"),
                dir.path().join("d1"),
            ];
            let roots_b = vec![
                dir.path().join("d1"),
                dir.path().join("d0"),
                dir.path().to_path_buf(),
            ];
            let ga = find_duplicates(&roots_a, false);
            let gb = find_duplicates(&roots_b, false);
            assert_eq!(ga, gb, "iter {iter}: root order changed groups");
        }
    }

    #[cfg(unix)]
    #[test]
    fn chief1641_symlinks_never_followed_or_counted() {
        let dir = TempDir::new("duplink");
        let real = dir.write("real.txt", b"linked content");
        dir.write("copy.txt", b"linked content");
        std::os::unix::fs::symlink(&real, dir.path().join("link.txt")).unwrap();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("loop")).unwrap();
        std::os::unix::fs::symlink("missing-target", dir.path().join("broken")).unwrap();
        let groups = find_duplicates_in(dir.path());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].paths.len(), 2);
        assert!(
            groups[0]
                .paths
                .iter()
                .all(|p| !p.ends_with("link.txt") && !p.ends_with("broken")),
            "symlink counted as a copy: {:?}",
            groups[0].paths
        );
        // A symlinked root is not descended either (pinned):
        // callers pass the real folder.
        let link_root = dir.path().join("loop");
        assert!(find_duplicates(&[link_root], false).is_empty());
    }

    #[test]
    fn chief1641_cap_counts_only_new_files_not_duplicates() {
        let dir = TempDir::new("dupcap");
        for n in 0..3 {
            dir.write(&format!("f{n}.bin"), b"same same same");
        }
        // Cap exactly at the file count, roots duplicated: the
        // re-seen files are not new, so nothing is truncated.
        let options = DuplicateOptions {
            include_empty: false,
            max_files: 3,
        };
        let report = find_duplicates_with(
            &[dir.path().to_path_buf(), dir.path().to_path_buf()],
            &options,
            &AtomicBool::new(false),
            &mut |_, _| {},
        );
        assert_eq!(report.files_scanned, 3);
        assert!(
            !report.truncated,
            "duplicate roots at the cap must not claim truncation"
        );
        assert_eq!(report.groups.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn chief1641_unreadable_dir_is_skipped_not_silent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("dupunread");
        dir.write("a.txt", b"same content");
        dir.write("b.txt", b"same content");
        dir.write("locked/c.txt", b"same content");
        let locked = dir.path().join("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&locked).is_ok() {
            let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
            return; // privileged runner: fixture not constructible
        }
        let report = find_duplicates_with(
            &[dir.path().to_path_buf()],
            &DuplicateOptions::default(),
            &AtomicBool::new(false),
            &mut |_, _| {},
        );
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
        assert!(
            report.skipped >= 1,
            "unreadable folder must be reported, not silently complete: {report:?}"
        );
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].paths.len(), 2);
    }

    #[test]
    fn chief1641_total_wasted_saturates() {
        let report = DuplicateReport {
            groups: vec![
                DuplicateGroup {
                    size: u64::MAX,
                    sha256_hex: "a".repeat(64),
                    paths: vec![PathBuf::from("/a"), PathBuf::from("/b")],
                },
                DuplicateGroup {
                    size: u64::MAX,
                    sha256_hex: "b".repeat(64),
                    paths: vec![PathBuf::from("/c"), PathBuf::from("/d")],
                },
            ],
            ..DuplicateReport::default()
        };
        assert_eq!(report.total_wasted_bytes(), u64::MAX);
    }
    #[test]
    fn chief2341_hash_collision_never_groups_different_bytes() {
        // Simulate a full-hash collision: same bucket, different
        // bytes. Byte confirmation must split, never mix.
        let dir = TempDir::new("collision");
        let a = dir.write("a.bin", b"aaaa");
        let b = dir.write("b.bin", b"bbbb");
        let c = dir.write("c.bin", b"aaaa");
        let d = dir.write("d.bin", b"bbbb");
        let mut skipped = 0;
        let groups = confirm_by_bytes(
            vec![d.clone(), b.clone(), c.clone(), a.clone()],
            4,
            &AtomicBool::new(false),
            &mut skipped,
        );
        assert_eq!(skipped, 0);
        assert_eq!(groups, vec![vec![a, c], vec![b, d]]);
        // A vanished member is skipped, not grouped on hash alone.
        let mut skipped = 0;
        let groups = confirm_by_bytes(
            vec![dir.path().join("gone.bin")],
            4,
            &AtomicBool::new(false),
            &mut skipped,
        );
        assert!(groups.is_empty() && skipped == 1);
    }

    #[test]
    fn chief2341_sparse_files_middle_difference_not_grouped() {
        use std::io::{Seek, SeekFrom, Write};
        let dir = TempDir::new("sparse");
        let make = |name: &str, middle: u8| {
            let path = dir.path().join(name);
            let mut f = fs::File::create(&path).unwrap();
            f.set_len(4 * 1024 * 1024).unwrap();
            f.seek(SeekFrom::Start(2 * 1024 * 1024)).unwrap();
            f.write_all(&[middle]).unwrap();
            path
        };
        let a = make("a.bin", 1);
        let b = make("b.bin", 2);
        let c = make("c.bin", 1);
        let report = find_duplicates_with(
            &[dir.path().to_path_buf()],
            &DuplicateOptions::default(),
            &AtomicBool::new(false),
            &mut |_, _| {},
        );
        assert_eq!(report.groups.len(), 1, "{report:?}");
        assert_eq!(report.groups[0].paths, vec![a, c]);
        assert!(!report.groups[0].paths.contains(&b));
    }
}
