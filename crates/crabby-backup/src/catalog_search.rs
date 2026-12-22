//! Backup catalog search (Leap-47): recorded model shared by GUI, CLI and agent verbs.
//! Partial-base audit: base existed, this manager layer was absent.
//! Honest scope: queries are recorded in a strict atomic 0600 sidecar
//! (bounds/duplicates refuse, never clamp; secret-shaped refused) and
//! `refresh_from_timeline` / `refresh_from_job_dir` now derive each
//! query's match count, snapshot and state from the job's real snapshot
//! manifests. Refresh reads manifests only: no file bytes are read,
//! nothing is restored, and a malformed manifest refuses the whole
//! refresh rather than silently undercounting. `search_across_jobs`
//! completes the cross-job half: one pattern over every job's
//! manifests, distinct (job, path, kind) matches with newest
//! snapshot and deleted-since marking, exact totals, bounded hits.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;
fn valid_text(t: &str, w: &str, m: usize) -> Result<(), String> {
    if t.trim().is_empty() || t.trim() != t {
        return Err(format!("{w} is empty or padded"));
    }
    if t.chars().count() > m {
        return Err(format!("{w} over {m} chars; refusing"));
    }
    if t.chars().any(|c| c.is_control() || c == '|' || c == ';') || crate::has_invisible_format(t) {
        return Err(format!("{w} holds control or separator characters"));
    }
    let l = t.to_ascii_lowercase();
    for x in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if l.contains(x) {
            return Err(format!(
                "{w} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    if let Some(p) = l.find("://") {
        let a = l[p + 3..].split('/').next().unwrap_or("");
        if a.contains('@') {
            return Err(format!("{w} carries URL credentials; refusing"));
        }
    }
    Ok(())
}
fn num(t: &str, w: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(t).ok_or_else(|| format!("{w} wants a number, got {t:?}"))
}
#[allow(dead_code)]
fn inum(t: &str, w: &str) -> Result<i64, String> {
    let digits = t.strip_prefix('-').unwrap_or(t);
    if digits == "0" && t.starts_with('-') {
        return Err(format!("{w} wants a whole number, got {t:?}"));
    }
    crate::parse_canonical_u64(digits)
        .and_then(|v| {
            if t.starts_with('-') {
                i64::try_from(v).ok().map(|v| -v).or(if v == 1 << 63 {
                    Some(i64::MIN)
                } else {
                    None
                })
            } else {
                i64::try_from(v).ok()
            }
        })
        .ok_or_else(|| format!("{w} wants a whole number, got {t:?}"))
}
fn esc(t: &str) -> String {
    t.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(t: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of catalog_search file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in catalog_search file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}
fn one_of(v: &str, a: &[&str], w: &str) -> Result<(), String> {
    if a.contains(&v) {
        Ok(())
    } else {
        Err(format!("{w} {v:?} wants one of {}; refusing", a.join("|")))
    }
}
fn bounded(v: u64, m: u64, w: &str) -> Result<(), String> {
    if v > m {
        Err(format!("{w} {v} over {m}; refusing"))
    } else {
        Ok(())
    }
}
#[allow(dead_code)]
fn yes_no(v: &str, w: &str) -> Result<bool, String> {
    match v {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{w} {v:?} wants yes|no; refusing")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogQuery {
    pub name: String,
    pub scope: String,
    pub pattern: String,
    pub matches: u64,
    pub snapshot: String,
    pub state: String,
}
impl CatalogQuery {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "catalog query name", 80)?;
        valid_text(&self.pattern, "catalog pattern", 200)?;
        valid_text(&self.snapshot, "catalog snapshot", 80)?;
        one_of(
            &self.scope,
            &["files", "snapshots", "jobs"],
            "catalog scope",
        )?;
        one_of(&self.state, &["saved", "stale", "empty"], "catalog state")?;
        bounded(self.matches, 10000000, "catalog matches")?;
        if self.state == "empty" && self.matches > 0 {
            return Err(format!(
                "catalog query {} marked empty with {} match(es); refusing",
                self.name, self.matches
            ));
        }
        Ok(())
    }
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 6 {
            return Err(format!("catalog_search spec {spec:?} wants name|scope(files|snapshots|jobs)|pattern|matches|snapshot|state(saved|stale|empty)"));
        }
        let e = Self {
            name: p[0].into(),
            scope: p[1].into(),
            pattern: p[2].into(),
            matches: num(p[3], "catalog matches")?,
            snapshot: p[4].into(),
            state: p[5].into(),
        };
        e.validate()?;
        Ok(e)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.name, self.scope, self.pattern, self.matches, self.snapshot, self.state
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} search {:?} in {}: {} match(es), {}",
            self.name, self.scope, self.pattern, self.snapshot, self.matches, self.state
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogSearchBook {
    pub owner: String,
    pub header: u64,
    pub entries: Vec<CatalogQuery>,
}
impl Default for CatalogSearchBook {
    fn default() -> Self {
        Self {
            owner: "job".into(),
            header: 0,
            entries: Vec::new(),
        }
    }
}
impl CatalogSearchBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.owner, "catalog_search owner", 120)?;
        bounded(self.header, 1000000, "max_results")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.name == e.name) {
                return Err(format!(
                    "catalog_search {} recorded twice; refusing duplicate",
                    e.name
                ));
            }
        }
        Ok(())
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let e = CatalogQuery::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        if self.entries.iter().any(|x| x.name == e.name) {
            return Err(format!(
                "catalog_search {} already recorded; refusing duplicate",
                e.name
            ));
        }
        let l = e.line();
        self.entries.push(e);
        self.validate()?;
        Ok(l)
    }
    pub fn parse_spec(owner: &str, header: &str, entries: &str) -> Result<Self, String> {
        let mut b = Self {
            owner: owner.into(),
            ..Default::default()
        };
        if !header.is_empty() {
            b.header = num(header, "max_results")?
        }
        // Whole-empty entries spec = no entries; empty entries
        // between separators poison, never filtered away.
        if !entries.is_empty() {
            for p in entries.split(';') {
                b.record_entry(p)?;
            }
        }
        b.validate()?;
        Ok(b)
    }
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("state:") {
            let (k, v) = rest
                .rsplit_once(':')
                .ok_or("state step wants state:<key>:<state>")?;
            let e = self
                .entries
                .iter_mut()
                .find(|e| e.name == k)
                .ok_or_else(|| format!("no catalog_search {k} recorded; refusing"))?;
            let mut c = e.clone();
            c.state = v.into();
            c.validate()?;
            *e = c;
            let l = e.line();
            self.validate()?;
            return Ok(vec![
                format!("Updated {l} in {:?}.", self.owner),
                "Recorded model only: no catalog was searched and nothing was restored.".into(),
            ]);
        }
        let l = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {l} in {:?}.", self.owner),
            "Recorded model only: no catalog was searched and nothing was restored.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&CatalogQuery> {
        let mut v: Vec<_> = self.entries.iter().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut l = Vec::new();
        if self.entries.is_empty() {
            l.push("empty: no catalog_search entries recorded".into())
        }
        for e in self.ordered() {
            if e.state == "stale" {
                l.push(format!(
                    "stale: catalog query {} predates the latest snapshot",
                    e.name
                ))
            }
            if e.matches == 0 {
                l.push(format!(
                    "no-matches: catalog query {} found nothing",
                    e.name
                ))
            }
            if self.header > 0 && e.matches > self.header {
                l.push(format!(
                    "truncated: catalog query {} has {} match(es) over limit {}",
                    e.name, e.matches, self.header
                ))
            }
            if e.pattern == "*" || e.pattern == "**" {
                l.push(format!(
                    "wildcard: catalog query {} matches everything",
                    e.name
                ))
            }
        }
        if l.is_empty() {
            l.push(format!(
                "Backup catalog search audit clean: {} entr(ies).",
                self.entries.len()
            ))
        }
        l
    }
    pub fn plan(&self) -> Vec<String> {
        let mut l = vec![format!("Backup catalog search plan for {:?}:", self.owner)];
        for e in self.ordered() {
            l.push(format!(
                "  search {} catalog for {:?} in snapshot {}, cap {} result(s)",
                e.scope, e.pattern, e.snapshot, self.header
            ))
        }
        l.push("Plan only: no catalog was searched and nothing was restored.".into());
        l
    }
    pub fn summary(&self) -> String {
        format!(
            "catalog_search: {:?}, {} entr(ies), max_results {}",
            self.owner,
            self.entries.len(),
            self.header
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut l = vec![self.summary()];
        l.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        l.extend(self.findings().into_iter().take(max));
        l.extend(self.plan().into_iter().take(max));
        l.push("Recorded queries; refresh derives counts from snapshot manifests. Nothing is restored.".into());
        l
    }

    /// Recompute every query from real snapshot manifests.
    ///
    /// Semantics (chief-call, lane chief/1541-lane4): a pattern
    /// without `*`/`?` is a case-insensitive substring (matching
    /// `Timeline::search` and the recorded demo patterns); a
    /// pattern containing `*` or `?` is an anchored
    /// case-insensitive glob over the whole path (`*` any run,
    /// including `/`; `?` exactly one character), so `*` matches
    /// everything and `*.pdf` does not match `a.pdf.bak`.
    /// `files` counts matching entries (files, symlinks and
    /// empty directories) in the latest snapshot; `snapshots`
    /// counts snapshots holding at least one matching entry;
    /// `jobs` counts 1 when the pattern matches this job's id or
    /// name, else 0 (one job's catalog, never a cross-job scan).
    /// Each query's snapshot becomes the latest snapshot id and
    /// its state `saved` (matches > 0) or `empty` (0), clearing
    /// `stale`. Atomic: any refusal (e.g. a count over the
    /// recorded bound) leaves the book unchanged.
    pub fn refresh_from_timeline(
        &mut self,
        timeline: &crate::Timeline,
    ) -> Result<Vec<String>, String> {
        self.validate()?;
        let latest = timeline.latest();
        let mut next = self.clone();
        let mut lines = vec![format!(
            "Refreshed {} catalog quer(ies) from {} snapshot manifest(s) of job {:?}; latest {}.",
            next.entries.len(),
            timeline.snapshots().len(),
            timeline.job_id(),
            latest.snapshot_id
        )];
        for e in &mut next.entries {
            let count: u64 = match e.scope.as_str() {
                "files" => manifest_entry_paths(latest)
                    .filter(|path| pattern_matches(&e.pattern, path))
                    .count() as u64,
                "snapshots" => timeline
                    .snapshots()
                    .iter()
                    .filter(|m| {
                        manifest_entry_paths(m).any(|path| pattern_matches(&e.pattern, path))
                    })
                    .count() as u64,
                "jobs" => u64::from(
                    pattern_matches(&e.pattern, timeline.job_id())
                        || pattern_matches(&e.pattern, &latest.job_name),
                ),
                other => return Err(format!("catalog scope {other:?} cannot refresh; refusing")),
            };
            lines.push(format!(
                "  {} ({} {:?}): {} -> {} match(es) in {}",
                e.name, e.scope, e.pattern, e.matches, count, latest.snapshot_id
            ));
            e.matches = count;
            e.snapshot = latest.snapshot_id.clone();
            e.state = if count == 0 { "empty" } else { "saved" }.into();
        }
        next.validate()?;
        *self = next;
        lines.push(
            "Counts derived from snapshot manifests only; no file bytes read and nothing restored."
                .into(),
        );
        Ok(lines)
    }

    /// Refresh from the manifests under `<job_dir>/snapshots/`.
    /// A job directory with no snapshots, or any real snapshot
    /// directory whose manifest is missing/malformed, refuses:
    /// partial catalogs must never present as exact counts.
    /// Symlinked snapshot entries are skipped, matching
    /// `list_snapshots` (a symlinked snapshot is never trusted).
    pub fn refresh_from_job_dir(&mut self, job_dir: &Path) -> Result<Vec<String>, String> {
        let manifests = load_job_manifests(job_dir)?;
        if manifests.is_empty() {
            return Err(format!(
                "cannot refresh catalog search: {} holds no snapshots yet",
                job_dir.display()
            ));
        }
        let timeline = crate::Timeline::new(manifests)
            .map_err(|e| format!("cannot refresh catalog search: {e}"))?;
        self.refresh_from_timeline(&timeline)
    }

    pub fn demo() -> Self {
        Self::parse_spec("nightly","100","Invoices|files|invoice-2026|42|snap-21000|saved;Everything|files|*|5000|snap-21000|stale;Missing|files|zzz|0|snap-21000|empty").expect("demo catalog_search valid")
    }
    pub fn encode(&self) -> String {
        let mut o = String::from("crabby-backup-catalog_search v1\n");
        o.push_str(&format!("book: {}|{}\n", esc(&self.owner), self.header));
        for e in &self.entries {
            o.push_str(&format!("entry: {}\n", esc(&e.spec())))
        }
        o
    }
    pub fn decode(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-catalog_search v1") {
            return Err("catalog_search file has an unknown header".into());
        }
        let mut book: Option<Self> = None;
        for line in lines {
            if let Some(r) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("repeated book record".into());
                }
                let p: Vec<&str> = r.split('|').collect();
                if p.len() != 2 {
                    return Err("malformed book record".into());
                }
                book = Some(Self {
                    owner: unesc(p[0])?,
                    header: num(p[1], "max_results")?,
                    entries: Vec::new(),
                })
            } else if let Some(r) = line.strip_prefix("entry: ") {
                book.as_mut()
                    .ok_or("entry before book")?
                    .record_entry(&unesc(r)?)?;
            } else {
                return Err(format!("unknown record {line:?}"));
            }
        }
        let b = book.ok_or("no book record")?;
        b.validate()?;
        Ok(b)
    }
}

fn manifest_entry_paths(m: &crate::SnapshotManifest) -> impl Iterator<Item = &str> {
    m.files
        .iter()
        .map(|f| f.rel_path.as_str())
        .chain(m.symlinks.iter().map(|l| l.rel_path.as_str()))
        .chain(m.empty_dirs.iter().map(|d| d.as_str()))
}

/// Catalog pattern match: substring when the pattern holds no
/// wildcard, anchored glob (`*`/`?`) otherwise; both
/// case-insensitive. See `refresh_from_timeline`.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let path = path.to_lowercase();
    if !pattern.contains(['*', '?']) {
        return path.contains(&pattern);
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = path.chars().collect();
    // Classic two-pointer glob match with star backtracking;
    // pattern is bounded (200 chars) by query validation.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut star_ti) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            star_ti = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Strictly load every snapshot manifest under
/// `<job_dir>/snapshots/`, sorted by (created, id). A missing
/// snapshots directory is an empty vec (job never ran); a real
/// snapshot directory whose manifest is missing/malformed
/// refuses, so partial catalogs never present as exact counts.
/// Symlinked and dot-prefixed entries are skipped, matching
/// `list_snapshots` (a symlinked snapshot is never trusted).
pub fn load_job_manifests(job_dir: &Path) -> Result<Vec<crate::SnapshotManifest>, String> {
    let snapshots = job_dir.join("snapshots");
    let entries = match fs::read_dir(&snapshots) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "cannot search catalog: no readable snapshots directory {}: {e}",
                snapshots.display()
            ))
        }
    };
    let mut manifests = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot list snapshots: {e}"))?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let dir = entry.path();
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            _ => continue,
        }
        let text = crate::read_manifest_text(&dir)
            .map_err(|e| format!("cannot search catalog: snapshot {}: {e}", dir.display()))?;
        manifests.push(
            crate::SnapshotManifest::from_text(&text)
                .map_err(|e| format!("cannot search catalog: snapshot {}: {e}", dir.display()))?,
        );
    }
    manifests.sort_by(|a, b| {
        a.created_unix
            .cmp(&b.created_unix)
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
    });
    Ok(manifests)
}

/// One distinct (job, path, kind) match in a cross-job search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossJobHit {
    pub job_id: String,
    pub job_name: String,
    pub path: String,
    /// "file", "symlink" or "empty-dir".
    pub kind: &'static str,
    /// Newest snapshot of that job holding the match.
    pub newest_snapshot: String,
    /// True when the match is in the job's latest snapshot;
    /// false means it survives only in older snapshots
    /// (a deleted-file recovery candidate).
    pub in_latest: bool,
    /// Snapshots of that job holding the match.
    pub snapshots_holding: usize,
}

impl CrossJobHit {
    pub fn line(&self) -> String {
        format!(
            "{} ({}) {} [{}] newest {} in {} snapshot(s){}",
            self.job_id,
            self.job_name,
            self.path,
            self.kind,
            self.newest_snapshot,
            self.snapshots_holding,
            if self.in_latest {
                ""
            } else {
                "; deleted since, recoverable from older snapshot"
            }
        )
    }
}

/// Result of [`search_across_jobs`]: exact totals, bounded hits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossJobSearch {
    pub pattern: String,
    pub jobs_searched: usize,
    pub snapshots_searched: usize,
    /// Jobs with no snapshots yet, named (searched as empty).
    pub jobs_without_snapshots: Vec<String>,
    /// Distinct (job, path, kind) matches, exact.
    pub total_matches: usize,
    /// Matches present in their job's latest snapshot, exact.
    pub total_in_latest: usize,
    /// Matches surviving only in older snapshots, exact.
    pub total_deleted: usize,
    pub hits: Vec<CrossJobHit>,
    pub truncated: bool,
}

impl CrossJobSearch {
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Cross-job catalog search {:?}: {} match(es) ({} in latest snapshots, {} deleted since) across {} job(s), {} snapshot manifest(s){}.",
            self.pattern,
            self.total_matches,
            self.total_in_latest,
            self.total_deleted,
            self.jobs_searched,
            self.snapshots_searched,
            if self.truncated {
                format!("; showing first {}", self.hits.len())
            } else {
                String::new()
            }
        )];
        if !self.jobs_without_snapshots.is_empty() {
            lines.push(format!(
                "No snapshots yet (searched as empty): {}.",
                self.jobs_without_snapshots.join(", ")
            ));
        }
        lines.extend(self.hits.iter().map(|h| format!("  {}", h.line())));
        lines.push("Manifests only: no file bytes read and nothing restored.".into());
        lines
    }
}

pub const MAX_CROSS_JOB_LIMIT: usize = 1_000;
pub const MAX_CROSS_JOB_JOBS: usize = 1_000;

/// Search one pattern across every job's snapshot manifests
/// (Leap-47 cross-job completion; per-job refresh above only
/// ever counted one job, and its `jobs` scope could only say
/// 0/1). Pattern semantics match [`pattern_matches`]. Matches
/// are distinct (job, path, kind) across all snapshots, each
/// naming the newest snapshot holding it and whether it is
/// still in the job's latest snapshot. Exact totals with a
/// bounded hit list (`limit` 1..=1000, refused outside, never
/// clamped). Duplicate job ids, a manifest naming another job,
/// duplicate snapshot ids within a job, or any malformed
/// manifest refuse the whole search: a partial catalog must
/// never present as an exact cross-job answer. Jobs with no
/// snapshots are named and searched as empty.
pub fn search_across_jobs(
    jobs: &[crate::BackupJob],
    pattern: &str,
    limit: usize,
) -> Result<CrossJobSearch, String> {
    valid_text(pattern, "catalog pattern", 200)?;
    if limit == 0 || limit > MAX_CROSS_JOB_LIMIT {
        return Err(format!(
            "cross-job catalog limit {limit} refused (1..={MAX_CROSS_JOB_LIMIT})"
        ));
    }
    if jobs.len() > MAX_CROSS_JOB_JOBS {
        return Err(format!(
            "cross-job catalog search over {} jobs refused (max {MAX_CROSS_JOB_JOBS})",
            jobs.len()
        ));
    }
    let mut seen_jobs: Vec<&str> = Vec::new();
    for job in jobs {
        if seen_jobs.contains(&job.id.as_str()) {
            return Err(format!(
                "cross-job catalog search names job {:?} twice; refusing",
                job.id
            ));
        }
        seen_jobs.push(&job.id);
    }
    let mut all_hits: Vec<CrossJobHit> = Vec::new();
    let mut snapshots_searched = 0usize;
    let mut jobs_without_snapshots = Vec::new();
    for job in jobs {
        let manifests =
            load_job_manifests(&job.job_dir()).map_err(|e| format!("job {:?}: {e}", job.id))?;
        if manifests.is_empty() {
            jobs_without_snapshots.push(job.id.clone());
            continue;
        }
        let mut seen_snapshots: Vec<&str> = Vec::new();
        for manifest in &manifests {
            if manifest.job_id != job.id {
                return Err(format!(
                    "job {:?} holds snapshot {:?} naming job {:?}; refusing a spliced catalog",
                    job.id, manifest.snapshot_id, manifest.job_id
                ));
            }
            if seen_snapshots.contains(&manifest.snapshot_id.as_str()) {
                return Err(format!(
                    "job {:?} holds snapshot {:?} twice; refusing",
                    job.id, manifest.snapshot_id
                ));
            }
            seen_snapshots.push(&manifest.snapshot_id);
        }
        snapshots_searched += manifests.len();
        let latest_id = &manifests.last().expect("non-empty").snapshot_id;
        // Group by (path, kind), oldest first so the last write
        // is the newest snapshot holding the match.
        let mut grouped: Vec<CrossJobHit> = Vec::new();
        for manifest in &manifests {
            let entries = manifest
                .files
                .iter()
                .map(|f| (f.rel_path.as_str(), "file"))
                .chain(
                    manifest
                        .symlinks
                        .iter()
                        .map(|l| (l.rel_path.as_str(), "symlink")),
                )
                .chain(
                    manifest
                        .empty_dirs
                        .iter()
                        .map(|d| (d.as_str(), "empty-dir")),
                );
            for (path, kind) in entries {
                if !pattern_matches(pattern, path) {
                    continue;
                }
                match grouped
                    .iter_mut()
                    .find(|h| h.path == path && h.kind == kind)
                {
                    Some(hit) => {
                        hit.newest_snapshot = manifest.snapshot_id.clone();
                        hit.in_latest = &manifest.snapshot_id == latest_id;
                        hit.snapshots_holding += 1;
                    }
                    None => grouped.push(CrossJobHit {
                        job_id: job.id.clone(),
                        job_name: job.name.clone(),
                        path: path.to_string(),
                        kind,
                        newest_snapshot: manifest.snapshot_id.clone(),
                        in_latest: &manifest.snapshot_id == latest_id,
                        snapshots_holding: 1,
                    }),
                }
            }
        }
        all_hits.extend(grouped);
    }
    all_hits.sort_by(|a, b| {
        a.job_id
            .cmp(&b.job_id)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.kind.cmp(b.kind))
    });
    let total_matches = all_hits.len();
    let total_in_latest = all_hits.iter().filter(|h| h.in_latest).count();
    let truncated = total_matches > limit;
    all_hits.truncate(limit);
    Ok(CrossJobSearch {
        pattern: pattern.to_string(),
        jobs_searched: jobs.len(),
        snapshots_searched,
        jobs_without_snapshots,
        total_matches,
        total_in_latest,
        total_deleted: total_matches - total_in_latest,
        hits: all_hits,
        truncated,
    })
}

pub const FILE: &str = "catalog-search.txt";
pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}
pub fn load(dir: &Path) -> Result<Option<CatalogSearchBook>, String> {
    let p = path(dir);
    let m = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
    };
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(format!(
            "{} is not a regular non-symlink file; refusing",
            p.display()
        ));
    }
    let f = crate::open_regular_no_follow(&p).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > MAX_BYTES {
        return Err("file too large".into());
    }
    CatalogSearchBook::decode(&String::from_utf8(buf).map_err(|_| "not UTF-8".to_string())?)
        .map(Some)
}
pub fn save(dir: &Path, book: &CatalogSearchBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let p = path(dir);
    if let Ok(m) = fs::symlink_metadata(&p) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("refusing to overwrite non-regular file".into());
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static C: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".catalog_search.tmp-{}-{}",
        std::process::id(),
        C.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &p) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(p)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn demo_audit_plan_steps() {
        let mut b = CatalogSearchBook::demo();
        let f = b.findings().join("\n");
        assert!(f.contains("truncated: catalog query Everything"), "{f}");
        assert!(b.plan().len() > 2);
        let k = b.entries[0].name.clone();
        let st = b.entries[0].state.clone();
        b.apply_record(&format!("state:{k}:{st}")).unwrap();
        assert!(b.apply_record(&b.entries[0].spec()).is_err());
    }
    fn refresh_timeline() -> crate::Timeline {
        let file = |rel: &str| crate::FileEntry {
            rel_path: rel.into(),
            size: 1,
            modified_unix: 1,
            sha256_hex: "aa".into(),
            chunks: vec![],
            mode: None,
            hardlink_of: None,
        };
        let manifest =
            |id: &str, created: u64, files: Vec<crate::FileEntry>| crate::SnapshotManifest {
                version: 1,
                snapshot_id: id.into(),
                job_id: "nightly-docs".into(),
                job_name: "Nightly Docs".into(),
                created_unix: created,
                parent_id: None,
                parent_manifest_sha256: None,
                sources: vec![],
                empty_dirs: vec![],
                symlinks: vec![],
                dirs: vec![],
                files,
            };
        crate::Timeline::new(vec![
            manifest(
                "snap-old",
                100,
                vec![file("0-docs/Invoice-2026-a.pdf"), file("0-docs/notes.txt")],
            ),
            manifest(
                "snap-new",
                200,
                vec![
                    file("0-docs/Invoice-2026-a.pdf"),
                    file("0-docs/invoice-2026-b.PDF"),
                    file("0-docs/photo.png"),
                ],
            ),
        ])
        .unwrap()
    }

    #[test]
    fn refresh_derives_counts_from_real_manifests() {
        let mut b = CatalogSearchBook::parse_spec(
            "nightly-docs", "100",
            "Invoices|files|invoice-2026|42|snap-old|stale;Pdfs|files|*.pdf|9|snap-old|saved;History|snapshots|invoice-2026|1|snap-old|stale;Missing|files|zzz|3|snap-old|saved;Job|jobs|nightly|0|snap-old|empty",
        ).unwrap();
        let lines = b.refresh_from_timeline(&refresh_timeline()).unwrap();
        let got: Vec<(&str, u64, &str, &str)> = b
            .entries
            .iter()
            .map(|e| {
                (
                    e.name.as_str(),
                    e.matches,
                    e.snapshot.as_str(),
                    e.state.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("Invoices", 2, "snap-new", "saved"),
                ("Pdfs", 2, "snap-new", "saved"),
                ("History", 2, "snap-new", "saved"),
                ("Missing", 0, "snap-new", "empty"),
                ("Job", 1, "snap-new", "saved"),
            ]
        );
        assert!(lines.join("\n").contains("42 -> 2"), "{lines:?}");
        // Idempotent: refreshing again changes no counts.
        b.refresh_from_timeline(&refresh_timeline()).unwrap();
        assert_eq!(b.entries[0].matches, 2);
    }

    #[test]
    fn pattern_semantics_substring_vs_glob() {
        assert!(pattern_matches("invoice-2026", "0-docs/Invoice-2026-a.pdf"));
        assert!(pattern_matches("*", "anything/at/all"));
        assert!(pattern_matches("*.pdf", "0-docs/a.PDF"));
        assert!(!pattern_matches("*.pdf", "0-docs/a.pdf.bak"));
        assert!(pattern_matches("0-docs/?otes.txt", "0-docs/notes.txt"));
        assert!(!pattern_matches("0-docs/?otes.txt", "0-docs/notes.txt.bak"));
        assert!(!pattern_matches("zzz", "0-docs/notes.txt"));
    }

    #[test]
    fn refresh_from_job_dir_refuses_partial_catalog() {
        let dir =
            std::env::temp_dir().join(format!("crabby-catalog-refresh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let snap = dir.join("snapshots").join("snap-new");
        fs::create_dir_all(&snap).unwrap();
        let mut manifest = refresh_timeline().latest().clone();
        for f in &mut manifest.files {
            f.sha256_hex = "a".repeat(64);
        }
        fs::write(snap.join(crate::MANIFEST_NAME), manifest.to_text()).unwrap();
        let mut b = CatalogSearchBook::parse_spec(
            "nightly-docs",
            "100",
            "Invoices|files|invoice-2026|42|snap-old|stale",
        )
        .unwrap();
        b.refresh_from_job_dir(&dir).unwrap();
        assert_eq!(b.entries[0].matches, 2);
        assert_eq!(b.entries[0].snapshot, "snap-new");
        // A malformed second snapshot must refuse the whole
        // refresh and leave the book byte-identical, never
        // present a partial catalog as an exact count.
        let bad = dir.join("snapshots").join("snap-bad");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join(crate::MANIFEST_NAME), "not a manifest\n").unwrap();
        let before = b.clone();
        assert!(b.refresh_from_job_dir(&dir).is_err());
        assert_eq!(b, before);
        // No snapshots at all is an honest refusal too.
        let empty = dir.join("empty-job");
        fs::create_dir_all(&empty).unwrap();
        assert!(b.refresh_from_job_dir(&empty).is_err());
        assert_eq!(b, before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounds_refuse() {
        assert!(CatalogSearchBook::parse_spec("S", "0", "X|files|a|3|s|empty").is_err());
        assert!(CatalogSearchBook::parse_spec("password=x", "", "").is_err());
    }
    #[test]
    fn persistence_0600() {
        let b = CatalogSearchBook::demo();
        assert_eq!(CatalogSearchBook::decode(&b.encode()).unwrap(), b);
        assert!(CatalogSearchBook::decode("nope\n").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-catalog_search-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load(&dir).unwrap(), None);
        save(&dir, &b).unwrap();
        assert_eq!(load(&dir).unwrap(), Some(b));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path(&dir)).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let t = dir.join("else.txt");
            fs::write(&t, "x").unwrap();
            fs::remove_file(path(&dir)).unwrap();
            std::os::unix::fs::symlink(&t, path(&dir)).unwrap();
            assert!(load(&dir).is_err());
            assert!(save(&dir, &CatalogSearchBook::demo()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof148_catalog_spec_exact_no_trim_repair() {
        for bad in [
            " Invoices|files|invoice-2026|42|snap-21000|saved",
            "Invoices| files|invoice-2026|42|snap-21000|saved",
            "Invoices|files|invoice-2026| 42|snap-21000|saved",
            "Invoices|files|invoice-2026|42|snap-21000| saved",
        ] {
            assert!(CatalogQuery::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        // Stored entry records go through the same parser: a
        // padded field in the file must not repair into state.
        assert!(CatalogSearchBook::decode(
            "crabby-backup-catalog_search v1\nbook: nightly|100\nentry:  Invoices%7Cfiles%7Cinvoice-2026%7C42%7Csnap-21000%7Csaved\n"
        )
        .is_err());
        assert!(CatalogSearchBook::parse_spec(" nightly", "100", "").is_err());
        assert!(CatalogSearchBook::parse_spec("nightly", " 100", "").is_err());
        assert!(CatalogSearchBook::parse_spec(
            "nightly",
            "100",
            "Invoices|files|invoice-2026|42|snap-21000|saved;;Missing|files|zzz|0|snap-21000|empty"
        )
        .is_err());
        assert!(
            CatalogQuery::parse_spec("Invoices|files|invoice-2026|42|snap-21000|saved").is_ok()
        );
    }
    fn cross_job_fixture(tag: &str) -> (PathBuf, Vec<crate::BackupJob>) {
        let dir =
            std::env::temp_dir().join(format!("crabby-catalog-cross-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let docs_src = dir.join("docs-src");
        let pics_src = dir.join("pics-src");
        fs::create_dir_all(&docs_src).unwrap();
        fs::create_dir_all(&pics_src).unwrap();
        fs::write(docs_src.join("invoice-2026-a.pdf"), "a").unwrap();
        fs::write(docs_src.join("old-invoice.pdf"), "old").unwrap();
        fs::write(pics_src.join("invoice-scan.png"), "png").unwrap();
        let docs = crate::BackupJob::new("Docs", vec![docs_src.clone()], dir.join("dest-docs"));
        let pics = crate::BackupJob::new("Pics", vec![pics_src], dir.join("dest-pics"));
        let empty = crate::BackupJob::new(
            "Never Ran",
            vec![dir.join("nowhere")],
            dir.join("dest-empty"),
        );
        crate::run_backup(&docs, 1_700_000_000).unwrap();
        crate::run_backup(&pics, 1_700_000_000).unwrap();
        // Second docs snapshot without old-invoice.pdf: it
        // survives only in the older snapshot.
        fs::remove_file(docs_src.join("old-invoice.pdf")).unwrap();
        crate::run_backup(&docs, 1_700_100_000).unwrap();
        (dir, vec![docs, pics, empty])
    }

    #[test]
    fn cross_job_search_exact_totals_deleted_and_empty_job() {
        let (dir, jobs) = cross_job_fixture("exact");
        let got = search_across_jobs(&jobs, "invoice", 100).unwrap();
        assert_eq!(got.jobs_searched, 3);
        assert_eq!(got.snapshots_searched, 3);
        assert_eq!(got.jobs_without_snapshots, vec!["never-ran".to_string()]);
        assert_eq!(got.total_matches, 3);
        assert_eq!(got.total_in_latest, 2);
        assert_eq!(got.total_deleted, 1);
        assert!(!got.truncated);
        let deleted = got
            .hits
            .iter()
            .find(|h| h.path.ends_with("old-invoice.pdf"))
            .unwrap();
        assert_eq!(deleted.job_id, "docs");
        assert!(!deleted.in_latest);
        assert_eq!(deleted.snapshots_holding, 1);
        let kept = got
            .hits
            .iter()
            .find(|h| h.path.ends_with("invoice-2026-a.pdf"))
            .unwrap();
        assert!(kept.in_latest);
        assert_eq!(kept.snapshots_holding, 2);
        assert!(got.lines().join("\n").contains("deleted since"));
        // Glob semantics carry across jobs too.
        let pdfs = search_across_jobs(&jobs, "*.pdf", 100).unwrap();
        assert_eq!(pdfs.total_matches, 2);
        // Bounded hits, exact total.
        let bounded = search_across_jobs(&jobs, "invoice", 1).unwrap();
        assert_eq!(bounded.total_matches, 3);
        assert_eq!(bounded.hits.len(), 1);
        assert!(bounded.truncated);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_job_search_refuses_hostile_inputs() {
        let (dir, jobs) = cross_job_fixture("hostile");
        assert!(search_across_jobs(&jobs, "invoice", 0).is_err());
        assert!(search_across_jobs(&jobs, "invoice", MAX_CROSS_JOB_LIMIT + 1).is_err());
        assert!(search_across_jobs(&jobs, "  ", 10).is_err());
        assert!(search_across_jobs(&jobs, "a|b", 10).is_err());
        let mut dup = jobs.clone();
        dup.push(jobs[0].clone());
        assert!(search_across_jobs(&dup, "invoice", 10).is_err());
        // Malformed manifest in one job refuses the whole
        // search rather than undercounting that job.
        let bad = jobs[1].snapshots_dir().join("20990101-000000");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join(crate::MANIFEST_NAME), "not a manifest").unwrap();
        let err = search_across_jobs(&jobs, "invoice", 10).unwrap_err();
        assert!(err.contains("pics"), "{err}");
        fs::remove_dir_all(&bad).unwrap();
        // A manifest spliced from another job refuses too.
        let docs_latest = load_job_manifests(&jobs[0].job_dir())
            .unwrap()
            .pop()
            .unwrap();
        let spliced = jobs[1].snapshots_dir().join("20990102-000000");
        fs::create_dir_all(&spliced).unwrap();
        fs::write(spliced.join(crate::MANIFEST_NAME), docs_latest.to_text()).unwrap();
        let err = search_across_jobs(&jobs, "invoice", 10).unwrap_err();
        assert!(err.contains("spliced"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}

pub use load as load_catalog_search;
pub use path as catalog_search_path;
pub use save as save_catalog_search;
