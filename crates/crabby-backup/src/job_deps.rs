//! Backup job dependency / order graph (Leap-39): recorded
//! jobs with dependencies, exclusive groups and estimated
//! minutes, shared by the health dialog, the `--job-deps`
//! CLI and the `job_deps_order` / `job_deps_record` agent
//! verbs.
//!
//! Honest scope: the graph is what was recorded in this
//! model. Ordering is a plan (waves, critical path, blocked
//! jobs named); nothing is scheduled or run and the daemon
//! does not enforce these dependencies yet. Persistence is
//! strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const JOB_DEPS_FILE: &str = "job-deps.txt";
pub const MAX_JOB_DEPS_BYTES: usize = 256 * 1024;
pub const MAX_NODES: usize = 500;
pub const MAX_DEPS: usize = 64;
pub const MAX_MINUTES: u64 = 100_000;

fn valid_text(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("job deps {what} is empty or padded"));
    }
    if text.chars().count() > 120 {
        return Err(format!("job deps {what} over 120 chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("job deps {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "job deps {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobNode {
    pub name: String,
    pub depends_on: Vec<String>,
    pub group: String,
    pub est_minutes: u64,
    pub enabled: bool,
}

impl JobNode {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "job name")?;
        if !self.group.is_empty() {
            valid_text(&self.group, "exclusive group")?;
        }
        if self.est_minutes > MAX_MINUTES {
            return Err(format!(
                "job deps estimate for {:?} out of bounds; refusing",
                self.name
            ));
        }
        if self.depends_on.len() > MAX_DEPS {
            return Err(format!(
                "job {:?} names {} dependencies; refusing (max {MAX_DEPS})",
                self.name,
                self.depends_on.len()
            ));
        }
        let mut seen: Vec<String> = Vec::new();
        for dep in &self.depends_on {
            valid_text(dep, "dependency name")?;
            if dep.eq_ignore_ascii_case(&self.name) {
                return Err(format!("job {:?} depends on itself; refusing", self.name));
            }
            let key = dep.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "job {:?} repeats dependency {dep:?}; refusing",
                    self.name
                ));
            }
            seen.push(key);
        }
        Ok(())
    }
    /// Spec: `name:dep,dep:group:minutes:enabled`
    /// (deps and group may be empty).
    pub fn parse_spec(spec: &str) -> Result<JobNode, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() != 5 {
            return Err(format!(
                "job node spec {spec:?} wants name:deps:group:minutes:enabled"
            ));
        }
        // Exact grammar (proof153): no trim repair, empty dep
        // segments poison, and enabled is the writer/decode
        // yes|no only (on/off aliases dropped).
        let node = JobNode {
            name: parts[0].to_string(),
            depends_on: if parts[1].is_empty() {
                Vec::new()
            } else {
                parts[1].split(',').map(str::to_string).collect()
            },
            group: parts[2].to_string(),
            est_minutes: crate::parse_canonical_u64(parts[3])
                .ok_or_else(|| format!("job node spec {spec:?} has a bad minute estimate"))?,
            enabled: match parts[4] {
                "yes" => true,
                "no" => false,
                other => return Err(format!("job node enabled wants yes or no, got {other:?}")),
            },
        };
        node.validate()?;
        Ok(node)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: depends on [{}], group {}, ~{} min, {}",
            self.name,
            if self.depends_on.is_empty() {
                "nothing".to_string()
            } else {
                self.depends_on.join(", ")
            },
            if self.group.is_empty() {
                "none"
            } else {
                &self.group
            },
            self.est_minutes,
            if self.enabled { "enabled" } else { "disabled" }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobDepsBook {
    pub nodes: Vec<JobNode>,
}

impl JobDepsBook {
    /// Nodes spec: `name:deps:group:minutes:enabled;...`.
    pub fn parse_spec(spec: &str) -> Result<JobDepsBook, String> {
        if spec.is_empty() {
            return Err("job deps needs recorded jobs; refusing to invent a graph".into());
        }
        let mut book = JobDepsBook::default();
        for part in spec.split(';') {
            book.record(JobNode::parse_spec(part)?)?;
        }
        book.validate_graph()?;
        Ok(book)
    }

    pub fn get(&self, name: &str) -> Option<&JobNode> {
        self.nodes
            .iter()
            .find(|n| n.name.eq_ignore_ascii_case(name))
    }

    /// Record one node. Dependencies may name jobs recorded
    /// later (the order plan names unknown ones), but a
    /// cycle through recorded jobs refuses immediately.
    pub fn record(&mut self, node: JobNode) -> Result<String, String> {
        node.validate()?;
        if self.get(&node.name).is_some() {
            return Err(format!(
                "job {:?} is already in the dependency graph; refusing a duplicate",
                node.name
            ));
        }
        if self.nodes.len() >= MAX_NODES {
            return Err(format!("already {MAX_NODES} jobs in the graph; refusing"));
        }
        let line = node.line();
        self.nodes.push(node);
        if let Some(cycle) = self.find_cycle() {
            self.nodes.pop();
            return Err(format!(
                "dependency cycle {} ; refusing to record it",
                cycle.join(" -> ")
            ));
        }
        Ok(line)
    }

    /// Add one dependency edge to a recorded job
    /// (confirmation-gated by callers). Cycles, duplicates
    /// and unknown jobs refuse and change nothing.
    pub fn apply_link(&mut self, job: &str, dependency: &str) -> Result<Vec<String>, String> {
        valid_text(job, "job name")?;
        valid_text(dependency, "dependency name")?;
        if self.get(job).is_none() {
            return Err(format!(
                "job {job:?} is not in the dependency graph; refusing to guess it"
            ));
        }
        if self.get(dependency).is_none() {
            return Err(format!(
                "dependency {dependency:?} is not in the dependency graph; record it first"
            ));
        }
        if job.eq_ignore_ascii_case(dependency) {
            return Err(format!("job {job:?} cannot depend on itself; refusing"));
        }
        let node = self
            .nodes
            .iter_mut()
            .find(|n| n.name.eq_ignore_ascii_case(job))
            .expect("checked above");
        if node
            .depends_on
            .iter()
            .any(|d| d.eq_ignore_ascii_case(dependency))
        {
            return Err(format!(
                "job {job:?} already depends on {dependency:?}; refusing a duplicate edge"
            ));
        }
        if node.depends_on.len() >= MAX_DEPS {
            return Err(format!(
                "job {job:?} already names {MAX_DEPS} dependencies; refusing"
            ));
        }
        node.depends_on.push(dependency.to_string());
        if let Some(cycle) = self.find_cycle() {
            let node = self
                .nodes
                .iter_mut()
                .find(|n| n.name.eq_ignore_ascii_case(job))
                .expect("checked above");
            node.depends_on.pop();
            return Err(format!(
                "linking {job:?} after {dependency:?} closes the cycle {}; refusing, graph unchanged",
                cycle.join(" -> ")
            ));
        }
        Ok(vec![
            format!("Recorded: {job:?} now runs after {dependency:?} in this model."),
            self.summary(),
            "Plan only: nothing was scheduled or run and the daemon does not enforce this yet."
                .into(),
        ])
    }

    pub fn validate_graph(&self) -> Result<(), String> {
        for node in &self.nodes {
            node.validate()?;
            for dep in &node.depends_on {
                if self.get(dep).is_none() {
                    return Err(format!(
                        "job {:?} depends on {dep:?}, which is not recorded; refusing an incomplete graph",
                        node.name
                    ));
                }
            }
        }
        if let Some(cycle) = self.find_cycle() {
            return Err(format!("dependency cycle {}", cycle.join(" -> ")));
        }
        Ok(())
    }

    fn find_cycle(&self) -> Option<Vec<String>> {
        // Iterative DFS with an explicit path for the report.
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            Visiting,
            Done,
        }
        let mut marks: Vec<(String, Mark)> = Vec::new();
        let mark_of = |marks: &Vec<(String, Mark)>, name: &str| {
            marks
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, m)| *m)
        };
        for start in &self.nodes {
            if mark_of(&marks, &start.name) == Some(Mark::Done) {
                continue;
            }
            let mut stack: Vec<(String, usize)> = vec![(start.name.clone(), 0)];
            let mut path: Vec<String> = vec![start.name.clone()];
            marks.push((start.name.clone(), Mark::Visiting));
            while let Some((name, next)) = stack.last_mut() {
                let deps = self
                    .get(name)
                    .map(|n| n.depends_on.clone())
                    .unwrap_or_default();
                if *next < deps.len() {
                    let dep = deps[*next].clone();
                    *next += 1;
                    if self.get(&dep).is_none() {
                        continue;
                    }
                    match mark_of(&marks, &dep) {
                        Some(Mark::Visiting) => {
                            let mut cycle: Vec<String> = path
                                .iter()
                                .skip_while(|n| !n.eq_ignore_ascii_case(&dep))
                                .cloned()
                                .collect();
                            cycle.push(dep);
                            return Some(cycle);
                        }
                        Some(Mark::Done) => {}
                        None => {
                            marks.push((dep.clone(), Mark::Visiting));
                            path.push(dep.clone());
                            stack.push((dep, 0));
                        }
                    }
                } else {
                    let finished = name.clone();
                    if let Some(entry) = marks
                        .iter_mut()
                        .find(|(n, _)| n.eq_ignore_ascii_case(&finished))
                    {
                        entry.1 = Mark::Done;
                    }
                    stack.pop();
                    path.pop();
                }
            }
        }
        None
    }

    /// Order plan: waves of jobs whose dependencies are all
    /// in earlier waves, exclusive-group serialisation named,
    /// disabled/blocked jobs named, critical-path minutes.
    /// Refuses an incomplete or cyclic graph.
    pub fn order_plan(&self) -> Result<Vec<String>, String> {
        if self.nodes.is_empty() {
            return Err(
                "no jobs recorded in the dependency graph; refusing to invent an order".into(),
            );
        }
        self.validate_graph()?;
        let mut lines = vec![format!(
            "Backup job order plan: {} job(s) on recorded facts.",
            self.nodes.len()
        )];
        // Blocked: disabled, or depending (transitively) on a
        // disabled job.
        let mut blocked: Vec<String> = Vec::new();
        loop {
            let mut grew = false;
            for node in &self.nodes {
                if blocked.iter().any(|b| b.eq_ignore_ascii_case(&node.name)) {
                    continue;
                }
                let bad_dep = node.depends_on.iter().find(|dep| {
                    blocked.iter().any(|b| b.eq_ignore_ascii_case(dep))
                        || self.get(dep).is_some_and(|d| !d.enabled)
                });
                if !node.enabled || bad_dep.is_some() {
                    blocked.push(node.name.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        let runnable: Vec<&JobNode> = self
            .nodes
            .iter()
            .filter(|n| !blocked.iter().any(|b| b.eq_ignore_ascii_case(&n.name)))
            .collect();
        let mut placed: Vec<String> = Vec::new();
        let mut wave = 0usize;
        while placed.len() < runnable.len() {
            wave += 1;
            let ready: Vec<&JobNode> = runnable
                .iter()
                .filter(|n| !placed.iter().any(|p| p.eq_ignore_ascii_case(&n.name)))
                .filter(|n| {
                    n.depends_on
                        .iter()
                        .all(|d| placed.iter().any(|p| p.eq_ignore_ascii_case(d)))
                })
                .copied()
                .collect();
            if ready.is_empty() {
                return Err("dependency graph cannot be ordered; refusing".into());
            }
            let names: Vec<String> = ready
                .iter()
                .map(|n| {
                    if n.group.is_empty() {
                        n.name.clone()
                    } else {
                        format!("{} (group {})", n.name, n.group)
                    }
                })
                .collect();
            lines.push(format!("  wave {wave}: {}", names.join(", ")));
            // Exclusive groups inside one wave serialise.
            let mut groups: Vec<&str> = Vec::new();
            for node in &ready {
                if !node.group.is_empty() {
                    if groups.contains(&node.group.as_str()) {
                        lines.push(format!(
                            "    note: exclusive group {:?} has more than one job in wave {wave}; they serialise within the wave",
                            node.group
                        ));
                    } else {
                        groups.push(&node.group);
                    }
                }
            }
            for node in ready {
                placed.push(node.name.clone());
            }
        }
        // Critical path over runnable jobs (longest chain of
        // estimates ending at each job).
        let mut longest: Vec<(String, u64)> = Vec::new();
        for name in &placed {
            let node = self.get(name).expect("placed jobs are recorded");
            let base = node
                .depends_on
                .iter()
                .filter_map(|d| {
                    longest
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(d))
                        .map(|(_, v)| *v)
                })
                .max()
                .unwrap_or(0);
            longest.push((name.clone(), base + node.est_minutes));
        }
        let critical = longest.iter().map(|(_, v)| *v).max().unwrap_or(0);
        lines.push(format!(
            "Critical path estimate: ~{critical} min across {wave} wave(s) (recorded estimates only)."
        ));
        for name in &blocked {
            let node = self.get(name).expect("blocked jobs are recorded");
            if !node.enabled {
                lines.push(format!("  blocked: {name:?} is disabled"));
            } else {
                lines.push(format!(
                    "  blocked: {name:?} depends on a disabled or blocked job"
                ));
            }
        }
        lines.push(
            "Plan only: nothing was scheduled or run and the daemon does not enforce these dependencies yet."
                .into(),
        );
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "job deps: {} job(s), {} dependency edge(s), {} disabled",
            self.nodes.len(),
            self.nodes.iter().map(|n| n.depends_on.len()).sum::<usize>(),
            self.nodes.iter().filter(|n| !n.enabled).count()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.nodes.is_empty() {
            lines.push("No jobs recorded in the dependency graph yet.".into());
        }
        for node in self.nodes.iter().take(max) {
            lines.push(node.line());
        }
        match self.order_plan() {
            Ok(plan) => lines.extend(plan.into_iter().skip(1)),
            Err(e) => lines.push(format!("Order plan refused: {e}")),
        }
        lines
    }

    pub fn demo() -> JobDepsBook {
        JobDepsBook::parse_spec(
            "Documents::nightly:30:yes;Photos:Documents:nightly:45:yes;Archive:Photos::20:yes;Scratch::nightly:5:no;Report:Scratch::10:yes",
        )
        .expect("demo job deps are valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-job-deps v1\n");
        for node in &self.nodes {
            out.push_str(&format!(
                "job: {}|{}|{}|{}|{}\n",
                esc(&node.name),
                node.depends_on
                    .iter()
                    .map(|d| esc(d))
                    .collect::<Vec<_>>()
                    .join(","),
                esc(&node.group),
                node.est_minutes,
                if node.enabled { "yes" } else { "no" }
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<JobDepsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-job-deps v1") {
            return Err("job deps file has an unknown header".into());
        }
        let mut book = JobDepsBook::default();
        for line in lines {
            let Some(rest) = line.strip_prefix("job: ") else {
                return Err(format!("job deps file has an unknown record {line:?}"));
            };
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 5 {
                return Err(format!("job deps record {line:?} is malformed"));
            }
            let mut depends_on: Vec<String> = Vec::new();
            if !parts[1].is_empty() {
                for dep in parts[1].split(',') {
                    depends_on.push(unesc(dep)?);
                }
            }
            book.record(JobNode {
                name: unesc(parts[0])?,
                depends_on,
                group: unesc(parts[2])?,
                est_minutes: crate::parse_canonical(parts[3])
                    .ok_or_else(|| "job deps record has a bad minute estimate".to_string())?,
                enabled: match parts[4] {
                    "yes" => true,
                    "no" => false,
                    other => return Err(format!("job deps enabled flag {other:?} is malformed")),
                },
            })?;
        }
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%2C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of job_deps file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => return Err(format!("non-canonical escape {code:?} in job_deps file")),
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn job_deps_path(dir: &Path) -> PathBuf {
    dir.join(JOB_DEPS_FILE)
}

pub fn load_job_deps(dir: &Path) -> Result<Option<JobDepsBook>, String> {
    let path = job_deps_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "job deps {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_JOB_DEPS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_JOB_DEPS_BYTES {
        return Err(format!("job deps file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("job deps file {} is not UTF-8", path.display()))?;
    JobDepsBook::decode(&text).map(Some)
}

pub fn save_job_deps(dir: &Path, book: &JobDepsBook) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = job_deps_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "job deps {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".job-deps.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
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
    fn waves_critical_path_and_blocked_named() {
        let book = JobDepsBook::demo();
        let plan = book.order_plan().unwrap().join("\n");
        assert!(plan.contains("wave 1: Documents (group nightly)"), "{plan}");
        assert!(plan.contains("wave 2: Photos (group nightly)"), "{plan}");
        assert!(plan.contains("wave 3: Archive"), "{plan}");
        assert!(plan.contains("Critical path estimate: ~95 min"), "{plan}");
        assert!(plan.contains("blocked: \"Scratch\" is disabled"), "{plan}");
        assert!(
            plan.contains("blocked: \"Report\" depends on a disabled"),
            "{plan}"
        );
        assert!(plan.contains("Plan only"), "{plan}");
    }

    #[test]
    fn cycles_unknown_and_duplicate_edges_refuse() {
        let mut book = JobDepsBook::parse_spec("A::g:1:yes;B:A:g:1:yes").unwrap();
        assert!(book.apply_link("A", "B").is_err(), "cycle refuses");
        assert!(
            book.get("A").unwrap().depends_on.is_empty(),
            "graph unchanged"
        );
        assert!(book.apply_link("B", "A").is_err(), "duplicate edge");
        assert!(book.apply_link("A", "missing").is_err());
        assert!(
            JobDepsBook::parse_spec("A:B:g:1:yes").is_err(),
            "unknown dep"
        );
        assert!(JobNode::parse_spec("A:A:g:1:yes").is_err(), "self dep");
        assert!(book
            .record(JobNode::parse_spec("a::g:1:yes").unwrap())
            .is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = JobDepsBook::demo();
        assert_eq!(JobDepsBook::decode(&book.encode()).unwrap(), book);
        assert!(JobDepsBook::decode("nope\n").is_err());
        assert!(JobDepsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-job-deps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_job_deps(&dir).unwrap(), None);
        save_job_deps(&dir, &book).unwrap();
        assert_eq!(load_job_deps(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(job_deps_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(job_deps_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, job_deps_path(&dir)).unwrap();
            assert!(load_job_deps(&dir).is_err());
            assert!(save_job_deps(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_job_deps_spec_exact_no_trim_or_alias() {
        for bad in [
            " Documents::nightly:30:yes",
            "Documents: Photos:nightly:30:yes",
            "Documents:Photos,,Archive:nightly:30:yes",
            "Documents::nightly: 30:yes",
            "Documents::nightly:30: yes",
            // Writer/decode grammar is yes|no; on/off are aliases.
            "Documents::nightly:30:on",
            "Documents::nightly:30:off",
        ] {
            assert!(JobNode::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(JobDepsBook::parse_spec("A::g:1:yes;;B::g:1:yes").is_err());
        assert!(JobDepsBook::parse_spec("A::g:1:yes; B::g:1:yes").is_err());
        assert!(JobDepsBook::parse_spec(" A::g:1:yes").is_err());
        assert!(JobNode::parse_spec("Documents::nightly:30:yes").is_ok());
    }
}
