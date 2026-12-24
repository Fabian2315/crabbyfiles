//! Event analytics + Crabby app-log discovery: provider rollups,
//! time-bucket histograms, sortable event order, consecutive-duplicate
//! collapsing, and finding Crabby's own log files when they exist
//! (honest "none found" source when they do not). Pure std, read-only.

use crate::{Event, Level, Source, SourceKind};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Directories Crabby apps may log to, in priority order. Pure
/// function of (home, xdg_state) so it is fixture-testable.
pub fn crabby_log_dirs(home: Option<&Path>, xdg_state: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(x) = xdg_state {
        out.push(x.join("crabby"));
        out.push(x.join("crabbyfiles"));
    }
    if let Some(h) = home {
        out.push(h.join(".local/state/crabby"));
        out.push(h.join(".local/state/crabbyfiles"));
        out.push(h.join(".crabby/logs"));
        out.push(h.join(".config/crabby/logs"));
    }
    out.push(PathBuf::from("/var/log/crabby"));
    out.dedup();
    out
}

/// Discover Crabby log files under `dirs` (`.log`/`.txt`, readable).
/// Returns one source per file; empty when none exist — the caller
/// adds the honest unavailable placeholder (see `crabby_sources`).
pub fn discover_crabby_logs_in(dirs: &[PathBuf]) -> Vec<Source> {
    let mut files: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let path = e.path();
                let name = e.file_name().to_string_lossy().to_lowercase();
                if (name.ends_with(".log") || name.ends_with(".txt"))
                    && e.file_type().map(|t| t.is_file()).unwrap_or(false)
                {
                    files.push(path);
                }
            }
        }
    }
    files.sort();
    files.dedup();
    files
        .into_iter()
        .take(20)
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut s = Source {
                id: format!("crabby:{}", path.display()),
                label: format!("Crabby · {name}"),
                kind: SourceKind::CrabbyLog,
                detail: path.display().to_string(),
                available: true,
                note: String::new(),
            };
            if std::fs::File::open(&path).is_err() {
                s.available = false;
                s.note = "not readable by this user".into();
            }
            s
        })
        .collect()
}

/// Crabby sources for this machine: real files when present, else a
/// single unavailable entry naming where we looked (honest empty
/// state instead of silently omitting Crabby logs).
pub fn crabby_sources() -> Vec<Source> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let dirs = crabby_log_dirs(home.as_deref(), xdg.as_deref());
    let found = discover_crabby_logs_in(&dirs);
    if !found.is_empty() {
        return found;
    }
    vec![Source {
        id: "crabby:none".into(),
        label: "Crabby logs".into(),
        kind: SourceKind::CrabbyLog,
        detail: "none found".into(),
        available: false,
        note: format!(
            "looked in {}",
            dirs.iter()
                .take(3)
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }]
}

// ---------- rollups ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProviderStat {
    pub provider: String,
    pub total: usize,
    pub errors: usize, // Error + Critical
    pub warnings: usize,
}
/// Per-provider counts, busiest first (errors break ties).
pub fn provider_rollup(events: &[Event]) -> Vec<ProviderStat> {
    let mut map: HashMap<String, ProviderStat> = HashMap::new();
    for e in events {
        let key = if e.provider.is_empty() {
            "(unknown)".to_string()
        } else {
            e.provider.clone()
        };
        let s = map.entry(key.clone()).or_insert_with(|| ProviderStat {
            provider: key,
            ..Default::default()
        });
        s.total += 1;
        match e.level {
            Level::Error | Level::Critical => s.errors += 1,
            Level::Warn => s.warnings += 1,
            _ => {}
        }
    }
    let mut out: Vec<_> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.total
            .cmp(&a.total)
            .then_with(|| b.errors.cmp(&a.errors))
            .then_with(|| a.provider.cmp(&b.provider))
    });
    out
}

/// Histogram of events over time: `buckets` equal slices between the
/// oldest and newest sort_key. All-zero when there is nothing (or a
/// single instant) to plot — the UI labels that honestly.
pub fn time_histogram(events: &[Event], buckets: usize) -> Vec<usize> {
    let buckets = buckets.max(1);
    let mut out = vec![0usize; buckets];
    if events.is_empty() {
        return out;
    }
    let lo = events.iter().map(|e| e.sort_key).min().unwrap_or(0);
    let hi = events.iter().map(|e| e.sort_key).max().unwrap_or(0);
    if hi <= lo {
        out[buckets - 1] = events.len();
        return out;
    }
    let span = (hi - lo) as f64;
    for e in events {
        let i = (((e.sort_key - lo) as f64 / span) * buckets as f64) as usize;
        out[i.min(buckets - 1)] += 1;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventSort {
    Newest,
    Oldest,
    Severity,
    Provider,
}
impl EventSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::Newest => "Newest first",
            Self::Oldest => "Oldest first",
            Self::Severity => "Severity",
            Self::Provider => "Provider",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        // Exact writer label only (proof168): saved-views files
        // carry label(); aliases/casing are not that shape.
        match s {
            "Newest first" => Some(Self::Newest),
            "Oldest first" => Some(Self::Oldest),
            "Severity" => Some(Self::Severity),
            "Provider" => Some(Self::Provider),
            _ => None,
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Newest => Self::Severity,
            Self::Severity => Self::Provider,
            Self::Provider => Self::Oldest,
            Self::Oldest => Self::Newest,
        }
    }
}
pub fn sort_events(events: &mut [&Event], key: EventSort) {
    events.sort_by(|a, b| match key {
        EventSort::Newest => b.sort_key.cmp(&a.sort_key).then_with(|| b.id.cmp(&a.id)),
        EventSort::Oldest => a.sort_key.cmp(&b.sort_key).then_with(|| a.id.cmp(&b.id)),
        EventSort::Severity => b
            .level
            .cmp(&a.level)
            .then_with(|| b.sort_key.cmp(&a.sort_key))
            .then_with(|| b.id.cmp(&a.id)),
        EventSort::Provider => a
            .provider
            .to_lowercase()
            .cmp(&b.provider.to_lowercase())
            .then_with(|| b.sort_key.cmp(&a.sort_key)),
    });
}

/// Collapse runs of identical (level, provider, message) events —
/// journal spam (repeated service restarts) becomes one row with a
/// repeat count. Input order preserved.
pub fn collapse_consecutive<'a>(events: &[&'a Event]) -> Vec<(&'a Event, usize)> {
    let mut out: Vec<(&Event, usize)> = Vec::new();
    for e in events {
        if let Some((last, n)) = out.last_mut() {
            if last.level == e.level && last.provider == e.provider && last.message == e.message {
                *n += 1;
                continue;
            }
        }
        out.push((e, 1));
    }
    out
}

/// One-line triage summary for the analytics strip / `--once`.
pub fn summary_line(events: &[Event]) -> String {
    if events.is_empty() {
        return "no events loaded".into();
    }
    let counts = crate::level_counts(events);
    let get = |l: Level| {
        counts
            .iter()
            .find(|(k, _)| *k == l)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    };
    let top = provider_rollup(events)
        .into_iter()
        .next()
        .map(|p| format!(" · top provider {} ({})", p.provider, p.total))
        .unwrap_or_default();
    format!(
        "{} events · {} critical · {} errors · {} warnings{}",
        events.len(),
        get(Level::Critical),
        get(Level::Error),
        get(Level::Warn),
        top
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ev(id: u64, key: i64, level: Level, provider: &str, msg: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: key,
            level,
            source: "t".into(),
            provider: provider.into(),
            pid: None,
            message: msg.into(),
            raw: msg.into(),
        }
    }
    #[test]
    fn crabby_dirs_priority_and_dedup() {
        let dirs = crabby_log_dirs(
            Some(Path::new("/home/u")),
            Some(Path::new("/home/u/.local/state")),
        );
        assert_eq!(dirs[0], PathBuf::from("/home/u/.local/state/crabby"));
        assert!(dirs.iter().any(|d| d == Path::new("/var/log/crabby")));
        assert_eq!(
            crabby_log_dirs(None, None),
            [PathBuf::from("/var/log/crabby")]
        );
    }
    #[test]
    fn discover_crabby_logs_finds_only_log_files() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("shell.log"), "hello\n").unwrap();
        std::fs::write(dir.join("notes.md"), "nope\n").unwrap();
        let found = discover_crabby_logs_in(&[dir.clone()]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, SourceKind::CrabbyLog);
        assert!(found[0].id.starts_with("crabby:"));
        assert!(discover_crabby_logs_in(&[dir.join("missing")]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn provider_rollup_counts_severity() {
        let evs = vec![
            ev(1, 1, Level::Error, "sshd", "a"),
            ev(2, 2, Level::Warn, "sshd", "b"),
            ev(3, 3, Level::Info, "cron", "c"),
            ev(4, 4, Level::Critical, "", "d"),
        ];
        let r = provider_rollup(&evs);
        assert_eq!(r[0].provider, "sshd");
        assert_eq!((r[0].total, r[0].errors, r[0].warnings), (2, 1, 1));
        assert!(r.iter().any(|p| p.provider == "(unknown)"));
    }
    #[test]
    fn histogram_buckets_span() {
        let evs: Vec<Event> = (0..10)
            .map(|i| ev(i, i as i64 * 10, Level::Info, "p", "m"))
            .collect();
        let h = time_histogram(&evs, 5);
        assert_eq!(h.iter().sum::<usize>(), 10);
        assert_eq!(h, [2, 2, 2, 2, 2]);
        assert_eq!(time_histogram(&[], 4), [0, 0, 0, 0]);
        assert_eq!(time_histogram(&evs[..1], 4), [0, 0, 0, 1]);
    }
    #[test]
    fn sort_orders() {
        let evs = vec![
            ev(1, 10, Level::Info, "zeta", "a"),
            ev(2, 30, Level::Error, "alpha", "b"),
            ev(3, 20, Level::Critical, "alpha", "c"),
        ];
        let mut refs: Vec<&Event> = evs.iter().collect();
        sort_events(&mut refs, EventSort::Newest);
        assert_eq!(refs[0].id, 2);
        sort_events(&mut refs, EventSort::Severity);
        assert_eq!(refs[0].id, 3);
        sort_events(&mut refs, EventSort::Provider);
        assert_eq!(refs[0].provider, "alpha");
        assert_eq!(EventSort::Newest.next(), EventSort::Severity);
    }
    #[test]
    fn collapse_repeats() {
        let evs = vec![
            ev(1, 1, Level::Error, "svc", "boom"),
            ev(2, 2, Level::Error, "svc", "boom"),
            ev(3, 3, Level::Info, "svc", "ok"),
            ev(4, 4, Level::Error, "svc", "boom"),
        ];
        let refs: Vec<&Event> = evs.iter().collect();
        let c = collapse_consecutive(&refs);
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].1, 2);
    }
    #[test]
    fn summary_line_honest_empty() {
        assert_eq!(summary_line(&[]), "no events loaded");
        let s = summary_line(&[ev(1, 1, Level::Error, "sshd", "x")]);
        assert!(s.contains("1 events") && s.contains("sshd"), "{s}");
    }
}
