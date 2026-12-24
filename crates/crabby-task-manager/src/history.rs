//! Usage history (Leap-3): persisted per-app resource usage
//! over time — the "App history" surface. The GUI records one
//! aggregate per refresh while it runs; nothing records while
//! the app is closed, and gaps are counted, never interpolated.
//!
//! Honesty rules:
//! - CPU seconds are credited from the measured per-core CPU%
//!   over the real sample interval, capped per sample
//!   ([`MAX_CREDIT_SECS`]) so a long pause/sleep cannot credit
//!   hours at the last measured rate; the excess is a counted
//!   gap, not usage.
//! - Apps are grouped by process *name* (pids are reused; a
//!   name may cover several processes — the peak instance count
//!   is kept so that is visible, not hidden).
//! - I/O totals are deltas of the per-process cumulative
//!   counters between consecutive samples of the same pid.
//!   A pid whose counters are unreadable contributes nothing
//!   and the app's I/O is marked partial (`io_partial`), never
//!   silently presented as complete; counter resets (pid
//!   reuse) contribute nothing for that interval.
//! - Only process names are stored — never command lines,
//!   users, or pids — so the history file is not an argv log.
//! - Storage is bounded ([`MAX_HISTORY_APPS`],
//!   [`MAX_HISTORY_POINTS`], [`MAX_HISTORY_BYTES`]); pruning
//!   drops the smallest CPU consumers first and is counted.

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::{human_cpu_time, human_kb, ProcRow};

pub const MAX_HISTORY_APPS: usize = 512;
pub const MAX_HISTORY_POINTS: usize = 3600;
pub const MAX_HISTORY_BYTES: u64 = 2 * 1024 * 1024;
/// Longest interval credited at the measured rate in one
/// sample. Beyond this the excess counts as a gap.
pub const MAX_CREDIT_SECS: f64 = 60.0;
/// Intervals longer than this count as a recording gap.
pub const GAP_SECS: f64 = 15.0;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppUsage {
    pub name: String,
    /// Samples in which at least one process of this name ran.
    pub samples: u64,
    /// Credited CPU seconds (100% of one core for 1s = 1.0).
    pub cpu_secs: f64,
    /// Peak summed CPU% (per-core scale) in one sample.
    pub peak_cpu_pct: f32,
    /// Peak summed RSS across same-named processes.
    pub peak_rss_kb: u64,
    /// Summed RSS at the most recent sample it appeared in.
    pub last_rss_kb: u64,
    /// Most same-named processes seen in one sample.
    pub peak_instances: u32,
    /// Storage bytes read/written, summed from per-pid deltas.
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    /// True when some sample had unreadable I/O counters, so
    /// the I/O totals understate the truth by an unknown amount.
    pub io_partial: bool,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
}

impl AppUsage {
    /// Mean CPU% (per-core scale) over credited samples is not
    /// stored; this is CPU seconds per recorded sample-second
    /// of presence, i.e. average cores busy while present,
    /// approximated from samples (interval varies 1/2/5s).
    pub fn cpu_share_pct(&self, total_cpu_secs: f64) -> f64 {
        if total_cpu_secs.is_finite() && total_cpu_secs > 0.0 && self.cpu_secs.is_finite() {
            (self.cpu_secs.max(0.0) / total_cpu_secs * 100.0).min(100.0)
        } else {
            0.0
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SystemPoint {
    pub at_unix: i64,
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub load1: f32,
    pub processes: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UsageHistory {
    pub apps: BTreeMap<String, AppUsage>,
    pub points: VecDeque<SystemPoint>,
    pub total_samples: u64,
    pub gap_count: u64,
    pub gap_secs: f64,
    pub pruned_apps: u64,
    /// Records this build does not recognise (a newer
    /// version's), preserved verbatim on save so a downgrade
    /// round-trip cannot silently delete them. Bounded on
    /// parse; excess is a parse error, never a silent drop.
    pub unknown_lines: Vec<String>,
    /// Transient per-pid I/O baselines; never persisted.
    io_baseline: HashMap<u32, (Option<u64>, Option<u64>)>,
}

impl UsageHistory {
    pub fn is_empty(&self) -> bool {
        self.total_samples == 0 && self.apps.is_empty()
    }

    pub fn total_cpu_secs(&self) -> f64 {
        // Finite-only saturating sum: an injected/corrupt
        // non-finite app value must not poison every label.
        self.apps
            .values()
            .map(|a| a.cpu_secs)
            .filter(|v| v.is_finite() && *v > 0.0)
            .fold(0.0f64, |acc, v| (acc + v).min(1e15))
    }

    /// Wall-clock time covered by the retained points: latest
    /// minus earliest timestamp. Points stay in arrival order,
    /// and a wall-clock step backwards can put the earliest
    /// sample anywhere in the ring, so the ends are not enough.
    /// Computed over the stored points (bounded by
    /// `MAX_HISTORY_POINTS`) rather than tracked incrementally:
    /// evicting the current minimum or maximum would need this
    /// same scan, and `points` is public, so a cached bound
    /// could go stale.
    pub fn span_secs(&self) -> i64 {
        let mut times = self.points.iter().map(|p| p.at_unix);
        let Some(first) = times.next() else {
            return 0;
        };
        let (lo, hi) = times.fold((first, first), |(lo, hi), t| (lo.min(t), hi.max(t)));
        hi.saturating_sub(lo)
    }

    /// Record one refresh. `dt_secs` is the real interval the
    /// rows' CPU% was measured over. Returns false (records
    /// nothing) for a non-finite/non-positive interval or an
    /// empty row set from a failed sampler — an unavailable
    /// sampler must not write a fake idle sample.
    pub fn ingest(
        &mut self,
        rows: &[ProcRow],
        cpu_pct: f32,
        mem_pct: f32,
        load1: f32,
        at_unix: i64,
        dt_secs: f64,
    ) -> bool {
        if rows.is_empty() || !dt_secs.is_finite() || dt_secs <= 0.0 {
            return false;
        }
        if dt_secs > GAP_SECS {
            self.gap_count = self.gap_count.saturating_add(1);
            self.gap_secs = (self.gap_secs + dt_secs - MAX_CREDIT_SECS.min(dt_secs)).min(1e12);
        }
        let credit = dt_secs.min(MAX_CREDIT_SECS);
        // Aggregate this sample by name first.
        struct Agg {
            cpu_pct: f32,
            rss_kb: u64,
            instances: u32,
            io_read: u64,
            io_write: u64,
            io_partial: bool,
        }
        let mut agg: HashMap<String, Agg> = HashMap::new();
        let mut seen_pids = std::collections::HashSet::new();
        // The sampler caps rows; an injected unbounded slice
        // must not make aggregation (or the stored name set)
        // unbounded either.
        for row in rows.iter().take(crate::bounded::MAX_PROCESSES) {
            let p = &row.proc;
            seen_pids.insert(p.pid);
            // Stored names are bounded like sampler names, so
            // history can never serialise past its byte cap on
            // one hostile name; grouping is by the bounded form.
            let e = agg
                .entry(crate::bounded::truncate_chars(
                    &p.name,
                    crate::bounded::MAX_NAME_CHARS,
                ))
                .or_insert(Agg {
                    cpu_pct: 0.0,
                    rss_kb: 0,
                    instances: 0,
                    io_read: 0,
                    io_write: 0,
                    io_partial: false,
                });
            // Non-finite/huge per-row CPU cannot credit
            // infinite seconds: clamp to a per-core-scale cap
            // far above any real core count.
            e.cpu_pct = (e.cpu_pct
                + if row.cpu_pct.is_finite() {
                    row.cpu_pct.clamp(0.0, 100_000.0)
                } else {
                    0.0
                })
            .min(1_000_000.0);
            e.rss_kb = e.rss_kb.saturating_add(p.rss_kb);
            e.instances = e.instances.saturating_add(1);
            match (
                self.io_baseline.get(&p.pid),
                p.io_read_bytes,
                p.io_write_bytes,
            ) {
                (Some(&(Some(pr), Some(pw))), Some(r), Some(w)) => {
                    // Reset/reuse: counters going backwards
                    // contribute nothing this interval.
                    e.io_read = e.io_read.saturating_add(r.saturating_sub(pr));
                    e.io_write = e.io_write.saturating_add(w.saturating_sub(pw));
                }
                _ => {
                    if p.io_read_bytes.is_none() || p.io_write_bytes.is_none() {
                        e.io_partial = true;
                    }
                }
            }
            self.io_baseline
                .insert(p.pid, (p.io_read_bytes, p.io_write_bytes));
        }
        // Baselines for exited pids are dropped so a reused
        // pid starts fresh instead of delta-ing a stranger.
        self.io_baseline.retain(|pid, _| seen_pids.contains(pid));
        for (name, a) in agg {
            let e = self.apps.entry(name.clone()).or_insert_with(|| AppUsage {
                name: name.clone(),
                first_seen_unix: at_unix,
                last_seen_unix: at_unix,
                ..Default::default()
            });
            e.samples = e.samples.saturating_add(1);
            e.cpu_secs = (e.cpu_secs.max(0.0) + a.cpu_pct as f64 / 100.0 * credit).min(1e15);
            e.peak_cpu_pct = if e.peak_cpu_pct.is_finite() {
                e.peak_cpu_pct.max(a.cpu_pct)
            } else {
                a.cpu_pct
            };
            e.peak_rss_kb = e.peak_rss_kb.max(a.rss_kb);
            e.last_rss_kb = a.rss_kb;
            e.peak_instances = e.peak_instances.max(a.instances);
            e.io_read_bytes = e.io_read_bytes.saturating_add(a.io_read);
            e.io_write_bytes = e.io_write_bytes.saturating_add(a.io_write);
            e.io_partial |= a.io_partial;
            if e.first_seen_unix == 0 {
                e.first_seen_unix = at_unix;
            }
            e.last_seen_unix = at_unix;
        }
        self.prune();
        self.points.push_back(SystemPoint {
            at_unix,
            cpu_pct: if cpu_pct.is_finite() {
                cpu_pct.clamp(0.0, 100.0)
            } else {
                0.0
            },
            mem_pct: if mem_pct.is_finite() {
                mem_pct.clamp(0.0, 100.0)
            } else {
                0.0
            },
            load1: if load1.is_finite() {
                load1.clamp(0.0, 100_000.0)
            } else {
                0.0
            },
            processes: rows.len().min(u32::MAX as usize) as u32,
        });
        while self.points.len() > MAX_HISTORY_POINTS {
            self.points.pop_front();
        }
        self.total_samples = self.total_samples.saturating_add(1);
        true
    }

    fn prune(&mut self) {
        while self.apps.len() > MAX_HISTORY_APPS {
            let victim = self
                .apps
                .values()
                .min_by(|a, b| {
                    a.cpu_secs
                        .partial_cmp(&b.cpu_secs)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then(a.last_seen_unix.cmp(&b.last_seen_unix))
                })
                .map(|a| a.name.clone());
            match victim {
                Some(name) => {
                    self.apps.remove(&name);
                    self.pruned_apps = self.pruned_apps.saturating_add(1);
                }
                None => break,
            }
        }
    }

    /// Top consumers by credited CPU seconds, optionally
    /// filtered by a case-insensitive name substring.
    pub fn top(&self, query: &str, limit: usize) -> Vec<AppUsage> {
        let q = crate::bounded::truncate_chars(query.trim(), crate::bounded::MAX_NAME_CHARS)
            .to_lowercase();
        let mut v: Vec<AppUsage> = self
            .apps
            .values()
            .filter(|a| q.is_empty() || a.name.to_lowercase().contains(&q))
            .cloned()
            .collect();
        v.sort_by(|a, b| {
            b.cpu_secs
                .partial_cmp(&a.cpu_secs)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(b.peak_rss_kb.cmp(&a.peak_rss_kb))
                .then(a.name.cmp(&b.name))
        });
        v.truncate(limit);
        v
    }

    pub fn clear(&mut self) {
        *self = UsageHistory::default();
    }

    pub fn summary_label(&self) -> String {
        if self.is_empty() {
            return "No usage recorded yet — recording runs while this app is open".into();
        }
        let mut s = format!(
            "{} samples · {} apps · {} CPU credited",
            self.total_samples,
            self.apps.len(),
            human_cpu_time(self.total_cpu_secs())
        );
        if self.gap_count > 0 {
            s.push_str(&format!(
                " · {} recording gap{} (not interpolated)",
                self.gap_count,
                if self.gap_count == 1 { "" } else { "s" }
            ));
        }
        if self.pruned_apps > 0 {
            s.push_str(&format!(" · {} smallest apps pruned", self.pruned_apps));
        }
        s
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-tm-history\t1\n");
        out.push_str(&format!(
            "meta\t{}\t{}\t{:.3}\t{}\n",
            self.total_samples, self.gap_count, self.gap_secs, self.pruned_apps
        ));
        for a in self.apps.values() {
            out.push_str(&format!(
                "app\t{}\t{}\t{:.4}\t{:.2}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                escape(&a.name),
                a.samples,
                a.cpu_secs,
                a.peak_cpu_pct,
                a.peak_rss_kb,
                a.last_rss_kb,
                a.peak_instances,
                a.io_read_bytes,
                a.io_write_bytes,
                u8::from(a.io_partial),
                a.first_seen_unix,
                a.last_seen_unix,
            ));
        }
        for p in &self.points {
            out.push_str(&format!(
                "point\t{}\t{:.2}\t{:.2}\t{:.3}\t{}\n",
                p.at_unix, p.cpu_pct, p.mem_pct, p.load1, p.processes
            ));
        }
        for line in &self.unknown_lines {
            if !line.contains(['\n', '\r']) {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }

    /// Strict parse (Leap-5): a known record that is
    /// malformed — wrong field count, unparseable or
    /// non-finite/out-of-range number, duplicate app/meta,
    /// over the app/point/line caps — is an error, never a
    /// silently skipped/zeroed record. Loading a partially
    /// corrupt file as if it were whole and then saving over
    /// it would destroy the very data the no-clobber rule
    /// protects. Unknown records (a newer version's) are
    /// preserved verbatim in `unknown_lines`, bounded; a
    /// missing/wrong header or missing meta is an error so a
    /// foreign/truncated file never loads as empty history.
    pub fn parse(text: &str) -> Result<UsageHistory, String> {
        fn bad(what: &str) -> String {
            format!("corrupt crabby-tm-history v1 file: {what}")
        }
        fn num<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, String> {
            s.parse().map_err(|_| bad(what))
        }
        fn finite(s: &str, hi: f64, what: &str) -> Result<f64, String> {
            let v: f64 = num(s, what)?;
            if v.is_finite() && (0.0..=hi).contains(&v) {
                Ok(v)
            } else {
                Err(bad(what))
            }
        }
        let mut lines = text.lines();
        match lines.next() {
            Some(h) if h == "crabby-tm-history\t1" => {}
            _ => return Err("not a crabby-tm-history v1 file".into()),
        }
        let mut h = UsageHistory::default();
        let mut saw_meta = false;
        // Bounded work even for a cap-sized hostile file:
        // real history is <=512 apps + <=3600 points + meta.
        let mut count = 0usize;
        for line in lines {
            count += 1;
            if count > 8_192 {
                return Err(bad("too many records"));
            }
            if line.is_empty() {
                return Err(bad("blank record"));
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f.first().copied() {
                Some("meta") => {
                    if saw_meta || f.len() != 5 {
                        return Err(bad("duplicate or malformed meta record"));
                    }
                    saw_meta = true;
                    h.total_samples = num(f[1], "meta total_samples")?;
                    h.gap_count = num(f[2], "meta gap_count")?;
                    h.gap_secs = finite(f[3], 1e12, "meta gap_secs")?;
                    h.pruned_apps = num(f[4], "meta pruned_apps")?;
                }
                Some("app") => {
                    if f.len() != 13 {
                        return Err(bad("malformed app record"));
                    }
                    if h.apps.len() >= MAX_HISTORY_APPS {
                        return Err(bad("too many app records"));
                    }
                    let name = unescape(f[1]);
                    if name.is_empty() || name.chars().count() > 256 {
                        return Err(bad("app name empty or over cap"));
                    }
                    if h.apps.contains_key(&name) {
                        return Err(bad("duplicate app record"));
                    }
                    let io_partial = match f[10] {
                        "0" => false,
                        "1" => true,
                        _ => return Err(bad("app io_partial not 0/1")),
                    };
                    h.apps.insert(
                        name.clone(),
                        AppUsage {
                            name,
                            samples: num(f[2], "app samples")?,
                            cpu_secs: finite(f[3], 1e15, "app cpu_secs")?,
                            peak_cpu_pct: finite(f[4], 1_000_000.0, "app peak_cpu_pct")? as f32,
                            peak_rss_kb: num(f[5], "app peak_rss_kb")?,
                            last_rss_kb: num(f[6], "app last_rss_kb")?,
                            peak_instances: num(f[7], "app peak_instances")?,
                            io_read_bytes: num(f[8], "app io_read_bytes")?,
                            io_write_bytes: num(f[9], "app io_write_bytes")?,
                            io_partial,
                            first_seen_unix: num(f[11], "app first_seen_unix")?,
                            last_seen_unix: num(f[12], "app last_seen_unix")?,
                        },
                    );
                }
                Some("point") => {
                    if f.len() != 6 {
                        return Err(bad("malformed point record"));
                    }
                    if h.points.len() >= MAX_HISTORY_POINTS {
                        return Err(bad("too many point records"));
                    }
                    h.points.push_back(SystemPoint {
                        at_unix: num(f[1], "point at_unix")?,
                        cpu_pct: finite(f[2], 100.0, "point cpu_pct")? as f32,
                        mem_pct: finite(f[3], 100.0, "point mem_pct")? as f32,
                        load1: finite(f[4], 100_000.0, "point load1")? as f32,
                        processes: num(f[5], "point processes")?,
                    });
                }
                _ => {
                    if h.unknown_lines.len() >= 64 || line.chars().count() > 512 {
                        return Err(bad("unknown records over preservation cap"));
                    }
                    h.unknown_lines.push(line.to_string());
                }
            }
        }
        if !saw_meta {
            return Err(bad("missing meta record (truncated file?)"));
        }
        Ok(h)
    }
}

fn escape(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unescape(s: &str) -> String {
    s.replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

/// Where usage history lives: `$CRABBY_TM_HISTORY` override
/// (empty disables), else beside the prefs file
/// (`task-history.conf` in the same config directory).
pub fn history_path_from_env(get: impl Fn(&str) -> Option<String>) -> Option<std::path::PathBuf> {
    if let Some(v) = get("CRABBY_TM_HISTORY") {
        return if v.trim().is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(v))
        };
    }
    crate::tree_prefs_path_from_env(get)
        .and_then(|p| p.parent().map(|d| d.join("task-history.conf")))
}

/// Load history. Missing file = empty (first run). Oversized,
/// non-UTF-8, non-regular or foreign-header files are errors:
/// the caller must not overwrite them with fresh history.
pub fn load_history(path: &std::path::Path) -> Result<UsageHistory, String> {
    // Race-safe bounded read (bounded::read_capped): a FIFO
    // or device swapped in at the history path cannot block
    // the load, and the fstat on the opened handle — not a
    // path check — decides regular-file/size.
    let bytes = match crate::bounded::read_capped(path, MAX_HISTORY_BYTES) {
        Ok(bytes) => bytes,
        Err(e) => {
            // Missing file = empty (first run); anything else
            // is refused so save_history never overwrites it.
            if !path.symlink_metadata().is_ok() {
                return Ok(UsageHistory::default());
            }
            return Err(format!(
                "not using {}: {e}; move it aside to record new history",
                path.display()
            ));
        }
    };
    let text =
        String::from_utf8(bytes).map_err(|_| format!("not using {}: not UTF-8", path.display()))?;
    UsageHistory::parse(&text).map_err(|e| format!("not using {}: {e}", path.display()))
}

/// Atomic save (same discipline as prefs). Refuses to replace
/// a file [`load_history`] would reject, so corrupt/foreign
/// history is never silently destroyed.
pub fn save_history(path: &std::path::Path, history: &UsageHistory) -> Result<(), String> {
    if path.exists() {
        load_history(path)?;
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
    }
    let text = history.serialize();
    // Never write a file our own loader would refuse (e.g. a
    // manually constructed non-finite value): that would turn
    // a good stored history into a corrupt one in one save.
    if text.len() as u64 > MAX_HISTORY_BYTES {
        return Err(format!(
            "not saving history to {}: serialised form is over the {MAX_HISTORY_BYTES}-byte cap",
            path.display()
        ));
    }
    UsageHistory::parse(&text).map_err(|e| {
        format!(
            "not saving history to {}: in-memory history does not round-trip ({e})",
            path.display()
        )
    })?;
    crate::startup::write_atomic(path, &text)
}

fn csv_field(s: &str) -> String {
    // Spreadsheet formula injection, same guard as the
    // process/findings exports: an app named `=…` is text.
    let guarded;
    let s = if s.trim_start().starts_with(['=', '+', '-', '@', '\t', '\r']) {
        guarded = format!("'{s}");
        &guarded
    } else {
        s
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn export_history_csv(history: &UsageHistory) -> String {
    let total = history.total_cpu_secs();
    let mut out = String::from(
        "name,samples,cpu_secs,cpu_share_pct,peak_cpu_pct,peak_rss_kb,last_rss_kb,peak_instances,io_read_bytes,io_write_bytes,io_partial,first_seen_unix,last_seen_unix\n",
    );
    for a in history.top("", usize::MAX) {
        // Non-finite values export as empty fields, never as
        // the literal `inf`/`NaN` a spreadsheet would choke on.
        let fin = |v: f64, places: usize| {
            if v.is_finite() {
                format!("{v:.places$}")
            } else {
                String::new()
            }
        };
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_field(&crate::bounded::truncate_chars(
                &a.name,
                crate::bounded::MAX_NAME_CHARS
            )),
            a.samples,
            fin(a.cpu_secs, 4),
            fin(a.cpu_share_pct(total), 2),
            fin(a.peak_cpu_pct as f64, 2),
            a.peak_rss_kb,
            a.last_rss_kb,
            a.peak_instances,
            a.io_read_bytes,
            a.io_write_bytes,
            a.io_partial,
            a.first_seen_unix,
            a.last_seen_unix,
        ));
    }
    out
}

/// Deterministic sample history for screenshot QA, labelled
/// as sample data by the caller (same pattern as the Startup
/// tab's sample entries).
pub fn sample_history() -> UsageHistory {
    let mut h = UsageHistory::default();
    let mk = |name: &str, cpu: f64, peak: f32, rss: u64, inst: u32, rd: u64, wr: u64| AppUsage {
        name: name.into(),
        samples: 1800,
        cpu_secs: cpu,
        peak_cpu_pct: peak,
        peak_rss_kb: rss,
        last_rss_kb: rss * 3 / 4,
        peak_instances: inst,
        io_read_bytes: rd,
        io_write_bytes: wr,
        io_partial: name == "systemd",
        first_seen_unix: 1_700_000_000,
        last_seen_unix: 1_700_001_800,
    };
    for a in [
        mk(
            "crabbyfiles",
            412.5,
            186.0,
            512_000,
            3,
            84_000_000,
            21_000_000,
        ),
        mk("rustc", 268.0, 392.0, 1_450_000, 8, 210_000_000, 96_000_000),
        mk("firefox", 154.2, 121.0, 890_000, 12, 45_000_000, 18_000_000),
        mk("crabby-tasks", 38.7, 44.0, 96_000, 1, 2_000_000, 900_000),
        mk("systemd", 12.1, 18.0, 24_000, 1, 0, 0),
    ] {
        h.apps.insert(a.name.clone(), a);
    }
    for i in 0..60 {
        h.points.push_back(SystemPoint {
            at_unix: 1_700_000_000 + i * 30,
            cpu_pct: 22.0 + ((i * 7) % 31) as f32,
            mem_pct: 41.0 + ((i * 3) % 9) as f32,
            load1: 1.2 + (i % 5) as f32 * 0.3,
            processes: 214,
        });
    }
    h.total_samples = 1800;
    h.gap_count = 1;
    h
}

pub fn app_usage_label(a: &AppUsage, total_cpu_secs: f64) -> String {
    format!(
        "{} CPU ({:.1}% of credited) · peak {:.0}% · peak {} · {} sample{}",
        human_cpu_time(a.cpu_secs),
        a.cpu_share_pct(total_cpu_secs),
        a.peak_cpu_pct,
        human_kb(a.peak_rss_kb),
        a.samples,
        if a.samples == 1 { "" } else { "s" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcInfo;

    fn row(pid: u32, name: &str, cpu: f32, rss: u64, io: Option<(u64, u64)>) -> ProcRow {
        ProcRow {
            proc: ProcInfo {
                pid,
                name: name.into(),
                rss_kb: rss,
                io_read_bytes: io.map(|i| i.0),
                io_write_bytes: io.map(|i| i.1),
                ..Default::default()
            },
            cpu_pct: cpu,
        }
    }

    #[test]
    fn ingest_credits_groups_and_counts_gaps() {
        let mut h = UsageHistory::default();
        assert!(!h.ingest(&[], 0.0, 0.0, 0.0, 100, 1.0));
        assert!(!h.ingest(&[row(1, "a", 50.0, 10, None)], 0.0, 0.0, 0.0, 100, 0.0));
        // Two same-named at 50%+150% for 2s = 4 CPU-seconds.
        let rows = vec![
            row(10, "build", 50.0, 100, Some((1000, 0))),
            row(11, "build", 150.0, 200, None),
        ];
        assert!(h.ingest(&rows, 40.0, 50.0, 1.0, 100, 2.0));
        let a = &h.apps["build"];
        assert_eq!(a.cpu_secs, 4.0);
        assert_eq!(a.peak_instances, 2);
        assert_eq!(a.peak_rss_kb, 300);
        assert!(a.io_partial, "unreadable counters mark partial");
        // I/O delta from the readable pid only.
        let rows = vec![row(10, "build", 100.0, 100, Some((3000, 500)))];
        assert!(h.ingest(&rows, 40.0, 50.0, 1.0, 101, 1.0));
        assert_eq!(h.apps["build"].io_read_bytes, 2000);
        assert_eq!(h.apps["build"].io_write_bytes, 500);
        // A 10-minute pause credits at most MAX_CREDIT_SECS.
        let before = h.apps["build"].cpu_secs;
        assert!(h.ingest(&rows, 40.0, 50.0, 1.0, 701, 600.0));
        assert_eq!(h.apps["build"].cpu_secs - before, MAX_CREDIT_SECS);
        assert_eq!(h.gap_count, 1);
        // Reused pid with reset counters contributes no I/O.
        let rows = vec![row(10, "build", 0.0, 100, Some((10, 10)))];
        assert!(h.ingest(&rows, 0.0, 50.0, 1.0, 702, 1.0));
        assert_eq!(h.apps["build"].io_read_bytes, 2000);
    }

    #[test]
    fn serialize_round_trip_and_foreign_refusal() {
        let mut h = sample_history();
        h.apps.insert(
            "weird\tname%".into(),
            AppUsage {
                name: "weird\tname%".into(),
                samples: 1,
                cpu_secs: 0.5,
                ..Default::default()
            },
        );
        let back = UsageHistory::parse(&h.serialize()).unwrap();
        assert_eq!(back.apps.len(), h.apps.len());
        assert!(back.apps.contains_key("weird\tname%"));
        assert_eq!(back.total_samples, h.total_samples);
        assert_eq!(back.points.len(), h.points.len());
        assert!(UsageHistory::parse("hello\n").is_err());
        let csv = export_history_csv(&h);
        assert!(csv.starts_with("name,samples,"));
        assert!(csv.contains("crabbyfiles"));
    }

    #[test]
    fn save_load_and_no_clobber_foreign() {
        let dir =
            std::env::temp_dir().join(format!("crabby-tm-history-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("task-history.conf");
        assert!(load_history(&path).unwrap().is_empty());
        save_history(&path, &sample_history()).unwrap();
        assert_eq!(load_history(&path).unwrap().apps.len(), 5);
        std::fs::write(&path, "foreign").unwrap();
        assert!(save_history(&path, &UsageHistory::default()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "foreign");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn leap5_parse_refuses_corrupt_records_and_preserves_unknown() {
        let good = sample_history().serialize();
        // Unknown (newer-version) records survive a round-trip.
        let with_unknown = format!("{good}future\tsome\tdata\n");
        let back = UsageHistory::parse(&with_unknown).unwrap();
        assert_eq!(back.unknown_lines, vec!["future\tsome\tdata".to_string()]);
        assert_eq!(
            UsageHistory::parse(&back.serialize())
                .unwrap()
                .unknown_lines,
            back.unknown_lines
        );
        // Each corrupt known record is an error, not a skip/zero.
        for corrupt in [
            good.replacen("meta\t1800", "meta\tbanana", 1),
            good.replacen("412.5000", "inf", 1),
            good.replacen("412.5000", "-1", 1),
            good.replacen("\t0\t1700000000", "\t2\t1700000000", 1),
            format!("{good}app\tonly\ttwo\n"),
            format!("{good}point\t1\tNaN\t1\t1\t1\n"),
            format!("{good}point\t1\t101\t1\t1\t1\n"),
            format!("{good}\n"),
            "crabby-tm-history\t1\n".to_string(), // truncated: no meta
            good.replacen("meta\t", "meta\t1\tmeta\t", 1),
        ] {
            assert!(
                UsageHistory::parse(&corrupt).is_err(),
                "must refuse: {corrupt:?}"
            );
        }
        // Duplicate app record.
        let app_line = good
            .lines()
            .find(|l| l.starts_with("app\t"))
            .unwrap()
            .to_string();
        assert!(UsageHistory::parse(&format!("{good}{app_line}\n")).is_err());
        // A corrupt file on disk is refused by load and save,
        // byte-for-byte untouched.
        let dir =
            std::env::temp_dir().join(format!("crabby-tm-hist-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("task-history.conf");
        let corrupt = good.replacen("412.5000", "inf", 1);
        std::fs::write(&path, &corrupt).unwrap();
        assert!(load_history(&path).is_err());
        assert!(save_history(&path, &sample_history()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), corrupt);
        // Saving a non-finite in-memory history over a good
        // file is refused before anything is written.
        save_history(&path, &UsageHistory::default()).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        save_history(&path, &sample_history()).unwrap();
        let mut bad = sample_history();
        bad.apps.values_mut().next().unwrap().cpu_secs = f64::INFINITY;
        assert!(save_history(&path, &bad).is_err());
        assert_eq!(load_history(&path).unwrap().apps.len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap5_ingest_bounds_hostile_rows_and_csv_guards_formula() {
        let mut h = UsageHistory::default();
        let rows = vec![
            row(1, &"x".repeat(5000), f32::INFINITY, u64::MAX, None),
            row(2, "=evil", f32::NAN, 10, None),
        ];
        assert!(h.ingest(&rows, f32::NAN, 500.0, f32::INFINITY, 100, 1.0));
        assert!(h.apps.keys().all(|n| n.chars().count() <= 257));
        assert!(h.total_cpu_secs().is_finite());
        assert_eq!(h.points[0].cpu_pct, 0.0);
        assert_eq!(h.points[0].mem_pct, 100.0);
        assert_eq!(h.points[0].load1, 0.0);
        let csv = export_history_csv(&h);
        assert!(csv.contains("'=evil"), "{csv}");
        assert!(!csv.contains("inf"), "{csv}");
    }

    #[cfg(unix)]
    #[test]
    fn leap4_load_history_refuses_fifo_without_blocking() {
        let dir = std::env::temp_dir().join(format!("crabby-tm-hist-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("task-history.conf");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        // Would hang on a blocking open; must refuse, and the
        // save path must refuse to overwrite it too.
        assert!(load_history(&fifo).is_err());
        assert!(save_history(&fifo, &UsageHistory::default()).is_err());
        // Dangling symlink: not "missing file" — load refuses
        // rather than treating it as a first run.
        let dangling = dir.join("dangling.conf");
        std::os::unix::fs::symlink(dir.join("no-such-target"), &dangling).unwrap();
        assert!(load_history(&dangling).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- #773: boundary behaviour (synthetic samples only) ----

    /// No `NaN`/`inf` text in anything a user or chart sees.
    fn assert_no_non_finite_text(s: &str) {
        let lower = s.to_lowercase();
        assert!(
            !lower.contains("nan") && !lower.contains("inf"),
            "non-finite leaked: {s}"
        );
    }

    #[test]
    fn history_empty_accessors_are_defined_and_finite() {
        let h = UsageHistory::default();
        assert!(h.is_empty());
        assert_eq!(h.total_cpu_secs(), 0.0);
        assert_eq!(h.span_secs(), 0);
        assert!(h.top("", usize::MAX).is_empty());
        assert!(h.top("anything", 10).is_empty());
        assert_eq!(
            h.summary_label(),
            "No usage recorded yet — recording runs while this app is open"
        );
        // Empty history still serialises to a loadable file.
        let back = UsageHistory::parse(&h.serialize()).unwrap();
        assert!(back.is_empty());
        assert!(back.points.is_empty());
        let csv = export_history_csv(&h);
        assert_eq!(csv.lines().count(), 1, "header only: {csv}");
        // A zero/non-finite denominator is a defined 0%, not NaN.
        let a = AppUsage::default();
        for total in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(a.cpu_share_pct(total), 0.0, "total={total}");
        }
        let label = app_usage_label(&a, h.total_cpu_secs());
        assert_eq!(
            label,
            "0:00 CPU (0.0% of credited) · peak 0% · peak 0 · 0 samples"
        );
        assert_no_non_finite_text(&label);
    }

    #[test]
    fn history_single_sample_is_complete_and_finite() {
        let mut h = UsageHistory::default();
        assert!(h.ingest(
            &[row(7, "solo", 50.0, 2048, Some((10, 20)))],
            12.5,
            40.0,
            0.5,
            1_000,
            1.0
        ));
        assert!(!h.is_empty());
        assert_eq!(h.total_samples, 1);
        assert_eq!(h.points.len(), 1);
        assert_eq!(h.span_secs(), 0, "one point spans nothing");
        assert_eq!(
            h.points[0],
            SystemPoint {
                at_unix: 1_000,
                cpu_pct: 12.5,
                mem_pct: 40.0,
                load1: 0.5,
                processes: 1,
            }
        );
        let a = &h.apps["solo"];
        assert_eq!(a.samples, 1);
        assert_eq!(a.cpu_secs, 0.5);
        assert_eq!(a.peak_cpu_pct, 50.0);
        assert_eq!((a.peak_rss_kb, a.last_rss_kb), (2048, 2048));
        assert_eq!(a.peak_instances, 1);
        // The first readable sample only sets the I/O baseline.
        assert_eq!((a.io_read_bytes, a.io_write_bytes), (0, 0));
        assert!(!a.io_partial);
        assert_eq!((a.first_seen_unix, a.last_seen_unix), (1_000, 1_000));
        assert_eq!(h.total_cpu_secs(), 0.5);
        assert_eq!(a.cpu_share_pct(h.total_cpu_secs()), 100.0);
        assert_eq!((h.gap_count, h.gap_secs), (0, 0.0));
        assert_eq!(h.summary_label(), "1 samples · 1 apps · 0:00 CPU credited");
        assert!(app_usage_label(a, h.total_cpu_secs()).ends_with(" · 1 sample"));
        assert_no_non_finite_text(&export_history_csv(&h));
    }

    #[test]
    fn history_all_same_samples_aggregate_without_drift() {
        let mut h = UsageHistory::default();
        let rows = [
            row(1, "alpha", 25.0, 512, None),
            row(2, "beta", 25.0, 512, None),
        ];
        for i in 0..10 {
            assert!(h.ingest(&rows, 30.0, 50.0, 1.0, 100 + i * 2, 2.0));
        }
        assert_eq!(h.total_samples, 10);
        assert_eq!(h.points.len(), 10);
        assert!(h
            .points
            .iter()
            .all(|p| p.cpu_pct == 30.0 && p.mem_pct == 50.0 && p.load1 == 1.0 && p.processes == 2));
        assert_eq!(h.span_secs(), 18);
        assert_eq!((h.gap_count, h.gap_secs), (0, 0.0));
        for name in ["alpha", "beta"] {
            let a = &h.apps[name];
            assert_eq!(a.samples, 10);
            // 25% of a core for 2s, ten times = 5 CPU-seconds.
            assert_eq!(a.cpu_secs, 5.0);
            assert_eq!(a.peak_cpu_pct, 25.0);
            assert_eq!((a.peak_rss_kb, a.last_rss_kb), (512, 512));
            assert_eq!(a.peak_instances, 1);
            assert_eq!((a.first_seen_unix, a.last_seen_unix), (100, 118));
            assert_eq!(a.cpu_share_pct(h.total_cpu_secs()), 50.0);
        }
        // Equal consumers tie-break by name, deterministically.
        let names: Vec<_> = h.top("", 10).into_iter().map(|a| a.name).collect();
        assert_eq!(names, ["alpha", "beta"]);
        assert_eq!(h.top("", 1).len(), 1);
        assert!(h.top("", 0).is_empty());
    }

    #[test]
    fn history_extreme_and_non_finite_inputs_never_leak() {
        let mut h = UsageHistory::default();
        let before = h.clone();
        let rows = [row(1, "x", 1.0, 1, None)];
        // Non-finite/non-positive intervals record nothing at all.
        for dt in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(!h.ingest(&rows, 1.0, 1.0, 1.0, 1, dt), "dt={dt}");
        }
        assert_eq!(h, before);

        // Per-row CPU: f32::MAX clamps to 100_000, NaN/-inf and
        // negatives credit 0; RSS saturates rather than wraps.
        let rows = [
            row(1, "hog", f32::MAX, u64::MAX, None),
            row(2, "hog", f32::NAN, u64::MAX, None),
            row(3, "hog", f32::NEG_INFINITY, 0, None),
            row(4, "hog", -50.0, 0, None),
        ];
        assert!(h.ingest(&rows, f32::INFINITY, -5.0, f32::MAX, i64::MIN, f64::MAX));
        let a = &h.apps["hog"];
        assert_eq!(a.peak_cpu_pct, 100_000.0);
        // Credit is capped at MAX_CREDIT_SECS whatever dt was.
        assert_eq!(a.cpu_secs, 1_000.0 * MAX_CREDIT_SECS);
        assert_eq!(a.peak_rss_kb, u64::MAX);
        assert_eq!(a.peak_instances, 4);
        let p = h.points[0];
        assert_eq!((p.cpu_pct, p.mem_pct, p.load1), (0.0, 0.0, 100_000.0));
        assert_eq!(h.gap_count, 1);
        assert_eq!(h.gap_secs, 1e12, "gap seconds clamp, never inf");

        // Opposite timestamp extremes: span saturates, no overflow.
        assert!(h.ingest(&rows[..1], 1.0, 1.0, 1.0, i64::MAX, 1.0));
        assert_eq!(h.span_secs(), i64::MAX);

        // CPU seconds saturate at 1e15 instead of reaching inf.
        h.apps.get_mut("hog").unwrap().cpu_secs = 1e15;
        assert!(h.ingest(&rows[..1], 1.0, 1.0, 1.0, i64::MAX, 60.0));
        assert_eq!(h.apps["hog"].cpu_secs, 1e15);

        // An injected non-finite stored value is healed by the
        // next sample, and never reaches labels or exports.
        h.apps.get_mut("hog").unwrap().cpu_secs = f64::NAN;
        h.apps.get_mut("hog").unwrap().peak_cpu_pct = f32::NAN;
        let mut poisoned = h.clone();
        poisoned.apps.get_mut("hog").unwrap().cpu_secs = f64::INFINITY;
        assert_eq!(poisoned.total_cpu_secs(), 0.0);
        assert_no_non_finite_text(&poisoned.summary_label());
        assert_no_non_finite_text(&export_history_csv(&poisoned));
        assert_eq!(poisoned.top("", 10).len(), 1);
        assert!(h.ingest(
            &[row(1, "hog", 100.0, 1, None)],
            1.0,
            1.0,
            1.0,
            i64::MAX,
            1.0
        ));
        let a = &h.apps["hog"];
        assert_eq!(a.cpu_secs, 1.0, "NaN restarts from 0, not NaN+x");
        assert_eq!(a.peak_cpu_pct, 100.0);
        assert!(h.total_cpu_secs().is_finite());
        assert_no_non_finite_text(&h.summary_label());
        assert_no_non_finite_text(&export_history_csv(&h));
        for p in &h.points {
            assert!(p.cpu_pct.is_finite() && p.mem_pct.is_finite() && p.load1.is_finite());
        }
    }

    #[test]
    fn history_gap_boundaries_are_exact_and_not_interpolated() {
        let mut h = UsageHistory::default();
        let rows = [row(1, "a", 100.0, 1, None)];
        let mut t = 0;
        let mut step = |h: &mut UsageHistory, dt: f64| {
            t += dt as i64;
            assert!(h.ingest(&rows, 1.0, 1.0, 1.0, t, dt));
            (h.gap_count, h.gap_secs, h.apps["a"].cpu_secs)
        };
        // Exactly GAP_SECS is still a normal interval.
        assert_eq!(step(&mut h, GAP_SECS), (0, 0.0, 15.0));
        // Just over GAP_SECS is a counted gap, but while the
        // interval is still fully credited no gap seconds accrue.
        assert_eq!(step(&mut h, 16.0), (1, 0.0, 31.0));
        assert_eq!(step(&mut h, MAX_CREDIT_SECS), (2, 0.0, 91.0));
        // Beyond MAX_CREDIT_SECS the excess is gap time, not CPU.
        assert_eq!(step(&mut h, MAX_CREDIT_SECS + 1.0), (3, 1.0, 151.0));
        assert_eq!(step(&mut h, 600.0), (4, 541.0, 211.0));
        // A gap adds exactly one point: nothing is synthesised
        // to fill it, but the span covers the real wall time.
        assert_eq!(h.points.len(), 5);
        assert_eq!(h.span_secs(), 600 + 61 + 60 + 16);
        assert!(h
            .summary_label()
            .contains("4 recording gaps (not interpolated)"));
    }

    #[test]
    fn history_out_of_order_and_duplicate_timestamps_keep_arrival_order() {
        // `at_unix` is wall-clock time while `dt_secs` comes from
        // a monotonic clock, so a wall-clock step backwards shows
        // up only in timestamps. Defined behaviour: samples are
        // kept in arrival order, never sorted or deduplicated.
        let mut h = UsageHistory::default();
        let rows = [row(1, "a", 100.0, 1, None)];
        for at in [100, 100, 90, 120] {
            assert!(h.ingest(&rows, 1.0, 1.0, 1.0, at, 1.0));
        }
        let times: Vec<i64> = h.points.iter().map(|p| p.at_unix).collect();
        assert_eq!(times, [100, 100, 90, 120], "duplicates and skew kept");
        assert_eq!(h.total_samples, 4);
        // Every sample is credited once for its real interval.
        assert_eq!(h.apps["a"].samples, 4);
        assert_eq!(h.apps["a"].cpu_secs, 4.0);
        // Span is latest minus earliest timestamp (#783): the 90
        // that arrived third counts, so 120 - 90, not 120 - 100.
        assert_eq!(h.span_secs(), 30);
        // first_seen is the first arrival; last_seen follows the
        // latest arrival even when its clock went backwards.
        let mut skewed = UsageHistory::default();
        assert!(skewed.ingest(&rows, 1.0, 1.0, 1.0, 200, 1.0));
        assert!(skewed.ingest(&rows, 1.0, 1.0, 1.0, 150, 1.0));
        // Backwards order still covers 150..200 of wall time
        // (#783); the old front/back reading clamped this to 0.
        assert_eq!(skewed.span_secs(), 50, "backwards span is max - min");
        let a = &skewed.apps["a"];
        assert_eq!((a.first_seen_unix, a.last_seen_unix), (200, 150));
    }

    #[test]
    fn history_span_after_backwards_clock_is_max_minus_min() {
        // #783: a wall-clock step backwards puts the earliest
        // sample in the middle of the ring, so the span must be
        // measured from the earliest to the latest timestamp,
        // not from the first to the last arrival.
        let mut h = UsageHistory::default();
        let rows = [row(1, "a", 100.0, 1, None)];
        for at in [100, 200, 50, 150] {
            assert!(h.ingest(&rows, 1.0, 1.0, 1.0, at, 1.0));
        }
        // Arrival order, crediting and gap accounting unchanged.
        let times: Vec<i64> = h.points.iter().map(|p| p.at_unix).collect();
        assert_eq!(times, [100, 200, 50, 150]);
        assert_eq!(h.apps["a"].cpu_secs, 4.0);
        assert_eq!((h.gap_count, h.gap_secs), (0, 0.0));
        assert_eq!(h.span_secs(), 200 - 50);
    }

    #[test]
    fn history_point_retention_cap_is_exact() {
        let mut h = UsageHistory::default();
        let rows = [row(1, "a", 1.0, 1, None)];
        let push = |h: &mut UsageHistory, i: usize| {
            assert!(h.ingest(&rows, 1.0, 1.0, 1.0, i as i64, 1.0));
        };
        for i in 0..MAX_HISTORY_POINTS {
            push(&mut h, i);
        }
        assert_eq!(h.points.len(), MAX_HISTORY_POINTS);
        assert_eq!(h.points.front().unwrap().at_unix, 0);
        // A full-cap history round-trips through the strict parser.
        let full = h.serialize();
        assert_eq!(
            UsageHistory::parse(&full).unwrap().points.len(),
            MAX_HISTORY_POINTS
        );
        // One more than the cap is refused on load, not truncated.
        let extra = "point\t9999\t1.00\t1.00\t1.000\t1\n";
        let small = UsageHistory::default().serialize();
        assert!(UsageHistory::parse(&format!("{small}{extra}")).is_ok());
        assert!(UsageHistory::parse(&format!("{full}{extra}")).is_err());

        push(&mut h, MAX_HISTORY_POINTS);
        assert_eq!(h.points.len(), MAX_HISTORY_POINTS);
        assert_eq!(h.points.front().unwrap().at_unix, 1, "oldest dropped");
        assert_eq!(h.points.back().unwrap().at_unix, MAX_HISTORY_POINTS as i64);

        for i in MAX_HISTORY_POINTS + 1..2 * MAX_HISTORY_POINTS {
            push(&mut h, i);
        }
        assert_eq!(h.points.len(), MAX_HISTORY_POINTS);
        let times: Vec<i64> = h.points.iter().map(|p| p.at_unix).collect();
        let expected: Vec<i64> =
            (MAX_HISTORY_POINTS as i64..2 * MAX_HISTORY_POINTS as i64).collect();
        assert_eq!(times, expected, "exactly the newest cap points survive");
        // Retention trims chart points only; totals keep counting.
        assert_eq!(h.total_samples, 2 * MAX_HISTORY_POINTS as u64);
        assert_eq!(h.apps["a"].samples, 2 * MAX_HISTORY_POINTS as u64);
    }

    #[test]
    fn history_app_retention_cap_is_exact_and_prunes_smallest() {
        let mut h = UsageHistory::default();
        // App i uses (i + 1)% for 1s; all distinct, all > 0.
        for i in 0..MAX_HISTORY_APPS {
            let name = format!("app{i:04}");
            let cpu = (i + 1) as f32;
            assert!(h.ingest(&[row(1, &name, cpu, 1, None)], 1.0, 1.0, 1.0, i as i64, 1.0));
        }
        assert_eq!(h.apps.len(), MAX_HISTORY_APPS);
        assert_eq!(h.pruned_apps, 0, "exactly at the cap prunes nothing");
        assert!(UsageHistory::parse(&h.serialize()).is_ok());

        // Cap + 1: the smallest CPU consumer (app0000) goes.
        assert!(h.ingest(
            &[row(1, "big", 10_000.0, 1, None)],
            1.0,
            1.0,
            1.0,
            9_000,
            1.0
        ));
        assert_eq!(h.apps.len(), MAX_HISTORY_APPS);
        assert_eq!(h.pruned_apps, 1);
        assert!(!h.apps.contains_key("app0000"));
        assert!(h.apps.contains_key("app0001") && h.apps.contains_key("big"));

        // A newcomer that is itself the smallest is the victim.
        assert!(h.ingest(&[row(1, "tiny", 0.0, 1, None)], 1.0, 1.0, 1.0, 9_001, 1.0));
        assert_eq!(h.apps.len(), MAX_HISTORY_APPS);
        assert_eq!(h.pruned_apps, 2);
        assert!(!h.apps.contains_key("tiny"));
        assert!(h.summary_label().contains("2 smallest apps pruned"));

        // Equal CPU: the least recently seen app is dropped.
        let mut tie = UsageHistory::default();
        for i in 0..MAX_HISTORY_APPS {
            let name = format!("t{i:04}");
            assert!(tie.ingest(
                &[row(1, &name, 0.0, 1, None)],
                1.0,
                1.0,
                1.0,
                1_000 - i as i64,
                1.0
            ));
        }
        assert!(tie.ingest(&[row(1, "fresh", 0.0, 1, None)], 1.0, 1.0, 1.0, 5_000, 1.0));
        let oldest = format!("t{:04}", MAX_HISTORY_APPS - 1);
        assert!(!tie.apps.contains_key(&oldest), "oldest last_seen pruned");
        assert!(tie.apps.contains_key("fresh") && tie.apps.contains_key("t0000"));

        // One app record over the cap is refused on load.
        let extra = "app\textra\t1\t0.0000\t0.00\t0\t0\t1\t0\t0\t0\t1\t1\n";
        let small = UsageHistory::default().serialize();
        assert!(UsageHistory::parse(&format!("{small}{extra}")).is_ok());
        assert!(UsageHistory::parse(&format!("{}{extra}", h.serialize())).is_err());
    }
}
